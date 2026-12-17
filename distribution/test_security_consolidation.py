"""RC2 security fixtures. No production paths, systemd operations or real effects."""
import contextlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import secure_stage as s
import build_deb as builder
from runtime import local_policy as policy

ROOT=Path(__file__).resolve().parents[1]

def source(name):return (ROOT/name).read_bytes()

def rc24_files(files):
    previous=dict(files)
    name=s.lifecycle.NNP_FILE
    previous[name]=previous[name].replace(b'/usr/bin/setpriv --no-new-privs ',b'',1)
    return previous

@unittest.skipUnless(os.geteuid()==0,'root-owned isolated fixture required')
class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir='/root',prefix='tmr32-rc2-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.v=self.root/'vault';self.v.mkdir(mode=0o700)
        self.sk,self.gk=s.keys(self.v,create=True)
        pre={'schema':'tmr32-portable-preflight-v1','preflight_ready':True,'operator':{'name':'tester','uid':1401,'gid':1402,'home':'/home/tester'},'optional':{}}
        self.settings=s.build_profile(pre,s.public(self.gk))
        self.files,_,self.digest=s.make_stage(self.v,'base',self.settings,self.sk,self.gk,read=source)
        self.stage=self.v/'base'
    def test_lab01_real_broker_fixed_dpkg_path(self):
        # Import the actual distributed broker with a signed staged profile.
        code = """
import os, shutil, sys
sys.path.insert(0,sys.argv[1]);import broker
assert broker.ENV['PATH']=='/usr/sbin:/usr/bin:/sbin:/bin',broker.ENV
assert broker.ACTIONS['package_remove_ncdu'].apply==('/usr/bin/dpkg','--remove','ncdu')
for utility in ('ldconfig','start-stop-daemon'):
    found=shutil.which(utility,path=broker.ENV['PATH'])
    assert found and os.path.isabs(found),utility
"""
        r=subprocess.run([sys.executable,'-I','-B','-c',code,str(self.stage/'broker')],env={'PATH':'/nonexistent'},capture_output=True,timeout=10)
        self.assertEqual(r.returncode,0,r.stderr.decode())
    def test_lab01_exact_update_rollback_only(self):
        new=rc24_files(self.files); name='broker/maintenance_policy.py'; old=dict(new)
        old[name]=new[name].replace(b"'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'",b"'PATH':'/usr/bin:/bin'")
        self.assertNotEqual(old[name],new[name])
        s.lifecycle.validate_update(old,new,self.settings,self.settings)
        s.lifecycle.validate_update(new,old,self.settings,self.settings)
        tampered=dict(new);tampered[name]+=b'\n# unreviewed'
        with self.assertRaisesRegex(ValueError,'PATH_FIX_TRANSITION_DIGEST'):
            s.lifecycle.validate_update(old,tampered,self.settings,self.settings)
        tampered=dict(new);tampered['frontend/frontend.py']+=b'\n# extra'
        with self.assertRaisesRegex(ValueError,'STATE_OR_SERVICE_CONTRACT_CHANGE'):
            s.lifecycle.validate_update(old,tampered,self.settings,self.settings)
    def test_lab01_lifecycle_preserves_receipts_in_both_directions(self):
        new=rc24_files(self.files);old=dict(new);name='broker/maintenance_policy.py'
        old[name]=new[name].replace(b"'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'",b"'PATH':'/usr/bin:/bin'")
        fs=self.root/'fs'
        for n in ('opt','etc/systemd/system','var/lib','run'):(fs/n).mkdir(parents=True,exist_ok=True)
        s.p.copy_new(fs,old,65534,65534,[])
        db=fs/s.p.STATE[0].lstrip('/')/'jobs.sqlite'
        with sqlite3.connect(db) as c:
            c.execute('CREATE TABLE jobs(nonce TEXT,created INTEGER,plan TEXT,state TEXT,result TEXT)')
            c.execute("INSERT INTO jobs VALUES ('original',1,'{}','failed_acknowledged','{\"exit_code\":2}')")
        db.chmod(0o600);before=s.lifecycle.ledger(fs)
        states={s.p.SOCKET:'active',s.p.SERVICE:'active',s.lifecycle.TRANSPORT:'inactive',**{n:'inactive' for n in s.p.OPTIONAL_UNITS}}
        def ctl(op,*units):
            for n in units:states[n]='active' if op=='start' else 'inactive'
        for src,dst in ((old,new),(new,old)):
            r=s.lifecycle.update(fs,src,dst,self.settings,self.settings,control=ctl,active=states.__getitem__,health=lambda:None)
            self.assertEqual(r['changed_files'],1);self.assertEqual(s.lifecycle.ledger(fs),before)
            s.lifecycle.verify_installed(fs,dst)
            self.assertEqual(s.lifecycle.snapshot_markers(fs),{})
    def test_nnp_rejects_unreviewed_signed_deltas_in_both_directions(self):
        old=rc24_files(self.files)
        validate=s.lifecycle.validate_update
        name=s.lifecycle.NNP_FILE
        tampered=dict(self.files);tampered[name]+=b'# unreviewed\n'
        mixed=dict(self.files);mixed['frontend/frontend.py']+=b'\n'
        old_mixed=dict(old);old_mixed['frontend/frontend.py']=mixed['frontend/frontend.py']
        for src,dst,error in ((old,tampered,'NNP_LAUNCHER_DIGEST'),
                              (old,mixed,'UNREVIEWED_NNP_TRANSITION'),
                              (old_mixed,mixed,'NNP_RUNTIME_DIGEST')):
            for a,b in ((src,dst),(dst,src)):
                with self.assertRaisesRegex(ValueError,error):validate(a,b,self.settings,self.settings)
        legacy=dict(self.files);policy_name='broker/maintenance_policy.py'
        legacy[policy_name]=legacy[policy_name].replace(b"'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'",b"'PATH':'/usr/bin:/bin'")
        with self.assertRaisesRegex(ValueError,'PATH_FIX_LEGACY_LAUNCHER_ONLY'):
            validate(self.files,legacy,self.settings,self.settings)
    def test_nnp_signed_round_trip_preserves_ledger_and_delegation(self):
        s.store_stage(self.v,'rc24',rc24_files(self.files),self.sk)
        old,op,_=s.load_stage(self.v,'rc24',self.sk,self.gk)
        new,np,_=s.load_stage(self.v,'base',self.sk,self.gk,check_current=True,read=source)
        fs=self.root/'fs'
        for n in ('opt','etc/systemd/system','var/lib','run'):(fs/n).mkdir(parents=True,exist_ok=True)
        s.p.copy_new(fs,old,65534,65534,[])
        db=fs/s.p.STATE[0].lstrip('/')/'jobs.sqlite'
        with contextlib.closing(sqlite3.connect(db)) as c:
            c.execute('CREATE TABLE jobs(nonce TEXT,created INTEGER,plan TEXT,state TEXT,result TEXT)')
            c.execute("INSERT INTO jobs VALUES ('original',1,'{}','completed','{}')")
            c.commit()
        db.chmod(0o600);before=db.read_bytes()
        marker=fs/s.p.POLICY[0].lstrip('/')/'allow-low-risk'
        epoch=marker.with_name('delegation-generation')
        marker.write_bytes(b'enabled\n');marker.chmod(0o600)
        epoch.write_bytes(b'1'*64+b'\n');epoch.chmod(0o600)
        states={s.p.SOCKET:'active',s.p.SERVICE:'active',s.lifecycle.TRANSPORT:'active',**{n:'inactive' for n in s.p.OPTIONAL_UNITS}}
        def ctl(op,*units):
            for n in units:states[n]='active' if op=='start' else 'inactive'
        def health():self.assertFalse(marker.exists())
        for a,b,ap,bp in ((old,new,op,np),(new,old,np,op)):
            generation=epoch.read_bytes()
            result=s.lifecycle.update(fs,a,b,ap,bp,control=ctl,active=states.__getitem__,health=health)
            self.assertEqual(result['changed_files'],1)
            s.lifecycle.verify_installed(fs,b)
            self.assertEqual(db.read_bytes(),before)
            self.assertEqual(marker.read_bytes(),b'enabled\n')
            self.assertNotEqual(epoch.read_bytes(),generation)
            self.assertEqual(states[s.lifecycle.TRANSPORT],'active')
    def test_exact_payload_and_distinct_authorities(self):
        self.assertEqual(len(self.files),43);self.assertEqual(self.files['broker/broker.py'],source('distribution/runtime/broker.py'))
        self.assertEqual(self.files['frontend/frontend.py'],source('modern/frontend.py'))
        self.assertNotEqual(s.public(self.sk),s.public(self.gk));self.assertEqual(self.files['broker/deployment-public.pem'],s.public(self.gk))
        self.assertEqual((self.v/'grant-private.pem').stat().st_mode&0o777,0o600)
        self.assertEqual((self.v/'stage-private.pem').stat().st_mode&0o777,0o600)
        self.assertFalse(any('private' in f for f in self.files))
        with self.assertRaisesRegex(ValueError,'STAGE_EXISTS'):s.make_stage(self.v,'base',self.settings,self.sk,self.gk,read=source)
    def test_nonroot_cannot_read_private_authority(self):
        if not shutil.which('setpriv'):self.skipTest('setpriv unavailable')
        r=subprocess.run(['setpriv','--reuid=65534','--regid=65534','--clear-groups','/usr/bin/cat',str(self.v/'grant-private.pem')],capture_output=True,timeout=10)
        self.assertNotEqual(r.returncode,0);self.assertEqual(r.stdout,b'')
    def test_bad_signature_and_payload(self):
        manifest=self.stage/'FRESH_MANIFEST.json';raw=manifest.read_bytes();sig=self.stage/'stage.sig';original=sig.read_bytes()
        sig.write_bytes(Ed25519PrivateKey.generate().sign(s.p.DOMAIN+raw))
        with self.assertRaises(InvalidSignature):s.load_stage(self.v,'base',self.sk,self.gk)
        sig.write_bytes(original);(self.stage/'broker/broker.py').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError,'STAGE_PAYLOAD_DIGEST'):s.load_stage(self.v,'base',self.sk,self.gk)
    def test_even_locally_signed_different_code_not_installable(self):
        files=dict(self.files);files['broker/broker.py']+=b'\n# different\n'
        s.store_stage(self.v,'foreign',files,self.sk)
        with self.assertRaisesRegex(ValueError,'PACKAGE_PAYLOAD_MISMATCH'):s.load_stage(self.v,'foreign',self.sk,self.gk,check_current=True,read=source)
    def test_optional_profile_and_traversal_denied(self):
        bad=dict(self.settings);bad['monitor']={'service':'other.service','timer':'other.timer'}
        with self.assertRaisesRegex(ValueError,'OPTIONAL_PROFILE_DISABLED'):s.payload(bad,s.public(self.gk),source)
        with self.assertRaisesRegex(ValueError,'STAGE_SLOT'):s.stage_path(self.v,'../operator')
    def test_operator_writable_source_and_custody_refused(self):
        q=self.root/'source';q.write_bytes(b'code');q.chmod(0o666)
        with patch.object(s,'ROOT',self.root):
            with self.assertRaisesRegex(ValueError,'PACKAGE_SOURCE_BOUNDARY'):s.package_file('source')
        self.stage.chmod(0o755)
        with self.assertRaisesRegex(ValueError,'CUSTODY_DIRECTORY'):s.load_stage(self.v,'base',self.sk,self.gk)
    def test_grant_rotation_exact_delta_and_old_key_retired(self):
        fs=self.root/'fs'
        for n in ('opt','etc/systemd/system','var/lib','run'):(fs/n).mkdir(parents=True,exist_ok=True)
        s.p.copy_new(fs,self.files,65534,65534,[])
        db=fs/s.p.STATE[0].lstrip('/')/'jobs.sqlite'
        with sqlite3.connect(db) as c:
            c.execute('CREATE TABLE jobs(nonce TEXT,created INTEGER,plan TEXT,state TEXT,result TEXT)');c.execute("INSERT INTO jobs VALUES ('original',1,'{}','completed','{}')")
        db.chmod(0o600);before=s.lifecycle.ledger(fs)
        pending,intent,oldkey,newkey,old,new,op,np=s.pending_rotation(self.v,'base','rotated',self.sk,self.gk,fs)
        bad=dict(new);bad['frontend/frontend.py']+=b'\n'
        with self.assertRaisesRegex(ValueError,'ROTATION_DELTA'):s.validate_rotation(old,bad,op,np)
        states={s.p.SOCKET:'active',s.p.SERVICE:'active',s.lifecycle.TRANSPORT:'inactive',**{n:'inactive' for n in s.p.OPTIONAL_UNITS}}
        def ctl(op,*units):
            for n in units:states[n]='active' if op=='start' else 'inactive'
        self.assertEqual(s.lifecycle.update(fs,old,new,op,np,control=ctl,active=states.__getitem__,health=lambda:None,validator=s.validate_rotation)['changed_files'],2)
        self.assertEqual(s.lifecycle.ledger(fs),before)
        s.write_private(pending/'done',intent['new_manifest'].encode());s.finish_rotation(self.v,pending,intent,newkey,new,fs)
        sk,gk=s.keys(self.v);self.assertEqual(s.public(gk),s.public(newkey));self.assertFalse(pending.exists())
        with self.assertRaisesRegex(ValueError,'GRANT_KEY_PIN'):s.load_stage(self.v,'base',sk,gk)
        s.lifecycle.verify_installed(fs,s.load_stage(self.v,'rotated',sk,gk)[0])
    def rotation_fixture(self):
        fs=self.root/'fs'
        for n in ('opt','etc/systemd/system','var/lib','run'):(fs/n).mkdir(parents=True,exist_ok=True)
        s.p.copy_new(fs,self.files,65534,65534,[])
        return fs,s.pending_rotation(self.v,'base','rotated',self.sk,self.gk,fs)
    def test_abort_rotation_only_old_intact(self):
        fs,(pending,intent,oldkey,newkey,old,new,op,np)=self.rotation_fixture()
        original=(self.v/'grant-private.pem').read_bytes()
        result=s.abort_rotation(self.v,pending,intent,self.gk,oldkey,old,new,fs)
        self.assertEqual(result['state'],'ROTATION_ABORTED_REVOKED');self.assertFalse(pending.exists())
        self.assertEqual((self.v/'grant-private.pem').read_bytes(),original)
        s.lifecycle.verify_installed(fs,old)
        with self.assertRaisesRegex(ValueError,'GRANT_KEY_PIN'):s.load_stage(self.v,'rotated',self.sk,self.gk)
    def test_rotation_interrupted_after_switch_no_replay(self):
        fs,(pending,intent,oldkey,newkey,old,new,op,np)=self.rotation_fixture()
        for n in old:
            if old[n]!=new[n]:s.lifecycle.switch_file(fs,n,old[n],new[n])
        with self.assertRaisesRegex(ValueError,'ROTATION_NOT_ABORTABLE'):s.abort_rotation(self.v,pending,intent,self.gk,oldkey,old,new,fs)
        self.assertFalse((pending/'done').exists())
        def forbidden():raise AssertionError('must not replay switch')
        s.complete_rotation_switch(pending,intent,self.gk,oldkey,old,new,op,np,root=fs,switch=forbidden,health=lambda:None)
        self.assertEqual((pending/'done').read_bytes(),intent['new_manifest'].encode())
        s.finish_rotation(self.v,pending,intent,newkey,new,fs)
        self.assertEqual(s.public(s.keys(self.v)[1]),s.public(newkey));self.assertFalse(pending.exists())
    def test_mixed_rotation_holds_and_preserves_intent(self):
        fs,(pending,intent,oldkey,newkey,old,new,op,np)=self.rotation_fixture()
        n='broker/deployment-public.pem';s.lifecycle.switch_file(fs,n,old[n],new[n])
        for opfn in (lambda:s.abort_rotation(self.v,pending,intent,self.gk,oldkey,old,new,fs),lambda:s.complete_rotation_switch(pending,intent,self.gk,oldkey,old,new,op,np,root=fs,health=lambda:None)):
            with self.assertRaisesRegex(ValueError,'ROTATION_RUNTIME_MIXED_OR_UNVERIFIED'):opfn()
        self.assertTrue(pending.exists());self.assertFalse((pending/'done').exists())
        self.assertEqual(s.public(s.keys(self.v)[1]),s.public(oldkey))
    def test_actual_broker_revocation_rate_and_key_boundary(self):
        # Import actual staged RC2 code with a fake clock and effect adapter.
        code=r'''
import contextlib,sys,time,json
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_pem_private_key
sys.path.insert(0,sys.argv[1]);import broker as b
root=Path(sys.argv[2]);pub=(Path(sys.argv[1])/'deployment-public.pem').read_bytes()
state={'epoch':'a'*64,'time':1000,'delegated':True};effects=[]
def runner(argv,ro):return 0,b''
def effect(argv):effects.append(argv);return 0
x=b.Broker(':memory:','01234567-89ab-cdef-0123-456789abcdef',pub,runner=runner,effect=effect,delegated=lambda:state['delegated'],clock=lambda:state['time'],precheck=lambda _:None,standing_actions=lambda:frozenset(),approval_enabled=lambda:True,epoch=lambda:state['epoch'],guard=contextlib.nullcontext)
def preview(name):return x.handle({'op':'preview','action':name})
def apply(p,grant=None,sig=None):return x.handle({'op':'apply','nonce':p['nonce'],'grant':grant,'signature':sig})
def denied(f,reason):
 try:f();raise AssertionError('unexpected authorization')
 except b.Denied as e:assert str(e)==reason,(str(e),reason)
def wait(p):
 for i in range(300):
  r=x.handle({'op':'status','nonce':p['nonce']})
  if r['state']!='running':return r
  time.sleep(.005)
 raise AssertionError('effect fixture timeout')
p=preview('host_reboot');denied(lambda:apply(p),'SIGNED_GRANT_REQUIRED')
g={'schema':'tmr32-a5-effect-v1','action':'host_reboot','plan_sha256':p['plan_sha256'],'nonce':p['nonce'],'boot_id':p['boot_id'],'issued_at':1000,'expires_at':1300}
stage=load_pem_private_key((root/'stage-private.pem').read_bytes(),None)
denied(lambda:apply(p,g,stage.sign(b.canonical(g)).hex()),'SIGNATURE_INVALID')
# A valid old grant and approval both become unusable after policy generation changes.
grant=load_pem_private_key((root/'grant-private.pem').read_bytes(),None)
b.consent.record(x.db,p['nonce'],p['boot_id'],p['plan_sha256'],1000)
state['epoch']='b'*64
denied(lambda:apply(p,g,grant.sign(b.canonical(g)).hex()),'DELEGATION_REVOKED')
denied(lambda:apply(p),'DELEGATION_REVOKED')
assert effects==[]
p=preview('apt_cache_clean');state['time']=1299;apply(p);assert wait(p)['state']=='completed';assert effects==[b.ACTIONS['apt_cache_clean'].apply]
assert x.db.execute('SELECT dispatched_at FROM dispatch_meta WHERE nonce=?',(p['nonce'],)).fetchone()==(1299,)
state['time']=1901;q=preview('apt_cache_clean');denied(lambda:apply(q),'RATE_LIMIT')
state['time']=2200;q=preview('apt_cache_clean');apply(q);assert wait(q)['state']=='completed'
# No expensive preview adapter invocation if all bounded slots are occupied.
state['time']=2501
for _ in range(16):preview('apt_cache_clean')
x.runner=lambda *a:(_ for _ in ()).throw(AssertionError('preview runner should not execute'))
denied(lambda:preview('ubuntu_upgrade'),'PREVIEW_CAPACITY')
# A policy lock conflict prevents dispatch instead of slipping through.
state['epoch']='c'*64;state['time']=3200
@contextlib.contextmanager
def blocked():raise BlockingIOError('fixture policy lock');yield
x.guard=blocked;p=preview('apt_cache_clean');apply(p);assert wait(p)['state']=='denied_before_dispatch'
assert len(effects)==2
x.guard=contextlib.nullcontext;x.runner=runner
state['time']=3300
p=preview('package_install_ncdu')
g={'schema':'tmr32-a5-effect-v1','action':'package_install_ncdu','plan_sha256':p['plan_sha256'],'nonce':p['nonce'],'boot_id':p['boot_id'],'issued_at':3300,'expires_at':3600}
apply(p,g,grant.sign(b.canonical(g)).hex());assert wait(p)['state']=='completed'
state['time']=3400;x.runner=lambda *a:(0,b'installed\n')
p=preview('package_remove_ncdu');b.consent.record(x.db,p['nonce'],p['boot_id'],p['plan_sha256'],3400);apply(p);assert wait(p)['state']=='completed'
assert effects[-2:]==[b.ACTIONS['package_install_ncdu'].apply,b.ACTIONS['package_remove_ncdu'].apply]
# An interrupted reservation retains its originating boot, even for non-reboot jobs.
y=b.Broker(':memory:',x.boot,pub,runner=runner,effect=effect,delegated=lambda:True,clock=lambda:1000,precheck=lambda _:None,epoch=lambda:'d'*64,guard=contextlib.nullcontext)
q=y.handle({'op':'preview','action':'apt_cache_clean'})
from unittest.mock import patch as fixture_patch
with fixture_patch.object(b.threading.Thread,'start',return_value=None):
 y.handle({'op':'apply','nonce':q['nonce'],'grant':None,'signature':None})
y.reconcile_boot('new-boot-fixture')
receipt=y.handle({'op':'status','nonce':q['nonce']})
assert receipt['state']=='unknown_after_restart' and receipt['result']['boot_before']==x.boot
import gui_client as gui
for raw in [b'{"ok":true,"result":{"x":NaN}}',b'{"ok":true,"result":{"x":1e309}}',b'{"ok":true,"ok":true,"result":{}}']:
 try:gui.decode_response(raw,'diagnostic','vm_health');raise AssertionError('invalid GUI reply accepted')
 except (ValueError,TypeError):pass
# The optional VM health probe uses a hard subprocess deadline, including DNS.
import diagnostic_contract as d,subprocess
from unittest.mock import patch
with patch.object(d,'VM',{'host':'fixture.invalid','port':8123}),patch.object(d.subprocess,'run',side_effect=subprocess.TimeoutExpired(['fixture'],4)) as run:
 result=d.vm_health(runner=lambda _:(0,b''));assert result['ha_http_status'] is None
 assert result['ha_http_reachable'] is False and result['ha_api_reachable'] is None
 assert result['ha_authenticated_health_verified'] is False
 assert run.call_args.kwargs['timeout']==4
print('RC2_BROKER_FIXTURE_PASS')
'''
        r=subprocess.run([sys.executable,'-I','-B','-c',code,str(self.stage/'broker'),str(self.v)],capture_output=True,text=True,timeout=30)
        self.assertEqual(r.returncode,0,r.stdout+r.stderr);self.assertIn('RC2_BROKER_FIXTURE_PASS',r.stdout)

@unittest.skipUnless(os.geteuid()==0,'root-owned isolated fixture required')
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(dir='/root',prefix='tmr32-state-');self.addCleanup(t.cleanup);self.root=Path(t.name)
        self.state=self.root/'state';self.maint=self.root/'maint';self.recipes=self.root/'recipes'
        for q in (self.state,self.maint,self.recipes):q.mkdir(mode=0o700)
        self.db=self.state/'jobs.sqlite';self.nonce='a'*64;self.unknown='b'*64
        with sqlite3.connect(self.db) as c:
            c.execute('CREATE TABLE jobs(nonce TEXT PRIMARY KEY, created INTEGER, plan TEXT, state TEXT, result TEXT)')
            c.execute('CREATE TABLE dispatch_meta(nonce TEXT PRIMARY KEY,generation TEXT,dispatched_at INTEGER)')
            c.execute('CREATE TABLE operator_approvals(nonce TEXT PRIMARY KEY,boot_id TEXT,plan_sha256 TEXT,approved_at INTEGER,expires_at INTEGER)')
            c.execute('CREATE TABLE jobs_archive(nonce TEXT PRIMARY KEY,created INTEGER,plan TEXT,state TEXT,result TEXT,generation TEXT,dispatched_at INTEGER,approval TEXT)')
            c.execute('INSERT INTO jobs VALUES (?,?,?,?,?)',(self.nonce,1,'{"action":"apt_cache_clean"}','failed','{"exit_code":1}'))
            c.execute('INSERT INTO jobs VALUES (?,?,?,?,?)',(self.unknown,1,'{"action":"apt_refresh"}','unknown_after_restart','{}'))
            c.execute('INSERT INTO dispatch_meta VALUES (?,?,?)',(self.nonce,'old-epoch',5))
            c.execute('INSERT INTO operator_approvals VALUES (?,?,?,?,?)',(self.nonce,'boot','digest',1,301))
        self.db.chmod(0o600)
    def rows(self,sql):
        with sqlite3.connect(self.db) as c:return c.execute(sql).fetchall()
    def test_known_failure_review_then_archive_preserves_evidence(self):
        v=policy.acknowledge_known(self.state,self.maint,self.recipes,self.nonce,lambda _:True)
        self.assertFalse(v['success_certified']);self.assertTrue(v['original_failure_preserved'])
        original=self.rows("SELECT result FROM jobs WHERE state='failed_acknowledged'")[0][0]
        self.assertEqual(json.loads(original)['local_acknowledgment']['original_result_json'],'{"exit_code":1}')
        a=policy.archive_receipts(self.state,self.maint,self.recipes,lambda _:True,now=100000)
        self.assertEqual(a['count'],1);self.assertEqual(self.rows('SELECT state FROM jobs'),[('unknown_after_restart',)])
        result,approval=self.rows('SELECT result,approval FROM jobs_archive')[0];self.assertEqual(result,original);self.assertEqual(json.loads(approval)[0],self.nonce)
    def test_unknown_remains_blocked_and_decline_unchanged(self):
        with self.assertRaisesRegex(ValueError,'NOT_KNOWN_FAILURE'):policy.acknowledge_known(self.state,self.maint,self.recipes,self.unknown,lambda _:True)
        with self.assertRaisesRegex(ValueError,'CANCELLED'):policy.acknowledge_known(self.state,self.maint,self.recipes,self.nonce,lambda _:False)
        self.assertEqual(self.rows('SELECT state FROM jobs ORDER BY nonce'),[('failed',),('unknown_after_restart',)])
    def test_unknown_recovery_preserves_receipt_and_requires_stopped_units(self):
        def busy():raise ValueError('RECOVERY_UNITS_NOT_STOPPED')
        call=lambda confirm,quiet:policy.acknowledge_unknown(self.state,self.maint,self.recipes,self.unknown,confirm,quiescent=quiet,boot='fixture-boot')
        with self.assertRaisesRegex(ValueError,'RECOVERY_UNITS_NOT_STOPPED'):call(lambda _:True,busy)
        with self.assertRaisesRegex(ValueError,'CANCELLED'):call(lambda _:False,lambda:None)
        self.assertEqual(self.rows("SELECT state FROM jobs WHERE nonce='"+self.unknown+"'"),[('unknown_after_restart',)])
        result=call(lambda _:True,lambda:None)
        self.assertEqual(result['state'],'unknown_acknowledged');self.assertFalse(result['success_certified'])
        receipt=json.loads(self.rows("SELECT result FROM jobs WHERE nonce='"+self.unknown+"'")[0][0])
        self.assertEqual(receipt['local_acknowledgment']['original_result_json'],'{}')
        self.assertEqual(receipt['local_acknowledgment']['original_state'],'unknown_after_restart')
        self.assertEqual(policy.archive_receipts(self.state,self.maint,self.recipes,lambda _:True,now=100000)['count'],1)
        self.assertEqual(self.rows('SELECT state FROM jobs_archive'),[('unknown_acknowledged',)])
    def test_unknown_recovery_denies_running_and_same_boot(self):
        def call():return policy.acknowledge_unknown(self.state,self.maint,self.recipes,self.unknown,lambda _:True,quiescent=lambda:None,boot='fixture-boot')
        with sqlite3.connect(self.db) as c:c.execute("UPDATE jobs SET state='running' WHERE nonce=?",(self.nonce,))
        with self.assertRaisesRegex(ValueError,'RUNNING_OR_REBOOT_PENDING'):call()
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE jobs SET state='failed' WHERE nonce=?",(self.nonce,))
            c.execute('UPDATE jobs SET result=? WHERE nonce=?',('{"boot_before":"fixture-boot"}',self.unknown))
        with self.assertRaisesRegex(ValueError,'REBOOT_AFTER_INCIDENT_REQUIRED'):call()
    def test_recovery_unit_checks_fail_closed(self):
        good=b'LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0\nJob=0\n'
        with patch.object(policy.subprocess,'run',return_value=subprocess.CompletedProcess([],0,good,b'')):policy.recovery_units_stopped()
        for data in (good.replace(b'inactive',b'active'),good.replace(b'MainPID=0',b'MainPID=42'),good.replace(b'Job=0',b'Job=7')):
            with patch.object(policy.subprocess,'run',return_value=subprocess.CompletedProcess([],0,data,b'')):
                with self.assertRaisesRegex(ValueError,'RECOVERY_UNITS_NOT_STOPPED'):policy.recovery_units_stopped()
    def test_revoke_changes_generation_and_archive_requires_revoked(self):
        policy.configure(self.maint,self.recipes);old=(self.maint/'delegation-generation').read_bytes()
        with self.assertRaisesRegex(ValueError,'REVOKE_FIRST'):policy.archive_receipts(self.state,self.maint,self.recipes,lambda _:True)
        policy.revoke(self.maint,self.recipes);revoked=(self.maint/'delegation-generation').read_bytes()
        policy.configure(self.maint,self.recipes);new=(self.maint/'delegation-generation').read_bytes()
        self.assertEqual(len({old,revoked,new}),3)

    def test_root_grant_issuance_bound_to_generation(self):
        policy.configure(self.maint,self.recipes)
        epoch=(self.maint/'delegation-generation').read_text().strip()
        with sqlite3.connect(self.db) as c:
            c.execute('UPDATE jobs SET state=?,plan=? WHERE nonce=?',('prepared','{"action":"host_reboot","applicable":true}',self.nonce))
            c.execute('UPDATE dispatch_meta SET generation=? WHERE nonce=?',(epoch,self.nonce))
        key=Ed25519PrivateKey.generate()
        result=s.issue_grant(self.state,self.maint,self.recipes,self.nonce,key,'01234567-89ab-cdef-0123-456789abcdef',lambda _:True,clock=lambda:2)
        from operator_approval import canonical
        key.public_key().verify(bytes.fromhex(result['signature']),canonical(result['grant']))
        self.assertEqual(result['grant']['nonce'],self.nonce);self.assertFalse(result['private_key_exported'])
        policy.revoke(self.maint,self.recipes);policy.configure(self.maint,self.recipes)
        with self.assertRaisesRegex(ValueError,'DELEGATION_REVOKED'):s.issue_grant(self.state,self.maint,self.recipes,self.nonce,key,'boot',lambda _:True,clock=lambda:2)

class PackagingTests(unittest.TestCase):
    def test_explicit_allowlist_excludes_historical_root_runners(self):
        for f in s.STATIC.values():self.assertIsNotNone(builder.destination(f),f)
        for f in ('src/broker.py','recovery/broker.py','portable/run_lab.py','portable/prepare_lab.py','portable/check_mint.py','portable/predecessor/frontend.py','portable/predecessor39/frontend.py','modern/apply_modern.py','src/new_unreviewed.py'):
            self.assertIsNone(builder.destination(f),f)

if __name__=='__main__':unittest.main()
