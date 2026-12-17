import contextlib,hashlib,json,os,sqlite3,tempfile,unittest,sys,importlib.util,subprocess
from pathlib import Path
from unittest.mock import patch
import lifecycle as l
import provision as p
from prepare_lab import prepare
from prepare_recovery import prepare as prepare_fix
ROOT=Path(__file__).resolve().parents[1];N='a'*64;BOOT='fixture-boot';RESULT={'boot_before':BOOT,'exit_code':1,'local_log_saved':True,'output_truncated':False,'diagnostic_category':'unclassified'}
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
r=load('recovery_policy_fixture',ROOT/'recovery/local_policy.py')
class Recovery(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(dir='/root');self.addCleanup(self.t.cleanup);self.base=Path(self.t.name)
        self.m=self.base/'maint';self.r=self.base/'recipes';self.s=self.base/'state'
        for q in (self.m,self.r,self.s):q.mkdir(mode=0o700)
        self.db=self.s/'jobs.sqlite';self.log=self.s/('failure-'+N+'.log');self.log.write_bytes(r.EXACT_ERROR+b'\n');self.log.chmod(0o600)
        self.sql('CREATE TABLE jobs(nonce TEXT PRIMARY KEY,created INTEGER,plan TEXT,state TEXT,result TEXT)');self.sql('INSERT INTO jobs VALUES (?,?,?,?,?)',(N,1,json.dumps({'action':'host_reboot','applicable':True}),'failed',json.dumps(RESULT)));self.db.chmod(0o600)
    def sql(self,s,a=()):
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            out=db.execute(s,a).fetchall();db.commit();return out
    def ack(self,boot=BOOT,confirm=lambda _:True):return r.acknowledge(self.s,self.m,self.r,N,boot,confirm)
    def test_exact_failure_preserved_and_unblocked(self):
        before=self.sql('SELECT * FROM jobs')[0];raw=self.log.read_bytes();self.assertEqual(self.ack()['state'],'failed_acknowledged');after=self.sql('SELECT * FROM jobs')[0];self.assertEqual(before[:3],after[:3]);v=json.loads(after[4]);self.assertEqual(v['local_acknowledgment']['original_result_json'],before[4]);self.assertEqual(v['local_acknowledgment']['log_sha256'],hashlib.sha256(raw).hexdigest());self.assertEqual(raw,self.log.read_bytes());self.assertNotIn(after[3],l.BLOCKED);self.assertFalse(r.status(self.m,self.r)['maintenance_enabled'])
        with self.assertRaisesRegex(ValueError,'NOT_SINGLE_KNOWN_FAILURE'):self.ack()
    def test_other_boot_refused(self):
        with self.assertRaisesRegex(ValueError,'UNVERIFIED_FAILURE'):self.ack('other')
    def test_unknown_job_refused(self):
        self.sql("UPDATE jobs SET state='unknown_after_restart'")
        with self.assertRaisesRegex(ValueError,'NOT_SINGLE_KNOWN_FAILURE'):self.ack()
    def test_unrelated_log_refused(self):
        self.log.write_bytes(b'other error')
        with self.assertRaisesRegex(ValueError,'UNRECOGNIZED_FAILURE_LOG'):self.ack()
    def test_enabled_refused(self):
        r.configure(self.m,self.r)
        with self.assertRaisesRegex(ValueError,'REVOKE_FIRST'):self.ack()
    def test_declined_unchanged(self):
        with self.assertRaisesRegex(ValueError,'CANCELLED'):self.ack(confirm=lambda _:False)
        self.assertEqual(self.sql('SELECT state FROM jobs'),[('failed',)])
    def test_other_unresolved_refused(self):
        self.sql('INSERT INTO jobs VALUES (?,?,?,?,?)',('b'*64,2,'{}','running','{}'))
        with self.assertRaisesRegex(ValueError,'NOT_SINGLE_KNOWN_FAILURE'):self.ack()
    def test_truncated_refused(self):
        self.sql('UPDATE jobs SET result=?',(json.dumps(dict(RESULT,output_truncated=True)),))
        with self.assertRaisesRegex(ValueError,'UNVERIFIED_FAILURE'):self.ack()
    def test_log_change_after_confirmation(self):
        def change(_):self.log.write_bytes(b'changed');return True
        with self.assertRaisesRegex(ValueError,'FAILURE_LOG_CHANGED'):self.ack(confirm=change)
        self.assertEqual(self.sql('SELECT state FROM jobs'),[('failed',)])
class SignedFix(unittest.TestCase):
    def test_exact_signed_transition_and_precheck(self):
        with tempfile.TemporaryDirectory() as t:
            lab=Path(t)/'lab';f={'schema':'tmr32-portable-preflight-v1','preflight_ready':True,'operator':{'name':'tester','uid':1401,'gid':1402,'home':'/home/tester'},'optional':{}}
            prepare(lab,f);v=prepare_fix(lab);self.assertEqual(v['runtime_files'],43)
            old,op=p.verify_stage(lab/'final',lab/'lab-public.pem',lab/'final.sig');new,np=p.verify_stage(lab/'recovery-fixed',lab/'lab-public.pem',lab/'recovery-fixed.sig');l.validate_update(old,new,op,np)
            with self.assertRaisesRegex(ValueError,'RECOVERY_TRANSITION_DIGEST'):l.validate_update(new,old,np,op)
            bad=dict(new);bad['broker/broker.py']+=b'\n'
            with self.assertRaisesRegex(ValueError,'RECOVERY_TRANSITION_DIGEST'):l.validate_update(old,bad,op,np)
            # Isolated subprocess: actual patched broker imports the signed stage profile.
            code='''import broker as b,subprocess
from unittest.mock import patch
for raw,rc,expected in [(b's "shutdown:sleep"\\n',0,'REBOOT_INHIBITED'),(b's "handle-power-key:handle-lid-switch"\\n',0,None),(b's ""\\n',0,None),(b'bad',0,'REBOOT_INHIBITOR_CHECK_UNAVAILABLE'),(b'',1,'REBOOT_INHIBITOR_CHECK_UNAVAILABLE')]:
 with patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],rc,raw,b'')):
  try:b.reboot_precheck();assert expected is None
  except b.Denied as e:assert str(e)==expected,(str(e),expected)
assert b.diagnostic_category(b'Call to Reboot failed: Operation denied due to active block inhibitor')=='reboot_inhibited'
# Test the broker boundary and worker, not just parsing. Never dispatch a real reboot.
import time
hit=[]
def check(name):raise b.Denied('REBOOT_INHIBITED')
x=b.Broker(':memory:','boot',b'',delegated=lambda:True,precheck=check,effect=lambda argv:hit.append(argv),approval_enabled=lambda:True)
try:x.handle({'op':'preview','action':'host_reboot'});raise AssertionError('preview allowed')
except b.Denied as e:assert str(e)=='REBOOT_INHIBITED'
assert x.db.execute('SELECT count(*) FROM jobs').fetchone()==(0,)
n='e'*64;x.db.execute('INSERT INTO jobs VALUES (?,?,?,?,?)',(n,int(time.time()),b.canonical({'action':'host_reboot'}).decode(),'running',None))
x.worker(n,'host_reboot',b.ACTIONS['host_reboot'].apply,int(time.time())+60,local_confirmed=True)
assert x.handle({'op':'status','nonce':n})['state']=='denied_before_dispatch' and hit==[]
# Acknowledged receipts do not block new maintenance; unknown ones still do.
x.db.execute("UPDATE jobs SET state='failed_acknowledged' WHERE nonce=?",(n,));x.precheck=lambda _:None
assert x.handle({'op':'preview','action':'apt_cache_clean'})['plan']['action']=='apt_cache_clean'
x.db.execute("UPDATE jobs SET state='unknown_after_restart' WHERE nonce=?",(n,))
try:x.handle({'op':'preview','action':'apt_cache_clean'});raise AssertionError('unknown receipt allowed')
except b.Denied as e:assert str(e)=='BUSY_OR_UNRESOLVED'
'''
            out=subprocess.run([sys.executable,'-B','-c',code],cwd=lab/'recovery-fixed'/'broker',capture_output=True,timeout=20);self.assertEqual(out.returncode,0,out.stderr.decode())
if __name__=='__main__':unittest.main()
