import hashlib,json,os,stat,tempfile,unittest,contextlib,io
from types import SimpleNamespace
from unittest.mock import patch
import provision as prov
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from build_fresh import build
from provision import DOMAIN,verify_stage,copy_new,rollback_created,existing,DIRS,DEST,NAMES,STATE,POLICY
from test_fresh import fixture

class Provision(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.p=Path(self.t.name)
        private=Ed25519PrivateKey.generate();self.pub=private.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        profile,_=fixture();profile['signer_sha256']=hashlib.sha256(self.pub).hexdigest();self.stage=self.p/'stage';build(self.stage,profile,self.pub)
        self.key=self.p/'trusted.pem';self.key.write_bytes(self.pub);self.sig=self.p/'signature';self.sig.write_bytes(private.sign(DOMAIN+(self.stage/'FRESH_MANIFEST.json').read_bytes()))
        self.root=self.p/'fixture';self.root.mkdir()
        for p in ('opt','etc/systemd/system','var/lib','run'):(self.root/p).mkdir(parents=True,exist_ok=True)
    def verified(self):return verify_stage(self.stage,self.key,self.sig)
    def test_signed_manifest(self):
        f,p=self.verified();self.assertEqual(set(f),NAMES);self.assertEqual(p['operator']['uid'],1401)
    def test_payload_tamper(self):
        (self.stage/'frontend/frontend.py').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError,'PAYLOAD_DIGEST'):self.verified()
    def test_signature_tamper(self):
        raw=self.sig.read_bytes();self.sig.write_bytes(bytes([raw[0]^1])+raw[1:])
        with self.assertRaisesRegex(ValueError,'RELEASE_SIGNATURE_INVALID'):self.verified()
    def test_wrong_trust_key(self):
        _,key=fixture();self.key.write_bytes(key)
        with self.assertRaisesRegex(ValueError,'RELEASE_SIGNATURE_INVALID'):self.verified()
    def test_conflict(self):
        f,_=self.verified();p=self.root/'opt/terminal-manager-r32';p.mkdir();(p/'preserve').write_text('old')
        created=[]
        with self.assertRaisesRegex(ValueError,'EXISTING_INSTALLATION'):copy_new(self.root,f,65534,65534,created,check_parent=lambda p:None)
        self.assertEqual(created,[]);self.assertEqual((p/'preserve').read_text(),'old')
    def test_health_launches_under_no_new_privileges(self):
        capabilities={'root_shell':False,'actions':{str(i):{'apply':False} for i in range(21)}}
        reply={'result':{'content':[{'text':json.dumps(capabilities)}],'isError':False}}
        with patch.object(prov.subprocess,'run',return_value=SimpleNamespace(stdout=json.dumps(reply))) as run:
            prov.health()
        self.assertEqual(run.call_args.args[0],['/usr/sbin/runuser','-u','tmr32diag','--',
            '/usr/bin/setpriv','--no-new-privs','/usr/bin/python3','-I','-B','/opt/tmr32-portable/frontend.py'])
        self.assertEqual(run.call_args.kwargs['env'],prov.ENV)
        self.assertTrue(run.call_args.kwargs['check'])
    @unittest.skipUnless(os.geteuid()==0,'root needed for ownership fixture')
    def test_create_and_rollback(self):
        f,_=self.verified();created=[];copy_new(self.root,f,65534,65534,created,check_parent=lambda p:None)
        self.assertEqual(len(created),len(NAMES)+len(DIRS))
        for n,b in f.items():
            g,name=n.split('/');p=self.root/DEST[g].lstrip('/')/name;self.assertEqual(p.read_bytes(),b);self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o755 if n=='frontend/mcp-frontend' else 0o644)
        registry=self.root/STATE[1].lstrip('/');self.assertEqual(registry.stat().st_uid,65534);self.assertEqual(stat.S_IMODE(registry.stat().st_mode),0o700)
        self.assertFalse(any((self.root/p.lstrip('/')/'enabled').exists() for p in POLICY));self.assertFalse((self.root/POLICY[0].lstrip('/')/'allow-low-risk').exists())
        self.assertEqual(rollback_created(created),[]);self.assertEqual(existing(self.root),[])
    @unittest.skipUnless(os.geteuid()==0,'root needed for ownership fixture')
    def test_rollback_keeps_runtime_state(self):
        f,_=self.verified();created=[];copy_new(self.root,f,65534,65534,created,check_parent=lambda p:None)
        db=self.root/STATE[0].lstrip('/')/'jobs.sqlite';db.write_bytes(b'fixture receipt')
        residual=rollback_created(created);self.assertIn(str(db.parent),residual);self.assertEqual(db.read_bytes(),b'fixture receipt')
    @unittest.skipUnless(os.geteuid()==0,'root needed for ownership fixture')
    def test_partial_write_rollback(self):
        f,_=self.verified();created=[]
        def guard(p):
            if p.name=='frontend.py':raise ValueError('injected failure')
        with self.assertRaisesRegex(ValueError,'injected failure'):copy_new(self.root,f,65534,65534,created,check_parent=guard)
        self.assertEqual(rollback_created(created),[]);self.assertEqual(existing(self.root),[])
    @unittest.skipUnless(os.geteuid()==0,'root fixture needed')
    def test_complete_order_and_recovery(self):
        files,profile=self.verified();calls=[];root=self.root
        def run(argv,timeout=30):calls.append(tuple(argv))
        def copy(_root,files,uid,gid,created):copy_new(root,files,uid,gid,created,check_parent=lambda p:None)
        def bad_health():raise ValueError('fixture health failure')
        with patch.object(prov,'live_preflight'),patch.object(prov,'run',run),patch.object(prov,'copy_new',copy),patch.object(prov,'health',bad_health),patch.object(prov.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=65534,pw_gid=65534)),patch.object(prov.grp,'getgrnam',return_value=SimpleNamespace(gr_gid=65534)),patch.object(prov.sys.stdin,'isatty',return_value=True),patch.object(prov.sys.stdout,'isatty',return_value=True),patch('builtins.input',return_value='INSTALLA PORTABLE'),contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError,'fixture health failure'):prov.install(files,profile)
        self.assertEqual(existing(root),[])
        self.assertEqual([x[1] for x in calls],['--system','daemon-reload','enable','stop','disable','daemon-reload','tmr32diag'])
    @unittest.skipUnless(os.geteuid()==0,'root fixture needed')
    def test_failed_service_stop_preserves_code(self):
        files,profile=self.verified();calls=[];root=self.root
        def run(argv,timeout=30):
            calls.append(tuple(argv))
            if argv[1]=='stop':raise OSError('fixture stop failure')
        def copy(_root,files,uid,gid,created):copy_new(root,files,uid,gid,created,check_parent=lambda p:None)
        with patch.object(prov,'live_preflight'),patch.object(prov,'run',run),patch.object(prov,'copy_new',copy),patch.object(prov,'health',side_effect=ValueError('fixture health failure')),patch.object(prov.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=65534,pw_gid=65534)),patch.object(prov.grp,'getgrnam',return_value=SimpleNamespace(gr_gid=65534)),patch.object(prov.sys.stdin,'isatty',return_value=True),patch.object(prov.sys.stdout,'isatty',return_value=True),patch('builtins.input',return_value='INSTALLA PORTABLE'),contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OSError,'fixture stop failure'):prov.install(files,profile)
        self.assertTrue((root/'opt/tmr32-portable/frontend.py').exists())
        self.assertEqual([x[1] for x in calls],['--system','daemon-reload','enable','stop'])
if __name__=='__main__':unittest.main(verbosity=2)
