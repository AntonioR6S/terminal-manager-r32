import contextlib,os,sqlite3,tempfile,unittest
from unittest.mock import patch
from types import SimpleNamespace
from pathlib import Path
import provision as p
import lifecycle as l
import retire as r

@unittest.skipUnless(os.geteuid()==0,'root fixture required')
class Retire(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir='/root');self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.files={n:('signed:'+n).encode() for n in p.NAMES};self.uid=self.gid=65534
        for n in ('opt','etc/systemd/system','var/lib','run'):(self.root/n).mkdir(parents=True,exist_ok=True)
        p.copy_new(self.root,self.files,self.uid,self.gid,[])
        self.db=self.root/p.STATE[0].lstrip('/')/'jobs.sqlite'
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            db.execute('CREATE TABLE jobs(nonce TEXT,created INT,plan TEXT,state TEXT,result TEXT)');db.execute('INSERT INTO jobs VALUES (?,?,?,?,?)',('receipt',1,'{}','completed','{}'));db.commit()
        self.db.chmod(0o600);self.digest=l.ledger(self.root)
        self.reg=self.root/p.STATE[1].lstrip('/')/'registry.json';self.reg.write_bytes(b'{"revision":2,"recipes":[]}');self.reg.chmod(0o600);os.chown(self.reg,self.uid,self.gid)
        self.history=self.root/p.STATE[1].lstrip('/')/'performance-history.json';self.history.write_bytes(b'fixture-history');self.history.chmod(0o600);os.chown(self.history,self.uid,self.gid)
        self.secret=self.root/p.POLICY[2].lstrip('/')/'control-plane-api-key';self.secret.write_bytes(b'fixture-only');self.secret.chmod(0o600)
        self.client=self.root/p.DEST['frontend'].lstrip('/')/'tunnel-client';self.client.write_bytes(b'fixture-client');self.client.chmod(0o755)
        for d,n,m in (*l.POLICY_MARKS,(p.POLICY[0],'allow-local-confirmation',0o600)):
            q=self.root/d.lstrip('/')/n;q.write_bytes(b'enabled\n');q.chmod(m)
        self.states={n:'active' for n in r.UNITS};self.enabled={l.TRANSPORT,p.SOCKET,p.GUI_SOCKET,p.HISTORY_TIMER};self.calls=[];self.idle=True
    def ctl(self,op,*names):
        self.calls.append((op,names))
        for n in names:
            if op in ('start','stop'):self.states[n]='active' if op=='start' else 'inactive'
            if op=='disable':self.enabled.discard(n)
            if op=='enable':self.enabled.add(n)
    def options(self):return dict(control=self.ctl,active=self.states.__getitem__,disabled=lambda n:n not in self.enabled,idle=lambda uid:self.idle)
    def remove(self):return r.uninstall(self.root,self.files,self.uid,self.gid,**self.options())
    def health(self):
        self.assertEqual(l.snapshot_markers(self.root),{});self.assertEqual(self.states[p.SOCKET],'active');self.states[p.SERVICE]='active'
    def restore(self,files=None,health=None):return r.reinstall(self.root,files or self.files,self.uid,self.gid,health=health or self.health,**self.options())
    def preserved(self):
        self.assertEqual(l.ledger(self.root),self.digest);self.assertEqual(self.reg.read_bytes(),b'{"revision":2,"recipes":[]}');self.assertEqual(self.history.read_bytes(),b'fixture-history');self.assertEqual(self.secret.read_bytes(),b'fixture-only');self.assertEqual(self.client.read_bytes(),b'fixture-client');self.assertEqual(l.snapshot_markers(self.root),{})
        self.assertFalse((self.root/p.POLICY[0].lstrip('/')/'allow-local-confirmation').exists())
    def test_roundtrip(self):
        self.assertEqual(self.remove()['removed_files'],len(self.files));self.assertEqual(r.inspect(self.root,self.files),[]);self.assertEqual(self.enabled,set());self.preserved()
        self.assertEqual(self.restore()['restored_files'],len(self.files));l.verify_installed(self.root,self.files);self.preserved();self.assertEqual(self.enabled,{p.SOCKET});self.assertFalse(r.marker(self.root).exists());self.assertEqual(self.states[l.TRANSPORT],'inactive')
    def test_resume_partial_removal(self):
        self.remove();n='frontend/frontend.py';l.atomic(l.target(self.root,n),self.files[n],l.mode(n));self.assertEqual(self.restore()['restored_files'],len(self.files)-1);self.preserved()
    def test_wrong_stage(self):
        self.remove();f=dict(self.files);f['frontend/frontend.py']=b'other';before=len(self.calls)
        with self.assertRaisesRegex(ValueError,'RETAINED_STAGE_OR_IDENTITY_MISMATCH'):self.restore(f)
        self.assertEqual(len(self.calls),before);self.preserved()
    def test_busy_refused_before_changes(self):
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            db.execute("UPDATE jobs SET state='running'");db.commit()
        with self.assertRaisesRegex(ValueError,'BUSY_OR_UNRESOLVED'):self.remove()
        self.assertEqual(self.calls,[]);self.assertEqual(len(l.snapshot_markers(self.root)),2);l.verify_installed(self.root,self.files)
    def test_active_client_no_removal(self):
        self.idle=False
        with self.assertRaisesRegex(ValueError,'LOCAL_CLIENTS_ACTIVE'):self.remove()
        l.verify_installed(self.root,self.files);self.assertFalse(r.marker(self.root).exists());self.assertEqual(self.states[p.SERVICE],'active');self.preserved()
    def test_foreign_file_no_removal(self):
        l.target(self.root,'frontend/frontend.py').write_bytes(b'foreign')
        with self.assertRaisesRegex(ValueError,'INSTALLED_DIGEST'):self.remove()
        self.assertEqual(self.calls,[])
    def test_failed_health_retry(self):
        self.remove()
        def fail():raise ValueError('health fixture')
        with self.assertRaisesRegex(ValueError,'health fixture'):self.restore(health=fail)
        self.assertTrue(r.marker(self.root).exists());self.assertEqual(self.enabled,set());self.preserved();self.assertEqual(self.restore()['restored_files'],0);self.preserved()
    def test_reference_conflict(self):
        (self.root/'opt/terminal-manager-r32').mkdir()
        with self.assertRaisesRegex(ValueError,'REFERENCE_INSTALLATION_CONFLICT'):self.remove()
        self.assertEqual(self.calls,[])
class UnitObservation(unittest.TestCase):
    def test_explicit_missing_is_inactive(self):
        with patch.object(r.subprocess,'run',return_value=SimpleNamespace(returncode=1,stdout=b'LoadState=not-found\nActiveState=inactive\n')):
            self.assertTrue(r.is_disabled(p.SOCKET));self.assertEqual(r.retained_active(p.SOCKET),'inactive')
    def test_manager_failure_not_absence(self):
        with patch.object(r.subprocess,'run',return_value=SimpleNamespace(returncode=1,stdout=b'')):
            with self.assertRaisesRegex(ValueError,'UNIT_QUERY_UNAVAILABLE'):r.is_disabled(p.SOCKET)
if __name__=='__main__':unittest.main(verbosity=2)
