import contextlib,copy,json,os,sqlite3,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import lifecycle as l
import provision as p

@unittest.skipUnless(os.geteuid()==0,'root fixture required')
class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir='/root');self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        # Same exact file set, synthetic bytes; tests exercise lifecycle not provider behavior.
        self.old={n:('old:'+n).encode() for n in p.NAMES};self.new=dict(self.old);self.new['frontend/frontend.py']=b'new frontend';self.profile={'fixture':True}
        for n in ('opt','etc/systemd/system','var/lib','run'):(self.root/n).mkdir(parents=True,exist_ok=True)
        p.copy_new(self.root,self.old,65534,65534,[])
        self.db=self.root/p.STATE[0].lstrip('/')/'jobs.sqlite'
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            db.execute('CREATE TABLE jobs(nonce TEXT,created INT,plan TEXT,state TEXT,result TEXT)');db.execute('INSERT INTO jobs VALUES (?,?,?,?,?)',('receipt',1,'{}','completed','{}'));db.commit()
        self.db.chmod(0o600)
        self.reg=self.root/p.STATE[1].lstrip('/')/'registry.json';self.reg.write_bytes(b'{"revision":2,"recipes":[]}');self.reg.chmod(0o600)
        self.credential=self.root/p.POLICY[2].lstrip('/')/'control-plane-api-key';self.credential.write_bytes(b'fixture-only');self.credential.chmod(0o600)
        self.binary=self.root/p.DEST['frontend'].lstrip('/')/'tunnel-client';self.binary.write_bytes(b'fixture-client');self.binary.chmod(0o755)
        self.marks={}
        for d,n,m in l.POLICY_MARKS:
            path=self.root/d.lstrip('/')/n;path.write_bytes(b'enabled\n');path.chmod(m);self.marks[path]=(b'enabled\n',m)
        self.states={p.SOCKET:'active',p.SERVICE:'active',l.TRANSPORT:'active',**{n:'inactive' for n in p.OPTIONAL_UNITS}};self.calls=[];self.snapshot=l.ledger(self.root);self.health_calls=0
    def ctl(self,op,*units):
        self.calls.append((op,units))
        for n in units:self.states[n]='active' if op=='start' else 'inactive'
    def health(self):
        self.health_calls+=1;self.assertEqual(l.snapshot_markers(self.root),{})
        self.states[p.SERVICE]='active'
    def run_update(self,old=None,new=None,health=None):
        return l.update(self.root,old or self.old,new or self.new,self.profile,self.profile,control=self.ctl,active=self.states.__getitem__,health=health or self.health)
    def preserved(self):
        self.assertEqual(l.ledger(self.root),self.snapshot);self.assertEqual(self.reg.read_bytes(),b'{"revision":2,"recipes":[]}');self.assertEqual(self.credential.read_bytes(),b'fixture-only');self.assertEqual(self.binary.read_bytes(),b'fixture-client')
    def test_update_then_reverse(self):
        r=self.run_update();self.assertEqual(r['changed_files'],1);l.verify_installed(self.root,self.new);self.assertEqual(l.snapshot_markers(self.root),self.marks);self.preserved()
        self.run_update(self.new,self.old);l.verify_installed(self.root,self.old);self.assertEqual(l.snapshot_markers(self.root),self.marks);self.preserved()
    def test_failed_health_restores_bytes_revoked(self):
        def health():
            self.health()
            if self.health_calls==1:raise ValueError('injected health failure')
        with self.assertRaisesRegex(ValueError,'injected health failure'):self.run_update(health=health)
        l.verify_installed(self.root,self.old);self.preserved();self.assertEqual(l.snapshot_markers(self.root),{});self.assertEqual(self.states[p.SOCKET],'active')
    def test_initial_busy_no_change(self):
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            db.execute("UPDATE jobs SET state='running'");db.commit()
        with self.assertRaisesRegex(ValueError,'BUSY_OR_UNRESOLVED'):self.run_update()
        self.assertEqual(self.calls,[]);self.assertEqual(l.snapshot_markers(self.root),self.marks);l.verify_installed(self.root,self.old)
    def test_busy_after_revoke_does_not_stop_broker(self):
        original=l.ledger;count=0
        def ledger(root):
            nonlocal count
            count+=1
            if count==2:raise ValueError('BUSY_OR_UNRESOLVED')
            return original(root)
        with patch.object(l,'ledger',ledger):
            with self.assertRaisesRegex(ValueError,'BUSY_OR_UNRESOLVED'):self.run_update()
        self.assertFalse(any(p.SERVICE in units and op=='stop' for op,units in self.calls));self.assertEqual(self.states[l.TRANSPORT],'active');self.assertEqual(l.snapshot_markers(self.root),{});l.verify_installed(self.root,self.old)
    def test_foreign_file_rejected(self):
        l.target(self.root,'frontend/frontend.py').write_bytes(b'foreign')
        with self.assertRaisesRegex(ValueError,'INSTALLED_DIGEST'):self.run_update()
        self.assertEqual(self.calls,[]);self.assertEqual(l.snapshot_markers(self.root),self.marks)
    def test_state_contract_change_rejected(self):
        new=dict(self.new);new['frontend/registry.py']=b'new schema'
        with self.assertRaisesRegex(ValueError,'STATE_OR_SERVICE_CONTRACT_CHANGE'):self.run_update(new=new)
        self.assertEqual(self.calls,[])
    def test_active_history_timer_paused_and_restored(self):
        self.states[p.HISTORY_TIMER]='active';self.states[p.HISTORY_SERVICE]='active';self.run_update();self.preserved()
        self.assertIn(('stop',(p.HISTORY_TIMER,)),self.calls);self.assertIn(('stop',(p.HISTORY_SERVICE,)),self.calls);self.assertEqual(self.states[p.HISTORY_TIMER],'active');self.assertEqual(self.states[p.HISTORY_SERVICE],'inactive')
    def test_no_transport_restart_when_previously_inactive(self):
        self.states[l.TRANSPORT]='inactive';self.run_update();self.assertFalse(any(l.TRANSPORT in ns for _,ns in self.calls));self.preserved()

if __name__=='__main__':unittest.main(verbosity=2)
