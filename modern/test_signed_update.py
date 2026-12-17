#!/usr/bin/python3
"""Local signed-stage and real-file update/rollback fixture; systemd mocked."""
import tempfile,unittest,os,sqlite3,contextlib
from pathlib import Path
from stage_modern import p,l,prepare,pair,validate,TARGET
from prepare_lab import prepare as base_prepare
from prepare_recovery import prepare as recovery_prepare

@unittest.skipUnless(os.geteuid()==0,'root fixture required')
class SignedUpdate(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir='/root');self.addCleanup(tmp.cleanup);self.base=Path(tmp.name);self.lab=self.base/'lab';self.root=self.base/'fs'
        self.profile={'schema':'tmr32-portable-preflight-v1','preflight_ready':True,'operator':{'name':'tester','uid':1401,'gid':1402,'home':'/home/tester'},'optional':{}}
        base_prepare(self.lab,self.profile);recovery_prepare(self.lab);prepare(self.lab)
        self.old,self.new,self.op,self.np=pair(self.lab)
        for n in ('opt','etc/systemd/system','var/lib','run'):(self.root/n).mkdir(parents=True,exist_ok=True)
        p.copy_new(self.root,self.old,65534,65534,[])
        self.db=self.root/p.STATE[0].lstrip('/')/'jobs.sqlite'
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            db.execute('CREATE TABLE jobs(nonce TEXT,created INT,plan TEXT,state TEXT,result TEXT)');db.execute('INSERT INTO jobs VALUES (?,?,?,?,?)',('receipt',1,'{}','completed','{}'));db.commit()
        self.db.chmod(0o600);self.before=l.ledger(self.root)
        self.states={p.SOCKET:'active',p.SERVICE:'active',l.TRANSPORT:'inactive',**{n:'inactive' for n in p.OPTIONAL_UNITS}}
    def ctl(self,op,*units):
        for n in units:self.states[n]='active' if op=='start' else 'inactive'
    def update(self,reverse=False,health=lambda:None):
        a,b,ap,bp=(self.new,self.old,self.np,self.op) if reverse else (self.old,self.new,self.op,self.np)
        return l.update(self.root,a,b,ap,bp,control=self.ctl,active=self.states.__getitem__,health=health)
    def test_signed_roundtrip(self):
        self.assertEqual(self.update()['changed_files'],1);l.verify_installed(self.root,self.new);self.assertEqual(l.ledger(self.root),self.before)
        self.assertEqual(self.update(True)['changed_files'],1);l.verify_installed(self.root,self.old);self.assertEqual(l.ledger(self.root),self.before)
    def test_health_failure_restores_old(self):
        def health():
            if l.checked(l.target(self.root,TARGET),l.mode(TARGET))==self.new[TARGET]:raise ValueError('injected health failure')
        with self.assertRaisesRegex(ValueError,'injected health failure'):self.update(health=health)
        l.verify_installed(self.root,self.old);self.assertEqual(l.ledger(self.root),self.before);self.assertEqual(l.snapshot_markers(self.root),{})
    def test_tamper(self):
        q=self.lab/'mcp-dual'/TARGET;q.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'PAYLOAD_DIGEST'):pair(self.lab)
    def test_unreviewed_delta(self):
        new=dict(self.new);new['frontend/registry.py']=b'changed'
        with self.assertRaisesRegex(ValueError,'EXACT_FRONTEND_DELTA'):validate(self.old,new,self.op,self.np)
    def test_stage_overwrite(self):
        with self.assertRaisesRegex(ValueError,'OUTPUT_EXISTS'):prepare(self.lab)
if __name__=='__main__':unittest.main(verbosity=2)
