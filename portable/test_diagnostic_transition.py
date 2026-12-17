import contextlib,hashlib,json,os,sqlite3,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import lifecycle as l
import provision as p
from build_fresh import build
from test_fresh import fixture

@unittest.skipUnless(os.geteuid()==0,'root fixture required')
class DiagnosticTransition(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir='/root');self.addCleanup(self.tmp.cleanup);self.base=Path(self.tmp.name)
        key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.profile,_=fixture();self.profile['signer_sha256']=hashlib.sha256(pub).hexdigest();self.key=self.base/'pub';self.key.write_bytes(pub)
        self.newstage=self.base/'new';build(self.newstage,self.profile,pub)
        # Reconstruct the exact pre-integration 39-file stage from preserved source.
        self.finalstage=self.base/'final';build(self.finalstage,self.profile,pub)
        previous=Path(__file__).with_name('predecessor39')
        for n in l.INTEGRATION_DELTA:(self.newstage/n).write_bytes((previous/Path(n).name).read_bytes())
        for n in p.NAMES-p.PREVIOUS_NAMES:(self.newstage/n).unlink()
        m=json.loads((self.newstage/'FRESH_MANIFEST.json').read_text());m['files']={n:hashlib.sha256((self.newstage/n).read_bytes()).hexdigest() for n in p.PREVIOUS_NAMES};(self.newstage/'FRESH_MANIFEST.json').write_text(json.dumps(m,sort_keys=True))
        self.oldstage=self.base/'old';build(self.oldstage,self.profile,pub)
        for n in l.INTEGRATION_DELTA:(self.oldstage/n).write_bytes((previous/Path(n).name).read_bytes())
        pred=Path(__file__).with_name('predecessor')
        for n in ('broker/migration_actions.py','broker/mcp_adapter.py','frontend/mcp_adapter.py','frontend/frontend.py'):(self.oldstage/n).write_bytes((pred/Path(n).name).read_bytes())
        for n in p.NAMES-p.PREDECESSOR_NAMES:(self.oldstage/n).unlink()
        m=json.loads((self.oldstage/'FRESH_MANIFEST.json').read_text());m['files']={n:hashlib.sha256((self.oldstage/n).read_bytes()).hexdigest() for n in p.PREDECESSOR_NAMES};(self.oldstage/'FRESH_MANIFEST.json').write_text(json.dumps(m,sort_keys=True))
        self.sigs=[]
        for d in (self.oldstage,self.newstage,self.finalstage):
            sig=self.base/(d.name+'.sig');sig.write_bytes(key.sign(p.DOMAIN+(d/'FRESH_MANIFEST.json').read_bytes()));self.sigs.append(sig)
        self.old,_=p.verify_stage(self.oldstage,self.key,self.sigs[0],allow_predecessor=True);self.new,_=p.verify_stage(self.newstage,self.key,self.sigs[1],allow_predecessor=True);self.final,_=p.verify_stage(self.finalstage,self.key,self.sigs[2])
        self.root=self.base/'root';self.root.mkdir()
        for n in ('opt','etc/systemd/system','var/lib','run'):(self.root/n).mkdir(parents=True,exist_ok=True)
        p.copy_new(self.root,self.final,65534,65534,[])
        for n in p.NAMES-p.PREDECESSOR_NAMES:l.target(self.root,n).unlink()
        for n in p.PREDECESSOR_NAMES:
            if self.old[n]!=self.final[n]:l.atomic(l.target(self.root,n),self.old[n],l.mode(n))
        self.db=self.root/p.STATE[0].lstrip('/')/'jobs.sqlite'
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            db.execute('CREATE TABLE jobs(nonce TEXT,created INT,plan TEXT,state TEXT,result TEXT)');db.execute('INSERT INTO jobs VALUES (?,?,?,?,?)',('receipt',1,'{}','completed','{}'));db.commit()
        self.db.chmod(0o600);self.before=l.ledger(self.root)
        self.states={p.SOCKET:'active',p.SERVICE:'active',l.TRANSPORT:'inactive',**{n:'inactive' for n in p.OPTIONAL_UNITS}};self.calls=[]
    def ctl(self,op,*names):
        self.calls.append((op,names))
        for n in names:self.states[n]='active' if op=='start' else 'inactive'
    def health(self):self.states[p.SERVICE]='active'
    def switch(self,old,new,health=None):return l.update(self.root,old,new,self.profile,self.profile,control=self.ctl,active=self.states.__getitem__,health=health or self.health,disabled=lambda n:True)
    def test_signed_upgrade_reverse(self):
        self.assertEqual(self.switch(self.old,self.new)['changed_files'],6);l.verify_installed(self.root,self.new);self.assertEqual(l.ledger(self.root),self.before)
        self.assertEqual(self.switch(self.new,self.old)['changed_files'],6);l.verify_installed(self.root,self.old);self.assertEqual(l.ledger(self.root),self.before)
    def test_failed_upgrade_restores_previous(self):
        calls=0
        def fail_once():
            nonlocal calls;calls+=1
            if calls==1:raise ValueError('health fixture')
            self.health()
        with self.assertRaisesRegex(ValueError,'health fixture'):self.switch(self.old,self.new,fail_once)
        l.verify_installed(self.root,self.old);self.assertEqual(l.ledger(self.root),self.before)
    def test_unreviewed_broker_changes(self):
        f=dict(self.new);f['broker/migration_actions.py']+=b'\n# changed'
        with self.assertRaisesRegex(ValueError,'DIAGNOSTIC_TRANSITION_DIGEST'):self.switch(self.old,f)
        self.assertEqual(self.calls,[])
    def test_final_upgrade_reverse_and_history_preserved(self):
        self.switch(self.old,self.new)
        hist=self.root/p.STATE[1].lstrip('/')/'performance-history.json';hist.write_bytes(b'fixture-history')
        self.assertEqual(self.switch(self.new,self.final)['changed_files'],11);l.verify_installed(self.root,self.final)
        self.assertEqual(self.switch(self.final,self.new)['changed_files'],11);l.verify_installed(self.root,self.new)
        self.assertEqual(hist.read_bytes(),b'fixture-history');self.assertEqual(l.ledger(self.root),self.before)
    def test_reverse_refuses_active_optional_timer(self):
        self.switch(self.old,self.new);self.switch(self.new,self.final);self.states[p.HISTORY_TIMER]='active'
        with self.assertRaisesRegex(ValueError,'DISABLE_OPTIONAL_UNITS_BEFORE_DOWNGRADE'):self.switch(self.final,self.new)
        l.verify_installed(self.root,self.final)
    def test_final_upgrade_failure_rolls_back(self):
        self.switch(self.old,self.new);calls=0
        def fail_once():
            nonlocal calls;calls+=1
            if calls==1:raise ValueError('fixture health failure')
            self.health()
        with self.assertRaisesRegex(ValueError,'fixture health failure'):self.switch(self.new,self.final,fail_once)
        l.verify_installed(self.root,self.new);self.assertEqual(l.ledger(self.root),self.before)
    def test_fresh_install_rejects_old_manifest(self):
        with self.assertRaisesRegex(ValueError,'MANIFEST_SCOPE'):p.verify_stage(self.oldstage,self.key,self.sigs[0])
if __name__=='__main__':unittest.main(verbosity=2)
