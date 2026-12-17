import os,pwd,tempfile,unittest
from pathlib import Path
from prepare_lab import prepare
class LabPrepare(unittest.TestCase):
    def test_signed_stages_reconstructed(self):
        with tempfile.TemporaryDirectory() as t:
            lab=Path(t)/'lab';f={'schema':'tmr32-portable-preflight-v1','preflight_ready':True,'operator':{'name':'tester','uid':1401,'gid':1402,'home':'/home/tester'},'optional':{}}
            r=prepare(lab,f);self.assertEqual(r['previous_files'],39);self.assertEqual(r['final_files'],43);self.assertEqual((lab/'lab-private.pem').stat().st_mode&0o777,0o600)
            self.assertFalse(any('private' in p.name for p in (lab/'final').rglob('*')))
            with self.assertRaises(FileExistsError):prepare(lab,f)
if __name__=='__main__':unittest.main(verbosity=2)
