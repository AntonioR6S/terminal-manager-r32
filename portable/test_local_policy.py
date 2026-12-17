import json,stat,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import local_policy as p
class Policy(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.m=Path(t.name)/'m';self.r=Path(t.name)/'r';self.m.mkdir();self.r.mkdir()
    def test_enable_revoke(self):
        p.configure(self.m,self.r,upgrade=True,local_confirmation=True,recipe_delegation=True);s=p.status(self.m,self.r)
        self.assertTrue(s['maintenance_enabled'] and s['recipe_delegation'] and s['local_confirmation']);self.assertEqual(s['standing_actions'],['ubuntu_upgrade']);self.assertEqual(stat.S_IMODE((self.m/p.MARK).stat().st_mode),0o600);self.assertEqual(stat.S_IMODE((self.r/p.RECIPE_MARK).stat().st_mode),0o644)
        p.revoke(self.m,self.r);self.assertFalse(p.status(self.m,self.r)['maintenance_enabled']);self.assertFalse(list(self.m.iterdir()));self.assertFalse(list(self.r.iterdir()))
    def test_default_no_optional(self):
        p.configure(self.m,self.r);s=p.status(self.m,self.r);self.assertTrue(s['maintenance_enabled']);self.assertFalse(s['standing_actions'] or s['local_confirmation'] or s['recipe_delegation'])
    def test_optional_standing_selection(self):
        p.configure(self.m,self.r,monitor=True,chrome=True);a=p.status(self.m,self.r)['standing_actions'];self.assertEqual(len(a),7);self.assertIn('monitor_collect_start',a);self.assertIn('chrome_open_dashboard',a);self.assertNotIn('ha_service_stop',a)
    def test_failure_leaves_revoked(self):
        p.configure(self.m,self.r,upgrade=True,recipe_delegation=True)
        original=p.atomic
        def fail(path,*args):
            if path.name==p.MARK:raise OSError('fixture')
            return original(path,*args)
        with patch.object(p,'atomic',fail):
            with self.assertRaises(OSError):p.configure(self.m,self.r,upgrade=True,recipe_delegation=True)
        self.assertFalse(list(self.m.iterdir()));self.assertFalse(list(self.r.iterdir()))
if __name__=='__main__':unittest.main(verbosity=2)
