import contextlib, importlib.util, json, os, sys, tempfile, unittest
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'providers'));sys.path.insert(0,str(root/'recipe'))
import performance_diagnostics as h
from registry import Registry

class History(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.path=Path(t.name);self.path.chmod(0o700)
        self.reg=Registry(self.path,self.path/'marker');self.now=1700000000;self.calls=0
    def collect(self):
        self.calls+=1
        return {'cpu_total_percent':12.5,'ram_total_gib':16.0,'ram_available_gib':6.0,'swap_used_gib':1.0,'private_fixture':'must not be recorded'}
    def sample(self):return h.sample(self.reg,clock=lambda:self.now,collector=self.collect)
    def history(self,hours=168):return h.history(self.reg,hours,clock=lambda:self.now)
    def test_empty_unknown_and_no_write(self):
        self.assertEqual(self.history()['state'],'not_observed');self.assertFalse((self.path/'performance-history.json').exists())
    def test_samples_reuse_aggregate_and_privacy(self):
        self.assertTrue(self.sample()['stored']);self.now+=899;self.assertFalse(self.sample()['stored']);self.now+=1;self.assertTrue(self.sample()['stored']);self.assertEqual(self.calls,2)
        out=self.history();self.assertEqual(out['sample_count'],2);self.assertEqual(out['metrics']['cpu_total_percent']['mean'],12.5);self.assertNotIn('private_fixture',(self.path/'performance-history.json').read_text())
    def test_age_pruning_and_clock_regression(self):
        self.sample();self.now-=1;self.assertEqual(self.sample()['state'],'clock_regressed');self.now+=h.MAX_AGE+2;self.assertTrue(self.sample()['stored']);self.assertEqual(self.history()['sample_count'],1)
    def test_schema_and_symlink_refusal(self):
        p=self.path/'performance-history.json';other=self.path/'other';other.write_bytes(b'fixture');p.symlink_to(other)
        with self.assertRaises(OSError):self.sample()
        p.unlink();p.write_bytes(b'{"schema":"tmr32-history-v1","samples":[{}]}');p.chmod(0o600)
        with self.assertRaises(ValueError):self.history()
    def test_strict_hours(self):
        for v in (0,169,True,'24'):
            with self.assertRaises(ValueError):self.history(v)
    def test_retention_bound(self):
        r=self.collect();rows=[h.row(r,self.now-i*h.MIN_INTERVAL) for i in reversed(range(h.MAX_SAMPLES))];h.save(self.path/'performance-history.json',rows)
        self.now+=h.MIN_INTERVAL;self.sample();self.assertEqual(len(h.load(self.path/'performance-history.json')),h.MAX_SAMPLES)
if __name__=='__main__':unittest.main(verbosity=2)
