import json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import smart_summary as s

def raw(p):return json.dumps({'smart_status':{'passed':p},'serial_number':'private fixture'}).encode()
class SmartSummary(unittest.TestCase):
    def test_classification(self):
        for code,data,expected in [(0,raw(True),'passed'),(8,raw(False),'failed'),(0,raw(False),'failed'),(16,raw(True),'warning'),(2,raw(True),'unknown'),(4,raw(False),'unknown'),(0,b'{}','unknown'),(0,raw('true'),'unknown'),(None,None,'unknown')]:
            with self.subTest(code=code,expected=expected):self.assertEqual(s.classify(code,data),expected)
    def test_bounded_and_no_identifiers(self):
        names=['sda','sdb','sdc','sdd','sde'];called=[]
        def runner(n):called.append(n);return 0,raw(True)
        r=s.collect(enumerate_disks=lambda:(names,2),runner=runner,available=lambda:True)
        self.assertEqual(called,names[:4]);self.assertEqual(r['passed'],4);self.assertEqual(r['excluded_or_unobserved'],3);self.assertFalse(r['full_device_coverage']);self.assertNotIn('private',json.dumps(r));self.assertNotIn('sda',json.dumps(r))
    def test_missing_tool(self):
        r=s.collect(available=lambda:False,enumerate_disks=lambda:self.fail('unexpected discovery'));self.assertEqual(r['state'],'not_observable');self.assertEqual(r['reason'],'SMARTCTL_NOT_INSTALLED')
    def test_unknown_not_pass(self):
        r=s.collect(enumerate_disks=lambda:(['nvme0n1'],0),runner=lambda n:(2,b'{}'),available=lambda:True)
        self.assertEqual(r['state'],'not_observable');self.assertEqual(r['unknown'],1);self.assertEqual(r['passed'],0)
    def test_unsafe_discovery(self):
        r=s.collect(enumerate_disks=lambda:(['../../etc/passwd'],0),runner=lambda n:self.fail('unexpected invocation'),available=lambda:True)
        self.assertEqual(r['reason'],'DEVICE_ENUMERATION_INVALID')
if __name__=='__main__':unittest.main(verbosity=2)
