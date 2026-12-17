import sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).with_name('providers')))
import services_safe as s

class ServiceDiagnostics(unittest.TestCase):
    def test_all_failed_unit_types(self):
        output='example.service loaded failed failed example\nexample.socket loaded failed failed test\nexample.path loaded failed failed test\n'
        with patch.object(s,'_run',return_value=output):self.assertEqual(s.failed_count(),3)
    def test_missing_systemd_explicitly_unknown(self):
        with patch.object(s,'_run',return_value=None):
            self.assertIsNone(s.failed_count());self.assertEqual(s.unit_status('maintenance_socket')['active_state'],'unknown')
    def test_invalid_output_unknown(self):
        with patch.object(s,'_run',return_value='example.socket loaded active listening example\n'):self.assertIsNone(s.failed_count())
    def test_no_arbitrary_unit(self):
        with self.assertRaises(ValueError):s.unit_status('custom.service')
if __name__=='__main__':unittest.main(verbosity=2)
