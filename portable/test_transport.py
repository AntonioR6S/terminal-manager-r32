import hashlib,tempfile,unittest,stat,json,subprocess
from pathlib import Path
import transport as t,configure_transport as c
class Transport(unittest.TestCase):
    def setUp(self):
        x=tempfile.TemporaryDirectory();self.addCleanup(x.cleanup);self.p=Path(x.name);self.bin=self.p/'client';self.bin.write_bytes(b'fixture client not executable');self.pin=hashlib.sha256(self.bin.read_bytes()).hexdigest();self.key=self.p/'key';self.key.write_bytes(b'fixture-no-real-credential-123456\n');self.id='tunnel_'+'1'*32
    def data(self):return c.payloads(self.bin,self.pin,self.id,self.key)
    def test_invocation_fixed(self):
        f=self.data();q=t.parse_config(f['transport.json']);args,env=t.invocation(q,f['control-plane-api-key']);self.assertEqual(args[3],self.id);self.assertEqual(args[5],'/opt/tmr32-portable/mcp-frontend');self.assertNotIn(self.key.read_text().strip(),' '.join(args));self.assertEqual(env['CONTROL_PLANE_API_KEY'],self.key.read_text().strip());self.assertNotIn('CONTROL_PLANE_API_KEY',f['transport.json'].decode())
    @unittest.skipUnless(Path('/usr/bin/setpriv').is_file() and Path('/proc/self/status').is_file(), 'Linux setpriv required')
    def test_frontend_launcher_sets_kernel_bit_and_clears_credentials(self):
        probe=self.p/'probe.py'
        probe.write_text("import os, sys\nfrom pathlib import Path\n"
                         "assert 'NoNewPrivs:\\t1' in Path('/proc/self/status').read_text().splitlines()\n"
                         "assert sys.flags.isolated and sys.flags.dont_write_bytecode\n"
                         "assert set(os.environ) == {'PATH', 'LC_ALL'}\n")
        launcher=Path(__file__).with_name('mcp-frontend')
        script=launcher.read_text().replace('/opt/tmr32-portable/frontend.py',str(probe))
        result=subprocess.run(['/bin/sh','-c',script],env={'CONTROL_PLANE_API_KEY':'fixture-secret'},capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr.decode())
        for unit in ('tmr32-portable.service','tmr32-portable-history.service'):
            fields=Path(__file__).with_name(unit).read_text().splitlines()
            self.assertIn('NoNewPrivileges=yes',fields)
            self.assertIn('User=tmr32diag',fields)
    def test_reject_tamper(self):
        self.bin.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'CLIENT_PIN'):self.data()
    def test_invalid_id(self):
        with self.assertRaisesRegex(ValueError,'TUNNEL_ID'):c.payloads(self.bin,self.pin,'tunnel_bad --mcp.command /bin/sh',self.key)
    def test_create_no_overwrite(self):
        b=self.p/'base';b.mkdir();p=self.p/'config';p.mkdir();f=self.data();c.provision(b,p,f);self.assertEqual(stat.S_IMODE((p/'control-plane-api-key').stat().st_mode),0o600);self.assertEqual(stat.S_IMODE((b/'tunnel-client').stat().st_mode),0o755)
        with self.assertRaisesRegex(ValueError,'EXISTING_TRANSPORT'):c.provision(b,p,f)
        self.assertEqual((p/'control-plane-api-key').read_bytes(),self.key.read_bytes())
if __name__=='__main__':unittest.main(verbosity=2)
