"""Real loopback HTTP regression, no Home Assistant instance or host changes."""
import http.server
import importlib.util
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

class PublicProbeTests(unittest.TestCase):
    def test_both_probes_use_public_frontend_without_auth_or_redirect(self):
        seen = []
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get('Authorization'), self.headers.get('User-Agent')))
                self.send_response(self.server.code)
                if self.server.code == 302:
                    self.send_header('Location', '/api/')
                self.end_headers()
            def log_message(self, *args):
                pass
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            profile = {'operator':{'uid':1234,'name':'fixture','home':'/tmp'},'monitor':None,
                       'vm':{'uuid':'00000000-0000-4000-8000-000000000001','service':'fixture.service',
                             'host':'127.0.0.1','port':server.server_port}}
            fake = types.ModuleType('host_profile'); fake.current = lambda:profile
            for path in ('src/diagnostic_contract.py', 'distribution/runtime/diagnostic_contract.py'):
                spec = importlib.util.spec_from_file_location('fixture_diagnostic', ROOT/path)
                m = importlib.util.module_from_spec(spec)
                with patch.dict(sys.modules, {'host_profile':fake}):
                    spec.loader.exec_module(m)
                for status in (200,302,401,500):
                    with self.subTest(path=path,status=status):
                        server.code=status
                        n=len(seen)
                        r=m.vm_health(runner=lambda _:(0,b''))
                        self.assertEqual(seen[n:], [('/',None,'TMR32-Health/1.1')])
                        self.assertEqual(r['ha_http_status'],status)
                        self.assertIs(r['ha_http_reachable'],True)
                        self.assertIsNone(r['ha_api_reachable'])
                        self.assertIs(r['ha_authenticated_health_verified'],False)
                        self.assertIs(r['guest_identity_attested'],False)
                with patch.object(m,'VM',None):
                    r=m.vm_health();self.assertIsNone(r['ha_http_reachable']);self.assertIsNone(r['ha_api_reachable'])
        finally:
            server.shutdown();thread.join(5);server.server_close()

    def test_slow_trickle_hits_overall_deadline(self):
        seen=[];finished=threading.Event()
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                try:
                    self.wfile.write(b'HTTP/1.1 200 OK\r\n');self.wfile.flush()
                    for i in range(20):
                        self.wfile.write(b'X-Slow: '+str(i).encode()+b'\r\n');self.wfile.flush();time.sleep(.4)
                except OSError:pass
                finally:finished.set()
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            fake=types.ModuleType('host_profile');fake.current=lambda:{'operator':{'uid':1234,'name':'fixture','home':'/tmp'},'monitor':None,'vm':{'uuid':'00000000-0000-4000-8000-000000000001','service':'fixture.service','host':'127.0.0.1','port':server.server_port}}
            spec=importlib.util.spec_from_file_location('fixture_slow',ROOT/'distribution/runtime/diagnostic_contract.py');m=importlib.util.module_from_spec(spec)
            with patch.dict(sys.modules,{'host_profile':fake}):spec.loader.exec_module(m)
            start=time.monotonic();result=m.vm_health(runner=lambda _:(0,b''));elapsed=time.monotonic()-start
            self.assertEqual(seen,['/']);self.assertGreaterEqual(elapsed,3.8);self.assertLess(elapsed,5.5)
            self.assertIs(result['ha_http_reachable'],False);self.assertIsNone(result['ha_http_status']);self.assertFalse(result['ha_authenticated_health_verified'])
        finally:
            server.shutdown();thread.join(5);server.server_close();finished.wait(2)

if __name__ == '__main__':
    unittest.main(verbosity=2)
