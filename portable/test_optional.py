import hashlib,json,os,subprocess,sys,tempfile,unittest,socket,shutil,threading,http.server,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from build_fresh import build
from test_fresh import fixture
import provision as p

class Optional(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.path=Path(t.name)
        self.key=Ed25519PrivateKey.generate();pub=self.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.profile,_=fixture();self.profile['signer_sha256']=hashlib.sha256(pub).hexdigest();self.pub=self.path/'pub';self.pub.write_bytes(pub);self.sig=self.path/'sig';self.stage=self.path/'stage'
        self.profile['vm']={'uuid':'00000000-0000-4000-8000-000000000001','service':'test-ha.service','host':'127.0.0.1','port':8123}
        self.profile['monitor']={'service':'test-monitor.service','timer':'test-monitor.timer'}
        self.profile['chrome']={'bridge':'/home/tester/bridge.py','bridge_sha256':'a'*64,'bridge_size':20,'socket':'/run/user/1401/bridge.sock','original_profile':'/home/tester/.config/chrome','dedicated_profile':'/home/tester/.config/chrome-ha','home_url':'http://127.0.0.1:8123/home','luci_url':'http://127.0.0.1:8123/luci','wayland':'wayland-0'}
        build(self.stage,self.profile,pub)
    def sign(self):self.sig.write_bytes(self.key.sign(p.DOMAIN+(self.stage/'FRESH_MANIFEST.json').read_bytes()))
    def test_signed_optional_profile_and_identity(self):
        self.sign();files,profile=p.verify_stage(self.stage,self.pub,self.sig);self.assertEqual(profile,self.profile)
        self.assertIn(b'User=1401\nGroup=1402\n',files['units/'+p.GUI_SERVICE]);self.assertIn(b'SocketMode=0600',files['units/'+p.GUI_SOCKET]);self.assertIn(b'User=tmr32diag',files['units/'+p.HISTORY_SERVICE])
    def test_resigned_wrong_unit_refused(self):
        n='units/'+p.GUI_SERVICE;path=self.stage/n;path.write_bytes(path.read_bytes().replace(b'User=1401',b'User=0'))
        m=json.loads((self.stage/'FRESH_MANIFEST.json').read_text());m['files'][n]=hashlib.sha256(path.read_bytes()).hexdigest();(self.stage/'FRESH_MANIFEST.json').write_text(json.dumps(m));self.sign()
        with self.assertRaisesRegex(ValueError,'OPTIONAL_UNIT_BINDING'):p.verify_stage(self.stage,self.pub,self.sig)
    def test_actual_agent_dispatch_fixed_contract(self):
        code="""import sys;sys.path.insert(0,sys.argv[1]);import gui_agent as a, migration_actions as m
assert m.available('ha_service_restart') and m.available('chrome_open_dashboard') and m.available('monitor_collect_start')
assert a.dispatch({'op':'diagnostic','action':'vm_health'},vm_health=lambda:{'test':True})=={'test':True}
assert a.dispatch({'op':'preview','action':'chrome_navigate_home'},chrome_preview=lambda n:{'name':n})=={'name':'chrome_navigate_home'}
try:a.dispatch({'op':'apply','action':'shell','expected':{}})
except ValueError:pass
else:raise AssertionError('arbitrary action accepted')
m.g.call=lambda op,name:{'op':op,'name':name};assert m.diagnostic('chrome_readiness')=={'op':'diagnostic','name':'readiness'}
"""
        r=subprocess.run([sys.executable,'-I','-B','-c',code,str(self.stage/'broker')],capture_output=True,timeout=10);self.assertEqual(r.returncode,0,r.stderr)
    @unittest.skipUnless(os.geteuid()==0 and shutil.which('setpriv'),'root fixture required')
    def test_real_root_socket_nonroot_agent_fixed_http(self):
        # Real root-created listener, inherited by a separate unprivileged process.
        # Only socket path/fd activation is a fixture; actual request and HTTP code runs.
        self.path.chmod(0o755)
        seen=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path,self.headers.get('Authorization')));self.send_response(200);self.end_headers()
            def log_message(self,*a):pass
        server_http=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server_http.serve_forever,daemon=True);thread.start()
        self.addCleanup(server_http.server_close);self.addCleanup(server_http.shutdown)
        settings=self.stage/'broker/host-settings.json';profile=json.loads(settings.read_text());profile['vm']['port']=server_http.server_port;settings.write_text(json.dumps(profile))
        path=self.path/'gui.sock';listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);listener.bind(str(path));os.chmod(path,0o600);listener.listen(4)
        self.addCleanup(listener.close)
        code=f"import sys,os;sys.path.insert(0,{str(self.stage/'broker')!r});import gui_agent as a;a.SOCKET={str(path)!r};os.dup2({listener.fileno()},3);os.environ['LISTEN_PID']=str(os.getpid());os.environ['LISTEN_FDS']='1';a.main()"
        server=subprocess.Popen(['setpriv','--reuid=1401','--regid=1402','--clear-groups',sys.executable,'-I','-B','-c',code],pass_fds=(listener.fileno(),),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        def stop():
            if server.poll() is None:server.terminate();server.wait(timeout=5)
            server.stdout.close();server.stderr.close()
        self.addCleanup(stop)
        code=f"import sys,json;sys.path.insert(0,{str(self.stage/'broker')!r});import gui_client as g;g.SOCKET={str(path)!r};print(json.dumps(g.call('diagnostic','vm_health')))"
        result=subprocess.run([sys.executable,'-I','-B','-c',code],capture_output=True,timeout=10);self.assertEqual(result.returncode,0,result.stderr)
        data=json.loads(result.stdout);self.assertEqual(data['ha_http_status'],200);self.assertTrue(data['ha_http_reachable']);self.assertIsNone(data['ha_api_reachable']);self.assertFalse(data['ha_authenticated_health_verified']);self.assertEqual(seen,[('/',None)])
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
            c.settimeout(4);c.connect(str(path));c.sendall(b'{"op":"apply","action":"shell","expected":{}}\n');self.assertEqual(json.loads(c.recv(4096))['ok'],False)
        unauth=subprocess.run(['setpriv','--reuid=1401','--regid=1402','--clear-groups',sys.executable,'-I','-B','-c',f'import socket;s=socket.socket(socket.AF_UNIX);s.connect({str(path)!r})'],capture_output=True,timeout=5);self.assertNotEqual(unauth.returncode,0)
if __name__=='__main__':unittest.main(verbosity=2)
