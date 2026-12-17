import hashlib,json,os,shutil,socket,subprocess,sys,tempfile,threading,time,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from build_fresh import build,manifest

def fixture(uid=1401,gid=1402):
    key=Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    p={'schema':'tmr32-local-profile-v1','operator':{'name':'tester','uid':uid,'gid':gid,'home':'/home/tester'},'vm':None,'monitor':None,'chrome':None,'signer_sha256':hashlib.sha256(key).hexdigest(),'apt_policy_sha256':None}
    return p,key
class Fresh(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(prefix='tmr32-fresh-fixture-');self.addCleanup(self.t.cleanup);self.p=Path(self.t.name);self.p.chmod(0o755)
        self.profile,self.key=fixture();self.stage=self.p/'stage';self.meta=build(self.stage,self.profile,self.key)
    def test_exact_manifest(self):
        m=manifest(self.stage);m.pop('FRESH_MANIFEST.json');self.assertEqual(m,self.meta['files']);self.assertFalse(self.meta['deployable']);self.assertEqual(len(m),43)
    def test_no_overwrite(self):
        with self.assertRaisesRegex(ValueError,'OUTPUT_EXISTS'):build(self.stage,self.profile,self.key)
    def test_wrong_key(self):
        _,key=fixture()
        with self.assertRaisesRegex(ValueError,'KEY_PIN'):build(self.p/'wrong',self.profile,key)
    def test_other_identity(self):
        p,k=fixture(2601,2602);build(self.p/'other',p,k);self.assertEqual(json.loads((self.p/'other/broker/host-settings.json').read_text())['operator']['uid'],2601)
    def test_optional_profile(self):
        p=dict(self.profile);p['monitor']={'service':'new.service','timer':'new.timer'}
        out=self.p/'optional';build(out,p,self.key)
        self.assertIn('User=1401\n',(out/'units/tmr32-a6-gui.service').read_text());self.assertEqual(json.loads((out/'broker/host-settings.json').read_text())['monitor'],p['monitor'])
    def test_reject_apt_policy(self):
        p=dict(self.profile);p['apt_policy_sha256']='a'*64
        with self.assertRaisesRegex(ValueError,'APT_POLICY_NOT_IMPLEMENTED'):build(self.p/'wrong',p,self.key)
    def test_profile_import(self):
        p=subprocess.run([sys.executable,'-I','-B','-c',f'import sys;sys.path.insert(0,{str(self.stage/"broker")!r});import broker, migration_actions;assert not migration_actions.available("monitor_collect_start");assert migration_actions.available("ubuntu_upgrade")'],capture_output=True,timeout=10);self.assertEqual(p.returncode,0,p.stderr)
    @unittest.skipUnless(os.geteuid()==0 and shutil.which('setpriv'),'root fixture needed for real peer test')
    def test_stdio_unprivileged_and_socket(self):
        # Real UNIX socket, peer credentials, and unprivileged stdio process.
        # Broker instance runs with fixture callbacks; no real effects.
        bro=self.stage/'broker';front=self.stage/'frontend';state=self.p/'registry';state.mkdir(mode=0o700);os.chown(state,65534,65534)
        mark=self.p/'recipe-enabled';mark.write_bytes(b'enabled\n');mark.chmod(0o644)
        sock=self.p/'broker.sock'; db=self.p/'jobs.sqlite'; enabled=self.p/'enabled';enabled.write_text('yes')
        server_code='''import sys,socket,os,time
from pathlib import Path
sys.path.insert(0,sys.argv[1]);import broker as b
sock,db,enabled=sys.argv[2:];srv=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);srv.bind(sock);os.chown(sock,0,65534);os.chmod(sock,0o660);srv.listen(8)
def runner(argv,ro):
 assert ro
 if argv==b.ACTIONS['ubuntu_upgrade'].preview:return 0,b'Inst example [1] (2 Ubuntu:stable)\\nConf example (2 Ubuntu:stable)\\n'
 raise AssertionError('unexpected preview')
def effect(argv):
 assert argv in (b.ACTIONS['apt_refresh'].apply,b.ACTIONS['ubuntu_upgrade'].apply);return 0
obj=b.Broker(db,'01234567-89ab-cdef-0123-456789abcdef',b'fixture',runner=runner,effect=effect,delegated=lambda:Path(enabled).exists(),standing_actions=lambda:frozenset({'ubuntu_upgrade'}),precheck=lambda _:None,approval_enabled=lambda:True)
print('READY',flush=True)
while True:
 c,_=srv.accept()
 with c:
  try:b.authorize_peer(c,65534);res=obj.handle(b.read_request(c))
  except b.Denied as e:res={'state':'denied','reason':str(e)}
  c.sendall(b.canonical(res)+b'\\n')
'''
        server=subprocess.Popen([sys.executable,'-I','-B','-c',server_code,str(bro),str(sock),str(db),str(enabled)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.addCleanup(self.stop,server);self.assertEqual(server.stdout.readline().strip(),'READY')
        code=f'import sys;from pathlib import Path;sys.path.insert(0,{str(front)!r});import frontend as f;f.maintenance.SOCKET={str(sock)!r};f.serve(f.registry.Registry(Path({str(state)!r}),Path({str(mark)!r})))'
        client=subprocess.Popen(['setpriv','--reuid=65534','--regid=65534','--clear-groups',sys.executable,'-I','-B','-c',code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1);self.addCleanup(self.stop,client)
        count=0
        def req(method,params=None):
            nonlocal count;count+=1
            client.stdin.write(json.dumps({'jsonrpc':'2.0','id':count,'method':method,'params':params or {}})+'\n');client.stdin.flush()
            while True:
                raw=client.stdout.readline();self.assertTrue(raw,'frontend EOF');r=json.loads(raw)
                if r.get('id')==count:return r
        def call(name,args=None):
            r=req('tools/call',{'name':name,'arguments':args or {}});return json.loads(r['result']['content'][0]['text'])
        self.assertEqual(req('initialize',{'protocolVersion':'2025-06-18'})['result']['serverInfo']['name'],'tmr32-portable')
        tools=req('tools/list')['result']['tools'];self.assertEqual(len(tools),23);self.assertEqual(len({t['name'] for t in tools}),23)
        domains=next(t for t in tools if t['name']=='maintenance_diagnostics')['inputSchema']['properties']['domain']['enum'];self.assertIn('smart_summary',domains);self.assertIn('journal_summary',domains);self.assertIn('chrome_readiness',domains)
        self.assertGreater(call('system_resources')['memory_total_mib'],0)
        self.assertEqual(len(call('host_counters')),8)
        self.assertIn('failed_units_count',call('diagnostic_services'))
        errors=call('system_errors');self.assertFalse(errors['complete_coverage']);self.assertIn(errors['state'],('not_observable','sample_observed'))
        self.assertEqual(call('portable_status')['fixed_tools'],23)
        self.assertEqual(call('performance_history',{'hours':24})['state'],'not_observed')
        self.assertEqual(call('performance_sample')['state'],'sample_stored')
        self.assertEqual(call('performance_sample')['state'],'recent_sample_reused')
        self.assertEqual(call('performance_history',{'hours':24})['sample_count'],1)
        self.assertEqual(call('maintenance_diagnostics',{'domain':'chrome_readiness'})['available'],False)
        caps=call('maintenance_capabilities')['actions'];self.assertEqual(caps['ubuntu_upgrade']['authorization'],'local_delegation');self.assertFalse(caps['monitor_collect_start']['apply']);self.assertFalse(caps['ha_service_restart']['apply'])
        # Actual socket credentials: root test caller is not the selected non-root UID.
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            # Peer credentials are rejected before the server reads a request.
            s.settimeout(5);s.connect(str(sock))
            with s.makefile('rb') as reply:
                self.assertEqual(json.loads(reply.readline()), {'state':'denied','reason':'PEER_DENIED'})
        p=call('maintenance_preview',{'action':'host_reboot'});self.assertEqual(call('maintenance_apply',{'nonce':p['nonce']})['reason'],'SIGNED_GRANT_REQUIRED')
        p=call('maintenance_preview',{'action':'ubuntu_upgrade'});self.assertEqual(call('maintenance_apply',{'nonce':p['nonce']})['state'],'running')
        for _ in range(100):
            r=call('maintenance_status',{'nonce':p['nonce']})
            if r['state']!='running':break
            time.sleep(.01)
        self.assertEqual(r['state'],'completed');self.assertEqual(r['result']['exit_code'],0)
        enabled.unlink();q=call('maintenance_preview',{'action':'apt_refresh'});self.assertEqual(call('maintenance_apply',{'nonce':q['nonce']})['reason'],'DELEGATION_REQUIRED')
        rec={'name':'diag_local_pressure','steps':[{'probe':'pressure','fields':['cpu_some_avg10_pct']}]}
        self.assertEqual(call('delegated_recipe_install',{'recipe':rec,'expected_revision':0})['state'],'installed');self.assertEqual(call('diag_local_pressure')['state'],'ready');self.assertEqual(call('delegated_recipe_remove',{'name':rec['name'],'expected_revision':1})['state'],'removed')
        mark.unlink();self.assertEqual(call('delegated_recipe_install',{'recipe':rec,'expected_revision':2})['reason'],'DELEGATION_REVOKED')
        self.assertEqual(call('shell')['reason'],'UNKNOWN_TOOL')
        client.stdin.close();self.assertEqual(client.wait(timeout=5),0)
    @staticmethod
    def stop(p):
        if p.poll() is None:p.terminate();p.wait(timeout=5)
        for f in (p.stdin,p.stdout,p.stderr):
            if f and not f.closed:f.close()
if __name__=='__main__':unittest.main(verbosity=2)
