#!/usr/bin/env python3
"""Targeted legacy MCP stdio acceptance. Live mode: existing independent Mint LAB only.
No deployment, delegation change, package change, network service or reboot.
"""
import argparse, json, os, platform, queue, subprocess, sys, tempfile, threading, time
from pathlib import Path
VERSIONS=('2024-11-05','2025-03-26','2025-06-18','2025-11-25')
FRONT='/opt/tmr32-portable/frontend.py'
LIMIT=262144

def need(ok,why):
    if not ok: raise RuntimeError(why)

def record(step,**fields):
    print(json.dumps({'step':step,**fields},sort_keys=True),flush=True)

class Client:
    def __init__(self,argv):
        self.argv=argv; self.q=queue.Queue(maxsize=32); self.serial=0; self.notes=[]
    def __enter__(self):
        self.err=tempfile.TemporaryFile(); self.p=subprocess.Popen(self.argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.err)
        def reader():
            try:
                while True:
                    line=self.p.stdout.readline(LIMIT+1)
                    if not line: self.q.put(None,timeout=2);break
                    need(len(line)<=LIMIT and line.endswith(b'\n'),'RESPONSE_FRAME_LIMIT')
                    obj=json.loads(line);need(type(obj) is dict and obj.get('jsonrpc')=='2.0','NON_MCP_STDOUT')
                    self.q.put(obj,timeout=2)
            except Exception as e:
                try:self.q.put(e,timeout=2)
                except queue.Full:pass
        self.thread=threading.Thread(target=reader,daemon=True); self.thread.start();return self
    def send(self,obj): self.raw(json.dumps(obj,ensure_ascii=True,separators=(',',':')).encode()+b'\n')
    def raw(self,b): self.p.stdin.write(b);self.p.stdin.flush()
    def receive(self):
        try:r=self.q.get(timeout=75)
        except queue.Empty:raise RuntimeError('RESPONSE_TIMEOUT') from None
        if isinstance(r,Exception):raise r
        return r
    def expect(self,i):
        for _ in range(32):
            r=self.receive();need(r is not None,'UNEXPECTED_EOF')
            if 'id' not in r and 'method' in r:
                self.notes.append(r);continue
            need(r.get('id')==i and ('result' in r)^('error' in r),'RESPONSE_ID_OR_SHAPE');return r
        raise RuntimeError('TOO_MANY_NOTIFICATIONS')
    def request(self,method,params=None):
        self.serial+=1;i='check-'+str(self.serial);self.send({'jsonrpc':'2.0','id':i,'method':method,'params':params or {}});return self.expect(i)
    def result(self,method,params=None):
        r=self.request(method,params);need('result' in r,'RPC_ERROR:'+method);return r['result']
    def call(self,name,args=None,error=False):
        r=self.result('tools/call',{'name':name,'arguments':args or {}});need(bool(r.get('isError',False))==error,'TOOL_ERROR_FLAG:'+name)
        blocks=r['content'];need(type(blocks) is list and len(blocks)==1 and blocks[0].get('type')=='text','TOOL_CONTENT');return json.loads(blocks[0]['text'])
    def initialize(self,v,expected=None):
        r=self.result('initialize',{'protocolVersion':v,'capabilities':{},'clientInfo':{'name':'tmr32-independent-check','version':'1.0'}})
        need(r.get('protocolVersion')==(expected or v) and r['serverInfo']['name']=='tmr32-portable' and r['capabilities']['tools']['listChanged'] is True,'NEGOTIATION')
        self.send({'jsonrpc':'2.0','method':'notifications/initialized'});need(self.result('ping')=={},'PING');need(not self.notes,'UNEXPECTED_NOTIFICATION')
    def close(self,expected=0):
        self.p.stdin.close();need(self.p.wait(timeout=10)==expected,'EXIT_CODE');need(self.receive() is None,'UNEXPECTED_TRAILING_STDOUT')
    def __exit__(self,*exc):
        if self.p.poll() is None:self.p.kill();self.p.wait(timeout=5)
        for f in (self.p.stdin,self.p.stdout,self.err):f.close()

def catalog(c,count=23):
    r=c.result('tools/list');tools=r['tools'];names={x['name'] for x in tools}
    need(len(tools)==len(names)==count and not r.get('nextCursor'),'CATALOG_COUNT')
    need(all(x['inputSchema']['type']=='object' and isinstance(x['description'],str) for x in tools),'CATALOG_SCHEMA')
    need({'portable_status','system_resources','maintenance_capabilities','maintenance_preview','maintenance_apply','delegated_recipe_capabilities'}<=names and 'shell' not in names,'CATALOG_SCOPE')
    return names

def suite(argv,scope):
    for v in VERSIONS:
        with Client(argv) as c:
            c.initialize(v);catalog(c);need(c.call('portable_status')['fixed_tools']==23,'STATUS');c.close()
        record('legacy_handshake',version=v,result='PASS')
    with Client(argv) as c:
        c.initialize('2099-01-01','2025-06-18');c.close()
    record('unsupported_version_fallback',result='PASS',note='Client must independently support returned revision')
    with Client(argv) as c:
        c.initialize(VERSIONS[-1]);catalog(c)
        need(c.call('system_resources')['memory_total_mib']>0,'RESOURCES')
        caps=c.call('maintenance_capabilities');need(caps['root_shell'] is False and not caps['low_risk_delegated'] and not any(a['apply'] for a in caps['actions'].values()),'MAINTENANCE_NOT_REVOKED')
        need(not c.call('delegated_recipe_capabilities')['delegation_enabled'],'RECIPES_NOT_REVOKED')
        need(c.call('shell',error=True)['reason']=='UNKNOWN_TOOL','UNKNOWN_TOOL')
        c.call('system_resources',{'unexpected':True},error=True)
        need(c.request('tmr32/nonexistent')['error']['code']==-32601,'UNKNOWN_METHOD')
        plan=c.call('maintenance_preview',{'action':'apt_cache_clean'});need(plan.get('apply_enabled') is False,'PREVIEW_NOT_REVOKED')
        need(c.call('maintenance_apply',{'nonce':plan['nonce']},error=True)['reason']=='DELEGATION_REQUIRED','APPLY_NOT_DENIED')
        c.raw(b'{invalid\n');need(c.expect(None)['error']['code']==-32700,'PARSE_ERROR');need(c.result('ping')=={},'RECOVERY_AFTER_PARSE')
        need(not c.notes,'UNEXPECTED_NOTIFICATION');c.close()
    record('catalogue_calls_errors_revocation',result='PASS',fixed_tools=23,preview_record_created=True,actual_effects=0)
    with Client(argv) as c:
        c.initialize(VERSIONS[-1]);c.raw(b' '*65536+b'\n');c.close(expected=2)
    record('oversized_request_rejected',result='PASS')
    record('final',result='MCP_LEGACY_STDIO_PASS_SCOPED',scope=scope,modern_2026_lifecycle='NOT_TESTED',third_party_clients='NOT_TESTED',network='NOT_TESTED',server_notification_emission='NOT_TESTED_IN_REVOKED_LIVE_SUITE')

def live(source,lab):
    need(os.getuid()==os.geteuid()==0 and sys.stdin.isatty(),'LOCAL_ROOT_TTY_REQUIRED')
    sys.path.insert(0,str(source/'portable'));import provision as p
    from prepare_lab import vm_detect
    from portable_preflight import supported_os
    rel=platform.freedesktop_os_release();need(rel.get('ID')=='linuxmint' and supported_os(rel) and platform.machine()=='x86_64' and vm_detect(),'MINT_LAB_ONLY')
    files,profile=p.verify_stage(lab/'recovery-fixed',lab/'lab-public.pem',lab/'recovery-fixed.sig')
    need(len(files)==43 and all(profile[k] is None for k in ('vm','chrome','monitor','apt_policy_sha256')),'BASE_LAB_PROFILE_ONLY')
    for n,b in files.items():
        group,name=n.split('/');need(p.readfile(Path(p.DEST[group])/name)==b,'INSTALLED_BYTES:'+n)
    for n in ('broker.py','local_policy.py'):need(files['broker/'+n]==(source/'recovery'/n).read_bytes(),'OVERLAY_MISMATCH')
    record('installed_stage_verified',result='PASS',files=43)
    argv=['/usr/sbin/runuser','-u',p.ACCOUNT,'--','/usr/bin/python3','-I','-B',FRONT]
    suite(argv,'MINT_LIVE_REVOKED')

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('source',type=Path);ap.add_argument('lab',type=Path);a=ap.parse_args()
    try:live(a.source.resolve(),a.lab.resolve())
    except (Exception,KeyboardInterrupt) as e:sys.exit('MCP_STDIO_HOLD: '+str(e))
