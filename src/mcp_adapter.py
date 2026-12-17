"""Fixed MCP adapter: no shell or privilege change."""
import json,socket
SOCKET='/run/tmr32-a5-maintenance.sock'
ACTIONS=['apt_refresh','apt_cache_clean','ubuntu_upgrade','autoremove_preview','security_upgrade','ha_service_status','ha_service_restart','ha_service_start','ha_service_stop','host_reboot','package_install_ncdu','package_remove_ncdu','backup_security_policy','restore_security_policy']
EXTRA=['chrome_navigate_home', 'chrome_navigate_luci', 'chrome_reload_dashboard', 'chrome_open_dashboard', 'chrome_v2_open_home', 'chrome_v2_open_luci', 'monitor_collect_start']
ACTIONS+=EXTRA
NONCE={'type':'string','pattern':'^[0-9a-f]{64}$'}
def tool(n,description,props,required,ro):
    return {'name':n,'description':description,'inputSchema':{'type':'object','properties':props,'required':required,'additionalProperties':False},'annotations':{'readOnlyHint':ro,'destructiveHint':not ro}}
TOOLS=[tool('maintenance_capabilities','List fixed maintenance operations and actual authorization.',{},[],True),tool('maintenance_preview','Prepare a fixed maintenance action, never apply.',{'action':{'type':'string','enum':[a for a in ACTIONS if a != 'security_upgrade']}},['action'],False),tool('maintenance_apply','Apply a prepared permitted action. Use current capabilities to determine standing delegation, local operator confirmation, or signed grant.',{'nonce':NONCE,'grant':{'type':'object','properties':{'schema':{'type':'string','enum':['tmr32-a5-effect-v1']},'action':{'type':'string','enum':['ha_service_restart','ha_service_start','ha_service_stop','ubuntu_upgrade','package_install_ncdu','package_remove_ncdu','host_reboot','backup_security_policy','restore_security_policy']+EXTRA},'plan_sha256':NONCE,'nonce':NONCE,'boot_id':{'type':'string'},'issued_at':{'type':'integer'},'expires_at':{'type':'integer'}},'required':['schema','action','plan_sha256','nonce','boot_id','issued_at','expires_at'],'additionalProperties':False},'signature':{'type':'string','pattern':'^[0-9a-f]{128}$'}},['nonce'],False),tool('maintenance_status','Read a maintenance job receipt.',{'nonce':NONCE},['nonce'],True)]
TOOLS.append(tool('maintenance_diagnostics','Fixed VM, package, monitor, Chrome readiness/recovery-preview, SMART and journal summaries.',{'domain':{'type':'string','enum':['vm_service','vm_health','packages','monitor','chrome_recovery','smart_summary','journal_summary','chrome_readiness']}},['domain'],True))
OPS={t['name']:t['name'].removeprefix('maintenance_') for t in TOOLS}
def call(name,args):
    if name not in OPS or type(args) is not dict:raise ValueError('INVALID_CALL')
    op=OPS[name];required={'capabilities':set(),'preview':{'action'},'status':{'nonce'},'apply':{'nonce'},'diagnostics':{'domain'}}[op];optional={'grant','signature'} if op=='apply' else set()
    if not required<=set(args)<=required|optional:raise ValueError('INVALID_ARGS')
    q={'op':op,**args}
    if op=='apply':q.setdefault('grant',None);q.setdefault('signature',None)
    raw=json.dumps(q,separators=(',',':'),allow_nan=False).encode()+b'\n'
    if len(raw)>65536:raise ValueError('REQUEST_LIMIT')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(65);s.connect(SOCKET);s.sendall(raw);r=s.makefile('rb').readline(262145)
    if not r.endswith(b'\n') or len(r)>262144:raise ValueError('RESPONSE_LIMIT')
    return json.loads(r)
def extend(handler):
    def handle(q):
        m=q.get('method') if type(q) is dict else None
        if m=='tools/list':
            r=handler(q)
            if r is not None and 'result' in r:r['result']['tools']+=TOOLS
            return r
        if m=='tools/call' and type(q.get('params')) is dict and type(q['params'].get('name')) is str and q['params']['name'] in OPS:
            p=q['params'];i=q.get('id');ok=type(i) in (str,int) and q.get('jsonrpc')=='2.0' and not set(q)-{'jsonrpc','id','method','params'} and not set(p)-{'name','arguments','_meta'} and ('_meta' not in p or type(p['_meta']) is dict)
            if not ok:return {'jsonrpc':'2.0','id':i,'error':{'code':-32602,'message':'Invalid params'}}
            try:o=call(p['name'],p.get('arguments',{}))
            except Exception:o={'state':'error','reason':'MAINTENANCE_BROKER_UNAVAILABLE_OR_INVALID'}
            return {'jsonrpc':'2.0','id':i,'result':{'content':[{'type':'text','text':json.dumps(o,separators=(',',':'))}],'isError':o.get('state') in ('error','denied')}}
        return handler(q)
    return handle
