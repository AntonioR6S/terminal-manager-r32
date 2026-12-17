#!/usr/bin/python3
"""Clean-host stdio MCP frontend. Fixed read-only providers + existing broker/registry.
Run as the dedicated non-root service account; authenticated transport is external.
"""
import os, pwd, sys, json, importlib, stat, socket, struct
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import registry
import mcp_adapter as maintenance

# Only generic reviewed providers; no historical host paths or worker/status claims.
PROVIDERS={
 'system_resources':('system_resources','Memory, swap, root filesystem and load.'),
 'system_info':('system_info','Redacted system and CPU metadata.'),
 'diagnostic_hardware':('diagnostic_hardware','CPU model and observable temperatures.'),
 'hardware_health':('hardware_health','CPU thermal health; SMART explicitly unavailable.'),
 'diagnostic_processes':('diagnostic_processes','Aggregate allowlisted process categories.'),
 'performance_diagnostics':('performance_diagnostics','Sample CPU and memory utilization.'),
 'network_extended_diagnostics':('network_extended_diagnostics','Passive redacted network checks.'),
 'diagnostic_services':('diagnostic_services','Fixed portable service states and failed-unit count.'),
 'system_errors':('system_errors','Bounded current-boot visible journal priority counts; no raw logs or full coverage.'),
}
PROBE='host_counters'
STATUS='portable_status'
HISTORY='performance_history'
SAMPLE='performance_sample'
TOOLS=[registry.tool(n,d,registry.EMPTY,True) for n,(_,d) in PROVIDERS.items()]
TOOLS += [registry.tool(PROBE,'All eight fixed kernel probe families; no arbitrary commands.',registry.EMPTY,True),registry.tool(STATUS,'Portable scope and unavailable integrations; not a historical status attestation.',registry.EMPTY,True)]
TOOLS += [registry.tool(HISTORY,'Bounded local performance history; unknown when no samples exist.',{'type':'object','properties':{'hours':{'type':'integer','minimum':1,'maximum':168}},'additionalProperties':False},True),registry.tool(SAMPLE,'Record or reuse one local aggregate performance sample; no host configuration change.',registry.EMPTY,False)]
LIMIT=65536

def need(ok,why):
    if not ok: raise ValueError(why)

def check_socket(path):
    s=path.lstat();need(stat.S_ISSOCK(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o660,'BROKER_SOCKET_SCOPE')
    return s

def broker_call(name,args):
    # Reuse exact adapter schema, with server identity checked before sending.
    need(name in maintenance.OPS and type(args) is dict,'INVALID_CALL')
    op=maintenance.OPS[name]
    required={'capabilities':set(),'preview':{'action'},'status':{'nonce'},'apply':{'nonce'},'diagnostics':{'domain'}}[op]
    optional={'grant','signature'} if op=='apply' else set()
    need(required<=set(args)<=required|optional,'INVALID_ARGS')
    q={'op':op,**args}
    if op=='apply':q.setdefault('grant',None);q.setdefault('signature',None)
    raw=registry.canonical(q)+b'\n';need(len(raw)<=LIMIT,'REQUEST_LIMIT')
    path=Path(maintenance.SOCKET); before=check_socket(path)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(65);s.connect(str(path));_,uid,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));need(uid==0,'BROKER_PEER')
        after=check_socket(path);need((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino),'BROKER_SOCKET_CHANGED')
        s.sendall(raw)
        with s.makefile('rb') as f:raw=f.readline(262145)
    need(raw.endswith(b'\n') and len(raw)<=262144,'RESPONSE_LIMIT')
    out=registry.read_json(raw);need(type(out) is dict,'INVALID_RESPONSE');return out

def handle(req,reg,call=broker_call):
    if type(req) is not dict or req.get('jsonrpc')!='2.0':return registry.error(None,-32600,'Invalid request'),False
    if 'id' not in req:return None,False
    i=req['id'];m=req.get('method');p=req.get('params',{})
    if type(i) not in (int,str) or type(p) is not dict or type(m) is not str:return registry.error(None,-32600,'Invalid request'),False
    if m=='initialize':
        ver=p.get('protocolVersion');return registry.result(i,{'protocolVersion':ver if ver in ('2024-11-05','2025-03-26','2025-06-18','2025-11-25') else '2025-06-18','capabilities':{'tools':{'listChanged':True}},'serverInfo':{'name':'tmr32-portable','version':'0.1.0-candidate'}}),False
    if m=='tools/list':
        out,_=registry.handle(req,reg)
        if 'result' in out:out['result']['tools'] = TOOLS+maintenance.TOOLS+out['result']['tools']
        return out,False
    if m!='tools/call':return registry.handle(req,reg)
    name=p.get('name');args=p.get('arguments',{})
    if type(name) is not str or type(args) is not dict or set(p)-{'name','arguments','_meta'}:return registry.error(i,-32602,'Invalid params'),False
    try:
        if name in PROVIDERS:
            need(not args,'INVALID_ARGS');out=importlib.import_module(PROVIDERS[name][0]).collect()
        elif name==PROBE:
            need(not args,'INVALID_ARGS');out={k:registry.probe(k) for k in registry.FIELDS}
        elif name==HISTORY:
            need(set(args)<= {'hours'},'INVALID_ARGS');out=importlib.import_module('performance_diagnostics').history(reg,args.get('hours',168))
        elif name==SAMPLE:
            need(not args,'INVALID_ARGS');out=importlib.import_module('performance_diagnostics').sample(reg)
        elif name==STATUS:
            need(not args,'INVALID_ARGS');out={'scope':'clean_host_candidate','fixed_tools':len(TOOLS)+len(maintenance.TOOLS)+len(registry.FIXED),'historical_status_attestation':False,'smart':'via maintenance_diagnostics: smart_summary','optional_effects':'check maintenance_capabilities and maintenance_diagnostics','history':'local samples via performance_sample or optional systemd timer','remote_transport_configured_by_installer':False,'arbitrary_commands':False}
        elif name in maintenance.OPS:
            out=call(name,args)
        else:return registry.handle(req,reg)
        return registry.toolresult(i,out, isinstance(out,dict) and out.get('state') in ('error','denied')),False
    except (ValueError,OSError,TimeoutError,KeyError,ImportError,registry.Denied):return registry.toolresult(i,{'state':'error','reason':'INVALID_OR_UNAVAILABLE'},True),False

# Narrow dual-era stdio candidate. No auth, grant or broker changes.
MODERN='2026-07-28'
LEGACY=('2024-11-05','2025-03-26','2025-06-18','2025-11-25')
PREFIX='io.modelcontextprotocol/'
VERSION=PREFIX+'protocolVersion'
CAPS=PREFIX+'clientCapabilities'
INFO=PREFIX+'serverInfo'
SERVER={'name':'tmr32-portable','version':'0.2.0-mcp-candidate'}

def modern_hint(req):
    if type(req) is not dict:return False
    p=req.get('params',{})
    meta=p.get('_meta',{}) if type(p) is dict else {}
    return req.get('method')=='server/discover' or (type(meta) is dict and (VERSION in meta or CAPS in meta or PREFIX+'clientInfo' in meta))

def modern_handle(req,reg,call=broker_call):
    # Metadata describes protocol, never the caller's authority. All calls still
    # pass through the original handler, registry and peer-checked broker.
    if type(req) is not dict or req.get('jsonrpc')!='2.0':return registry.error(None,-32600,'Invalid request'),False
    if 'id' not in req:return None,False
    i=req['id'];m=req.get('method');p=req.get('params',{})
    if type(i) not in (int,str) or type(m) is not str:return registry.error(None,-32600,'Invalid request'),False
    if type(p) is not dict:return registry.error(i,-32602,'Invalid params'),False
    meta=p.get('_meta')
    if type(meta) is not dict or type(meta.get(VERSION)) is not str or type(meta.get(CAPS)) is not dict:
        return registry.error(i,-32602,'Required protocol metadata missing or invalid'),False
    ci=meta.get(PREFIX+'clientInfo')
    if PREFIX+'clientInfo' in meta and (type(ci) is not dict or type(ci.get('name')) is not str or type(ci.get('version')) is not str):
        return registry.error(i,-32602,'Invalid client metadata'),False
    if meta[VERSION]!=MODERN:
        r=registry.error(i,-32022,'Unsupported protocol version');r['error']['data']={'supported':[MODERN], 'requested':meta[VERSION]};return r,False
    params={k:v for k,v in p.items() if k!='_meta'}
    if m=='server/discover':
        if params:return registry.error(i,-32602,'Invalid params'),False
        out=registry.result(i,{'supportedVersions':[MODERN], 'capabilities':{'tools':{}},'instructions':'Local fixed tools; maintenance requires independent local authorization.'})
    elif m in ('ping','tools/list','tools/call'):
        if m in ('ping','tools/list') and params:return registry.error(i,-32602,'Invalid params'),False
        if m=='tools/call' and (set(params)-{'name','arguments'} or type(params.get('name')) is not str or type(params.get('arguments',{})) is not dict):
            return registry.error(i,-32602,'Invalid params'),False
        out,_=handle({'jsonrpc':'2.0','id':i,'method':m,'params':params},reg,call)
        if m=='tools/call' and 'result' in out and out['result'].get('isError'):
            # Keep genuine execution/authorization failures as tool errors.
            # Translate only unknown direct tool names into protocol errors.
            try:
                reason=json.loads(out['result']['content'][0]['text']).get('reason')
                if reason=='UNKNOWN_TOOL' or (reason=='NOT_FOUND' and registry.NAME.fullmatch(params['name'])):
                    return registry.error(i,-32602,'Unknown tool'),False
            except (ValueError,TypeError,KeyError,IndexError,AttributeError):pass
    else:return registry.error(i,-32601,'Method not found'),False
    if 'result' in out:
        out['result']['resultType']='complete';out['result']['_meta']={INFO:dict(SERVER)}
    # Modern subscriptions are NOT advertised or implemented by this candidate.
    # Do not send legacy unsolicited catalog notifications to a modern client.
    return out,False

def serve(reg):
    modern=False
    while True:
        raw=sys.stdin.buffer.readline(LIMIT+1)
        if not raw:return 0
        if len(raw)>LIMIT or not raw.endswith(b'\n'):return 2
        try:
            req=registry.read_json(raw)
            # Once a modern request is detected, absent metadata cannot fall
            # back to the legacy parser on that stream. No cached identity,
            # capabilities or authorization are used. Retain the original bare
            # legacy path for internal health checks and old clients.
            modern=modern or modern_hint(req)
            res,changed=(modern_handle if modern else handle)(req,reg)
        except (ValueError,UnicodeError,RecursionError):res,changed=registry.error(None,-32700,'Parse error'),False
        if res is not None:registry.emit(res)
        if changed:registry.emit({'jsonrpc':'2.0','method':'notifications/tools/list_changed'})

def main():
    need(os.getuid()==os.geteuid()==pwd.getpwnam('tmr32diag').pw_uid!=0 and sys.flags.isolated and sys.flags.dont_write_bytecode and sys.argv[1:] in ([],['--sample-local']),'SERVICE_IDENTITY_REQUIRED')
    os.umask(0o077)
    reg=registry.Registry()
    if sys.argv[1:]==['--sample-local']:
        out=importlib.import_module('performance_diagnostics').sample(reg);print(json.dumps(out,sort_keys=True));return 1 if out.get('state')=='clock_regressed' else 0
    return serve(reg)

if __name__=='__main__':raise SystemExit(main())
