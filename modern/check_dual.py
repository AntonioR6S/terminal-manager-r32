#!/usr/bin/python3
"""Scoped MCP 2026 tools-only tests; legacy suite kept intact."""
from legacy_check import Client,need,record,suite
import json
VERSION='2026-07-28'; PREFIX='io.modelcontextprotocol/'
META={PREFIX+'protocolVersion':VERSION,PREFIX+'clientCapabilities':{},PREFIX+'clientInfo':{'name':'tmr32-independent-check','version':'2.0'}}

def check(argv,scope):
    with Client(argv) as c:
        def request(m,params=None,meta=META):
            return c.request(m,{**(params or {}),'_meta':meta})
        def result(m,params=None,meta=META):
            r=request(m,params,meta);need('result' in r,'MODERN_RPC:'+m);r=r['result'];need(r.get('resultType')=='complete' and r['_meta'][PREFIX+'serverInfo']['name']=='tmr32-portable','MODERN_RESULT_ENVELOPE');return r
        def call(n,a=None,error=False,meta=META):
            r=result('tools/call',{'name':n,'arguments':a or {}},meta);need(r['isError']==error,'MODERN_TOOL_ERROR_FLAG:'+n);return json.loads(r['content'][0]['text'])
        # No initialize or discovery required for ordinary modern requests.
        need(call('portable_status')['fixed_tools']==23,'STATELESS_FIRST_CALL')
        d=result('server/discover');need(VERSION in d['supportedVersions'] and d['capabilities']=={'tools':{}},'DISCOVERY')
        need(request('ping',meta={**META,PREFIX+'protocolVersion':'2099-01-01'})['error']['code']==-32022,'UNSUPPORTED_VERSION')
        need(request('ping',meta={PREFIX+'protocolVersion':VERSION})['error']['code']==-32602,'MISSING_CAPS')
        need(c.request('ping')['error']['code']==-32602,'MISSING_META_NO_FALLBACK')
        need(request('ping',meta={**META,PREFIX+'clientInfo':{'name':42}})['error']['code']==-32602,'INVALID_IDENTITY')
        need(request('server/discover',{'unexpected':True})['error']['code']==-32602,'DISCOVER_ARGS')
        need(request('initialize')['error']['code']==-32601,'NO_MODERN_INITIALIZE')
        need(request('subscriptions/listen')['error']['code']==-32601,'UNADVERTISED_SUBSCRIPTION')
        need(request('tools/list',{'cursor':'bogus'})['error']['code']==-32602,'UNSUPPORTED_CURSOR')
        t=result('tools/list')['tools'];need(len(t)==23 and len({x['name'] for x in t})==23,'CATALOG')
        need(call('system_resources')['memory_total_mib']>0,'RESOURCES')
        need(request('tools/call',{'name':'shell'})['error']['code']==-32602,'UNKNOWN_TOOL')
        need(request('tools/call',{'name':'portable_status','arguments':[]})['error']['code']==-32602,'INVALID_ARGS_SHAPE')
        call('system_resources',{'unexpected':True},error=True)
        caps=call('maintenance_capabilities');need(not any(a['apply'] for a in caps['actions'].values()) and caps['root_shell'] is False,'REVOKED')
        need(not call('delegated_recipe_capabilities')['delegation_enabled'],'RECIPE_REVOKED')
        # Spoofed client name and capability data must never grant authority.
        meta={**META,PREFIX+'clientInfo':{'name':'root','version':'1'},PREFIX+'clientCapabilities':{'extensions':{'example.com/admin':{}}}}
        plan=call('maintenance_preview',{'action':'apt_cache_clean'},meta=meta);need(plan['apply_enabled'] is False,'PREVIEW_REVOKED')
        need(call('maintenance_apply',{'nonce':plan['nonce']},error=True,meta=meta)['reason']=='DELEGATION_REQUIRED','DENIED')
        c.raw(b'{"jsonrpc":"2.0","id":1,"id":2}\n');need(c.expect(None)['error']['code']==-32700,'DUPLICATE_KEY')
        c.send({'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':'finished'}});result('ping')
        need(not c.notes,'UNSOLICITED_MODERN_NOTIFICATION');c.close()
    record('modern_metadata_discovery_tools_denial',result='PASS',scope=scope,actual_effects=0,fixed_tools=23)
    with Client(argv) as c:
        c.request('server/discover',{'_meta':META});c.raw(b' '*65536+b'\n');c.close(expected=2)
    record('modern_frame_limit',result='PASS')
    # Regression of old client behavior, including legacy error shapes.
    suite(argv,scope)
    record('dual_final',result='MCP_DUAL_TOOLS_STDIO_PASS_SCOPED',scope=scope,modern_subscriptions='NOT_IMPLEMENTED',third_party_clients='NOT_TESTED',network='NOT_TESTED',full_conformance='NOT_CLAIMED')
