"""A6 fixed effects and diagnostics for the candidate A5 broker integration.
No external CLI, generic command API, caller-selected backend or path.
"""
import json,subprocess
import diagnostic_contract as d
import gui_client as g
import smart_summary
import system_errors
from host_profile import current
P=current()
GUI_NAMES=frozenset(g.NAMES)
MONITOR='monitor_collect_start'
EFFECT_NAMES=GUI_NAMES|{MONITOR}
DIAGNOSTICS=frozenset({'vm_service','vm_health','packages','monitor','chrome_recovery','smart_summary','journal_summary','chrome_readiness'})
NOTES={
'chrome_navigate_home':'Navigate existing HA tab to Home; no arbitrary URL; verify view, not rendering.',
'chrome_navigate_luci':'Navigate existing HA tab to Lights; no arbitrary URL; verify view, not rendering.',
'chrome_reload_dashboard':'Reload existing HA tab only; acknowledgement does not prove complete rendering.',
'chrome_open_dashboard':'Request dedicated Chrome launch for fixed Home dashboard; no duplicate if verified running.',
'chrome_v2_open_home':'Request original Chrome fixed Home dashboard; may create a tab.',
'chrome_v2_open_luci':'Request original Chrome fixed Lights dashboard; may create a tab.',
MONITOR:'Start only the legacy fixed one-shot performance collector if timer active and collector inactive. No timer changes.'}

def need(ok,why):
    if not ok:raise ValueError(why)

def available(name):
    if name in GUI_NAMES:return P['chrome'] is not None
    if name==MONITOR:return P['monitor'] is not None
    if name.startswith('ha_service_'):return P['vm'] is not None
    if name in ('backup_security_policy','restore_security_policy'):return P['apt_policy_sha256'] is not None
    return True

def diagnostic(name):
    need(type(name) is str and name in DIAGNOSTICS,'DIAGNOSTIC_SCOPE')
    if name=='smart_summary':return smart_summary.collect()
    if name=='journal_summary':return system_errors.collect()
    if name=='vm_service':return d.vm_service()
    if name=='packages':return d.packages()
    if name=='monitor':return d.monitor()
    if name=='vm_health' and P['vm'] is None:return d.vm_health()
    if name in ('chrome_recovery','chrome_readiness') and P['chrome'] is None:return {'read_only':True,'available':False,'apply_enabled':False,'reason':'CHROME_NOT_CONFIGURED'}
    return g.call('diagnostic','readiness' if name=='chrome_readiness' else name)

def preview(name):
    need(name in EFFECT_NAMES and available(name),'ACTION_SCOPE')
    if name==MONITOR:
        s=d.monitor();need(s['manual_start_eligible'],'MONITOR_NOT_READY');return s
    return g.call('preview',name)

def encode(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def capture(argv,ro):
    need(ro is True and type(argv) is tuple and len(argv)==2 and argv[0]=='internal:a6-preview' and argv[1] in EFFECT_NAMES,'PREVIEW_SCOPE')
    return 0,encode(preview(argv[1]))

def effect(name,expected):
    need(name in EFFECT_NAMES and available(name) and type(expected) is dict,'EFFECT_SCOPE')
    if name in GUI_NAMES:
        result=g.call('apply',name,expected);need(type(result.get('exit_code')) is int and result['exit_code']==0,'GUI_UNCONFIRMED');return result
    need(preview(name)==expected,'PLAN_CHANGED')
    cmd=('/usr/bin/systemctl','--no-ask-password','start','--',d.MON_UNIT)
    r=subprocess.run(cmd,env=d.ENV,cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=25,check=False)
    s=d.monitor();ok=r.returncode==0 and s['collector']=='inactive' and s['result']=='success' and s['exit_status']=='0' and s['timer']=='active'
    return {'exit_code':0 if ok else 1,'collector_postcheck':ok,'invocation_causality_verified':False}
