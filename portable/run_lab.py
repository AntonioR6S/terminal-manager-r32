#!/usr/bin/python3
"""One local acceptance campaign on a disposable Ubuntu VM. Never on the reference host.
Requires explicit local TTY consent; leaves the core installed but revoked, no transport.
"""
import argparse,json,os,platform,subprocess,sys,tempfile,time
from pathlib import Path
import provision as p
import lifecycle as l
from prepare_lab import vm_detect

BASE=Path(__file__).resolve().parent
FRONT='/opt/tmr32-portable/frontend.py'
NAME='diag_local_lab_state'
PY='/usr/bin/python3'

def need(ok,why):p.need(ok,why)
def cli(script,*args):subprocess.run([PY,'-B',str(BASE/script),*map(str,args)],check=True)
def systemctl(*args):subprocess.run(['/usr/bin/systemctl',*args],check=True,timeout=60)
def rpc(method,params=None):
    req={'jsonrpc':'2.0','id':1,'method':method,'params':params or {}}
    c=subprocess.run(['/usr/sbin/runuser','-u',p.ACCOUNT,'--',PY,'-I','-B',FRONT],input=json.dumps(req).encode()+b'\n',capture_output=True,check=True,timeout=75)
    rs=[json.loads(line) for line in c.stdout.splitlines()];r=next((x for x in rs if x.get('id')==1),None);need(type(r) is dict and 'result' in r,'MCP_RESPONSE');return r['result']
def call(name,args=None,*,allow_error=False):
    r=rpc('tools/call',{'name':name,'arguments':args or {}});v=json.loads(r['content'][0]['text']);need(allow_error or not r.get('isError'),'MCP_TOOL_FAILED:'+name+':'+str(v.get('reason','unknown')));return v

def catalogue(n):
    out=call('portable_status');tools=rpc('tools/list')['tools'];names={x['name'] for x in tools};need(out['fixed_tools']==n and len(names)==len(tools),'CATALOG_COUNT');need(len(names)==n+int(NAME in names),'CATALOG_SCOPE');return out

def verify_revoked():
    c=call('maintenance_capabilities');need(not c['low_risk_delegated'] and not any(x['apply'] for x in c['actions'].values()) and c['root_shell'] is False,'MAINTENANCE_NOT_REVOKED')
    need(not call('delegated_recipe_capabilities')['delegation_enabled'],'RECIPE_NOT_REVOKED')

def verify_recipe():
    r=call('delegated_recipe_list');need([x['name'] for x in r['recipes']]==[NAME],'RECIPE_STATE_LOST');return r

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('lab_directory');ap.add_argument('--apt-cache-clean',action='store_true',help='Also execute one real fixed APT cache cleanup on this disposable VM');a=ap.parse_args()
    need(os.getuid()==os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_ROOT_TTY_REQUIRED')
    need(vm_detect() and platform.freedesktop_os_release().get('ID')=='ubuntu' and platform.machine()=='x86_64' and Path('/run/systemd/system').is_dir(),'UBUNTU_VM_REQUIRED')
    need(not p.existing(Path('/')),'EXISTING_INSTALLATION_OR_REFERENCE_CONFLICT')
    lab=Path(a.lab_directory).expanduser().resolve();pub=lab/'lab-public.pem';old=lab/'previous';new=lab/'final';osig=lab/'previous.sig';nsig=lab/'final.sig'
    of,op=p.verify_stage(old,pub,osig,allow_predecessor=True);nf,np=p.verify_stage(new,pub,nsig);l.validate_update(of,nf,op,np)
    need(all(np[n] is None for n in ('vm','chrome','monitor','apt_policy_sha256')),'BASE_LAB_PROFILE_ONLY')
    need(input('VM Ubuntu usa e getta: digita COLLAUDA VM: ')=='COLLAUDA VM','CANCELLED')
    report=tempfile.NamedTemporaryFile(prefix='tmr32-lab-',suffix='.jsonl',dir='/var/tmp',mode='w',delete=False)
    def record(step,**extra):
        data={'step':step,**extra};print(json.dumps(data),flush=True);report.write(json.dumps(data)+'\n');report.flush();os.fsync(report.fileno())
    print('Report locale:',report.name,flush=True)
    try:
        cli('provision.py',new,pub,nsig,'--apply-candidate');catalogue(23);verify_revoked();record('install_and_revocation',result='PASS')
        for n in ('system_resources','system_info','diagnostic_hardware','hardware_health','diagnostic_processes','performance_diagnostics','network_extended_diagnostics','diagnostic_services','system_errors','host_counters'):
            call(n)
        for domain in ('smart_summary','journal_summary','vm_service','vm_health','monitor','chrome_recovery','chrome_readiness'):
            result=call('maintenance_diagnostics',{'domain':domain});record('diagnostic_'+domain,result='RESPONSE',observation=result.get('state',result.get('available','scoped')))
        need(call('shell',allow_error=True).get('reason')=='UNKNOWN_TOOL','ARBITRARY_COMMAND_NOT_DENIED');record('diagnostic_catalog',result='PASS_SCOPED')
        policy=Path('/opt/tmr32-g112a6-fix2/local_policy.py')
        subprocess.run([PY,'-I','-B',str(policy),'enable','--allow-upgrade','--allow-recipes','--local-confirmation'],check=True)
        r=call('delegated_recipe_list');need(r['recipes']==[],'LAB_REGISTRY_NOT_EMPTY')
        steps=[{'probe':'cpu_times','fields':['active_ticks','iowait_ticks']},{'probe':'scheduler','fields':['runnable','blocked']},{'probe':'pressure','fields':['cpu_some_avg10_pct']},{'probe':'network_totals','fields':['errors','drops']}]
        v=call('delegated_recipe_install',{'expected_revision':r['revision'],'recipe':{'name':NAME,'steps':steps}});need(v['state']=='installed','RECIPE_INSTALL')
        need(call('delegated_recipe_run',{'name':NAME})['state']=='ready','RECIPE_RUN');record('recipe_live',result='PASS')
        plan=call('maintenance_preview',{'action':'host_reboot'});denied=call('maintenance_apply',{'nonce':plan['nonce']},allow_error=True);need(denied.get('reason')=='SIGNED_GRANT_REQUIRED','SENSITIVE_DENIAL');record('sensitive_without_approval',result='DENIED_AS_EXPECTED')
        if a.apt_cache_clean:
            plan=call('maintenance_preview',{'action':'apt_cache_clean'});nonce=plan['nonce'];need(call('maintenance_apply',{'nonce':nonce})['state']=='running','APT_DISPATCH')
            end=time.monotonic()+120
            while True:
                receipt=call('maintenance_status',{'nonce':nonce})
                if receipt['state']!='running':break
                need(time.monotonic()<end,'APT_RESULT_PENDING');time.sleep(2)
            need(receipt['state']=='completed' and receipt['result']['exit_code']==0,'APT_EFFECT_FAILED');record('apt_cache_clean',result='PASS_LIVE')
        else:record('apt_cache_clean',result='NOT_REQUESTED')
        # Native timer is tested with real systemd; explicit service start avoids waiting 15 minutes.
        systemctl('enable','--now',p.HISTORY_TIMER);systemctl('start',p.HISTORY_SERVICE)
        need(call('performance_history',{'hours':24})['sample_count']>=1,'HISTORY_NOT_STORED');record('history_timer_and_sampler',result='PASS')
        systemctl('disable','--now',p.HISTORY_TIMER);systemctl('stop',p.HISTORY_SERVICE)
        baseline=l.ledger(Path('/'));history=call('performance_history',{'hours':24})['sample_count']
        cli('lifecycle.py',new,nsig,old,osig,pub,'--apply-candidate');catalogue(21);verify_recipe();need(l.ledger(Path('/'))==baseline,'RECEIPT_LOST');record('downgrade_to_39',result='PASS')
        cli('lifecycle.py',old,osig,new,nsig,pub,'--apply-candidate');catalogue(23);verify_recipe();need(l.ledger(Path('/'))==baseline and call('performance_history',{'hours':24})['sample_count']==history,'STATE_LOST');record('upgrade_to_43',result='PASS')
        cli('retire.py','uninstall',new,pub,nsig,'--apply-candidate');need(not Path(FRONT).exists(),'UNINSTALL_FILES_REMAIN');record('retained_uninstall',result='PASS')
        cli('retire.py','reinstall',new,pub,nsig,'--apply-candidate');catalogue(23);verify_revoked();verify_recipe();need(l.ledger(Path('/'))==baseline and call('performance_history',{'hours':24})['sample_count']==history,'REINSTALL_STATE_LOST');record('reinstall_state',result='PASS')
        subprocess.run([PY,'-I','-B',str(policy),'enable','--allow-recipes'],check=True);r=verify_recipe();need(call('delegated_recipe_remove',{'name':NAME,'expected_revision':r['revision']})['state']=='removed','RECIPE_REMOVE');subprocess.run([PY,'-I','-B',str(policy),'revoke'],check=True);verify_revoked();need(call('delegated_recipe_list')['recipes']==[],'LAB_RECIPE_REMAINS');record('cleanup',result='PASS')
        record('final',result='LOCAL_VM_ACCEPTANCE_PASS_SCOPED',remote_transport='NOT_TESTED',physical_smart='NOT_CERTIFIED',gui_effects='NOT_TESTED',sensitive_positive_approval='NOT_TESTED',power_loss_recovery='NOT_TESTED')
    except BaseException as e:
        record('hold',result='HOLD_STOPPED_NO_AUTOMATIC_RETRY',error_type=type(e).__name__);raise
    finally:report.close()
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:sys.exit('LAB_HOLD: '+str(e))
