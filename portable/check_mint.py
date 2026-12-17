#!/usr/bin/env python3
"""Targeted live check of an already-installed signed RC1 in the disposable Mint XFCE VM."""
import json, os, platform, shutil, subprocess, sys, time
from pathlib import Path


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def main():
    need(os.getuid() == os.geteuid() == 0 and sys.stdin.isatty() and sys.stdout.isatty(), 'LOCAL_ROOT_TTY_REQUIRED')
    osrel = platform.freedesktop_os_release()
    need(osrel.get('ID') == 'linuxmint' and osrel.get('VERSION_ID') == '22.3' and osrel.get('VERSION_CODENAME') == 'zena' and osrel.get('UBUNTU_CODENAME') == 'noble' and platform.machine() == 'x86_64', 'MINT_22_3_NOBLE_X86_64_REQUIRED')
    need(shutil.which('xfce4-session') is not None, 'XFCE_NOT_FOUND')
    need(not Path('/opt/terminal-manager-r32').exists(), 'REFERENCE_HOST_EXCLUDED')
    root = Path.cwd()
    sys.path.insert(0, str(root / 'portable'))
    import provision as p
    from run_lab import call, rpc, catalogue, verify_revoked, vm_detect, NAME
    need(vm_detect(), 'DISPOSABLE_VM_REQUIRED')
    need(len(sys.argv) == 2, 'LAB_DIRECTORY_REQUIRED')
    lab = Path(sys.argv[1]).resolve()
    files, profile = p.verify_stage(lab/'recovery-fixed', lab/'lab-public.pem', lab/'recovery-fixed.sig')
    need(all(profile[n] is None for n in ('vm', 'chrome', 'monitor', 'apt_policy_sha256')), 'BASE_LAB_PROFILE_ONLY')
    for n, b in files.items():
        g, f = n.split('/')
        need(p.readfile(Path(p.DEST[g])/f) == b, 'INSTALLED_FILE_MISMATCH:'+n)
    for n in ('broker.py', 'local_policy.py'):
        need(files['broker/'+n] == (root/'recovery'/n).read_bytes(), 'RC1_OVERLAY_MISMATCH:'+n)
    def record(step, **fields):
        print(json.dumps({'step':step, **fields}, ensure_ascii=False), flush=True)
    record('signed_rc1_installed', result='PASS', files=len(files), os=osrel.get('PRETTY_NAME'), desktop='XFCE detected')
    catalogue(23); verify_revoked()
    need(call('delegated_recipe_list')['recipes'] == [], 'LAB_REGISTRY_NOT_EMPTY')
    record('catalogue_and_revocation', result='PASS', fixed_tools=23)
    for n in ('system_resources','system_info','diagnostic_hardware','hardware_health','diagnostic_processes','performance_diagnostics','network_extended_diagnostics','diagnostic_services','system_errors','host_counters'):
        call(n); record(n, result='RESPONSE')
    for domain in ('smart_summary','journal_summary','vm_service','vm_health','monitor','chrome_recovery','chrome_readiness'):
        r = call('maintenance_diagnostics', {'domain':domain})
        record('diagnostic_'+domain, result='RESPONSE', observation=r.get('state',r.get('available','scoped')))
    need(call('shell', allow_error=True).get('reason') == 'UNKNOWN_TOOL', 'ARBITRARY_COMMAND_NOT_DENIED')
    plan = call('maintenance_preview', {'action':'apt_cache_clean'})
    need(call('maintenance_apply', {'nonce':plan['nonce']}, allow_error=True).get('reason') == 'DELEGATION_REQUIRED', 'REVOKED_APPLY_NOT_DENIED')
    record('negative_authorization', result='PASS')
    # Native APT solver compatibility, no package changes.
    for action in ('ubuntu_upgrade','autoremove_preview'):
        plan=call('maintenance_preview', {'action':action}, allow_error=True)
        need('nonce' in plan and plan.get('apply_enabled') is False, 'APT_PREVIEW_FAILED:'+action+':'+str(plan.get('reason','unknown')))
        counts=plan.get('plan',{}).get('observed',{}).get('counts')
        need(isinstance(counts,dict) and set(counts)=={'Inst','Remv','Conf'} and all(type(v) is int and v>=0 for v in counts.values()),'APT_COUNTS_MISSING:'+action)
        if action=='ubuntu_upgrade': need(counts['Remv']==0,'UPGRADE_REMOVAL_DETECTED')
        record('apt_preview_'+action, result='PASS_SCOPED', counts=counts, execution='NOT_REQUESTED')
    subprocess.run(['/usr/bin/systemctl','start',p.HISTORY_SERVICE], check=True, timeout=60)
    history=call('performance_history', {'hours':24})
    need(history['sample_count'] >= 1, 'HISTORY_NOT_STORED')
    record('history_native_sampler', result='PASS', sample_count=history['sample_count'])
    print('La prova successiva crea e rimuove una ricetta e pulisce la cache APT. Non installa aggiornamenti e non autorizza il riavvio.', flush=True)
    policy=['/usr/bin/python3','-I','-B','/opt/tmr32-g112a6-fix2/local_policy.py']
    try:
        subprocess.run(policy+['enable','--allow-recipes'], check=True)
        r=call('delegated_recipe_list')
        steps=[{'probe':'cpu_times','fields':['active_ticks','iowait_ticks']},{'probe':'scheduler','fields':['runnable','blocked']},{'probe':'pressure','fields':['cpu_some_avg10_pct']},{'probe':'network_totals','fields':['errors','drops']}]
        v=call('delegated_recipe_install', {'expected_revision':r['revision'],'recipe':{'name':NAME,'steps':steps}})
        need(v['state']=='installed','RECIPE_INSTALL')
        need(call('delegated_recipe_run',{'name':NAME})['state']=='ready','RECIPE_RUN')
        catalogue(23)
        record('recipe_live', result='PASS')
        r=call('delegated_recipe_list')
        need(call('delegated_recipe_remove',{'name':NAME,'expected_revision':r['revision']})['state']=='removed','RECIPE_REMOVE')
        record('recipe_cleanup', result='PASS')
        plan=call('maintenance_preview',{'action':'apt_cache_clean'})
        nonce=plan['nonce']
        need(call('maintenance_apply',{'nonce':nonce})['state']=='running','APT_DISPATCH')
        end=time.monotonic()+120
        while True:
            receipt=call('maintenance_status',{'nonce':nonce})
            if receipt['state']!='running': break
            need(time.monotonic()<end,'APT_RESULT_PENDING');time.sleep(2)
        need(receipt['state']=='completed' and receipt['result']['exit_code']==0,'APT_EFFECT_FAILED')
        record('apt_cache_clean',result='PASS_LIVE',receipt=receipt)
    finally:
        subprocess.run(policy+['revoke'],check=True)
        verify_revoked()
        record('final_revocation',result='PASS')
    need(call('delegated_recipe_list')['recipes']==[],'LAB_RECIPE_REMAINS')
    catalogue(23)
    # Native inhibitor observation only: preview cannot dispatch a reboot.
    inhibitors=subprocess.run(['/usr/bin/systemd-inhibit','--list','--no-pager'],capture_output=True,text=True,timeout=10,check=True)
    print(inhibitors.stdout,flush=True)
    preview=call('maintenance_preview',{'action':'host_reboot'},allow_error=True)
    need(preview.get('reason')=='REBOOT_INHIBITED' or ('nonce' in preview and preview.get('apply_enabled') is False),'UNEXPECTED_REBOOT_PREVIEW')
    record('xfce_reboot_preview',result='PASS_SCOPED',observation=preview.get('reason','preview_available_revoked'))
    record('final',result='MINT_XFCE_RC1_ACCEPTANCE_PASS_SCOPED',remote_transport='NOT_TESTED',physical_smart='NOT_CERTIFIED',reboot_effect='NOT_REQUESTED',optional_integrations='NOT_CONFIGURED',timer_enablement='NOT_REQUESTED')

if __name__=='__main__':
    try: main()
    except (Exception, KeyboardInterrupt) as e:
        print('MINT_XFCE_HOLD: '+str(e),file=sys.stderr)
        sys.exit(1)
