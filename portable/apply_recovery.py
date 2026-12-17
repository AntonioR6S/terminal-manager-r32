#!/usr/bin/python3
"""One local VM recovery: acknowledge only verified inhibitor failure, then signed update."""
import argparse,importlib.util,json,os,platform,pwd,sys
from pathlib import Path
import provision as p
import lifecycle as l
from prepare_lab import vm_detect
from retire import no_clients
from run_lab import call,verify_revoked

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('lab');ap.add_argument('nonce');a=ap.parse_args()
    p.need(os.getuid()==os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_ROOT_TTY_REQUIRED')
    p.need(vm_detect() and platform.freedesktop_os_release().get('ID')=='ubuntu' and platform.machine()=='x86_64' and Path('/run/systemd/system').is_dir(),'UBUNTU_VM_REQUIRED')
    p.need(not Path('/opt/terminal-manager-r32').exists(),'REFERENCE_HOST_FORBIDDEN')
    lab=Path(a.lab).resolve();pub=lab/'lab-public.pem';old,op=p.verify_stage(lab/'final',pub,lab/'final.sig');new,np=p.verify_stage(lab/'recovery-fixed',pub,lab/'recovery-fixed.sig');l.validate_update(old,new,op,np);l.verify_installed(Path('/'),old)
    # Load exact verified recovery policy bytes, not a path chosen by an MCP request.
    scope={'__name__':'verified_recovery_policy'};exec(compile(new['broker/local_policy.py'],'verified_recovery_policy','exec'),scope)
    def confirm(data):
        print(json.dumps(data,indent=2));return input('Digita ARCHIVIA REBOOT INHIBITED: ')=='ARCHIVIA REBOOT INHIBITED'
    with l.local_lock():
        p.need(l.state(l.TRANSPORT)=='inactive' and no_clients(pwd.getpwnam(p.ACCOUNT).pw_uid),'ISOLATED_IDLE_VM_REQUIRED')
        verify_revoked();p.need(input('Digita AGGIORNA RECOVERY VM: ')=='AGGIORNA RECOVERY VM','CANCELLED')
        ack=scope['acknowledge'](Path(p.STATE[0]),Path(p.POLICY[0]),Path(p.POLICY[1]),a.nonce,Path('/proc/sys/kernel/random/boot_id').read_text().strip(),confirm);print(json.dumps(ack),flush=True)
        print(json.dumps(l.update(Path('/'),old,new,op,np,idle=lambda:no_clients(pwd.getpwnam(p.ACCOUNT).pw_uid))),flush=True)
        verify_revoked();r=call('maintenance_status',{'nonce':a.nonce});p.need(r['state']=='failed_acknowledged' and r['result']['local_acknowledgment']['original_state']=='failed','ACK_RECEIPT_MISSING')
        plan=call('maintenance_preview',{'action':'apt_cache_clean'});p.need(plan['apply_enabled'] is False,'RECOVERY_NOT_REVOKED')
        print(json.dumps({'state':'RECOVERY_UPDATE_PASS_SCOPED','receipt':r,'new_preview_while_revoked':True,'delegation_enabled':False},indent=2))
if __name__=='__main__':
    try:main()
    except Exception as e:sys.exit('RECOVERY_HOLD: '+str(e))
