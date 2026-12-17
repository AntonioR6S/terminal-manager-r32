#!/usr/bin/env python3
"""Read-only discovery for a future Ubuntu/systemd installer; no installation."""
import argparse,json,os,platform,pwd,shutil,subprocess
from pathlib import Path
REQUIRED=('python3','systemctl','openssl','apt-get','dpkg-query')
OPTIONAL=('VBoxManage','google-chrome-stable','google-chrome','smartctl','sensors','tailscale')
UNITS=('home-assistant-vm.service','mini-pc-monitor.service','mini-pc-monitor.timer')

def supported_os(release):
    """Preserve Ubuntu scope; admit only the Mint 22.3 Noble lab candidate."""
    if release.get('ID') == 'ubuntu':
        return True
    return (release.get('ID') == 'linuxmint'
            and release.get('VERSION_ID') == '22.3'
            and release.get('VERSION_CODENAME') == 'zena'
            and release.get('UBUNTU_CODENAME') == 'noble'
            and 'ubuntu' in release.get('ID_LIKE', '').split())

def profile(*,release,machine,systemd,user,which,unit_loaded):
    if user.pw_uid<=0 or not Path(user.pw_dir).is_absolute():raise ValueError('NON_ROOT_OPERATOR_REQUIRED')
    found={name:bool(which(name)) for name in REQUIRED+OPTIONAL}
    supported=supported_os(release) and machine in ('x86_64','amd64') and systemd
    return {'schema':'tmr32-portable-preflight-v1','os':release.get('ID','unknown'),
        'version':release.get('VERSION_ID','unknown'),'architecture':machine,'systemd':bool(systemd),
        'operator':{'name':user.pw_name,'uid':user.pw_uid,'gid':user.pw_gid,'home':user.pw_dir,'runtime':f'/run/user/{user.pw_uid}'},
        'required':{n:found[n] for n in REQUIRED},'optional':{n:found[n] for n in OPTIONAL},
        'optional_units':{n:bool(unit_loaded(n)) if systemd else False for n in UNITS},
        'preflight_ready':supported and all(found[n] for n in REQUIRED),
        'installation_authorized':False,'installable_release_available':False}

def unit_loaded(name):
    if name not in UNITS:raise ValueError('UNKNOWN_UNIT')
    try:
        p=subprocess.run(['/usr/bin/systemctl','show','--property=LoadState','--value',name],capture_output=True,timeout=4,check=False,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        return p.returncode==0 and p.stdout.strip()==b'loaded'
    except (OSError,subprocess.TimeoutExpired):return False

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--operator',help='Existing non-root local account; required if run as root');a=p.parse_args()
    try:
        user=pwd.getpwnam(a.operator) if a.operator else pwd.getpwuid(os.getuid())
        release=platform.freedesktop_os_release()
        x=profile(release=release,machine=platform.machine(),systemd=Path('/run/systemd/system').is_dir(),user=user,which=shutil.which,unit_loaded=unit_loaded)
    except (KeyError,ValueError,OSError) as exc:
        p.exit(2,f'Preflight unavailable: {exc}\n')
    print(json.dumps(x,indent=2,sort_keys=True));return 0 if x['preflight_ready'] else 2
if __name__=='__main__':raise SystemExit(main())
