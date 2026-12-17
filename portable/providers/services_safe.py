"""Fixed-list, non-privileged service observations. No logs, unit source, descriptions, paths or identifiers."""
import subprocess
from pathlib import Path

UNITS = {
    'terminal_manager_transport': 'tmr32-portable.service',
    'maintenance_socket': 'tmr32-a5-maintenance.socket',
    'maintenance_broker': 'tmr32-a5-maintenance.service',
    'history_timer': 'tmr32-portable-history.timer',
    'desktop_agent_socket': 'tmr32-a6-gui.socket',
    'network_manager': 'NetworkManager.service',
    'network_resolver': 'systemd-resolved.service',
    'ssh': 'ssh.service',
    'apt_daily': 'apt-daily.timer',
    'apt_upgrade': 'apt-daily-upgrade.timer',
    'tailscale': 'tailscaled.service',
}
FIELDS = ('LoadState','ActiveState','SubState','Result')
ALLOWED = {
    'LoadState': {'loaded','not-found','masked','error','stub','merged','bad-setting','transient'},
    'ActiveState': {'active','inactive','failed','activating','deactivating','reloading','maintenance','refreshing'},
    'SubState': {'running','exited','dead','failed','waiting','start','stop','stop-sigterm','stop-sigkill',
                 'auto-restart','activating','deactivating','listening','mounted','plugged','unknown'},
    'Result': {'success','exit-code','signal','timeout','core-dump','start-limit-hit','resources','dependency','protocol','watchdog','oom-kill'},
}


def _run(argv,timeout=4):
    try:
        p=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,text=True,encoding='utf-8',errors='replace',
            timeout=timeout,check=False,env={'PATH':'/usr/bin:/bin','LC_ALL':'C','LANG':'C'})
        if p.returncode!=0 or len(p.stdout)>16384:
            return None
        return p.stdout
    except (OSError,subprocess.TimeoutExpired,ValueError):
        return None


def unit_status(alias):
    if alias not in UNITS:
        raise ValueError('unlisted unit')
    output=_run(['/usr/bin/systemctl','show','--no-pager',
                 '--property=LoadState,ActiveState,SubState,Result',UNITS[alias]])
    values={}
    if output is None:
        return {'load_state':'unknown','active_state':'unknown','sub_state':'unknown','result':'unknown'}
    for line in output.splitlines():
        if '=' not in line: continue
        key,value=line.split('=',1)
        if key in FIELDS:
            values[key]=value if value in ALLOWED[key] else 'unknown'
    return {key:values.get(orig,'unknown') for key,orig in (
        ('load_state','LoadState'),('active_state','ActiveState'),
        ('sub_state','SubState'),('result','Result'))}


def failed_count():
    output=_run(['/usr/bin/systemctl','list-units','--failed','--all',
                 '--no-legend','--plain','--no-pager'])
    if output is None:
        return None
    # Count only; never return names or descriptions.
    # systemctl --plain --no-legend emits UNIT LOAD ACTIVE SUB DESCRIPTION.
    # Count every failed unit type, not only services/timers/mounts.
    rows=[line.split(None,4) for line in output.splitlines() if line.strip()]
    if any(len(row)<4 or row[2]!='failed' for row in rows):return None
    return min(len(rows),10000)


def vbox_process_observed():
    """The existence of VBoxHeadless does NOT identify which VM is running."""
    try:
        paths=Path('/proc').iterdir()
    except OSError:
        return None
    scanned=0
    read_ok=0
    try:
        for path in paths:
            if not path.name.isdecimal():continue
            scanned+=1
            if scanned>131072:break
            try:
                with (path/'comm').open('rt',encoding='ascii',errors='replace') as f:
                    comm=f.read(64).strip()
                read_ok+=1
                if comm=='VBoxHeadless':
                    return True
            except (OSError,UnicodeError):
                continue
    except OSError:
        return None
    return False if read_ok>0 else None
