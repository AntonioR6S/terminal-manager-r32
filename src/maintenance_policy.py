"""G112-A5 offline policy/command core. No CLI, no live installation, no shell.
All host effects require a future authenticated broker and an independently
verified operator grant. This module does not grant authorization itself.
"""
from dataclasses import dataclass
from host_profile import current
P=current(); VM_SERVICE=P['vm']['service'] if P['vm'] else 'tmr32-not-configured.service'
import hashlib, json, re, subprocess

@dataclass(frozen=True)
class Action:
    preview: tuple[str, ...] | None
    apply: tuple[str, ...] | None
    risk: str
    note: str

APT='/usr/bin/apt-get'
SYS='/usr/bin/systemctl'
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive','SYSTEMD_PAGER':'cat','SYSTEMD_COLORS':'0'}
# No user-supplied executable, flag, path, unit, package, or shell fragment.
ACTIONS={
 'apt_refresh':Action(None,(APT,'-o','APT::Update::Error-Mode=any','update'),'write','Refresh package index; no package installation requested.'),
 'apt_cache_clean':Action(None,(APT,'clean'),'write','Remove downloaded APT archives only.'),
 'ubuntu_upgrade':Action((APT,'-s','--no-remove','-o','APT::Get::Upgrade-Allow-New=false','upgrade'),(APT,'-y','--no-remove','-o','APT::Get::Upgrade-Allow-New=false','upgrade'),'disruptive','Authorization covers the actual APT resolver at dispatch, not exact preview versions. No package removals or new dependencies requested; packages may restart services. Existing trusted APT sources and hooks apply.'),
 'autoremove_preview':Action((APT,'-s','autoremove'),None,'read','Review unused packages only; execution deliberately unavailable.'),
 'security_upgrade':Action(('/usr/bin/unattended-upgrade','--dry-run'),('/usr/bin/unattended-upgrade',),'disruptive','Existing native policy required; verify effective origins and reboot settings at integration.'),
 'ha_service_status':Action((SYS,'show','--no-pager','--property=LoadState,ActiveState,SubState',VM_SERVICE),None,'read','Fixed HA VM service only.'),
 'ha_service_restart':Action((SYS,'show','--no-pager','--property=LoadState,ActiveState,SubState',VM_SERVICE),(SYS,'restart',VM_SERVICE),'disruptive','HA interruption; service identity/health must be validated before deployment.'),
 'package_install_ncdu':Action((APT,'-s','--no-remove','--no-install-recommends','install','ncdu'),(APT,'-y','--no-remove','--no-install-recommends','install','ncdu'),'disruptive','Install fixed optional ncdu from configured trusted APT sources, including necessary dependencies; actual resolver authorized, preview advisory.'),
 'package_remove_ncdu':Action(('/usr/bin/dpkg-query','-W','-f=${db:Status-Status}\n','ncdu'),('/usr/bin/dpkg','--remove','ncdu'),'disruptive','Remove ncdu only, no purge or forced dependency removal; dpkg may refuse.'),
 'backup_security_policy':Action(None,('internal:backup-security-policy',),'disruptive','Save only the known managed security policy locally; never overwrite a backup or return its content.'),
 'restore_security_policy':Action(None,('internal:restore-security-policy',),'disruptive','Restore only the known managed security policy from its verified local backup if missing; never overwrite existing configuration.'),
 'ha_service_start':Action((SYS,'show','--no-pager','--property=LoadState,ActiveState,SubState',VM_SERVICE),(SYS,'start',VM_SERVICE),'disruptive','Fixed HA VM service start; requires specific signed authorization, systemd postcheck only.'),
 'ha_service_stop':Action((SYS,'show','--no-pager','--property=LoadState,ActiveState,SubState',VM_SERVICE),(SYS,'stop',VM_SERVICE),'disruptive','Fixed HA VM service stop; requires specific signed authorization, systemd postcheck only.'),
 'host_reboot':Action(None,(SYS,'--no-block','reboot'),'disruptive','Signed reboot request; boot change observed after reconnect is not proof of cause. Home Assistant and remote access interrupted.'),
}
import migration_actions as a6
for name in sorted(a6.EFFECT_NAMES):
    ACTIONS[name]=Action(('internal:a6-preview',name),('internal:a6-effect',name),'disruptive',a6.NOTES[name])
class Denied(ValueError): pass

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()

def action(name):
    if type(name) is not str or name not in ACTIONS: raise Denied('UNKNOWN_ACTION')
    return ACTIONS[name]

def preview(name, run):
    a=action(name)
    observed=None
    if a.preview is not None:
        code, raw=run(a.preview,True)
        if code!=0 or type(raw) is not bytes or len(raw)>2_000_000: raise Denied('PREVIEW_FAILED')
        observed={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
        if name in a6.EFFECT_NAMES:
            observed['state']=json.loads(raw)
        elif name in ('ubuntu_upgrade','autoremove_preview','package_install_ncdu'):
            counts={key:0 for key in ('Inst','Remv','Conf')}
            packages=[]
            for line in raw.decode('utf-8','replace').splitlines():
                fields=line.split()
                if fields and fields[0] in counts:
                    counts[fields[0]]+=1
                    if len(fields)>1 and re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?',fields[1]):
                        packages.append({'operation':fields[0],'package':fields[1]})
                    else: raise Denied('UNPARSED_PACKAGE_PLAN')
            if name in ('ubuntu_upgrade','package_install_ncdu') and counts['Remv']: raise Denied('REMOVAL_IN_UPGRADE')
            observed.update(counts=counts,packages=packages)
        elif name=='package_remove_ncdu':
            if raw.strip()!=b'installed': raise Denied('PACKAGE_NOT_INSTALLED')
            observed['installed']=True
        elif name.startswith('ha_service_'):
            states=dict(line.split('=',1) for line in raw.decode('utf-8','strict').splitlines() if '=' in line)
            if states.get('LoadState')!='loaded': raise Denied('SERVICE_NOT_LOADED')
            observed['state']={k:states.get(k) for k in ('LoadState','ActiveState','SubState')}
    return {'schema':'tmr32-a5-plan-v1','action':name,'risk':a.risk,'note':a.note,'applicable':a.apply is not None,'observed':observed}

def validate_plan(plan):
    if type(plan) is not dict or set(plan)!={'schema','action','risk','note','applicable','observed'}: raise Denied('INVALID_PLAN')
    a=action(plan['action'])
    if plan['schema']!='tmr32-a5-plan-v1' or plan['risk']!=a.risk or plan['note']!=a.note or type(plan['applicable']) is not bool or plan['applicable']!=(a.apply is not None): raise Denied('INVALID_PLAN')
    return a

def plan_digest(plan):
    validate_plan(plan);return hashlib.sha256(canonical(plan)).hexdigest()

def resolve_apply(plan,run):
    """Resolve only the fixed argv after re-preview; does NOT authorize or execute.
    Caller must independently authenticate grant, enforce TTL/nonce/job state,
    acquire concurrency controls and satisfy action-specific preconditions.
    Re-preview is not an APT transaction lock; race remains a live integration limit.
    """
    a=validate_plan(plan)
    if a.apply is None: raise Denied('READ_ONLY_ACTION')
    if canonical(preview(plan['action'],run))!=canonical(plan): raise Denied('PLAN_CHANGED')
    return a.apply

def run_preview(argv,read_only):
    """Bounded local preview adapter, not called in tests or via MCP yet."""
    if read_only is not True or argv not in {a.preview for a in ACTIONS.values() if a.preview is not None}: raise Denied('NOT_FIXED_PREVIEW')
    r=subprocess.run(argv,env=ENV,cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60,check=False)
    return r.returncode,r.stdout
