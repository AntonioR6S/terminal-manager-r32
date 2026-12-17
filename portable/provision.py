#!/usr/bin/python3
"""Fresh-host installer candidate. Local root only; no upgrade of existing hosts.
Manifest signed by a locally trusted Ed25519 key. No remote transport provisioning.
Use only after release review; this candidate has no live Ubuntu acceptance.
"""
import argparse, hashlib, json, os, platform, pwd, grp, shutil, stat, subprocess, sys, tempfile
from pathlib import Path
DOMAIN=b'TMR32-FRESH-CANDIDATE-V1\0'
DEST={'broker':'/opt/tmr32-g112a6-fix2','frontend':'/opt/tmr32-portable','units':'/etc/systemd/system'}
BROKER_FILES=set('broker.py chrome_contract.py diagnostic_contract.py gui_agent.py gui_client.py maintenance_grant.py maintenance_policy.py mcp_adapter.py migration_actions.py profile_contract.py host_profile.py standing_policy.py operator_approval.py smart_summary.py system_errors.py local_policy.py host-settings.json deployment-public.pem'.split())
FRONT_FILES=set('frontend.py transport.py configure_transport.py mcp-frontend registry.py mcp_adapter.py system_resources.py system_info.py diagnostic_hardware.py hardware_health.py hardware_safe.py diagnostic_processes.py performance_diagnostics.py performance_safe.py network_extended_diagnostics.py diagnostic_services.py services_safe.py system_errors.py'.split())
GUI_SOCKET='tmr32-a6-gui.socket';GUI_SERVICE='tmr32-a6-gui.service'
HISTORY_TIMER='tmr32-portable-history.timer';HISTORY_SERVICE='tmr32-portable-history.service'
OPTIONAL_UNITS={GUI_SOCKET,GUI_SERVICE,HISTORY_TIMER,HISTORY_SERVICE}
UNIT_FILES={'tmr32-a5-maintenance.service','tmr32-a5-maintenance.socket','tmr32-portable.service'}|OPTIONAL_UNITS
NAMES={f'{g}/{n}' for g,files in [('broker',BROKER_FILES),('frontend',FRONT_FILES),('units',UNIT_FILES)] for n in files}
PREVIOUS_NAMES=NAMES-{'units/'+n for n in OPTIONAL_UNITS}
PREDECESSOR_NAMES=PREVIOUS_NAMES-{'broker/smart_summary.py','broker/system_errors.py'}
SUPPORTED_FILE_SETS=(NAMES,PREVIOUS_NAMES,PREDECESSOR_NAMES)
SOCKET='tmr32-a5-maintenance.socket';SERVICE='tmr32-a5-maintenance.service';ACCOUNT='tmr32diag'
STATE=('/var/lib/tmr32-a5-maintenance','/var/lib/tmr32-delegated')
POLICY=('/etc/tmr32-a5-maintenance','/etc/tmr32-delegated','/etc/tmr32-portable')
DIRS=(DEST['broker'],DEST['frontend'],*STATE,*POLICY)
ENV={'PATH':'/usr/bin:/usr/sbin:/bin:/sbin','LC_ALL':'C','SYSTEMD_COLORS':'0','SYSTEMD_PAGER':'cat'}

def need(ok,why):
    if not ok:raise ValueError(why)

def readfile(p,limit=262144):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_size<=limit,'PACKAGE_FILE_SCOPE')
        b=f.read(limit+1);need(len(b)==s.st_size,'PACKAGE_FILE_SIZE');return b

def verify_stage(stage,trusted_key,signature,*,allow_predecessor=False):
    stage=Path(stage);raw=readfile(stage/'FRESH_MANIFEST.json');pub=readfile(Path(trusted_key),512);sig=readfile(Path(signature),64)
    need(len(sig)==64,'SIGNATURE_SIZE')
    with tempfile.TemporaryDirectory() as t:
        t=Path(t);(t/'manifest').write_bytes(DOMAIN+raw);(t/'key').write_bytes(pub);(t/'sig').write_bytes(sig)
        r=subprocess.run(['/usr/bin/openssl','pkeyutl','-verify','-pubin','-inkey',str(t/'key'),'-rawin','-in',str(t/'manifest'),'-sigfile',str(t/'sig')],env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        need(r.returncode==0,'RELEASE_SIGNATURE_INVALID')
    m=json.loads(raw);need(m.get('schema')=='tmr32-fresh-core-v1' and set(m.get('files',{})) in (SUPPORTED_FILE_SETS if allow_predecessor else [NAMES]),'MANIFEST_SCOPE')
    files={}
    for n,h in m['files'].items():
        b=readfile(stage/n);need(hashlib.sha256(b).hexdigest()==h,'PAYLOAD_DIGEST:'+n);files[n]=b
    need(files['broker/deployment-public.pem']==pub,'LOCAL_KEY_MISMATCH')
    p=json.loads(files['broker/host-settings.json']);need(p.get('schema')=='tmr32-local-profile-v1' and p.get('signer_sha256')==hashlib.sha256(pub).hexdigest(),'PROFILE_PIN')
    # Revalidate local signed profile and fixed optional unit templates.
    src=Path(__file__).resolve().parents[1]/'src';sys.path.insert(0,str(src))
    from host_profile import validate
    validate(p);need(p['apt_policy_sha256'] is None,'APT_POLICY_NOT_SUPPORTED')
    if set(files)==NAMES:
        check_optional_units(files,p)
    else:need(all(p[n] is None for n in ('vm','monitor','chrome')),'OPTIONAL_PREDECESSOR_NOT_SUPPORTED')
    return files,p

def check_optional_units(files,profile):
    for n in OPTIONAL_UNITS:
        text=(Path(__file__).resolve().parent/n).read_text()
        if n==GUI_SERVICE:text=text.replace('@OPERATOR_UID@',str(profile['operator']['uid'])).replace('@OPERATOR_GID@',str(profile['operator']['gid']))
        need(files.get('units/'+n)==text.encode(),'OPTIONAL_UNIT_BINDING:'+n)

def path_at(root,abs_path):return root/abs_path.lstrip('/')
def existing(root):
    paths=(*DIRS,*(DEST['units']+'/'+n for n in UNIT_FILES),'/run/tmr32-a5-maintenance.sock','/run/tmr32-a6-gui.sock','/opt/terminal-manager-r32')
    return sorted(p for p in paths if os.path.lexists(path_at(root,p)))

def safe_parent(p):
    for q in (p.parent,*p.parent.parents):
        s=q.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'UNSAFE_INSTALL_ANCESTRY:'+str(q))

def write_new(p,b):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
    with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())

def copy_new(root,files,uid,gid,created,*,check_parent=safe_parent):
    """Filesystem portion, testable against disposable root. No unit execution."""
    root=Path(root);need(set(files)==NAMES,'FILE_SET');need(not existing(root),'EXISTING_INSTALLATION')
    for d in DIRS:
        p=path_at(root,d);check_parent(p);mode=0o700 if d in STATE or d==POLICY[0] else 0o755;p.mkdir(mode=mode);created.append(p);p.chmod(mode)
        if d==STATE[1]:os.chown(p,uid,gid)
    for n,b in sorted(files.items()):
        g,f=n.split('/');p=path_at(root,DEST[g]+'/'+f);check_parent(p)
        # Append only after exclusive open succeeds, avoiding removal of pre-existing files.
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644);created.append(p)
        with os.fdopen(fd,'wb') as stream:os.fchmod(stream.fileno(),0o755 if n=='frontend/mcp-frontend' else 0o644);stream.write(b);stream.flush();os.fsync(stream.fileno())

def rollback_created(created):
    # No operation can run before acceptance: markers deliberately absent.
    # Do not silently erase runtime state; rmdir leaves nonempty dirs for inspection.
    leftovers=[]
    for p in reversed(created):
        try:
            if p.is_dir() and not p.is_symlink():p.rmdir()
            else:p.unlink(missing_ok=True)
        except OSError:leftovers.append(str(p))
    return leftovers

def run(argv,timeout=30):
    return subprocess.run(argv,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=True)

def live_preflight(profile):
    need(os.getuid()==os.geteuid()==0,'ROOT_REQUIRED')
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
    from portable_preflight import supported_os
    need(supported_os(platform.freedesktop_os_release()) and platform.machine()=='x86_64' and Path('/run/systemd/system').is_dir(),'SUPPORTED_SYSTEMD_X86_64_REQUIRED')
    need(not existing(Path('/')),'EXISTING_INSTALLATION')
    for n in ('python3','systemctl','openssl','apt-get','dpkg-query','useradd','userdel','runuser'):
        need(shutil.which(n,path=ENV['PATH']) is not None,'MISSING:'+n)
    need(shutil.which('/usr/bin/setpriv') is not None,'MISSING:setpriv')
    for lookup in (pwd.getpwnam,grp.getgrnam):
        try:lookup(ACCOUNT)
        except KeyError:pass
        else:raise ValueError('SERVICE_ACCOUNT_EXISTS')
    o=profile['operator'];p=pwd.getpwnam(o['name']);need((p.pw_uid,p.pw_gid,p.pw_dir)==(o['uid'],o['gid'],o['home']) and p.pw_uid not in (0,65534),'OPERATOR_PROFILE_MISMATCH')
    for d in (*DIRS,DEST['units']+'/x'):safe_parent(Path(d))
    optional_preflight(profile)

def optional_preflight(profile):
    # Optional targets are selected locally before signing, not by MCP.
    vm,mon,chrome=(profile[n] for n in ('vm','monitor','chrome'))
    def loaded(unit,fields):
        need(not unit.startswith(('tmr32-','terminal-manager')),'RESERVED_UNIT')
        output=run(['/usr/bin/systemctl','show','--no-pager','--property='+','.join(fields),unit],timeout=10).stdout.decode('ascii')
        result=dict(x.split('=',1) for x in output.splitlines() if '=' in x)
        need(result.get('Id')==unit and result.get('LoadState')=='loaded','OPTIONAL_UNIT_NOT_LOADED');return result
    if vm:
        need(Path('/usr/bin/VBoxManage').is_file(),'VBOX_NOT_FOUND');loaded(vm['service'],('Id','LoadState'))
    if mon:
        m=loaded(mon['service'],('Id','LoadState','Type','User'));t=loaded(mon['timer'],('Id','LoadState','Unit'))
        need(m.get('Type')=='oneshot' and m.get('User')==profile['operator']['name'] and t.get('Unit')==mon['service'],'MONITOR_UNIT_BINDING')
    if chrome:
        need(Path('/usr/bin/google-chrome').is_file(),'CHROME_NOT_FOUND')
        q=Path(chrome['bridge']);st=q.lstat();need(stat.S_ISREG(st.st_mode) and st.st_uid==profile['operator']['uid'] and st.st_size==chrome['bridge_size'],'CHROME_BRIDGE_SCOPE')
        need(hashlib.sha256(readfile(q,131072)).hexdigest()==chrome['bridge_sha256'],'CHROME_BRIDGE_PIN')

def health():
    req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'maintenance_capabilities','arguments':{}}}
    p=subprocess.run(['/usr/sbin/runuser','-u',ACCOUNT,'--','/usr/bin/setpriv','--no-new-privs',
                      '/usr/bin/python3','-I','-B',DEST['frontend']+'/frontend.py'],input=json.dumps(req).encode()+b'\n',stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV,timeout=30,check=True)
    data=json.loads(p.stdout);v=json.loads(data['result']['content'][0]['text']);need(not data['result'].get('isError') and len(v['actions'])==21 and not any(a['apply'] for a in v['actions'].values()) and v['root_shell'] is False,'BROKER_HEALTH')

def install(files,profile,*,confirmation_digest=None):
    os.umask(0o022)
    live_preflight(profile);need(sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_TTY_REQUIRED')
    phrase='INSTALLA PORTABLE'+(' '+confirmation_digest if confirmation_digest else '')
    need(input('Digita '+phrase+': ')==phrase,'CANCELLED')
    created=[];account=False;units=False;gui=profile['vm'] is not None or profile['chrome'] is not None
    try:
        run(['/usr/sbin/useradd','--system','--user-group','--no-create-home','--shell','/usr/sbin/nologin',ACCOUNT]);account=True
        u=pwd.getpwnam(ACCOUNT);need(u.pw_uid!=0 and u.pw_gid==grp.getgrnam(ACCOUNT).gr_gid,'SERVICE_IDENTITY')
        copy_new(Path('/'),files,u.pw_uid,u.pw_gid,created)
        units=True;run(['/usr/bin/systemctl','daemon-reload'])
        if gui:run(['/usr/bin/systemctl','enable','--now',GUI_SOCKET])
        run(['/usr/bin/systemctl','enable','--now',SOCKET]);health()
        print('FRESH_LOCAL_CORE=INSTALLED_REVOKED_TRANSPORT_NOT_CONFIGURED')
    except BaseException:
        if units:
            # Never remove code beneath a unit if stop cannot be confirmed.
            try:
                run(['/usr/bin/systemctl','stop',SOCKET,SERVICE]);run(['/usr/bin/systemctl','disable',SOCKET])
                if gui:run(['/usr/bin/systemctl','stop',GUI_SOCKET,GUI_SERVICE]);run(['/usr/bin/systemctl','disable',GUI_SOCKET])
            except Exception:
                print('HOLD_STOP_FAILED: preserve all files for local recovery',file=sys.stderr);raise
        leftovers=rollback_created(created)
        if units:
            try:run(['/usr/bin/systemctl','daemon-reload'])
            except Exception:leftovers.append('systemctl daemon-reload')
        if account and not leftovers:
            try:run(['/usr/sbin/userdel',ACCOUNT])
            except Exception:leftovers.append(ACCOUNT)
        print('FRESH_INSTALL_HOLD leftovers='+json.dumps(leftovers),file=sys.stderr);raise

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('stage');p.add_argument('trusted_public_key');p.add_argument('signature');p.add_argument('--apply-candidate',action='store_true');a=p.parse_args()
    files,profile=verify_stage(a.stage,a.trusted_public_key,a.signature)
    if a.apply_candidate:install(files,profile)
    else:print(json.dumps({'signature_verified':True,'files':len(files),'existing_conflicts':existing(Path('/')),'local_operator':profile['operator']['name'],'live_install_requested':False,'transport_configured':False,'status':'UNTESTED_CANDIDATE'},indent=2))
if __name__=='__main__':
    if Path(__file__).resolve().is_relative_to('/usr/lib/terminal-manager-r32'):
        sys.exit('USE_TRUSTED_TMR32_ADMIN_CLI')
    try:main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:sys.exit('HOLD: '+str(e))
