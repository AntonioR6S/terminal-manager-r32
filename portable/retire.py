#!/usr/bin/python3
"""Local uninstall/reinstall retaining state, dedicated account and transport config.
Only the exact signed portable runtime is removed. Reinstall uses that same stage.
No automatic transport restart or delegation; not a purge or schema migration.
"""
import argparse, hashlib, json, os, pwd, grp, stat, subprocess, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import provision as p
import lifecycle as l

UNITS=(l.TRANSPORT,p.SOCKET,p.SERVICE,p.GUI_SOCKET,p.GUI_SERVICE,p.HISTORY_TIMER,p.HISTORY_SERVICE)
MARKER='retained-install.json'

def need(ok,why):p.need(ok,why)
def marker(root):return p.path_at(root,p.POLICY[0]+'/'+MARKER)
def fingerprint(files):
    need(set(files)==p.NAMES,'FILE_SET')
    return hashlib.sha256(json.dumps({n:hashlib.sha256(b).hexdigest() for n,b in sorted(files.items())},sort_keys=True,separators=(',',':')).encode()).hexdigest()

def boundary(root,uid,gid):
    need(type(uid) is int and uid>0 and type(gid) is int and gid>0,'SERVICE_IDENTITY')
    need(not os.path.lexists(p.path_at(root,'/opt/terminal-manager-r32')),'REFERENCE_INSTALLATION_CONFLICT')
    for d in p.DIRS:
        q=p.path_at(root,d);p.safe_parent(q)
        s=q.lstat();owner=(uid,gid) if d==p.STATE[1] else (0,0)
        mode=0o700 if d in p.STATE or d==p.POLICY[0] else 0o755
        need(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid)==owner and stat.S_IMODE(s.st_mode)==mode,'RETAINED_DIRECTORY:'+d)

def record(files,uid,gid):
    return (json.dumps({'schema':'tmr32-retained-v1','stage_digest':fingerprint(files),'uid':uid,'gid':gid},sort_keys=True)+'\n').encode()

def inspect(root,files):
    present=[]
    for n,b in sorted(files.items()):
        q=l.target(root,n)
        if os.path.lexists(q):
            need(l.checked(q,l.mode(n))==b,'FOREIGN_FILE:'+n);present.append(n)
    return present

def revoke_all(root):
    l.revoke(root)
    # Disable separate local confirmation as well, keep its standing action config.
    q=p.path_at(root,p.POLICY[0]+'/allow-local-confirmation')
    if os.path.lexists(q):
        need(l.checked(q,0o600)==b'enabled\n','CONFIRM_MARKER');q.unlink()

def no_clients(uid):
    # Dedicated account, no manual frontend sessions may survive the stop.
    for q in Path('/proc').iterdir():
        if not q.name.isdecimal():continue
        try:
            with (q/'status').open() as f:
                for line in f:
                    if line.startswith('Uid:'):
                        if uid in map(int,line.split()[1:]):return False
                        break
        except FileNotFoundError:continue
    return True

def unit_properties(name):
    # Missing unit files are expected after uninstall, even if systemctl
    # reports a nonzero exit. Never equate a failed manager connection with absence.
    need(name in UNITS,'UNIT_SCOPE')
    r=subprocess.run(['/usr/bin/systemctl','show','--property=LoadState,ActiveState,UnitFileState',name],env=p.ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
    props=dict(line.split('=',1) for line in r.stdout.decode().splitlines() if '=' in line)
    need(props.get('LoadState')=='not-found' or r.returncode==0 and props.get('LoadState')=='loaded','UNIT_QUERY_UNAVAILABLE')
    return props

def retained_active(name):
    props=unit_properties(name)
    if props.get('LoadState')=='not-found':return 'inactive'
    need(props.get('ActiveState') in ('active','inactive','failed','activating','deactivating'),'UNIT_STATE_UNKNOWN')
    return props['ActiveState']

def is_disabled(name):
    props=unit_properties(name)
    return props.get('LoadState')=='not-found' or props.get('UnitFileState') in ('disabled','static')

def quiesce(root,uid,control,active,disabled,idle):
    epoch=p.path_at(root,p.POLICY[0]+'/delegation-generation')
    if os.path.lexists(epoch):revoke_all(root)
    before=l.ledger(root)
    revoke_all(root)
    if active(l.TRANSPORT)!='inactive':control('stop',l.TRANSPORT)
    need(active(l.TRANSPORT)=='inactive','TRANSPORT_NOT_STOPPED')
    for unit in (p.HISTORY_TIMER,p.HISTORY_SERVICE):
        if active(unit)!='inactive':control('stop',unit)
        need(active(unit)=='inactive','HISTORY_NOT_STOPPED')
    need(idle(uid),'LOCAL_CLIENTS_ACTIVE')
    need(l.ledger(root)==before,'LEDGER_CHANGED_OR_BUSY')
    control('stop',p.SOCKET);need(active(p.SOCKET)=='inactive','SOCKET_NOT_STOPPED')
    need(l.ledger(root)==before,'LEDGER_CHANGED_OR_BUSY')
    control('stop',p.SERVICE);need(active(p.SERVICE)=='inactive','BROKER_NOT_STOPPED')
    need(l.ledger(root)==before,'LEDGER_CHANGED_OR_BUSY')
    for unit in (p.GUI_SOCKET,p.GUI_SERVICE):
        if active(unit)!='inactive':control('stop',unit)
        need(active(unit)=='inactive','GUI_NOT_STOPPED')
    control('disable',l.TRANSPORT,p.SOCKET,p.GUI_SOCKET,p.HISTORY_TIMER)
    need(all(disabled(n) for n in UNITS),'UNIT_STILL_ENABLED')
    return before

def uninstall(root,files,uid,gid,*,control=l.ctl,active=retained_active,disabled=is_disabled,idle=no_clients):
    root=Path(root);boundary(root,uid,gid);m=marker(root)
    need(not os.path.lexists(m),'ALREADY_RETAINED_USE_REINSTALL')
    l.verify_installed(root,files)
    before=quiesce(root,uid,control,active,disabled,idle)
    l.verify_installed(root,files)
    # Durable record written before deleting code. Interrupted removal can be
    # recovered by reinstalling the same signed stage, never by deleting state.
    l.atomic(m,record(files,uid,gid),0o600)
    for n in sorted(files):
        q=l.target(root,n);need(l.checked(q,l.mode(n))==files[n],'FOREIGN_FILE:'+n);q.unlink()
    control('daemon-reload');need(not inspect(root,files),'STATIC_FILES_REMAIN')
    need(l.ledger(root)==before,'RECEIPTS_CHANGED')
    return {'state':'uninstalled_state_retained','removed_files':len(files),'delegation_enabled':False,'transport_started':False}

def reinstall(root,files,uid,gid,*,control=l.ctl,active=retained_active,disabled=is_disabled,idle=no_clients,health=p.health):
    root=Path(root);boundary(root,uid,gid);m=marker(root)
    need(l.checked(m,0o600)==record(files,uid,gid),'RETAINED_STAGE_OR_IDENTITY_MISMATCH')
    present=inspect(root,files)
    # The marker is retained until success; a failed health check leaves a
    # recoverable, disabled installation and never removes preserved state.
    need(all(active(n)=='inactive' for n in UNITS),'RETAINED_UNITS_ACTIVE')
    need(all(disabled(n) for n in UNITS),'RETAINED_UNITS_ENABLED')
    need(idle(uid),'LOCAL_CLIENTS_ACTIVE')
    before=l.ledger(root);revoke_all(root)
    try:
        for n in sorted(set(files)-set(present)):
            q=l.target(root,n);p.safe_parent(q)
            fd=os.open(q,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,l.mode(n))
            with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),l.mode(n));f.write(files[n]);f.flush();os.fsync(f.fileno())
        l.verify_installed(root,files);control('daemon-reload');control('start',p.SOCKET)
        health();need(active(p.SOCKET)=='active','SOCKET_NOT_ACTIVE')
        need(l.ledger(root)==before,'RECEIPTS_CHANGED')
        control('enable',p.SOCKET);need(not disabled(p.SOCKET),'SOCKET_NOT_ENABLED')
        m.unlink()
        return {'state':'reinstalled_revoked','restored_files':len(files)-len(present),'delegation_enabled':False,'transport_started':False}
    except BaseException:
        control('stop',p.SOCKET,p.SERVICE);control('disable',p.SOCKET)
        raise

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('action',choices=['uninstall','reinstall']);ap.add_argument('stage');ap.add_argument('trusted_public_key');ap.add_argument('signature');ap.add_argument('--apply-candidate',action='store_true');a=ap.parse_args()
    need(os.getuid()==os.geteuid()==0,'LOCAL_ROOT_REQUIRED')
    files,_=p.verify_stage(a.stage,a.trusted_public_key,a.signature)
    u=pwd.getpwnam(p.ACCOUNT);need(u.pw_gid==grp.getgrnam(p.ACCOUNT).gr_gid,'SERVICE_IDENTITY')
    root=Path('/');boundary(root,u.pw_uid,u.pw_gid)
    if a.action=='uninstall':l.verify_installed(root,files)
    else:need(l.checked(marker(root),0o600)==record(files,u.pw_uid,u.pw_gid),'RETAINED_STAGE_OR_IDENTITY_MISMATCH');inspect(root,files)
    if not a.apply_candidate:
        print(json.dumps({'state':'PLAN_ONLY','action':a.action,'preserve_state':True,'preserve_transport_config':True,'files':len(files)}));return
    need(sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_TTY_REQUIRED')
    phrase='DISINSTALLA PORTABLE' if a.action=='uninstall' else 'REINSTALLA PORTABLE'
    with l.local_lock():
        need(input('Digita '+phrase+': ')==phrase,'CANCELLED')
        print(json.dumps((uninstall if a.action=='uninstall' else reinstall)(root,files,u.pw_uid,u.pw_gid)))
if __name__=='__main__':
    if Path(__file__).resolve().is_relative_to('/usr/lib/terminal-manager-r32'):
        sys.exit('USE_TRUSTED_TMR32_ADMIN_CLI')
    try:main()
    except Exception as e:sys.exit('PORTABLE_RETIRE_HOLD: '+str(e))
