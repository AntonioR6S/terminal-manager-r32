#!/usr/bin/python3
"""Local, signed code-only update/rollback for the portable candidate.
Requires both signed stages under the same local key/profile. No arbitrary state migration,
account deletion, package action or transport credential change. No power-loss recovery.
"""
import argparse, contextlib, fcntl, hashlib, json, os, pwd, secrets, sqlite3, stat, sys, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import provision as p

TRANSPORT='tmr32-portable.service'
BLOCKED={'running','reboot_dispatched','unknown_after_restart','unknown_or_failed','failed','postcheck_failed'}
POLICY_MARKS=((p.POLICY[0],'allow-low-risk',0o600),(p.POLICY[1],'enabled',0o644))

def need(ok,why):p.need(ok,why)
def target(root,n):
    g,f=n.split('/');return p.path_at(root,p.DEST[g]+'/'+f)
def mode(n):return 0o755 if n=='frontend/mcp-frontend' else 0o644

def checked(path,expected_mode,limit=262144):
    path=Path(path);p.safe_parent(path)
    s=path.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==expected_mode,'INSTALLED_METADATA:'+str(path))
    return p.readfile(path,limit)

def verify_installed(root,files):
    need(set(files) in p.SUPPORTED_FILE_SETS,'FILE_SET')
    for n,b in sorted(files.items()):need(checked(target(root,n),mode(n))==b,'INSTALLED_DIGEST:'+n)
    for n in p.NAMES-set(files):need(not os.path.lexists(target(root,n)),'UNEXPECTED_STATIC_FILE:'+n)

def atomic(path,data,m):
    p.safe_parent(path)
    fd,tmp=tempfile.mkstemp(prefix='.tmr32-update-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),m);f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        d=os.open(path.parent,os.O_DIRECTORY|os.O_RDONLY);os.fsync(d);os.close(d)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)

# Exact reviewed same-schema transition from the previous 37-file candidate.
# Local signed profile/key and every state-bearing module remain byte-identical.
ADAPTER_OLD='82c2cf5de5b46b18f9cb394b211e0d00f87a353c707e966cb1691dc538d5d59d'
ADAPTER_NEW='0862619f22ea1efd75601df7d9cea868fb9aca35114c4482d14af7dd3893dd18'
DIAGNOSTIC_DELTA={
 'frontend/frontend.py':('26609e898de401b4e25260e5332eee1a4c967c7479720edc18e763609de5c960','34242ac93b3dbc3cc021041f8e79e752eeb2443626a726e8f834213e4f77b381'),
 'broker/migration_actions.py':('b5a3db43cdc3c67dbc0f5960f5d371de9880753e24627850b4ae13d2c32fada0','e8f9fa0c50a9e2ac0bdc250db241fe25db733ce0a69f66133eda50b5183782d5'),
 'broker/mcp_adapter.py':(ADAPTER_OLD,ADAPTER_NEW),
 'frontend/mcp_adapter.py':(ADAPTER_OLD,ADAPTER_NEW),
 'broker/smart_summary.py':(None,'2aacfc87803eae8f0eabd7d0d32f685e5bf4d564d8e173f0809d5d3c3cec2e6f'),
 'broker/system_errors.py':(None,'4234f799dc5f9fc7c36166500f72b361bd313e5b516de39d13741ac9d0636f58'),
}
INTEGRATION_DELTA={'broker/migration_actions.py': ('e8f9fa0c50a9e2ac0bdc250db241fe25db733ce0a69f66133eda50b5183782d5', '6f635ed39691bb8fbd50120fa9ec31790872b14f4e14484d22aa706b3e925df0'), 'broker/mcp_adapter.py': ('0862619f22ea1efd75601df7d9cea868fb9aca35114c4482d14af7dd3893dd18', '40df17a6020f1d57d6571d82ded985a292c5e2bfc3335a91c012005964118fe5'), 'frontend/mcp_adapter.py': ('0862619f22ea1efd75601df7d9cea868fb9aca35114c4482d14af7dd3893dd18', '40df17a6020f1d57d6571d82ded985a292c5e2bfc3335a91c012005964118fe5'), 'broker/local_policy.py': ('dc2ffdb4d26e158357613908a06739a4f12d5b5f2f62bc395b7e38e2ebdfcce3', '7fcb5e2429b44f22db6fe34bc5bd46bad465463c07d3a10e2557299fe0b4af91'), 'frontend/frontend.py': ('34242ac93b3dbc3cc021041f8e79e752eeb2443626a726e8f834213e4f77b381', '04d3587c87d44b10563e06c060bfa90e4bd6cfcda13cd60236db7fcf6940a021'), 'frontend/performance_diagnostics.py': ('828fcb363858d5c75ef2a5ca2b250e07c79181329d3a6018be9bd606b88758dc', '39f452539aa3a524419a1ca559aec20247e4b20b8682f98696cf2cf771cf7d00'), 'frontend/services_safe.py': ('aab909dde9fbf1962c615da2e3a99c6a335a2b74e00110e54d062da9edda518e', 'd8673e614ea1e15252ad606adc6a3b1c3499dfda71bea913e507518e0b42d9bd')}
RECOVERY_DELTA={'broker/broker.py': ('43bcb34d6c71be8df9f396b0471abb120e4feb2271308487f7afd677e1849425', '435e11fd18cd93a382448babd228d9c30d85e1b24ac6517a6fe542161e39ff2b'), 'broker/local_policy.py': ('7fcb5e2429b44f22db6fe34bc5bd46bad465463c07d3a10e2557299fe0b4af91', '9498f8a3105de079ef31305149a14009c83584d598593f72495ec0601558f5e0')}
# LAB-01: exact reversible RC2-3 -> RC2-4 policy bytes, no schema/argv changes.
PATH_FIX_FILE='broker/maintenance_policy.py'
PATH_FIX_DIGESTS=frozenset(('a30e03ea099f5e9f995093d09dada7d9365528d6633d036eaa92fd954a6d43cb','9c028ea779f307b25019aa12d2609c2ea682d0a6f596762cee42a541ad115282'))
NNP_FILE='frontend/mcp-frontend'
RC24_LAUNCHER='358d31ff6f9ac8932286461932ee317bdfd7c51b8bef44d64257d06aae0f9ba4'
RC25_LAUNCHER='a21b1fdc9258fae004e17478e9ccf9b13eb72448809ec247e262e8f5cc1d33ab'
# Sorted installed-name SHA256SUMS at dd4bc1a, excluding the launcher and local profile/key.
RC24_COMMON='ad0f7560e6b63925de411aa3b0615880ccb32692eaadef07488bc76e0740c4cc'

def digest(data):return None if data is None else hashlib.sha256(data).hexdigest()

def validate_nnp_transition(old,new,profile):
    need(all(profile[n] is None for n in ('vm','chrome','monitor','apt_policy_sha256')),'NNP_BASE_PROFILE_ONLY')
    need({digest(old[NNP_FILE]),digest(new[NNP_FILE])}=={RC24_LAUNCHER,RC25_LAUNCHER},'NNP_LAUNCHER_DIGEST')
    common={n:b for n,b in old.items() if n not in (NNP_FILE,'broker/host-settings.json','broker/deployment-public.pem')}
    gui='units/'+p.GUI_SERVICE
    operator=profile['operator']
    identity=f"\nUser={operator['uid']}\nGroup={operator['gid']}\n".encode()
    need(identity in common[gui],'NNP_GUI_IDENTITY')
    common[gui]=common[gui].replace(identity,b'\nUser=@OPERATOR_UID@\nGroup=@OPERATOR_GID@\n',1)
    sums=''.join(f'{digest(common[n])}  {n}\n' for n in sorted(common))
    need(digest(sums.encode())==RC24_COMMON,'NNP_RUNTIME_DIGEST')

def validate_update(old,new,oldprofile,newprofile):
    need(set(old) in p.SUPPORTED_FILE_SETS and set(new) in p.SUPPORTED_FILE_SETS,'FILE_SET')
    need(oldprofile==newprofile,'PROFILE_CHANGE_NOT_SUPPORTED')
    if set(old)!=set(new):
        prev,next_=(old,new) if len(old)<len(new) else (new,old)
        changed={n for n in set(old)|set(new) if old.get(n)!=new.get(n)}
        if set(prev)==p.PREDECESSOR_NAMES and set(next_)==p.PREVIOUS_NAMES:
            need(changed==set(DIAGNOSTIC_DELTA),'UNREVIEWED_DIAGNOSTIC_TRANSITION')
            need(all((digest(prev.get(n)),digest(next_.get(n)))==expected for n,expected in DIAGNOSTIC_DELTA.items()),'DIAGNOSTIC_TRANSITION_DIGEST')
        elif set(prev)==p.PREVIOUS_NAMES and set(next_)==p.NAMES:
            need(all(oldprofile[n] is None for n in ('vm','chrome','monitor')),'OPTIONAL_PROFILE_TRANSITION')
            need(changed==set(INTEGRATION_DELTA)|{'units/'+n for n in p.OPTIONAL_UNITS},'UNREVIEWED_INTEGRATION_TRANSITION')
            need(all((digest(prev.get(n)),digest(next_.get(n)))==expected for n,expected in INTEGRATION_DELTA.items()),'INTEGRATION_TRANSITION_DIGEST')
            p.check_optional_units(next_,newprofile)
        else:raise ValueError('UNSUPPORTED_VERSION_TRANSITION')
        return
    changed={n for n in old if old[n]!=new[n]}
    if NNP_FILE in changed:
        need(set(old)==p.NAMES and changed=={NNP_FILE},'UNREVIEWED_NNP_TRANSITION')
        validate_nnp_transition(old,new,oldprofile)
        return
    if set(old)==p.NAMES and changed=={PATH_FIX_FILE}:
        need(digest(old[NNP_FILE])==RC24_LAUNCHER,'PATH_FIX_LEGACY_LAUNCHER_ONLY')
        need(all(oldprofile[n] is None for n in ('vm','chrome','monitor','apt_policy_sha256')),'PATH_FIX_BASE_PROFILE_ONLY')
        need(frozenset((digest(old[PATH_FIX_FILE]),digest(new[PATH_FIX_FILE])))==PATH_FIX_DIGESTS,'PATH_FIX_TRANSITION_DIGEST')
        return
    if set(old)==p.NAMES and changed==set(RECOVERY_DELTA):
        need(all(oldprofile[n] is None for n in ('vm','chrome','monitor')),'RECOVERY_BASE_PROFILE_ONLY')
        need(all((digest(old[n]),digest(new[n]))==expected for n,expected in RECOVERY_DELTA.items()),'RECOVERY_TRANSITION_DIGEST')
        return
    for n in sorted(n for n in old if n.startswith(('broker/','units/')) or n in ('frontend/registry.py','frontend/mcp_adapter.py')):
        need(old[n]==new[n],'STATE_OR_SERVICE_CONTRACT_CHANGE:'+n)
    need(any(old[n]!=new[n] for n in old),'NO_CODE_CHANGE')

def switch_file(root,n,old,new):
    q=target(root,n);p.safe_parent(q)
    if old is None:need(not os.path.lexists(q),'FOREIGN_FILE:'+n)
    else:need(checked(q,mode(n))==old,'FOREIGN_FILE:'+n)
    if new is None:q.unlink()
    else:atomic(q,new,mode(n))

def restore_file(root,n,old,new):
    q=target(root,n)
    current=checked(q,mode(n)) if os.path.lexists(q) else None
    need(current in (old,new),'FOREIGN_FILE:'+n)
    if current!=old:switch_file(root,n,current,old)


def ledger(root):
    db=p.path_at(root,p.STATE[0]+'/jobs.sqlite')
    if not os.path.lexists(db):return None
    p.safe_parent(db);s=db.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'DB_METADATA')
    with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
        need(c.execute('PRAGMA quick_check').fetchall()==[('ok',)],'DB_INTEGRITY')
        rows=c.execute("SELECT nonce,created,plan,state,result FROM jobs WHERE state!='prepared' ORDER BY nonce").fetchall()
        need(not any(r[3] in BLOCKED for r in rows),'BUSY_OR_UNRESOLVED')
        tables={x[0] for x in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        extra={}
        if 'jobs_archive' in tables:extra['archive']=c.execute('SELECT * FROM jobs_archive ORDER BY nonce').fetchall()
        if 'dispatch_meta' in tables:extra['dispatch']=c.execute("SELECT dispatch_meta.* FROM dispatch_meta JOIN jobs USING(nonce) WHERE jobs.state!='prepared' ORDER BY nonce").fetchall()
        if 'operator_approvals' in tables:extra['approvals']=c.execute("SELECT operator_approvals.* FROM operator_approvals JOIN jobs USING(nonce) WHERE jobs.state!='prepared' ORDER BY nonce").fetchall()
        material={'jobs':rows,**extra} if extra else rows
        return hashlib.sha256(json.dumps(material,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()

def snapshot_markers(root):
    result={}
    for d,n,m in POLICY_MARKS:
        path=p.path_at(root,d+'/'+n)
        p.safe_parent(path)
        if os.path.lexists(path):
            b=checked(path,m);need(b==b'enabled\n','MARKER_CONTENT');result[path]=(b,m)
    return result

def revoke(root):
    for d,n,m in POLICY_MARKS:
        path=p.path_at(root,d+'/'+n)
        if os.path.lexists(path):
            need(checked(path,m)==b'enabled\n','MARKER_CONTENT');path.unlink()

    epoch=p.path_at(root,p.POLICY[0]+'/delegation-generation')
    if os.path.lexists(epoch):
        checked(epoch,0o600);atomic(epoch,(secrets.token_hex(32)+'\n').encode(),0o600)

def restore_markers(markers):
    for path,(b,m) in markers.items():
        need(not os.path.lexists(path),'POLICY_CHANGED_DURING_UPDATE');atomic(path,b,m)

def ctl(op,*units):p.run(['/usr/bin/systemctl',op,*units],timeout=45)
def state(n):return p.run(['/usr/bin/systemctl','show','--property=ActiveState','--value',n],timeout=10).stdout.decode().strip()

def update(root,old,new,oldprofile,newprofile,*,control=ctl,active=state,health=p.health,idle=lambda:True,disabled=None,validator=validate_update):
    """Ordinary-failure recovery; caller holds local operator lock/consent.
    Root may be a disposable fixture, service callbacks then MUST be mocked.
    """
    root=Path(root);validator(old,new,oldprofile,newprofile);verify_installed(root,old)
    markers=snapshot_markers(root);before=ledger(root)
    need(active(p.SOCKET)=='active','SOCKET_NOT_ACTIVE')
    transport=active(TRANSPORT);need(transport in ('active','inactive'),'TRANSPORT_TRANSITION');transport_on=transport=='active'
    optional_old=set(old)==p.NAMES
    unit_change=any(n.startswith('units/') and old.get(n)!=new.get(n) for n in set(old)|set(new))
    history_on=False
    if optional_old:
        hs=active(p.HISTORY_TIMER);need(hs in ('active','inactive'),'HISTORY_TIMER_TRANSITION');history_on=hs=='active'
        if unit_change:
            if disabled is None:
                from retire import is_disabled
                disabled=is_disabled
            need(all(active(n)=='inactive' and disabled(n) for n in p.OPTIONAL_UNITS),'DISABLE_OPTIONAL_UNITS_BEFORE_DOWNGRADE')
    # Revoke first, do not stop a busy root broker. Keep all state and credentials.
    stopped=False;socket_stopped=False;changed=[];broker_stopped=False;history_stopped=False
    def start():
        control('start',p.SOCKET)
        health()
        if transport_on:control('start',TRANSPORT)
    try:
        revoke(root)
        if optional_old:
            if history_on:control('stop',p.HISTORY_TIMER);history_stopped=True
            need(active(p.HISTORY_TIMER)=='inactive','HISTORY_TIMER_NOT_STOPPED')
            if active(p.HISTORY_SERVICE)!='inactive':control('stop',p.HISTORY_SERVICE)
            need(active(p.HISTORY_SERVICE)=='inactive','HISTORY_SERVICE_NOT_STOPPED')
        if transport_on:control('stop',TRANSPORT);stopped=True;need(active(TRANSPORT)=='inactive','TRANSPORT_NOT_STOPPED')
        need(idle(),'LOCAL_CLIENTS_ACTIVE')
        need(ledger(root)==before,'LEDGER_CHANGED_OR_BUSY')
        control('stop',p.SOCKET);socket_stopped=True
        need(active(p.SOCKET)=='inactive','SOCKET_NOT_STOPPED')
        need(ledger(root)==before,'LEDGER_CHANGED_OR_BUSY')
        control('stop',p.SERVICE);broker_stopped=True;need(active(p.SERVICE)=='inactive','BROKER_NOT_STOPPED')
        need(ledger(root)==before,'LEDGER_CHANGED_OR_BUSY')
        verify_installed(root,old)
        for n in sorted(set(old)|set(new)):
            if old.get(n)!=new.get(n):
                changed.append(n);switch_file(root,n,old.get(n),new.get(n))
        if unit_change:control('daemon-reload')
        verify_installed(root,new);start();need(ledger(root)==before,'RECEIPTS_CHANGED')
        if history_on:control('start',p.HISTORY_TIMER)
        restore_markers(markers)
        return {'state':'updated','changed_files':len(changed),'transport_was_active':transport_on,'receipt_digest_unchanged':True}
    except BaseException:
        # If not switched, never stop the broker again: it may be executing a job.
        if changed:
            revoke(root)
            if history_on:control('stop',p.HISTORY_TIMER);control('stop',p.HISTORY_SERVICE)
            if transport_on:control('stop',TRANSPORT)
            control('stop',p.SOCKET);need(active(p.SOCKET)=='inactive','RECOVERY_SOCKET_STOP')
            ledger(root);control('stop',p.SERVICE);need(active(p.SERVICE)=='inactive','RECOVERY_BROKER_STOP')
            for n in reversed(changed):
                restore_file(root,n,old.get(n),new.get(n))
            if unit_change:control('daemon-reload')
            verify_installed(root,old);start()
        elif socket_stopped or broker_stopped:
            control('start',p.SOCKET)
            if transport_on:control('start',TRANSPORT)
        elif stopped:control('start',TRANSPORT)
        if history_stopped:control('start',p.HISTORY_TIMER)
        # On failed update leave delegation revoked; operator can reenable once.
        raise

@contextlib.contextmanager
def local_lock():
    # Use the same policy-directory lock as local_policy.py; no new lock service.
    path=Path(p.POLICY[0]);p.safe_parent(path/'x')
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ('installed_stage','installed_signature','new_stage','new_signature','trusted_public_key'):ap.add_argument(n)
    ap.add_argument('--apply-candidate',action='store_true');a=ap.parse_args()
    need(os.getuid()==os.geteuid()==0,'LOCAL_ROOT_REQUIRED')
    old,op=p.verify_stage(a.installed_stage,a.trusted_public_key,a.installed_signature,allow_predecessor=True)
    new,np=p.verify_stage(a.new_stage,a.trusted_public_key,a.new_signature,allow_predecessor=True)
    validate_update(old,new,op,np);verify_installed(Path('/'),old)
    if not a.apply_candidate:
        print(json.dumps({'status':'PLAN_ONLY','changed_files':sorted(n for n in set(old)|set(new) if old.get(n)!=new.get(n)),'state_preserved':True}));return
    need(sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_TTY_REQUIRED')
    with local_lock():
        need(input('Digita AGGIORNA PORTABLE: ')=='AGGIORNA PORTABLE','CANCELLED')
        from retire import no_clients
        uid=pwd.getpwnam(p.ACCOUNT).pw_uid
        print(json.dumps(update(Path('/'),old,new,op,np,idle=lambda:no_clients(uid))))
if __name__=='__main__':
    if Path(__file__).resolve().is_relative_to('/usr/lib/terminal-manager-r32'):
        sys.exit('USE_TRUSTED_TMR32_ADMIN_CLI')
    try:main()
    except Exception as e:sys.exit('PORTABLE_UPDATE_HOLD: '+str(e))
