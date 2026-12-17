#!/usr/bin/python3
"""RC2 administrator custody: compose only from the installed trusted bootstrap.
No external stage paths, keys or optional profiles are accepted. Root owns custody.
Historical lab builders are not used by the distribution.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import platform
import pwd
import grp
import re
import shutil
import stat
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'portable'))
sys.path.insert(0, str(ROOT / 'src'))
import provision as p
import lifecycle as lifecycle
import retire
from portable_preflight import profile, supported_os, unit_loaded
from profile_builder import build as build_profile, encode
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (Encoding, PublicFormat,
    PrivateFormat, NoEncryption, load_pem_private_key)

VAULT = Path('/var/lib/tmr32-distribution')
STATIC = {f'broker/{n}.py': f'src/{n}.py' for n in (
    'chrome_contract','gui_agent','maintenance_grant','maintenance_policy','mcp_adapter',
    'migration_actions','profile_contract','host_profile','standing_policy','operator_approval','smart_summary')}
STATIC.update({f'broker/{n}.py': f'distribution/runtime/{n}.py' for n in (
    'broker','local_policy','gui_client','diagnostic_contract')})
STATIC['broker/system_errors.py'] = 'portable/providers/system_errors.py'
STATIC.update({f'frontend/{n}.py':f'providers/{n}.py' for n in (
    'system_resources','system_info','diagnostic_hardware','hardware_health','hardware_safe',
    'diagnostic_processes','performance_diagnostics','performance_safe','network_extended_diagnostics')})
STATIC.update({f'frontend/{n}.py':f'portable/providers/{n}.py' for n in ('diagnostic_services','services_safe','system_errors')})
STATIC.update({'frontend/frontend.py':'modern/frontend.py','frontend/registry.py':'recipe/registry.py',
               'frontend/mcp_adapter.py':'src/mcp_adapter.py'})
STATIC.update({f'frontend/{n}':f'portable/{n}' for n in ('transport.py','configure_transport.py','mcp-frontend')})
STATIC.update({f'units/{n}':f'units/{n}' for n in (p.SOCKET,p.SERVICE)})
STATIC.update({f'units/{n}':f'portable/{n}' for n in (p.OPTIONAL_UNITS|{'tmr32-portable.service'})})
assert set(STATIC)|{'broker/host-settings.json','broker/deployment-public.pem'} == p.NAMES

def need(ok,reason): p.need(ok,reason)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def check_dir(path):
    p.safe_parent(path/'x')
    s=path.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700,'CUSTODY_DIRECTORY')

def read_private(path,limit=262144):
    check_dir(path.parent)
    s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'CUSTODY_FILE')
    return p.readfile(path,limit)

def write_private(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())

def package_file(relative):
    path=ROOT/relative
    p.safe_parent(path)
    s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and s.st_nlink==1,'PACKAGE_SOURCE_BOUNDARY')
    return p.readfile(path)

def public(key): return key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo)

def private(key): return key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())

def keys(vault,create=False):
    check_dir(vault)
    names=('stage-private.pem','grant-private.pem')
    if create:
        need(not any(os.path.lexists(vault/n) for n in names),'KEYS_ALREADY_EXIST')
        for n in names:
            k=Ed25519PrivateKey.generate()
            write_private(vault/n,private(k))
    result=tuple(load_pem_private_key(read_private(vault/n,512),password=None) for n in names)
    need(all(isinstance(k,Ed25519PrivateKey) for k in result),'KEY_TYPE')
    need(public(result[0])!=public(result[1]),'KEY_AUTHORITY_COLLISION')
    return result

def payload(settings,grant_pub,read=package_file):
    need(all(settings[n] is None for n in ('vm','monitor','chrome','apt_policy_sha256')),'OPTIONAL_PROFILE_DISABLED')
    files={n:read(source) for n,source in STATIC.items()}
    files['units/'+p.GUI_SERVICE]=files['units/'+p.GUI_SERVICE].replace(b'@OPERATOR_UID@',str(settings['operator']['uid']).encode()).replace(b'@OPERATOR_GID@',str(settings['operator']['gid']).encode())
    files['broker/host-settings.json']=encode(settings)
    files['broker/deployment-public.pem']=grant_pub
    return files

def stage_path(vault,slot):
    need(re.fullmatch(r'[a-z][a-z0-9-]{0,31}',slot) is not None,'STAGE_SLOT')
    return vault/slot

def store_stage(vault,slot,files,stage_key):
    out=stage_path(vault,slot);need(not os.path.lexists(out),'STAGE_EXISTS')
    check_dir(vault);need(set(files)==p.NAMES,'STAGE_SCOPE')
    raw=(json.dumps({'schema':'tmr32-fresh-core-v1','distribution':'rc2',
                     'files':{n:sha(b) for n,b in files.items()}},sort_keys=True,indent=2)+'\n').encode()
    with tempfile.TemporaryDirectory(prefix='.stage-',dir=vault) as temp:
        tmp=Path(temp)/'stage';tmp.mkdir(mode=0o700)
        for n,b in files.items():
            target=tmp/n;target.parent.mkdir(mode=0o700,exist_ok=True);write_private(target,b)
        write_private(tmp/'FRESH_MANIFEST.json',raw)
        write_private(tmp/'stage.sig',stage_key.sign(p.DOMAIN+raw))
        os.rename(tmp,out)
    return sha(raw)

def make_stage(vault,slot,settings,stage_key,grant_key,read=package_file):
    store_stage(vault,slot,payload(settings,public(grant_key),read),stage_key)
    return load_stage(vault,slot,stage_key,grant_key,check_current=True,read=read)

def load_stage(vault,slot,stage_key,grant_key,*,check_current=False,read=package_file):
    out=stage_path(vault,slot);check_dir(out)
    raw=read_private(out/'FRESH_MANIFEST.json');sig=read_private(out/'stage.sig',64)
    stage_key.public_key().verify(sig,p.DOMAIN+raw)
    m=json.loads(raw);need(m.get('schema')=='tmr32-fresh-core-v1' and m.get('distribution')=='rc2' and set(m['files'])==p.NAMES,'STAGE_SCOPE')
    files={n:read_private(out/n) for n in sorted(p.NAMES)}
    need(all(sha(b)==m['files'][n] for n,b in files.items()),'STAGE_PAYLOAD_DIGEST')
    from host_profile import parse
    settings=parse(files['broker/host-settings.json'])
    gp=public(grant_key)
    need(files['broker/deployment-public.pem']==gp and settings['signer_sha256']==sha(gp),'GRANT_KEY_PIN')
    need(all(settings[n] is None for n in ('vm','monitor','chrome','apt_policy_sha256')),'OPTIONAL_PROFILE_DISABLED')
    if check_current:need(files==payload(settings,gp,read),'PACKAGE_PAYLOAD_MISMATCH')
    return files,settings,sha(raw)

def rotation_payload(old,settings,new_key):
    updated=dict(settings);updated['signer_sha256']=sha(public(new_key))
    files=dict(old);files['broker/host-settings.json']=encode(updated);files['broker/deployment-public.pem']=public(new_key)
    return files,updated

def validate_rotation(old,new,op,np):
    need(set(old)==set(new)==p.NAMES,'ROTATION_FILE_SET')
    expected={'broker/host-settings.json','broker/deployment-public.pem'}
    need({n for n in old if old[n]!=new[n]}==expected,'ROTATION_DELTA')
    need({k:v for k,v in op.items() if k!='signer_sha256'}=={k:v for k,v in np.items() if k!='signer_sha256'},'ROTATION_PROFILE_CHANGED')
    need(op['signer_sha256']==sha(old['broker/deployment-public.pem']) and np['signer_sha256']==sha(new['broker/deployment-public.pem']),'ROTATION_KEY_PIN')

def pending_rotation(vault,slot,target,sk,gk,root=Path('/')):
    pending=vault/'rotation-pending'
    if not os.path.lexists(pending):
        old,op,od=load_stage(vault,slot,sk,gk);lifecycle.verify_installed(root,old)
        fresh=Ed25519PrivateKey.generate();new,np=rotation_payload(old,op,fresh);validate_rotation(old,new,op,np)
        nd=store_stage(vault,target,new,sk)
        with tempfile.TemporaryDirectory(prefix='.rotation-',dir=vault) as tmp:
            temp=Path(tmp)/'intent';temp.mkdir(mode=0o700)
            write_private(temp/'old-key.pem',private(gk));write_private(temp/'new-key.pem',private(fresh))
            intent={'from':slot,'to':target,'old_manifest':od,'new_manifest':nd,'old_key':sha(public(gk)),'new_key':sha(public(fresh))}
            write_private(temp/'intent.json',json.dumps(intent,sort_keys=True).encode());os.rename(temp,pending)
    check_dir(pending)
    intent=json.loads(read_private(pending/'intent.json'))
    need((intent['from'],intent['to'])==(slot,target),'ROTATION_PENDING_DIFFERENT_SLOTS')
    oldkey=load_pem_private_key(read_private(pending/'old-key.pem',512),None)
    newkey=load_pem_private_key(read_private(pending/'new-key.pem',512),None)
    need(isinstance(oldkey,Ed25519PrivateKey) and isinstance(newkey,Ed25519PrivateKey),'ROTATION_KEY_TYPE')
    need(sha(public(oldkey))==intent['old_key'] and sha(public(newkey))==intent['new_key'],'ROTATION_INTENT_KEYS')
    need(public(gk) in (public(oldkey),public(newkey)),'ROTATION_ACTIVE_KEY')
    old,op,od=load_stage(vault,slot,sk,oldkey);new,np,nd=load_stage(vault,target,sk,newkey)
    need((od,nd)==(intent['old_manifest'],intent['new_manifest']),'ROTATION_INTENT_STAGE');validate_rotation(old,new,op,np)
    return pending,intent,oldkey,newkey,old,new,op,np

def rotation_runtime(root,old,new):
    """Recognize only complete signed installations, never infer from one file."""
    for label,files in (('old',old),('new',new)):
        try:lifecycle.verify_installed(root,files)
        except (OSError,ValueError):continue
        return label
    raise ValueError('ROTATION_RUNTIME_MIXED_OR_UNVERIFIED')

def abort_rotation(vault,pending,intent,gk,oldkey,old,new,root=Path('/')):
    need(not os.path.lexists(pending/'done'),'ROTATION_ALREADY_COMPLETED')
    need(public(gk)==public(oldkey),'ROTATION_ACTIVE_KEY_CHANGED')
    need(rotation_runtime(root,old,new)=='old','ROTATION_NOT_ABORTABLE')
    # No ledger clearance here: abort must also work if an unresolved job
    # prevented the switch. No runtime bytes or receipts are changed.
    # Atomic removal of the pending name; the unusable signed target slot is
    # retained, not reused. Only root can access the temporary retired intent.
    retire_intent(vault,pending)
    return {'state':'ROTATION_ABORTED_REVOKED','unused_target':intent['to']}

def complete_rotation_switch(pending,intent,gk,oldkey,old,new,op,np,root=Path('/'),switch=None,health=p.health):
    if os.path.lexists(pending/'done'):
        need(read_private(pending/'done')==intent['new_manifest'].encode(),'ROTATION_MARKER_INVALID')
        need(rotation_runtime(root,old,new)=='new','ROTATION_RUNTIME_NOT_NEW')
        lifecycle.ledger(root);health();return
    need(public(gk)==public(oldkey),'ROTATION_ACTIVE_KEY_CHANGED')
    state=rotation_runtime(root,old,new)
    lifecycle.ledger(root)
    if state=='old':
        need(switch is not None,'ROTATION_SWITCH_REQUIRED')
        need(switch()['state']=='updated','ROTATION_UPDATE_FAILED')
    # Exact new files after an interruption can be finalized, never replayed.
    lifecycle.verify_installed(root,new);lifecycle.ledger(root);health()
    write_private(pending/'done',intent['new_manifest'].encode())
    fd=os.open(pending,os.O_DIRECTORY|os.O_RDONLY);os.fsync(fd);os.close(fd)

def retire_intent(vault,pending):
    # Retire the blocking name atomically; interrupted cleanup may leave a
    # private hidden directory, never a partially deleted live intent.
    with tempfile.TemporaryDirectory(prefix='.retired-rotation-',dir=vault) as temp:
        os.rename(pending,Path(temp)/'intent')
        for directory in (Path(temp),vault):
            fd=os.open(directory,os.O_DIRECTORY|os.O_RDONLY);os.fsync(fd);os.close(fd)

def finish_rotation(vault,pending,intent,newkey,new,root=Path('/')):
    need(read_private(pending/'done')==intent['new_manifest'].encode(),'ROTATION_NOT_COMPLETED')
    lifecycle.verify_installed(root,new)
    lifecycle.atomic(vault/'grant-private.pem',private(newkey),0o600)
    # Normal stage loading now rejects every stage bound to the old grant key.
    retire_intent(vault,pending)


def installed_stage(vault,sk,gk,root=Path('/')):
    for d in sorted(vault.iterdir()):
        if not re.fullmatch(r'[a-z][a-z0-9-]{0,31}',d.name) or not d.is_dir():continue
        try:
            files,settings,digest=load_stage(vault,d.name,sk,gk)
            lifecycle.verify_installed(root,files)
        except (OSError,ValueError):continue
        return d.name,files,settings,digest
    raise ValueError('NO_MATCHING_TRUSTED_RC2_STAGE')

def issue_grant(state_dir,maint,recipes,nonce,gk,boot,confirm_grant,clock=None):
    """Local root issues one fixed-action grant without exporting the signing key.
    Caller holds the local policy and custody locks.
    """
    import time
    import operator_approval as approval
    from runtime import local_policy as policy
    clock=time.time if clock is None else clock
    policy.checked_dirs(maint,recipes)
    def snapshot(db):
        need(policy.secure_read(maint/policy.MARK,0o600,32)==b'enabled\n','DELEGATION_REQUIRED')
        epoch=policy.secure_read(maint/'delegation-generation',0o600,128).decode('ascii').strip()
        need(re.fullmatch(r'[0-9a-f]{64}',epoch) is not None,'INVALID_GENERATION')
        row=db.execute('SELECT generation FROM dispatch_meta WHERE nonce=?',(nonce,)).fetchone()
        need(row is not None and row[0]==epoch,'DELEGATION_REVOKED')
        created,plan,digest=approval.snapshot(db,nonce,int(clock()))
        return created,plan,digest,epoch
    with policy.state_db(state_dir) as db:
        before=snapshot(db);created,plan,digest,epoch=before
        need(confirm_grant({'nonce':nonce,'plan':plan,'plan_sha256':digest,'expires_at':created+300}),'CANCELLED')
        need(snapshot(db)==before,'PREVIEW_CHANGED_OR_REVOKED')
        now=int(clock());need(now<created+300,'STALE_OR_USED')
        grant={'schema':'tmr32-a5-effect-v1','action':plan['action'],'plan_sha256':digest,'nonce':nonce,'boot_id':boot,'issued_at':now,'expires_at':created+300}
        return {'grant':grant,'signature':gk.sign(approval.canonical(grant)).hex(),'private_key_exported':False}

def summary(slot,settings,digest,stage_key,grant_key):
    return {'slot':slot,'operator':settings['operator'],'manifest_sha256':digest,
            'stage_key_sha256':sha(public(stage_key)), 'grant_key_sha256':sha(public(grant_key)),
            'runtime_files':len(p.NAMES),'optional_integrations':False}

def confirm(action,digest):
    need(sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_TTY_REQUIRED')
    phrase=action+' '+digest
    need(input('Digita '+phrase+': ')==phrase,'CANCELLED')

def preflight(operator):
    release=platform.freedesktop_os_release()
    need(supported_os(release) and (release.get('ID')!='ubuntu' or release.get('VERSION_ID')=='26.04'),'OS_SCOPE')
    return profile(release=release,machine=platform.machine(),systemd=Path('/run/systemd/system').is_dir(),user=pwd.getpwnam(operator),which=shutil.which,unit_loaded=unit_loaded)

@contextlib.contextmanager
def custody(create=False):
    need(os.getuid()==os.geteuid()==0,'LOCAL_ROOT_REQUIRED')
    need(ROOT==Path('/usr/lib/terminal-manager-r32'),'INSTALLED_BOOTSTRAP_REQUIRED')
    need(not os.path.lexists('/opt/terminal-manager-r32'),'REFERENCE_HOST_CONFLICT')
    os.umask(0o077);p.safe_parent(VAULT)
    if not os.path.lexists(VAULT):
        need(create,'CUSTODY_NOT_INITIALIZED');VAULT.mkdir(mode=0o700)
    check_dir(VAULT)
    fd=os.open(VAULT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('action',choices=['prepare','plan','install','uninstall','reinstall','update','rollback','rotate-grant','abort-rotation','verify-installed','grant']);a.add_argument('slot',nargs='?');a.add_argument('--operator');a.add_argument('--target');a.add_argument('--apply',action='store_true');q=a.parse_args()
    need((q.slot is None)==(q.action=='verify-installed'),'SLOT_ARGUMENT')
    need((q.operator is not None)==(q.action=='prepare'),'OPERATOR_ARGUMENT')
    need((q.target is not None)==(q.action in ('update','rollback','rotate-grant','abort-rotation')),'TARGET_ARGUMENT')
    need(not q.apply or q.action in ('update','rollback'),'APPLY_ARGUMENT')
    with custody(create=q.action=='prepare'):
        create=q.action=='prepare' and not any(os.path.lexists(VAULT/n) for n in ('stage-private.pem','grant-private.pem'))
        if create:need(not p.existing(Path('/')),'EXISTING_INSTALLATION')
        sk,gk=keys(VAULT,create=create)
        if q.action not in ('rotate-grant','abort-rotation'):need(not os.path.lexists(VAULT/'rotation-pending'),'ROTATION_PENDING_RESUME_FIRST')
        if q.action in ('rotate-grant','abort-rotation'):
            need(sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_TTY_REQUIRED')
            stage_path(VAULT,q.slot);stage_path(VAULT,q.target)
            # The entire operation is local root; no MCP request can rotate authority.
            from runtime import local_policy as policy
            with lifecycle.local_lock():
                policy.checked_dirs(policy.MAINT,policy.RECIPES);policy.revoke(policy.MAINT,policy.RECIPES)
                if q.action=='abort-rotation':need(os.path.lexists(VAULT/'rotation-pending'),'NO_PENDING_ROTATION')
                pending,intent,oldkey,newkey,old,new,op,np=pending_rotation(VAULT,q.slot,q.target,sk,gk)
                print(json.dumps(intent,indent=2),flush=True)
                policy.require_revoked(policy.MAINT,policy.RECIPES)
                if q.action=='abort-rotation':
                    confirm('ANNULLA ROTAZIONE',intent['new_manifest'])
                    print(json.dumps(abort_rotation(VAULT,pending,intent,gk,oldkey,old,new)));return
                confirm('RUOTA CHIAVE',intent['new_manifest'])
                def switch():
                    uid=pwd.getpwnam(p.ACCOUNT).pw_uid
                    return lifecycle.update(Path('/'),old,new,op,np,idle=lambda:retire.no_clients(uid),validator=validate_rotation)
                complete_rotation_switch(pending,intent,gk,oldkey,old,new,op,np,switch=switch)
                policy.require_revoked(policy.MAINT,policy.RECIPES)
                finish_rotation(VAULT,pending,intent,newkey,new)
                print(json.dumps({'state':'GRANT_KEY_ROTATED_REVOKED','old_stages_retired':True,'target':q.target}));return
        if q.action in ('verify-installed','grant'):
            slot,files,settings,digest=installed_stage(VAULT,sk,gk)
            if q.action=='verify-installed':
                print(json.dumps({'state':'RC2_INSTALLED_VERIFIED','slot':slot,'manifest_sha256':digest}));return
            need(sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_TTY_REQUIRED')
            from runtime import local_policy as policy
            with lifecycle.local_lock():
                def confirm_grant(details):
                    print(json.dumps(details,indent=2));phrase='FIRMA '+details['plan_sha256']
                    return input('Digita '+phrase+': ')==phrase
                print(json.dumps(issue_grant(Path(p.STATE[0]),policy.MAINT,policy.RECIPES,q.slot,gk,Path('/proc/sys/kernel/random/boot_id').read_text().strip(),confirm_grant),indent=2));return
        if q.action=='prepare':
            settings=build_profile(preflight(q.operator),public(gk))
            files,settings,digest=make_stage(VAULT,q.slot,settings,sk,gk)
        else:files,settings,digest=load_stage(VAULT,q.slot,sk,gk,check_current=q.action in ('plan','install'))
        print(json.dumps(summary(q.slot,settings,digest,sk,gk),indent=2),flush=True)
        if q.action in ('prepare','plan'):return
        if q.action=='install':
            p.install(files,settings,confirmation_digest=digest);return
        if q.action in ('update','rollback'):
            new,np,nd=load_stage(VAULT,q.target,sk,gk,check_current=q.action=='update')
            lifecycle.validate_update(files,new,settings,np);lifecycle.verify_installed(Path('/'),files)
            print(json.dumps({'target':summary(q.target,np,nd,sk,gk),'plan_only':not q.apply},indent=2))
            if q.apply:
                with lifecycle.local_lock():
                    confirm(q.action.upper(),nd);uid=pwd.getpwnam(p.ACCOUNT).pw_uid
                    print(json.dumps(lifecycle.update(Path('/'),files,new,settings,np,idle=lambda:retire.no_clients(uid))))
            return
        u=pwd.getpwnam(p.ACCOUNT);need(u.pw_gid==grp.getgrnam(p.ACCOUNT).gr_gid,'SERVICE_IDENTITY')
        with lifecycle.local_lock():
            confirm(q.action.upper(),digest)
            fn=retire.uninstall if q.action=='uninstall' else retire.reinstall
            print(json.dumps(fn(Path('/'),files,u.pw_uid,u.pw_gid)))

if __name__=='__main__':
    try:main()
    except Exception as e:sys.exit('SECURE_STAGE_HOLD: '+str(e))
