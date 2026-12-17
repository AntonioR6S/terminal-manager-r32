#!/usr/bin/python3
"""Sign a one-file MCP frontend replacement with the existing local LAB key."""
import argparse,hashlib,json,os,platform,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'portable'))
import provision as p
import lifecycle as l
from prepare_lab import vm_detect
from portable_preflight import supported_os
from cryptography.hazmat.primitives.serialization import load_pem_private_key,Encoding,PublicFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
TARGET='frontend/frontend.py'
OLD='04d3587c87d44b10563e06c060bfa90e4bd6cfcda13cd60236db7fcf6940a021'
NEW='f202ced7c04dd685f5c7ea85d4487e1cee00047ea57bd335ce96c6e4c1b96757'
def vm_guard():
    r=platform.freedesktop_os_release()
    p.need(r.get('ID')=='linuxmint' and supported_os(r) and platform.machine()=='x86_64' and vm_detect() and Path('/run/systemd/system').is_dir() and not Path('/opt/terminal-manager-r32').exists(),'MINT_LAB_ONLY')
def pair(lab):
    pub=lab/'lab-public.pem'
    old,op=p.verify_stage(lab/'recovery-fixed',pub,lab/'recovery-fixed.sig')
    new,np=p.verify_stage(lab/'mcp-dual',pub,lab/'mcp-dual.sig')
    validate(old,new,op,np);return old,new,op,np

def validate(old,new,op,np):
    p.need(len(old)==len(new)==43 and op==np and all(op[k] is None for k in ('vm','chrome','monitor','apt_policy_sha256')),'BASE_LAB_PROFILE_ONLY')
    p.need({n for n in old if old[n]!=new[n]}=={TARGET} and l.digest(old[TARGET])==OLD and l.digest(new[TARGET])==NEW,'EXACT_FRONTEND_DELTA')
    for n,h in l.RECOVERY_DELTA.items():p.need(l.digest(old[n])==h[1],'RC1_REQUIRED')
    l.validate_update(old,new,op,np);l.validate_update(new,old,np,op)

def prepare(lab):
    pub=lab/'lab-public.pem';base=lab/'recovery-fixed';out=lab/'mcp-dual';sig=lab/'mcp-dual.sig'
    p.need(not os.path.lexists(out) and not os.path.lexists(sig),'OUTPUT_EXISTS')
    old,op=p.verify_stage(base,pub,lab/'recovery-fixed.sig');new=dict(old);new[TARGET]=p.readfile(ROOT/'modern/frontend.py')
    validate(old,new,op,op)
    kp=lab/'lab-private.pem';st=kp.lstat();p.need(st.st_uid==os.getuid() and st.st_mode&0o777==0o600,'LOCAL_PRIVATE_KEY_MODE')
    key=load_pem_private_key(p.readfile(kp,512),password=None)
    p.need(isinstance(key,Ed25519PrivateKey) and key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo)==p.readfile(pub,512),'LOCAL_KEY_MISMATCH')
    out.mkdir(mode=0o700)
    for n,b in new.items():
        q=out/n;q.parent.mkdir(exist_ok=True);q.write_bytes(b)
    m=json.loads(p.readfile(base/'FRESH_MANIFEST.json'));m['files']={n:hashlib.sha256(b).hexdigest() for n,b in new.items()}
    raw=(json.dumps(m,sort_keys=True,indent=2)+'\n').encode();(out/'FRESH_MANIFEST.json').write_bytes(raw);sig.write_bytes(key.sign(p.DOMAIN+raw))
    pair(lab)
    return {'state':'MCP_DUAL_STAGE_SIGNED_LOCAL_ONLY','runtime_files':43,'changed_files':[TARGET]}
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('lab',type=Path);args=a.parse_args()
    try:
        p.need(os.getuid()==os.geteuid()!=0,'NONROOT_OPERATOR_REQUIRED');vm_guard();print(json.dumps(prepare(args.lab.resolve()),indent=2))
    except Exception as e:sys.exit('MCP_STAGE_HOLD: '+str(e))
