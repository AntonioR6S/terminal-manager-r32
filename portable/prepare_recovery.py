#!/usr/bin/python3
"""Prepare the exact two-file recovery correction with the existing local LAB key."""
import argparse,hashlib,json,os,sys
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_pem_private_key,Encoding,PublicFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import provision as p
import lifecycle as l
from prepare_lab import vm_detect

def prepare(lab):
    lab=Path(lab);pub=lab/'lab-public.pem';old=lab/'final';out=lab/'recovery-fixed';sig=lab/'recovery-fixed.sig'
    p.need(not os.path.lexists(out) and not os.path.lexists(sig),'OUTPUT_EXISTS')
    files,profile=p.verify_stage(old,pub,lab/'final.sig');new=dict(files)
    for n in l.RECOVERY_DELTA:new[n]=(Path(__file__).resolve().parents[1]/'recovery'/Path(n).name).read_bytes()
    l.validate_update(files,new,profile,profile)
    keypath=lab/'lab-private.pem';st=keypath.lstat();p.need(st.st_uid==os.getuid() and st.st_mode&0o777==0o600,'LOCAL_PRIVATE_KEY_MODE')
    key=load_pem_private_key(p.readfile(keypath,512),password=None)
    p.need(isinstance(key,Ed25519PrivateKey) and key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo)==pub.read_bytes(),'LOCAL_KEY_MISMATCH')
    out.mkdir(mode=0o700)
    for n,b in new.items():
        q=out/n;q.parent.mkdir(exist_ok=True);q.write_bytes(b)
    manifest=json.loads((old/'FRESH_MANIFEST.json').read_bytes());manifest['files']={n:hashlib.sha256(b).hexdigest() for n,b in new.items()}
    raw=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode();(out/'FRESH_MANIFEST.json').write_bytes(raw);sig.write_bytes(key.sign(p.DOMAIN+raw))
    fixed,np=p.verify_stage(out,pub,sig);l.validate_update(files,fixed,profile,np)
    return {'state':'RECOVERY_STAGE_SIGNED_LOCAL_ONLY','changed_files':sorted(l.RECOVERY_DELTA),'runtime_files':len(fixed)}

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('lab');a=ap.parse_args()
    p.need(os.getuid()==os.geteuid()!=0 and vm_detect(),'NONROOT_VM_ONLY');print(json.dumps(prepare(Path(a.lab).resolve()),indent=2))
if __name__=='__main__':
    try:main()
    except Exception as e:sys.exit('PREPARE_RECOVERY_HOLD: '+str(e))
