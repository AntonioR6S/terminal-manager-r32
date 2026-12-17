#!/usr/bin/python3
"""Prepare two local signed stages for a disposable Ubuntu VM. No installation."""
import argparse,hashlib,json,os,platform,pwd,shutil,subprocess,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from build_fresh import build
import provision as p
import lifecycle as l
from portable_preflight import profile,unit_loaded
from profile_builder import build as build_profile


def need(ok,why):p.need(ok,why)
def vm_detect():
    r=subprocess.run(['/usr/bin/systemd-detect-virt','--vm'],capture_output=True,timeout=5,check=False)
    return r.returncode==0 and r.stdout.strip() not in (b'',b'none')

def prepare(out,preflight):
    out=Path(out);need(preflight['preflight_ready'] is True,'PREFLIGHT_REQUIRED')
    out.mkdir(mode=0o700);out.chmod(0o700)
    key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    # Lab signatures are host-local; private key is deliberately not exported.
    raw=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    fd=os.open(out/'lab-private.pem',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw)
    (out/'lab-public.pem').write_bytes(pub)
    settings=build_profile(preflight,pub)
    build(out/'final',settings,pub);build(out/'previous',settings,pub)
    previous=out/'previous';fixtures=Path(__file__).with_name('predecessor39')
    for name in l.INTEGRATION_DELTA:(previous/name).write_bytes((fixtures/Path(name).name).read_bytes())
    for name in p.NAMES-p.PREVIOUS_NAMES:(previous/name).unlink()
    m=json.loads((previous/'FRESH_MANIFEST.json').read_text());m['files']={n:hashlib.sha256((previous/n).read_bytes()).hexdigest() for n in p.PREVIOUS_NAMES};m['optional_integrations']='not provisioned';m.pop('history',None)
    (previous/'FRESH_MANIFEST.json').write_text(json.dumps(m,sort_keys=True,indent=2)+'\n')
    for name in ('previous','final'):(out/(name+'.sig')).write_bytes(key.sign(p.DOMAIN+(out/name/'FRESH_MANIFEST.json').read_bytes()))
    prev,op=p.verify_stage(previous,out/'lab-public.pem',out/'previous.sig',allow_predecessor=True)
    final,np=p.verify_stage(out/'final',out/'lab-public.pem',out/'final.sig')
    l.validate_update(prev,final,op,np)
    return {'state':'LAB_STAGES_PREPARED_NOT_INSTALLED','previous_files':len(prev),'final_files':len(final),'local_key_only':True,'optional_integrations_configured':False}

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('lab_directory');args=a.parse_args()
    need(os.getuid()==os.geteuid()!=0,'RUN_AS_VM_OPERATOR_NOT_ROOT');need(vm_detect(),'DISPOSABLE_VM_REQUIRED')
    f=profile(release=platform.freedesktop_os_release(),machine=platform.machine(),systemd=Path('/run/systemd/system').is_dir(),user=pwd.getpwuid(os.getuid()),which=shutil.which,unit_loaded=unit_loaded)
    print(json.dumps(prepare(Path(args.lab_directory).expanduser().resolve(),f),indent=2))
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:sys.exit('LAB_PREPARE_HOLD: '+str(e))
