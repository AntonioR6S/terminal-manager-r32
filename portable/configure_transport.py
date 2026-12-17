#!/usr/bin/python3
"""Configure an already provisioned, authenticated tunnel locally. No tunnel creation.
The binary and its trusted digest, tunnel ID, and credential file come from the operator.
No network calls or credentials are printed. New configuration only; no overwrite.
"""
import argparse,hashlib,json,os,stat,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import transport as t

def payloads(client,expected,tunnel_id,credential):
    config={'schema':'tmr32-portable-transport-v1','tunnel_id':tunnel_id,'client_sha256':expected}
    raw=(json.dumps(config,sort_keys=True)+'\n').encode();t.parse_config(raw)
    # Input bytes from operator-provided files are never executed here.
    def read(path,limit):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(f.fileno());t.need(stat.S_ISREG(s.st_mode) and 0<s.st_size<=limit,'INPUT_FILE_SCOPE');b=f.read(limit+1);t.need(len(b)==s.st_size,'INPUT_FILE_SIZE');return b
    binary=read(client,t.MAX_BINARY);t.need(hashlib.sha256(binary).hexdigest()==expected,'CLIENT_PIN')
    key=read(credential,513);t.invocation(config,key)
    return {'tunnel-client':binary,'transport.json':raw,'control-plane-api-key':key}

def provision(base,config_dir,files):
    dest={'tunnel-client':(base/'tunnel-client',0o755),'transport.json':(config_dir/'transport.json',0o644),'control-plane-api-key':(config_dir/'control-plane-api-key',0o600)}
    t.need(set(files)==set(dest) and not any(os.path.lexists(p) for p,_ in dest.values()),'EXISTING_TRANSPORT')
    created=[]
    try:
        for n in ('tunnel-client','control-plane-api-key','transport.json'):
            p,mode=dest[n];fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode);created.append(p)
            with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),mode);f.write(files[n]);f.flush();os.fsync(f.fileno())
    except BaseException:
        for p in reversed(created):p.unlink(missing_ok=True)
        raise

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--client',required=True);p.add_argument('--client-sha256',required=True);p.add_argument('--tunnel-id',required=True);p.add_argument('--credential-file',required=True);a=p.parse_args()
    t.need(os.getuid()==os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_ROOT_TTY_REQUIRED')
    for d in (t.BASE,t.CONFIG.parent,*t.BASE.parents,*t.CONFIG.parent.parents):
        s=d.lstat();t.need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'INSTALL_ANCESTRY')
    files=payloads(Path(a.client),a.client_sha256,a.tunnel_id,Path(a.credential_file));t.need(input('Digita CONFIGURA TRASPORTO: ')=='CONFIGURA TRASPORTO','CANCELLED')
    provision(t.BASE,t.CONFIG.parent,files);print('PORTABLE_TRANSPORT=CONFIGURED_NOT_STARTED')
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError):sys.exit('PORTABLE_TRANSPORT_CONFIG=HOLD')
