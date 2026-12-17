#!/usr/bin/python3
"""Optional fixed tunnel-client launcher; local configuration, no embedded credential."""
import hashlib,json,os,pwd,re,stat,sys
from pathlib import Path
BASE=Path('/opt/tmr32-portable')
CONFIG=Path('/etc/tmr32-portable/transport.json')
CREDENTIAL=Path('/run/credentials/tmr32-portable.service/control-plane-api-key')
BINARY=BASE/'tunnel-client'
HEALTH=Path('/run/tmr32-portable/health.sock')
MAX_BINARY=128*1024*1024

def need(ok,why):
    if not ok:raise ValueError(why)

def read_regular(path,limit,*,owners,modes):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid in owners and stat.S_IMODE(s.st_mode) in modes and 0<s.st_size<=limit and s.st_nlink==1,'LOCAL_FILE_SCOPE')
        data=f.read(limit+1);need(len(data)==s.st_size,'LOCAL_FILE_SIZE');return data

def parse_config(raw):
    def pairs(xs):
        d={}
        for k,v in xs:need(k not in d,'DUPLICATE_CONFIG');d[k]=v
        return d
    p=json.loads(raw,object_pairs_hook=pairs)
    need(type(p) is dict and set(p)=={'schema','tunnel_id','client_sha256'} and p['schema']=='tmr32-portable-transport-v1','TRANSPORT_FIELDS')
    need(type(p['tunnel_id']) is str and re.fullmatch(r'tunnel_[0-9a-f]{32}',p['tunnel_id']) is not None,'TUNNEL_ID')
    need(type(p['client_sha256']) is str and re.fullmatch(r'[0-9a-f]{64}',p['client_sha256']) is not None,'CLIENT_DIGEST');return p

def invocation(config,key):
    key=key.removesuffix(b'\n');need(16<=len(key)<=512 and all(33<=c<=126 for c in key),'CREDENTIAL_FORMAT')
    return [str(BINARY),'run','--control-plane.tunnel-id',config['tunnel_id'],'--mcp.command',str(BASE/'mcp-frontend'),'--health.unix-socket',str(HEALTH)],{'PATH':'/usr/bin:/bin','HOME':'/nonexistent','XDG_CONFIG_HOME':'/nonexistent','LC_ALL':'C.UTF-8','CONTROL_PLANE_API_KEY':key.decode('ascii')}

def main():
    u=pwd.getpwnam('tmr32diag');need(sys.flags.isolated and sys.flags.dont_write_bytecode and sys.argv[1:]==[] and (os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(u.pw_uid,u.pw_uid,u.pw_gid,u.pw_gid) and u.pw_uid>0,'SERVICE_IDENTITY')
    for p in (BASE,CONFIG.parent,*BASE.parents,*CONFIG.parent.parents):
        s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'INSTALL_ANCESTRY')
    h=HEALTH.parent.lstat();need(stat.S_ISDIR(h.st_mode) and h.st_uid==u.pw_uid and stat.S_IMODE(h.st_mode)==0o700 and not os.path.lexists(HEALTH),'HEALTH_DIRECTORY')
    config=parse_config(read_regular(CONFIG,4096,owners={0},modes={0o644}))
    need(hashlib.sha256(read_regular(BINARY,MAX_BINARY,owners={0},modes={0o755})).hexdigest()==config['client_sha256'],'CLIENT_PIN')
    need(os.environ.get('CREDENTIALS_DIRECTORY')==str(CREDENTIAL.parent),'SYSTEMD_CREDENTIAL_REQUIRED')
    key=read_regular(CREDENTIAL,513,owners={0,u.pw_uid},modes={0o400,0o440});args,env=invocation(config,key);os.execve(BINARY,args,env)
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError):sys.exit('PORTABLE_TRANSPORT=HOLD')
