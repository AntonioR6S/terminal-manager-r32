"""A6 local GUI agent candidate: socket activated, root peer only, GUI UID only.
No external listener, arbitrary commands, URLs, profiles, paths or root effects.
NOT deployed; integration depends on signed unit and actual host validation.
"""
import os,sys,socket,struct,json,time,stat,subprocess
from pathlib import Path
if __name__=='__main__':
    base=Path('/opt/tmr32-g112a6-fix2')
    if Path(__file__).absolute()!=base/'gui_agent.py':raise SystemExit('GUI_BOUNDARY')
    for q in (base,*base.parents):
        st=q.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:raise SystemExit('GUI_BOUNDARY')
    sys.path.insert(0,str(base))
import chrome_contract as c
import profile_contract as p
import diagnostic_contract as d
SOCKET='/run/tmr32-a6-gui.sock';MAX=16384

def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def recv(s):
    b=bytearray();deadline=time.monotonic()+3
    while True:
        remain=deadline-time.monotonic();c.require(remain>0,'TIMEOUT');s.settimeout(remain);chunk=s.recv(min(4096,MAX+1-len(b)));c.require(bool(chunk),'SHORT_FRAME');b.extend(chunk);c.require(len(b)<=MAX,'FRAME_LIMIT')
        if b'\n' in b:c.require(b.endswith(b'\n') and b.count(b'\n')==1,'FRAME');break
    x=json.loads(b,object_pairs_hook=c.unique,parse_constant=lambda _: (_ for _ in ()).throw(c.Hold('NUMBER')));c.require(type(x) is dict,'REQUEST');return x

def readiness():
    # No launch, navigation, reload, lock removal or package/service effect.
    current=c.status()
    original=p.inspect('original')
    try: dedicated=p.inspect('dedicated')['state']
    except (OSError,c.Hold):dedicated='not_ready'
    r=subprocess.run(('/usr/bin/systemctl','--user','show','--property=Version','--value'),env=p.ENV,cwd=str(p.HOME),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=4,check=False)
    return {'read_only':True,'current':current,'original':original['state'],'dedicated':dedicated,'user_manager_reachable':r.returncode==0 and 0<len(r.stdout)<256,'launch_effect_tested':False}

def dispatch(q,*,chrome_preview=c.preview,chrome_apply=c.apply,profile_preview=p.preview,profile_apply=p.launch,vm_health=d.vm_health,recovery=p.recovery_preview):
    c.require(type(q) is dict and type(q.get('op')) is str,'REQUEST')
    op=q['op'];c.require(set(q)==({'op','action','expected'} if op=='apply' else {'op','action'}),'FIELDS')
    name=q['action'];c.require(type(name) is str,'ACTION')
    if op=='diagnostic':
        if name=='readiness':return readiness()
        if name=='vm_health':return vm_health()
        if name=='chrome_recovery':return recovery()
        raise c.Hold('ACTION_SCOPE')
    c.require(name in c.ACTIONS or name in p.LAUNCHES,'ACTION_SCOPE')
    if op=='preview':return (chrome_preview if name in c.ACTIONS else profile_preview)(name)
    if op=='apply':return (chrome_apply if name in c.ACTIONS else profile_apply)(name,q['expected'])
    raise c.Hold('OP_SCOPE')

DIAGNOSTIC_ERRORS=frozenset({'VBOX_FORMAT','VBOX_GUI_IDENTITY','OUTPUT_LIMIT'})
def diagnostic_error(q,exc):
    if type(q) is dict and q=={'op':'diagnostic','action':'vm_health'} and isinstance(exc,d.Hold) and str(exc) in DIAGNOSTIC_ERRORS:
        return str(exc)
    return 'GUI_HOLD'

def main():
    c.require(os.getuid()==os.geteuid()==c.GUI_UID and sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.argv[1:],'GUI_IDENTITY')
    c.require(os.environ.get('LISTEN_PID')==str(os.getpid()) and os.environ.get('LISTEN_FDS')=='1','SOCKET_ACTIVATION')
    server=socket.socket(fileno=3);c.require(server.family==socket.AF_UNIX and server.getsockname()==SOCKET and server.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)==1,'LISTENER')
    while True:
        s,_=server.accept()
        with s:
            q=None
            try:
                pid,uid,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));c.require(pid>1 and uid==0,'PEER_DENIED');q=recv(s);result={'ok':True,'result':dispatch(q)}
            except Exception as exc:result={'ok':False,'error':diagnostic_error(q,exc)}
            try:s.settimeout(2);s.sendall(canonical(result)+b'\n')
            except OSError:pass
if __name__=='__main__':main()
