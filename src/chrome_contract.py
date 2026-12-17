"""A6 bounded GUI contract. Historical protocol recovered and pinned.
This module is a lab candidate, not an installed service. No generic RPC/argv.
"""
import hashlib,json,os,socket,stat,struct,subprocess,time
from pathlib import Path

from host_profile import current
P=current(); CHROME=P['chrome']; GUI_UID=P['operator']['uid']
BRIDGE=Path(CHROME['bridge']) if CHROME else None
BRIDGE_SHA=CHROME['bridge_sha256'] if CHROME else None
BRIDGE_SIZE=CHROME['bridge_size'] if CHROME else None
SOCK=Path(CHROME['socket']) if CHROME else None
VIEWS=('home','luci')
OBSERVED_VIEWS=VIEWS+('piante','sicurezza','turni','rifiuti','consumi')
ACTIONS={'chrome_navigate_home':('navigate','home'),'chrome_navigate_luci':('navigate','luci'),'chrome_reload_dashboard':('reload',None)}
LIMIT=8192
class Hold(ValueError): pass

def require(ok,code):
    if not ok: raise Hold(code)

def unique(items):
    d={}
    for k,v in items:
        require(k not in d,'DUPLICATE_KEY');d[k]=v
    return d

def decode(b):
    require(type(b) is bytes and 0<len(b)<=LIMIT,'REPLY_SIZE')
    d=json.loads(b.decode('utf-8'),object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(Hold('NUMBER')))
    require(type(d) is dict,'REPLY_SHAPE');return d

def source_pin():
    require(CHROME is not None,'CHROME_NOT_CONFIGURED')
    fd=os.open(BRIDGE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno());require(stat.S_ISREG(a.st_mode) and a.st_uid==GUI_UID and a.st_size==BRIDGE_SIZE,'BRIDGE_FILE');b=f.read(BRIDGE_SIZE+1);z=os.fstat(f.fileno())
    require((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns) and hashlib.sha256(b).hexdigest()==BRIDGE_SHA,'BRIDGE_PIN')

def start(pid):
    return (Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()[19]

def peer(s):
    pid,uid,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));require(pid>1 and uid==GUI_UID,'BRIDGE_PEER')
    p=Path('/proc')/str(pid);before=start(pid)
    require(os.fsencode(str(BRIDGE)) in (p/'cmdline').read_bytes().split(b'\0'),'BRIDGE_PROCESS')
    require((p/'exe').resolve(strict=True).name.startswith('python') and start(pid)==before,'BRIDGE_PROCESS')

def wire(action,view=None):
    require(CHROME is not None,'CHROME_NOT_CONFIGURED')
    require(os.getuid()==os.geteuid()==GUI_UID,'GUI_IDENTITY')
    require(action in ('status','navigate','reload') and ((action=='navigate' and view in VIEWS) or (action!='navigate' and view is None)),'ACTION_SCOPE')
    source_pin();s0=SOCK.lstat();require(stat.S_ISSOCK(s0.st_mode) and s0.st_uid==GUI_UID and stat.S_IMODE(s0.st_mode)==0o600,'BRIDGE_SOCKET')
    data={'action':action}
    if view is not None:data['view']=view
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        deadline=time.monotonic()+8;s.settimeout(3);s.connect(str(SOCK));peer(s);source_pin()
        require((SOCK.lstat().st_dev,SOCK.lstat().st_ino)==(s0.st_dev,s0.st_ino),'SOCKET_CHANGED')
        s.sendall(json.dumps(data,separators=(',',':')).encode());s.shutdown(socket.SHUT_WR);b=bytearray()
        while True:
            rem=deadline-time.monotonic();require(rem>0,'BRIDGE_TIMEOUT');s.settimeout(rem);c=s.recv(min(4096,LIMIT+1-len(b)))
            if not c:break
            b.extend(c);require(len(b)<=LIMIT,'REPLY_SIZE')
    return decode(bytes(b))

def status(query=wire):
    r=query('status');require(type(r) is dict and r.get('ok') is True,'TAB_UNAVAILABLE')
    v=r.get('current_view');t=r.get('tab_status');d=r.get('discarded')
    require(type(v) is str and v in OBSERVED_VIEWS and t in ('complete','loading','unloaded') and type(d) is bool,'TAB_SCOPE')
    return {'view':v,'tab_status':t,'discarded':d,'visual_render_verified':False}

def preview(name,query=wire):
    require(name in ACTIONS,'UNKNOWN_ACTION');s=status(query);require(not s['discarded'] and s['tab_status']=='complete','TAB_NOT_READY')
    return {'view':s['view'],'tab_ready':True,'visual_render_verified':False}

def apply(name,expected,query=wire):
    require(name in ACTIONS and type(expected) is dict and preview(name,query)==expected,'PLAN_CHANGED')
    method,view=ACTIONS[name];r=query(method,view);require(type(r) is dict and r.get('ok') is True,'BRIDGE_EFFECT_UNCONFIRMED')
    # Bridge acknowledgement isn't proof of visual rendering or reload completion.
    s=status(query)
    if method=='navigate':require(s['view']==view and not s['discarded'],'NAVIGATION_POSTCHECK')
    else:require(s['view']==expected['view'] and not s['discarded'],'RELOAD_POSTCHECK')
    return {'exit_code':0,'bridge_acknowledged':True,'view':s['view'],'tab_status':s['tab_status'],'visual_render_verified':False,'reload_completion_verified':False if method=='reload' else None}
