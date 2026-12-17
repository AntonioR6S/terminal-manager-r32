"""Fixed local root-broker client. Only the authenticated GUI agent may answer."""
import os,socket,stat,json,struct,time
SOCKET='/run/tmr32-a6-gui.sock'
NAMES={'chrome_navigate_home','chrome_navigate_luci','chrome_reload_dashboard','chrome_open_dashboard','chrome_v2_open_home','chrome_v2_open_luci'}
class Hold(ValueError):pass

def need(ok,why):
    if not ok:raise Hold(why)

def call(op,name,expected=None):
    need(os.getuid()==os.geteuid()==0,'ROOT_BROKER_ONLY')
    need((op in ('preview','apply') and name in NAMES) or (op=='diagnostic' and name in ('vm_health','chrome_recovery','readiness')),'SCOPE')
    st=os.lstat(SOCKET);need(stat.S_ISSOCK(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600,'SOCKET_SCOPE')
    q={'op':op,'action':name}
    if op=='apply':q['expected']=expected
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        deadline=time.monotonic()+20
        s.settimeout(20);s.connect(SOCKET);pid,uid,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));need(pid>=1 and uid==0,'SOCKET_PEER')
        after=os.lstat(SOCKET);need((st.st_dev,st.st_ino)==(after.st_dev,after.st_ino),'SOCKET_CHANGED')
        raw=json.dumps(q,separators=(',',':'),allow_nan=False).encode()+b'\n';need(len(raw)<=16384,'REQUEST_LIMIT');s.sendall(raw)
        buf=bytearray()
        while b'\n' not in buf:
            remaining=deadline-time.monotonic();need(remaining>0,'RESPONSE_TIMEOUT');s.settimeout(remaining)
            chunk=s.recv(min(4096,16385-len(buf)));need(bool(chunk),'RESPONSE_TRUNCATED');buf.extend(chunk);need(len(buf)<=16384,'RESPONSE_LIMIT')
        raw=bytes(buf);need(raw.count(b'\n')==1,'RESPONSE_FRAME')
    need(raw.endswith(b'\n') and len(raw)<=16384,'RESPONSE_LIMIT')
    return decode_response(raw,op,name)

def decode_response(raw,op,name):
    def unique(pairs):
        result={}
        for k,v in pairs:need(k not in result,"DUPLICATE_KEY");result[k]=v
        return result
    r=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(Hold("INVALID_NUMBER")))
    try:json.dumps(r,allow_nan=False)
    except (ValueError,TypeError,RecursionError) as exc:raise Hold("INVALID_RESPONSE") from exc
    if op=='diagnostic' and name=='vm_health' and type(r) is dict and set(r)=={'ok','error'} and r['ok'] is False and type(r['error']) is str and r['error'] in ('VBOX_FORMAT','VBOX_GUI_IDENTITY','OUTPUT_LIMIT'):
        raise Hold(r['error'])
    need(type(r) is dict and set(r)=={'ok','result'} and r['ok'] is True and type(r['result']) is dict,'GUI_HOLD');return r['result']
