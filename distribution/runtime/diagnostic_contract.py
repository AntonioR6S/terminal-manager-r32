"""Fixed diagnostic queries: no user paths, commands or raw log output."""
import json,re,subprocess,time,http.client,os
from pathlib import Path
from host_profile import current
P=current(); OP=P['operator']; VM=P['vm']; MON=P['monitor']
ENV={'PATH':'/usr/bin:/bin','LC_ALL':'C','SYSTEMD_PAGER':'cat','SYSTEMD_COLORS':'0'}
VM_ID=VM['uuid'] if VM else None
VM_UNIT=VM['service'] if VM else 'tmr32-not-configured.service'
VM_FIELDS={'LoadState','ActiveState','SubState','Result','UnitFileState','Restart','NoNewPrivileges','ProtectSystem','MemoryAccounting'}
VM_ARGV=('/usr/bin/systemctl','show','--no-pager','--property='+','.join(sorted(VM_FIELDS)),VM_UNIT)
MON_FIELDS={'Id','LoadState','ActiveState','SubState','Type','User','Result','ExecMainStatus'}
MON_UNIT=MON['service'] if MON else 'tmr32-not-configured.service'; TIMER=MON['timer'] if MON else 'tmr32-not-configured.timer'
MON_ARGV=('/usr/bin/systemctl','show','--no-pager','--property='+','.join(sorted(MON_FIELDS)),MON_UNIT)
TIMER_ARGV=('/usr/bin/systemctl','show','--no-pager','--property=Id,LoadState,ActiveState',TIMER)
PACKAGES=('google-chrome-stable','tailscale','openssh-server','smartmontools','virtualbox','virtualbox-7.2','snapd','linux-generic','linux-generic-hwe-24.04','ncdu','unattended-upgrades','python3','systemd')
PKG_ARGV=('/usr/bin/dpkg-query','-W','-f=${Package}\t${Version}\t${db:Status-Status}\n',*PACKAGES)
SNAP_ARGV=('/usr/bin/snap','list')
VBOX_ARGV=('/usr/bin/VBoxManage','list','runningvms')
FIXED=(VM_ARGV,MON_ARGV,TIMER_ARGV,PKG_ARGV,SNAP_ARGV,VBOX_ARGV)
class Hold(ValueError): pass

def require(ok,why):
    if not ok:raise Hold(why)

# Bound stdout in memory; no tempfile and no additional writable mount.
OUTPUT_LIMIT=65536
COMMAND_TIMEOUT=10

def run(argv):
    require(argv in FIXED,'COMMAND_SCOPE')
    import selectors
    env=ENV if argv!=VBOX_ARGV else {**ENV,'HOME':OP['home'],'XDG_RUNTIME_DIR':f"/run/user/{OP['uid']}",'USER':OP['name'],'LOGNAME':OP['name']}
    if argv==VBOX_ARGV:require(VM is not None and os.getuid()==os.geteuid()==OP['uid'],'VBOX_GUI_IDENTITY')
    deadline=time.monotonic()+COMMAND_TIMEOUT
    p=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,cwd='/')
    data=bytearray()
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while True:
                left=deadline-time.monotonic()
                if left<=0 or not sel.select(left):raise subprocess.TimeoutExpired(argv,COMMAND_TIMEOUT)
                chunk=os.read(p.stdout.fileno(),min(8192,OUTPUT_LIMIT+1-len(data)))
                if not chunk:break
                data.extend(chunk)
                require(len(data)<=OUTPUT_LIMIT,'OUTPUT_LIMIT')
        left=deadline-time.monotonic()
        if left<=0:raise subprocess.TimeoutExpired(argv,COMMAND_TIMEOUT)
        return p.wait(timeout=left),bytes(data)
    finally:
        p.stdout.close()
        if p.poll() is None:
            p.kill()
            p.wait(timeout=2)

def props(argv,fields,runner=run):
    rc,b=runner(argv);require(rc==0 and type(b) is bytes and len(b)<=4096,'PROPERTY_QUERY')
    d={}
    for line in b.decode('ascii').splitlines():
        k,sep,v=line.partition('=');require(sep and k in fields and k not in d and re.fullmatch(r'[A-Za-z0-9._@:-]{0,80}',v),'PROPERTY_FORMAT');d[k]=v
    require(set(d)==fields,'PROPERTY_INCOMPLETE');return d

def vm_service(runner=run):
    if VM is None:return {'read_only':True,'available':False,'reason':'VM_NOT_CONFIGURED'}
    return {'read_only':True,'unit':'ha_vm_service','properties':props(VM_ARGV,VM_FIELDS,runner),'journal':'use_existing_g112a_vm_journal','guest_identity_verified':False}

def monitor(runner=run):
    if MON is None:return {'read_only':True,'available':False,'manual_start_eligible':False,'reason':'MONITOR_NOT_CONFIGURED'}
    s=props(MON_ARGV,MON_FIELDS,runner);t=props(TIMER_ARGV,{'Id','LoadState','ActiveState'},runner)
    require(s['Id']==MON_UNIT and s['LoadState']=='loaded' and s['Type']=='oneshot' and s['User']==OP['name'] and t['Id']==TIMER and t['LoadState']=='loaded','MONITOR_UNIT_SCOPE')
    return {'read_only':True,'timer':t['ActiveState'],'collector':s['ActiveState'],'result':s['Result'],'exit_status':s['ExecMainStatus'],'manual_start_eligible':t['ActiveState']=='active' and s['ActiveState']=='inactive'}

def packages(runner=run):
    rc,b=runner(PKG_ARGV);require(rc in (0,1) and len(b)<=65536,'PACKAGE_QUERY')
    data={}
    for line in b.decode('ascii').splitlines():
        parts=line.split('\t');require(len(parts)==3,'PACKAGE_FORMAT');n,v,s=parts
        require(n in PACKAGES and n not in data and s in ('installed','config-files','not-installed','unpacked','half-configured','half-installed','triggers-awaited','triggers-pending'),'PACKAGE_RECORD')
        if s=='installed':
            require(re.fullmatch(r'[A-Za-z0-9.+:~\-]{1,128}',v),'PACKAGE_VERSION');data[n]=v
    # Do not expose arbitrary manual package inventory or unknown Snap names.
    snap=None
    try:
        code,raw=runner(SNAP_ARGV)
        if code==0 and len(raw)<=65536:
            lines=raw.decode('utf-8').splitlines();snap=max(0,len(lines)-1) if lines and lines[0].split()[:2]==['Name','Version'] else None
    except (OSError,ValueError,subprocess.TimeoutExpired):pass
    return {'read_only':True,'apt_versions':data,'not_observed':sorted(set(PACKAGES)-set(data)),'snap_count':snap,'complete_inventory':False}

VBOX_IDENTITY_WARNING = "WARNING: Environment variable LOGNAME or USER does not correspond to effective user id."

def vm_health(runner=run,probe=None):
    if VM is None:return {'read_only':True,'available':False,'reason':'VM_NOT_CONFIGURED','ha_http_reachable':None,'ha_api_reachable':None,'ha_authenticated_health_verified':False}
    try:rc,b=runner(VBOX_ARGV)
    except (OSError,subprocess.TimeoutExpired):rc,b=1,b''
    vm=None; identity_warning=False
    if rc==0:
        require(type(b) is bytes and len(b)<=OUTPUT_LIMIT,'VBOX_FORMAT')
        try: lines=b.decode('utf-8').splitlines()
        except UnicodeDecodeError: raise Hold('VBOX_FORMAT') from None
        # VBoxManage may emit this exact warning on stdout. Only one leading
        # known warning is tolerated; arbitrary lines remain fail-closed.
        if lines and lines[0]==VBOX_IDENTITY_WARNING:
            identity_warning=True; lines=lines[1:]
        ids=[]
        for line in lines:
            m=re.fullmatch(r'".*" \{([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}',line)
            require(m is not None,'VBOX_FORMAT');ids.append(m.group(1).lower())
        if not identity_warning or ids:vm=VM_ID in ids
    code=None
    if probe is None:
        # Public frontend only: do not hit a protected API without credentials.
        # No redirects, no auth, no response body returned.
        try:
            # Fixed program and root-selected endpoint; no shell, no response body.
            program=("import http.client,sys; c=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=3); "
                     "c.request('GET','/',headers={'User-Agent':'TMR32-Health/1.1'}); "
                     "r=c.getresponse(); print(r.status); r.close(); c.close()")
            result=subprocess.run(('/usr/bin/python3','-I','-B','-c',program,VM['host'],str(VM['port'])),env=ENV,cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=4,check=False)
            if result.returncode==0 and re.fullmatch(rb'[1-5][0-9]{2}\n',result.stdout):code=int(result.stdout)
        except (OSError,subprocess.SubprocessError):pass
    else:code=probe()
    return {'read_only':True,'expected_vm_running':vm,'vbox_identity_warning':identity_warning,'ha_http_status':code,'ha_http_reachable':code is not None,'ha_api_reachable':None,'ha_authenticated_health_verified':False,'guest_identity_attested':False}
