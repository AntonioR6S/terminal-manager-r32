"""Bounded Chrome launch/recovery preflight for the GUI user.
The recovery write is intentionally not exposed: external launches are not fenced.
"""
import os,socket,stat,subprocess,re,time
from pathlib import Path
from chrome_contract import Hold,require,GUI_UID
from host_profile import current
P=current(); CHROME=P['chrome']; HOME=Path(P['operator']['home']);RUNTIME=Path('/run/user')/str(GUI_UID)
PROFILES={'original':Path(CHROME['original_profile']),'dedicated':Path(CHROME['dedicated_profile'])} if CHROME else {}
URLS={'home':CHROME['home_url'],'luci':CHROME['luci_url']} if CHROME else {}
WAYLAND=CHROME['wayland'] if CHROME else None
LOCKS=('SingletonLock','SingletonSocket','SingletonCookie')
LAUNCHES={'chrome_open_dashboard':('dedicated','home'),'chrome_v2_open_home':('original','home'),'chrome_v2_open_luci':('original','luci')}
ENV={'PATH':'/usr/bin:/bin','HOME':str(HOME),'LC_ALL':'C','XDG_RUNTIME_DIR':str(RUNTIME),'WAYLAND_DISPLAY':WAYLAND or '', 'DBUS_SESSION_BUS_ADDRESS':'unix:path='+str(RUNTIME/'bus'),'XDG_SESSION_TYPE':'wayland'}

def owned_directory(p):
    s=p.lstat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==GUI_UID and not s.st_mode&0o022,'PROFILE_BOUNDARY')

def inspect(profile):
    require(os.getuid()==os.geteuid()==GUI_UID and profile in PROFILES,'GUI_IDENTITY')
    p=PROFILES[profile]
    for q in (HOME,p.parent,p):owned_directory(q)
    require((RUNTIME/WAYLAND).is_socket() and (RUNTIME/'bus').is_socket(),'GUI_NOT_READY')
    lock=p/'SingletonLock'
    if not os.path.lexists(lock):
        require(not any(os.path.lexists(p/n) for n in LOCKS[1:]),'RESIDUAL_LOCKS')
        return {'profile':profile,'state':'stopped','ready':True}
    require(lock.is_symlink(),'LOCK_TYPE')
    raw=os.readlink(lock);host,sep,pid=raw.rpartition('-');require(sep and host==socket.gethostname() and pid.isdigit() and int(pid)>1,'UNVERIFIED_LOCK')
    proc=Path('/proc')/pid
    require(proc.exists() and proc.stat().st_uid==GUI_UID and (proc/'comm').read_text().strip()=='chrome','UNVERIFIED_LOCK')
    def start():return (proc/'stat').read_text().rsplit(')',1)[1].split()[19]
    b=start();args=(proc/'cmdline').read_bytes().split(b'\0');require(b==start() and args and not any(a.startswith(b'--type=') for a in args),'UNVERIFIED_LOCK')
    profiles=[a for a in args if a.startswith(b'--user-data-dir=')];require(len(profiles)<=1 and (profiles==[b'--user-data-dir='+os.fsencode(p)] or (profile=='original' and not profiles and b'--user-data-dir' not in args)),'PROFILE_MISMATCH')
    require(os.readlink(lock)==raw,'LOCK_CHANGED');return {'profile':profile,'state':'running','ready':True}

def preview(name,observe=inspect):
    require(name in LAUNCHES,'ACTION_SCOPE');p,v=LAUNCHES[name];s=observe(p)
    require(s=={'profile':p,'state':'stopped','ready':True} or s=={'profile':p,'state':'running','ready':True},'PROFILE_STATE')
    return {**s,'view':v,'visual_render_verified':False}

def argv_for(name,expected):
    require(CHROME is not None,'CHROME_NOT_CONFIGURED')
    require(name in LAUNCHES,'ACTION_SCOPE');p,v=LAUNCHES[name]
    require(expected.get('profile')==p and expected.get('view')==v and expected.get('state') in ('running','stopped') and expected.get('ready') is True,'PLAN_SCOPE')
    if p=='dedicated' and expected['state']=='running':return None
    args=['/usr/bin/google-chrome','--user-data-dir='+str(PROFILES[p]),'--ozone-platform=wayland','--no-first-run','--no-default-browser-check']
    args+=['--new-tab'] if expected['state']=='running' else ['--start-fullscreen','--new-window'];args+=[URLS[v]]
    # The user manager owns the child browser, not the socket-service cgroup.
    return ('/usr/bin/systemd-run','--user','--quiet','--collect','--property=Type=exec','--setenv=WAYLAND_DISPLAY='+WAYLAND,'--setenv=XDG_SESSION_TYPE=wayland','--',*args)

def launch(name,expected,observe=inspect,runner=None):
    require(preview(name,observe)==expected,'PLAN_CHANGED');argv=argv_for(name,expected)
    if argv is None:return {'exit_code':0,'launch_requested':False,'already_running':True,'visual_render_verified':False}
    if runner is None:
        require(os.getuid()==os.geteuid()==GUI_UID,'GUI_IDENTITY')
        runner=lambda a:subprocess.run(a,env=ENV,cwd=str(HOME),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12,check=False).returncode
    require(runner(argv)==0,'LAUNCH_UNCONFIRMED')
    # Poll observations, never repeat the launch. A transient unit's acceptance is not evidence of a new tab.
    prof,_=LAUNCHES[name]
    deadline=time.monotonic()+4
    while True:
        try: state=observe(prof)
        except (OSError,Hold):state=None
        if state=={'profile':prof,'state':'running','ready':True}:break
        require(time.monotonic()<deadline,'LAUNCH_POSTCHECK');time.sleep(0.2)
    return {'exit_code':0,'launch_requested':True,'browser_running_verified':True,'new_tab_verified':False,'dashboard_visible_verified':False,'visual_render_verified':False}

def recovery_preview():
    require(CHROME is not None,'CHROME_NOT_CONFIGURED')
    require(os.getuid()==os.geteuid()==GUI_UID,'GUI_IDENTITY')
    p=PROFILES['original']
    for q in (HOME,p.parent,p):owned_directory(q)
    count=0
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit():continue
        try:
            if proc.stat().st_uid==GUI_UID and (proc/'comm').read_text().strip().lower() in ('chrome','chromium','chrome_crashpad','chromium-browse'):count+=1
        except FileNotFoundError:continue
        except OSError:raise Hold('PROCESS_COVERAGE_UNKNOWN')
    lock=p/'SingletonLock';present=os.path.lexists(lock)
    candidate=False
    if present and not count and lock.is_symlink():
        host,sep,pid=os.readlink(lock).rpartition('-');candidate=bool(sep and host==socket.gethostname() and pid.isdigit() and int(pid)>1 and not (Path('/proc')/pid).exists())
    return {'read_only':True,'chrome_process_count':count,'lock_present':present,'stale_candidate':candidate,'items':[n for n in LOCKS if (p/n).is_symlink()],'apply_enabled':False,'reason':'EXTERNAL_LAUNCH_NOT_FENCED'}
