#!/usr/bin/python3
"""Local owner control of clean-host delegation. Never exposed as an MCP tool."""
import argparse,fcntl,json,os,stat,sys,tempfile
from pathlib import Path
MAINT=Path('/etc/tmr32-a5-maintenance')
RECIPES=Path('/etc/tmr32-delegated')
MARK='allow-low-risk';STANDING='standing-actions.json';CONFIRM='allow-local-confirmation';RECIPE_MARK='enabled'

def need(ok,why):
    if not ok:raise ValueError(why)

def atomic(p,raw,mode):
    fd,tmp=tempfile.mkstemp(prefix='.policy-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),mode);f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)

def checked_dirs(maint,recipes):
    for p in (maint,recipes):
        for q in (p,*p.parents):
            s=q.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'POLICY_DIRECTORY_SCOPE')

def revoke(maint,recipes):
    for p in (maint/MARK,recipes/RECIPE_MARK,maint/CONFIRM,maint/STANDING):p.unlink(missing_ok=True)

def configure(maint,recipes,*,upgrade=False,local_confirmation=False,recipe_delegation=False,monitor=False,chrome=False):
    # Revocation before policy change, markers last. A failed operation stays revoked.
    revoke(maint,recipes)
    try:
        actions=(['ubuntu_upgrade'] if upgrade else [])+(['monitor_collect_start'] if monitor else [])+(['chrome_navigate_home','chrome_navigate_luci','chrome_reload_dashboard','chrome_open_dashboard','chrome_v2_open_home','chrome_v2_open_luci'] if chrome else [])
        atomic(maint/STANDING,(json.dumps({'schema':'tmr32-standing-v1','actions':actions},sort_keys=True)+'\n').encode(),0o600)
        if local_confirmation:atomic(maint/CONFIRM,b'enabled\n',0o600)
        if recipe_delegation:atomic(recipes/RECIPE_MARK,b'enabled\n',0o644)
        atomic(maint/MARK,b'enabled\n',0o600)
    except BaseException:
        revoke(maint,recipes);raise

def status(maint,recipes):
    def enabled(p):
        try:return p.read_bytes()==b'enabled\n'
        except FileNotFoundError:return False
    try:actions=json.loads((maint/STANDING).read_bytes())['actions']
    except (OSError,ValueError,KeyError,TypeError):actions=[]
    return {'maintenance_enabled':enabled(maint/MARK),'standing_actions':actions,'local_confirmation':enabled(maint/CONFIRM),'recipe_delegation':enabled(recipes/RECIPE_MARK),'note':'Actual remote capabilities also depend on current broker state.'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['status','enable','revoke']);p.add_argument('--allow-upgrade',action='store_true');p.add_argument('--allow-recipes',action='store_true');p.add_argument('--local-confirmation',action='store_true');p.add_argument('--allow-monitor',action='store_true');p.add_argument('--allow-chrome',action='store_true');a=p.parse_args()
    need(os.getuid()==os.geteuid()==0,'LOCAL_ROOT_REQUIRED');checked_dirs(MAINT,RECIPES)
    fd=os.open(MAINT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        if a.action=='enable':
            need(sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_TTY_REQUIRED')
            print('Delegated: APT index refresh, APT cache cleanup. Ubuntu upgrades:',a.allow_upgrade,'diagnostic recipes:',a.allow_recipes,'local confirmation of sensitive effects:',a.local_confirmation,'external monitor:',a.allow_monitor,'Chrome:',a.allow_chrome)
            need(input('Digita ABILITA PORTABLE: ')=='ABILITA PORTABLE','CANCELLED')
            configure(MAINT,RECIPES,upgrade=a.allow_upgrade,local_confirmation=a.local_confirmation,recipe_delegation=a.allow_recipes,monitor=a.allow_monitor,chrome=a.allow_chrome)
        elif a.action=='revoke':revoke(MAINT,RECIPES)
        print(json.dumps(status(MAINT,RECIPES),sort_keys=True,indent=2))
    finally:os.close(fd)
if __name__=='__main__':
    try:main()
    except (OSError,ValueError) as e:sys.exit('HOLD: '+str(e))
