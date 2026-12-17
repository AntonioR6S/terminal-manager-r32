"""Fixed standing delegation. Missing file means no expanded delegation.
Only root-managed local policy may select operations, never an MCP request.
"""
import json
from pathlib import Path
POLICY_PATH = Path('/etc/tmr32-a5-maintenance/standing-actions.json')
OPTIONAL = frozenset({'ubuntu_upgrade','monitor_collect_start',
    'chrome_navigate_home','chrome_navigate_luci','chrome_reload_dashboard',
    'chrome_open_dashboard','chrome_v2_open_home','chrome_v2_open_luci'})

def parse(raw):
    def unique(pairs):
        out = {}
        for k,v in pairs:
            if k in out: raise ValueError('DUPLICATE_POLICY_KEY')
            out[k]=v
        return out
    obj=json.loads(raw,object_pairs_hook=unique)
    if type(obj) is not dict or set(obj)!={'schema','actions'} or obj['schema']!='tmr32-standing-v1':
        raise ValueError('INVALID_POLICY')
    names=obj['actions']
    if type(names) is not list or any(type(n) is not str or n not in OPTIONAL for n in names) or len(names)!=len(set(names)):
        raise ValueError('INVALID_ACTIONS')
    return frozenset(names)

def load(read_secure):
    try:return parse(read_secure(POLICY_PATH,0o600))
    except (OSError,ValueError):return frozenset()

def interval(name):
    if name=='ubuntu_upgrade':return 3600
    if name in OPTIONAL:return 120
    return 900
