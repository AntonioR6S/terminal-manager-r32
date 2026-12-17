"""Local installation profile for A6. Input is local installer data, never MCP arguments.
The generated JSON belongs in the signed runtime manifest; absent profile fails startup.
"""
import json, re, uuid
from pathlib import Path
from urllib.parse import urlsplit
from functools import lru_cache

class InvalidProfile(ValueError): pass

def need(ok, what):
    if not ok: raise InvalidProfile(what)

def exact(x, fields):
    need(type(x) is dict and set(x)==set(fields.split()), 'PROFILE_FIELDS')

def text(x, pattern, reason):
    need(type(x) is str and re.fullmatch(pattern,x) is not None,reason);return x

def path(x, parent=None):
    need(type(x) is str and 1<=len(x)<=512 and x.startswith('/') and not any(ord(c)<32 or ord(c)==127 for c in x),'PROFILE_PATH')
    p=Path(x);need(str(p)==x and '..' not in p.parts and p!=Path('/'),'PROFILE_PATH')
    if parent is not None:need(p.is_relative_to(parent) and p!=parent,'PROFILE_PATH_SCOPE')
    return p

def port(x):
    need(type(x) is int and 1<=x<=65535,'PROFILE_PORT');return x

def host(x):
    # DNS names and IPv4; bracketless IPv6 is intentionally not supported yet.
    return text(x,r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?','PROFILE_HOST')

def url(x):
    need(type(x) is str and 1<=len(x)<=1024 and all(32<ord(c)<127 for c in x),'PROFILE_URL')
    try:
        u=urlsplit(x);need(u.scheme in ('http','https') and u.hostname and not u.username and not u.password and not u.query and not u.fragment,'PROFILE_URL');host(u.hostname)
        if u.port is not None:port(u.port)
        need(u.path.startswith('/') and not u.path.startswith('//'),'PROFILE_URL')
    except (ValueError,TypeError) as e:raise InvalidProfile('PROFILE_URL') from e
    return x

def unit(x, kind):return text(x,r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.'+kind,'PROFILE_UNIT')
def digest(x):return text(x,r'[0-9a-f]{64}','PROFILE_DIGEST')

def validate(q):
    exact(q,'schema operator vm monitor chrome signer_sha256 apt_policy_sha256')
    need(q['schema']=='tmr32-local-profile-v1','PROFILE_SCHEMA')
    o=q['operator'];exact(o,'name uid gid home');text(o['name'],r'[a-z_][a-z0-9_-]{0,31}','PROFILE_USER')
    for k in ('uid','gid'):need(type(o[k]) is int and 0<o[k]<2**31 and o[k]!=65534,'PROFILE_ID')
    home=path(o['home']);runtime=Path('/run/user')/str(o['uid'])
    digest(q['signer_sha256'])
    if q['apt_policy_sha256'] is not None:digest(q['apt_policy_sha256'])
    if q['vm'] is not None:
        v=q['vm'];exact(v,'uuid service host port');unit(v['service'],'service');host(v['host']);port(v['port'])
        try:need(type(v['uuid']) is str and str(uuid.UUID(v['uuid']))==v['uuid'],'PROFILE_VM_UUID')
        except (ValueError,AttributeError,TypeError) as e:raise InvalidProfile('PROFILE_VM_UUID') from e
    if q['monitor'] is not None:
        m=q['monitor'];exact(m,'service timer');unit(m['service'],'service');unit(m['timer'],'timer')
    if q['chrome'] is not None:
        c=q['chrome'];exact(c,'bridge bridge_sha256 bridge_size socket original_profile dedicated_profile home_url luci_url wayland')
        path(c['bridge'],home);path(c['socket'],runtime);path(c['original_profile'],home);path(c['dedicated_profile'],home)
        need(c['original_profile']!=c['dedicated_profile'],'PROFILE_DUPLICATE_CHROME')
        digest(c['bridge_sha256']);need(type(c['bridge_size']) is int and 0<c['bridge_size']<=131072,'PROFILE_BRIDGE_SIZE')
        url(c['home_url']);url(c['luci_url']);text(c['wayland'],r'wayland-[0-9]{1,3}','PROFILE_WAYLAND')
    return q

def parse(raw):
    need(type(raw) is bytes and 0<len(raw)<=16384,'PROFILE_SIZE')
    def unique(pairs):
        d={}
        for k,v in pairs:need(k not in d,'PROFILE_DUPLICATE');d[k]=v
        return d
    try:q=json.loads(raw,object_pairs_hook=unique)
    except (ValueError,UnicodeError) as e:raise InvalidProfile('PROFILE_JSON') from e
    return validate(q)

@lru_cache(maxsize=1)
def current():
    # The outer signed deployment protects this fixed file like all other code.
    # No environment-variable overrides, path from requests or discovery at effect time.
    p=Path(__file__).with_name('host-settings.json')
    with p.open('rb') as f:raw=f.read(16385)
    return parse(raw)
