#!/usr/bin/python3
"""Independent, unprivileged MCP registry of bounded declarative diagnostics."""
import contextlib, fcntl, json, math, os, re, stat, sys, tempfile
from pathlib import Path

NAME = re.compile(r'diag_local_[a-z][a-z0-9_]{2,35}\Z')
FIELDS = {
    'memory': ('total_bytes', 'available_bytes', 'swap_total_bytes', 'swap_free_bytes'),
    'storage': ('total_bytes', 'available_bytes', 'total_inodes', 'available_inodes'),
    'load': ('load_1min', 'load_5min', 'load_15min', 'logical_cpus'),
    'uptime': ('uptime_seconds',),
    'cpu_times': ('active_ticks','idle_ticks','iowait_ticks','steal_ticks'),
    'scheduler': ('runnable','blocked','forks_total','context_switches_total'),
    'pressure': ('cpu_some_avg10_pct','memory_some_avg10_pct','io_some_avg10_pct'),
    'network_totals': ('rx_bytes','tx_bytes','errors','drops'),
}
MAX_LINE=16384
MAX_REGISTRY=65536
MAX_TOOLS=32
STATE=Path('/var/lib/tmr32-delegated')
AUTH=Path('/etc/tmr32-delegated/enabled')

class Denied(Exception): pass

def need(ok, reason):
    if not ok: raise Denied(reason)

def exact(obj, keys):
    need(type(obj) is dict and set(obj)==set(keys), 'INVALID_FIELDS')

def read_json(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            if k in d: raise ValueError('duplicate key')
            d[k]=v
        return d
    def no_constant(_): raise ValueError('nonfinite number')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=no_constant)

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()

def validate_recipe(r):
    exact(r, ('name','steps'))
    need(type(r['name']) is str and NAME.fullmatch(r['name']), 'INVALID_NAME')
    steps=r['steps']; need(type(steps) is list and 1<=len(steps)<=len(FIELDS), 'INVALID_STEPS')
    seen=set()
    for s in steps:
        exact(s, ('probe','fields')); p=s['probe']; fs=s['fields']
        need(type(p) is str and p in FIELDS and p not in seen, 'INVALID_PROBE'); seen.add(p)
        need(type(fs) is list and 1<=len(fs)<=len(FIELDS[p]), 'INVALID_PROJECTION')
        need(all(type(f) is str and f in FIELDS[p] for f in fs) and len(set(fs))==len(fs), 'INVALID_PROJECTION')
    return r

def validate_registry(r):
    exact(r, ('revision','recipes'))
    need(type(r['revision']) is int and 0<=r['revision']<2**53-1, 'INVALID_REVISION')
    need(type(r['recipes']) is list and len(r['recipes'])<=MAX_TOOLS, 'INVALID_REGISTRY')
    names=[validate_recipe(x)['name'] for x in r['recipes']]
    need(len(names)==len(set(names)), 'DUPLICATE_RECIPE')
    return r

def get_fixed(path, limit):
    with open(path,'rb') as f: b=f.read(limit+1)
    need(len(b)<=limit, 'PROBE_TOO_LARGE'); return b.decode('ascii')

def kernel_stat():
    return get_fixed('/proc/stat', 262144).splitlines()

def uint(s):
    need(type(s) is str and s.isascii() and s.isdigit() and len(s)<=24, 'COUNTER_UNAVAILABLE')
    return int(s)

def pressure_avg10(resource):
    # Optional PSI: an absent kernel feature is unknown, not zero pressure.
    paths={'cpu':'/proc/pressure/cpu','memory':'/proc/pressure/memory','io':'/proc/pressure/io'}
    need(resource in paths,'INVALID_PROBE')
    try: raw=get_fixed(paths[resource],4096)
    except (FileNotFoundError,PermissionError): return None
    lines=[line.split() for line in raw.splitlines() if line.startswith('some ')]
    need(len(lines)==1,'PRESSURE_UNAVAILABLE')
    values=[v[6:] for v in lines[0][1:] if v.startswith('avg10=')]
    need(len(values)==1,'PRESSURE_UNAVAILABLE')
    try: value=float(values[0])
    except ValueError: raise Denied('PRESSURE_UNAVAILABLE') from None
    need(math.isfinite(value) and 0<=value<=100,'PRESSURE_UNAVAILABLE')
    return value

def probe(p):
    if p=='memory':
        wanted={'MemTotal':'total_bytes','MemAvailable':'available_bytes','SwapTotal':'swap_total_bytes','SwapFree':'swap_free_bytes'}
        result={}
        for line in get_fixed('/proc/meminfo', 32768).splitlines():
            k,sep,v=line.partition(':')
            if k in wanted:
                x=v.split(); need(len(x)==2 and x[1]=='kB' and x[0].isdigit(), 'MEMORY_UNAVAILABLE')
                result[wanted[k]]=int(x[0])*1024
        need(set(result)==set(FIELDS[p]), 'MEMORY_UNAVAILABLE'); return result
    if p=='storage':
        s=os.statvfs('/')
        return {'total_bytes':s.f_blocks*s.f_frsize,'available_bytes':s.f_bavail*s.f_frsize,'total_inodes':s.f_files,'available_inodes':s.f_favail}
    if p=='load':
        a,b,c=os.getloadavg(); n=os.cpu_count()
        need(all(math.isfinite(x) and x>=0 for x in (a,b,c)) and type(n) is int and n>0, 'LOAD_UNAVAILABLE')
        return dict(zip(FIELDS[p], (a,b,c,n)))
    if p=='uptime':
        t=float(get_fixed('/proc/uptime',1024).split()[0]); need(math.isfinite(t) and t>=0, 'UPTIME_UNAVAILABLE')
        return {'uptime_seconds':round(t,2)}
    if p=='cpu_times':
        rows=[line.split()[1:] for line in kernel_stat() if line.startswith('cpu ')]
        need(len(rows)==1 and len(rows[0])>=8,'CPU_TIMES_UNAVAILABLE')
        v=list(map(uint,rows[0][:8]))
        # Linux /proc/stat counters are cumulative; guest time is already
        # included in user/nice and must not be added again.
        return {'active_ticks':sum(v[i] for i in (0,1,2,5,6)),
                'idle_ticks':v[3],'iowait_ticks':v[4],'steal_ticks':v[7]}
    if p=='scheduler':
        keys={'procs_running':'runnable','procs_blocked':'blocked','processes':'forks_total','ctxt':'context_switches_total'}
        result={}
        for line in kernel_stat():
            v=line.split()
            if v and v[0] in keys:
                k=keys[v[0]];need(len(v)==2 and k not in result,'SCHEDULER_UNAVAILABLE');result[k]=uint(v[1])
        need(set(result)==set(FIELDS[p]),'SCHEDULER_UNAVAILABLE');return result
    if p=='pressure':
        return {f'{name}_some_avg10_pct':pressure_avg10(name) for name in ('cpu','memory','io')}
    if p=='network_totals':
        # Aggregate non-loopback interface counters, not WAN traffic. Virtual
        # interfaces can count the same bytes more than once. No addresses.
        rows=get_fixed('/proc/net/dev',131072).splitlines()
        result=dict.fromkeys(FIELDS[p],0);seen=set()
        need(len(rows)>=2 and 'Inter-' in rows[0] and 'bytes' in rows[1],'NETWORK_UNAVAILABLE')
        for line in rows[2:]:
            name,sep,raw=line.rpartition(':');name=name.strip()
            need(sep and name and name not in seen,'NETWORK_UNAVAILABLE');seen.add(name)
            v=raw.split();need(len(v)==16,'NETWORK_UNAVAILABLE')
            nums=list(map(uint,v))
            if name=='lo':continue
            result['rx_bytes']+=nums[0];result['tx_bytes']+=nums[8]
            result['errors']+=nums[2]+nums[10];result['drops']+=nums[3]+nums[11]
        return result
    raise Denied('INVALID_PROBE')

class Registry:
    def __init__(self, path=STATE, auth=AUTH, auth_uid=0):
        self.path=path; self.auth=auth; self.auth_uid=auth_uid
    def authorized(self):
        try:
            fd=os.open(self.auth,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
            with os.fdopen(fd,'rb') as f:
                s=os.fstat(f.fileno())
                return stat.S_ISREG(s.st_mode) and s.st_uid==self.auth_uid and not s.st_mode&0o022 and s.st_size==8 and f.read(9)==b'enabled\n'
        except OSError: return False
    def require(self): need(self.authorized(),'DELEGATION_REVOKED')
    @contextlib.contextmanager
    def locked(self):
        s=self.path.stat(); need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,'STATE_PERMISSIONS')
        fd=os.open(self.path/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600)
        try:
            s=os.fstat(fd); need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,'LOCK_PERMISSIONS')
            fcntl.flock(fd,fcntl.LOCK_EX); yield
        finally: os.close(fd)
    def load(self):
        try: fd=os.open(self.path/'registry.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        except FileNotFoundError: return {'revision':0,'recipes':[]}
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(f.fileno()); need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=MAX_REGISTRY,'REGISTRY_PERMISSIONS')
            b=f.read(MAX_REGISTRY+1); need(len(b)==s.st_size,'REGISTRY_SIZE')
        return validate_registry(read_json(b))
    def save(self,r):
        raw=canonical(validate_registry(r)); need(len(raw)<=MAX_REGISTRY,'REGISTRY_SIZE')
        fd,p=tempfile.mkstemp(prefix='.registry-',dir=self.path)
        try:
            with os.fdopen(fd,'wb') as f: f.write(raw); f.flush(); os.fsync(f.fileno())
            os.replace(p,self.path/'registry.json')
            d=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try: os.fsync(d)
            finally: os.close(d)
        finally:
            if os.path.lexists(p): os.unlink(p)
    def list(self):
        with self.locked():
            r=self.load(); return dict(r, delegation_enabled=self.authorized())
    def change(self,op,args):
        exact(args, ('expected_revision','recipe') if op=='install' else ('expected_revision','name'))
        need(type(args['expected_revision']) is int,'INVALID_REVISION')
        with self.locked():
            self.require(); r=self.load(); need(args['expected_revision']==r['revision'],'STALE_REVISION')
            if op=='install':
                q=validate_recipe(args['recipe']); need(len(r['recipes'])<MAX_TOOLS,'CATALOG_FULL')
                need(not any(x['name']==q['name'] for x in r['recipes']),'ALREADY_EXISTS'); r['recipes'].append(q); name=q['name']
            else:
                name=args['name']; need(type(name) is str and NAME.fullmatch(name),'INVALID_NAME')
                old=len(r['recipes']);r['recipes']=[x for x in r['recipes'] if x['name']!=name];need(len(r['recipes'])==old-1,'NOT_FOUND')
            r['revision']+=1;self.require();self.save(r)
            return {'state':'installed' if op=='install' else 'removed','name':name,'revision':r['revision'],'scope':'delegated_readonly_local_registry'}
    def run(self,name):
        need(type(name) is str and NAME.fullmatch(name),'INVALID_NAME')
        with self.locked():
            self.require();r=self.load();q=next((x for x in r['recipes'] if x['name']==name),None);need(q is not None,'NOT_FOUND')
            out={}
            for s in q['steps']:
                self.require();p=s['probe'];v=probe(p);out[p]={k:v[k] for k in s['fields']}
            self.require();return {'state':'ready','read_only':True,'name':name,'revision':r['revision'],'result':out,'scope':'host-visible kernel counters; storage is root filesystem; CPU/network totals cumulative; network interfaces may double-count traffic; null PSI means unavailable'}

EMPTY={'type':'object','properties':{},'additionalProperties':False}
NAME_SCHEMA={'type':'string','pattern':r'^diag_local_[a-z][a-z0-9_]{2,35}$'}
REV={'type':'integer','minimum':0,'maximum':2**53-2}
RECIPE={'type':'object','properties':{'name':NAME_SCHEMA,'steps':{'type':'array','minItems':1,'maxItems':len(FIELDS),'items':{'type':'object','properties':{'probe':{'type':'string','enum':list(FIELDS)},'fields':{'type':'array','minItems':1,'maxItems':4,'items':{'type':'string','enum':sorted({x for v in FIELDS.values() for x in v})},'uniqueItems':True}},'required':['probe','fields'],'additionalProperties':False}}},'required':['name','steps'],'additionalProperties':False}

def schema(**kw): return {'type':'object','properties':kw,'required':list(kw),'additionalProperties':False}
def tool(n,d,s,ro): return {'name':n,'description':d,'inputSchema':s,'annotations':{'readOnlyHint':ro,'destructiveHint':n=='delegated_recipe_remove','openWorldHint':False}}
FIXED=[tool('delegated_recipe_capabilities','Allowed local read-only probes and fields; no arbitrary commands or code.',EMPTY,True),tool('delegated_recipe_list','List installed delegated tools and current catalog revision.',EMPTY,True),tool('delegated_recipe_install','Install one declarative local diagnostic tool; requires active operator delegation and current revision.',schema(expected_revision=REV,recipe=RECIPE),False),tool('delegated_recipe_remove','Remove one delegated tool only; requires active delegation and current revision.',schema(expected_revision=REV,name=NAME_SCHEMA),False),tool('delegated_recipe_run','Run an installed diagnostic by name, including when a client has cached tools/list.',schema(name=NAME_SCHEMA),True)]

def result(i,x): return {'jsonrpc':'2.0','id':i,'result':x}
def error(i,c,msg): return {'jsonrpc':'2.0','id':i,'error':{'code':c,'message':msg}}
def toolresult(i,x,err=False): return result(i,{'content':[{'type':'text','text':canonical(x).decode()}],'isError':err})

def handle(req,registry):
    if type(req) is not dict or req.get('jsonrpc')!='2.0':return error(None,-32600,'Invalid request'),False
    if 'id' not in req:return None,False
    i=req['id'];m=req.get('method');p=req.get('params',{})
    if type(i) not in (int,str) or type(m) is not str or type(p) is not dict:return error(None,-32600,'Invalid request'),False
    if m=='initialize':
        ver=p.get('protocolVersion');return result(i,{'protocolVersion':ver if ver in ('2024-11-05','2025-03-26','2025-06-18','2025-11-25') else '2025-06-18','capabilities':{'tools':{'listChanged':True}},'serverInfo':{'name':'tmr32-delegated','version':'1.0.0'}}),False
    if m=='ping':return result(i,{}),False
    if m=='tools/list':
        try:
            r=registry.list();tools=FIXED+[tool(x['name'],'Installed local read-only diagnostic: '+', '.join(s['probe'] for s in x['steps']),EMPTY,True) for x in r['recipes']] if r['delegation_enabled'] else FIXED
            return result(i,{'tools':tools}),False
        except Exception:return error(i,-32603,'Catalog unavailable'),False
    if m!='tools/call':return error(i,-32601,'Method not found'),False
    try:
        need(not(set(p)-{'name','arguments','_meta'}) and type(p.get('name')) is str,'INVALID_PARAMS'); n=p['name'];a=p.get('arguments',{});need(type(a) is dict,'INVALID_PARAMS')
        if n=='delegated_recipe_capabilities':exact(a,());o={'probes':FIELDS,'max_tools':MAX_TOOLS,'delegation_enabled':registry.authorized(),'arbitrary_code':False,'root_operations':False}
        elif n=='delegated_recipe_list':exact(a,());o=registry.list()
        elif n=='delegated_recipe_install':return toolresult(i,registry.change('install',a)),True
        elif n=='delegated_recipe_remove':return toolresult(i,registry.change('remove',a)),True
        elif n=='delegated_recipe_run':exact(a,('name',));o=registry.run(a['name'])
        elif NAME.fullmatch(n):exact(a,());o=registry.run(n)
        else:raise Denied('UNKNOWN_TOOL')
        return toolresult(i,o),False
    except Denied as e:return toolresult(i,{'state':'denied','reason':str(e)},True),False
    except Exception:return toolresult(i,{'state':'error','reason':'INTERNAL_OR_PROBE_UNAVAILABLE'},True),False

def emit(x):
    sys.stdout.buffer.write(canonical(x)+b'\n');sys.stdout.buffer.flush()

def selftest():
    with tempfile.TemporaryDirectory(dir=STATE) as d:
        p=Path(d); a=p/'enabled';a.write_bytes(b'enabled\n');a.chmod(0o600);r=Registry(p,a,os.geteuid())
        q={'name':'diag_local_selftest','steps':[{'probe':k,'fields':list(v)} for k,v in FIELDS.items()]}
        assert r.change('install',{'expected_revision':0,'recipe':q})['revision']==1
        assert r.run(q['name'])['state']=='ready'
        assert r.change('remove',{'expected_revision':1,'name':q['name']})['revision']==2
        a.unlink()
        try:r.change('install',{'expected_revision':2,'recipe':q})
        except Denied as e:assert str(e)=='DELEGATION_REVOKED'
        else:raise AssertionError('revocation failed')

def main():
    need(os.geteuid()!=0,'ROOT_FORBIDDEN');os.umask(0o077)
    if sys.argv[1:]==['--selftest']:selftest();return 0
    need(sys.argv[1:]==[],'INVALID_ARGS');r=Registry()
    while True:
        line=sys.stdin.buffer.readline(MAX_LINE+1)
        if not line:return 0
        if len(line)>MAX_LINE or not line.endswith(b'\n'):return 2
        try:req=read_json(line);res,changed=handle(req,r)
        except (ValueError,UnicodeError,RecursionError):res,changed=error(None,-32700,'Parse error'),False
        if res is not None:emit(res)
        if changed:emit({'jsonrpc':'2.0','method':'notifications/tools/list_changed'})

if __name__=='__main__':raise SystemExit(main())
