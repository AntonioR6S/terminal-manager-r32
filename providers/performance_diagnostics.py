"""Bounded system performance snapshot and opt-in local aggregate history."""
import json, math, os, stat, tempfile, time
from performance_safe import collect_sample

MAX_SAMPLES=768
MAX_BYTES=131072
MIN_INTERVAL=900
MAX_AGE=8*86400
FIELDS=('cpu_total_percent','ram_total_gib','ram_available_gib','swap_used_gib')

def collect():
    data=collect_sample()
    return {'read_only':True, **data,
            'notice':'CPU aggregate across cores; category CPU per core; PID/cmdline/user excluded'}

def need(ok,why):
    if not ok:raise ValueError(why)

def checked_number(x,upper):
    return type(x) in (int,float) and 0<=x<=upper and math.isfinite(x)

def row(sample,now):
    need(type(now) is int and 0<now<2**53,'HISTORY_TIME')
    r={'utc_epoch':now,**{k:sample.get(k) for k in FIELDS}}
    need(r['cpu_total_percent'] is None or checked_number(r['cpu_total_percent'],100),'HISTORY_CPU')
    need(all(checked_number(r[k],2**40) for k in FIELDS[1:]) and r['ram_available_gib']<=r['ram_total_gib'],'HISTORY_MEMORY')
    return r

def load(path):
    try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    except FileNotFoundError:return []
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=MAX_BYTES,'HISTORY_FILE')
        raw=f.read(MAX_BYTES+1);need(len(raw)==s.st_size,'HISTORY_SIZE')
    data=json.loads(raw);need(type(data) is dict and set(data)=={'schema','samples'} and data['schema']=='tmr32-history-v1' and type(data['samples']) is list and len(data['samples'])<=MAX_SAMPLES,'HISTORY_SCHEMA')
    out=[]
    for r in data['samples']:
        need(type(r) is dict and set(r)=={'utc_epoch',*FIELDS},'HISTORY_ROW')
        checked=row(r,r['utc_epoch']);need(not out or checked['utc_epoch']-out[-1]['utc_epoch']>=MIN_INTERVAL,'HISTORY_ORDER');out.append(checked)
    return out

def save(path,rows):
    raw=json.dumps({'schema':'tmr32-history-v1','samples':rows},sort_keys=True,separators=(',',':'),allow_nan=False).encode();need(len(raw)<=MAX_BYTES,'HISTORY_SIZE')
    fd,tmp=tempfile.mkstemp(prefix='.history-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),0o600);f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        d=os.open(path.parent,os.O_DIRECTORY|os.O_RDONLY);os.fsync(d);os.close(d)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)

def sample(reg,*,clock=time.time,collector=collect):
    # Reuse the registry's existing local lock and owned state directory.
    # Avoid a redundant sampler on calls within the same 15-minute window.
    path=reg.path/'performance-history.json'
    with reg.locked():
        now=int(clock());rows=load(path)
        if rows and now<rows[-1]['utc_epoch']:
            return {'state':'clock_regressed','stored':False,'read_only_host':True}
        if rows and now-rows[-1]['utc_epoch']<MIN_INTERVAL:
            return {'state':'recent_sample_reused','stored':False,'sample':rows[-1],'read_only_host':True}
        r=row(collector(),now);rows=[v for v in rows if now-v['utc_epoch']<=MAX_AGE]
        save(path,(rows+[r])[-MAX_SAMPLES:])
        return {'state':'sample_stored','stored':True,'sample':r,'read_only_host':True}

def history(reg,hours,*,clock=time.time):
    need(type(hours) is int and 1<=hours<=168,'HISTORY_HOURS')
    now=int(clock())
    with reg.locked():rows=load(reg.path/'performance-history.json')
    need(not rows or now>=rows[-1]['utc_epoch'],'HISTORY_CLOCK')
    selected=[r for r in rows if 0<=now-r['utc_epoch']<=hours*3600]
    def stats(k):
        vals=[r[k] for r in selected if r[k] is not None]
        return {'count':len(vals),'min':min(vals),'max':max(vals),'mean':round(sum(vals)/len(vals),3)} if vals else None
    return {'read_only':True,'state':'sample_observed' if selected else 'not_observed','hours':hours,'sample_count':len(selected),'first_utc_epoch':selected[0]['utc_epoch'] if selected else None,'last_utc_epoch':selected[-1]['utc_epoch'] if selected else None,'metrics':{k:stats(k) for k in FIELDS},'continuous_coverage_verified':False,'minimum_sample_interval_seconds':MIN_INTERVAL}
