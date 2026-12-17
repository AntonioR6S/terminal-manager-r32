"""Bounded read-only SMART health, optional smartmontools; no caller-selected path.
Returns counts only, never raw SMART data, device names, model or serial numbers.
"""
import json, os, re, selectors, stat, subprocess, time
from pathlib import Path
MAX_DEVICES=4
LIMIT=131072
TIMEOUT=4
ENV={'PATH':'/usr/bin:/usr/sbin:/bin:/sbin','LC_ALL':'C'}
NAME=re.compile(r'(?:sd[a-z]{1,3}|nvme[0-9]{1,3}n[0-9]{1,3})\Z')
TOOL='/usr/sbin/smartctl'

def discover():
    # Only local whole SCSI/SATA and NVMe namespaces; do not guess RAID/USB
    # bridge options. Check actual node major/minor against kernel sysfs.
    disks=[];unknown=0
    for q in sorted(Path('/sys/block').iterdir()):
        n=q.name
        if not NAME.fullmatch(n):
            if not n.startswith(('loop','ram','zram')):unknown+=1
            continue
        try:
            raw=(q/'dev').read_text().strip();major,minor=map(int,raw.split(':'))
            node=Path('/dev')/n;s=node.lstat()
            if not stat.S_ISBLK(s.st_mode) or (os.major(s.st_rdev),os.minor(s.st_rdev))!=(major,minor):unknown+=1;continue
        except (OSError,ValueError):unknown+=1;continue
        disks.append(n)
    return disks,unknown

def run(name):
    if not NAME.fullmatch(name):raise ValueError('DEVICE_SCOPE')
    # Avoid waking standby ATA disks; unsupported bridges remain unknown.
    argv=[TOOL,'-j','-H']+(['-n','standby,2'] if name.startswith('sd') else [])+['/dev/'+name]
    p=None
    try:
        deadline=time.monotonic()+TIMEOUT
        p=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,cwd='/')
        data=bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while True:
                left=deadline-time.monotonic()
                if left<=0 or not sel.select(left):return None,None
                chunk=os.read(p.stdout.fileno(),min(8192,LIMIT+1-len(data)))
                if not chunk:break
                data.extend(chunk)
                if len(data)>LIMIT:return None,None
        left=deadline-time.monotonic()
        if left<=0:return None,None
        return p.wait(timeout=left),bytes(data)
    except (OSError,ValueError,subprocess.TimeoutExpired):return None,None
    finally:
        if p is not None:
            p.stdout.close()
            if p.poll() is None:
                p.kill()
                try:p.wait(timeout=1)
                except subprocess.TimeoutExpired:pass

def classify(code,raw):
    if type(code) is not int or not 0<=code<=255 or type(raw) is not bytes or not 0<len(raw)<=LIMIT:return 'unknown'
    try:
        q=json.loads(raw);passed=q['smart_status']['passed']
        if type(passed) is not bool:return 'unknown'
        # Bits 0–2 are command/open/SMART command errors. A failure is
        # reported only from trustworthy health evidence; no false PASS.
        if code&7:return 'unknown'
        if passed is False or code&8:return 'failed'
        return 'passed' if code==0 else 'warning'
    except (ValueError,TypeError,KeyError,RecursionError):return 'unknown'

def collect(*,enumerate_disks=discover,runner=run,available=lambda:os.path.isfile(TOOL)):
    base={'read_only':True,'scope':'whole_disk_sata_scsi_nvme_health_only','max_devices':MAX_DEVICES,'full_device_coverage':False}
    result={**base,'state':'not_observable','sampled':0,'passed':0,'failed':0,'warning':0,'unknown':0,'excluded_or_unobserved':None}
    if not available():return {**result,'reason':'SMARTCTL_NOT_INSTALLED'}
    try:disks,excluded=enumerate_disks()
    except (OSError,ValueError):return {**result,'reason':'DEVICE_ENUMERATION_UNAVAILABLE'}
    if len(set(disks))!=len(disks) or not all(NAME.fullmatch(n) for n in disks):return {**result,'reason':'DEVICE_ENUMERATION_INVALID'}
    result['excluded_or_unobserved']=excluded+max(0,len(disks)-MAX_DEVICES)
    for n in disks[:MAX_DEVICES]:
        code,raw=runner(n);result[classify(code,raw)]+=1;result['sampled']+=1
    if result['passed']+result['failed']+result['warning']>0:result['state']='sample_observed'
    return result
