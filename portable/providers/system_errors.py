"""Bounded, unprivileged current-boot journal priority summary; no raw events."""
import json, os, selectors, subprocess, time

ARGV=('/usr/bin/journalctl','--no-pager','--quiet','--boot=0','--priority=0..4',
      '--lines=200','--output=json','--output-fields=PRIORITY')
LIMIT=262144
MAX_ROWS=200
TIMEOUT=4
ENV={'PATH':'/usr/bin:/bin','LC_ALL':'C','SYSTEMD_COLORS':'0','SYSTEMD_PAGER':'cat'}


def _read():
    p=None
    try:
        deadline=time.monotonic()+TIMEOUT
        p=subprocess.Popen(ARGV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL,env=ENV,cwd='/')
        data=bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while True:
                left=deadline-time.monotonic()
                if left<=0 or not sel.select(left):return None
                chunk=os.read(p.stdout.fileno(),min(8192,LIMIT+1-len(data)))
                if not chunk:break
                data.extend(chunk)
                if len(data)>LIMIT:return None
        left=deadline-time.monotonic()
        if left<=0 or p.wait(timeout=left)!=0:return None
        return bytes(data)
    except (OSError,ValueError,subprocess.TimeoutExpired):return None
    finally:
        if p is not None:
            p.stdout.close()
            if p.poll() is None:
                p.kill()
                try:p.wait(timeout=1)
                except subprocess.TimeoutExpired:pass


def summarize(raw):
    base={'read_only':True,'scope':'current_boot_visible_journal_only',
          'complete_coverage':False,'max_events':MAX_ROWS}
    unknown={**base,'state':'not_observable','events_sampled':None,
             'priority_counts':None,'sample_limit_reached':None}
    if type(raw) is not bytes or not raw or len(raw)>LIMIT:return unknown
    rows=raw.splitlines()
    if not 0<len(rows)<=MAX_ROWS:return unknown
    counts={str(i):0 for i in range(5)}
    try:
        for row in rows:
            event=json.loads(row)
            if type(event) is not dict:return unknown
            pr=event.get('PRIORITY')
            if type(pr) is not str or pr not in counts:return unknown
            counts[pr]+=1
    except (ValueError,UnicodeError,RecursionError):return unknown
    return {**base,'state':'sample_observed','events_sampled':len(rows),
            'priority_counts':counts,'sample_limit_reached':len(rows)==MAX_ROWS}


def collect():
    return summarize(_read())
