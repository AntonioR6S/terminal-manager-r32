#!/usr/bin/python3
"""A5 fixed-action broker. No arbitrary argv, paths, units, or root shell."""
import contextlib,fcntl,hashlib,json,math,os,pwd,re,secrets,socket,sqlite3,stat,struct,subprocess,sys,threading,time
from pathlib import Path
BASE=Path('/opt/tmr32-g112a6-fix2')
STATE=Path('/var/lib/tmr32-a5-maintenance')
MARK=Path('/etc/tmr32-a5-maintenance/allow-low-risk')
# Explicit fixed import path, only installer-owned tree.
sys.path.insert(0,str(BASE))
from maintenance_policy import ACTIONS,Denied,canonical,preview,plan_digest,resolve_apply,ENV
from maintenance_grant import verify,HISTORICAL_PUBLIC_SHA
import migration_actions as a6
import standing_policy as standing
import operator_approval as consent
LIMIT=65536
LOW={'apt_refresh','apt_cache_clean'}
SIGNED={'ha_service_restart','ha_service_start','ha_service_stop','ubuntu_upgrade','package_install_ncdu','package_remove_ncdu','host_reboot','backup_security_policy','restore_security_policy'}
SIGNED |= a6.EFFECT_NAMES
PREVIEW=set(ACTIONS)-{'security_upgrade'}
ENABLED=LOW|SIGNED

def need(ok,why):
    if not ok: raise Denied(why)
def exact(a,keys):need(type(a) is dict and set(a)==set(keys),'INVALID_ARGUMENTS')
def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,'DUPLICATE_KEY');d[k]=v
    return d

def read_request(s):
    deadline=time.monotonic()+4;b=bytearray()
    while True:
        remaining=deadline-time.monotonic();need(remaining>0,'REQUEST_TIMEOUT');s.settimeout(remaining);c=s.recv(min(4096,LIMIT+1-len(b)))
        need(bool(c),'TRUNCATED_REQUEST');b.extend(c)
        need(len(b)<=LIMIT,'REQUEST_TOO_LARGE')
        if b'\n' in b:
            need(b.endswith(b'\n') and b.count(b'\n')==1,'INVALID_FRAME');break
    def finite(raw):
        value=float(raw);need(math.isfinite(value),'INVALID_NUMBER');return value
    return json.loads(b,object_pairs_hook=unique,parse_float=finite,parse_constant=lambda _: (_ for _ in ()).throw(Denied('INVALID_NUMBER')))

def secure_file(p,mode=None):
    for q in p.parents:
        s=q.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'UNSAFE_ANCESTRY')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022 and (mode is None or stat.S_IMODE(s.st_mode)==mode) and s.st_size<=4096,'UNSAFE_FILE')
        b=f.read(4097);need(len(b)==s.st_size,'FILE_CHANGED');return b

def generation():
    try:
        value=secure_file(MARK.parent/"delegation-generation",0o600).decode("ascii").strip()
        return value if re.fullmatch(r"[0-9a-f]{64}",value) else None
    except (OSError,ValueError,Denied):return None

@contextlib.contextmanager
def dispatch_guard():
    fd=os.open(MARK.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)

def permitted():
    try:return secure_file(MARK,0o600)==b'enabled\n'
    except (OSError,Denied):return False

def capture(argv,ro):
    # Fixed preview argv only. Cap output via pipe, never return raw logs.
    need(ro is True and argv in {v.preview for v in ACTIONS.values() if v.preview},'NOT_FIXED_PREVIEW')
    if argv[0]=='internal:a6-preview':return a6.capture(argv,ro)
    import tempfile
    with tempfile.TemporaryFile() as out:
        p=subprocess.run(argv,env=ENV,cwd='/',stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.DEVNULL,timeout=60,check=False)
        out.seek(0);b=out.read(2_000_001)
    return p.returncode,b

POLICY=Path('/etc/apt/apt.conf.d/99-tmr32-domestic-security')
from host_profile import current
POLICY_SHA=current()['apt_policy_sha256']

def verified_policy(p):
    b=secure_file(p);need(hashlib.sha256(b).hexdigest()==POLICY_SHA,'POLICY_PIN');return b

def create_only(p,b,mode):
    import tempfile
    for q in p.parents:
        s=q.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'UNSAFE_ANCESTRY')
    fd,tmp=tempfile.mkstemp(prefix='.tmr32-policy-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),mode);f.write(b);f.flush();os.fsync(f.fileno())
        os.link(tmp,p,follow_symlinks=False) # fails atomically if destination exists
    finally:os.unlink(tmp)
    d=os.open(p.parent,os.O_DIRECTORY|os.O_RDONLY|os.O_CLOEXEC)
    try:os.fsync(d)
    finally:os.close(d)
    need(secure_file(p,mode)==b,'POLICY_READBACK')

def policy_effect(argv):
    backup=STATE/'apt-security.conf.backup'
    if argv==('internal:backup-security-policy',):create_only(backup,verified_policy(POLICY),0o600)
    elif argv==('internal:restore-security-policy',):create_only(POLICY,verified_policy(backup),0o644)
    else:raise Denied('UNKNOWN_INTERNAL_EFFECT')
    return 0

def reboot_precheck():
    # Query the same login manager that enforces shutdown inhibitors. Never override.
    try:
        r=subprocess.run(('/usr/bin/busctl','--system','--no-pager','get-property',
            'org.freedesktop.login1','/org/freedesktop/login1',
            'org.freedesktop.login1.Manager','BlockInhibited'),env=ENV,cwd='/',
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            timeout=5,check=False)
        m=re.fullmatch(rb's "([a-z0-9:-]*)"\s*',r.stdout)
        need(r.returncode==0 and m is not None,'REBOOT_INHIBITOR_CHECK_UNAVAILABLE')
    except (OSError,subprocess.SubprocessError):
        raise Denied('REBOOT_INHIBITOR_CHECK_UNAVAILABLE')
    need(b'shutdown' not in m.group(1).split(b':'),'REBOOT_INHIBITED')

def effect_precheck(name):
    if name=='host_reboot':reboot_precheck()
    if name=='backup_security_policy':
        verified_policy(POLICY);need(not os.path.lexists(STATE/'apt-security.conf.backup'),'BACKUP_EXISTS')
    if name=='restore_security_policy':
        verified_policy(STATE/'apt-security.conf.backup');need(not os.path.lexists(POLICY),'POLICY_EXISTS')

# FIX1: keep bounded child output locally; only fixed categories leave the broker.
LOG_LIMIT=16384

def diagnostic_category(raw):
    s=raw.lower()
    patterns=(('reboot_inhibited',(b'operation denied due to active block inhibitor',)),
              ('apt_lock',(b'could not get lock',b'unable to acquire the dpkg frontend lock',b'is another process using it')),
              ('permission_denied',(b'permission denied',b'operation not permitted',b'read-only file system')),
              ('dns',(b'temporary failure resolving',b'could not resolve')),
              ('network',(b'connection failed',b'connection timed out',b'could not connect',b'network is unreachable')),
              ('repository_auth',(b'no_pubkey',b'expkeysig',b'not signed',b'certificate verification failed',b'invalid signature')),
              ('repository_metadata',(b'does not have a release file',b'hash sum mismatch',b'404  not found',b'failed to fetch')),
              ('disk_space',(b'no space left on device',b'not enough free space')),
              ('hook_failed',(b'problem executing scripts',b'sub-process returned an error code',b'error executing')))
    return next((name for name,terms in patterns if any(term in s for term in terms)),'unclassified')

def bounded_effect_output(argv):
    # One combined pipe, continuously drained. No shell, no added privileges,
    # no effect timeout or cancellation on MCP disconnect. Keep only a tail.
    import select
    tail=bytearray();total=0;incomplete=False
    with subprocess.Popen(argv,env=ENV,cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as p:
        fd=p.stdout.fileno();os.set_blocking(fd,False);drain_deadline=None
        while True:
            if p.poll() is not None:
                if drain_deadline is None:drain_deadline=time.monotonic()+1
                if time.monotonic()>=drain_deadline:incomplete=True;break
            if not select.select([fd],[],[],0.1)[0]:continue
            try:block=os.read(fd,4096)
            except BlockingIOError:continue
            if not block:break
            total+=len(block);tail.extend(block)
            if len(tail)>LOG_LIMIT:del tail[:-LOG_LIMIT]
        code=p.wait()
    return code,bytes(tail),total>LOG_LIMIT or incomplete

def save_failure(nonce,raw):
    need(type(nonce) is str and len(nonce)==64 and all(c in '0123456789abcdef' for c in nonce),'INVALID_NONCE')
    s=STATE.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700,'STATE_BOUNDARY')
    # Fresh file, never overwrite a previous job. No attacker-controlled path.
    fd=os.open(STATE/('failure-'+nonce+'.log'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,'wb') as f:
        os.fchmod(f.fileno(),0o600);f.write(raw[:LOG_LIMIT]);f.flush();os.fsync(f.fileno())
    d=os.open(STATE,os.O_DIRECTORY|os.O_RDONLY|os.O_CLOEXEC)
    try:os.fsync(d)
    finally:os.close(d)

def execute(argv,nonce):
    need(argv in {ACTIONS[n].apply for n in ENABLED},'EFFECT_DISABLED')
    if argv[0].startswith('internal:'):return {'exit_code':policy_effect(argv)}
    code,raw,truncated=bounded_effect_output(argv)
    result={'exit_code':code}
    if code!=0:
        result.update(diagnostic_category=diagnostic_category(raw),output_truncated=truncated,local_log_saved=False)
        try:save_failure(nonce,raw);result['local_log_saved']=True
        except (OSError,Denied):pass
    return result

class Broker:
    def __init__(self,db,boot,pub,*,runner=capture,effect=None,delegated=permitted,clock=time.time,public_sha=HISTORICAL_PUBLIC_SHA,precheck=effect_precheck,standing_actions=None,approval_enabled=None,epoch=generation,guard=dispatch_guard):
        self.db=sqlite3.connect(db,check_same_thread=False,isolation_level=None);self.db.execute('PRAGMA synchronous=FULL');self.db.execute('PRAGMA journal_mode=DELETE');self.db.execute('CREATE TABLE IF NOT EXISTS jobs (nonce TEXT PRIMARY KEY, created INTEGER NOT NULL, plan TEXT NOT NULL, state TEXT NOT NULL, result TEXT)');consent.ensure_schema(self.db);self.db.execute("CREATE TABLE IF NOT EXISTS dispatch_meta (nonce TEXT PRIMARY KEY, generation TEXT, dispatched_at INTEGER)");self.db.execute("CREATE TABLE IF NOT EXISTS jobs_archive (nonce TEXT PRIMARY KEY, created INTEGER, plan TEXT, state TEXT, result TEXT, generation TEXT, dispatched_at INTEGER, approval TEXT)");self.reconcile_boot(boot);self.db.execute("DELETE FROM jobs WHERE state='prepared'");consent.prune_orphans(self.db)
        self.approval_enabled=approval_enabled if approval_enabled is not None else lambda:consent.enabled(secure_file);self.standing_actions=standing_actions if standing_actions is not None else lambda:standing.load(secure_file);self.precheck=precheck;self.boot=boot;self.pub=pub;self.runner=runner;self.effect=effect;self.delegated=delegated;self.clock=clock;self.public_sha=public_sha;self.lock=threading.Lock();self.epoch=epoch;self.guard=guard;self.prune_meta()
    def prune_meta(self):
        self.db.execute("DELETE FROM dispatch_meta WHERE nonce NOT IN (SELECT nonce FROM jobs)")
    def epoch_valid(self,nonce):
        row=self.db.execute("SELECT generation FROM dispatch_meta WHERE nonce=?",(nonce,)).fetchone()
        current=self.epoch()
        return current is not None and row is not None and row[0]==current
    def reconcile_boot(self,boot):
        for n,p,state,raw in self.db.execute("SELECT nonce,plan,state,result FROM jobs WHERE state IN ('running','reboot_dispatched')").fetchall():
            previous=json.loads(raw) if raw else {}
            if json.loads(p)['action']=='host_reboot' and previous.get('boot_before') and previous['boot_before']!=boot:
                self.db.execute('UPDATE jobs SET state=?,result=? WHERE nonce=?',('boot_change_observed',canonical({**previous,'boot_after':boot,'causality_verified':False}).decode(),n))
            else:self.db.execute("UPDATE jobs SET state='unknown_after_restart' WHERE nonce=?",(n,))
    def row(self,n):
        need(type(n) is str and len(n)==64 and all(c in '0123456789abcdef' for c in n),'INVALID_NONCE')
        r=self.db.execute('SELECT created,plan,state,result FROM jobs WHERE nonce=?',(n,)).fetchone()
        if r is None:r=self.db.execute('SELECT created,plan,state,result FROM jobs_archive WHERE nonce=?',(n,)).fetchone()
        need(r is not None,'UNKNOWN_JOB');return r
    def standing(self,name):
        return name in standing.OPTIONAL and name in self.standing_actions()
    def auth(self,name):
        if not a6.available(name):return 'disabled'
        return "local_delegation" if name in LOW or self.standing(name) else ("local_confirmation_or_signed_grant" if name in consent.ACTIONS and self.approval_enabled() else "signed_grant") if name in SIGNED else "disabled"
    def handle(self,req):
        need(type(req) is dict and type(req.get('op')) is str,'INVALID_REQUEST');op=req['op']
        with self.lock:
            if op=='capabilities':
                exact(req,{'op'});return {'actions':{n:{'preview':n in PREVIEW and a6.available(n),'apply':n in ENABLED and a6.available(n) and self.delegated() and self.epoch() is not None,'authorization':self.auth(n)} for n in ACTIONS},'low_risk_delegated':self.delegated() and self.epoch() is not None,'arbitrary_commands':False,'root_shell':False}
            if op=='diagnostics':
                exact(req,{'op','domain'});return a6.diagnostic(req['domain'])
            if op=='status':
                exact(req,{'op','nonce'});_,p,state,result=self.row(req['nonce']);return {'nonce':req['nonce'],'action':json.loads(p)['action'],'state':state,'result':json.loads(result) if result else None}
            if op=='preview':
                exact(req,{'op','action'});name=req['action'];need(type(name) is str and name in ACTIONS,'UNKNOWN_ACTION');need(name in PREVIEW and a6.available(name),'PREVIEW_DISABLED')
                # HA restart requires loaded fixed service; its actual apply is signed.
                need(not self.db.execute("SELECT 1 FROM jobs WHERE state IN ('running','reboot_dispatched','unknown_after_restart','unknown_or_failed','failed','postcheck_failed')").fetchone(),'BUSY_OR_UNRESOLVED')
                now=int(self.clock());epoch=self.epoch()
                self.db.execute("DELETE FROM jobs WHERE state='prepared' AND (created<? OR nonce IN (SELECT nonce FROM dispatch_meta WHERE generation IS NOT ?))",(now-300,epoch));consent.prune_orphans(self.db);self.prune_meta()
                need(self.db.execute('SELECT count(*) FROM jobs').fetchone()[0]<10000,'AUDIT_CAPACITY');need(self.db.execute("SELECT count(*) FROM jobs WHERE state='prepared'").fetchone()[0]<16,'PREVIEW_CAPACITY')
                self.precheck(name);p=preview(name,self.runner);now=int(self.clock());nonce=secrets.token_hex(32)
                need(not self.db.execute('SELECT 1 FROM jobs_archive WHERE nonce=?',(nonce,)).fetchone(),'NONCE_COLLISION')
                self.db.execute('BEGIN IMMEDIATE')
                try:
                    self.db.execute('INSERT INTO jobs VALUES (?,?,?,?,NULL)',(nonce,now,canonical(p).decode(),'prepared'))
                    self.db.execute('INSERT INTO dispatch_meta VALUES (?,?,NULL)',(nonce,epoch))
                    self.db.execute('COMMIT')
                except BaseException:self.db.execute('ROLLBACK');raise
                return {'nonce':nonce,'boot_id':self.boot,'issued_at':now,'expires_at':now+300,'plan_sha256':plan_digest(p),'plan':p,'apply_enabled':name in ENABLED and self.delegated() and epoch is not None,'authorization':self.auth(name)}
            if op=='apply':
                exact(req,{'op','nonce','grant','signature'});nonce=req['nonce'];created,p,state,_=self.row(nonce);now=int(self.clock());plan=json.loads(p);name=plan['action']
                need(state=='prepared' and created<=now<=created+300,'STALE_OR_USED');need(name in ENABLED and a6.available(name),'EFFECT_DISABLED');need(not self.db.execute("SELECT 1 FROM jobs WHERE state IN ('running','reboot_dispatched','unknown_after_restart','unknown_or_failed','failed','postcheck_failed')").fetchone(),'BUSY_OR_UNRESOLVED')
                need(self.delegated(),'DELEGATION_REQUIRED');need(self.epoch_valid(nonce),'DELEGATION_REVOKED')
                unsigned=req['grant'] is None and req['signature'] is None
                local_confirmed=False
                if name in LOW:need(unsigned,'DELEGATION_REQUIRED')
                elif unsigned and not self.standing(name):
                    local_confirmed=(name in consent.ACTIONS and self.approval_enabled() and consent.authorized(self.db,nonce,self.boot,plan_digest(plan),now,created))
                    need(local_confirmed,'SIGNED_GRANT_REQUIRED')
                elif not unsigned:verify(req['grant'],req['signature'],plan,nonce,self.boot,now,self.pub,expected_public_sha=self.public_sha)
                self.precheck(name);argv=resolve_apply(plan,self.runner)
                now=int(self.clock());need(created<=now<=created+300,'STALE_AFTER_PREVIEW');need(self.delegated(),'DELEGATION_REQUIRED');need(self.epoch_valid(nonce),'DELEGATION_REVOKED')
                if not unsigned:verify(req['grant'],req['signature'],plan,nonce,self.boot,now,self.pub,expected_public_sha=self.public_sha)
                if local_confirmed:need(self.approval_enabled() and consent.authorized(self.db,nonce,self.boot,plan_digest(plan),now,created),'LOCAL_APPROVAL_REVOKED_OR_EXPIRED')
                # Bound repetition of low-risk effects.
                if name in LOW or name in standing.OPTIONAL:
                    for (prev,) in self.db.execute("SELECT jobs.plan FROM jobs JOIN dispatch_meta USING(nonce) WHERE dispatch_meta.dispatched_at>?",(now-standing.interval(name),)):
                        need(json.loads(prev)['action']!=name,'RATE_LIMIT')
                if name in a6.EFFECT_NAMES:
                    for (prev,) in self.db.execute("SELECT jobs.plan FROM jobs JOIN dispatch_meta USING(nonce) WHERE dispatch_meta.dispatched_at>?",(now-120,)):
                        need(json.loads(prev)['action'] not in a6.EFFECT_NAMES,'RATE_LIMIT')
                # Reservation is durable before dispatch; never replay a consumed nonce.
                self.db.execute("UPDATE jobs SET state='running',result=? WHERE nonce=?",(canonical({'boot_before':self.boot}).decode(),nonce))
                t=threading.Thread(target=self.worker,args=(nonce,name,argv,min(created+300,req['grant']['expires_at']) if not unsigned else created+300,plan['observed']['state'] if name in a6.EFFECT_NAMES else None,unsigned and name not in LOW and not local_confirmed,local_confirmed),daemon=True);t.start()
                return {'nonce':nonce,'state':'running'}
            raise Denied('UNKNOWN_OPERATION')
    def worker_epoch_valid(self,nonce):
        with self.lock:
            return self.epoch_valid(nonce)

    def worker(self,n,name,argv,deadline,expected=None,standing_required=False,local_confirmed=False):
        try:
            # Revocation before launch still stops a queued low-risk action.
            if not self.delegated() or not self.worker_epoch_valid(n) or not a6.available(name) or (standing_required and not self.standing(name)) or (local_confirmed and not self.approval_enabled()) or self.clock()>deadline:
                with self.lock:self.db.execute("UPDATE jobs SET state='denied_before_dispatch',result=? WHERE nonce=?",(canonical({'detail':'revoked_or_expired'}).decode(),n))
                return
            if name=='host_reboot':
                try:self.precheck(name)
                except Denied as e:
                    with self.lock:self.db.execute("UPDATE jobs SET state='denied_before_dispatch',result=? WHERE nonce=?",(canonical({'detail':str(e)}).decode(),n))
                    return
                if not self.delegated() or not self.worker_epoch_valid(n) or (local_confirmed and not self.approval_enabled()) or self.clock()>deadline:
                    with self.lock:self.db.execute("UPDATE jobs SET state='denied_before_dispatch',result=? WHERE nonce=?",(canonical({'detail':'revoked_or_expired'}).decode(),n))
                    return
            # Policy lock linearizes the final reservation against local revocation.
            # After this durable boundary the effect is in flight, not cancellable.
            try:
                with self.guard(),self.lock:
                    if (not self.delegated() or not self.epoch_valid(n) or self.clock()>deadline
                        or not a6.available(name) or (standing_required and not self.standing(name))
                        or (local_confirmed and not self.approval_enabled())):
                        raise Denied('REVOKED_OR_EXPIRED')
                    self.db.execute("UPDATE dispatch_meta SET dispatched_at=? WHERE nonce=?",(int(self.clock()),n))
            except (OSError,Denied):
                with self.lock:self.db.execute("UPDATE jobs SET state='denied_before_dispatch',result=? WHERE nonce=?",(canonical({'detail':'policy_busy_revoked_or_expired'}).decode(),n))
                return
            if name in a6.EFFECT_NAMES:result=a6.effect(name,expected)
            else:result=execute(argv,n) if self.effect is None else {'exit_code':self.effect(argv)}
            code=result['exit_code'];state='completed' if code==0 else 'failed'
            if name=='host_reboot':
                result['boot_before']=self.boot
                if code==0:state='reboot_dispatched'
            if code==0 and name in {'ha_service_restart','ha_service_start','ha_service_stop'}:
                rc,raw=self.runner(ACTIONS['ha_service_status'].preview,True);expected=b'ActiveState=inactive\n' if name=='ha_service_stop' else b'ActiveState=active\n';result['service_postcheck']=rc==0 and expected in raw;state='completed' if result['service_postcheck'] else 'postcheck_failed'
                if name!='ha_service_stop':result['service_active']=result['service_postcheck']
        except Exception:state='unknown_or_failed';result={'detail':'effect_or_postcheck_exception','boot_before':self.boot}
        if name=='host_reboot':result['boot_before']=self.boot
        with self.lock:self.db.execute('UPDATE jobs SET state=?,result=? WHERE nonce=?',(state,canonical(result).decode(),n))

def authorize_peer(c,uid):
    _,peer,_=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));need(peer==uid,'PEER_DENIED')

def main():
    need(os.getuid()==os.geteuid()==0 and sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.argv[1:],'ROOT_SERVICE_REQUIRED')
    os.umask(0o077);s=STATE.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700,'STATE_BOUNDARY')
    need(os.environ.get('LISTEN_PID')==str(os.getpid()) and os.environ.get('LISTEN_FDS')=='1','SOCKET_ACTIVATION_REQUIRED')
    pub=secure_file(BASE/'deployment-public.pem');need(hashlib.sha256(pub).hexdigest()==HISTORICAL_PUBLIC_SHA,'PUBLIC_KEY_PIN')
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip();uid=pwd.getpwnam('tmr32diag').pw_uid;need(uid>0,'PEER_IDENTITY')
    server=socket.socket(fileno=3);need(server.family==socket.AF_UNIX and server.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)==1,'INVALID_SOCKET')
    broker=Broker(str(STATE/'jobs.sqlite'),boot,pub)
    serve_connections(server,uid,broker)


def serve_connections(server,uid,broker):
    # Bounded concurrent framing: slow peers do not hold the state/effect lock.
    # Four shared slots are a mitigation, not per-client isolation.
    from concurrent.futures import ThreadPoolExecutor
    slots=threading.BoundedSemaphore(4)
    def serve_peer(c):
        try:
            with c:
                try:
                    authorize_peer(c,uid);res=broker.handle(read_request(c))
                    raw=canonical(res)+b'\n'
                except Denied as e:raw=canonical({'state':'denied','reason':str(e)})+b'\n'
                except Exception:raw=b'{"state":"error","reason":"BROKER_ERROR"}\n'
                try:c.settimeout(2);c.sendall(raw)
                except OSError:pass
        finally:slots.release()
    with ThreadPoolExecutor(max_workers=4) as pool:
        while True:
            slots.acquire()
            try:
                c,_=server.accept()
            except BaseException:slots.release();raise
            pool.submit(serve_peer,c)
if __name__=='__main__':main()
