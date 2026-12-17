#!/usr/bin/python3
"""Local owner control of clean-host delegation. Never exposed as an MCP tool."""
import argparse,contextlib,fcntl,hashlib,json,os,re,secrets,sqlite3,stat,subprocess,sys,tempfile,time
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
    atomic(maint/"delegation-generation",(secrets.token_hex(32)+"\n").encode(),0o600)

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

def secure_read(path,mode,limit):
    for q in path.parents:
        st=q.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'RECOVERY_ANCESTRY')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==mode and st.st_size<=limit,'RECOVERY_FILE_METADATA')
        b=f.read(limit+1);need(len(b)==st.st_size,'RECOVERY_FILE_CHANGED');return b

BLOCKED=('running','reboot_dispatched','unknown_after_restart','unknown_or_failed','failed','postcheck_failed')
EXACT_ERROR=b'Call to Reboot failed: Operation denied due to active block inhibitor'

def inspect_failure(db,nonce,boot,raw):
    need(re.fullmatch(r'[0-9a-f]{64}',nonce) is not None,'INVALID_NONCE')
    rows=db.execute("SELECT nonce,created,plan,state,result FROM jobs WHERE state IN (?,?,?,?,?,?)",BLOCKED).fetchall()
    need(len(rows)==1 and rows[0][0]==nonce and rows[0][3]=='failed','NOT_SINGLE_KNOWN_FAILURE')
    n,created,plan,state,result=rows[0];p=json.loads(plan);r=json.loads(result)
    need(p.get('action')=='host_reboot' and p.get('applicable') is True,'NOT_REBOOT_FAILURE')
    need(r.get('boot_before')==boot and type(r.get('exit_code')) is int and r['exit_code']==1 and r.get('local_log_saved') is True and r.get('output_truncated') is False and r.get('diagnostic_category') in ('unclassified','reboot_inhibited'),'UNVERIFIED_FAILURE')
    need(raw.strip()==EXACT_ERROR,'UNRECOGNIZED_FAILURE_LOG')
    need('local_acknowledgment' not in r,'ALREADY_ACKNOWLEDGED')
    return rows[0],r

def acknowledge(state_dir,maint,recipes,nonce,boot,confirm):
    # Caller holds the local policy lock. Fail closed; do not resolve unknown outcomes.
    need(re.fullmatch(r'[0-9a-f]{64}',nonce) is not None,'INVALID_NONCE')
    checked_dirs(maint,recipes)
    def revoked():need(not any(os.path.lexists(p) for p in (maint/MARK,maint/CONFIRM,maint/STANDING,recipes/RECIPE_MARK)),'REVOKE_FIRST')
    revoked();st=state_dir.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700,'RECOVERY_STATE')
    path=state_dir/'jobs.sqlite';secure_read(path,0o600,32*1024*1024)
    log=state_dir/('failure-'+nonce+'.log');raw=secure_read(log,0o600,16384)
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=5)) as db:
        db.execute('PRAGMA synchronous=FULL');need(db.execute('PRAGMA quick_check').fetchall()==[('ok',)],'DB_INTEGRITY')
        before,r=inspect_failure(db,nonce,boot,raw)
        need(confirm({'nonce':nonce,'original_state':'failed','original_result':r,'log_sha256':hashlib.sha256(raw).hexdigest()}),'CANCELLED')
        db.execute('BEGIN IMMEDIATE')
        try:
            revoked();need(secure_read(log,0o600,16384)==raw,'FAILURE_LOG_CHANGED');row,r=inspect_failure(db,nonce,boot,raw);need(row==before,'RECEIPT_CHANGED')
            # Keep original result fields and the exact original serialized receipt, including state.
            r['local_acknowledgment']={'original_state':'failed','original_result_json':row[4], 'reason':'verified_reboot_inhibited_no_boot_change','log_sha256':hashlib.sha256(raw).hexdigest(),'boot_id':boot,'acknowledged_at':int(time.time())}
            c=db.execute("UPDATE jobs SET state='failed_acknowledged',result=? WHERE nonce=? AND state='failed'",(json.dumps(r,sort_keys=True,separators=(',',':')),nonce));need(c.rowcount==1,'RECEIPT_CHANGED');db.execute('COMMIT')
        except BaseException:db.execute('ROLLBACK');raise
    return {'state':'failed_acknowledged','nonce':nonce,'maintenance_enabled':False,'original_failure_preserved':True}

def require_revoked(maint,recipes):
    need(not any(os.path.lexists(q) for q in (maint/MARK,maint/CONFIRM,maint/STANDING,recipes/RECIPE_MARK)),'REVOKE_FIRST')

@contextlib.contextmanager
def state_db(state_dir):
    st=state_dir.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700,'RECOVERY_STATE')
    path=state_dir/'jobs.sqlite'
    for q in path.parents:
        st=q.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'RECOVERY_ANCESTRY')
    st=path.lstat();need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,'DB_METADATA')
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=5)) as db:
        db.execute('PRAGMA synchronous=FULL');need(db.execute('PRAGMA quick_check').fetchall()==[('ok',)],'DB_INTEGRITY')
        yield db

def acknowledge_known(state_dir,maint,recipes,nonce,confirm):
    """Root attests post-failure review. Unknown and running effects are never cleared."""
    checked_dirs(maint,recipes);require_revoked(maint,recipes)
    need(re.fullmatch(r'[0-9a-f]{64}',nonce) is not None,'INVALID_NONCE')
    with state_db(state_dir) as db:
        row=db.execute('SELECT nonce,created,plan,state,result FROM jobs WHERE nonce=?',(nonce,)).fetchone()
        need(row is not None and row[3] in ('failed','postcheck_failed'),'NOT_KNOWN_FAILURE')
        result=json.loads(row[4]);need(type(result) is dict and type(result.get('exit_code')) is int and 'local_acknowledgment' not in result,'INVALID_FAILURE_RECEIPT')
        need((row[3]=='failed' and result['exit_code']!=0) or (row[3]=='postcheck_failed' and result.get('service_postcheck') is False),'INCONSISTENT_FAILURE_RECEIPT')
        log=state_dir/('failure-'+nonce+'.log')
        raw=secure_read(log,0o600,16384) if result.get('local_log_saved') is True else None
        details={'nonce':nonce,'plan':json.loads(row[2]),'original_state':row[3],'original_result':result,'log_sha256':hashlib.sha256(raw).hexdigest() if raw is not None else None}
        need(confirm(details),'CANCELLED')
        db.execute('BEGIN IMMEDIATE')
        try:
            require_revoked(maint,recipes)
            need(db.execute('SELECT nonce,created,plan,state,result FROM jobs WHERE nonce=?',(nonce,)).fetchone()==row,'RECEIPT_CHANGED')
            if raw is not None:need(secure_read(log,0o600,16384)==raw,'FAILURE_LOG_CHANGED')
            result['local_acknowledgment']={'original_state':row[3],'original_result_json':row[4], 'reason':'administrator_reviewed_known_failure_not_success', 'log_sha256':details['log_sha256'],'acknowledged_at':int(time.time())}
            db.execute("UPDATE jobs SET state='failed_acknowledged',result=? WHERE nonce=?",(json.dumps(result,sort_keys=True,separators=(',',':')),nonce));db.execute('COMMIT')
        except BaseException:db.execute('ROLLBACK');raise
    return {'state':'failed_acknowledged','nonce':nonce,'maintenance_enabled':False,'original_failure_preserved':True,'success_certified':False}

def recovery_units_stopped():
    # No service mutation here. Administrator stops activation sources first.
    for unit in ('tmr32-portable.service','tmr32-a5-maintenance.socket','tmr32-a5-maintenance.service'):
        q=subprocess.run(['/usr/bin/systemctl','show','--property=LoadState,ActiveState,MainPID,ControlPID,Job',unit],capture_output=True,check=True,timeout=10)
        fields=dict(line.split('=',1) for line in q.stdout.decode().splitlines() if '=' in line)
        need(fields.get('LoadState')=='loaded' and fields.get('ActiveState')=='inactive' and (not unit.endswith('.service') or (fields.get('MainPID')=='0' and fields.get('ControlPID')=='0')) and fields.get('Job') in ('','0'),'RECOVERY_UNITS_NOT_STOPPED:'+unit)

def acknowledge_unknown(state_dir,maint,recipes,nonce,confirm,*,quiescent=recovery_units_stopped,boot=None):
    """Local cold-recovery attestation, not a claim about historical success.
    The administrator must have rebooted after the incident, checked effects,
    reconciled external work, and stopped all clients. No running job is cleared.
    """
    checked_dirs(maint,recipes);require_revoked(maint,recipes);quiescent()
    need(re.fullmatch(r'[0-9a-f]{64}',nonce) is not None,'INVALID_NONCE')
    boot=boot or Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    with state_db(state_dir) as db:
        row=db.execute('SELECT nonce,created,plan,state,result FROM jobs WHERE nonce=?',(nonce,)).fetchone()
        need(row is not None and row[3] in ('unknown_after_restart','unknown_or_failed'),'NOT_UNKNOWN_TERMINAL')
        need(not db.execute("SELECT 1 FROM jobs WHERE state IN ('running','reboot_dispatched')").fetchone(),'RUNNING_OR_REBOOT_PENDING')
        result=json.loads(row[4]) if row[4] is not None else None
        need(result is None or type(result) is dict,'INVALID_UNKNOWN_RECEIPT')
        if result and result.get('boot_before'):need(result['boot_before']!=boot,'REBOOT_AFTER_INCIDENT_REQUIRED')
        log=state_dir/('failure-'+nonce+'.log')
        raw=secure_read(log,0o600,16384) if os.path.lexists(log) else None
        meta=db.execute('SELECT generation,dispatched_at FROM dispatch_meta WHERE nonce=?',(nonce,)).fetchone()
        details={'nonce':nonce,'plan':json.loads(row[2]),'original_state':row[3],'original_result':result,'dispatch_metadata':meta,'current_boot_id':boot,'log_sha256':hashlib.sha256(raw).hexdigest() if raw is not None else None,'success_certified':False}
        need(confirm(details),'CANCELLED')
        db.execute('BEGIN IMMEDIATE')
        try:
            require_revoked(maint,recipes);quiescent()
            need(db.execute('SELECT nonce,created,plan,state,result FROM jobs WHERE nonce=?',(nonce,)).fetchone()==row,'RECEIPT_CHANGED')
            need(db.execute('SELECT generation,dispatched_at FROM dispatch_meta WHERE nonce=?',(nonce,)).fetchone()==meta,'DISPATCH_CHANGED')
            need(not db.execute("SELECT 1 FROM jobs WHERE state IN ('running','reboot_dispatched')").fetchone(),'RUNNING_OR_REBOOT_PENDING')
            need((secure_read(log,0o600,16384) if os.path.lexists(log) else None)==raw,'FAILURE_LOG_CHANGED')
            receipt={'local_acknowledgment':{'original_state':row[3],'original_result_json':row[4],'reason':'administrator_attested_cold_recovery_outcome_unknown','boot_id':boot,'log_sha256':details['log_sha256'],'acknowledged_at':int(time.time())},'success_certified':False}
            c=db.execute("UPDATE jobs SET state='unknown_acknowledged',result=? WHERE nonce=? AND state=?",(json.dumps(receipt,sort_keys=True,separators=(',',':')),nonce,row[3]));need(c.rowcount==1,'RECEIPT_CHANGED');db.execute('COMMIT')
        except BaseException:db.execute('ROLLBACK');raise
    return {'state':'unknown_acknowledged','nonce':nonce,'maintenance_enabled':False,'original_receipt_preserved':True,'success_certified':False}

def archive_receipts(state_dir,maint,recipes,confirm,now=None):
    """Atomic move within the root-owned ledger; never delete unresolved receipts."""
    checked_dirs(maint,recipes);require_revoked(maint,recipes)
    cutoff=(int(time.time()) if now is None else now)-86400
    where="state IN ('completed','denied_before_dispatch','boot_change_observed','failed_acknowledged','unknown_acknowledged') AND created<? AND (dispatched_at IS NULL OR dispatched_at<?)"
    query="SELECT jobs.nonce,created,plan,state,result,generation,dispatched_at FROM jobs LEFT JOIN dispatch_meta USING(nonce) WHERE "+where+" ORDER BY jobs.nonce LIMIT 2000"
    with state_db(state_dir) as db:
        rows=db.execute(query,(cutoff,cutoff)).fetchall()
        need(confirm({'receipts':len(rows),'cutoff':cutoff,'preserve_original':True}),'CANCELLED')
        db.execute('BEGIN IMMEDIATE')
        try:
            require_revoked(maint,recipes);need(db.execute(query,(cutoff,cutoff)).fetchall()==rows,'RECEIPTS_CHANGED')
            for row in rows:
                approval=db.execute('SELECT * FROM operator_approvals WHERE nonce=?',(row[0],)).fetchone()
                db.execute('INSERT INTO jobs_archive VALUES (?,?,?,?,?,?,?,?)',(*row,json.dumps(approval) if approval is not None else None))
                db.execute('DELETE FROM operator_approvals WHERE nonce=?',(row[0],));db.execute('DELETE FROM dispatch_meta WHERE nonce=?',(row[0],));db.execute('DELETE FROM jobs WHERE nonce=?',(row[0],))
            db.execute('COMMIT')
        except BaseException:db.execute('ROLLBACK');raise
    return {'state':'receipts_archived','count':len(rows),'original_receipts_preserved':True,'database_size_reduction_claimed':False}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['status','enable','revoke','ack-reboot-inhibitor','ack-failure','ack-unknown','archive']);p.add_argument('--nonce');p.add_argument('--allow-upgrade',action='store_true');p.add_argument('--allow-recipes',action='store_true');p.add_argument('--local-confirmation',action='store_true');p.add_argument('--allow-monitor',action='store_true');p.add_argument('--allow-chrome',action='store_true');a=p.parse_args()
    need(os.getuid()==os.geteuid()==0,'LOCAL_ROOT_REQUIRED');checked_dirs(MAINT,RECIPES)
    fd=os.open(MAINT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        if a.action in ('ack-failure','ack-unknown','archive'):
            need(sys.flags.isolated and sys.flags.dont_write_bytecode and sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_ROOT_TTY_REQUIRED')
            need(not any((a.allow_upgrade,a.allow_recipes,a.local_confirmation,a.allow_monitor,a.allow_chrome)),'RECOVERY_ARGUMENTS')
            need((a.nonce is not None)==(a.action in ('ack-failure','ack-unknown')),'RECOVERY_ARGUMENTS')
            def confirm(data):
                print(json.dumps(data,indent=2));phrase={'ack-failure':'CONFERMO VERIFICA FALLIMENTO','ack-unknown':'CONFERMO RIAVVIO E VERIFICA ESITO IGNOTO '+a.nonce if a.nonce else '', 'archive':'ARCHIVIA RICEVUTE'}[a.action]
                return input('Digita '+phrase+': ')==phrase
            state_dir=Path('/var/lib/tmr32-a5-maintenance')
            if a.action=='ack-failure':result=acknowledge_known(state_dir,MAINT,RECIPES,a.nonce,confirm)
            elif a.action=='ack-unknown':result=acknowledge_unknown(state_dir,MAINT,RECIPES,a.nonce,confirm)
            else:result=archive_receipts(state_dir,MAINT,RECIPES,confirm)
            print(json.dumps(result,indent=2));return
        if a.action=='ack-reboot-inhibitor':
            need(sys.flags.isolated and sys.flags.dont_write_bytecode and sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_ROOT_TTY_REQUIRED')
            need(a.nonce is not None and not any((a.allow_upgrade,a.allow_recipes,a.local_confirmation,a.allow_monitor,a.allow_chrome)),'RECOVERY_ARGUMENTS')
            def confirm(data):
                print(json.dumps(data,indent=2));return input('Digita ARCHIVIA REBOOT INHIBITED: ')=='ARCHIVIA REBOOT INHIBITED'
            print(json.dumps(acknowledge(Path('/var/lib/tmr32-a5-maintenance'),MAINT,RECIPES,a.nonce,Path('/proc/sys/kernel/random/boot_id').read_text().strip(),confirm),indent=2));return
        need(a.nonce is None,'UNEXPECTED_NONCE')
        if a.action=='enable':
            need(not os.path.lexists('/var/lib/tmr32-distribution/rotation-pending'),'ROTATION_PENDING')
            need(sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_TTY_REQUIRED')
            print('Delegated: APT index refresh, APT cache cleanup. Ubuntu upgrades:',a.allow_upgrade,'diagnostic recipes:',a.allow_recipes,'local confirmation of sensitive effects:',a.local_confirmation,'external monitor:',a.allow_monitor,'Chrome:',a.allow_chrome)
            need(input('Digita ABILITA PORTABLE: ')=='ABILITA PORTABLE','CANCELLED')
            configure(MAINT,RECIPES,upgrade=a.allow_upgrade,local_confirmation=a.local_confirmation,recipe_delegation=a.allow_recipes,monitor=a.allow_monitor,chrome=a.allow_chrome)
        elif a.action=='revoke':revoke(MAINT,RECIPES)
        print(json.dumps(status(MAINT,RECIPES),sort_keys=True,indent=2))
    finally:os.close(fd)
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,sqlite3.Error) as e:sys.exit('HOLD: '+str(e))
