#!/usr/bin/python3
"""Apply or reverse the exact signed MCP frontend delta on the isolated Mint VM."""
import argparse,json,os,pwd,sys
from pathlib import Path
from stage_modern import p,l,pair,vm_guard,TARGET,NEW
from retire import no_clients
from run_lab import verify_revoked
from check_dual import check
from legacy_check import suite

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('lab',type=Path);ap.add_argument('--rollback',action='store_true');a=ap.parse_args()
    p.need(os.getuid()==os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'LOCAL_ROOT_TTY_REQUIRED');vm_guard()
    old,new,op,np=pair(a.lab.resolve())
    if a.rollback:old,new,op,np=new,old,np,op
    l.verify_installed(Path('/'),old)
    uid=pwd.getpwnam(p.ACCOUNT).pw_uid
    argv=['/usr/sbin/runuser','-u',p.ACCOUNT,'--','/usr/bin/python3','-I','-B','/opt/tmr32-portable/frontend.py']
    def revoked():
        p.need(not any(os.path.lexists(Path(d)/n) for d,n in ((p.POLICY[0],'allow-low-risk'),(p.POLICY[0],'allow-local-confirmation'),(p.POLICY[0],'standing-actions.json'),(p.POLICY[1],'enabled'))),'REVOKE_FIRST');verify_revoked()
    def health():
        p.health();revoked()
        if l.digest(l.checked(l.target(Path('/'),TARGET),l.mode(TARGET)))==NEW:
            check(argv,'MINT_LIVE_REVOKED')
        elif a.rollback:suite(argv,'MINT_ROLLBACK_LIVE_REVOKED')
    with l.local_lock():
        p.need(l.state(l.TRANSPORT)=='inactive' and no_clients(uid),'ISOLATED_IDLE_VM_REQUIRED');revoked()
        before=l.ledger(Path('/'));p.need(before is not None,'RECEIPT_LEDGER_REQUIRED')
        consent='RIPRISTINA MCP RC1' if a.rollback else 'AGGIORNA MCP VM'
        p.need(input('Digita '+consent+': ')==consent,'CANCELLED')
        r=l.update(Path('/'),old,new,op,np,idle=lambda:no_clients(uid),health=health)
        l.verify_installed(Path('/'),new);revoked();p.need(l.ledger(Path('/'))==before,'RECEIPTS_CHANGED')
        print(json.dumps({'state':'MCP_RC1_ROLLBACK_PASS_SCOPED' if a.rollback else 'MCP_DUAL_UPDATE_PASS_SCOPED','update':r,'revoked':True,'actual_effects':0,'third_party_clients':'NOT_TESTED','network':'NOT_TESTED'},indent=2))
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:sys.exit('MCP_UPDATE_HOLD: '+str(e))
