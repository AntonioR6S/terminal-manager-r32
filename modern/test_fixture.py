#!/usr/bin/python3
"""Real nonroot stdio, real RC1 broker and peer-checked fixture socket; no host effects."""
import os,sys,subprocess,tempfile,shutil,sqlite3
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'portable'))
from prepare_lab import prepare
from prepare_recovery import prepare as fix
from check_dual import check
from legacy_check import need
import provision as p
import lifecycle as l
SERVER='''import sys,socket,os
from pathlib import Path
sys.path.insert(0,sys.argv[1]);import broker as b
sock,db=sys.argv[2:];srv=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);srv.bind(sock);os.chown(sock,0,65534);os.chmod(sock,0o660);srv.listen(8)
def runner(argv,ro):raise AssertionError('unexpected preview command')
def effect(argv):raise AssertionError('effect forbidden')
obj=b.Broker(db,'01234567-89ab-cdef-0123-456789abcdef',b'fixture',runner=runner,effect=effect,delegated=lambda:False,standing_actions=lambda:frozenset(),precheck=lambda _:None,approval_enabled=lambda:False)
print('READY',flush=True)
while True:
 c,_=srv.accept()
 with c:
  try:b.authorize_peer(c,65534);res=obj.handle(b.read_request(c))
  except b.Denied as e:res={'state':'denied','reason':str(e)}
  c.sendall(b.canonical(res)+b'\\n')
'''
def main():
    need(os.geteuid()==0,'ROOT_FIXTURE_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='mcp-dual-fixture-') as tmp:
        base=Path(tmp);base.chmod(0o755);lab=base/'lab'
        f={'schema':'tmr32-portable-preflight-v1','preflight_ready':True,'operator':{'name':'tester','uid':1401,'gid':1402,'home':'/home/tester'},'optional':{}}
        prepare(lab,f);fix(lab)
        stage=lab/'recovery-fixed';old,op=p.verify_stage(stage,lab/'lab-public.pem',lab/'recovery-fixed.sig');new=dict(old);new['frontend/frontend.py']=(ROOT/'modern/frontend.py').read_bytes();l.validate_update(old,new,op,op);l.validate_update(new,old,op,op)
        front=base/'front';shutil.copytree(stage/'frontend',front);(front/'frontend.py').write_bytes(new['frontend/frontend.py'])
        broker=stage/'broker';state=base/'registry';state.mkdir(mode=0o700);os.chown(state,65534,65534)
        sock=base/'broker.sock';db=base/'jobs.sqlite';mark=base/'revoked'
        s=subprocess.Popen([sys.executable,'-I','-B','-c',SERVER,str(broker),str(sock),str(db)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            need(s.stdout.readline().strip()=='READY','BROKER_FIXTURE_START')
            code=f'import sys;from pathlib import Path;sys.path.insert(0,{str(front)!r});import frontend as f;f.maintenance.SOCKET={str(sock)!r};raise SystemExit(f.serve(f.registry.Registry(Path({str(state)!r}),Path({str(mark)!r}))))'
            argv=['setpriv','--reuid=65534','--regid=65534','--clear-groups',sys.executable,'-I','-B','-c',code]
            check(argv,'ISOLATED_REAL_BROKER_FIXTURE')
            with sqlite3.connect(db) as c:need(c.execute("select count(*) from jobs where state!='prepared'").fetchone()[0]==0,'UNEXPECTED_EFFECT_RECEIPT')
        finally:
            s.terminate();s.wait(timeout=5);s.stdout.close();s.stderr.close()
if __name__=='__main__':main()
