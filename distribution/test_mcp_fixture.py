#!/usr/bin/python3
"""Independent protocol fixture using RC2 staged bytes, real UNIX peer and UID.
No host effects, actual production socket, systemd or installed runtime.
"""
import os,sys,subprocess,tempfile,shutil,sqlite3,stat,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'distribution'))
sys.path.insert(0,str(ROOT/'modern'))
import secure_stage as s
from check_dual import check
from test_fixture import SERVER as LEGACY_SERVER
SERVER=LEGACY_SERVER[:LEGACY_SERVER.index("while True:")]+"b.serve_connections(srv,65534,obj)\n"

@unittest.skipUnless(os.geteuid()==0 and shutil.which('setpriv'),'isolated root/nonroot fixture required')
class RealMCP(unittest.TestCase):
    def test_sudo_cannot_gain_root(self):
        sudo=Path('/usr/bin/sudo')
        if not sudo.is_file() or sudo.stat().st_uid!=0 or not sudo.stat().st_mode & stat.S_ISUID:
            self.skipTest('setuid root sudo required')
        # List only. No command execution and no changes to sudoers or users.
        result=subprocess.run(['/usr/bin/setpriv','--reuid=65534','--regid=65534','--clear-groups',
                               '/usr/bin/setpriv','--no-new-privs',str(sudo),'-n','-l'],
                              env={'LC_ALL':'C'},capture_output=True,text=True,timeout=10)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('no new privileges',result.stderr.lower(),result.stderr)

    def test_scoped_dual_protocol(self):
        with tempfile.TemporaryDirectory(dir='/root',prefix='tmr32-rc2-keys-') as safe, tempfile.TemporaryDirectory(prefix='tmr32-rc2-mcp-') as tmp:
            vault=Path(safe);base=Path(tmp);base.chmod(0o755)
            sk,gk=s.keys(vault,create=True)
            pre={'schema':'tmr32-portable-preflight-v1','preflight_ready':True,'operator':{'name':'tester','uid':1401,'gid':1402,'home':'/home/tester'},'optional':{}}
            profile=s.build_profile(pre,s.public(gk))
            files,_,_=s.make_stage(vault,'stage',profile,sk,gk,read=lambda n:(ROOT/n).read_bytes())
            for name,data in files.items():
                path=base/name;path.parent.mkdir(exist_ok=True,mode=0o755);path.write_bytes(data);path.chmod(0o644)
            front=base/'frontend';broker=base/'broker';broker.chmod(0o700)
            state=base/'registry';state.mkdir(mode=0o700);os.chown(state,65534,65534)
            sock=base/'broker.sock';db=base/'jobs.sqlite';mark=base/'revoked'
            proc=subprocess.Popen([sys.executable,'-I','-B','-c',SERVER,str(broker),str(sock),str(db)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                self.assertEqual(proc.stdout.readline().strip(),'READY')
                # A partial frame cannot monopolize all broker request framing.
                slow_code="import socket,sys,time;s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);s.sendall(b'{');print('READY',flush=True);time.sleep(3)"
                prefix=['setpriv','--reuid=65534','--regid=65534','--clear-groups',sys.executable,'-I','-B','-c']
                slow=subprocess.Popen(prefix+[slow_code,str(sock)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                try:
                    self.assertEqual(slow.stdout.readline().strip(),'READY')
                    fast_code="import socket,sys,json;s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);s.sendall(b'{\"op\":\"capabilities\"}\\n');print(s.recv(65536).decode())"
                    result=subprocess.run(prefix+[fast_code,str(sock)],capture_output=True,text=True,timeout=2)
                    self.assertEqual(result.returncode,0,result.stderr);self.assertIn('root_shell',result.stdout)
                finally:
                    slow.terminate();slow.wait(timeout=5);slow.stdout.close();slow.stderr.close()
                code=f'import os,sys;from pathlib import Path;assert os.getuid()==os.geteuid()==65534;assert "NoNewPrivs:\\t1" in Path("/proc/self/status").read_text().splitlines();sys.path.insert(0,{str(front)!r});import frontend as f;f.maintenance.SOCKET={str(sock)!r};raise SystemExit(f.serve(f.registry.Registry(Path({str(state)!r}),Path({str(mark)!r}))))'
                argv=['/usr/bin/setpriv','--reuid=65534','--regid=65534','--clear-groups',
                      '/usr/bin/setpriv','--no-new-privs',sys.executable,'-I','-B','-c',code]
                check(argv,'ISOLATED_RC25_NNP_REAL_BROKER_FIXTURE')
                with sqlite3.connect(db) as c:self.assertEqual(c.execute("select count(*) from jobs where state!='prepared'").fetchone()[0],0)
            finally:
                proc.terminate();proc.wait(timeout=5);proc.stdout.close();proc.stderr.close()
