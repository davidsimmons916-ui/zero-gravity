from legacy_grant_fixture import issue_grant
import os, socket, tempfile, threading, unittest, time, subprocess, sys, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import Gateway, sign_document, issue_token
from bridge import GrantBroker, grant_request, ACTION, RESOURCE
from service_identity import process_start_ticks, peer_process

class ProcessBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
        (self.root/'public-status.txt').write_text('safe')
        self.pk,self.tk,self.ak,self.gk=[Ed25519PrivateKey.generate() for _ in range(4)]
        now=int(time.time())
        policy=sign_document({'version':13,'issued_at':now,'expires_at':now+3600,'rules':[{'tenant':'t','principal':'a','action':ACTION,'resource':RESOURCE,'effect':'ALLOW'}]},self.pk,'policy')
        self.gw=Gateway(self.root/'gw.db',policy,{'policy':self.pk.public_key()},{'token':self.tk.public_key()},self.ak,'audit')
        self.token=issue_token(self.tk,'token','a','t','zg-issuer','zg-gateway')
        self.broker=GrantBroker(self.root/'broker.sock',self.root,{os.getuid()},{'grant':self.gk.public_key()},self.root/'replay.db')
        self.broker.start()
    def tearDown(self):
        self.broker.close(); self.gw.close(); self.tmp.cleanup()
    def grant(self):
        return issue_grant(self.gw,self.token,{'request_id':'unique','action':ACTION,'resource':RESOURCE},self.gk,'grant')
    def exchange(self,g):
        th=threading.Thread(target=self.broker.serve_once); th.start()
        result=grant_request(self.broker.path,g,expected_uid=os.getuid()); th.join(3); self.assertFalse(th.is_alive()); return result
    def test_self_start_ticks(self):
        self.assertIsInstance(process_start_ticks(os.getpid()),int)
    def test_missing_pid_fails_closed(self):
        self.assertIsNone(process_start_ticks(-1));self.assertIsNone(process_start_ticks(999999999))
    def test_authorized_process(self):
        self.assertTrue(self.exchange(self.grant())['ok'])
    def test_wrong_pid_does_not_consume_grant(self):
        g=self.grant();self.assertFalse(self.broker.authorize(g,peer_pid=os.getpid()+100000));self.assertTrue(self.exchange(g)['ok'])
    def test_wrong_start_ticks_does_not_consume_grant(self):
        g=self.grant();self.assertFalse(self.broker.authorize(g,peer_start_ticks=process_start_ticks(os.getpid())+1));self.assertTrue(self.exchange(g)['ok'])
    def test_missing_pid_field_rejected(self):
        g=self.grant();del g['payload']['gateway_pid'];self.assertFalse(self.exchange(g)['ok'])
    def test_tampered_start_ticks_rejected(self):
        g=self.grant();g['payload']['gateway_start_ticks']+=1;self.assertFalse(self.exchange(g)['ok'])
    def test_same_uid_different_process_denied(self):
        g=self.grant()
        child='import socket,json,sys; s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);s.sendall(sys.stdin.buffer.read());s.shutdown(socket.SHUT_WR);print(s.recv(8192).decode())'
        th=threading.Thread(target=self.broker.serve_once);th.start()
        from fortress import canonical
        p=subprocess.run([sys.executable,'-c',child,str(self.broker.path)],input=canonical({'grant':g}),capture_output=True,timeout=5)
        th.join(3);self.assertFalse(th.is_alive());self.assertEqual(p.returncode,0,p.stderr.decode());self.assertFalse(json.loads(p.stdout)['ok'])
        self.assertTrue(self.exchange(g)['ok'])

if __name__=='__main__': unittest.main()
