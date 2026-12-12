from legacy_grant_fixture import issue_grant
import os, tempfile, unittest, threading, time, socket, json, subprocess, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import Gateway, sign_document, issue_token
from bridge import GrantBroker, grant_request, ACTION, RESOURCE

class IsolationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
        (self.root/'public-status.txt').write_text('restricted')
        self.pk,self.tk,self.ak,self.gk=[Ed25519PrivateKey.generate() for _ in range(4)]
        now=int(time.time())
        policy=sign_document({'version':12,'issued_at':now,'expires_at':now+3600,'rules':[{'tenant':'t','principal':'agent','action':ACTION,'resource':RESOURCE,'effect':'ALLOW'}]},self.pk,'policy')
        self.gateway=Gateway(self.root/'gw.sqlite',policy,{'policy':self.pk.public_key()},{'token':self.tk.public_key()},self.ak,'audit')
        self.token=issue_token(self.tk,'token','agent','t','zg-issuer','zg-gateway')
        self.broker=GrantBroker(self.root/'broker.sock',self.root,{os.getuid(),65534},{'grant':self.gk.public_key()},self.root/'replay.sqlite')
        self.broker.start()
    def tearDown(self):
        self.broker.close();self.gateway.close();self.tmp.cleanup()
    def grant(self,rid='1',uid=None):
        return issue_grant(self.gateway,self.token,{'request_id':rid,'action':ACTION,'resource':RESOURCE},self.gk,'grant',gateway_uid=os.getuid() if uid is None else uid)
    def exchange(self,g):
        t=threading.Thread(target=self.broker.serve_once);t.start()
        out=grant_request(self.broker.path,g,expected_uid=os.getuid());t.join(3)
        self.assertFalse(t.is_alive());return out
    def test_correct_uid_allowed(self):
        self.assertTrue(self.exchange(self.grant())['ok'])
    def test_grant_bound_to_wrong_uid_rejected(self):
        self.assertFalse(self.exchange(self.grant(uid=65534))['ok'])
    def test_mismatched_peer_denied_without_consuming_nonce(self):
        g=self.grant();self.assertFalse(self.broker.authorize(g,peer_identity=65534));self.assertTrue(self.broker.authorize(g,peer_identity=os.getuid()))
    def test_replay_rejected(self):
        g=self.grant();self.assertTrue(self.exchange(g)['ok']);self.assertFalse(self.exchange(g)['ok'])
    def test_missing_uid_field_rejected(self):
        g=self.grant();del g['payload']['gateway_uid'];self.assertFalse(self.exchange(g)['ok'])
    def test_negative_uid_rejected(self):
        self.assertIsNone(self.grant(uid=-1))
    def test_boolean_uid_rejected(self):
        self.assertIsNone(self.grant(uid=True))
    def test_unauthorized_peer_identity_rejected(self):
        self.assertFalse(self.broker.authorize(self.grant(),peer_identity=123456))
    @unittest.skipUnless(os.getuid()==0 and hasattr(os,'setuid'), 'requires root for actual cross-UID integration')
    def test_real_other_linux_uid_cannot_redeem(self):
        # Only test fixture socket and directory permissions are loosened to permit a real connection.
        # The protected data file remains inaccessible to the other UID.
        g=self.grant();os.chmod(self.root,0o711);os.chmod(self.broker.path,0o666)
        child='import os,socket,json,sys\nos.setgroups([]);os.setgid(65534);os.setuid(65534)\ns=socket.socket(socket.AF_UNIX);s.settimeout(2);s.connect(sys.argv[1]);s.sendall(sys.stdin.buffer.read());s.shutdown(socket.SHUT_WR);print(s.recv(8192).decode())'
        t=threading.Thread(target=self.broker.serve_once);t.start()
        from fortress import canonical
        p=subprocess.run([sys.executable,'-c',child,str(self.broker.path)],input=canonical({'grant':g}),capture_output=True,timeout=5)
        t.join(3);self.assertFalse(t.is_alive());self.assertEqual(p.returncode,0,p.stderr.decode());self.assertFalse(json.loads(p.stdout)['ok'])
        # A failed wrong-UID redemption does not burn the grant.
        self.assertTrue(self.exchange(g)['ok'])

if __name__=='__main__': unittest.main()
