import os, tempfile, threading, unittest, time, subprocess, sys, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import verify_document, canonical
from trusted_signer import TrustedSigner, issue_approval, request_signature
from bridge import GrantBroker, grant_request

class SignerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        (self.root/'public-status.txt').write_text('safe')
        self.approver=Ed25519PrivateKey.generate();self.grant_key=Ed25519PrivateKey.generate()
        self.signer=TrustedSigner(self.root/'signer.sock',self.grant_key,'grant',{'approval':self.approver.public_key()},{os.getuid()},self.root/'signer.db')
        self.signer.start()
        self.broker=GrantBroker(self.root/'broker.sock',self.root,{os.getuid()},{'grant':self.grant_key.public_key()},self.root/'broker.db');self.broker.start()
    def tearDown(self):
        self.signer.close();self.broker.close();self.tmp.cleanup()
    def call(self, approval):
        th=threading.Thread(target=self.signer.serve_once);th.start()
        r=request_signature(self.signer.path,approval,expected_uid=os.getuid());th.join(3);self.assertFalse(th.is_alive());return r
    def ticket(self): return issue_approval(self.approver,'approval')
    def test_signed_grant(self):
        r=self.call(self.ticket());self.assertTrue(r['ok']);self.assertTrue(verify_document(r['grant'],{'grant':self.grant_key.public_key()}))
    def test_broker_end_to_end(self):
        grant=self.call(self.ticket())['grant'];th=threading.Thread(target=self.broker.serve_once);th.start()
        r=grant_request(self.broker.path,grant,expected_uid=os.getuid());th.join(3);self.assertTrue(r['ok']);self.assertEqual(r['data'],'safe')
    def test_replay_approval(self):
        t=self.ticket();self.assertTrue(self.call(t)['ok']);self.assertFalse(self.call(t)['ok'])
    def test_modified_ticket(self):
        t=self.ticket();t['payload']['decision']='DENY';self.assertFalse(self.call(t)['ok'])
    def test_expired_ticket(self):
        t=issue_approval(self.approver,'approval',now=int(time.time())-100);self.assertFalse(self.call(t)['ok'])
    def test_wrong_process_ticket(self):
        t=issue_approval(self.approver,'approval',pid=os.getpid()+100000,start_ticks=1);self.assertFalse(self.call(t)['ok'])
    def test_wrong_key(self):
        t=issue_approval(Ed25519PrivateKey.generate(),'approval');self.assertFalse(self.call(t)['ok'])
    def test_wrong_policy_version(self):
        t=issue_approval(self.approver,'approval',policy_version=0);self.assertFalse(self.call(t)['ok'])
    def test_different_process_same_uid(self):
        t=self.ticket();child='from trusted_signer import request_signature;import sys,json,os;print(json.dumps(request_signature(sys.argv[1],json.loads(sys.stdin.read()),expected_uid=os.getuid())))'
        th=threading.Thread(target=self.signer.serve_once);th.start()
        p=subprocess.run([sys.executable,'-c',child,str(self.signer.path)],input=json.dumps(t),text=True,capture_output=True,cwd=str(Path(__file__).resolve().parent.parent),timeout=5)
        th.join(3);self.assertEqual(p.returncode,0,p.stderr);self.assertFalse(json.loads(p.stdout)['ok']);self.assertTrue(self.call(t)['ok'])
    def test_signer_does_not_expose_key_in_response(self):
        r=self.call(self.ticket());self.assertNotIn('private_key',str(r));self.assertNotIn('secret',str(r))
    def test_restart_replay(self):
        t=self.ticket();self.assertTrue(self.call(t)['ok']);self.signer.close()
        self.signer=TrustedSigner(self.root/'signer.sock',self.grant_key,'grant',{'approval':self.approver.public_key()},{os.getuid()},self.root/'signer.db');self.signer.start()
        self.assertFalse(self.call(t)['ok'])
if __name__=='__main__':unittest.main()
