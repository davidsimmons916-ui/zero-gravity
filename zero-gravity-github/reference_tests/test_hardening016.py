import os, tempfile, unittest, time, inspect
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import sign_document
from bridge import GrantBroker, ACTION, RESOURCE
from trusted_signer import TrustedSigner, issue_approval
from service_identity import process_start_ticks
import bridge

class Hardening016(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.root=Path(self.t.name)
        self.ak=Ed25519PrivateKey.generate();self.gk=Ed25519PrivateKey.generate()
        self.signer=TrustedSigner(self.root/'signer.sock',self.gk,'g',{'a':self.ak.public_key()},{os.getuid()},self.root/'s.db')
        self.broker=GrantBroker(self.root/'broker.sock',self.root,{os.getuid()},{'g':self.gk.public_key()},self.root/'b.db')
    def tearDown(self):
        self.signer.close();self.broker.close();self.t.cleanup()
    def grant(self,**kw):
        p=dict(kind='zg-broker-grant-v1',nonce='a'*48,action=ACTION,resource=RESOURCE,issued_at=int(time.time()),expires_at=int(time.time())+15,policy_version=1,gateway_uid=os.getuid(),gateway_pid=os.getpid(),gateway_start_ticks=process_start_ticks(os.getpid()))
        p.update(kw);return sign_document(p,self.gk,'g')
    def test_no_public_gateway_signer(self): self.assertFalse(hasattr(bridge,'issue_grant'))
    def test_no_private_grant_signer_in_bridge(self): self.assertNotIn('sign_document(',inspect.getsource(bridge))
    def test_nonhex_grant_nonce(self): self.assertFalse(self.broker.authorize(self.grant(nonce='z'*48)))
    def test_zero_policy_version(self): self.assertFalse(self.broker.authorize(self.grant(policy_version=0)))
    def test_negative_policy_version(self): self.assertFalse(self.broker.authorize(self.grant(policy_version=-1)))
    def test_bool_policy_version(self): self.assertFalse(self.broker.authorize(self.grant(policy_version=True)))
    def test_bool_uid(self): self.assertFalse(self.broker.authorize(self.grant(gateway_uid=True)))
    def test_bool_pid(self): self.assertFalse(self.broker.authorize(self.grant(gateway_pid=True)))
    def test_nonhex_approval_nonce(self):
        t=issue_approval(self.ak,'a');t['payload']['nonce']='z'*48
        t=sign_document(t['payload'],self.ak,'a')
        self.assertIsNone(self.signer.authorize_and_sign(t,os.getuid(),os.getpid()))
    def test_signer_rejects_bool_uid_allowlist(self):
        with self.assertRaises(ValueError):
            x=TrustedSigner(self.root/'bad.sock',self.gk,'g',{'a':self.ak.public_key()},{True},self.root/'bad.db')
    def test_signer_rejects_negative_uid_allowlist(self):
        with self.assertRaises(ValueError):
            x=TrustedSigner(self.root/'bad.sock',self.gk,'g',{'a':self.ak.public_key()},{-1},self.root/'bad.db')
    def test_grant_expiry(self): self.assertFalse(self.broker.authorize(self.grant(issued_at=int(time.time())-50,expires_at=int(time.time())-35)))
    def test_grant_future_issue(self): self.assertFalse(self.broker.authorize(self.grant(issued_at=int(time.time())+20,expires_at=int(time.time())+35)))
    def test_grant_replay(self):
        g=self.grant();self.assertTrue(self.broker.authorize(g));self.assertFalse(self.broker.authorize(g))
