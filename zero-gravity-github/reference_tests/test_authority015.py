import os, tempfile, threading, unittest, time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import sign_document, issue_token
from bridge import ACTION, RESOURCE, GrantBroker, grant_request
from trusted_signer import TrustedSigner, request_signature
from policy_authority import PolicyAuthority, request_approval

class AuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        (self.root/'public-status.txt').write_text('verified')
        self.policy_key=Ed25519PrivateKey.generate();self.token_key=Ed25519PrivateKey.generate()
        self.approval_key=Ed25519PrivateKey.generate();self.grant_key=Ed25519PrivateKey.generate()
        now=int(time.time())
        self.policy=sign_document({'version':1,'issued_at':now,'expires_at':now+3600,'rules':[
            {'tenant':'test','principal':'agent','action':ACTION,'resource':RESOURCE,'effect':'ALLOW'}]},self.policy_key,'policy')
        self.authority=PolicyAuthority(self.root/'authority.sock',self.root/'authority.db',self.policy,
                                      {'policy':self.policy_key.public_key()}, {'token':self.token_key.public_key()},
                                      self.approval_key,'approval',{os.getuid()})
        self.authority.start()
        self.signer=TrustedSigner(self.root/'signer.sock',self.grant_key,'grant',
                                  {'approval':self.approval_key.public_key()},{os.getuid()},self.root/'signer.db')
        self.signer.start()
        self.broker=GrantBroker(self.root/'broker.sock',self.root,{os.getuid()},
                                {'grant':self.grant_key.public_key()},self.root/'broker.db')
        self.broker.start()
        self.token=issue_token(self.token_key,'token','agent','test','zg-issuer','zg-gateway')
        self.counter=0
    def tearDown(self):
        self.authority.close();self.signer.close();self.broker.close();self.temp.cleanup()
    def ask(self, token=None, action=ACTION, resource=RESOURCE, request_id=None):
        self.counter+=1
        request={'request_id':request_id or str(self.counter),'action':action,'resource':resource}
        th=threading.Thread(target=self.authority.serve_once);th.start()
        r=request_approval(self.authority.path,self.token if token is None else token,request,expected_uid=os.getuid())
        th.join(3);self.assertFalse(th.is_alive());return r
    def sign(self, approval):
        th=threading.Thread(target=self.signer.serve_once);th.start()
        r=request_signature(self.signer.path,approval,expected_uid=os.getuid())
        th.join(3);self.assertFalse(th.is_alive());return r
    def test_full_chain(self):
        a=self.ask();self.assertTrue(a['ok']);g=self.sign(a['approval']);self.assertTrue(g['ok'])
        th=threading.Thread(target=self.broker.serve_once);th.start()
        result=grant_request(self.broker.path,g['grant'],expected_uid=os.getuid());th.join(3)
        self.assertTrue(result['ok']);self.assertEqual(result['data'],'verified')
    def test_wrong_action(self): self.assertFalse(self.ask(action='protected.write')['ok'])
    def test_wrong_resource(self): self.assertFalse(self.ask(resource='file://secret')['ok'])
    def test_bad_token(self):
        forged=issue_token(Ed25519PrivateKey.generate(),'token','agent','test','zg-issuer','zg-gateway')
        self.assertFalse(self.ask(token=forged)['ok'])
    def test_expired_token(self):
        old=issue_token(self.token_key,'token','agent','test','zg-issuer','zg-gateway',now=int(time.time())-500)
        self.assertFalse(self.ask(token=old)['ok'])
    def test_wrong_tenant(self):
        tok=issue_token(self.token_key,'token','agent','other','zg-issuer','zg-gateway')
        self.assertFalse(self.ask(token=tok)['ok'])
    def test_replayed_request(self):
        self.assertTrue(self.ask(request_id='fixed')['ok']);self.assertFalse(self.ask(request_id='fixed')['ok'])
    def test_unauthorized_uid(self):
        self.assertIsNone(self.authority.decide(self.token,{'request_id':'x','action':ACTION,'resource':RESOURCE},os.getuid()+100000,os.getpid()))
    def test_missing_request_field(self):
        self.assertIsNone(self.authority.decide(self.token,{'action':ACTION,'resource':RESOURCE},os.getuid(),os.getpid()))
    def test_signer_rejects_forged_approval(self):
        forged={'key_id':'approval','payload':{},'signature':'bogus'}
        self.assertFalse(self.sign(forged)['ok'])
    def test_empty_uid_allowlist(self):
        with self.assertRaises(ValueError):
            PolicyAuthority(self.root/'other.sock',self.root/'other.db',self.policy,
                {'policy':self.policy_key.public_key()},{'token':self.token_key.public_key()},
                self.approval_key,'approval',set())
    def test_policy_expiration_fails(self):
        self.authority._decision.policy['expires_at']=int(time.time())-1
        self.assertFalse(self.ask()['ok'])

if __name__=='__main__':unittest.main()
