import copy
import os
import sys
import tempfile
import time
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import Gateway, sign_document, issue_token, verify_document

class FortressTests(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.pubs = [{str(i): k.public_key()} for i,k in enumerate(self.keys)]
        self.rules = [{'tenant':'t','principal':'reader','action':'repository.read','resource':'repo://demo','effect':'ALLOW'}]
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, 'state.db')
        self.policy = self.bundle(3)
        self.g = self.gateway()
        self.token = self.make_token()

    def tearDown(self):
        self.g.close()
        self.tmp.cleanup()

    def bundle(self, version, rules=None, expiry=None):
        return sign_document({'version':version,'issued_at':self.now-10,'expires_at':expiry or self.now+1000,'rules':self.rules if rules is None else rules}, self.keys[0], '0')

    def gateway(self, policy=None, path=':memory:'):
        return Gateway(path, policy or self.policy, self.pubs[0], self.pubs[1], self.keys[2], '2', now=self.now)

    def make_token(self, **kw):
        args = {'principal':'reader','tenant':'t','issuer':'zg-issuer','audience':'zg-gateway','now':self.now}
        args.update(kw)
        return issue_token(self.keys[1], '1', **args)

    def req(self, rid='a', action='repository.read'):
        return {'request_id':rid,'action':action,'resource':'repo://demo'}

    def test_authorized_read(self): self.assertEqual(self.g.handle(self.token,self.req(),self.now)['decision'],'ALLOW')
    def test_default_deny(self): self.assertEqual(self.g.handle(self.token,self.req(action='repository.write'),self.now)['decision'],'DENY')
    def test_replay(self):
        self.g.handle(self.token,self.req(),self.now)
        self.assertEqual(self.g.handle(self.token,self.req(),self.now)['reason'],'REPLAY')
    def test_signature_tamper(self):
        token=copy.deepcopy(self.token); token['payload']['sub']='admin'
        self.assertEqual(self.g.handle(token,self.req(),self.now)['reason'],'UNAUTHENTICATED')
    def test_wrong_audience(self): self.assertEqual(self.g.handle(self.make_token(audience='other'),self.req(),self.now)['reason'],'UNAUTHENTICATED')
    def test_wrong_issuer(self): self.assertEqual(self.g.handle(self.make_token(issuer='other'),self.req(),self.now)['reason'],'UNAUTHENTICATED')
    def test_expired_token(self):
        token=issue_token(self.keys[1], '1', 'reader','t','zg-issuer','zg-gateway',ttl=1,now=self.now-10)
        self.assertEqual(self.g.handle(token,self.req(),self.now)['reason'],'UNAUTHENTICATED')
    def test_cross_tenant(self): self.assertEqual(self.g.handle(self.make_token(tenant='other'),self.req(),self.now)['decision'],'DENY')
    def test_explicit_deny_overrides_allow(self):
        deny={**self.rules[0], 'effect':'DENY'}
        g=self.gateway(self.bundle(4,self.rules+[deny]))
        self.assertEqual(g.handle(self.token,self.req(),self.now)['reason'],'EXPLICIT_DENY'); g.close()
    def test_policy_tamper(self):
        p=copy.deepcopy(self.policy);p['payload']['version']=999
        with self.assertRaises(ValueError): self.gateway(p)
    def test_policy_expiry(self):
        g=self.gateway(self.bundle(4,expiry=self.now+1))
        self.assertEqual(g.handle(self.token,self.req(),self.now+2)['reason'],'POLICY_EXPIRED');g.close()
    def test_rollback_persisted(self):
        g=self.gateway(path=self.path);g.close()
        with self.assertRaises(ValueError): self.gateway(self.bundle(2),self.path)
    def test_audit_checkpoint(self):
        self.g.handle(self.token,self.req(),self.now)
        self.assertTrue(self.g.verify_audit(self.g.checkpoint(),self.pubs[2]))
    def test_audit_tamper(self):
        self.g.handle(self.token,self.req(),self.now)
        c=self.g.checkpoint()
        self.g.db.execute("UPDATE audit SET body='{}' WHERE seq=1")
        self.assertFalse(self.g.verify_audit(c,self.pubs[2]))
    def test_audit_truncation(self):
        self.g.handle(self.token,self.req(),self.now)
        c=self.g.checkpoint()
        self.g.db.execute('DELETE FROM audit')
        self.assertFalse(self.g.verify_audit(c,self.pubs[2]))
    def test_bad_audit_signature(self):
        c=self.g.checkpoint();c['payload']['seq']=20
        self.assertFalse(self.g.verify_audit(c,self.pubs[2]))
    def test_invalid_request(self): self.assertEqual(self.g.handle(self.token,{'request_id':'a'},self.now)['reason'],'INVALID_REQUEST')
    def test_unimplemented_operation(self):
        rule={'tenant':'t','principal':'reader','action':'secret.read','resource':'secret://demo','effect':'ALLOW'}
        g=self.gateway(self.bundle(4,self.rules+[rule]))
        self.assertEqual(g.handle(self.token,{'request_id':'z','action':'secret.read','resource':'secret://demo'},self.now)['reason'],'NO_IMPLEMENTED_OPERATION');g.close()

if __name__ == '__main__': unittest.main()
