from legacy_grant_fixture import issue_grant
import os, tempfile, unittest, time, threading
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import Gateway, sign_document, issue_token
from bridge import GrantBroker, grant_request, ACTION, RESOURCE

class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root/'public-status.txt').write_text('protected')
        self.pk, self.tk, self.ak, self.gk = [Ed25519PrivateKey.generate() for _ in range(4)]
        now=int(time.time())
        policy=sign_document({'version':11,'issued_at':now,'expires_at':now+3600,'rules':[
            {'tenant':'t','principal':'agent','action':ACTION,'resource':RESOURCE,'effect':'ALLOW'}]},self.pk,'policy')
        self.gateway=Gateway(self.root/'gateway.sqlite',policy,{'policy':self.pk.public_key()},
                             {'token':self.tk.public_key()},self.ak,'audit')
        self.token=issue_token(self.tk,'token','agent','t','zg-issuer','zg-gateway')
        self.broker=GrantBroker(self.root/'broker.sock',self.root,{os.getuid()},
                                {'grant':self.gk.public_key()},self.root/'replay.sqlite')
        self.broker.start()
    def tearDown(self):
        self.broker.close(); self.gateway.close(); self.temp.cleanup()
    def grant(self, rid='one'):
        return issue_grant(self.gateway,self.token,{'request_id':rid,'action':ACTION,'resource':RESOURCE},self.gk,'grant')
    def exchange(self,grant):
        th=threading.Thread(target=self.broker.serve_once); th.start()
        result=grant_request(self.broker.path,grant,expected_uid=os.getuid()); th.join(3)
        self.assertFalse(th.is_alive()); return result
    def test_authorized_read(self):
        self.assertEqual(self.exchange(self.grant())['data'],'protected')
    def test_replay_rejected(self):
        g=self.grant(); self.assertTrue(self.exchange(g)['ok']); self.assertFalse(self.exchange(g)['ok'])
    def test_forged_signature_rejected(self):
        g=self.grant(); g['signature']='AA'; self.assertFalse(self.exchange(g)['ok'])
    def test_missing_grant_rejected(self):
        self.assertFalse(self.exchange(None)['ok'])
    def test_expired_grant_rejected(self):
        g=self.grant(); self.assertFalse(self.broker.authorize(g,now=int(time.time())+16))
    def test_wrong_key_rejected(self):
        g=self.grant(); other=Ed25519PrivateKey.generate()
        self.assertFalse(GrantBroker(self.root/'unused.sock',self.root,{os.getuid()},
             {'grant':other.public_key()},':memory:').authorize(g))
    def test_request_replay_cannot_mint_second_grant(self):
        self.assertIsNotNone(self.grant()); self.assertIsNone(self.grant())
    def test_unauthorized_action_cannot_mint(self):
        self.assertIsNone(issue_grant(self.gateway,self.token,{'request_id':'x','action':'delete','resource':RESOURCE},self.gk,'grant'))
    def test_wrong_resource_cannot_mint(self):
        self.assertIsNone(issue_grant(self.gateway,self.token,{'request_id':'x','action':ACTION,'resource':'file://secret'},self.gk,'grant'))
    def test_wrong_principal_cannot_mint(self):
        token=issue_token(self.tk,'token','intruder','t','zg-issuer','zg-gateway')
        self.assertIsNone(issue_grant(self.gateway,token,{'request_id':'x','action':ACTION,'resource':RESOURCE},self.gk,'grant'))
    def test_replay_persists_after_restart(self):
        g=self.grant(); self.assertTrue(self.broker.authorize(g))
        self.broker.close()
        self.broker=GrantBroker(self.root/'broker.sock',self.root,{os.getuid()}, {'grant':self.gk.public_key()},self.root/'replay.sqlite')
        self.broker.start()
        self.assertFalse(self.broker.authorize(g))
    def test_policy_explicit_deny_blocks_grant(self):
        self.gateway.policy['rules'].append({'tenant':'t','principal':'agent','action':ACTION,'resource':RESOURCE,'effect':'DENY'})
        self.assertIsNone(self.grant())

if __name__=='__main__': unittest.main()
