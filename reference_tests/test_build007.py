import os, tempfile, time, unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import Gateway, sign_document, issue_token
from deployment import validate_profile, MODES

class Build007Tests(unittest.TestCase):
    def setUp(self):
        self.keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.trust = [{f'k{i}': k.public_key()} for i,k in enumerate(self.keys)]
        self.now = int(time.time())
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, 'state.sqlite')

    def tearDown(self): self.tmp.cleanup()

    def policy(self, effect='ALLOW', version=7):
        return sign_document({'version': version, 'issued_at': self.now-1, 'expires_at': self.now+3600,
          'rules':[{'tenant':'t','principal':'a','action':'repository.read','resource':'repo://demo','effect':effect}]}, self.keys[0], 'k0')

    def gateway(self, policy):
        return Gateway(self.path, policy, self.trust[0], self.trust[1], self.keys[2], 'k2', now=self.now)

    def test_version_equivocation_rejected(self):
        g=self.gateway(self.policy()); g.close()
        with self.assertRaisesRegex(ValueError, 'equivocation'):
            self.gateway(self.policy('DENY'))

    def test_same_signed_policy_reloaded(self):
        policy=self.policy(); g=self.gateway(policy); g.close()
        g=self.gateway(policy); g.close()

    def test_rollback_rejected(self):
        g=self.gateway(self.policy(version=8)); g.close()
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.gateway(self.policy(version=7))

    def test_tampered_signature_rejected(self):
        p=self.policy(); p['payload']['rules'][0]['effect']='DENY'
        with self.assertRaisesRegex(ValueError, 'signature'):
            self.gateway(p)

    def test_all_modes_local_only(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                self.assertTrue(validate_profile({'mode':mode,'policy_source':'local-signed-cache','audit_store':'customer-controlled','remote_telemetry':False}))

    def test_airgap_telemetry_rejected(self):
        with self.assertRaises(ValueError):
            validate_profile({'mode':'air-gapped','policy_source':'local-signed-cache','audit_store':'customer-controlled','remote_telemetry':True})

    def test_vendor_locked_policy_rejected(self):
        with self.assertRaises(ValueError):
            validate_profile({'mode':'multi-cloud','policy_source':'aws-only','audit_store':'customer-controlled','remote_telemetry':False})

    def test_audit_customer_control_required(self):
        with self.assertRaises(ValueError):
            validate_profile({'mode':'on-prem','policy_source':'local-signed-cache','audit_store':'vendor-hosted','remote_telemetry':False})

    def test_no_remote_telemetry_type_coercion(self):
        with self.assertRaises(ValueError):
            validate_profile({'mode':'air-gapped','policy_source':'local-signed-cache','audit_store':'customer-controlled','remote_telemetry':0})

    def test_gateway_replay_and_audit(self):
        g=self.gateway(self.policy())
        token=issue_token(self.keys[1], 'k1', 'a', 't', 'zg-issuer', 'zg-gateway', now=self.now)
        request={'request_id':'abc','action':'repository.read','resource':'repo://demo'}
        self.assertEqual(g.handle(token,request,now=self.now)['decision'],'ALLOW')
        self.assertEqual(g.handle(token,request,now=self.now)['reason'],'REPLAY')
        self.assertTrue(g.verify_audit(g.checkpoint(), self.trust[2])); g.close()

if __name__=='__main__': unittest.main()
