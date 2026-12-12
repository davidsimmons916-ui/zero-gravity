import os,sys,unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(__file__)))
from shapeshifter22 import Shapeshifter,ShapeshifterGateway,STRATEGIES
from friction_engine import FrictionEngine

KEY=b'Z'*32
class ShapeshifterTests(unittest.TestCase):
    def test_requires_strong_key(self):
        with self.assertRaises(ValueError):Shapeshifter(b'short')
    def test_sticky_per_session(self):
        s=Shapeshifter(KEY)
        self.assertEqual(s.select('tenant','session',suspicious=True),s.select('tenant','session',suspicious=True))
    def test_approved_only(self):
        s=Shapeshifter(KEY)
        for i in range(200):self.assertIn(s.select('t',str(i),suspicious=True).strategy,STRATEGIES)
    def test_normal_no_random_challenge(self):
        s=Shapeshifter(KEY)
        self.assertEqual(s.select('t','s',suspicious=False).reason,'no_adaptive_response')
    def test_epoch_changes_selection_material(self):
        a=Shapeshifter(KEY,epoch=1).select('t','s',suspicious=True)
        b=Shapeshifter(KEY,epoch=2).select('t','s',suspicious=True)
        self.assertNotEqual(a.decision_id,b.decision_id)
    def test_tenant_separation(self):
        s=Shapeshifter(KEY)
        self.assertNotEqual(s.select('a','s',suspicious=True).decision_id,s.select('b','s',suspicious=True).decision_id)
    def test_no_key_or_session_in_receipt(self):
        d=Shapeshifter(KEY).select('t','supersecret',suspicious=True)
        self.assertNotIn('supersecret',str(d));self.assertNotIn('ZZZZ',str(d))
    def test_invalid_strategy(self):
        with self.assertRaises(ValueError):Shapeshifter(KEY,allowed=['ALLOW'])
    def test_broker_deny_preserved(self):
        class Deny:
            def execute(self,*a):return 'BROKER_DENIED'
        g=ShapeshifterGateway(Deny(),FrictionEngine(),Shapeshifter(KEY))
        self.assertEqual(g.execute({'tenant':'t','agent':'a'},{}),'BROKER_DENIED')
    def test_suspicious_never_hits_backend(self):
        class No:
            def execute(self,*a):raise AssertionError('bypass')
        events=[]
        g=ShapeshifterGateway(No(),FrictionEngine(),Shapeshifter(KEY),observer=events.append)
        self.assertEqual(g.execute({'tenant':'t','agent':'a'}, {},suspicious=True,session='s').status,'DENY')
        self.assertEqual(len(events),1)
    def test_rate_limit_does_not_bypass(self):
        class No:
            def execute(self,*a):raise AssertionError('bypass')
        g=ShapeshifterGateway(No(),FrictionEngine(capacity=1,refill_per_second=.00001),Shapeshifter(KEY))
        g.execute({'tenant':'t','agent':'a'}, {},suspicious=True,session='s')
        self.assertEqual(g.execute({'tenant':'t','agent':'a'}, {},suspicious=True,session='s').status,'DENY')
    def test_observer_failure_does_not_allow(self):
        class No:
            def execute(self,*a):raise AssertionError('bypass')
        g=ShapeshifterGateway(No(),FrictionEngine(),Shapeshifter(KEY),observer=lambda _:1/0)
        self.assertEqual(g.execute({'tenant':'t','agent':'a'}, {},suspicious=True,session='s').status,'DENY')
if __name__=='__main__':unittest.main()
