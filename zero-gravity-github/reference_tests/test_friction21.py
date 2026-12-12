import unittest, tempfile, os, sys
sys.path.insert(0,os.path.dirname(os.path.dirname(__file__)))
from friction_engine import FrictionEngine,FrictionGateway
from hardened_gateway20 import HardenedGateway,TicketIssuer

class TestFriction(unittest.TestCase):
    def test_normal(self):
        e=FrictionEngine();self.assertEqual(e.check('t','a').action,'PASS')
    def test_rate_limit(self):
        e=FrictionEngine(capacity=2,refill_per_second=.00001)
        self.assertEqual([e.check('t','a').action for _ in range(3)],['PASS','PASS','DENY'])
    def test_tenant_isolation(self):
        e=FrictionEngine(capacity=1,refill_per_second=.00001)
        e.check('t1','a');self.assertEqual(e.check('t2','a').action,'PASS')
    def test_challenge_denies(self):
        e=FrictionEngine();self.assertEqual(e.check('t','a',suspicious=True).action,'CHALLENGE')
    def test_bounded(self):
        # v2.4 (M1): still bounded, but a subject that is being limited is never evicted; newcomers are refused
        # until an idle subject's bucket has refilled (forgetting a full bucket changes nothing).
        t=[0.0];e=FrictionEngine(max_subjects=3,clock=lambda:t[0])
        for i in range(100):e.check('t',str(i))
        self.assertLessEqual(e.snapshot()['subjects'],3)
        self.assertEqual(e.check('t','new').reason,'subject_capacity')
        t[0]+=60;self.assertEqual(e.check('t','new').action,'PASS')
        self.assertGreater(e.snapshot()['EVICTIONS'],0)
    def test_global_budget(self):
        e=FrictionEngine(max_global_per_second=1,clock=lambda:0)
        self.assertEqual(e.check('t','a').action,'PASS')
        self.assertEqual(e.check('t','b').action,'DENY')
    def test_bad_inputs(self):
        e=FrictionEngine()
        for t,a in [('', 'a'),('t',''),(None,'a')]:self.assertEqual(e.check(t,a).action,'DENY')
    def test_refill(self):
        now=[0];e=FrictionEngine(capacity=1,refill_per_second=1,clock=lambda:now[0])
        e.check('t','a');self.assertEqual(e.check('t','a').action,'DENY')
        now[0]=2;self.assertEqual(e.check('t','a').action,'PASS')
    def test_no_bypass_on_pass(self):
        class Denier:
            def execute(self,*args):return 'BROKER_DENIED'
        w=FrictionGateway(Denier(),FrictionEngine())
        self.assertEqual(w.execute({'tenant':'t','agent':'a'},{}),'BROKER_DENIED')
    def test_no_bypass_on_challenge(self):
        class FailIfCalled:
            def execute(self,*args):raise AssertionError('must not call broker')
        w=FrictionGateway(FailIfCalled(),FrictionEngine())
        self.assertEqual(w.execute({'tenant':'t','agent':'a'},{},suspicious=True).status,'DENY')
    def test_real_gateway(self):
        issuer=TicketIssuer();db=tempfile.NamedTemporaryFile(delete=False);db.close()
        try:
            g=HardenedGateway(db.name,issuer.public_key,protected_reader=lambda *args:'ok')
            w=FrictionGateway(g,FrictionEngine())
            req={'tenant':'t','agent':'a','action':'read','resource':'document','params':{'folder':'f','name':'n'},'units':1}
            self.assertEqual(w.execute(req,issuer.issue(req,'ALLOW')).status,'ALLOW')
            self.assertEqual(w.execute(req,issuer.issue(req,'ALLOW'),suspicious=True).status,'DENY')
            g.close()
        finally:
            os.unlink(db.name)
if __name__=='__main__':unittest.main()
