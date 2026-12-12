import sys, pathlib, tempfile, unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from execution_gateway19 import EnforcementGateway
class Gateway19Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory(); p=pathlib.Path(self.t.name)
  self.g=EnforcementGateway(budget_db=p/'budget.db',audit_db=p/'audit.db',mirage_db=p/'mirage.db',protected_data={('safe','file'):'REAL'},policy=lambda agent,*args:'MIRAGE' if agent=='suspicious' else 'ALLOW' if agent=='trusted' else 'DENY')
 def tearDown(self):self.g.close();self.t.cleanup()
 def call(self,agent='trusted',nonce='one',isolated=False,**kw):
  args=dict(agent=agent,action='read',resource='synthetic-document',params={'folder':'safe','name':'file'},nonce=nonce,isolated=isolated);args.update(kw);return self.g.execute(**args)
 def test_allow(self):self.assertEqual(self.call().result,'REAL')
 def test_deny(self):self.assertEqual(self.call(agent='unknown').status,'DENY')
 def test_mirage_isolation(self):self.assertEqual(self.call(agent='suspicious').status,'DENY')
 def test_mirage_safe(self):
  r=self.call(agent='suspicious',isolated=True);self.assertEqual(r.status,'MIRAGE');self.assertNotIn('REAL',str(r.result))
 def test_replay(self):self.assertEqual(self.call().status,'ALLOW');self.assertEqual(self.call().status,'DENY')
 def test_budget(self):
  for i in range(5):self.assertEqual(self.call(nonce=str(i)).status,'ALLOW')
  self.assertEqual(self.call(nonce='six').status,'DENY')
 def test_audit(self):self.call();self.assertTrue(self.g.verify_audit());self.g.audit.execute("UPDATE events SET status='MIRAGE'");self.assertFalse(self.g.verify_audit())
 def test_scope(self):self.assertEqual(self.call(action='delete').status,'DENY')
if __name__=='__main__':unittest.main()
