import pathlib,sys,tempfile,unittest,concurrent.futures
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from hardened_gateway20 import TicketIssuer,HardenedGateway
class HardenedTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.issuer=TicketIssuer();self.g=HardenedGateway(pathlib.Path(self.tmp.name)/'state.db',self.issuer.public_key,max_units=3,protected_reader=lambda *a:'REAL',decoy_reader=lambda *a:'SYNTHETIC')
  self.req={'tenant':'a','agent':'one','action':'read','resource':'document','params':{'folder':'x','name':'y'},'units':1}
 def tearDown(self):self.g.close();self.tmp.cleanup()
 def issue(self,route='ALLOW'):return self.issuer.issue(self.req,route)
 def test_allow(self):self.assertEqual(self.g.execute(self.req,self.issue()).value,'REAL')
 def test_decoy(self):self.assertEqual(self.g.execute(self.req,self.issue('MIRAGE')).value,'SYNTHETIC')
 def test_replay(self):
  t=self.issue();self.assertEqual(self.g.execute(self.req,t).status,'ALLOW');self.assertEqual(self.g.execute(self.req,t).status,'DENY')
 def test_tamper_request(self):
  t=self.issue();self.req['params']['name']='changed';self.assertEqual(self.g.execute(self.req,t).status,'DENY')
 def test_tamper_signature(self):
  t=self.issue();t['payload']['route']='MIRAGE';self.assertEqual(self.g.execute(self.req,t).status,'DENY')
 def test_budget(self):
  for _ in range(3):self.assertEqual(self.g.execute(self.req,self.issue()).status,'ALLOW')
  self.assertEqual(self.g.execute(self.req,self.issue()).status,'DENY')
 def test_tenant_isolation(self):
  for _ in range(3):self.g.execute(self.req,self.issue())
  self.req['tenant']='b';self.assertEqual(self.g.execute(self.req,self.issue()).status,'ALLOW')
 def test_failure_conservative(self):
  self.g.protected_reader=lambda *a: (_ for _ in ()).throw(RuntimeError())
  self.assertEqual(self.g.execute(self.req,self.issue()).status,'FAILED')
  self.assertEqual(self.g.db.execute('SELECT remaining FROM budgets').fetchone()[0],2)
 def test_audit_tamper(self):
  self.g.execute(self.req,self.issue());self.assertTrue(self.g.verify_audit());self.g.db.execute("UPDATE audit SET status='ALLOW' WHERE id=1");self.assertFalse(self.g.verify_audit())
 def test_no_reader(self):
  self.g.decoy_reader=None;self.assertEqual(self.g.execute(self.req,self.issue('MIRAGE')).status,'DENY')
 def test_invalid_units(self):
  self.req['units']=0;self.assertEqual(self.g.execute(self.req,self.issue()).status,'DENY')
 def test_parallel_budget(self):
  tickets=[self.issue() for _ in range(12)]
  with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
   # each connection is thread-affine by default; use separate gateway instances per worker
   def work(t):
    g=HardenedGateway(pathlib.Path(self.tmp.name)/'state.db',self.issuer.public_key,max_units=3,protected_reader=lambda *a:'REAL')
    try:return g.execute(self.req,t).status
    finally:g.close()
   results=list(pool.map(work,tickets))
  self.assertEqual(results.count('ALLOW'),3)
if __name__=='__main__':unittest.main()
