import hashlib
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from consequence_budget import ConsequenceBudget, BudgetError

H='a'*64
class ConsequenceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=os.path.join(self.temp.name,'budget.db')
        self.b=ConsequenceBudget(self.path,max_units=10,allowed_action='delete',allowed_resource='db://test')
    def tearDown(self):
        self.b.close(); self.temp.cleanup()
    def reserve(self, rid='a', units=1, **kw):
        args=dict(request_id=rid,units=units,action='delete',resource='db://test',expected_state_hash=H)
        args.update(kw)
        return self.b.reserve(**args)
    def test_valid(self): self.assertTrue(self.reserve())
    def test_exact_budget(self):
        self.assertTrue(self.reserve(units=10)); self.assertFalse(self.reserve('b'))
    def test_duplicate_rejected(self):
        self.assertTrue(self.reserve()); self.assertFalse(self.reserve()); self.assertEqual(self.b.status()['spent'],1)
    def test_changed_duplicate_rejected(self):
        self.assertTrue(self.reserve()); self.assertFalse(self.reserve(units=2))
    def test_scope_action(self): self.assertFalse(self.reserve(action='export'))
    def test_scope_resource(self): self.assertFalse(self.reserve(resource='db://other'))
    def test_negative(self): self.assertFalse(self.reserve(units=-1))
    def test_zero(self): self.assertFalse(self.reserve(units=0))
    def test_bool(self): self.assertFalse(self.reserve(units=True))
    def test_bad_hash(self): self.assertFalse(self.reserve(expected_state_hash='x'*64))
    def test_empty_id(self): self.assertFalse(self.reserve(rid=''))
    def test_limit_change_rejected(self):
        with self.assertRaises(BudgetError): ConsequenceBudget(self.path,max_units=11,allowed_action='delete',allowed_resource='db://test')
    def test_restart_persistence(self):
        self.assertTrue(self.reserve(units=6))
        other=ConsequenceBudget(self.path,max_units=10,allowed_action='delete',allowed_resource='db://test')
        try:
            self.assertFalse(other.reserve(request_id='a',units=6,action='delete',resource='db://test',expected_state_hash=H))
            self.assertFalse(other.reserve(request_id='b',units=5,action='delete',resource='db://test',expected_state_hash=H))
            self.assertEqual(other.status()['spent'],6)
        finally: other.close()
    def test_thread_concurrency(self):
        with ThreadPoolExecutor(max_workers=20) as pool:
            results=list(pool.map(lambda i:self.reserve(str(i)),range(100)))
        self.assertEqual(sum(results),10)
        self.assertEqual(self.b.status()['spent'],10)
    def test_connection_concurrency(self):
        others=[ConsequenceBudget(self.path,max_units=10,allowed_action='delete',allowed_resource='db://test') for _ in range(5)]
        try:
            with ThreadPoolExecutor(max_workers=5) as pool:
                results=list(pool.map(lambda i:others[i%5].reserve(request_id=str(i),action='delete',resource='db://test',units=1,expected_state_hash=H),range(25)))
            self.assertEqual(sum(results),10)
            self.assertEqual(self.b.status()['remaining'],0)
        finally:
            for o in others:o.close()
