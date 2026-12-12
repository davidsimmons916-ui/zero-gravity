import unittest, tempfile, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from evidence import EvidenceLedger,verify_export

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)/'events.sqlite'
        self.key=Ed25519PrivateKey.generate(); self.trusted={'test':self.key.public_key()}
        self.ledger=EvidenceLedger(self.path)
    def tearDown(self): self.ledger.close();self.tmp.cleanup()
    def test_empty_checkpoint(self): self.assertTrue(verify_export([],self.ledger.checkpoint(self.key,'test'),self.trusted))
    def test_chain(self):
        for i in range(4):self.ledger.append('replay','DENY','DENY',str(i))
        self.assertTrue(verify_export(self.ledger.export(),self.ledger.checkpoint(self.key,'test'),self.trusted))
    def test_changed_event(self):
        self.ledger.append('replay','DENY','DENY','1'); checkpoint=self.ledger.checkpoint(self.key,'test'); events=self.ledger.export();events[0]['body']['observed']='ALLOW'
        self.assertFalse(verify_export(events,checkpoint,self.trusted))
    def test_truncation(self):
        self.ledger.append('replay','DENY','DENY','1');self.ledger.append('replay','DENY','DENY','2')
        self.assertFalse(verify_export(self.ledger.export()[:-1],self.ledger.checkpoint(self.key,'test'),self.trusted))
    def test_reordering(self):
        self.ledger.append('replay','DENY','DENY','1');self.ledger.append('replay','DENY','DENY','2')
        self.assertFalse(verify_export(self.ledger.export()[::-1],self.ledger.checkpoint(self.key,'test'),self.trusted))
    def test_wrong_key(self):
        self.ledger.append('replay','DENY','DENY','1')
        self.assertFalse(verify_export(self.ledger.export(),self.ledger.checkpoint(self.key,'test'),{'test':Ed25519PrivateKey.generate().public_key()}))
    def test_persistence(self):
        self.ledger.append('replay','DENY','DENY','1');self.ledger.close();self.ledger=EvidenceLedger(self.path)
        self.assertEqual(len(self.ledger.export()),1)
    def test_no_duplicate_seq(self):
        self.ledger.append('replay','DENY','DENY','1');self.ledger.append('replay','DENY','DENY','2')
        self.assertEqual([x['seq'] for x in self.ledger.export()],[1,2])
