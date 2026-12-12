import sys, unittest, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mirage_integration import MirageIntegration, MirageScope

class IntegrationTests(unittest.TestCase):
    def test_reject_unauthorized(self):
        with self.assertRaises(PermissionError):
            MirageIntegration(':memory:', MirageScope(False, True, 'case-1'))
    def test_reject_unisolated(self):
        with self.assertRaises(PermissionError):
            MirageIntegration(':memory:', MirageScope(True, False, 'case-1'))
    def test_synthetic_only(self):
        m = MirageIntegration(':memory:', MirageScope(True, True, 'case-1'))
        with self.assertRaises(ValueError):
            m.view_synthetic('s','folder','file','PRODUCTION SECRET')
        m.close()
    def test_view_and_export(self):
        m = MirageIntegration(':memory:', MirageScope(True, True, 'case-1'))
        d=m.view_synthetic('s','folder','file','DECOY: fictional')
        self.assertIn('DECOY:',d.content)
        p=m.export_evidence({'analyst':'local-test'})
        self.assertIsInstance(p,bytes)
        self.assertGreater(len(p),100)
        m.close()
