"""v2.6: the hardened gateway fails CLOSED when its outside evidence record cannot be written.
Before v2.6 the error was swallowed (`except Exception: pass`), so breaking the evidence sink
let an action and its output go through with no outside record."""
import pathlib, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from hardened_gateway20 import TicketIssuer, HardenedGateway

REQ = {'tenant': 'a', 'agent': 'one', 'action': 'read', 'resource': 'document',
       'params': {'folder': 'x', 'name': 'y'}, 'units': 1}


def make(sink):
    tmp = tempfile.TemporaryDirectory()
    issuer = TicketIssuer()
    g = HardenedGateway(pathlib.Path(tmp.name) / 'state.db', issuer.public_key, max_units=3,
                        protected_reader=lambda *a: 'REAL SECRET', evidence_sink=sink)
    return tmp, issuer, g


def test_broken_sink_withholds_output_and_records_why():
    def broken(*a):
        raise OSError('witness unreachable')
    tmp, issuer, g = make(broken)
    try:
        r = g.execute(dict(REQ), issuer.issue(REQ, 'ALLOW'))
        assert r.status == 'UNCERTAIN' and r.value is None          # the secret does not leave
        statuses = [s for (s,) in g.db.execute('SELECT status FROM audit ORDER BY id')]
        assert statuses[-1] == 'EVIDENCE_FAILED'
        assert g.verify_audit()                                      # the chain still holds
    finally:
        g.close(); tmp.cleanup()


def test_working_sink_unchanged():
    seen = []
    tmp, issuer, g = make(lambda *a: seen.append(a))
    try:
        r = g.execute(dict(REQ), issuer.issue(REQ, 'ALLOW'))
        assert r.status == 'ALLOW' and r.value == 'REAL SECRET' and len(seen) == 1
    finally:
        g.close(); tmp.cleanup()
