"""v2.6.2: ONE witness for the gateway and the Break My Agent ledger (one key, one receipt store)."""
import os, sys, tempfile
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'break_my_agent')]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from evidence_witness import Witness, WitnessError
from evidence import EvidenceLedger
from witness import ExternalWitness, WriteOnceDir, ship, audit_export
import hardened_gateway20 as hg

REQ = {'tenant': 'a', 'agent': 'one', 'action': 'read', 'resource': 'document',
       'params': {'folder': 'x', 'name': 'y'}, 'units': 1}


@pytest.fixture
def shared(tmp_path):
    store = WriteOnceDir(tmp_path / 'receipts')
    w = Witness(tmp_path / 'w.db', Ed25519PrivateKey.generate(), 'w', log_name='hardened', receipts=store)
    yield w, store, tmp_path
    w.close()


def test_gateway_and_challenge_share_one_witness(shared):
    w, store, tmp = shared
    iss = hg.TicketIssuer()
    g = hg.HardenedGateway(tmp / 'h.db', iss.public_key, protected_reader=lambda *a: 's', witness=w)
    g.execute(dict(REQ), iss.issue(REQ, 'ALLOW')); w.observe(g.head())
    lk = Ed25519PrivateKey.generate(); led = EvidenceLedger(tmp / 'e.db')
    bma = ExternalWitness(None, 'w', {'l1': lk.public_key()}, None, core=w)
    led.append('c', 'e', 'o', 'x'); ship(led, bma, lk, 'l1')
    names = sorted(os.listdir(tmp / 'receipts'))
    assert any(n.startswith('hardened-') for n in names) and any(n.startswith('break_my_agent-') for n in names)
    recs = store.list_records()
    assert len({r['key_id'] for r in recs}) == 1                        # one key signed both logs
    assert g.verify_audit()                                             # gateway check still works
    ok, why = audit_export(led.export(), recs, w.public_keys)           # skips the gateway's receipts
    assert ok, why
    g.close()


def test_logs_are_independent(shared):
    w, _, _ = shared
    w.observe({'seq': 5, 'digest': 'a' * 64})
    other = w.for_log('gateway')
    other.observe({'seq': 1, 'digest': 'b' * 64})                       # not a rollback: different log
    with pytest.raises(WitnessError) as e:
        w.observe({'seq': 4, 'digest': 'c' * 64})
    assert e.value.kind == 'rollback'


def test_witness_rebuilds_from_write_once_receipts(shared):
    w, store, tmp = shared
    w.observe({'seq': 3, 'digest': 'd' * 64})
    key = w._key
    w2 = Witness(tmp / 'fresh.db', key, 'w', log_name='hardened', receipts=store)   # database lost
    assert w2.latest() == {'seq': 3, 'digest': 'd' * 64}
    with pytest.raises(WitnessError):
        w2.observe({'seq': 3, 'digest': 'e' * 64})                       # rewrite still refused
    w2.close()


def test_rebuild_refuses_a_forged_receipt(shared):
    w, store, tmp = shared
    w.observe({'seq': 1, 'digest': 'f' * 64})
    with pytest.raises(WitnessError) as e:
        Witness(tmp / 'other.db', Ed25519PrivateKey.generate(), 'w', receipts=store)
    assert e.value.kind == 'corrupted'


def test_bad_log_name_refused(tmp_path):
    with pytest.raises(ValueError):
        Witness(tmp_path / 'x.db', Ed25519PrivateKey.generate(), 'w', log_name='../etc')
