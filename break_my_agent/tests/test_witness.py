import json, sqlite3, pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from evidence import EvidenceLedger
from witness import ExternalWitness, WriteOnceDir, WitnessAlarm, ship, audit_export
from evidence_bridge import GatewayEvidenceSink

@pytest.fixture
def setup(tmp_path):
    lk, wk = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ledger = EvidenceLedger(tmp_path/'ev.db')
    store = WriteOnceDir(tmp_path/'witness')
    w = ExternalWitness(wk, 'w1', {'l1': lk.public_key()}, store)
    return ledger, lk, wk, w, store, tmp_path

def add(ledger, n):
    for i in range(n): ledger.append('cat', 'exp', 'obs', f'd{i}')

def test_witness_and_audit_ok(setup):
    ledger, lk, wk, w, store, _ = setup
    add(ledger, 3); r1 = ship(ledger, w, lk, 'l1')
    add(ledger, 2); r2 = ship(ledger, w, lk, 'l1')
    assert r1['payload']['seq'] == 3 and r2['payload']['seq'] == 5
    ok, why = audit_export(ledger.export(), store.list_records(), {'w1': wk.public_key()})
    assert ok, why

def test_nothing_new_returns_none(setup):
    ledger, lk, wk, w, *_ = setup
    add(ledger, 1); ship(ledger, w, lk, 'l1')
    assert ship(ledger, w, lk, 'l1') is None

def test_rewrite_detected_by_audit(setup):
    ledger, lk, wk, w, store, tmp = setup
    add(ledger, 4); ship(ledger, w, lk, 'l1')
    db = sqlite3.connect(tmp/'ev.db')
    body = json.loads(db.execute('SELECT body FROM events WHERE seq=2').fetchone()[0]); body['detail'] = 'erased'
    db.execute('UPDATE events SET body=? WHERE seq=2', (json.dumps(body),)); db.commit()
    ok, _ = audit_export(ledger.export(), store.list_records(), {'w1': wk.public_key()})
    assert not ok

def test_full_resign_rewrite_detected(setup):
    """Attacker with admin rebuilds the whole chain and re-signs: witness still catches it."""
    ledger, lk, wk, w, store, tmp = setup
    add(ledger, 3); ship(ledger, w, lk, 'l1')
    forged = EvidenceLedger(tmp/'forged.db')
    for i in range(3): forged.append('cat', 'exp', 'obs', f'clean{i}')
    with pytest.raises(WitnessAlarm) as e:
        w.witness(forged.checkpoint(lk, 'l1'), [])
    assert e.value.kind == 'fork'
    ok, _ = audit_export(forged.export(), store.list_records(), {'w1': wk.public_key()})
    assert not ok

def test_rollback_alarm(setup):
    ledger, lk, wk, w, store, tmp = setup
    add(ledger, 3); ship(ledger, w, lk, 'l1')
    short = EvidenceLedger(tmp/'short.db'); add(short, 1)
    with pytest.raises(WitnessAlarm) as e: w.witness(short.checkpoint(lk, 'l1'), [])
    assert e.value.kind == 'rollback'

def test_bad_extension_and_gap(setup):
    ledger, lk, wk, w, *_ = setup
    add(ledger, 2); ship(ledger, w, lk, 'l1'); add(ledger, 2)
    cp = ledger.checkpoint(lk, 'l1'); ev = ledger.export()
    with pytest.raises(WitnessAlarm) as e: w.witness(cp, ev[3:])
    assert e.value.kind == 'gap'
    bad = json.loads(json.dumps(ev[2:])); bad[0]['body']['detail'] = 'x'
    with pytest.raises(WitnessAlarm) as e: w.witness(cp, bad)
    assert e.value.kind == 'rewrite'

def test_untrusted_ledger_key(setup):
    ledger, lk, wk, w, *_ = setup
    add(ledger, 1)
    with pytest.raises(WitnessAlarm) as e: w.witness(ledger.checkpoint(Ed25519PrivateKey.generate(), 'l1'), ledger.export())
    assert e.value.kind == 'bad_signature'

def test_forged_receipt_rejected(setup):
    ledger, lk, wk, w, store, _ = setup
    add(ledger, 1); r = ship(ledger, w, lk, 'l1')
    r['payload']['seq'] = 99
    ok, _ = audit_export(ledger.export(), [r], {'w1': wk.public_key()})
    assert not ok

def test_deleted_tail_detected(setup):
    ledger, lk, wk, w, store, _ = setup
    add(ledger, 3); ship(ledger, w, lk, 'l1')
    ok, _ = audit_export(ledger.export()[:2], store.list_records(), {'w1': wk.public_key()})
    assert not ok

def test_write_once_and_resume(setup):
    ledger, lk, wk, w, store, _ = setup
    add(ledger, 2); ship(ledger, w, lk, 'l1')
    with pytest.raises(FileExistsError): store.put_once('break_my_agent-000000000002.json', b'{}')
    w2 = ExternalWitness(wk, 'w1', {'l1': lk.public_key()}, store)
    assert (w2.last_seq, w2.last_digest) == (w.last_seq, w.last_digest)

def test_gateway_sink_routes_into_ledger(setup):
    ledger, *_ = setup
    seen = []
    sink = GatewayEvidenceSink(ledger, on_event=lambda *a: seen.append(a))
    sink('j1', 'ALLOW', 'abc')
    assert ledger.export()[0]['body']['observed'] == 'ALLOW' and seen == [('j1', 'ALLOW', 'abc')]
