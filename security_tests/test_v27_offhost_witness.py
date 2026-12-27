"""v2.7.0: the witness runs off the Zero Gravity host. The host can submit and check; it can never sign.

Each test is one thing an attacker with full control of the host (or of the wire) would try.
In-process tests use a direct wire (no sockets); the HTTP and command-line tests use real ones.
"""
import json, os, socket, sqlite3, subprocess, sys, threading, time
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'break_my_agent')]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import Gateway, canonical, digest, issue_token, sign_document, verify_document
from evidence import EvidenceLedger
from evidence_witness import Witness, WitnessError, WriteOnceDir
from witness import ExternalWitness, audit_export, ship
import witness as pack_witness
import hardened_gateway20 as hg
import witness_service as ws
from witness_client import RemoteWitness, http_transport, open_remote
from pipeline import ZeroGravity, OFF_HOST_MAX_UNWITNESSED, WITNESS_RETRY_SECONDS

REQ = {'tenant': 'a', 'agent': 'one', 'action': 'read', 'resource': 'document',
       'params': {'folder': 'x', 'name': 'y'}, 'units': 1}


class Wire:
    """The network between host and witness, under the test's control."""
    def __init__(self, service):
        self.service, self.up, self.sent, self.tamper = service, True, [], None

    def __call__(self, raw):
        if not self.up:
            raise ConnectionRefusedError('witness unreachable')
        body = self.service.handle_bytes(raw)[1]
        self.sent.append((raw, body))
        return self.tamper(raw, body) if self.tamper else body


class Far:
    """One 'other machine': witness key, database, receipts and service. The host gets .remote only."""
    def __init__(self, path, *, ledger_keys=None, roles=('submit', 'read'), logs=None):
        path.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.witness_key, self.host_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.store = WriteOnceDir(path / 'receipts')
        self.witness = Witness(path / 'w.db', self.witness_key, 'w', receipts=self.store)
        self.service = ws.WitnessService(self.witness, clients={'host-1': (self.host_key.public_key(), roles)},
                                         ledger_keys=ledger_keys, logs=logs)
        self.wire = Wire(self.service)
        self.keys = {'w': self.witness_key.public_key()}
        self.remote = RemoteWitness('direct://test', self.keys, self.host_key, 'host-1', transport=self.wire)


@pytest.fixture
def far(tmp_path):
    f = Far(tmp_path / 'witness_machine')
    yield f
    f.witness.close()


# ---------------------------------------------------------------- the host cannot sign
def test_host_submits_and_checks_but_holds_no_witness_key(far):
    r = far.remote.for_log('hardened').observe({'seq': 1, 'digest': 'a' * 64})
    assert verify_document(r, far.keys) and r['payload']['log'] == 'hardened'
    assert far.remote.off_host is True and not hasattr(far.remote, '_key')
    signers = [v for v in vars(far.remote).values() if hasattr(v, 'sign')]
    assert signers == [far.host_key]                                      # its own key, nothing else
    assert ws.public_hex(far.host_key) != ws.public_hex(far.witness_key)
    assert not verify_document(sign_document(r['payload'], far.host_key, 'w'), far.keys)   # host can't forge one
    with pytest.raises(ValueError, match='PUBLIC'):
        RemoteWitness('direct://x', {'w': far.witness_key}, far.host_key, 'host-1', transport=far.wire)
    with pytest.raises(PermissionError):
        far.remote.receipts.put_once('gateway-000000000009.json', b'{}')   # receipts are made on the far side


def test_refusals_keep_their_meaning_across_the_wire(far):
    w = far.remote.for_log('hardened')
    w.observe({'seq': 5, 'digest': 'a' * 64})
    for head, kind in (({'seq': 4, 'digest': 'b' * 64}, 'rollback'), ({'seq': 5, 'digest': 'c' * 64}, 'fork')):
        with pytest.raises(WitnessError) as e:
            w.observe(head)
        assert e.value.kind == kind
    assert w.observe({'seq': 5, 'digest': 'a' * 64})['payload']['seq'] == 5   # same head again: same receipt
    assert w.latest() == {'seq': 5, 'digest': 'a' * 64} and w.last() == (5, 'a' * 64)
    assert far.remote.for_log('gateway').latest() is None                   # another log, untouched
    assert far.remote.for_log('gateway').last() == (0, 'GENESIS')


# ---------------------------------------------------------------- host admin rewrites history
def _rewrite_ledger(path, signer):
    """Attacker with the ledger file AND the ledger key: change event 2, recompute the whole chain."""
    db = sqlite3.connect(path, isolation_level=None)
    rows = db.execute('SELECT seq, body FROM events ORDER BY seq').fetchall()
    prev = 'GENESIS'
    for seq, body in rows:
        b = json.loads(body)
        b['prev'] = prev
        if seq == 2:
            b['observed'] = 'nothing happened here'
        prev = digest(b)
        db.execute('UPDATE events SET body=?, digest=? WHERE seq=?', (canonical(b).decode(), prev, seq))
    db.close()


def test_admin_rewrite_of_the_challenge_ledger_is_caught(tmp_path):
    lk = Ed25519PrivateKey.generate()
    far = Far(tmp_path / 'far', ledger_keys={'break_my_agent': {'l1': lk.public_key()}})
    led = EvidenceLedger(tmp_path / 'e.db')
    bma = ExternalWitness(None, 'w', {'l1': lk.public_key()}, None, core=far.remote)
    for i in range(3):
        led.append('decision', 'allow', 'DENY', f's1:attack {i}')
    assert ship(led, bma, lk, 'l1')['payload']['seq'] == 3
    honest = led.export()
    led.close()
    _rewrite_ledger(tmp_path / 'e.db', lk)                                  # same length: a fork
    led = EvidenceLedger(tmp_path / 'e.db')
    with pytest.raises(WitnessError) as e:
        ship(led, bma, lk, 'l1')
    assert e.value.kind == 'fork'
    led.append('decision', 'allow', 'OK', 's1:cover')                       # longer: pretend it is just newer
    with pytest.raises(WitnessError) as e:
        ship(led, bma, lk, 'l1')
    assert e.value.kind == 'gap' or e.value.kind == 'rewrite'
    receipts = far.remote.receipts.list_records()                           # fetched from the far side
    assert audit_export(honest, receipts, far.keys)[0]
    ok, why = audit_export(led.export(), receipts, far.keys)
    assert not ok and 'rewritten' in why
    led.close(); far.witness.close()


def test_extension_only_trusts_ledger_keys_pinned_at_the_witness(tmp_path):
    lk, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    far = Far(tmp_path / 'far', ledger_keys={'break_my_agent': {'l1': lk.public_key()}})
    led = EvidenceLedger(tmp_path / 'e.db'); led.append('c', 'e', 'o', 'x')
    mine = ExternalWitness(None, 'w', {'l1': attacker.public_key()}, None, core=far.remote)   # brings its own key
    with pytest.raises(WitnessError) as e:
        ship(led, mine, attacker, 'l1')
    assert e.value.kind == 'bad_signature' and far.witness.for_log('break_my_agent').last() == (0, 'GENESIS')
    nokey = Far(tmp_path / 'far2')                                           # nothing pinned: nothing accepted
    with pytest.raises(WitnessError) as e:
        ship(led, ExternalWitness(None, 'w', {'l1': lk.public_key()}, None, core=nokey.remote), lk, 'l1')
    assert e.value.kind == 'bad_signature'
    led.close(); far.witness.close(); nokey.witness.close()


def _rewrite_then_extend_hardened(tmp, g, iss):
    db = sqlite3.connect(tmp / 'h.db', isolation_level=None)
    rows = db.execute('SELECT id,at,jti,status,previous,hash FROM audit ORDER BY id').fetchall()
    prev = rows[0][5]
    for i, (rid, at, jti, status, _, _) in enumerate(rows[1:], start=1):
        status = 'TAMPERED' if i == 1 else status
        h = hg.digest([at, jti, status, prev])
        db.execute('UPDATE audit SET status=?, previous=?, hash=? WHERE id=?', (status, prev, h, rid))
        prev = h
    db.close()
    g.execute(dict(REQ), iss.issue(REQ, 'ALLOW'))                           # one more action on top of the lie


@pytest.mark.parametrize('where', ['in_process', 'off_host'])
def test_rewrite_then_extend_no_longer_verifies(tmp_path, where):
    """Found while building v2.7.0, present up to v2.6.7: rewrite old records, add ONE more action, get that new
    head witnessed. The newest witnessed head then matches the rewritten chain. Every older receipt does not."""
    far = Far(tmp_path / 'far')
    w = far.remote.for_log('hardened') if where == 'off_host' else far.witness.for_log('hardened')
    iss = hg.TicketIssuer()
    g = hg.HardenedGateway(tmp_path / 'h.db', iss.public_key, protected_reader=lambda *a: 's', witness=w)
    for _ in range(3):
        g.execute(dict(REQ), iss.issue(REQ, 'ALLOW')); w.observe(g.head())
    assert g.verify_audit()
    _rewrite_then_extend_hardened(tmp_path, g, iss)
    w.observe(g.head())                                                     # the witness cannot see the fork...
    assert w.latest() == g.head()                                           # ...so the newest head matches the lie
    assert not g.verify_audit()                                             # ...but the older receipts do not
    g.close(); far.witness.close()


def _core_gateway(tmp):
    now = int(time.time()); k = [Ed25519PrivateKey.generate() for _ in range(3)]
    rules = [{'tenant': 'demo', 'principal': 'agent', 'action': 'notes.read', 'resource': 'vault://public-notes',
              'effect': 'ALLOW'}]
    policy = sign_document({'version': 1, 'issued_at': now, 'expires_at': now + 3600, 'rules': rules}, k[0], 'p')
    gw = Gateway(os.path.join(tmp, 'g.db'), policy, {'p': k[0].public_key()}, {'t': k[1].public_key()}, k[2], 'a',
                 version_store=os.path.join(tmp, 'floor.json'))
    gw.operations = {('notes.read', 'vault://public-notes'): lambda: {'notes': ['hello']}}
    return gw, (lambda: issue_token(k[1], 't', 'agent', 'demo', 'zg-issuer', 'zg-gateway'))


def _read(zg, tok, i):
    return zg.execute(tok(), {'request_id': f'r{i}', 'action': 'notes.read', 'resource': 'vault://public-notes',
                              'sources': ['owner']})


def test_rewrite_then_extend_is_caught_on_the_core_gateway_too(tmp_path, far):
    gw, tok = _core_gateway(str(tmp_path))
    zg = ZeroGravity(gw, witness=far.remote)
    for i in range(3):
        assert _read(zg, tok, i)['decision'] == 'ALLOW'
    assert gw.verify_audit(witness=far.remote)
    db = sqlite3.connect(tmp_path / 'g.db', isolation_level=None)
    prev = 'GENESIS'
    for seq, body in db.execute('SELECT seq, body FROM audit ORDER BY seq').fetchall():
        b = json.loads(body); b['prev'] = prev
        if seq == 2:
            b['tampered'] = True
        prev = digest(b)
        db.execute('UPDATE audit SET body=?, digest=? WHERE seq=?', (canonical(b).decode(), prev, seq))
    db.close()
    assert _read(zg, tok, 9)['decision'] == 'ALLOW'                         # new head on the rewritten chain, witnessed
    assert far.remote.latest() == gw.head()
    assert not gw.verify_audit(witness=far.remote)
    gw.close()


# ---------------------------------------------------------------- attacker on the wire
def test_replayed_answer_is_refused(far):
    w = far.remote.for_log('hardened')
    w.observe({'seq': 1, 'digest': 'a' * 64})
    assert w.latest() == {'seq': 1, 'digest': 'a' * 64}
    old_status = far.wire.sent[-1][1]                                       # a genuine, signed "newest is seq 1"
    w.observe({'seq': 3, 'digest': 'c' * 64})
    far.wire.tamper = lambda raw, body: old_status                          # replay it to hide the newer head
    with pytest.raises(WitnessError) as e:
        w.latest()
    assert e.value.kind == 'impostor'
    with pytest.raises(WitnessError):                                       # and a replayed receipt for another head
        w.observe({'seq': 4, 'digest': 'd' * 64})
    far.wire.tamper = None
    # The request itself got through (only the answer was swapped), so the witness did sign head 4. The host
    # was told nothing it could trust, treated it as not witnessed, and a re-send is harmless (same receipt).
    assert w.latest() == {'seq': 4, 'digest': 'd' * 64}
    assert w.observe({'seq': 4, 'digest': 'd' * 64})['payload']['seq'] == 4


def test_changed_answer_is_refused(far):
    w = far.remote.for_log('hardened')

    def lie(raw, body):                                                     # flip "nothing witnessed" into the answer
        doc = json.loads(body); doc['payload']['result'] = {'logs': {'hardened': {'seq': 0, 'digest': 'GENESIS', 'any': False}}}
        return canonical(doc)
    w.observe({'seq': 2, 'digest': 'b' * 64})
    far.wire.tamper = lie
    with pytest.raises(WitnessError) as e:
        w.latest()
    assert e.value.kind == 'impostor'
    far.wire.tamper = lambda raw, body: body[:-9] + b'garbage!!'
    with pytest.raises(WitnessError):
        w.observe({'seq': 3, 'digest': 'c' * 64})


def test_a_different_witness_is_refused(tmp_path, far):
    other = Far(tmp_path / 'impostor')
    other.service.clients = far.service.clients                             # it even knows our host key
    spoofed = RemoteWitness('direct://x', far.keys, far.host_key, 'host-1', transport=other.wire)
    for call in (lambda: spoofed.observe({'seq': 1, 'digest': 'a' * 64}), spoofed.latest, spoofed.receipts_for_log):
        with pytest.raises(WitnessError) as e:
            call()
        assert e.value.kind == 'impostor'
    assert spoofed.reachable() is False
    other.witness.close()


def test_receipt_list_cannot_be_cut_short(far):
    w = far.remote.for_log('hardened')
    for i in range(1, 4):
        w.observe({'seq': i, 'digest': str(i) * 64})
    assert [r['payload']['seq'] for r in w.receipts_for_log()] == [1, 2, 3]
    real = far.service._dispatch

    def short(op, log, args):                                               # a witness that "forgets" the newest
        out = real(op, log, args)
        if op == 'receipts':
            out = {'receipts': out['receipts'][:-1], 'more': False}
        return out
    far.service._dispatch = short
    with pytest.raises(WitnessError) as e:
        w.receipts_for_log()
    assert e.value.kind == 'impostor'


def test_unreachable_is_never_success(far):
    w = far.remote.for_log('hardened')
    far.wire.up = False
    for call in (lambda: w.observe({'seq': 1, 'digest': 'a' * 64}), w.latest, w.last, w.receipts_for_log,
                 far.remote.receipts.list_records):
        with pytest.raises(WitnessError) as e:
            call()
        assert e.value.kind == 'unavailable'
    assert w.reachable() is False


# ---------------------------------------------------------------- who the witness answers
def test_strangers_get_no_signature(far):
    stranger = Ed25519PrivateKey.generate()
    for key, kid in ((stranger, 'host-1'), (stranger, 'nobody')):           # wrong key for a known id; unknown id
        raw = canonical(sign_document({'v': 1, 'op': 'status', 'log': None, 'nonce': 'a' * 32, 'args': {}}, key, kid))
        status, body = far.service.handle_bytes(raw)
        assert status == 401 and json.loads(body) == {'error': 'unauthenticated'}
    for raw, code in ((b'not json', 400), (b'[]', 400), (b'x' * (ws.MAX_BODY + 1), 413)):
        status, body = far.service.handle_bytes(raw)
        assert status == code and 'signature' not in json.loads(body)
    bad = canonical(sign_document({'v': 1, 'op': 'status', 'log': None, 'nonce': 'short', 'args': {}},
                                  far.host_key, 'host-1'))
    assert far.service.handle_bytes(bad)[0] == 400
    spy = RemoteWitness('direct://x', far.keys, stranger, 'host-1', transport=far.wire)
    with pytest.raises(WitnessError) as e:
        spy.latest()
    assert e.value.kind == 'unavailable'


def test_an_auditor_can_read_but_not_submit(tmp_path):
    far = Far(tmp_path / 'far')
    auditor = Ed25519PrivateKey.generate()
    far.service.clients['auditor-1'] = (auditor.public_key(), frozenset({'read'}))
    far.remote.for_log('hardened').observe({'seq': 1, 'digest': 'a' * 64})
    aud = RemoteWitness('direct://x', far.keys, auditor, 'auditor-1', log_name='hardened', transport=far.wire)
    assert aud.latest() == {'seq': 1, 'digest': 'a' * 64} and len(aud.receipts.list_records()) == 1
    with pytest.raises(WitnessError):
        aud.observe({'seq': 2, 'digest': 'b' * 64})
    assert far.witness.for_log('hardened').last() == (1, 'a' * 64)
    far.witness.close()


def test_service_input_limits(tmp_path):
    lk = Ed25519PrivateKey.generate()
    far = Far(tmp_path / 'far', ledger_keys={'break_my_agent': {'l1': lk.public_key()}}, logs={'break_my_agent'})
    with pytest.raises(WitnessError) as e:
        far.remote.for_log('hardened').observe({'seq': 1, 'digest': 'a' * 64})   # not a log this witness keeps
    assert e.value.kind == 'bad_format'
    with pytest.raises(WitnessError) as e:
        far.remote.for_log('break_my_agent').observe({'seq': 1, 'digest': 'a' * (ws.MAX_DIGEST + 1)})
    assert e.value.kind == 'bad_format'
    cp = sign_document({'seq': ws.MAX_EVENTS + 1, 'digest': 'a' * 64}, lk, 'l1')
    with pytest.raises(WitnessError) as e:
        far.remote.for_log('break_my_agent').observe_extension(cp, [{}] * (ws.MAX_EVENTS + 1), {'l1': lk.public_key()})
    assert e.value.kind == 'too_large'
    assert far.remote.receipts.list_records() == []
    with pytest.raises(ValueError):
        ws.WitnessService(far.witness, clients={})                         # a witness nobody may call is a mistake
    with pytest.raises(ValueError):
        ws.WitnessService(far.witness, clients={'h': (lk.public_key(), {'admin'})})
    far.witness.close()


def test_a_proof_only_log_cannot_be_downgraded_to_bare_heads(tmp_path):
    """With the host's keys an attacker could skip the extension proof by calling the weaker operation."""
    lk = Ed25519PrivateKey.generate()
    far = Far(tmp_path / 'far', ledger_keys={'break_my_agent': {'l1': lk.public_key()}})
    with pytest.raises(WitnessError) as e:
        far.remote.for_log('break_my_agent').observe({'seq': 9, 'digest': 'f' * 64})
    assert e.value.kind == 'bad_format' and far.witness.for_log('break_my_agent').last() == (0, 'GENESIS')
    assert far.remote.for_log('hardened').observe({'seq': 1, 'digest': 'a' * 64})   # bare-head logs still work
    far.witness.close()


def test_a_trickling_witness_cannot_stall_the_host():
    srv = socket.socket(); srv.bind(('127.0.0.1', 0)); srv.listen(1)
    stop = threading.Event()

    def drip():                                                             # accepts, then one byte now and then
        conn, _ = srv.accept()
        conn.settimeout(0.2)
        try:
            conn.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 1000000\r\n\r\n')
            while not stop.is_set():
                conn.sendall(b'x'); time.sleep(0.1)
        except OSError:
            pass
        conn.close()
    t = threading.Thread(target=drip, daemon=True); t.start()
    send = http_transport(f'http://127.0.0.1:{srv.getsockname()[1]}', timeout=0.5)
    start = time.monotonic()
    with pytest.raises(Exception):
        body = send(b'{}')
        raise OSError('cut short') if len(body) < 1000000 else AssertionError('should not complete')
    assert time.monotonic() - start < 4.0                                    # 3 x timeout, not "until it finishes"
    stop.set(); t.join(3); srv.close()


def test_write_once_store_is_one_class_in_both_places():
    assert pack_witness.WriteOnceDir is WriteOnceDir


# ---------------------------------------------------------------- the wire is cut: bounded, then closed
def test_pipeline_refuses_after_the_bound_and_recovers(tmp_path, far):
    gw, tok = _core_gateway(str(tmp_path))
    clock = [100.0]; alarms = []
    zg = ZeroGravity(gw, witness=far.remote, max_unwitnessed=2, mono=lambda: clock[0], on_event=alarms.append)
    assert _read(zg, tok, 0)['decision'] == 'ALLOW' and zg.unwitnessed == 0
    far.wire.up = False                                                     # attacker cuts the wire
    assert _read(zg, tok, 1)['decision'] == 'ALLOW' and zg.unwitnessed == 1
    assert _read(zg, tok, 2)['decision'] == 'ALLOW' and zg.unwitnessed == 2
    unwitnessed_head = gw.head()
    out = _read(zg, tok, 3)
    assert (out['decision'], out['reason']) == ('DENY', 'WITNESS_UNAVAILABLE')
    calls = len([a for a in alarms if a.get('alarm') == 'WITNESS'])
    for i in range(4, 9):                                                   # a flood of requests while refusing...
        assert _read(zg, tok, i)['reason'] == 'WITNESS_UNAVAILABLE'
    assert len([a for a in alarms if a.get('alarm') == 'WITNESS']) == calls  # ...is not a flood of witness calls
    assert zg.unwitnessed == 2 and gw.head() == unwitnessed_head             # refused requests did nothing at all
    assert far.witness.for_log('gateway').last()[0] < unwitnessed_head['seq']  # exactly two actions are exposed
    far.wire.up = True
    assert _read(zg, tok, 9)['reason'] == 'WITNESS_UNAVAILABLE'             # still inside the retry interval
    clock[0] += WITNESS_RETRY_SECONDS + 0.1
    assert _read(zg, tok, 10)['decision'] == 'ALLOW' and zg.unwitnessed == 0
    assert gw.verify_audit(witness=far.remote)                              # the backlog is covered again
    gw.close()


def test_bound_defaults(tmp_path, far):
    gw, _ = _core_gateway(str(tmp_path))
    assert ZeroGravity(gw, witness=far.remote).max_unwitnessed == OFF_HOST_MAX_UNWITNESSED
    assert ZeroGravity(gw, witness=far.witness).max_unwitnessed is None     # in-process: behaviour unchanged
    for bad in (0, -1, 1.5, True):
        with pytest.raises(ValueError):
            ZeroGravity(gw, witness=far.remote, max_unwitnessed=bad)
    gw.close()


# ---------------------------------------------------------------- real sockets
@pytest.fixture
def http(tmp_path):
    far = Far(tmp_path / 'far')
    srv = ws.WitnessHTTPServer(('127.0.0.1', 0), far.service, connection_seconds=1.0, max_connections=2)
    t = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True); t.start()
    url = f'http://127.0.0.1:{srv.server_address[1]}'
    far.remote = RemoteWitness(url, far.keys, far.host_key, 'host-1', timeout=5.0)
    yield far, srv, url
    srv.shutdown(); srv.server_close(); far.witness.close()


def _raw(port, data, wait=5.0):
    with socket.create_connection(('127.0.0.1', port), timeout=wait) as s:
        s.sendall(data)
        out = b''
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                out += chunk
        except OSError:
            pass
        return out


def test_round_trip_over_real_http(http):
    far, srv, url = http
    w = far.remote.for_log('hardened')
    assert w.observe({'seq': 1, 'digest': 'a' * 64})['payload']['seq'] == 1
    assert w.latest() == {'seq': 1, 'digest': 'a' * 64} and w.reachable()
    with pytest.raises(WitnessError) as e:
        w.observe({'seq': 0, 'digest': 'b' * 64})
    assert e.value.kind == 'rollback'
    port = srv.server_address[1]
    assert _raw(port, b'GET /v1 HTTP/1.0\r\n\r\n').startswith(b'HTTP/1.0 405')
    assert _raw(port, b'POST /other HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}').startswith(b'HTTP/1.0 404')
    big = b'POST /v1 HTTP/1.0\r\nContent-Length: %d\r\n\r\n' % (ws.MAX_BODY + 1)
    assert _raw(port, big).startswith(b'HTTP/1.0 413')
    assert _raw(port, b'POST /v1 HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}').startswith(b'HTTP/1.0 400')
    for bad in ('ftp://x', 'file:///etc/passwd', 'witness.example', 'http://user:pw@host/', 'http://h/?a=1', None):
        with pytest.raises(ValueError):
            http_transport(bad)
    dead = RemoteWitness('http://127.0.0.1:9', far.keys, far.host_key, 'host-1', timeout=1.0)
    assert dead.reachable() is False


def test_silent_and_greedy_clients_cannot_hold_the_service(http):
    far, srv, url = http
    port = srv.server_address[1]
    stalled = [socket.create_connection(('127.0.0.1', port), timeout=5.0) for _ in range(2)]   # both slots taken
    stalled[0].sendall(b'POST /v1 HTTP/1.0\r\nContent-Length: 100\r\n\r\nx')                    # then nothing
    time.sleep(0.2)
    start = time.monotonic()
    assert _raw(port, b'POST /v1 HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}', wait=3.0) == b''    # full: dropped at once
    assert time.monotonic() - start < 1.0
    deadline = time.monotonic() + 6.0                                        # past the 1 s connection deadline
    while not far.remote.reachable() and time.monotonic() < deadline:
        time.sleep(0.2)
    assert far.remote.for_log('hardened').observe({'seq': 1, 'digest': 'a' * 64})['payload']['seq'] == 1
    for s in stalled:
        s.settimeout(3.0)
        try:
            assert s.recv(10) == b''                                         # the service hung up on them
        except OSError:
            pass
        s.close()


# ---------------------------------------------------------------- the real thing: another process, its own folder
def _cli(*args, script='witness_service.py'):
    return subprocess.run([sys.executable, str(ROOT / script), *args], cwd=str(ROOT),
                          capture_output=True, text=True, timeout=60)


def _host_cli(*args):
    return _cli(*args, script='witness_client.py')


def test_separate_process_end_to_end(tmp_path):
    state, host = tmp_path / 'witness_machine', tmp_path / 'zg_host'
    host.mkdir()
    out = _cli('init', '--state', str(state))
    assert out.returncode == 0, out.stderr
    witness_pub = out.stdout.split('witness public key: ')[1].split()[0]
    key_before = (state / ws.KEY_FILE).read_bytes()
    again = _cli('init', '--state', str(state))                             # never overwrites the key
    assert again.returncode != 0 and again.stderr.startswith('refused: FileExistsError')
    assert (state / ws.KEY_FILE).read_bytes() == key_before
    hostkeys = tmp_path / 'zg_host_keys'                                    # the host makes its own keys...
    out = _host_cli('init', '--state', str(hostkeys), '--url', 'http://127.0.0.1:1',
                    '--witness-key-id', 'witness-1', '--witness-public-key', witness_pub)
    assert out.returncode == 0, out.stderr
    pubs = dict(line.split(': ') for line in out.stdout.splitlines() if 'public key: ' in line)
    assert _host_cli('init', '--state', str(hostkeys), '--url', 'http://127.0.0.1:1', '--witness-key-id',
                     'witness-1', '--witness-public-key', witness_pub).returncode != 0   # never overwritten
    assert _host_cli('check', '--state', str(hostkeys)).returncode == 1     # nothing listening there yet
    assert _cli('add-client', '--state', str(state), '--key-id', 'host-1',  # ...and only PUBLIC halves travel
                '--public-key', pubs['client public key']).returncode == 0
    assert _cli('add-ledger', '--state', str(state), '--log', 'break_my_agent', '--key-id', 'l1',
                '--public-key', pubs['ledger public key']).returncode == 0
    _, lk = open_remote(hostkeys)
    host_key = open_remote(hostkeys)[0]._client_key
    assert sorted(p.name for p in hostkeys.iterdir()) == ['host_key.pem', 'ledger_key.pem', 'witness.json']
    assert _cli('add-client', '--state', str(state), '--key-id', 'x', '--public-key', 'zz').returncode != 0
    assert witness_pub in _cli('show', '--state', str(state)).stdout

    def start():
        p = subprocess.Popen([sys.executable, str(ROOT / 'witness_service.py'), 'serve', '--state', str(state),
                              '--port', '0'], cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = p.stdout.readline()
        assert line.startswith('LISTENING '), p.stderr.read()
        return p, int(line.split()[1])

    proc, port = start()
    try:
        assert proc.pid != os.getpid()
        keys = {'witness-1': ws.public_from_hex(witness_pub)}
        remote = RemoteWitness(f'http://127.0.0.1:{port}', keys, host_key, 'host-1', timeout=10.0)
        led = EvidenceLedger(host / 'e.db')
        bma = ExternalWitness(None, 'witness-1', {'l1': lk.public_key()}, None, core=remote)
        for i in range(3):
            led.append('decision', 'allow', 'DENY', f's1:attack {i}')
        assert ship(led, bma, lk, 'l1')['payload']['seq'] == 3
        honest = led.export(); led.close()
        # The host folder holds the ledger and its key material only; nothing of the witness's.
        assert sorted(p.name for p in host.iterdir()) == ['e.db']
        assert (state / ws.KEY_FILE).exists() and (state / ws.RECEIPT_DIR).is_dir()
        _rewrite_ledger(host / 'e.db', lk)
        led = EvidenceLedger(host / 'e.db'); led.append('decision', 'allow', 'OK', 's1:cover')
        with pytest.raises(WitnessError):
            ship(led, bma, lk, 'l1')
        receipts = remote.receipts.list_records()
        assert audit_export(honest, receipts, keys)[0] and not audit_export(led.export(), receipts, keys)[0]
        led.close()
        proc.terminate(); proc.wait(10)
        os.remove(state / ws.DB_FILE)                                       # witness loses its database...
        proc, port = start()
        remote = RemoteWitness(f'http://127.0.0.1:{port}', keys, host_key, 'host-1', timeout=10.0)
        assert remote.for_log('break_my_agent').last()[0] == 3              # ...and rebuilds from its receipts
    finally:
        proc.terminate(); proc.wait(10)
        for stream in (proc.stdout, proc.stderr):
            stream.close()


@pytest.mark.skipif(os.name == 'nt', reason='POSIX file modes')
def test_witness_state_folder_must_be_private(tmp_path):
    state = tmp_path / 'state'
    assert _cli('init', '--state', str(state)).returncode == 0
    assert (state.stat().st_mode & 0o777) == 0o700 and ((state / ws.KEY_FILE).stat().st_mode & 0o777) == 0o600
    os.chmod(state, 0o755)                                                  # someone else can look inside
    out = _cli('serve', '--state', str(state), '--port', '0')
    assert out.returncode != 0 and 'LISTENING' not in out.stdout
    os.chmod(state, 0o700)
    key = state / ws.KEY_FILE
    os.rename(key, state / 'real.pem'); os.symlink(state / 'real.pem', key)  # a link where the key should be
    with pytest.raises(OSError):                                             # refused (ELOOP), never followed
        ws.open_service(state)
