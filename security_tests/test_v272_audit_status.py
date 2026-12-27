"""v2.7.2: verify_audit answers True or False. audit_status says which kind of False.

Found by an outside functional test of v2.7.1 (a second AI was given the ZIP and no report). On a system that
has recorded nothing yet, verify_audit(witness=...) is False: the same answer tampering gets. That False is
right, there is nothing outside the host to compare with, but it must not look like an alarm, and it must
never be mistaken for a pass either. audit_status() names it: 'no_receipt_yet'.

Every check here goes through _status(), which also proves the two answers can never disagree:
verify_audit(...) is True exactly when audit_status(...) says 'verified'.
"""
import os, sqlite3, time
import pytest
from gap_kit import (Far, REQ, hg, rewrite_bodies, rewrite_hardened, ZeroGravity, Witness, WitnessError,
                     Ed25519PrivateKey)
from fortress import (Gateway, issue_token, sign_document, audit_result,
                      AUDIT_VERIFIED, AUDIT_NO_RECEIPT_YET, AUDIT_UNCHECKED, AUDIT_FAILED)

NOTES = {'action': 'notes.read', 'resource': 'vault://public-notes', 'sources': ['owner']}


class System:
    """One core gateway behind the pipeline, with a witness. where: 'local' (in-process) or 'off_host'."""
    def __init__(self, tmp, where='local', nth=1):
        self.tmp, self.now, self.n, self.calls = tmp, int(time.time()), 0, []
        self.k = [Ed25519PrivateKey.generate() for _ in range(3)]
        rules = [{'tenant': 'demo', 'principal': 'agent', 'action': 'notes.read',
                  'resource': 'vault://public-notes', 'effect': 'ALLOW'}]
        policy = sign_document({'version': 1, 'issued_at': self.now, 'expires_at': self.now + 3600, 'rules': rules},
                               self.k[0], 'p')
        self.db = os.path.join(str(tmp), 'g.db')
        self.gw = Gateway(self.db, policy, {'p': self.k[0].public_key()}, {'t': self.k[1].public_key()},
                          self.k[2], 'a', version_store=os.path.join(str(tmp), 'floor.json'))
        self.gw.operations = {('notes.read', 'vault://public-notes'): lambda: self.calls.append(1) or {'notes': ['hi']}}
        self.audit_keys = {'a': self.k[2].public_key()}
        self.far = Far(tmp / 'far')
        self.w = (self.far.remote if where == 'off_host' else self.far.witness).for_log('gateway')
        self.zg = ZeroGravity(self.gw, witness=_EveryNth(self.w, nth) if nth > 1 else self.w)

    def valid(self):
        return issue_token(self.k[1], 't', 'agent', 'demo', 'zg-issuer', 'zg-gateway')

    def expired(self):
        return issue_token(self.k[1], 't', 'agent', 'demo', 'zg-issuer', 'zg-gateway', ttl=23, now=self.now - 58)

    def send(self, token):
        self.n += 1
        return self.zg.execute(token, dict(NOTES, request_id=f'r{self.n}'))

    def close(self):
        self.gw.close(); self.far.close()


class _EveryNth:
    """Lets only every nth head through to the witness, so the newest records can lack a receipt."""
    def __init__(self, witness, nth):
        self.witness, self.nth, self.calls = witness, nth, 0

    def observe(self, head):
        self.calls += 1
        if self.calls % self.nth:
            raise WitnessError('not sent this time', 'unavailable')
        return self.witness.observe(head)


def _status(log, **kw):
    """audit_status, after proving verify_audit agrees with it and the answer has exactly the five fields."""
    st = log.audit_status(**kw)
    assert set(st) == {'status', 'reason', 'records', 'witnessed', 'unwitnessed'}
    assert st['status'] in (AUDIT_VERIFIED, AUDIT_NO_RECEIPT_YET, AUDIT_UNCHECKED, AUDIT_FAILED)
    assert log.verify_audit(**kw) is (st['status'] == AUDIT_VERIFIED)
    return st


@pytest.fixture(params=['local', 'off_host'])
def s(request, tmp_path):
    system = System(tmp_path, request.param)
    yield system
    system.close()


# ----------------------------------------------------------------------------------------------------
# The finding: nothing recorded yet
# ----------------------------------------------------------------------------------------------------
def test_new_system_says_no_receipt_yet_and_does_not_pass(s):
    assert _status(s.gw, witness=s.w) == audit_result(AUDIT_NO_RECEIPT_YET, 'NO_RECEIPT_YET', 0, 0)
    assert s.gw.verify_audit(witness=s.w) is False


def test_expired_then_valid(s):
    """The order from the outside report: the first caller ever holds an expired credential."""
    out = s.send(s.expired())
    assert (out['decision'], out['reason']) == ('DENY', 'UNAUTHENTICATED')
    assert s.calls == [] and s.gw.head()['seq'] == 0 and s.far.witness.for_log('gateway').receipts_for_log() == []
    st = _status(s.gw, witness=s.w)
    assert (st['status'], st['records'], st['unwitnessed']) == (AUDIT_NO_RECEIPT_YET, 0, 0)

    assert s.send(s.valid())['decision'] == 'ALLOW'
    st = _status(s.gw, witness=s.w)
    assert st['status'] == AUDIT_VERIFIED and st['reason'] == 'VERIFIED'
    assert st['records'] == st['witnessed'] == s.gw.head()['seq'] > 0 and st['unwitnessed'] == 0


def test_valid_then_expired(s):
    """The other order: a refused caller afterwards changes nothing and the log stays verified."""
    assert s.send(s.valid())['decision'] == 'ALLOW'
    before = _status(s.gw, witness=s.w)
    assert before['status'] == AUDIT_VERIFIED

    out = s.send(s.expired())
    assert (out['decision'], out['reason']) == ('DENY', 'UNAUTHENTICATED')
    assert len(s.calls) == 1 and _status(s.gw, witness=s.w) == before


@pytest.mark.parametrize('actions', [1, 3])
def test_no_receipt_yet_is_never_a_pass_when_records_exist(s, actions, tmp_path):
    """Records on the host and a witness that has signed none of them: someone pointed verification at an
    empty witness, or wiped one. The answer names it, counts the unvouched records, and is not a pass."""
    for _ in range(actions):
        assert s.send(s.valid())['decision'] == 'ALLOW'
    empty = Witness(tmp_path / 'other.db', Ed25519PrivateKey.generate(), 'x').for_log('gateway')
    st = _status(s.gw, witness=empty)
    records = s.gw.head()['seq']
    assert st == audit_result(AUDIT_NO_RECEIPT_YET, 'NO_RECEIPT_YET', records, 0) and st['unwitnessed'] == records > 0
    assert s.gw.verify_audit(witness=empty) is False
    empty.close()


# ----------------------------------------------------------------------------------------------------
# Real failures keep failing, now with the reason
# ----------------------------------------------------------------------------------------------------
def _three_actions(s):
    for _ in range(3):
        assert s.send(s.valid())['decision'] == 'ALLOW'
    assert _status(s.gw, witness=s.w)['status'] == AUDIT_VERIFIED
    return s.gw.head()['seq']


def test_records_deleted_after_witnessing(s):
    records = _three_actions(s)
    rewrite_bodies(s.db, 'audit', 'truncate', records - 1)            # drop the last two; the chain is perfect
    st = _status(s.gw, witness=s.w)
    assert (st['status'], st['reason']) == (AUDIT_FAILED, 'RECORDS_MISSING')
    assert st['records'] == records - 2 and st['witnessed'] == records


def test_witnessed_record_rewritten_and_chain_recomputed(s):
    _three_actions(s)
    rewrite_bodies(s.db, 'audit', 'modify', 1)
    st = _status(s.gw, witness=s.w)
    assert (st['status'], st['reason']) == (AUDIT_FAILED, 'HISTORY_REWRITTEN')


def test_rewrite_then_extend_is_named(tmp_path):
    """The hole closed in v2.7.0: rewrite, recompute, act again, get the NEW head witnessed."""
    s = System(tmp_path)
    _three_actions(s)
    rewrite_bodies(s.db, 'audit', 'modify', 1)
    assert s.send(s.valid())['decision'] == 'ALLOW'
    newest = s.far.witness.for_log('gateway').latest()
    assert newest['seq'] == s.gw.head()['seq'] and newest['digest'] == s.gw.head()['digest']   # the fork WAS signed
    st = _status(s.gw, witness=s.w)
    assert (st['status'], st['reason']) == (AUDIT_FAILED, 'HISTORY_REWRITTEN')
    s.close()


def test_chain_broken(s):
    _three_actions(s)
    db = sqlite3.connect(s.db, isolation_level=None)
    db.execute("UPDATE audit SET body=replace(body, 'ALLOW', 'DENY!') WHERE seq=2")
    db.close()
    st = _status(s.gw, witness=s.w)
    assert st == audit_result(AUDIT_FAILED, 'CHAIN_BROKEN')
    assert st['records'] is None and st['witnessed'] is None and st['unwitnessed'] is None


# ----------------------------------------------------------------------------------------------------
# 'verified' says how much it covers
# ----------------------------------------------------------------------------------------------------
def test_verified_reports_the_records_without_a_receipt(tmp_path):
    """Only every 2nd head reaches the witness. After 3 actions the newest one has no receipt: still
    'verified' (everything the witness signed is intact), and the answer says how many records that leaves out."""
    s = System(tmp_path, nth=2)
    for _ in range(3):
        assert s.send(s.valid())['decision'] == 'ALLOW'
    st = _status(s.gw, witness=s.w)
    records, signed = s.gw.head()['seq'], s.far.witness.for_log('gateway').last()[0]
    assert 0 < signed < records
    assert st == audit_result(AUDIT_VERIFIED, 'VERIFIED', records, signed) and st['unwitnessed'] == records - signed
    s.close()


# ----------------------------------------------------------------------------------------------------
# Checkpoints, and nothing to compare with
# ----------------------------------------------------------------------------------------------------
def test_nothing_to_compare_with_is_unchecked_not_verified(s):
    assert s.send(s.valid())['decision'] == 'ALLOW'
    st = _status(s.gw)
    assert st == audit_result(AUDIT_UNCHECKED, 'NOTHING_TO_CHECK_AGAINST', s.gw.head()['seq'])
    assert s.gw.verify_audit() is False


def test_checkpoint_only(s):
    assert s.send(s.valid())['decision'] == 'ALLOW'
    checkpoint = s.gw.checkpoint()
    st = _status(s.gw, checkpoint=checkpoint, audit_keys=s.audit_keys)
    assert (st['status'], st['reason'], st['witnessed']) == (AUDIT_VERIFIED, 'VERIFIED', None)

    assert s.send(s.valid())['decision'] == 'ALLOW'                  # the log moved on; the old checkpoint is stale
    st = _status(s.gw, checkpoint=checkpoint, audit_keys=s.audit_keys)
    assert (st['status'], st['reason']) == (AUDIT_FAILED, 'CHECKPOINT_MISMATCH')
    st = _status(s.gw, checkpoint=s.gw.checkpoint(), audit_keys={})   # right checkpoint, no key to check it with
    assert (st['status'], st['reason']) == (AUDIT_FAILED, 'CHECKPOINT_MISMATCH')


def test_good_checkpoint_does_not_cover_for_an_empty_witness(s, tmp_path):
    assert s.send(s.valid())['decision'] == 'ALLOW'
    empty = Witness(tmp_path / 'other.db', Ed25519PrivateKey.generate(), 'x').for_log('gateway')
    st = _status(s.gw, checkpoint=s.gw.checkpoint(), audit_keys=s.audit_keys, witness=empty)
    assert st['status'] == AUDIT_NO_RECEIPT_YET
    empty.close()


# ----------------------------------------------------------------------------------------------------
# The witness cannot be reached: an error, exactly as before, never a soft status
# ----------------------------------------------------------------------------------------------------
def test_unreachable_witness_is_still_an_error(tmp_path):
    s = System(tmp_path, 'off_host')
    assert s.send(s.valid())['decision'] == 'ALLOW'
    assert _status(s.gw, witness=s.w)['status'] == AUDIT_VERIFIED
    s.far.wire.up = False
    for ask in (s.gw.audit_status, s.gw.verify_audit):
        with pytest.raises(WitnessError) as e:
            ask(witness=s.w)
        assert e.value.kind == 'unavailable'
    s.close()


# ----------------------------------------------------------------------------------------------------
# The laboratory gateway (hardened_gateway20) gives the same answers
# ----------------------------------------------------------------------------------------------------
@pytest.fixture(params=['local', 'off_host'])
def lab(request, tmp_path):
    far = Far(tmp_path / 'far')
    w = (far.remote if request.param == 'off_host' else far.witness).for_log('hardened')
    iss = hg.TicketIssuer()
    gw = hg.HardenedGateway(tmp_path / 'h.db', iss.public_key, max_units=10 ** 6, protected_reader=lambda *a: 's',
                            witness=w)
    act = lambda: gw.execute(dict(REQ), iss.issue(REQ, 'ALLOW'))
    yield gw, w, act, tmp_path / 'h.db'
    gw.close(); far.close()


def test_lab_gateway_no_receipt_yet_then_verified(lab):
    gw, w, act, _ = lab
    assert _status(gw) == audit_result(AUDIT_NO_RECEIPT_YET, 'NO_RECEIPT_YET', 0, 0)
    assert gw.verify_audit() is False
    act(); w.observe(gw.head())
    st = _status(gw)
    assert st == audit_result(AUDIT_VERIFIED, 'VERIFIED', gw.head()['seq'], gw.head()['seq'])
    act()                                                             # one more, not sent to the witness
    st = _status(gw)
    assert st['status'] == AUDIT_VERIFIED and st['unwitnessed'] == gw.head()['seq'] - st['witnessed'] > 0


@pytest.mark.parametrize('op,reason', [('modify', 'HISTORY_REWRITTEN'), ('truncate', 'RECORDS_MISSING')])
def test_lab_gateway_failures_are_named(lab, op, reason):
    gw, w, act, db = lab
    act(); act(); w.observe(gw.head())
    assert _status(gw)['status'] == AUDIT_VERIFIED
    rewrite_hardened(db, op, 1)
    st = _status(gw)
    assert (st['status'], st['reason']) == (AUDIT_FAILED, reason)


def test_lab_gateway_chain_broken(lab):
    gw, w, act, db = lab
    act(); act(); w.observe(gw.head())
    raw = sqlite3.connect(str(db), isolation_level=None)
    raw.execute("UPDATE audit SET status='TAMPERED' WHERE id=1")
    raw.close()
    assert _status(gw) == audit_result(AUDIT_FAILED, 'CHAIN_BROKEN')


def test_lab_gateway_without_a_witness_is_reported_unchecked(tmp_path):
    """Pinned legacy behaviour: with NO witness configured this laboratory gateway's verify_audit() has always
    returned True for an intact chain. That stays. audit_status() no longer lets it pass for 'verified'."""
    iss = hg.TicketIssuer()
    gw = hg.HardenedGateway(tmp_path / 'h.db', iss.public_key, max_units=10 ** 6, protected_reader=lambda *a: 's')
    gw.execute(dict(REQ), iss.issue(REQ, 'ALLOW'))
    st = gw.audit_status()
    assert st == audit_result(AUDIT_UNCHECKED, 'CHAIN_INTACT_NO_WITNESS', gw.head()['seq'])
    assert gw.verify_audit() is True
    raw = sqlite3.connect(str(tmp_path / 'h.db'), isolation_level=None)
    raw.execute("UPDATE audit SET status='TAMPERED' WHERE id=1")
    raw.close()
    assert gw.audit_status() == audit_result(AUDIT_FAILED, 'CHAIN_BROKEN') and gw.verify_audit() is False
    gw.close()
