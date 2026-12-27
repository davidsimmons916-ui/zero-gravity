"""Gap test, part 2 of 4: rewriting history (94 cases).

  C  an attacker with every file and every key on the host edits a log, makes the chain perfect again,
     keeps working, and gets the new head witnessed                                              84 cases
  D  planted, forged and shuffled receipts                                                        10 cases

Rule for C: if the edit touches anything the witness had already signed, verification must fail afterwards,
whatever else the attacker does. Edits to records the witness never saw are the stated limit of any witness;
those cases are marked as that limit and must stay exactly that (they fail the test if the limit ever moves).
"""
import json
import pytest
from gap_kit import (Far, REQ, core_gateway, read, rewrite_bodies, rewrite_hardened, hg, ZeroGravity,
                     EvidenceLedger, ExternalWitness, audit_export, ship, sign_document, canonical,
                     Ed25519PrivateKey, Witness, WitnessError, WriteOnceDir, ws)
from fortress import verify_document

KINDS = ('hardened', 'gateway', 'ledger')
LOGNAME = {'hardened': 'hardened', 'gateway': 'gateway', 'ledger': 'break_my_agent'}


class _EveryNth:
    """Lets only every nth head through to the witness, so some actions stay unwitnessed."""
    def __init__(self, witness, nth):
        self.witness, self.nth, self.calls = witness, nth, 0

    def observe(self, head):
        self.calls += 1
        if self.calls % self.nth:
            raise WitnessError('not sent this time', 'unavailable')
        return self.witness.observe(head)


class Scenario:
    def __init__(self, tmp, kind, where, nth=1):
        self.tmp, self.kind, self.nth, self.n = tmp, kind, nth, 0
        self.lk = Ed25519PrivateKey.generate()
        self.far = Far(tmp / 'far', ledger_keys={'break_my_agent': {'l1': self.lk.public_key()}} if kind == 'ledger' else None)
        core = self.far.remote if where == 'off_host' else self.far.witness
        self.w = core.for_log(LOGNAME[kind])
        if kind == 'hardened':
            self.iss = hg.TicketIssuer()
            self.log = hg.HardenedGateway(tmp / 'h.db', self.iss.public_key, max_units=10 ** 6,
                                          protected_reader=lambda *a: 's', witness=self.w)
        elif kind == 'gateway':
            self.log, self.tok = core_gateway(tmp)
            self.zg = ZeroGravity(self.log, witness=_EveryNth(self.w, nth))
        else:
            self.log = EvidenceLedger(tmp / 'e.db')
            self.bma = ExternalWitness(None, 'w', {'l1': self.lk.public_key()}, None, core=core)

    def act(self, times):
        for _ in range(times):
            self.n += 1
            if self.kind == 'hardened':
                self.log.execute(dict(REQ), self.iss.issue(REQ, 'ALLOW'))
                if self.n % self.nth == 0:
                    self.ship()
            elif self.kind == 'gateway':
                assert read(self.zg, self.tok, self.n)['decision'] == 'ALLOW'
            else:
                self.log.append('decision', 'allow', 'DENY', f's1:event {self.n}')
                if self.n % self.nth == 0:
                    self.ship()

    def ship(self):
        """Whoever holds the host's keys asks the witness to sign the current head. May be refused."""
        try:
            if self.kind == 'ledger':
                return ship(self.log, self.bma, self.lk, 'l1')
            return self.w.observe(self.log.head())
        except WitnessError:
            return None

    def witnessed(self):
        return self.far.witness.for_log(LOGNAME[self.kind]).last()[0]

    def records(self):
        return len(self.log.export()) if self.kind == 'ledger' else self.log.head()['seq']

    def attack(self, op, k):
        if self.kind == 'hardened':
            return rewrite_hardened(self.tmp / 'h.db', op, k)
        return rewrite_bodies(self.tmp / ('g.db' if self.kind == 'gateway' else 'e.db'),
                              'audit' if self.kind == 'gateway' else 'events', op, k)

    def verifies(self):
        if self.kind == 'hardened':
            return self.log.verify_audit()
        if self.kind == 'gateway':
            return self.log.verify_audit(witness=self.w)
        receipts = self.far.remote.receipts.list_records() if getattr(self.w, 'off_host', False) \
            else self.far.store.list_records()
        return audit_export(self.log.export(), receipts, self.far.keys)[0]

    def close(self):
        self.log.close(); self.far.close()


def _position(name, witnessed):
    return {'first': 1, 'middle': max(1, witnessed // 2), 'last_witnessed': witnessed}[name]


@pytest.mark.parametrize('where', ('in_process', 'off_host'))
@pytest.mark.parametrize('kind', KINDS)
@pytest.mark.parametrize('position', ('first', 'middle', 'last_witnessed'))
@pytest.mark.parametrize('op', ('modify', 'delete', 'insert', 'swap'))
def test_C_rewrite_witnessed_history_then_carry_on(tmp_path, op, position, kind, where):
    s = Scenario(tmp_path, kind, where)
    s.act(6)
    assert s.verifies() and s.witnessed() == s.records()
    s.attack(op, _position(position, s.witnessed()))
    s.act(2)                                   # keep working on top of the lie; new heads go to the witness
    s.ship()
    assert not s.verifies(), f'{op} at {position} of the {kind} log went unnoticed'
    s.close()


@pytest.mark.parametrize('where', ('in_process', 'off_host'))
@pytest.mark.parametrize('kind', KINDS)
@pytest.mark.parametrize('keep', ('nothing', 'half', 'all_but_one'))
def test_C_delete_the_newest_witnessed_records(tmp_path, keep, kind, where):
    s = Scenario(tmp_path, kind, where)
    s.act(6)
    w = s.witnessed()
    s.attack('truncate', {'nothing': 1, 'half': w // 2 + 1, 'all_but_one': w}[keep])
    s.ship()
    assert not s.verifies(), f'cutting the {kind} log back to {keep} went unnoticed'
    s.act(1); s.ship()                         # and it stays caught after the attacker adds a fresh record
    assert not s.verifies()
    s.close()


@pytest.mark.parametrize('where', ('in_process', 'off_host'))
@pytest.mark.parametrize('kind', KINDS)
def test_C_rewrite_between_two_witnessed_heads(tmp_path, kind, where):
    """Only every third action is witnessed. The edit lands on a record the witness never saw by itself,
    but that sits BEFORE a head it did sign."""
    s = Scenario(tmp_path, kind, where, nth=3)
    s.act(6)
    per_action = s.records() // 6
    s.attack('modify', 4 * per_action)         # inside actions 4..6, which head 6 covers
    s.act(3); s.ship()
    assert not s.verifies()
    s.close()


@pytest.mark.parametrize('where', ('in_process', 'off_host'))
@pytest.mark.parametrize('kind', KINDS)
@pytest.mark.xfail(strict=True, reason='STATED LIMIT: a witness protects only what it has received. '
                                       'Records written after the last witnessed head can still be rewritten.')
def test_C_rewrite_the_unwitnessed_tail(tmp_path, kind, where):
    s = Scenario(tmp_path, kind, where, nth=4)
    s.act(7)                                   # head 4 is witnessed; actions 5..7 are not
    assert s.records() > s.witnessed()
    s.attack('modify', s.witnessed() + 1)
    assert not s.verifies()                    # this is the part that does NOT hold, by design
    s.close()


# =====================================================================================================
# D. Receipts. Rule: only receipts the pinned witness signed count, each for exactly one log and one head,
#    and a store that has been interfered with is refused, not quietly believed.
# =====================================================================================================
@pytest.fixture
def audit(tmp_path):
    lk = Ed25519PrivateKey.generate()
    far = Far(tmp_path / 'far', ledger_keys={'break_my_agent': {'l1': lk.public_key()}})
    led = EvidenceLedger(tmp_path / 'e.db')
    bma = ExternalWitness(None, 'w', {'l1': lk.public_key()}, None, core=far.remote)
    for i in range(4):
        led.append('decision', 'allow', 'DENY', f's1:event {i}'); ship(led, bma, lk, 'l1')
    far.remote.for_log('hardened').observe({'seq': 2, 'digest': 'a' * 64})
    yield far, led, lk
    led.close(); far.close()


def test_D_honest_receipts_verify_in_any_order(audit):
    far, led, _ = audit
    receipts = far.remote.receipts.list_records()
    assert audit_export(led.export(), receipts, far.keys)[0]
    assert audit_export(led.export(), list(reversed(receipts)), far.keys)[0]
    assert audit_export(led.export(), receipts + receipts, far.keys)[0]     # duplicates change nothing


def test_D_receipt_signed_by_someone_else_is_refused(audit):
    far, led, _ = audit
    fake = sign_document({'kind': 'zg-witness-v1', 'log': 'break_my_agent', 'seq': 4, 'digest': led.export()[-1]['digest'],
                          'witnessed_at': 1}, Ed25519PrivateKey.generate(), 'w')
    ok, why = audit_export(led.export(), far.remote.receipts.list_records() + [fake], far.keys)
    assert not ok and 'forged' in why


def test_D_receipt_from_another_log_cannot_stand_in(audit):
    far, led, _ = audit
    other = [r for r in far.remote.receipts.list_records() if r['payload']['log'] == 'hardened']
    assert other and audit_export(led.export(), other, far.keys)[1].startswith('verified; 0 of')   # covers nothing


def test_D_a_signed_answer_is_not_a_receipt(audit):
    """The witness key also signs answers. One of those must never pass as a receipt."""
    far, led, _ = audit
    far.remote.for_log('break_my_agent').latest()
    answer = json.loads(far.wire.sent[-1][1])
    assert verify_document(answer, far.keys)
    assert not audit_export(led.export(), [answer], far.keys)[0]


def test_D_edited_receipt_is_refused(audit):
    far, led, _ = audit
    receipts = far.remote.receipts.list_records()
    receipts[-1] = json.loads(json.dumps(receipts[-1])); receipts[-1]['payload']['seq'] -= 1
    assert not audit_export(led.export(), receipts, far.keys)[0]


def test_D_two_receipts_for_one_head_cannot_both_pass(audit):
    """Even a witness that signed two different histories cannot make both verify."""
    far, led, _ = audit
    twin = sign_document({'kind': 'zg-witness-v1', 'log': 'break_my_agent', 'seq': 2, 'digest': 'd' * 64,
                          'witnessed_at': 1}, far.witness_key, 'w')
    assert not audit_export(led.export(), far.remote.receipts.list_records() + [twin], far.keys)[0]


def test_D_forged_receipt_planted_in_the_store_stops_a_rebuild(audit, tmp_path):
    far, _, _ = audit
    fake = sign_document({'kind': 'zg-witness-v1', 'log': 'hardened', 'seq': 9, 'digest': 'f' * 64, 'witnessed_at': 1},
                         Ed25519PrivateKey.generate(), 'w')
    far.store.put_once('hardened-000000000009.json', canonical(fake))
    with pytest.raises(WitnessError):
        Witness(tmp_path / 'rebuilt.db', far.witness_key, 'w', receipts=far.store)


def test_D_signed_answer_planted_in_the_store_stops_a_rebuild(audit, tmp_path):
    far, _, _ = audit
    far.remote.for_log('hardened').latest()
    far.store.put_once('hardened-000000000009.json', far.wire.sent[-1][1])   # genuinely signed, but not a receipt
    with pytest.raises(WitnessError):
        Witness(tmp_path / 'rebuilt.db', far.witness_key, 'w', receipts=far.store)


def test_D_rebuild_from_receipts_keeps_every_refusal(audit, tmp_path):
    far, _, _ = audit
    again = Witness(tmp_path / 'rebuilt.db', far.witness_key, 'w', receipts=far.store)
    assert again.heads() == far.witness.heads()
    for head, kind in (({'seq': 1, 'digest': 'b' * 64}, 'rollback'), ({'seq': 2, 'digest': 'b' * 64}, 'fork')):
        with pytest.raises(WitnessError) as e:
            again.for_log('hardened').observe(head)
        assert e.value.kind == kind
    again.close()


def test_D_host_cannot_write_or_overwrite_receipts(audit):
    far, _, _ = audit
    with pytest.raises(PermissionError):
        far.remote.receipts.put_once('break_my_agent-000000000001.json', b'{}')
    with pytest.raises(FileExistsError):                                    # even on the witness side: write-once
        far.store.put_once('break_my_agent-000000000001.json', b'{}')
