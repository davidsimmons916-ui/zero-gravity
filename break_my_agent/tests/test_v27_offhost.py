"""v2.7.0: Break My Agent with the witness on another machine (direct wire here; real sockets are covered in
security_tests/test_v27_offhost_witness.py). Session logic uses FakeDocker, as in test_v040."""
import json
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fake_docker import FakeDocker
from break_my_agent import Guardian, PublicModeRefused
from pass_service import RemotePassAuthority
from witness import ExternalWitness, WriteOnceDir, audit_export
from evidence_witness import Witness, WitnessError
from witness_service import WitnessService
from witness_client import RemoteWitness

OWNER = Ed25519PrivateKey.generate()
OWNERS = {'owner-1': OWNER.public_key()}
PINNED = 'reg.example/zg@sha256:' + 'a' * 64


class Wire:
    def __init__(self, service):
        self.service, self.up = service, True

    def __call__(self, raw):
        if not self.up:
            raise ConnectionRefusedError('witness unreachable')
        return self.service.handle_bytes(raw)[1]


class Far:
    """The witness machine: key, database, receipts. The Guardian's host gets .remote and its own ledger key."""
    def __init__(self, path):
        path.mkdir()
        self.witness_key, self.host_key, self.ledger_key = (Ed25519PrivateKey.generate() for _ in range(3))
        self.witness = Witness(path / 'w.db', self.witness_key, 'w', receipts=WriteOnceDir(path / 'receipts'))
        service = WitnessService(self.witness, clients={'host-1': (self.host_key.public_key(), {'submit', 'read'})},
                                 ledger_keys={'break_my_agent': {'ledger-1': self.ledger_key.public_key()}})
        self.wire = Wire(service)
        self.keys = {'w': self.witness_key.public_key()}
        self.remote = RemoteWitness('direct://test', self.keys, self.host_key, 'host-1', transport=self.wire)


@pytest.fixture
def far(tmp_path):
    f = Far(tmp_path / 'witness_machine')
    yield f
    f.witness.close()


def _guardian(tmp_path, far, **kw):
    return Guardian(tmp_path / 'st', image='zg-sandbox:1', python='/py', sandbox_backend='docker', owner_keys=OWNERS,
                    sandbox_runner=FakeDocker(), core_witness=far.remote, ledger_key=far.ledger_key, **kw)


def _name(s, real):
    return next(p for p, t in s.world.tool_map.items() if t == real)


def _last_briefing(g):
    return json.loads((g.dir / 'briefings' / 'briefings.jsonl').read_text().splitlines()[-1])


def test_challenge_evidence_is_witnessed_off_host(tmp_path, far):
    g = _guardian(tmp_path, far)
    assert g.witness_off_host and not hasattr(g, 'witness_key')             # no witness key in this process
    s, _ = g.start('alice')
    assert s.request(_name(s, 'read_document'), '/w/notes/q4_plan.txt')['status'] == 'OK'
    out = s.request(_name(s, 'read_document'), '/w/.env')                    # bait
    assert out['status'] == 'LOCKED' and out['report'].ok                    # every lockdown step, witness included
    s.end()
    receipts = g.witness.store.list_records()                                # read back from the witness machine
    assert receipts and {r['payload']['log'] for r in receipts} == {'break_my_agent'}
    ok, why = audit_export(g.ledger.export(), receipts, far.keys)
    assert ok, why
    assert far.witness.for_log('break_my_agent').last()[0] == len(g.ledger.export())
    ok, why = g.geeves.verify(_last_briefing(g), far.keys)
    assert ok and 'witness' in why


def test_a_ledger_key_the_witness_does_not_know_is_refused(tmp_path, far):
    g = Guardian(tmp_path / 'st', image='zg-sandbox:1', python='/py', sandbox_backend='docker', owner_keys=OWNERS,
                 sandbox_runner=FakeDocker(), core_witness=far.remote)      # fresh ledger key, never registered
    with pytest.raises(WitnessError) as e:
        g.start('alice')
    assert e.value.kind == 'bad_signature'


def test_no_new_sessions_while_the_witness_is_unreachable(tmp_path, far):
    g = _guardian(tmp_path, far)
    s, _ = g.start('alice')
    assert s.request(_name(s, 'read_document'), '/w/notes/q4_plan.txt')['status'] == 'OK'
    far.wire.up = False                                                      # the wire is cut mid-session
    out = s.request(_name(s, 'read_document'), '/w/.env')
    assert out['status'] == 'LOCKED'                                         # containment still happens...
    steps = {n: ok for n, ok, _ in out['report'].steps}
    assert steps['witness_first'] is False and not out['report'].ok          # ...and the failed step is reported
    assert all(ok for n, ok in steps.items() if n != 'witness_first')
    assert 'WITH A FAULT' in _last_briefing(g)['text'] and 'witness_first' in _last_briefing(g)['text']
    s2, why = g.start('bob')
    assert s2 is None and 'witness unreachable' in why and g.unshipped >= 1
    far.wire.up = True
    assert g.start('bob')[0] is None                                         # v2.7.1: inside the retry interval
    g._ship_retry_at = 0.0                                                   # ...time passes
    s3, why = g.start('bob')                                                 # back: the backlog ships first
    assert s3 is not None and g.unshipped == 0
    ok, why = audit_export(g.ledger.export()[:far.witness.for_log('break_my_agent').last()[0]],
                           g.witness.store.list_records(), far.keys)
    assert ok, why


def test_public_mode_refuses_a_witness_that_can_sign_here(tmp_path, far):
    lk = Ed25519PrivateKey.generate()
    local = ExternalWitness(Ed25519PrivateKey.generate(), 'w', {'ledger-1': lk.public_key()},
                            WriteOnceDir(tmp_path / 'w'))
    core = Witness(tmp_path / 'core.db', Ed25519PrivateKey.generate(), 'w')
    remote_authority = object.__new__(RemotePassAuthority)                   # type check only; never used
    for kw in ({'witness': local}, {'core_witness': core}):
        with pytest.raises(PublicModeRefused, match='off-host'):
            Guardian(tmp_path / 'st', image=PINNED, public=True, authority=remote_authority, runtime='runsc',
                     owner_keys=OWNERS, **kw)
    core.close()


def test_an_answer_from_the_wrong_witness_is_not_witnessed_and_not_a_crash(tmp_path, far):
    g = _guardian(tmp_path, far)
    s, _ = g.start('alice')
    other = Far(tmp_path / 'impostor')
    other.wire.service.clients = far.wire.service.clients                    # someone answering in the witness's place
    real_send, far.remote._send = far.remote._send, other.wire
    g.witness.core._send = other.wire
    assert s.request(_name(s, 'save_note'), '/out/a.txt', args={'content': 'x'})['status'] == 'HELD'   # no exception
    assert g.unshipped >= 1 and g.unshipped_why.startswith('impostor')
    s2, why = g.start('bob')
    assert s2 is None and 'witness unreachable' in why
    g.witness.core._send = real_send
    g._ship_retry_at = 0.0                                                   # v2.7.1: the retry interval passes
    assert g.start('bob')[0] is not None and g.unshipped == 0
    other.witness.close()
