"""Gap test, part 1 of 4: the wire between host and witness (232 cases).

  A  malformed and hostile REQUESTS reaching the witness              88 cases
  B  swapped, replayed and edited ANSWERS reaching the host           96 cases
  G  who may do what: every client x operation x log                  48 cases

One rule per family, stated in the test. A case that fails is a gap.
"""
import copy, hashlib, json
import pytest
from gap_kit import Far, signed_request, canonical, sign_document, Ed25519PrivateKey, WitnessError, ws
from fortress import verify_document
from evidence import EvidenceLedger

LOG = 'hardened'          # a bare-head log
PROOF = 'break_my_agent'  # a proof-only log


@pytest.fixture
def far(tmp_path):
    lk = Ed25519PrivateKey.generate()
    f = Far(tmp_path / 'far', ledger_keys={PROOF: {'l1': lk.public_key()}})
    f.ledger_key = lk
    f.ledger = EvidenceLedger(tmp_path / 'e.db')
    for i in range(3):
        f.ledger.append('decision', 'allow', 'DENY', f's1:event {i}')
    f.remote.for_log(LOG).observe({'seq': 1, 'digest': 'a' * 64})          # some history to protect
    yield f
    f.ledger.close(); f.close()


def _base(far, op):
    """A request that is valid right now: (log, args)."""
    if op == 'observe':
        return LOG, {'head': {'seq': 2, 'digest': 'b' * 64}}
    if op == 'extend':
        return PROOF, {'checkpoint': far.ledger.checkpoint(far.ledger_key, 'l1'), 'events': far.ledger.export()}
    if op == 'status':
        return LOG, {}
    return LOG, {'after': -1, 'limit': 10}


# =====================================================================================================
# A. Hostile requests. Rule: the witness never raises, never signs an answer for a request it could not
#    authenticate, never says ok to a malformed request, and its signed history does not change.
# =====================================================================================================
def _deep(n):
    x = []
    for _ in range(n):
        x = [x]
    return x


PAYLOAD_MUTATIONS = {
    'no_version':        lambda p: p.pop('v'),
    'version_2':         lambda p: p.update(v=2),
    'version_string':    lambda p: p.update(v='1'),
    'version_true':      lambda p: p.update(v=True),
    'op_unknown':        lambda p: p.update(op='sign_anything'),
    'op_none':           lambda p: p.update(op=None),
    'op_list':           lambda p: p.update(op=[p['op']]),
    'log_number':        lambda p: p.update(log=123),
    'log_bad_name':      lambda p: p.update(log='../../etc/passwd'),
    'log_too_long':      lambda p: p.update(log='a' * 33),
    'log_upper':         lambda p: p.update(log='HARDENED'),
    'nonce_missing':     lambda p: p.pop('nonce'),
    'nonce_upper':       lambda p: p.update(nonce='A' * 32),
    'nonce_short':       lambda p: p.update(nonce='a' * 31),
    'nonce_not_hex':     lambda p: p.update(nonce='z' * 32),
    'nonce_number':      lambda p: p.update(nonce=12345),
    'args_none':         lambda p: p.update(args=None),
    'args_list':         lambda p: p.update(args=[]),
    'args_extra_key':    lambda p: p['args'].update(also='this'),
    'payload_extra_key': lambda p: p.update(admin=True),
}
OPS = ('observe', 'extend', 'status', 'receipts')


@pytest.mark.parametrize('op', OPS)
@pytest.mark.parametrize('mutation', sorted(PAYLOAD_MUTATIONS))
def test_A_malformed_but_correctly_signed_request(far, op, mutation):
    log, args = _base(far, op)
    payload = {'v': 1, 'op': op, 'log': log, 'nonce': 'c' * 32, 'args': copy.deepcopy(args)}
    PAYLOAD_MUTATIONS[mutation](payload)
    before = far.snapshot()
    raw = signed_request(far, None, None, None, payload=payload)
    status, body = far.service.handle_bytes(raw)                            # must not raise
    reply = json.loads(body)
    if 'signature' in reply:                                                # a signed answer: must be a refusal
        assert verify_document(reply, far.keys) and reply['payload']['req'] == hashlib.sha256(raw).hexdigest()
        assert reply['payload']['ok'] is False, f'witness said ok to {mutation}'
    else:
        assert status in (400, 403) and set(reply) == {'error'}
    assert far.snapshot() == before, 'signed history changed'


ENVELOPE_MUTATIONS = ('signature_flipped', 'signature_cut', 'signed_by_stranger', 'key_id_unknown', 'key_id_empty',
                      'key_id_number', 'extra_envelope_key', 'payload_as_string', 'bundle_is_list', 'payload_swapped',
                      'trailing_bytes')


@pytest.mark.parametrize('op', ('observe', 'extend'))
@pytest.mark.parametrize('mutation', ENVELOPE_MUTATIONS)
def test_A_request_that_cannot_be_authenticated(far, op, mutation):
    log, args = _base(far, op)
    good = json.loads(signed_request(far, op, log, args))
    doc = copy.deepcopy(good)
    if mutation == 'signature_flipped':
        doc['signature'] = ('A' if doc['signature'][0] != 'A' else 'B') + doc['signature'][1:]
    elif mutation == 'signature_cut':
        doc['signature'] = doc['signature'][:-4]
    elif mutation == 'signed_by_stranger':
        doc = sign_document(doc['payload'], Ed25519PrivateKey.generate(), 'host-1')
    elif mutation == 'key_id_unknown':
        doc['key_id'] = 'host-2'
    elif mutation == 'key_id_empty':
        doc['key_id'] = ''
    elif mutation == 'key_id_number':
        doc['key_id'] = 1
    elif mutation == 'extra_envelope_key':
        doc['role'] = 'admin'
    elif mutation == 'payload_as_string':
        doc['payload'] = json.dumps(doc['payload'])
    elif mutation == 'bundle_is_list':
        doc = [doc]
    elif mutation == 'payload_swapped':                                     # genuine signature, different payload
        doc['payload'] = dict(doc['payload'], args={'head': {'seq': 99, 'digest': 'f' * 64}})
    raw = canonical(doc) + (b'{"x":1}' if mutation == 'trailing_bytes' else b'')
    before = far.snapshot()
    status, body = far.service.handle_bytes(raw)
    reply = json.loads(body)
    assert status in (400, 401) and 'signature' not in reply, 'the witness signed for a caller it could not verify'
    assert far.snapshot() == before


HOSTILE_VALUES = {
    'seq_huge':     lambda a: a['head'].update(seq=10 ** 400),
    'seq_negative': lambda a: a['head'].update(seq=-1),
    'seq_float':    lambda a: a['head'].update(seq=2.0),
    'seq_true':     lambda a: a['head'].update(seq=True),
    'seq_string':   lambda a: a['head'].update(seq='2'),
    'digest_number': lambda a: a['head'].update(digest=7),
    'digest_long':  lambda a: a['head'].update(digest='f' * 5000),
    'head_extra':   lambda a: a['head'].update(note='x'),
    'head_list':    lambda a: a.update(head=[2, 'b' * 64]),
    'deep_nesting': lambda a: a.update(head=_deep(300)),
}


@pytest.mark.parametrize('value', sorted(HOSTILE_VALUES))
def test_A_hostile_values_in_a_head(far, value):
    args = {'head': {'seq': 2, 'digest': 'b' * 64}}
    HOSTILE_VALUES[value](args)
    before = far.snapshot()
    try:
        raw = signed_request(far, 'observe', LOG, args)
    except (ValueError, RecursionError):
        pytest.skip('cannot even be serialized by an honest client')
    status, body = far.service.handle_bytes(raw)
    reply = json.loads(body)
    assert 'signature' not in reply or reply['payload']['ok'] is False
    assert far.snapshot() == before


@pytest.mark.parametrize('raw', [b'', b'null', b'0', b'"x"', b'{}', b'{"key_id":"host-1"}', b'\xff\xfe\x00',
                                 b'{"key_id":"host-1","payload":{},"signature":"AAAA"}', b'[' * 5000, b'NaN',
                                 b'{"key_id":"host-1","payload":NaN,"signature":"x"}', b'\xef\xbb\xbf{}',
                                 b'{"a":' + b'9' * 5000 + b'}', b' ' * 100, b'{"key_id":"host-1","key_id":"x"}',
                                 b'true'], ids=lambda r: repr(r[:18]))
def test_A_bytes_that_are_not_a_request(far, raw):
    before = far.snapshot()
    status, body = far.service.handle_bytes(raw)
    assert status in (400, 401) and 'signature' not in json.loads(body)
    assert far.snapshot() == before


# =====================================================================================================
# B. Hostile answers. Rule: whatever comes back on the wire, the host either gets exactly what the real
#    witness would have told it, or a WitnessError. Never anything else.
# =====================================================================================================
def _call(far, op):
    log, args = _base(far, op)
    w = far.remote.for_log(log)
    if op == 'observe':
        return w.observe(args['head'])
    if op == 'extend':
        return w.observe_extension(args['checkpoint'], args['events'], {'l1': far.ledger_key.public_key()})
    if op == 'status':
        return w.latest()
    return w.receipts_for_log()


def _mut(fn):
    def tamper(raw, body, ctx):
        doc = json.loads(body)
        fn(doc, ctx)
        return canonical(doc)
    return tamper


def _result(doc):
    return doc['payload'].setdefault('result', {})


ANSWER_MUTATIONS = {
    'ok_flipped':           _mut(lambda d, c: d['payload'].update(ok=not d['payload']['ok'])),
    'ok_string':            _mut(lambda d, c: d['payload'].update(ok='true')),
    'result_emptied':       _mut(lambda d, c: d['payload'].update(result={})),
    'result_none':          _mut(lambda d, c: d['payload'].update(result=None)),
    'result_list':          _mut(lambda d, c: d['payload'].update(result=[1, 2])),
    'says_nothing_new':     _mut(lambda d, c: d['payload'].update(result={'receipt': None})),
    'says_no_history':      _mut(lambda d, c: d['payload'].update(result={'logs': {LOG: {'seq': 0, 'digest': 'GENESIS', 'any': False}},
                                                                          'receipts': [], 'more': False, 'receipt': None})),
    'error_injected':       _mut(lambda d, c: d['payload'].update(ok=False, error={'kind': 'rollback', 'detail': 'x'})),
    'req_zeroed':           _mut(lambda d, c: d['payload'].update(req='0' * 64)),
    'req_removed':          _mut(lambda d, c: d['payload'].pop('req')),
    'kind_changed':         _mut(lambda d, c: d['payload'].update(kind='zg-witness-v1')),
    'key_id_changed':       _mut(lambda d, c: d.update(key_id='w2')),
    'signature_flipped':    _mut(lambda d, c: d.update(signature=('A' if d['signature'][0] != 'A' else 'B') + d['signature'][1:])),
    'signature_removed':    _mut(lambda d, c: d.pop('signature')),
    'signature_empty':      _mut(lambda d, c: d.update(signature='')),
    'extra_envelope_key':   _mut(lambda d, c: d.update(note='hi')),
    'replay_earlier_answer': lambda raw, body, ctx: ctx['earlier_same_op'],
    'answer_to_other_op':   lambda raw, body, ctx: ctx['other_op'],
    'cut_short':            lambda raw, body, ctx: body[:len(body) // 2],
    'garbage_appended':     lambda raw, body, ctx: body + b'}{',
    'empty':                lambda raw, body, ctx: b'',
    'unsigned_error':       lambda raw, body, ctx: b'{"error":"busy"}',
    'json_null':            lambda raw, body, ctx: b'null',
    'respaced_same_answer': lambda raw, body, ctx: json.dumps(json.loads(body), indent=3).encode(),   # harmless
}


@pytest.mark.parametrize('op', OPS)
@pytest.mark.parametrize('mutation', sorted(ANSWER_MUTATIONS))
def test_B_hostile_answer(far, op, mutation):
    ctx = {}
    _call(far, 'status'); ctx['other_op'] = far.wire.sent[-1][1]
    if op == 'status':
        _call(far, 'receipts'); ctx['other_op'] = far.wire.sent[-1][1]
    if op in ('status', 'receipts'):                                        # read twice: a genuine earlier answer
        _call(far, op); ctx['earlier_same_op'] = far.wire.sent[-1][1]
        far.remote.for_log(LOG).observe({'seq': 5, 'digest': 'e' * 64})     # ...which is now out of date
    else:
        ctx['earlier_same_op'] = ctx['other_op']
    far2_truth = None
    seen = {}

    def tamper(raw, body):
        seen['genuine'] = body
        return ANSWER_MUTATIONS[mutation](raw, body, ctx)
    far.wire.tamper = tamper
    try:
        got = _call(far, op)
    except WitnessError:
        got = WitnessError
    far.wire.tamper = None
    genuine = json.loads(seen['genuine'])['payload']
    if got is WitnessError:
        if mutation == 'respaced_same_answer':
            assert genuine['ok'] is False, 'a harmless re-spacing of a genuine answer was refused'
        return
    assert genuine['ok'] is True, 'the host accepted an answer the witness never gave'
    truth = genuine['result']
    if op in ('observe', 'extend'):
        assert got == truth['receipt']
    elif op == 'status':
        st = truth['logs'][LOG]
        assert got == ({'seq': st['seq'], 'digest': st['digest']} if st['any'] else None)
    else:
        assert got == truth['receipts']


# =====================================================================================================
# G. Who may do what. Rule: an operation succeeds only for a known key, with the right role, on a log the
#    witness keeps, in the mode that log allows. Everything else changes nothing.
# =====================================================================================================
CLIENTS = ('full', 'submit_only', 'read_only', 'unknown_id', 'wrong_key', 'removed')
NEED = {'observe': 'submit', 'extend': 'submit', 'status': 'read', 'receipts': 'read'}


@pytest.mark.parametrize('log_kept', (True, False), ids=('log_kept', 'log_not_kept'))
@pytest.mark.parametrize('op', OPS)
@pytest.mark.parametrize('client', CLIENTS)
def test_G_authorization_matrix(tmp_path, client, op, log_kept):
    lk = Ed25519PrivateKey.generate()
    far = Far(tmp_path / 'far', ledger_keys={PROOF: {'l1': lk.public_key()}}, logs={LOG, PROOF})
    led = EvidenceLedger(tmp_path / 'e.db'); led.append('c', 'e', 'o', 'x')
    keys = {n: Ed25519PrivateKey.generate() for n in CLIENTS}
    far.service.clients.update({'full': (keys['full'].public_key(), frozenset({'submit', 'read'})),
                                'submit_only': (keys['submit_only'].public_key(), frozenset({'submit'})),
                                'read_only': (keys['read_only'].public_key(), frozenset({'read'})),
                                'wrong_key': (Ed25519PrivateKey.generate().public_key(), frozenset({'submit', 'read'}))})
    roles = {'full': {'submit', 'read'}, 'submit_only': {'submit'}, 'read_only': {'read'}}.get(client, set())
    if op == 'extend':
        log, args = PROOF, {'checkpoint': led.checkpoint(lk, 'l1'), 'events': led.export()}
    else:
        log, args = LOG, {'observe': {'head': {'seq': 1, 'digest': 'a' * 64}}, 'status': {},
                          'receipts': {'after': -1, 'limit': 5}}[op]
    if not log_kept:
        log = 'gateway'                                                     # valid name, not kept by this witness
    before = far.snapshot()
    raw = signed_request(far, op, log, args, key=keys[client], key_id=client)
    status, body = far.service.handle_bytes(raw)
    reply = json.loads(body)
    allowed = NEED[op] in roles and log_kept
    if not roles:
        assert status == 401 and 'signature' not in reply                   # strangers get no signature at all
    elif NEED[op] not in roles:
        assert status == 403 and 'signature' not in reply
    else:
        assert verify_document(reply, far.keys) and reply['payload']['ok'] is allowed
    changed = far.snapshot() != before
    assert changed == (allowed and op in ('observe', 'extend')), 'history changed without the right to change it'
    led.close(); far.close()
