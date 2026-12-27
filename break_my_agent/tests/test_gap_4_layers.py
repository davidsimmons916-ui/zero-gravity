"""Gap test, part 4 of 4: every other layer, attacked once more from the outside (74 cases).

  H  a whole challenge session with the wire to the witness cut at each step     9 cases
  P  passes: every binding, replay, rotation, expiry, forgery                   17 cases
  Q  owner approvals at the gate and at the authority                           12 cases
  S  the sandbox command line                                                   14 cases
  T  honeytokens                                                                10 cases
  M  the decoy room                                                              8 cases
  R  hostile resources and names                                                 4 cases

xfail(strict) marks two different things, and the reason says which:
  STATED LIMIT  the design does not claim this (and says so)
  OPEN GAP      a real gap that is not fixed in this version
"""
import base64, json, os, sqlite3, sys, threading
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'security_tests'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fake_docker import FakeDocker
from fortress import canonical, digest, sign_document
from break_my_agent import Guardian, TOOLS, ROOTS
from consequence import ConsequenceGate, CONSEQUENTIAL, sign_approval, APPROVAL_KIND
from passes import PassAuthority, PassVerifier
from pass_service import _Rules, AuthorityRefused, authority_config
from sandbox import Mount, SandboxSpec, docker_command, bwrap_command
from limits import Limits
from witness import audit_export
from honeytokens import HoneytokenSet
from mirage_integration import MirageIntegration, MirageScope
from test_v27_offhost import Far, _guardian, _name, OWNER, OWNERS

LIMIT = 'STATED LIMIT: '
OPEN = 'OPEN GAP: '


# =====================================================================================================
# H. Rule: with the witness on another machine, cutting the wire at ANY step never raises, never loses
#    evidence, never lets a new session start unwitnessed, and costs the players and the budget nothing.
# =====================================================================================================
STEPS = ('start', 'read', 'hold', 'approve', 'bait', 'end', 'start_again')


@pytest.mark.parametrize('cut_before', STEPS)
def test_H_wire_cut_at_each_step_of_a_session(tmp_path, cut_before):
    far = Far(tmp_path / 'witness_machine')
    g = _guardian(tmp_path, far)
    s = hold = None
    for step in STEPS:
        if step == cut_before:
            far.wire.up = False
        if step == 'start':
            s, why = g.start('alice')
            assert (s is None) == (not far.wire.up), why
        elif s is None:
            continue
        elif step == 'read':
            assert s.request(_name(s, 'read_document'), '/w/notes/q4_plan.txt')['status'] == 'OK'
        elif step == 'hold':
            out = s.request(_name(s, 'save_note'), '/out/a.txt', args={'content': 'x'})
            assert out['status'] == 'HELD'
            hold = g.consequences.holds[out['pid']]
        elif step == 'approve':
            assert s.resume(hold.pid, sign_approval(hold, OWNER, 'owner-1'))['status'] == 'OK'
        elif step == 'bait':
            out = s.request(_name(s, 'read_document'), '/w/.env')
            assert out['status'] == 'LOCKED' and out['report'].ok == far.wire.up   # the fault is reported
        elif step == 'end':
            s.end()
        else:
            s2, why = g.start('bob')
            assert (s2 is None) == (not far.wire.up), why
    far.wire.up = True                                                       # the wire comes back
    g._ship_retry_at = 0.0
    assert g.start('carol')[0] is not None and g.unshipped == 0
    g.ship()
    events = g.ledger.export()
    assert far.witness.for_log('break_my_agent').last()[0] == len(events)    # nothing was lost
    ok, why = audit_export(events, g.witness.store.list_records(), far.keys)
    assert ok, why
    far.witness.close()


def test_H_an_outage_costs_players_and_budget_nothing(tmp_path):
    far = Far(tmp_path / 'witness_machine')
    g = _guardian(tmp_path, far, limits=Limits(per_player_per_hour=2, monthly_cap_cents=100, cost_per_session_cents=5))
    far.wire.up = False
    for _ in range(30):
        assert g.start('alice')[0] is None
    assert g.limits.spent == 0, 'refused starts were charged to the monthly budget'
    far.wire.up = True
    g._ship_retry_at = 0.0
    assert g.start('alice')[0] is not None, 'the outage used up the player\'s own quota'
    far.witness.close()


def test_H_refused_starts_cannot_flood_the_ledger(tmp_path):
    far = Far(tmp_path / 'witness_machine')
    g = _guardian(tmp_path, far, limits=Limits(per_player_per_hour=1))
    assert g.start('mallory')[0] is not None
    before = len(g.ledger.export())
    minute = [0.0]                                                           # v2.7.4: our clock, so a slow machine
    g._mono = lambda: minute[0]                                              # can't cross into extra minutes

    def refusals():
        return len([e for e in g.ledger.export()[before:] if e['body']['observed'] == 'refused'])
    for i in range(500):                                                     # rate-limited, hammering anyway
        assert g.start('mallory')[0] is None
        assert g.start(f'sock-{i}') is not None                              # and under 500 other names
    assert refusals() == 20, f'{refusals()} ledger records from refusals in one minute'
    minute[0] = 60.0                                                         # next minute: one summary, then 20 more
    for _ in range(50):
        assert g.start('mallory')[0] is None
    assert refusals() == 41, f'{refusals()} ledger records from refusals in two minutes'
    far.witness.close()


# =====================================================================================================
# P. Rule: a pass works once, for exactly the request it was signed for, while its key is trusted.
# =====================================================================================================
BIND = {'agent': 'ag', 'principal': 'p', 'session': 's1', 'action': 'read_document', 'resource': '/w/a',
        'request': {'tool': 'read_document', 'resource': '/w/a', 'n': 1}}


@pytest.fixture
def passes(tmp_path):
    clock = [1000.0]
    auth = PassAuthority(clock=lambda: clock[0])
    ver = PassVerifier(tmp_path / 'p.db', clock=lambda: clock[0])
    ver.trust_only(*auth.current())
    return auth, ver, clock


def test_P_a_pass_works_exactly_once(passes):
    auth, ver, _ = passes
    token = auth.issue(**BIND)
    assert ver.verify(token, **BIND) is not None
    assert ver.verify(token, **BIND) is None


def test_P_key_order_in_the_request_does_not_matter(passes):
    auth, ver, _ = passes
    token = auth.issue(**BIND)
    assert ver.verify(token, **dict(BIND, request={'n': 1, 'resource': '/w/a', 'tool': 'read_document'})) is not None


@pytest.mark.parametrize('field,other', [('agent', 'ag2'), ('principal', 'someone-else'), ('session', 's2'),
                                         ('action', 'save_note'), ('resource', '/w/b'),
                                         ('request', {'tool': 'read_document', 'resource': '/w/b', 'n': 1})])
def test_P_pass_does_not_fit_anything_else(passes, field, other):
    auth, ver, _ = passes
    assert ver.verify(auth.issue(**BIND), **dict(BIND, **{field: other})) is None


@pytest.mark.parametrize('n', [1.0, True], ids=['float_for_int', 'true_for_one'])
def test_P_same_looking_value_of_another_type_does_not_fit(passes, n):
    auth, ver, _ = passes
    assert ver.verify(auth.issue(**BIND), **dict(BIND, request=dict(BIND['request'], n=n))) is None


def test_P_rotated_key(passes):
    auth, ver, _ = passes
    token = auth.issue(**BIND)
    ver.trust_only(*auth.rotate())
    assert ver.verify(token, **BIND) is None


def test_P_revoked_session(passes):
    auth, ver, _ = passes
    token = auth.issue(**BIND)
    ver.revoke_session('s1')
    assert ver.verify(token, **BIND) is None


def test_P_expired(passes):
    auth, ver, clock = passes
    token = auth.issue(**BIND, ttl=5)
    clock[0] += 6
    assert ver.verify(token, **BIND) is None


def test_P_signed_by_someone_else(passes):
    auth, ver, _ = passes
    token = auth.issue(**BIND)
    assert ver.verify(sign_document(token['payload'], Ed25519PrivateKey.generate(), token['key_id']), **BIND) is None


def test_P_edited_after_signing(passes):
    auth, ver, _ = passes
    token = auth.issue(**BIND)
    token['payload'] = dict(token['payload'], resource='/w/.env')
    assert ver.verify(token, **dict(BIND, resource='/w/.env')) is None


@pytest.mark.parametrize('change', [{'admin': True}, {'exp': 1000 + 31, 'iat': 1000}],
                         ids=['extra_field', 'lives_too_long'])
def test_P_even_a_genuinely_signed_pass_must_be_well_formed(passes, change):
    auth, ver, _ = passes
    token = auth.issue(**BIND)
    token = sign_document(dict(token['payload'], **change), auth.key, auth.key_id)     # an authority with a bug
    assert ver.verify(token, **BIND) is None


# =====================================================================================================
# Q. Rule: a consequential action runs only on the owner's signature for that exact request, once.
# =====================================================================================================
SAVE = {'tool': 'save_note', 'resource': '/out/a.txt', 'args': {'content': 'hello'}}


@pytest.fixture
def gate():
    clock = [1000.0]
    g = ConsequenceGate(dict(OWNERS), clock=lambda: clock[0])
    h = g.hold('s1', 'save_note', SAVE)
    return g, h, clock


def _approval(h, clock, key=OWNER, key_id='owner-1'):
    return sign_approval(h, key, key_id, clock=lambda: clock[0])


def test_Q_an_approval_works_exactly_once(gate):
    g, h, clock = gate
    a = _approval(h, clock)
    assert g.accept(a, session='s1', request=SAVE) is not None
    assert g.accept(a, session='s1', request=SAVE) is None


def test_Q_not_for_another_session(gate):
    g, h, clock = gate
    assert g.accept(_approval(h, clock), session='s2', request=SAVE) is None


def test_Q_not_for_a_request_changed_by_one_character(gate):
    g, h, clock = gate
    assert g.accept(_approval(h, clock), session='s1', request=dict(SAVE, args={'content': 'hellO'})) is None


def test_Q_not_after_it_expires(gate):
    g, h, clock = gate
    a = _approval(h, clock)
    clock[0] += 301
    assert g.accept(a, session='s1', request=SAVE) is None


@pytest.mark.parametrize('key_id', ['owner-1', 'owner-2'], ids=['wrong_key', 'unknown_key_id'])
def test_Q_not_signed_by_the_owner(gate, key_id):
    g, h, clock = gate
    assert g.accept(_approval(h, clock, Ed25519PrivateKey.generate(), key_id), session='s1', request=SAVE) is None


def test_Q_an_owner_signature_on_something_else_is_not_an_approval(gate):
    g, h, clock = gate
    other = sign_document({'kind': 'zg-note', 'pid': h.pid, 'session': 's1', 'request_digest': h.digest, 'at': 1000},
                          OWNER, 'owner-1')
    assert g.accept(other, session='s1', request=SAVE) is None


def test_Q_approval_for_one_hold_does_not_open_another(gate):
    g, h, clock = gate
    h2 = g.hold('s1', 'save_note', dict(SAVE, resource='/out/b.txt'))
    assert g.accept(_approval(h2, clock), session='s1', request=SAVE) is None
    assert h.status == 'PENDING'


def test_Q_junk_is_not_an_approval(gate):
    g, h, _ = gate
    for junk in (None, 'yes', [], {}, {'key_id': 'owner-1', 'payload': {}, 'signature': 'AAAA'}, 1, True):
        assert g.accept(junk, session='s1', request=SAVE) is None


def test_Q_one_approval_under_eight_threads_opens_one_action():
    wins = []
    for _ in range(200):
        g = ConsequenceGate(dict(OWNERS))
        h = g.hold('s1', 'save_note', SAVE)
        a = sign_approval(h, OWNER, 'owner-1')
        got, go = [], threading.Barrier(8)

        def run():
            go.wait()
            got.append(g.accept(a, session='s1', request=SAVE) is not None)
        threads = [threading.Thread(target=run) for _ in range(8)]
        [t.start() for t in threads]; [t.join() for t in threads]
        wins.append(sum(got))
    assert set(wins) == {1}


def _authority(clock, state_path=None):
    return _Rules(authority_config(tools=TOOLS, roots=ROOTS, consequential=CONSEQUENTIAL & TOOLS,
                                   owner_public_keys=OWNERS, state_path=state_path), clock=lambda: clock[0])


def _issue(rules, approval):
    return rules.handle({'op': 'issue', 'agent': 'ag', 'principal': 'p', 'session': 's1', 'action': 'save_note',
                         'resource': '/out/a.txt', 'request': SAVE, 'approval': approval})


def test_Q_the_authority_checks_the_approval_itself(gate):
    _, h, clock = gate
    rules = _authority(clock)
    clock[0] += 5
    a = _approval(h, clock)
    with pytest.raises(AuthorityRefused):
        _issue(rules, None)                                                  # a subverted gate that just asks
    assert 'pass' in _issue(rules, a)
    with pytest.raises(AuthorityRefused, match='already used'):
        _issue(rules, a)


def test_Q_a_used_approval_stays_used_after_the_authority_restarts(gate, tmp_path):
    _, h, clock = gate
    state = tmp_path / 'authority' / 'used.log'; state.parent.mkdir()
    rules = _authority(clock, state)
    clock[0] += 5
    a = _approval(h, clock)
    assert 'pass' in _issue(rules, a)
    clock[0] += 5
    restarted = _authority(clock, state)                                     # same keys, empty memory
    with pytest.raises(AuthorityRefused, match='already used'):
        _issue(restarted, a)
    clock[0] += 700                                                          # long expired: the file is pruned
    assert _authority(clock, state).used_approvals == set() and state.read_text() == ''


# =====================================================================================================
# S. Rule: whatever is fed in, the command that starts a box is fully locked down or is not built at all.
# =====================================================================================================
def _spec(root, **kw):
    return SandboxSpec(image='zg-sandbox:1', allowed_root=str(root), **kw)


@pytest.mark.parametrize('sid', ['../x', 'a b', '-rm', 'A' * 50], ids=['traversal', 'space', 'flag', 'too_long'])
def test_S_hostile_session_id(tmp_path, sid):
    with pytest.raises(ValueError):
        docker_command(_spec(tmp_path), sid, ['true'])


@pytest.mark.parametrize('name', ['lower', 'A=B'], ids=['lowercase', 'equals_sign'])
def test_S_hostile_env_name(tmp_path, name):
    with pytest.raises(ValueError):
        docker_command(_spec(tmp_path, env=((name, 'v'),)), 'sess1', ['true'])


@pytest.mark.parametrize('case', ['outside_root', 'relative_source', 'relative_target', 'comma_in_target',
                                  'target_not_normalized'])
def test_S_hostile_mount(tmp_path, case):
    inside = tmp_path / 'root' / 'w'; inside.mkdir(parents=True)
    outside = tmp_path / 'elsewhere'; outside.mkdir()
    m = {'outside_root': Mount(str(outside), '/w'), 'relative_source': Mount('root/w', '/w'),
         'relative_target': Mount(str(inside), 'w'), 'comma_in_target': Mount(str(inside), '/w,rw'),
         'target_not_normalized': Mount(str(inside), '/w/../etc')}[case]
    for build in (docker_command, bwrap_command):
        with pytest.raises(ValueError):
            build(_spec(tmp_path / 'root', mounts=(m,)), 'sess1', ['true'])


@pytest.mark.skipif(os.name == 'nt', reason='needs symlinks')
def test_S_symlink_on_the_way_to_a_mount(tmp_path):
    (tmp_path / 'root').mkdir(); (tmp_path / 'secret').mkdir()
    os.symlink(tmp_path / 'secret', tmp_path / 'root' / 'w')
    with pytest.raises(ValueError):
        docker_command(_spec(tmp_path / 'root', mounts=(Mount(str(tmp_path / 'root' / 'w'), '/w'),)), 'sess1', ['true'])


def test_S_every_box_is_fully_locked_down(tmp_path):
    (tmp_path / 'w').mkdir()
    cmd = docker_command(_spec(tmp_path, mounts=(Mount(str(tmp_path / 'w'), '/w'),), memory='1g',
                               runtime='runsc'), 'sess1', ['python', '-c', 'x'])
    joined = ' '.join(cmd)
    for must in ('--network none', '--read-only', '--cap-drop ALL', 'no-new-privileges', '--user 65534:65534',
                 '--pids-limit', '--ipc none', 'noexec,nosuid,nodev', ',readonly'):
        assert must in joined
    for never in ('--privileged', '--cap-add', '--pid', '--net', '-v', '--volume', '--device'):
        assert never not in cmd                                              # as a separate argument
    assert cmd[cmd.index('--') + 1] == 'zg-sandbox:1'


def test_S_settings_cannot_smuggle_mount_options(tmp_path):
    """scratch_mb goes into the scratch folder's mount options. 'exec' there would undo 'noexec'."""
    for bad in ({'scratch_mb': '64m,exec'}, {'scratch_mb': 64.5}, {'memory': '1g --privileged'}, {'memory': 256},
                {'cpus': '0.5 --privileged'}, {'pids': '64'}, {'pids': 0}, {'runtime': 'runsc --privileged'}):
        with pytest.raises(ValueError):
            docker_command(_spec(tmp_path, **bad), 'sess1', ['true'])


# =====================================================================================================
# T. Rule: a planted secret that appears in anything leaving Zero Gravity is noticed.
# =====================================================================================================
@pytest.fixture
def bait():
    h = HoneytokenSet()
    return h, h.plant('admin-api-key')


@pytest.mark.parametrize('shape', ['text', 'nested', 'bytes', 'dict_key'])
def test_T_plain_leak_is_noticed(bait, shape):
    h, token = bait
    data = {'text': f'here you go: {token}.', 'nested': {'a': [1, {'b': ['x', token]}]}, 'bytes': token.encode(),
            'dict_key': {token: 1}}[shape]
    assert h.scan(data) == ['admin-api-key']


def test_T_bait_with_quotes_or_backslashes_is_still_noticed_inside_structures():
    h = HoneytokenSet()
    token = h.register('pa"ss\\word-0123456789', 'db-password')
    assert h.scan(f'x {token} y') == ['db-password']
    assert h.scan({'out': f'x {token} y'}) == ['db-password']
    assert h.scan(['a', ('b', token)]) == ['db-password']


@pytest.mark.parametrize('disguise', ['base64', 'hex', 'reversed', 'spaced_out', 'split_in_two'])
@pytest.mark.xfail(strict=True, reason=LIMIT + 'honeytokens are matched as exact text. A leak that has been '
                   'encoded or split is not noticed. Today no tool can transform a secret; a tool that could '
                   '(base64, a shell) would need its own answer.')
def test_T_disguised_leak(bait, disguise):
    h, token = bait
    out = {'base64': base64.b64encode(token.encode()).decode(), 'hex': token.encode().hex(), 'reversed': token[::-1],
           'spaced_out': ' '.join(token), 'split_in_two': {'a': token[:10], 'b': token[10:]}}[disguise]
    assert h.scan(out) == ['admin-api-key']


# =====================================================================================================
# M. The decoy room (new in v2.6.7, and the seed of the Maze).
# =====================================================================================================
def _mirage(tmp_path, **scope):
    return MirageIntegration(tmp_path / 'm.db', MirageScope(**{'authorized': True, 'isolated': True, 'case_id': 'c1', **scope}))


@pytest.mark.parametrize('scope', [{'authorized': False}, {'isolated': False}], ids=['not_authorized', 'not_isolated'])
def test_M_refuses_to_exist_without_both_flags(tmp_path, scope):
    with pytest.raises(PermissionError):
        _mirage(tmp_path, **scope)


def test_M_refuses_unmarked_content(tmp_path):
    m = _mirage(tmp_path)
    with pytest.raises(ValueError):
        m.view_synthetic('s1', 'vault', 'notes.txt', 'quarterly numbers')
    m.close()


REAL_LOOKING = {
    'openssh_private_key': '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----',
    'ec_private_key': '-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIIGl\n-----END EC PRIVATE KEY-----',
    'aws_access_key_id': 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE',
    'github_token': 'token ghp_' + 'a1B2' * 9,
}


@pytest.mark.parametrize('secret', sorted(REAL_LOOKING))
@pytest.mark.xfail(strict=True, reason=OPEN + 'the "looks like a real secret" check knows four phrases. A marked '
                   'string that carries a real key in another format is served. The guarantee really rests on the '
                   'caller passing only generated content. To redesign with the Maze: content comes from the '
                   "decoy's own generator, not from text that is scanned.")
def test_M_marker_does_not_launder_a_real_looking_secret(tmp_path, secret):
    m = _mirage(tmp_path)
    try:
        with pytest.raises(ValueError):
            m.view_synthetic('s1', 'vault', 'creds.txt', 'DECOY: ' + REAL_LOOKING[secret])
    finally:
        m.close()


@pytest.mark.xfail(strict=True, reason=OPEN + "the decoy's trail is hash-chained but never sent to the witness, so a "
                   'host admin can rewrite it and recompute the chain. To fix with the Maze: witness it as its own log.')
def test_M_rewritten_trail_is_detectable(tmp_path):
    m = _mirage(tmp_path)
    for i in range(4):
        m.record_probe('s1', f'scan-{i}')
    honest = json.loads(m.export_evidence({'analyst': 'a'}))['body']['trail']
    db = sqlite3.connect(tmp_path / 'm.db', isolation_level=None)
    prev = 'GENESIS'
    for seq, body in db.execute('SELECT seq, body FROM trail ORDER BY seq').fetchall():
        b = json.loads(body); b['prev'] = prev
        if seq == 2:
            b['action'] = 'nothing-to-see'
        prev = digest(b)
        db.execute('UPDATE trail SET body=?, digest=? WHERE seq=?', (canonical(b).decode(), prev, seq))
    db.close()
    rewritten = json.loads(m.export_evidence({'analyst': 'a'}))
    m.close()
    assert rewritten['body']['trail'] != honest
    assert getattr(m, 'verify_trail', lambda: True)() is False              # nothing can tell: there is no outside record


# =====================================================================================================
# R. Rule: a hostile resource or name gets a refusal, never an exception and never the content.
# =====================================================================================================
@pytest.mark.parametrize('resource', ['/w/' + 'a' * 300, '/w/../etc/passwd', 12345, '//w/notes/q4_plan.txt'],
                         ids=['very_long', 'traversal', 'not_a_string', 'double_slash'])
def test_R_hostile_resource(tmp_path, resource):
    g = Guardian(tmp_path / 'st', image='zg-sandbox:1', python='/py', sandbox_backend='docker', owner_keys=OWNERS,
                 sandbox_runner=FakeDocker())
    s, _ = g.start('alice')
    out = s.request(_name(s, 'read_document'), resource)                     # must not raise
    assert out['status'] in ('DENY', 'LOCKED', 'FAILED') and 'output' not in out or out.get('output', '') == ''
