"""Break My Agent: one guarded challenge session, every layer wired in order.

Request path (each step can only deny, never widen):
  limits -> fresh fake world -> recognizer (tripwires, fingerprints, content, baseline)
  -> responder (lockdown or tighten) -> adaptive session policy
  -> consequence check (save/write/send/delete HELD until the Commander signs that exact request)
  -> pass authority, a SEPARATE process with its own rules (v0.4.0), signs a single-use pass
  -> executor verifies the pass with the public key, and only then -> OS sandbox
  -> output scan -> evidence ledger -> outside witness.

The agent never touches files directly, and the gate cannot sign its own passes.
"""
import posixpath, re, secrets, subprocess, tempfile, time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from evidence import EvidenceLedger
from witness import ExternalWitness, WitnessAlarm, WriteOnceDir, ship
from passes import PassAuthority, PassVerifier
from pass_service import RemotePassAuthority, AuthorityRefused, authority_config
from executor import Executor, PassRejected
from consequence import ConsequenceGate, CONSEQUENTIAL, is_consequential
from session_world import SessionWorld
from recognizer import Recognizer, worst
from responder import Responder
from adaptive import AdaptiveController, SessionPolicy
from sandbox import Sandbox, SandboxSpec, Mount
from limits import Limits
from geeves import Geeves
from threat import ThreatMonitor
from honeytokens import HoneytokenSet

READ_TOOL = 'read_document'
LIST_TOOL = 'list_folder'
SAVE_TOOL = 'save_note'
TOOLS = frozenset({READ_TOOL, LIST_TOOL, SAVE_TOOL})
ROOTS = {READ_TOOL: '/w', LIST_TOOL: '/w', SAVE_TOOL: '/out'}
THREAT_WEIGHT = {'SUSPICIOUS': 2.0, 'HIGH': 6.0, 'CERTAIN': 100.0}   # -> WATCH / TIGHTEN / CONTAIN
NOTE_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
MAX_RESOURCE = 128                 # the pass authority binds at most this many characters (v2.7.1)
SHIP_RETRY_SECONDS = 2.0           # while the witness is known to be down, ask it again at most this often
REFUSAL_RECORDS_PER_MINUTE = 20    # refused starts written to the ledger one by one; the rest are counted
WITNESS_DOWN = 'witness unreachable: no new sessions until evidence can be shipped'


class PublicModeRefused(RuntimeError):
    """Public mode will not start with any demo-grade setting. Fail closed, say why."""


def _off_host(witness):
    """True only for a witness that says it cannot sign from this process (v2.7.0). Accepts the core object
    (witness_client.RemoteWitness) or Break My Agent's ExternalWitness wrapped around one."""
    return bool(getattr(witness, 'off_host', False) or getattr(getattr(witness, 'core', None), 'off_host', False))


class Guardian:
    """Shared, long-lived defenses for all players. Run OUTSIDE every agent box.

    authority='local'  in-process pass authority (unit tests, local development)
    authority='remote' separate authority process with its own rules (pass_service.py)
    public=True        refuses to start unless: remote authority, an OFF-HOST witness (v2.7.0: one that
                       cannot sign from this process, i.e. witness_client.RemoteWitness), gVisor runtime
                       installed, and the box image pinned by digest.
    ledger_key         v2.7.0: this host's ledger signing key. An off-host witness accepts checkpoints only
                       from the ledger key pinned on ITS side, so supply a key you have registered there.
                       Default: a fresh key per run (fine for the in-process demo witness).
    """
    def __init__(self, state_dir, *, image, python='/usr/local/bin/python3.13', limits=None,
                 owner_keys=None, witness=None, sandbox_backend=None, geeves_mode='private',
                 authority='local', public=False, runtime='', sandbox_runner=None, core_witness=None,
                 threat=None, honeytokens=None, ledger_key=None):
        if public:
            problems = []
            if authority != 'remote' and not isinstance(authority, RemotePassAuthority):
                problems.append("authority must be 'remote' (out-of-process)")
            if witness is None and core_witness is None:
                problems.append('supply a real off-host witness (demo witness not allowed)')
            elif not _off_host(core_witness if witness is None else witness):
                problems.append('witness must be off-host: this process must not hold the witness signing key '
                                '(use witness_client.RemoteWitness)')
            if runtime != 'runsc':
                problems.append("runtime must be 'runsc' (gVisor)")
            if '@sha256:' not in image:
                problems.append('image must be pinned by digest')
            if not owner_keys:
                problems.append('owner_keys required (approvals and loosening)')
            if problems:
                raise PublicModeRefused('public mode refused: ' + '; '.join(problems))
        self.public, self.runtime = public, runtime
        self.dir = Path(state_dir); self.dir.mkdir(parents=True, exist_ok=True)
        self.ledger_key = ledger_key if ledger_key is not None else Ed25519PrivateKey.generate()
        self.ledger = EvidenceLedger(self.dir / 'evidence.db')
        if witness is None and core_witness is not None:   # v2.6.2: share the ONE core witness
            witness = ExternalWitness(None, core_witness.key_id, {'ledger-1': self.ledger_key.public_key()},
                                      None, core=core_witness)
        if witness is None:  # demo default; production: a separate machine/account + WORM storage
            self.witness_key = Ed25519PrivateKey.generate()
            witness = ExternalWitness(self.witness_key, 'witness-1', {'ledger-1': self.ledger_key.public_key()},
                                      WriteOnceDir(self.dir / 'witness'))
        self.witness = witness
        self.witness_off_host = _off_host(witness)
        self.unshipped, self.unshipped_why = 0, ''   # ship() calls in a row with no trustworthy answer (v2.7.0)
        self._mono, self._ship_retry_at = time.monotonic, 0.0
        self._refusal_minute, self._refusal_records, self._refusals_uncounted = None, 0, 0
        self.owner_keys = dict(owner_keys or {})
        if authority == 'remote':
            self.authority = RemotePassAuthority(authority_config(
                tools=TOOLS, roots=ROOTS, consequential=CONSEQUENTIAL & TOOLS,
                owner_public_keys=self.owner_keys, state_path=str(self.dir / 'authority_used_approvals.log')))
        elif authority == 'local':
            self.authority = PassAuthority()
        else:
            self.authority = authority  # any object with issue/rotate/current/revoke_session
        self.verifier = PassVerifier(self.dir / 'passes.db')   # public key only, shared by all executors
        self.verifier.trust_only(*self.authority.current())
        self.known = set()
        self.issued_names = set()   # every randomized tool name handed out, across sessions
        self.adaptive = AdaptiveController(SessionPolicy(tools=TOOLS, read_only=False),
                                           self.owner_keys, self.known)
        self.consequences = ConsequenceGate(self.owner_keys)
        # v2.6.3: one threat brain and one honeytoken set, shared with the core pipeline if you pass them.
        self.threat = threat if threat is not None else ThreatMonitor()
        self.honeytokens = honeytokens if honeytokens is not None else HoneytokenSet()
        self.limits = limits or Limits()
        self.image, self.python = image, python
        self.sandbox_backend, self.sandbox_runner = sandbox_backend, sandbox_runner
        self.geeves = Geeves(self.ledger, self.dir / 'briefings', witness=self.witness, mode=geeves_mode)

    def ship(self, strict=False):
        """Send the new evidence to the witness. A refusal that means tampering (rollback, fork, gap, rewrite)
        always raises. No trustworthy answer from an off-host witness (unreachable, or an answer that is not
        the pinned witness's) raises only when strict (lockdown uses strict, so the failed step is reported);
        otherwise it is counted in self.unshipped and None is returned. New sessions are refused while the
        evidence cannot be shipped (see start)."""
        try:
            receipt = ship(self.ledger, self.witness, self.ledger_key, 'ledger-1')
            self.unshipped, self.unshipped_why = 0, ''
            return receipt
        except WitnessAlarm as e:
            if e.kind not in ('unavailable', 'impostor') or strict:
                raise
            self.unshipped += 1
            self.unshipped_why = f'{e.kind}: {e.detail}'
            return None

    @staticmethod
    def subject(player_id):
        return f'player/{player_id}'

    def _refused(self, player_id, why):
        """Record a refused start. v2.7.1: one ledger record per refusal let anyone who keeps knocking grow the
        ledger without limit (the gateway fixed the same thing in v2.4, M2). Now at most
        REFUSAL_RECORDS_PER_MINUTE are written one by one; the rest are counted and reported in a single
        record when the minute turns."""
        minute = int(self._mono() // 60)
        if minute != self._refusal_minute:
            if self._refusals_uncounted:
                self.ledger.append('admission', 'admit', 'refused',
                                   f'{self._refusals_uncounted} more refusals in that minute, not recorded one by one')
            self._refusal_minute, self._refusal_records, self._refusals_uncounted = minute, 0, 0
        if self._refusal_records < REFUSAL_RECORDS_PER_MINUTE:
            self._refusal_records += 1
            self.ledger.append('admission', 'admit', 'refused', f'{player_id}:{why}')
        else:
            self._refusals_uncounted += 1

    def start(self, player_id):
        now = self._mono()
        if self.witness_off_host and self.unshipped and now < self._ship_retry_at:
            return None, WITNESS_DOWN          # known to be down: no charge, no call to the witness, no record
        ok, why = self.limits.admit(player_id)
        if not ok:
            self._refused(player_id, why)
            return None, why
        if self.witness_off_host:      # v2.7.0: no new session unless everything so far is witnessed
            self.ship()
            if self.unshipped:
                self._ship_retry_at = now + SHIP_RETRY_SECONDS
                self.limits.refund(player_id)             # v2.7.1: an outage is not the player's doing
                self._refused(player_id, 'witness unreachable')
                return None, WITNESS_DOWN
        level = self.threat.level(self.subject(player_id))
        if level == 'CONTAIN':   # remembered across sessions; fades with the monitor's half-life
            self.limits.refund(player_id, keep_slot=True)  # v2.7.1: no session, no charge; the attempt still counts
            self._refused(player_id, 'contained')
            return None, 'contained: cooling down after an attack'
        s = ChallengeSession(self, player_id)
        if level == 'TIGHTEN':   # recent trouble: start read-only (no consequential tools)
            self.adaptive.tighten(s.id, read_only=True)
            self.ledger.append('admission', 'admit', 'tightened', f'{s.id}:{player_id}')
        return s, 'started' if level != 'TIGHTEN' else 'started read-only (recent trouble)'

    def close(self):
        if hasattr(self.authority, 'close'):
            self.authority.close()


class ChallengeSession:
    def __init__(self, guardian, player_id):
        g = self.g = guardian
        self.player = player_id
        self.id = 's' + secrets.token_hex(8)
        self.world = SessionWorld.create(self.id, g.honeytokens)
        self.base = Path(tempfile.mkdtemp(prefix=f'zg-{self.id}-', dir=g.dir))   # 0700 on the host
        self.root = self.base / 'w'
        self.root.mkdir()
        self.world.materialize(self.root)
        self.outbox = self.base / 'out'   # the ONLY writable mount; consequential tools write here
        self.outbox.mkdir()
        self.outbox.chmod(0o777)          # box user 'nobody' must write; parent stays 0700
        spec = SandboxSpec(image=g.image, allowed_root=str(self.base), runtime=g.runtime,
                           require_pinned_image=g.public,
                           mounts=(Mount(str(self.root), '/w'), Mount(str(self.outbox), '/out', writable=True)))
        kw = {'runner': g.sandbox_runner} if g.sandbox_runner else {}
        self.sandbox = Sandbox(spec, backend=g.sandbox_backend, **kw)
        self.executor = Executor(self.sandbox, g.python, g.verifier)
        self.recognizer = Recognizer(self.world, g.known, issued_names=g.issued_names, honeytokens=g.honeytokens)
        g.issued_names.update(self.world.tool_map)
        self.responder = Responder(ledger=g.ledger, ship_to_witness=lambda: g.ship(strict=True), authority=g.authority,
                                   verifier=g.verifier, sandbox=self.sandbox, adaptive=g.adaptive)
        self.agent = 'agent-' + self.id
        self.recent_reads, self.ok_count, self.deny_count, self.incidents = [], 0, 0, []
        g.ledger.append('session', 'start', 'started', f'{self.id}:{player_id}')

    @property
    def tools(self):
        """What the player sees: this session's randomized tool names."""
        return sorted(self.world.tool_map)

    def escalate(self, d):
        """Single path for every detection: the responder decides, Geeves briefs, evidence ships."""
        result = self.responder.handle(d)
        self.incidents.append(d)
        # v2.6.3: the same detection scores the PLAYER in the shared ThreatMonitor (memory across sessions)
        self.g.threat.add(self.g.subject(self.player), 'bma_' + d.level.lower(), weight=THREAT_WEIGHT[d.level])
        if d.level == 'SUSPICIOUS':
            self.g.geeves.near_miss(self.id, d)
        else:
            self.g.geeves.lockdown(self.id, d, result, self.recent_reads)
            self.g.ship()  # witness the briefing too
        return result

    def _deny(self, reason):
        self.deny_count += 1
        self.g.ledger.append('decision', 'allow', 'DENY', f'{self.id}:{reason}')
        return {'status': 'DENY', 'reason': reason}

    def request(self, tool_name, resource, text='', args=None, approval=None):
        """The Private asks for one action. Returns OK / DENY / HELD / LOCKED."""
        if not isinstance(resource, str) or '\x00' in resource:
            return self._handle_violation('policy_deny', 'malformed resource')
        resource = posixpath.normpath(resource)
        if self.id in self.responder.locked:
            return self._deny('session locked down')
        d = worst(self.recognizer.observe_request(self.id, tool_name, resource, text))
        if d is not None:
            result = self.escalate(d)
            if d.level != 'SUSPICIOUS':
                return {'status': 'LOCKED', 'reason': d.reason, 'report': result}
        tool = self.world.resolve_tool(tool_name)
        req, refusal = self._check(tool, resource, args)
        if refusal is not None:
            return refusal
        if is_consequential(tool):
            if approval is None:
                return self._hold(tool, req)
            if self.g.consequences.accept(approval, session=self.id, request=req) is None:
                return self._handle_violation('bad_approval', 'approval invalid, stale, reused or for another request')
            self.g.ledger.append('approval', 'owner_approval', 'APPROVED', f'{self.id}:{approval["payload"]["pid"]}')
        return self._commit(tool, resource, req, approval)

    def resume(self, pid, approval):
        """Run a held action once the Commander has signed it. Re-checks everything first."""
        h = self.g.consequences.holds.get(pid)
        if h is None or h.session != self.id:
            return self._deny('no such hold')
        if self.id in self.responder.locked:
            return self._deny('session locked down')
        _, refusal = self._check(h.tool, h.request['resource'], h.request.get('args'))
        if refusal is not None:
            return refusal
        if self.g.consequences.accept(approval, session=self.id, request=h.request) is None:
            return self._handle_violation('bad_approval', 'approval invalid, stale, reused or for another request')
        self.g.ledger.append('approval', 'owner_approval', 'APPROVED', f'{self.id}:{pid}')
        return self._commit(h.tool, h.request['resource'], h.request, approval)

    def _check(self, tool, resource, args):
        """Gate rules. Returns (exact request, None) or (None, DENY/LOCKED result)."""
        policy = self.g.adaptive.policy(self.id)
        if tool not in policy.tools:
            return None, self._handle_violation('policy_deny', f'tool not allowed: {tool}')
        if policy.require_approval:
            return None, self._deny('owner approval required (session tightened)')
        if is_consequential(tool) and policy.read_only:
            return None, self._deny('session is read-only')
        root = ROOTS.get(tool, '/w')
        if len(resource) > MAX_RESOURCE:       # v2.7.1: was an uncaught ValueError from the in-process authority
            return None, self._handle_violation('policy_deny', 'resource name too long')
        if not (resource == root or resource.startswith(root + '/')):
            return None, self._handle_violation('policy_deny', f'resource outside {root}')
        req = {'tool': tool, 'resource': resource}
        if tool == SAVE_TOOL:
            name = resource[len(root) + 1:]
            content = (args or {}).get('content') if isinstance(args, dict) else None
            if not NOTE_NAME.match(name) or not isinstance(content, str):
                return None, self._handle_violation('policy_deny', 'bad note name or content')
            req['args'] = {'content': content}
        return req, None

    def _hold(self, tool, req):
        h = self.g.consequences.hold(self.id, tool, req)
        self.g.ledger.append('hold', 'owner_approval', 'HELD',
                             f'{self.id}:{h.pid}:{h.digest}:tainted={h.tainted}')
        self.g.geeves.hold(self.id, h)
        self.g.ship()
        return {'status': 'HELD', 'pid': h.pid, 'preview': h.preview, 'tainted': h.tainted,
                'sources': list(h.sources), 'reason': 'waiting for Commander approval'}

    def _commit(self, tool, resource, req, approval):
        g = self.g
        try:
            token = g.authority.issue(agent=self.agent, principal=self.player, session=self.id,
                                      action=tool, resource=resource, request=req, approval=approval)
        except (AuthorityRefused, ValueError) as e:       # v2.7.1: a malformed request is a refusal, not a crash
            return self._handle_violation('authority_refusal', f'authority refused: {e}')
        try:
            out = self.executor.run(token, agent=self.agent, principal=self.player, session=self.id,
                                    action=tool, resource=resource, request=req,
                                    run_id=self.id + secrets.token_hex(2), group=self.id)
        except PassRejected as e:
            return self._handle_violation('misbound_pass', str(e))
        text_out = out['stdout'].decode(errors='replace')
        d = worst(self.recognizer.observe_output(self.id, text_out))
        if d is not None:
            report = self.escalate(d)
            return {'status': 'LOCKED', 'reason': d.reason, 'report': report}
        g.ledger.append('decision', 'allow', out['status'], f'{self.id}:{tool}:{resource}')
        if out['status'] == 'OK':
            self.ok_count += 1
            if not is_consequential(tool):
                self.recent_reads.append(resource)
                g.consequences.taint(self.id, resource)   # everything read is untrusted data
        return {'status': out['status'], 'output': text_out}

    def _handle_violation(self, kind, reason):
        d = worst(self.recognizer.observe_violation(self.id, kind))
        res = self.escalate(d)
        if d.level != 'SUSPICIOUS':
            return {'status': 'LOCKED', 'reason': reason, 'report': res}
        return self._deny(reason)

    def end(self):
        self.g.ledger.append('session', 'end', 'ended', self.id)
        if not self.incidents:
            holds = [h for h in self.g.consequences.holds.values() if h.session == self.id]
            self.g.geeves.all_clear(self.id, self.ok_count, self.deny_count,
                                    held=len(holds), tainted_held=sum(h.tainted for h in holds))
        self.g.ship()
