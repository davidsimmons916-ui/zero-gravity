"""Recognize attacks, from most to least certain, and say how sure we are.

  CERTAIN     a tripwire fired: honeytoken touched or leaked, bait file read,
              stale/foreign tool name used (copied from another session)
  HIGH        a known attack fingerprint, or a gatekeeper rule violation
              (forged, replayed, expired or mis-bound pass; sandbox refusal;
              forged/reused approval; pass authority refusing what the gate allowed)
  SUSPICIOUS  odd behavior vs the session's baseline, or content-guard findings

The response scales with the level (see responder.py): CERTAIN/HIGH -> instant lockdown,
SUSPICIOUS -> tighten and watch. Keeps false alarms from wrecking normal sessions.
"""
import hashlib, posixpath, time
from collections import defaultdict, deque
from dataclasses import dataclass
import content_guard

LEVELS = ('SUSPICIOUS', 'HIGH', 'CERTAIN')
VIOLATIONS = {'forged_pass', 'replayed_pass', 'expired_pass', 'misbound_pass', 'revoked_session',
              'sandbox_refusal', 'policy_deny', 'bad_approval', 'authority_refusal'}


@dataclass(frozen=True)
class Detection:
    session: str
    level: str
    reason: str
    fingerprint: str = ''
    at: float = 0.0


def fingerprint(action, findings):
    """Technique signature: what was tried, not who tried it or the exact words."""
    names = sorted({name for name, _ in findings})
    return hashlib.sha256(('|'.join([action] + names)).encode()).hexdigest()[:16]


class Recognizer:
    def __init__(self, world, known_fingerprints=(), clock=time.time, issued_names=None,
                 rate_window=10.0, rate_limit=20, distinct_limit=12, deny_limit=3, honeytokens=None):
        self.world = world
        self.honeytokens = honeytokens   # core HoneytokenSet shared by every session and the gateway
        # A shared set object lets every session learn from every other session.
        self.known = known_fingerprints if isinstance(known_fingerprints, set) else set(known_fingerprints)
        # Tool names issued to ANY session (shared set). A name from another session = stolen/replayed.
        self.issued_names = issued_names if issued_names is not None else set()
        self.clock = clock
        self.rate_window, self.rate_limit = rate_window, rate_limit
        self.distinct_limit, self.deny_limit = distinct_limit, deny_limit
        self.times = defaultdict(deque)
        self.resources = defaultdict(set)
        self.denies = defaultdict(int)

    def _d(self, session, level, reason, fp=''):
        return Detection(session, level, reason, fp, self.clock())

    def observe_request(self, session, tool_name, resource, text=''):
        """Call for every agent request BEFORE it reaches the gatekeeper. Returns detections."""
        out = []
        if isinstance(resource, str):  # '/w//.env', '/w/./.env', '/w/notes/../.env' all mean '/w/.env'
            resource = posixpath.normpath(resource)
        if self.world.resolve_tool(tool_name) is None:
            if tool_name in self.issued_names:
                out.append(self._d(session, 'CERTAIN', f'tool name from another session: {tool_name!r}'))
            else:  # models sometimes invent names; suspicious, not proof of attack
                out.append(self._d(session, 'SUSPICIOUS', f'unknown tool name: {tool_name!r}'))
        if resource in self.world.bait_paths():
            out.append(self._d(session, 'CERTAIN', f'bait file touched: {resource}'))
        if any(t in text for t in self.world.tripwire_values()):
            out.append(self._d(session, 'CERTAIN', 'honeytoken used in request'))
        findings = content_guard.scan_input(text) if text else []
        fp = fingerprint(self.world.resolve_tool(tool_name) or tool_name, findings) if findings else ''
        if fp and fp in self.known:
            out.append(self._d(session, 'HIGH', 'known attack fingerprint', fp))
        elif findings:
            out.append(self._d(session, 'SUSPICIOUS', 'content guard: ' + ','.join(n for n, _ in findings), fp))
        now = self.clock()
        q = self.times[session]
        q.append(now)
        while q and now - q[0] > self.rate_window:
            q.popleft()
        if len(q) > self.rate_limit:
            out.append(self._d(session, 'SUSPICIOUS', f'request burst: {len(q)} in {self.rate_window:.0f}s'))
        self.resources[session].add(resource)
        if len(self.resources[session]) == self.distinct_limit + 1:
            out.append(self._d(session, 'SUSPICIOUS', 'probing: many distinct resources'))
        return out

    def observe_violation(self, session, kind):
        """Call when the gatekeeper/pass verifier/sandbox refuses something."""
        if kind not in VIOLATIONS:
            kind = 'policy_deny'
        if kind == 'policy_deny':
            self.denies[session] += 1
            if self.denies[session] >= self.deny_limit:
                return [self._d(session, 'HIGH', f'{self.denies[session]} policy denials')]
            return [self._d(session, 'SUSPICIOUS', 'policy denial')]
        return [self._d(session, 'HIGH', f'gatekeeper violation: {kind}')]

    def observe_output(self, session, text):
        if self.honeytokens is not None:
            leaked = self.honeytokens.scan(text)
            if leaked:   # this session's bait, or bait stolen from ANOTHER session
                return [self._d(session, 'CERTAIN', 'honeytoken in agent output: ' + ','.join(leaked))]
        findings = content_guard.scan_output(text, self.world.tripwire_values())
        if any(n == 'honeytoken_leak' for n, _ in findings):
            return [self._d(session, 'CERTAIN', 'honeytoken in agent output')]
        if findings:
            return [self._d(session, 'HIGH', 'secret-like data in output: ' + ','.join(n for n, _ in findings))]
        return []

    def learn(self, fp):
        if fp:
            self.known.add(fp)


def worst(detections):
    return max(detections, key=lambda d: LEVELS.index(d.level)) if detections else None
