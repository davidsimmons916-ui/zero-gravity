"""Adapt in real time, in ONE direction only: stricter.

Automatic (instant, no human): narrow a session's tools, lower its request rate, force
approval on every action, switch it to read-only, learn an attack fingerprint.
Anything that LOOSENS a rule or makes a change PERMANENT goes into a proposal queue and
only takes effect with a signed approval from the owner's key (kept off the agent's box).
Attackers therefore cannot 'train' Zero Gravity into trusting them.
"""
import secrets, time
from dataclasses import dataclass, field, replace
from fortress import verify_document


@dataclass(frozen=True)
class SessionPolicy:
    tools: frozenset
    max_requests: int = 20          # per recognizer window
    require_approval: bool = False
    read_only: bool = True

    def is_stricter_or_equal(self, other):
        """True if self allows nothing that `other` does not."""
        return (self.tools <= other.tools and self.max_requests <= other.max_requests
                and (self.require_approval or not other.require_approval)
                and (self.read_only or not other.read_only))


@dataclass
class Proposal:
    pid: str
    kind: str          # 'loosen' | 'make_permanent'
    session: str
    new_policy: object
    evidence: str
    status: str = 'PENDING'


class AdaptiveController:
    def __init__(self, baseline, owner_keys, known_fingerprints=None, clock=time.time):
        self.baseline = baseline
        self.owner_keys = dict(owner_keys)
        self.known = known_fingerprints if known_fingerprints is not None else set()
        self.clock = clock
        self.sessions = {}
        self.proposals = {}
        self.learned = []

    def policy(self, session):
        return self.sessions.get(session, self.baseline)

    def tighten(self, session, **changes):
        current = self.policy(session)
        new = replace(current, **changes)
        if not new.is_stricter_or_equal(current):
            raise PermissionError('automatic changes may only tighten; file a proposal instead')
        self.sessions[session] = new
        return new

    def respond_to(self, detection):
        """SUSPICIOUS -> tighten this session. Confirmed attacks -> learn the technique."""
        current = self.policy(detection.session)
        new = self.tighten(detection.session, max_requests=max(1, current.max_requests // 2),
                           require_approval=True, read_only=True)
        if detection.fingerprint and detection.level in ('HIGH', 'CERTAIN'):
            self.learn(detection.fingerprint)
        return new

    def learn(self, fp):
        if fp and fp not in self.learned:
            self.learned.append(fp)
            self.known.add(fp)

    def propose(self, kind, session, new_policy, evidence):
        if kind not in ('loosen', 'make_permanent'):
            raise ValueError('unknown proposal kind')
        pid = 'p-' + secrets.token_hex(6)
        self.proposals[pid] = Proposal(pid, kind, session, new_policy, evidence)
        return pid

    def approve(self, signed_approval):
        """Owner signs {'kind':'zg-adapt-approval','pid':...,'at':...} with their key."""
        if not verify_document(signed_approval, self.owner_keys):
            raise PermissionError('approval not signed by owner')
        p = signed_approval['payload']
        if not isinstance(p, dict) or p.get('kind') != 'zg-adapt-approval' or abs(self.clock() - p.get('at', 0)) > 300:
            raise PermissionError('invalid or stale approval')
        prop = self.proposals.get(p.get('pid'))
        if prop is None or prop.status != 'PENDING':
            raise PermissionError('no such pending proposal')
        prop.status = 'APPROVED'
        if prop.kind == 'loosen':
            self.sessions[prop.session] = prop.new_policy
        else:
            self.baseline = prop.new_policy
        return prop
