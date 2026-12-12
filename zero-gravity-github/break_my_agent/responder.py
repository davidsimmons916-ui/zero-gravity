"""Respond in real time. CERTAIN/HIGH -> lockdown in milliseconds; SUSPICIOUS -> tighten.

Lockdown order matters:
  1. record the alarm in the evidence ledger
  2. ship a checkpoint to the outside witness FIRST, so the attacker cannot erase it
  3. revoke every pass the session holds (at the executor AND at the pass authority)
  4. rotate the pass-signing key (old passes everywhere stop working)
  5. destroy the session's box (everything the attacker gained is gone)
  6. learn the technique's fingerprint (next attempt is caught faster)
Every step runs even if an earlier one fails; failures are reported, never hidden.
"""
import time
from dataclasses import dataclass, field


@dataclass
class LockdownReport:
    session: str
    level: str
    reason: str
    steps: list = field(default_factory=list)   # (step, ok, detail)
    elapsed_ms: float = 0.0

    @property
    def ok(self):
        return all(ok for _, ok, _ in self.steps)


class Responder:
    def __init__(self, *, ledger, ship_to_witness, authority, verifier, sandbox, adaptive):
        self.ledger = ledger
        self.ship_to_witness = ship_to_witness
        self.authority = authority
        self.verifier = verifier
        self.sandbox = sandbox
        self.adaptive = adaptive
        self.locked = set()
        self.reports = []

    def handle(self, detection):
        if detection is None:
            return None
        if detection.level == 'SUSPICIOUS':
            policy = self.adaptive.respond_to(detection)
            self.ledger.append('tighten', 'normal_behavior', 'suspicious', f'{detection.session}:{detection.reason}')
            return policy
        return self.lockdown(detection)

    def lockdown(self, d):
        start = time.perf_counter()
        r = LockdownReport(d.session, d.level, d.reason)

        def step(name, fn):
            try:
                detail = fn()
                r.steps.append((name, True, detail))
            except Exception as e:  # keep containing even if one step fails
                r.steps.append((name, False, f'{type(e).__name__}: {e}'))

        step('record_alarm', lambda: self.ledger.append('lockdown', 'no_attack', d.level, f'{d.session}:{d.reason}'))
        step('witness_first', lambda: bool(self.ship_to_witness()))
        step('revoke_passes', lambda: self.verifier.revoke_session(d.session))
        step('revoke_at_authority', lambda: self.authority.revoke_session(d.session))
        step('rotate_keys', lambda: self.verifier.trust_only(*self.authority.rotate()))
        step('destroy_box', lambda: self.sandbox.destroy(d.session))
        step('learn_technique', lambda: self.adaptive.learn(d.fingerprint))
        self.locked.add(d.session)
        r.elapsed_ms = (time.perf_counter() - start) * 1000
        self.reports.append(r)
        return r
