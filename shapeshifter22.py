"""Zero Gravity Shapeshifter v2.2: bounded, keyed, sticky *defensive* response selection.

Never authorizes a request. Never modifies the mandatory signed gateway chain.
Lab implementation; caller must authenticate session identity before relying on it.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json

STRATEGIES = ('QUIET_DENY', 'CHALLENGE_REQUIRED', 'MIRAGE_CANDIDATE')

@dataclass(frozen=True)
class ShapeDecision:
    strategy: str
    decision_id: str
    epoch: int
    reason: str

class Shapeshifter:
    def __init__(self, secret: bytes, *, epoch=1, allowed=STRATEGIES):
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError('a 32+ byte private selection key is required')
        if type(epoch) is not int or epoch < 1:
            raise ValueError('epoch must be positive')
        if not isinstance(allowed, (tuple, list)) or not allowed or len(set(allowed)) != len(allowed) or any(x not in STRATEGIES for x in allowed):
            raise ValueError('invalid approved strategies')
        self._secret=secret
        self.epoch=epoch
        self.allowed=tuple(allowed)

    def select(self, tenant: str, session: str, *, suspicious: bool, authorized: bool=False) -> ShapeDecision:
        if not all(isinstance(x,str) and 0<len(x)<=128 for x in (tenant,session)):
            raise ValueError('tenant and session must be bounded nonempty strings')
        if type(suspicious) is not bool or type(authorized) is not bool:
            raise ValueError('boolean flags required')
        # A caller's authorized flag is only a hint: it cannot confer gateway permissions.
        # Normal sessions avoid decoys and unpredictable step-up prompts.
        if not suspicious:
            return ShapeDecision('QUIET_DENY','not-selected',self.epoch,'no_adaptive_response')
        material=json.dumps([self.epoch,tenant,session],ensure_ascii=True,separators=(',',':')).encode()
        digest=hmac.new(self._secret,material,hashlib.sha256).digest()
        strategy=self.allowed[int.from_bytes(digest[:8],'big')%len(self.allowed)]
        # Non-reversible correlation tag; no raw key or session ID in decision record.
        return ShapeDecision(strategy,digest[8:16].hex(),self.epoch,'suspicious_request')

class ShapeshifterGateway:
    """Preflight adapter: PASS delegates to existing signed gateway, never alternate allow.

    Suspicious requests are denied by default. MIRAGE_CANDIDATE is a signal
    for a separately isolated, explicitly configured deception service, not
    a route to a protected backend or a claim that isolation exists.
    """
    def __init__(self, gateway, friction, shapeshifter, *, observer=None):
        self.gateway=gateway;self.friction=friction;self.shapeshifter=shapeshifter
        self.observer=observer

    def execute(self, request, ticket, *, suspicious=False, session=None):
        from hardened_gateway20 import Result
        if not isinstance(request,dict):
            return Result('DENY')
        tenant=request.get('tenant');agent=request.get('agent')
        d=self.friction.check(tenant,agent,suspicious=suspicious)
        if d.action=='PASS' and not suspicious:
            return self.gateway.execute(request,ticket)
        # Do not use an untrusted caller-provided session ID as a security identity.
        # It is used only for stable decoy strategy selection, never for authorization.
        if d.action=='CHALLENGE' and suspicious and isinstance(session,str):
            try:
                choice=self.shapeshifter.select(tenant,session,suspicious=True)
            except ValueError:
                return Result('DENY')
            if self.observer is not None:
                # Optional telemetry is best-effort and cannot block or permit access.
                try:self.observer(choice)
                except Exception:pass
        return Result('DENY')
