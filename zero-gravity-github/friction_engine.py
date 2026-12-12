"""Zero Gravity Friction Engine: bounded, cheap, non-authorizing perimeter preflight.
v2.4: keyed on VERIFIED identity by pipeline.ZeroGravity; limited subjects are never evicted (M1).
Lab only. A decision here NEVER grants access; signed broker remains mandatory.
"""
from collections import OrderedDict
from dataclasses import dataclass
from threading import Lock
from time import monotonic
import hashlib

@dataclass(frozen=True)
class FrictionDecision:
    action: str  # PASS, CHALLENGE, DENY
    reason: str

class FrictionEngine:
    """Bounded-memory per-identity token buckets; no network calls or AI inference.

    CHALLENGE is advisory: gateway must reject it until a separate verified
    challenge mechanism is implemented. Unknown identities are not trusted.
    """
    def __init__(self, *, capacity=12, refill_per_second=2.0, max_subjects=4096,
                 max_global_per_second=10000, clock=monotonic):
        if capacity<1 or refill_per_second<=0 or max_subjects<1 or max_global_per_second<1:
            raise ValueError('invalid limits')
        self.capacity=float(capacity);self.refill=float(refill_per_second)
        self.max_subjects=max_subjects;self.global_rate=float(max_global_per_second)
        self.clock=clock;self.lock=Lock();self.subjects=OrderedDict()
        self.global_tokens=self.global_rate;self.global_at=self.clock()
        self.counts={'PASS':0,'CHALLENGE':0,'DENY':0,'EVICTIONS':0}
    def check(self, tenant, subject, *, weight=1, suspicious=False):
        if not isinstance(tenant,str) or not tenant or not isinstance(subject,str) or not subject or len(tenant)>128 or len(subject)>128 or type(weight) is not int or not 1<=weight<=10:
            return FrictionDecision('DENY','invalid_subject')
        # No unbounded key growth from user-controlled strings.
        key=hashlib.sha256((tenant+'\x00'+subject).encode()).digest()
        with self.lock:
            now=self.clock();elapsed=max(0,now-self.global_at)
            self.global_tokens=min(self.global_rate,self.global_tokens+elapsed*self.global_rate)
            self.global_at=now
            if self.global_tokens<1:
                self.counts['DENY']+=1;return FrictionDecision('DENY','global_capacity')
            self.global_tokens-=1
            if key in self.subjects:
                tokens,at,failures=self.subjects.pop(key)
                tokens=min(self.capacity,tokens+max(0,now-at)*self.refill)
            else:
                tokens,failures=self.capacity,0
                if len(self.subjects)>=self.max_subjects and not self._evict_one(now):
                    # v2.4 (M1): never evict a subject that is still being limited; refuse the newcomer instead.
                    self.counts['DENY']+=1;return FrictionDecision('DENY','subject_capacity')
            if tokens<weight:
                action='DENY';reason='rate_limited';failures=min(255,failures+1)
            elif suspicious:
                tokens-=weight;action='CHALLENGE';reason='risk_challenge';failures=min(255,failures+1)
            else:
                tokens-=weight;action='PASS';reason='within_limits';failures=max(0,failures-1)
            self.subjects[key]=(tokens,now,failures)
            self.counts[action]+=1
            return FrictionDecision(action,reason)
    def _evict_one(self, now, scan=64):
        """Drop the oldest subject whose bucket has refilled completely: forgetting it changes nothing,
        because a new subject starts full too. A limited subject (attacker) is never forgotten (M1)."""
        for i,(key,(tokens,at,failures)) in enumerate(self.subjects.items()):
            if i>=scan:break
            if failures==0 and tokens+max(0,now-at)*self.refill>=self.capacity:
                del self.subjects[key];self.counts['EVICTIONS']+=1;return True
        return False
    def snapshot(self):
        with self.lock:return {'subjects':len(self.subjects),**self.counts.copy()}

class FrictionGateway:
    """Preflight wrapper around hardened signed gateway; no alternate allow path."""
    def __init__(self, gateway, friction):self.gateway=gateway;self.friction=friction
    def execute(self, request, ticket, *, suspicious=False):
        from hardened_gateway20 import Result
        if not isinstance(request,dict):return Result('DENY')
        tenant=request.get('tenant');agent=request.get('agent')
        d=self.friction.check(tenant,agent,suspicious=suspicious)
        if d.action!='PASS':return Result('DENY')
        return self.gateway.execute(request,ticket)
