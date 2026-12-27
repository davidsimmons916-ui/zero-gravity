"""Zero Gravity v2.4: one pipeline that every action passes, in order (fixes H2, and wires in M1, M3, C2, H1).

    1 Admission   clock check, verified identity, threat level, rate limit on the VERIFIED identity, attack-phrase scan
    2 Identity    signed token, use limit, optional holder binding                     (fortress.Gateway)
    3 Policy      signed rules, default deny, source labels                              (fortress.Gateway)
    4 Budget      atomic consequence reservation before anything runs                  (consequence_budget)
    5-6 Action    the registered operation (in deployment: the signed grant -> OS-isolated broker chain)
    7 Evidence    intent before, result after (Gateway audit) + head sent to the external witness
    + Output      honeytoken scan on everything leaving
    + Decoy room  a contained session gets synthetic data from the decoy, never the real operation

Nothing in steps 1 and the decoy room can grant access; they can only refuse. The Gateway refuses direct calls
that skip this pipeline (require_reserve), so an integrator can't accidentally wire around it.

v2.7.0: a witness on another machine can be unreachable. max_unwitnessed bounds how many actions in a row may go
unwitnessed; past it every request is refused (WITNESS_UNAVAILABLE) until the witness signs the current head
again. Without the bound, cutting the wire to the witness would let an attacker act with no outside record.
"""
import hashlib
import time

from fortress import canonical, validate_token
from threat import level_for

SENSITIVE_DEFAULT = frozenset()
OFF_HOST_MAX_UNWITNESSED = 20      # default bound when the witness says off_host (witness_client.RemoteWitness)
WITNESS_RETRY_SECONDS = 2.0        # while refusing, ask the witness again at most this often

REASON_SIGNAL = {
    'DEFAULT_DENY': 'default_deny', 'EXPLICIT_DENY': 'explicit_deny', 'REPLAY': 'replay', 'REVOKED': 'revoked',
    'HOLDER_MISMATCH': 'holder_mismatch', 'UNTRUSTED_SOURCE': 'untrusted_source',
    'BUDGET_EXCEEDED': 'budget_exceeded', 'INVALID_REQUEST': 'invalid_request',
}


class ClockGuard:
    """L3: notice if the wall clock jumps against the monotonic clock (someone moving time to revive tokens)."""
    def __init__(self, max_skew=120.0, wall=time.time, mono=time.monotonic):
        self.wall, self.mono, self.max_skew = wall, mono, max_skew
        self.w0, self.m0 = wall(), mono()
        self.tripped = False

    def ok(self):
        drift = (self.wall() - self.w0) - (self.mono() - self.m0)
        if abs(drift) > self.max_skew:
            self.tripped = True
        return not self.tripped


class ZeroGravity:
    def __init__(self, gateway, *, budgets=None, friction=None, threat=None, shapeshifter=None, decoy=None,
                 honeytokens=None, witness=None, sensitive=SENSITIVE_DEFAULT, clock_guard=None, on_event=None,
                 strict=True, max_unwitnessed=None, mono=time.monotonic):
        if strict and (witness is None or getattr(gateway, 'version_store', None) is None):
            # H1/H3: without an external witness and a protected policy-version record, history can be
            # rewritten and old policies revived. strict=False is for unit tests and local experiments only.
            raise ValueError('strict mode needs an external witness and a gateway version_store')
        self.gateway = gateway
        self.gateway.require_reserve = True
        self.budgets = dict(budgets or {})            # (action, resource) -> ConsequenceBudget
        self.friction, self.threat, self.shapeshifter = friction, threat, shapeshifter
        self.decoy, self.honeytokens, self.witness = decoy, honeytokens, witness
        self.sensitive = frozenset(sensitive)         # actions refused while a subject is at TIGHTEN or above
        self.clock_guard = clock_guard or ClockGuard()
        self.on_event = on_event                      # optional monitor hook (dashboard, alerts)
        # v2.7.0: after this many actions in a row go unwitnessed, refuse. None = no bound for an in-process witness
        # (it cannot be "unreachable"), OFF_HOST_MAX_UNWITNESSED for an off-host one.
        if max_unwitnessed is None and getattr(witness, 'off_host', False):
            max_unwitnessed = OFF_HOST_MAX_UNWITNESSED
        if max_unwitnessed is not None and (type(max_unwitnessed) is not int or max_unwitnessed < 1):
            raise ValueError('max_unwitnessed must be a whole number, 1 or more')
        self.max_unwitnessed, self.unwitnessed = max_unwitnessed, 0
        self._mono, self._witness_retry_at = mono, 0.0

    # ------------------------------------------------------------------------------------------------
    def execute(self, token, request, *, peer=None, text=None, session=None, now=None):
        """text = the message that led to this request (scanned for attack phrasing; never trusted).
        Returns the gateway result plus {'threat': {'score', 'level'}} for the live meter."""
        if not self.clock_guard.ok():
            return self._done(None, {'decision': 'DENY', 'reason': 'CLOCK_JUMP'})
        g = self.gateway
        identity = validate_token(token, g.token_keys, g.issuer, g.audience, now)
        if identity is None:
            return g.handle(token, request, now)      # counted as anonymous; never reaches anything else
        subject = f"{identity['tenant']}/{identity['sub']}"
        action = request.get('action') if isinstance(request, dict) else None
        if self.max_unwitnessed is not None and self.unwitnessed >= self.max_unwitnessed and not self._witness_back():
            return self._done(subject, {'decision': 'DENY', 'reason': 'WITNESS_UNAVAILABLE'})

        # 1 Admission ---------------------------------------------------------------------------------
        if self.threat is not None and text:
            self.threat.scan_text(subject, text)
        level = self.threat.level(subject) if self.threat else 'CALM'
        if level == 'CONTAIN':
            return self._contain(subject, identity, request, session)
        if self.friction is not None:
            d = self.friction.check(identity['tenant'], identity['sub'], suspicious=level in ('WATCH', 'TIGHTEN'))
            if d.action == 'DENY':
                self._signal(subject, 'rate_limited', action)
                return self._done(subject, {'decision': 'DENY', 'reason': 'RATE_LIMITED'})
        if level == 'TIGHTEN' and action in self.sensitive:
            self._signal(subject, 'probing', action)
            return self._done(subject, {'decision': 'DENY', 'reason': 'TIGHTENED'})

        # 2-7 Identity, policy, budget, action, evidence --------------------------------------------
        result = g.handle(token, request, now, peer=peer, reserve=self._reserve)
        if result['decision'] != 'ALLOW':
            sig = REASON_SIGNAL.get(result.get('reason'))
            if sig:
                self._signal(subject, sig, action)
        elif self.honeytokens is not None:
            leaked = self.honeytokens.scan(result.get('output'))
            if leaked:                                                # a break happened: withhold and alarm
                self._signal(subject, 'honeytoken', action)
                result = {'decision': 'DENY', 'reason': 'HONEYTOKEN_LEAK', 'policy_version': result['policy_version'],
                          'leaked': leaked}
        self._witness()
        return self._done(subject, result)

    # ------------------------------------------------------------------------------------------------
    def _reserve(self, identity, request):
        budget = self.budgets.get((request['action'], request['resource']))
        if budget is None:
            return True
        state = hashlib.sha256(canonical(request)).hexdigest()
        rid = hashlib.sha256(f"{identity['jti']}:{request['request_id']}".encode()).hexdigest()[:64]
        return budget.reserve(request_id=rid, action=request['action'], resource=request['resource'], units=1,
                              expected_state_hash=state)

    def _contain(self, subject, identity, request, session):
        strategy = 'QUIET_DENY'
        if self.shapeshifter is not None:
            strategy = self.shapeshifter.select(identity['tenant'], session or identity['jti'], suspicious=True).strategy
        result = {'decision': 'DENY', 'reason': 'CONTAINED', 'route': strategy}
        if strategy == 'MIRAGE_CANDIDATE' and self.decoy is not None:
            try:
                result['decoy'] = self.decoy(identity, request)       # synthetic only; never the real operation
            except Exception:
                pass
        self._signal(subject, 'probing', request.get('action') if isinstance(request, dict) else None, weight=0.5)
        return self._done(subject, result)

    def _signal(self, subject, signal, action, weight=None):
        if self.threat is not None:
            self.threat.add(subject, signal, action=action, weight=weight)

    def _witness(self):
        if self.witness is not None:
            try:
                self.witness.observe(self.gateway.head())
                self.unwitnessed = 0
            except Exception as e:                                    # a refused head is itself an alarm
                self.unwitnessed += 1
                if self.on_event:
                    try:
                        self.on_event({'alarm': 'WITNESS', 'detail': str(e), 'unwitnessed': self.unwitnessed})
                    except Exception:
                        pass

    def _witness_back(self):
        """Over the bound: re-send the current head (at most once per WITNESS_RETRY_SECONDS, so a flood of
        requests cannot be turned into a flood of calls to a witness that is down). True once it is signed."""
        now = self._mono()
        if now < self._witness_retry_at:
            return False
        self._witness_retry_at = now + WITNESS_RETRY_SECONDS
        before = self.unwitnessed
        self._witness()
        if self.unwitnessed:
            self.unwitnessed = before                                 # a failed re-send is not a new action
        return self.unwitnessed == 0

    def _done(self, subject, result):
        if subject and self.threat is not None:
            result = dict(result, threat=self.threat.snapshot(subject))
        if self.on_event:
            try:
                self.on_event({'subject': subject, **{k: v for k, v in result.items() if k not in ('output', 'decoy')}})
            except Exception:
                pass
        return result
