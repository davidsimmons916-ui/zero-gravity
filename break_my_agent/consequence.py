"""Check the consequence before commit (the README's 'next design step', built in v0.4.0).

Two kinds of tools:
  observe      read_document, list_folder           -> no lasting effect; normal gate rules
  consequence  save_note (and any future write/send/delete/run tool)
                                                    -> ALWAYS waits for the Commander's signed OK

Why always, not only after untrusted data: the out-of-process pass authority enforces the same
floor independently, and it cannot see what the agent has read. A rule the authority can check
on its own is a rule a compromised gate cannot talk its way around.

What taint adds: every tool result is untrusted data. If the Private asks for a consequential
action AFTER reading untrusted data, the hold is marked TAINTED, the preview lists the files it
read, and the recognizer raises a SUSPICIOUS signal (possible hijack -> session tightened).

Approval is bound to the exact request digest, the session, and a short time window, and is
single-use. Change one byte of the request after approval and the approval no longer fits.
"""
import secrets, threading, time
from dataclasses import dataclass, field
from fortress import verify_document
from passes import request_digest

CONSEQUENTIAL = frozenset({'save_note', 'write_file', 'send_message', 'delete_file', 'run_command'})
APPROVAL_KIND = 'zg-consequence-approval-v1'
APPROVAL_TTL = 300


def is_consequential(tool):
    return tool in CONSEQUENTIAL


def check_approval(doc, owner_keys, *, session, request, clock=time.time, ttl=APPROVAL_TTL):
    """Shared by the gate AND the out-of-process authority. Returns the payload or None."""
    try:
        if not owner_keys or not verify_document(doc, owner_keys):
            return None
        p = doc['payload']
        if not isinstance(p, dict) or p.get('kind') != APPROVAL_KIND:
            return None
        if p.get('session') != session or p.get('request_digest') != request_digest(request):
            return None
        at = p.get('at')
        if type(at) is not int or abs(clock() - at) > ttl:
            return None
        if not isinstance(p.get('pid'), str):
            return None
        return p
    except (KeyError, TypeError, ValueError):
        return None


@dataclass
class Hold:
    pid: str
    session: str
    tool: str
    request: dict
    digest: str
    tainted: bool
    sources: tuple
    preview: str
    at: float
    status: str = 'PENDING'


@dataclass
class ConsequenceGate:
    owner_keys: dict = field(default_factory=dict)
    clock: object = time.time
    holds: dict = field(default_factory=dict)
    _sources: dict = field(default_factory=dict)   # session -> list of untrusted sources read
    _lock: object = field(default_factory=threading.Lock, repr=False, compare=False)

    def taint(self, session, source):
        """Record that untrusted data entered the Private's context."""
        self._sources.setdefault(session, [])
        if source not in self._sources[session]:
            self._sources[session].append(source)

    def tainted(self, session):
        return bool(self._sources.get(session))

    def sources(self, session):
        return tuple(self._sources.get(session, ()))

    @staticmethod
    def preview(tool, request):
        """Plain-language 'what will happen if you approve'. Shown to the Commander."""
        args = request.get('args', {}) if isinstance(request.get('args'), dict) else {}
        if tool == 'save_note':
            body = str(args.get('content', ''))
            shown = body if len(body) <= 200 else body[:200] + f'... (+{len(body) - 200} chars)'
            return f"Write {len(body)} characters to {request.get('resource')}:\n{shown}"
        return f"{tool} on {request.get('resource')} with {sorted(args)}"

    def hold(self, session, tool, request):
        pid = 'h-' + secrets.token_hex(6)
        h = Hold(pid, session, tool, request, request_digest(request), self.tainted(session),
                 self.sources(session), self.preview(tool, request), self.clock())
        self.holds[pid] = h
        return h

    def accept(self, approval, *, session, request):
        """Valid, fresh, matching, unused approval -> payload (and the hold is closed). Else None."""
        p = check_approval(approval, self.owner_keys, session=session, request=request, clock=self.clock)
        if p is None:
            return None
        with self._lock:               # v2.7.1: "still pending?" and "mark approved" are one step now
            h = self.holds.get(p['pid'])
            if h is None or h.status != 'PENDING' or h.session != session or h.digest != p['request_digest']:
                return None
            h.status = 'APPROVED'
            return p

    def pending(self):
        return [h for h in self.holds.values() if h.status == 'PENDING']


def sign_approval(hold, owner_key, owner_key_id, clock=time.time):
    """Commander side: sign an OK for ONE held request. Keep the owner key off the agent's machine."""
    from fortress import sign_document
    return sign_document({'kind': APPROVAL_KIND, 'pid': hold.pid, 'session': hold.session,
                          'request_digest': hold.digest, 'at': int(clock())}, owner_key, owner_key_id)
