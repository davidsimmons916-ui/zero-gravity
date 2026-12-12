"""Signed single-use passes bound to ONE action, ONE agent and the HUMAN it acts for.

Adds the market-standard 'on behalf of whom' binding (agent identity + principal) on top
of v2.3's request-bound tickets. A pass is useless for any other request, any other
person, any other session, after ~seconds, after one use, after its session is revoked,
or after its signing key is rotated out.
"""
import hashlib, secrets, sqlite3, threading, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import canonical, sign_document, verify_document

FIELDS = {'kind', 'agent', 'principal', 'session', 'action', 'resource', 'request_digest', 'iat', 'exp', 'nonce'}
MAX_TTL = 30


def request_digest(request):
    return hashlib.sha256(canonical(request)).hexdigest()


class PassAuthority:
    """Issues passes and owns key rotation. Keep this process OUTSIDE the agent's box."""
    def __init__(self, clock=time.time):
        self.clock = clock
        self._lock = threading.Lock()
        self.rotate()

    def rotate(self):
        with self._lock:
            self.key = Ed25519PrivateKey.generate()
            self.key_id = 'pa-' + secrets.token_hex(6)
            return self.key_id, self.key.public_key()

    def current(self):
        return self.key_id, self.key.public_key()

    def revoke_session(self, session):
        """In-process authority keeps no session state; the verifier's revoke list does the work."""
        return {'revoked': session}

    def issue(self, *, agent, principal, session, action, resource, request, ttl=10, approval=None):
        """`approval` is checked by RemotePassAuthority (pass_service.py). This in-process
        authority is for unit tests and local development only; public mode refuses it."""
        if not 1 <= ttl <= MAX_TTL:
            raise ValueError('ttl out of range')
        for v in (agent, principal, session, action, resource):
            if not isinstance(v, str) or not v or len(v) > 128:
                raise ValueError('invalid binding field')
        now = int(self.clock())
        with self._lock:
            return sign_document({'kind': 'zg-pass-v1', 'agent': agent, 'principal': principal,
                                  'session': session, 'action': action, 'resource': resource,
                                  'request_digest': request_digest(request), 'iat': now,
                                  'exp': now + ttl, 'nonce': secrets.token_hex(16)}, self.key, self.key_id)


class PassVerifier:
    def __init__(self, db_path, clock=time.time):
        self.clock = clock
        self.trusted = {}
        self.revoked_sessions = set()
        self.db = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
        self.db.execute('CREATE TABLE IF NOT EXISTS used (nonce TEXT PRIMARY KEY, exp INTEGER)')
        self._lock = threading.Lock()

    def trust_only(self, key_id, public_key):
        """Key rotation: old keys stop working immediately."""
        self.trusted = {key_id: public_key}

    def revoke_session(self, session):
        self.revoked_sessions.add(session)

    def verify(self, token, *, agent, principal, session, action, resource, request):
        """Returns the payload if valid and consumes it; None otherwise (fail closed)."""
        try:
            if not verify_document(token, self.trusted):
                return None
            p = token['payload']
            if not isinstance(p, dict) or set(p) != FIELDS or p['kind'] != 'zg-pass-v1':
                return None
            now = int(self.clock())
            if type(p['exp']) is not int or type(p['iat']) is not int:
                return None
            if p['exp'] < now or p['iat'] > now + 2 or p['exp'] - p['iat'] > MAX_TTL:
                return None
            expected = {'agent': agent, 'principal': principal, 'session': session,
                        'action': action, 'resource': resource, 'request_digest': request_digest(request)}
            if any(p[k] != v for k, v in expected.items()):
                return None
            if session in self.revoked_sessions:
                return None
            with self._lock:
                self.db.execute('DELETE FROM used WHERE exp < ?', (now - 60,))  # prune
                self.db.execute('INSERT INTO used VALUES (?,?)', (p['nonce'], p['exp']))
            return p
        except (sqlite3.IntegrityError, KeyError, TypeError, ValueError):
            return None
