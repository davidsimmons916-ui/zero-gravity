"""Zero Gravity v2.4 policy gateway (lab reference; no network or OS-level enforcement on its own).

v2.4 security changes (see CHANGELOG.md and the penetration test report):
  C1  every allowed action writes an intent record BEFORE it runs and a result record after, each in its own
      BEGIN IMMEDIATE transaction under a lock; if the intent can't be recorded, the action does not run
  C2  requests may carry source labels; a rule with allowed_sources refuses requests influenced by anything else
  C3  identity tokens carry a use limit (default 1) and may be bound to the holder process; lifetime 30 s default,
      120 s maximum; tokens can be revoked
  H1  audit heads can be sent to an external witness (evidence_witness.py); verification checks against it
  H3  the minimum policy version is also kept in a separate protected file (version_store)
  M2  requests with no valid identity are counted per minute, not written one row each; expired replay rows pruned
  L1  one canonical JSON form for the whole project (this module's canonical())
"""
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

MAX_TOKEN_TTL = 120
DEFAULT_TOKEN_TTL = 30
MAX_TOKEN_USES = 100
SOURCES = frozenset({'owner', 'system', 'tool', 'file', 'web', 'player', 'email', 'unknown'})
_TOKEN_BASE = {'sub', 'tenant', 'iss', 'aud', 'iat', 'exp', 'jti', 'uses'}
_RULE_BASE = {'tenant', 'principal', 'action', 'resource', 'effect'}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def unb64(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def sign_document(payload, private_key, key_id):
    envelope = {'key_id': key_id, 'payload': payload}
    return {**envelope, 'signature': b64(private_key.sign(canonical(envelope)))}


def verify_document(bundle, trusted_keys):
    try:
        if set(bundle) != {'key_id', 'payload', 'signature'} or not isinstance(bundle['key_id'], str):
            return False
        key = trusted_keys[bundle['key_id']]
        key.verify(unb64(bundle['signature']), canonical({'key_id': bundle['key_id'], 'payload': bundle['payload']}))
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return False


def witnessed_heads_match(witness, heads):
    """v2.7.0: the chain must still contain EVERY head the witness signed, not only the newest one.

    Checking only the newest head missed this attack: rewrite old records, recompute the chain, add one more
    record, and have that new head witnessed. The newest head then matches the rewritten chain. The older
    receipts do not, so compare them all. heads = {seq: digest} of the chain being verified."""
    receipts_for_log = getattr(witness, 'receipts_for_log', None)
    if receipts_for_log is None:
        return True                                   # a witness that keeps no receipts: newest-head check only
    for receipt in receipts_for_log():
        if not verify_document(receipt, witness.public_keys):
            return False
        p = receipt['payload']
        if p['seq'] and heads.get(p['seq']) != p['digest']:
            return False
    return True


AUDIT_VERIFIED, AUDIT_NO_RECEIPT_YET, AUDIT_UNCHECKED, AUDIT_FAILED = 'verified', 'no_receipt_yet', 'unchecked', 'failed'


def audit_result(status, reason, records=None, witnessed=None):
    """v2.7.2: one audit answer. records = records in the local chain; witnessed = newest sequence number the
    witness has signed (0 = none yet); unwitnessed = records with no receipt. None = not known."""
    return {'status': status, 'reason': reason, 'records': records, 'witnessed': witnessed,
            'unwitnessed': None if records is None or witnessed is None else max(records - witnessed, 0)}


def witness_status(witness, count, heads):
    """v2.7.2: compare an intact chain (count records, heads = {seq: digest}) with what the witness signed.

    'no_receipt_yet' is its own answer and it is NOT a pass: the witness holds no receipt for this log, so there
    is nothing outside the host to compare with. A brand-new system looks like this (records = 0). So does a
    host whose records nothing outside has ever vouched for (records > 0), and that one deserves a second look.
    Raises WitnessError exactly where verify_audit always has (witness unreachable, impostor, corrupted)."""
    seen = witness.latest()
    if seen is None:
        return audit_result(AUDIT_NO_RECEIPT_YET, 'NO_RECEIPT_YET', count, 0)
    if seen['seq'] > count:
        return audit_result(AUDIT_FAILED, 'RECORDS_MISSING', count, seen['seq'])
    if (seen['seq'] and heads.get(seen['seq']) != seen['digest']) or not witnessed_heads_match(witness, heads):
        return audit_result(AUDIT_FAILED, 'HISTORY_REWRITTEN', count, seen['seq'])
    return audit_result(AUDIT_VERIFIED, 'VERIFIED', count, seen['seq'])


def issue_token(private_key, key_id, principal, tenant, issuer, audience, ttl=DEFAULT_TOKEN_TTL, now=None,
                *, uses=1, holder=None):
    """holder = {'uid': int, 'pid': int, 'start': int} binds the token to one process (C3)."""
    now = int(time.time() if now is None else now)
    if not 1 <= ttl <= MAX_TOKEN_TTL:
        raise ValueError('ttl outside permitted range')
    if type(uses) is not int or not 1 <= uses <= MAX_TOKEN_USES:
        raise ValueError('uses outside permitted range')
    payload = {'sub': principal, 'tenant': tenant, 'iss': issuer, 'aud': audience, 'iat': now, 'exp': now + ttl,
               'jti': secrets.token_hex(16), 'uses': uses}
    if holder is not None:
        if not isinstance(holder, dict) or set(holder) != {'uid', 'pid', 'start'} or not _holder_ok(holder):
            raise ValueError('invalid holder')
        payload['cnf'] = dict(holder)
    return sign_document(payload, private_key, key_id)


def _holder_ok(h):
    """uid: a POSIX uid or a Windows SID string (v2.5); pid and start: integers."""
    uid = h.get('uid')
    uid_ok = (type(uid) is int and uid >= 0) or (isinstance(uid, str) and uid.startswith('S-1-') and len(uid) <= 184)
    return uid_ok and type(h.get('pid')) is int and type(h.get('start')) is int


def validate_token(token, trusted_keys, issuer, audience, now=None):
    if not verify_document(token, trusted_keys):
        return None
    p = token['payload']
    current = int(time.time() if now is None else now)
    if not isinstance(p, dict) or not (set(p) == _TOKEN_BASE or set(p) == _TOKEN_BASE | {'cnf'}):
        return None
    if any(not isinstance(p[k], str) or not p[k] or len(p[k]) > 256 for k in ('sub', 'tenant', 'iss', 'aud', 'jti')):
        return None
    if any(type(p[k]) is not int for k in ('iat', 'exp', 'uses')) or not 1 <= p['uses'] <= MAX_TOKEN_USES:
        return None
    if 'cnf' in p and (not isinstance(p['cnf'], dict) or set(p['cnf']) != {'uid', 'pid', 'start'} or not _holder_ok(p['cnf'])):
        return None
    if p['iss'] != issuer or p['aud'] != audience or p['iat'] > current + 5 or p['exp'] <= current or not 0 < p['exp'] - p['iat'] <= MAX_TOKEN_TTL:
        return None
    return p


def _valid_request(request):
    if not isinstance(request, dict) or not (set(request) == {'request_id', 'action', 'resource'}
                                             or set(request) == {'request_id', 'action', 'resource', 'sources'}):
        return False
    if not all(isinstance(request[k], str) and 0 < len(request[k]) <= 256 for k in ('request_id', 'action', 'resource')):
        return False
    if 'sources' in request:
        s = request['sources']
        if not isinstance(s, list) or not 1 <= len(s) <= 16 or any(x not in SOURCES for x in s):
            return False
    return True


class Gateway:
    def __init__(self, path, policy_bundle, policy_keys, token_keys, audit_signer, audit_key_id,
                 issuer='zg-issuer', audience='zg-gateway', now=None, *, version_store=None):
        if not verify_document(policy_bundle, policy_keys):
            raise ValueError('invalid policy signature')
        p = policy_bundle['payload']
        current = int(time.time() if now is None else now)
        if (not isinstance(p, dict) or set(p) != {'version', 'issued_at', 'expires_at', 'rules'}
            or type(p['version']) is not int or p['version'] < 1
            or type(p['issued_at']) is not int or type(p['expires_at']) is not int
            or p['issued_at'] > current + 5 or p['expires_at'] <= current
            or not isinstance(p['rules'], list) or len(p['rules']) > 1000):
            raise ValueError('invalid policy schema or validity')
        for rule in p['rules']:
            if (not isinstance(rule, dict) or not (set(rule) == _RULE_BASE or set(rule) == _RULE_BASE | {'allowed_sources'})
                or rule['effect'] not in ('ALLOW', 'DENY') or any(not isinstance(rule[k], str) or not rule[k] for k in ('tenant', 'principal', 'action', 'resource'))):
                raise ValueError('invalid policy rule')
            if 'allowed_sources' in rule and (not isinstance(rule['allowed_sources'], list) or not rule['allowed_sources']
                                              or any(x not in SOURCES for x in rule['allowed_sources'])):
                raise ValueError('invalid policy rule')
        # H3: the minimum version also lives outside the state database.
        self.version_store = Path(version_store) if version_store else None
        floor = self._stored_floor()
        if p['version'] < floor:
            raise ValueError('policy rollback')
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        self.db.execute('PRAGMA busy_timeout=5000')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value INTEGER NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS replay (jti TEXT, request_id TEXT, exp INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(jti,request_id))')
        self.db.execute('CREATE TABLE IF NOT EXISTS token_uses (jti TEXT PRIMARY KEY, used INTEGER NOT NULL, exp INTEGER NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS revoked (jti TEXT PRIMARY KEY, exp INTEGER NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS anonymous (minute INTEGER PRIMARY KEY, count INTEGER NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS policy_pins (version INTEGER PRIMARY KEY, digest TEXT NOT NULL)')
        old = self.db.execute("SELECT value FROM state WHERE name='policy_version'").fetchone()
        if old and p['version'] < old[0]:
            raise ValueError('policy rollback')
        policy_digest = digest(policy_bundle)
        pinned = self.db.execute('SELECT digest FROM policy_pins WHERE version=?', (p['version'],)).fetchone()
        if pinned and pinned[0] != policy_digest:
            raise ValueError('policy version equivocation')
        self.db.execute('INSERT OR IGNORE INTO policy_pins(version,digest) VALUES (?,?)', (p['version'], policy_digest))
        self.db.execute("INSERT INTO state(name,value) VALUES ('policy_version',?) ON CONFLICT(name) DO UPDATE SET value=max(value,excluded.value)", (p['version'],))
        self._store_floor(p['version'])
        self.policy = p
        self.token_keys = token_keys
        self.audit_signer = audit_signer
        self.audit_key_id = audit_key_id
        self.issuer, self.audience = issuer, audience
        self.operations = {('repository.read', 'repo://demo'): lambda: {'files': ['README.md', 'src/main.py']}}
        self._calls = 0
        self.require_reserve = False      # set by pipeline.ZeroGravity: direct calls that skip it are refused (H2)

    # ---- H3: protected minimum-version record -------------------------------------------------------
    def _stored_floor(self):
        if not self.version_store or not self.version_store.exists():
            return 0
        try:
            v = json.loads(self.version_store.read_text())['min_version']
            if type(v) is not int:
                raise ValueError
            return v
        except (ValueError, KeyError, TypeError, OSError):
            raise ValueError('policy version store unreadable')

    def _store_floor(self, version):
        if not self.version_store:
            return
        if version > self._stored_floor():
            tmp = self.version_store.with_suffix('.tmp')
            tmp.write_text(json.dumps({'min_version': version}))
            os.replace(tmp, self.version_store)

    # ---- decisions -------------------------------------------------------------------------------------
    def revoke(self, jti, exp):
        with self._lock:
            self.db.execute('INSERT OR IGNORE INTO revoked(jti,exp) VALUES (?,?)', (jti, int(exp)))

    def handle(self, token, request, now=None, *, peer=None, reserve=None):
        """Decide, and run the operation for an ALLOW.
        peer    = {'uid','pid','start'} of the caller, required for holder-bound tokens (C3)
        reserve = callable(identity, request) -> bool, run after ALLOW and before the action (budget, H2)"""
        current = int(time.time() if now is None else now)
        with self._lock:
            self._calls += 1
            if self._calls % 256 == 0:
                self._prune(current)
            identity = validate_token(token, self.token_keys, self.issuer, self.audience, current)
            base = {'decision': 'DENY', 'policy_version': self.policy['version']}
            if not identity:
                try:
                    self.db.execute('INSERT INTO anonymous(minute,count) VALUES (?,1) ON CONFLICT(minute) DO UPDATE SET count=count+1',
                                    (current // 60,))
                except sqlite3.Error:
                    pass
                return dict(base, reason='UNAUTHENTICATED')
            try:
                self.db.execute('BEGIN IMMEDIATE')
            except sqlite3.Error:
                return dict(base, reason='AUDIT_UNAVAILABLE')
            try:
                result, operation = self._decide(identity, request, current, peer, reserve)
                event = self._event(current, identity, request, result)
                if operation is not None:
                    event['phase'] = 'INTENT'
                self._record(event)
                self.db.execute('COMMIT')
            except Exception:
                if self.db.in_transaction:
                    self.db.execute('ROLLBACK')
                return dict(base, reason='AUDIT_UNAVAILABLE')       # C1: no record, no action
        if operation is None:
            return result
        try:
            output = operation()
            final = dict(result, output=output)
        except Exception:
            final = dict(base, reason='OPERATION_FAILED')
        with self._lock:
            try:
                self.db.execute('BEGIN IMMEDIATE')
                event = self._event(current, identity, request, final)
                event['phase'] = 'RESULT'
                self._record(event)
                self.db.execute('COMMIT')
            except Exception:
                if self.db.in_transaction:
                    self.db.execute('ROLLBACK')
                final = dict(final, audit='RESULT_NOT_RECORDED')     # the intent record still shows it ran
        return final

    def _decide(self, identity, request, current, peer, reserve):
        base = {'decision': 'DENY', 'policy_version': self.policy['version']}
        if not _valid_request(request):
            return dict(base, reason='INVALID_REQUEST'), None
        if self.db.execute('SELECT 1 FROM revoked WHERE jti=?', (identity['jti'],)).fetchone():
            return dict(base, reason='REVOKED'), None
        if 'cnf' in identity and (not isinstance(peer, dict) or {k: peer.get(k) for k in ('uid', 'pid', 'start')} != identity['cnf']):
            return dict(base, reason='HOLDER_MISMATCH'), None
        try:
            self.db.execute('INSERT INTO replay(jti,request_id,exp) VALUES (?,?,?)', (identity['jti'], request['request_id'], identity['exp']))
        except sqlite3.IntegrityError:
            return dict(base, reason='REPLAY'), None
        row = self.db.execute('SELECT used FROM token_uses WHERE jti=?', (identity['jti'],)).fetchone()
        if row and row[0] >= identity['uses']:
            return dict(base, reason='REPLAY'), None            # C3: token use limit reached
        self.db.execute('INSERT INTO token_uses(jti,used,exp) VALUES (?,1,?) ON CONFLICT(jti) DO UPDATE SET used=used+1',
                        (identity['jti'], identity['exp']))
        if self.policy['expires_at'] <= current:
            return dict(base, reason='POLICY_EXPIRED'), None
        matches = [r for r in self.policy['rules'] if all(r[k] == v for k, v in (
            ('tenant', identity['tenant']), ('principal', identity['sub']), ('action', request['action']), ('resource', request['resource'])))]
        if any(r['effect'] == 'DENY' for r in matches):
            return dict(base, reason='EXPLICIT_DENY'), None
        allows = [r for r in matches if r['effect'] == 'ALLOW']
        if not allows:
            return dict(base, reason='DEFAULT_DENY'), None
        sources = set(request.get('sources', ['unknown']))
        if not any('allowed_sources' not in r or sources <= set(r['allowed_sources']) for r in allows):
            return dict(base, reason='UNTRUSTED_SOURCE'), None         # C2
        operation = self.operations.get((request['action'], request['resource']))
        if not operation:
            return dict(base, reason='NO_IMPLEMENTED_OPERATION'), None
        if reserve is None and self.require_reserve:
            return dict(base, reason='NOT_VIA_PIPELINE'), None
        if reserve is not None and not reserve(identity, request):
            return dict(base, reason='BUDGET_EXCEEDED'), None
        return {'decision': 'ALLOW', 'reason': 'EXPLICIT_ALLOW', 'policy_version': self.policy['version']}, operation

    def _event(self, current, identity, request, result):
        return {'time': current, 'principal': identity['sub'], 'tenant': identity['tenant'],
                'request_id': request.get('request_id') if isinstance(request, dict) else None,
                'action': request.get('action') if isinstance(request, dict) else None,
                'decision': result['decision'], 'reason': result['reason'], 'policy_version': self.policy['version']}

    def _record(self, event):
        """Caller holds the lock and an open transaction."""
        last = self.db.execute('SELECT seq,digest FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        seq, prev = (last[0] + 1, last[1]) if last else (1, 'GENESIS')
        body = {'seq': seq, 'prev': prev, 'event': event}
        self.db.execute('INSERT INTO audit(seq,body,digest) VALUES (?,?,?)', (seq, canonical(body).decode(), digest(body)))

    def _prune(self, current):
        try:
            self.db.execute('DELETE FROM replay WHERE exp < ?', (current - 5,))
            self.db.execute('DELETE FROM token_uses WHERE exp < ?', (current - 5,))
            self.db.execute('DELETE FROM revoked WHERE exp < ?', (current - 5,))
            self.db.execute('DELETE FROM anonymous WHERE minute < ?', (current // 60 - 7 * 24 * 60,))
        except sqlite3.Error:
            pass

    def anonymous_failures(self, minutes=60, now=None):
        current = int(time.time() if now is None else now)
        with self._lock:
            row = self.db.execute('SELECT coalesce(sum(count),0) FROM anonymous WHERE minute >= ?', (current // 60 - minutes,)).fetchone()
        return row[0]

    # ---- evidence --------------------------------------------------------------------------------------
    def head(self):
        """Unsigned chain head; send it to an external witness (H1)."""
        with self._lock:
            last = self.db.execute('SELECT seq,digest FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        return {'seq': last[0] if last else 0, 'digest': last[1] if last else 'GENESIS'}

    def checkpoint(self):
        """Local signed checkpoint (kept for compatibility). The signer key should NOT live in this process:
        prefer head() + evidence_witness.Witness running under its own account."""
        return sign_document(self.head(), self.audit_signer, self.audit_key_id)

    def _chain(self):
        prev, count, heads = 'GENESIS', 0, {}
        with self._lock:
            rows = self.db.execute('SELECT seq,body,digest FROM audit ORDER BY seq').fetchall()
        for seq, body, d in rows:
            try:
                item = json.loads(body)
                if seq != count + 1 or item['seq'] != seq or item['prev'] != prev or digest(item) != d:
                    return None
            except (ValueError, KeyError, TypeError):
                return None
            prev, count = d, seq
            heads[seq] = d
        return count, prev, heads

    def audit_status(self, checkpoint=None, audit_keys=None, *, witness=None):
        """v2.7.2: what verify_audit found and why, as audit_result(...). status is one of:
          'verified'        every check that was asked for passed
          'no_receipt_yet'  chain intact, but the witness holds no receipt for this log yet. Not a pass.
          'unchecked'       chain intact, but no checkpoint and no witness were given to compare with. Not a pass.
          'failed'          chain broken, checkpoint mismatch, records missing, or history rewritten
        A 'verified' answer still reports 'unwitnessed': the newest records that have no receipt yet, which
        the witness cannot protect (the stated limit of any witness: GAP_REPORT.md, family C)."""
        chain = self._chain()
        if chain is None:
            return audit_result(AUDIT_FAILED, 'CHAIN_BROKEN')
        count, prev, heads = chain
        if checkpoint is not None:
            if not verify_document(checkpoint, audit_keys or {}) or checkpoint['payload'] != {'seq': count, 'digest': prev}:
                return audit_result(AUDIT_FAILED, 'CHECKPOINT_MISMATCH', count)
        if witness is not None:
            return witness_status(witness, count, heads)
        if checkpoint is None:
            return audit_result(AUDIT_UNCHECKED, 'NOTHING_TO_CHECK_AGAINST', count)
        return audit_result(AUDIT_VERIFIED, 'VERIFIED', count)

    def verify_audit(self, checkpoint=None, audit_keys=None, *, witness=None):
        """Chain must be intact; it must match the signed checkpoint if given, and it must contain every head
        the external witness has seen (catches tail truncation and rewrites even with a fresh checkpoint).
        True only when audit_status(...) says 'verified'; audit_status tells you why when it is not (v2.7.2)."""
        return self.audit_status(checkpoint, audit_keys, witness=witness)['status'] == AUDIT_VERIFIED

    def close(self):
        self.db.close()


def demo():
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    pubs = [{f'key-{i}': key.public_key()} for i, key in enumerate(keys)]
    now = int(time.time())
    policy = sign_document({'version': 3, 'issued_at': now, 'expires_at': now + 3600, 'rules': [
        {'tenant': 'demo', 'principal': 'reader', 'action': 'repository.read', 'resource': 'repo://demo', 'effect': 'ALLOW'}]}, keys[0], 'key-0')
    gateway = Gateway(':memory:', policy, pubs[0], pubs[1], keys[2], 'key-2')
    token = issue_token(keys[1], 'key-1', 'reader', 'demo', 'zg-issuer', 'zg-gateway', now=now, uses=3)
    for action, rid in [('repository.read', 'one'), ('repository.write', 'two'), ('repository.read', 'one')]:
        print(gateway.handle(token, {'request_id': rid, 'action': action, 'resource': 'repo://demo'}, now=now))
    print('Signed audit checkpoint valid:', gateway.verify_audit(gateway.checkpoint(), pubs[2]))
    gateway.close()


if __name__ == '__main__':
    demo()
