"""External audit witness: ONE witness for every Zero Gravity log (v2.4 H1; unified in v2.6.2).

Run this under a DIFFERENT OS account from the gateway, ideally on a different machine. It holds the checkpoint
signing key; the gateway never sees it. It keeps one witnessed history per named log:

  'gateway'          fortress.Gateway / pipeline.ZeroGravity    head() sent after each action      observe()
  'hardened'         hardened_gateway20.HardenedGateway         head() sent after each action      observe()
  'break_my_agent'   break_my_agent evidence ledger             checkpoint + the new events        observe_extension()

observe(head): sign a head; refuse rollback (lower seq) and equivocation (same seq, different digest).
observe_extension(checkpoint, new_events, ledger_keys): the stricter mode (from the Break My Agent pack): the ledger
must PROVE the new head extends the last witnessed one by sending every new event. Rollback, fork, gap and rewrite
are refused before anything is signed.

Every signed head is also written to an optional write-once `receipts` store (witness store with put_once /
list_records: break_my_agent/witness.WriteOnceDir locally, break_my_agent/witness_store_s3.S3ObjectLockStore for
storage nobody can delete). If the witness database is lost, it rebuilds from those receipts on start.

Verification (Gateway.verify_audit(witness=...), HardenedGateway.verify_audit(witness=...), and
break_my_agent.witness.audit_export) then requires each log to still contain its latest witnessed head:
  - deleting the newest records is caught (the chain is shorter than what the witness saw)
  - rewriting history and recomputing the chain is caught (the digest at the witnessed sequence changes)
An attacker would need to compromise both accounts (or both machines), and with an object-locked receipt store,
the storage account as well.
"""
import hashlib
import json
import re
import sqlite3
import threading
import time

from fortress import canonical, sign_document, verify_document

RECEIPT_KIND = 'zg-witness-v1'
LOG_NAME = re.compile(r'^[a-z][a-z0-9_]{0,31}$')
GENESIS = 'GENESIS'


class WitnessError(Exception):
    """kind: rollback | fork | gap | rewrite | bad_signature | bad_format | invalid | corrupted"""
    def __init__(self, message, kind='invalid'):
        super().__init__(message)
        self.kind = kind
        self.detail = message


def _chain(events, start_prev, start_seq):
    """Verify a contiguous run of exported evidence events. Returns the final digest or None."""
    prev = start_prev
    for offset, event in enumerate(events):
        seq = start_seq + offset
        if not isinstance(event, dict) or set(event) != {'seq', 'body', 'digest'}:
            return None
        body = event['body']
        if not isinstance(body, dict) or event['seq'] != seq or body.get('seq') != seq or body.get('prev') != prev:
            return None
        if hashlib.sha256(canonical(body)).hexdigest() != event['digest']:
            return None
        prev = event['digest']
    return prev


class Witness:
    def __init__(self, path, signing_key, key_id, *, log_name='gateway', receipts=None, clock=time.time,
                 _shared=None):
        if not LOG_NAME.match(log_name):
            raise ValueError('log_name: lowercase letters, digits, underscore')
        self._key, self.key_id, self.log_name = signing_key, key_id, log_name
        self.receipts, self.clock = receipts, clock
        if _shared is not None:                       # sibling view from for_log(): same db, lock, key
            self.db, self._lock = _shared
            return
        self._lock = threading.Lock()
        self.db = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS heads (log TEXT, seq INTEGER, digest TEXT NOT NULL, signed TEXT NOT NULL, PRIMARY KEY(log, seq))')
        if receipts is not None and self.db.execute('SELECT count(*) FROM heads').fetchone()[0] == 0:
            self._rebuild_from_receipts()

    # ------------------------------------------------------------------------------------------ views
    def for_log(self, log_name):
        """Same witness (key, database, receipt store), another log."""
        return Witness(None, self._key, self.key_id, log_name=log_name, receipts=self.receipts, clock=self.clock,
                       _shared=(self.db, self._lock))

    @property
    def public_keys(self):
        return {self.key_id: self._key.public_key()}

    # ------------------------------------------------------------------------------------------ signing
    def _sign_and_store(self, seq, digest, extra=None):
        payload = {'kind': RECEIPT_KIND, 'log': self.log_name, 'seq': seq, 'digest': digest,
                   'witnessed_at': int(self.clock()), **(extra or {})}
        signed = sign_document(payload, self._key, self.key_id)
        if self.receipts is not None:                 # write-once copy first: no receipt, no witnessing
            self.receipts.put_once(f'{self.log_name}-{seq:012d}.json', canonical(signed))
        self.db.execute('INSERT INTO heads VALUES (?,?,?,?)', (self.log_name, seq, digest, canonical(signed).decode()))
        return signed

    def _top(self):
        row = self.db.execute('SELECT seq, digest FROM heads WHERE log=? ORDER BY seq DESC LIMIT 1',
                              (self.log_name,)).fetchone()
        return (row[0], row[1]) if row else (0, GENESIS)

    def observe(self, head):
        """Sign and store a head. Refuses rollback (lower seq) and equivocation (same seq, different digest)."""
        if not isinstance(head, dict) or set(head) != {'seq', 'digest'} or type(head['seq']) is not int or head['seq'] < 0 \
                or not isinstance(head['digest'], str):
            raise WitnessError('invalid head', 'bad_format')
        with self._lock:
            top = self.db.execute('SELECT max(seq) FROM heads WHERE log=?', (self.log_name,)).fetchone()[0]
            if top is not None and head['seq'] < top:
                raise WitnessError(f'rollback: head {head["seq"]} is behind witnessed {top}', 'rollback')
            same = self.db.execute('SELECT digest, signed FROM heads WHERE log=? AND seq=?',
                                   (self.log_name, head['seq'])).fetchone()
            if same:
                if same[0] != head['digest']:
                    raise WitnessError(f'equivocation at seq {head["seq"]}: history was rewritten', 'fork')
                return json.loads(same[1])
            return self._sign_and_store(head['seq'], head['digest'])

    def observe_extension(self, checkpoint, new_events, ledger_keys):
        """Co-sign a ledger checkpoint only if new_events prove it extends witnessed history.
        Returns the receipt, or None when nothing new was written."""
        if not verify_document(checkpoint, ledger_keys):
            raise WitnessError('checkpoint not signed by a trusted ledger key', 'bad_signature')
        p = checkpoint['payload']
        if not isinstance(p, dict) or set(p) != {'seq', 'digest'} or type(p['seq']) is not int:
            raise WitnessError('checkpoint payload malformed', 'bad_format')
        seq, dig = p['seq'], p['digest']
        with self._lock:
            last_seq, last_digest = self._top()
            if seq < last_seq:
                raise WitnessError(f'seq {seq} < witnessed {last_seq}', 'rollback')
            if seq == last_seq:
                if dig != last_digest:
                    raise WitnessError(f'seq {seq} digest changed after witnessing', 'fork')
                return None
            if len(new_events) != seq - last_seq:
                raise WitnessError('extension proof does not cover every new event', 'gap')
            end = _chain(new_events, last_digest, last_seq + 1)
            if end is None or end != dig:
                raise WitnessError('new events do not extend the witnessed chain', 'rewrite')
            return self._sign_and_store(seq, dig, {'ledger_key_id': checkpoint['key_id']})

    # ------------------------------------------------------------------------------------------ reading
    def last(self):
        """(seq, digest) of the newest witnessed head for this log; (0, 'GENESIS') if none."""
        with self._lock:
            return self._top()

    def latest(self):
        with self._lock:
            row = self.db.execute('SELECT signed FROM heads WHERE log=? ORDER BY seq DESC LIMIT 1', (self.log_name,)).fetchone()
        if not row:
            return None
        signed = json.loads(row[0])
        if not verify_document(signed, self.public_keys):
            raise WitnessError('witness log corrupted', 'corrupted')
        p = signed['payload']
        return {'seq': p['seq'], 'digest': p['digest']}

    def receipts_for_log(self):
        with self._lock:
            rows = self.db.execute('SELECT signed FROM heads WHERE log=? ORDER BY seq', (self.log_name,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def _rebuild_from_receipts(self):
        """Database lost? Rebuild from the write-once receipts, trusting only our own signatures."""
        for rec in self.receipts.list_records():
            if not verify_document(rec, self.public_keys):
                raise WitnessError('foreign or forged receipt in the store', 'corrupted')
            p = rec['payload']
            log = p.get('log', self.log_name)        # v0.4.0 pack receipts carried no log name
            self.db.execute('INSERT OR IGNORE INTO heads VALUES (?,?,?,?)', (log, p['seq'], p['digest'], canonical(rec).decode()))

    def close(self):
        self.db.close()
