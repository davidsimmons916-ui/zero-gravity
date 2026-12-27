"""Shared tools for the gap test (v2.7.1): a witness "on another machine", a wire the test controls, and an
attacker's toolkit for rewriting each of the three evidence logs. Not a test file."""
import json, os, sqlite3, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / 'break_my_agent')):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import Gateway, canonical, digest, issue_token, sign_document
from evidence import EvidenceLedger
from evidence_witness import Witness, WitnessError, WriteOnceDir
from witness import ExternalWitness, audit_export, ship
import hardened_gateway20 as hg
import witness_service as ws
from witness_client import RemoteWitness
from pipeline import ZeroGravity

REQ = {'tenant': 'a', 'agent': 'one', 'action': 'read', 'resource': 'document',
       'params': {'folder': 'x', 'name': 'y'}, 'units': 1}


class Wire:
    """The network between host and witness, under the test's control."""
    def __init__(self, service):
        self.service, self.up, self.sent, self.tamper = service, True, [], None

    def __call__(self, raw):
        if not self.up:
            raise ConnectionRefusedError('witness unreachable')
        body = self.service.handle_bytes(raw)[1]
        self.sent.append((raw, body))
        return self.tamper(raw, body) if self.tamper else body


class Far:
    """One 'other machine': witness key, database, receipts and service. The host gets .remote only."""
    def __init__(self, path, *, ledger_keys=None, roles=('submit', 'read'), logs=None):
        path = Path(path); path.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.witness_key, self.host_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.store = WriteOnceDir(path / 'receipts')
        self.witness = Witness(path / 'w.db', self.witness_key, 'w', receipts=self.store)
        self.service = ws.WitnessService(self.witness, clients={'host-1': (self.host_key.public_key(), roles)},
                                         ledger_keys=ledger_keys, logs=logs)
        self.wire = Wire(self.service)
        self.keys = {'w': self.witness_key.public_key()}
        self.remote = RemoteWitness('direct://test', self.keys, self.host_key, 'host-1', transport=self.wire)

    def snapshot(self):
        """Everything the witness has signed, for 'nothing changed' checks."""
        return {log: tuple(json.dumps(r, sort_keys=True) for r in self.witness.for_log(log).receipts_for_log())
                for log in sorted(self.witness.heads())}

    def close(self):
        self.witness.close()


def signed_request(far, op, log, args, *, key=None, key_id='host-1', nonce=None, payload=None):
    """Raw bytes of a client request, signed like witness_client does it. payload overrides everything."""
    if payload is None:
        payload = {'v': 1, 'op': op, 'log': log, 'nonce': nonce or os.urandom(16).hex(), 'args': args}
    return canonical(sign_document(payload, key or far.host_key, key_id))


def core_gateway(tmp):
    now = int(time.time()); k = [Ed25519PrivateKey.generate() for _ in range(3)]
    rules = [{'tenant': 'demo', 'principal': 'agent', 'action': 'notes.read', 'resource': 'vault://public-notes',
              'effect': 'ALLOW'}]
    policy = sign_document({'version': 1, 'issued_at': now, 'expires_at': now + 3600, 'rules': rules}, k[0], 'p')
    gw = Gateway(os.path.join(str(tmp), 'g.db'), policy, {'p': k[0].public_key()}, {'t': k[1].public_key()}, k[2],
                 'a', version_store=os.path.join(str(tmp), 'floor.json'))
    gw.operations = {('notes.read', 'vault://public-notes'): lambda: {'notes': ['hello']}}
    return gw, (lambda: issue_token(k[1], 't', 'agent', 'demo', 'zg-issuer', 'zg-gateway'))


def read(zg, tok, i):
    return zg.execute(tok(), {'request_id': f'r{i}', 'action': 'notes.read', 'resource': 'vault://public-notes',
                              'sources': ['owner']})


# =====================================================================================================
# The attacker's toolkit: full control of the host's files AND keys. Every edit recomputes the chain,
# so the log is internally perfect afterwards. Only something OUTSIDE the host can tell.
# =====================================================================================================
def _edit(records, op, k):
    """records: list of dicts (chain fields removed). k is a 1-based position. Returns the edited list."""
    i = k - 1
    if op == 'modify':
        records[i] = dict(records[i], _tampered='yes')
    elif op == 'delete':
        del records[i]
    elif op == 'insert':
        records.insert(i, dict(records[i], _tampered='inserted'))
    elif op == 'swap':
        j = i + 1 if i + 1 < len(records) else i - 1
        records[i], records[j] = records[j], records[i]
    elif op == 'truncate':
        del records[i:]
    else:
        raise ValueError(op)
    return records


def rewrite_bodies(db_path, table, op, k):
    """Logs shaped (seq, body JSON with seq+prev, digest): the core gateway's audit and the evidence ledger."""
    db = sqlite3.connect(str(db_path), isolation_level=None)
    rows = db.execute(f'SELECT body FROM {table} ORDER BY seq').fetchall()
    records = []
    for (body,) in rows:
        b = json.loads(body); b.pop('seq'); b.pop('prev')
        records.append(b)
    records = _edit(records, op, k)
    db.execute(f'DELETE FROM {table}')
    prev = 'GENESIS'
    for seq, b in enumerate(records, start=1):
        body = {'seq': seq, 'prev': prev, **b}
        prev = digest(body)
        db.execute(f'INSERT INTO {table}(seq,body,digest) VALUES (?,?,?)', (seq, canonical(body).decode(), prev))
    db.close()
    return len(records)


def rewrite_hardened(db_path, op, k):
    """HardenedGateway's audit: (id, at, jti, status, previous, hash)."""
    db = sqlite3.connect(str(db_path), isolation_level=None)
    rows = db.execute('SELECT at,jti,status FROM audit ORDER BY id').fetchall()
    records = [{'at': at, 'jti': jti, 'status': status} for at, jti, status in rows]
    records = _edit(records, op, k)
    db.execute('DELETE FROM audit')
    try:
        db.execute("DELETE FROM sqlite_sequence WHERE name='audit'")
    except sqlite3.OperationalError:
        pass
    prev = '0' * 64
    for r in records:
        status = 'TAMPERED' if r.get('_tampered') else r['status']
        h = hg.digest([r['at'], r['jti'], status, prev])
        db.execute('INSERT INTO audit(at,jti,status,previous,hash) VALUES (?,?,?,?,?)', (r['at'], r['jti'], status, prev, h))
        prev = h
    db.close()
    return len(records)
