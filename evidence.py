"""Portable append-only-style evidence ledger with independently verifiable signed checkpoints.
SQLite and local key storage do NOT prevent a privileged attacker from replacing both.
"""
import hashlib, json, sqlite3
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fortress import canonical, sign_document, verify_document

class EvidenceLedger:
    def __init__(self, path):
        self.db = sqlite3.connect(str(path), isolation_level=None)
        self.db.execute('PRAGMA busy_timeout=3000')
        self.db.execute('CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL)')

    def append(self, category, expected, observed, detail):
        if not all(isinstance(x, str) and x for x in (category, expected, observed, detail)):
            raise ValueError('nonempty string fields required')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            last=self.db.execute('SELECT seq,digest FROM events ORDER BY seq DESC LIMIT 1').fetchone()
            seq, prev=(last[0]+1,last[1]) if last else (1,'GENESIS')
            body={'seq':seq,'prev':prev,'category':category,'expected':expected,'observed':observed,'detail':detail}
            digest=hashlib.sha256(canonical(body)).hexdigest()
            self.db.execute('INSERT INTO events VALUES (?,?,?)',(seq,canonical(body).decode(),digest))
            self.db.execute('COMMIT')
            return seq
        except Exception:
            self.db.execute('ROLLBACK')
            raise

    def checkpoint(self, signer, key_id):
        last=self.db.execute('SELECT seq,digest FROM events ORDER BY seq DESC LIMIT 1').fetchone()
        return sign_document({'seq':last[0] if last else 0,'digest':last[1] if last else 'GENESIS'},signer,key_id)

    def export(self):
        return [{'seq':seq,'body':json.loads(body),'digest':digest} for seq,body,digest in self.db.execute('SELECT seq,body,digest FROM events ORDER BY seq')]

    def close(self): self.db.close()

def verify_export(events, checkpoint, trusted_keys):
    if not verify_document(checkpoint,trusted_keys): return False
    prev='GENESIS'
    for i,event in enumerate(events,1):
        if not isinstance(event,dict) or set(event)!={'seq','body','digest'}: return False
        body=event['body']
        if not isinstance(body,dict) or event['seq']!=i or body.get('seq')!=i or body.get('prev')!=prev: return False
        if hashlib.sha256(canonical(body)).hexdigest()!=event['digest']: return False
        prev=event['digest']
    return checkpoint['payload']=={'seq':len(events),'digest':prev}

def export_public_key(key):
    return key.public_key().public_bytes(encoding=serialization.Encoding.PEM,format=serialization.PublicFormat.SubjectPublicKeyInfo).decode()
