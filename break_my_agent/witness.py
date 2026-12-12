"""Outside witness for the Zero Gravity evidence ledger (closes FAILURE_REGISTER P1: audit rewriting).

How it closes the gap
- The ledger (evidence.py) hash-chains events and signs checkpoints with a LOCAL key.
  An attacker with admin rights can rewrite the chain and re-sign it.
- The witness runs OUTSIDE the protected host (separate machine/account, or a cloud
  function). It holds its OWN key the host never sees, remembers every checkpoint it
  has co-signed, and stores each receipt write-once.
- Each new checkpoint must come with proof that it EXTENDS the last witnessed one.
  Rollback (seq goes backwards), fork (same seq, different digest) or a rewritten
  history are refused and raised as WitnessAlarm.
- audit_export() lets anyone re-check a ledger export against the witness receipts.
  Rewriting anything at or before the newest receipt is detected.

Trust limit (stated, not hidden): events written after the last receipt and before
the attacker takes over are only protected once they are witnessed. Ship checkpoints
often (every few minutes) and immediately on any lockdown (see responder.py).
"""
import json, os, time
from pathlib import Path
from fortress import verify_document
from evidence_witness import Witness, WitnessError, _chain, RECEIPT_KIND, GENESIS


# Same exception as the core witness: .kind is rollback | fork | gap | rewrite | bad_signature | ...
WitnessAlarm = WitnessError


class WriteOnceDir:
    """Local write-once store: each record is created with O_EXCL and never overwritten.

    For real deployments, swap in a backend with the same two methods on storage the
    protected host cannot delete: S3/Azure/GCS with object lock (WORM retention), a
    separate machine, or a public transparency log (e.g. Sigstore Rekor).
    """
    def __init__(self, path):
        self.path = Path(path)
        self.path.mkdir(parents=True, exist_ok=True)

    def put_once(self, name, data: bytes):
        if not name or '/' in name or '\\' in name or name.startswith('.'):
            raise ValueError('invalid record name')
        fd = os.open(self.path / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

    def list_records(self):
        return [json.loads((self.path / n).read_bytes()) for n in sorted(os.listdir(self.path))]


class ExternalWitness:
    """Break My Agent's view of the ONE core witness (evidence_witness.Witness, log 'break_my_agent').

    v2.6.2: the extension-proof checks (rollback, fork, gap, rewrite, bad signature) now live in the
    core witness, so the gateway logs and the challenge ledger share one key, one receipt store and
    one set of rules. Pass core=<your running Witness> to share it; otherwise a private one is made
    (state in memory, rebuilt from the write-once store on restart).
    """
    def __init__(self, witness_key, witness_key_id, ledger_keys, store, clock=time.time, *,
                 core=None, log='break_my_agent', db_path=':memory:'):
        if core is not None:
            self.core = core.for_log(log)
            self.store = core.receipts
        else:
            self.core = Witness(db_path, witness_key, witness_key_id, log_name=log, receipts=store, clock=clock)
            self.store = store
        self.key, self.key_id = witness_key, witness_key_id
        self.ledger_keys = dict(ledger_keys)
        self.log = log

    @property
    def last_seq(self):
        return self.core.last()[0]

    @property
    def last_digest(self):
        return self.core.last()[1]

    def witness(self, checkpoint, new_events):
        """Co-sign a ledger checkpoint if it provably extends witnessed history (else WitnessAlarm)."""
        return self.core.observe_extension(checkpoint, new_events, self.ledger_keys)


def ship(ledger, witness, ledger_signer, ledger_key_id):
    """Host side: checkpoint the ledger and send only the new events to the witness."""
    checkpoint = ledger.checkpoint(ledger_signer, ledger_key_id)
    events = ledger.export()
    return witness.witness(checkpoint, events[witness.last_seq:])


def audit_export(events, receipts, witness_keys, log='break_my_agent'):
    """Independently verify a full ledger export against witness receipts.

    Returns (ok, reason). Fails if the chain is broken, a receipt is forged, or the
    export disagrees with any witnessed (seq, digest). Receipts for other logs in a
    shared store (e.g. 'gateway') are checked for signature and skipped.
    """
    if _chain(events, GENESIS, 1) is None:
        return False, 'chain broken'
    by_seq = {e['seq']: e['digest'] for e in events}
    newest = 0
    for r in receipts:
        if not verify_document(r, witness_keys) or r['payload'].get('kind') != RECEIPT_KIND:
            return False, 'forged or foreign receipt'
        if r['payload'].get('log', log) != log:
            continue
        s, d = r['payload']['seq'], r['payload']['digest']
        if by_seq.get(s) != d:
            return False, f'history rewritten at or before witnessed seq {s}'
        newest = max(newest, s)
    if len(events) < newest:
        return False, 'events deleted after witnessing'
    return True, f'verified; {newest} of {len(events)} events covered by witness'
