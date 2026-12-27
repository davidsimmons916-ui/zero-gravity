"""Host side of the off-host witness (v2.7.0): everything the Zero Gravity host needs to use a witness that
lives on another machine, and nothing that would let the host impersonate it.

RemoteWitness has the same methods as evidence_witness.Witness (observe, observe_extension, last, latest,
receipts_for_log, for_log, public_keys, receipts), so it drops into pipeline.ZeroGravity(witness=...),
Gateway.verify_audit(witness=...) and break_my_agent.Guardian(core_witness=...) unchanged.

What this process holds
  the witness PUBLIC key(s), pinned by you        to check every answer
  its own client key                               so the witness knows who is submitting
What it never holds: the witness private key. `off_host = True` says exactly that, and public mode in
Break My Agent now refuses any witness that cannot say it.

An answer counts only if it is signed by a pinned witness key AND names the hash of the request just sent
(which carries a fresh random nonce). So a stale answer replayed by someone on the wire, an answer to a
different request, or an answer from a different witness is refused as kind='impostor'. No valid answer in
time is kind='unavailable'. Neither is ever treated as "witnessed".

Trust limit: this code proves the host holds no witness key. It cannot prove the witness really runs on a
different machine. Pointing it at 127.0.0.1 passes every check and protects nothing against a host takeover.

Set-up, on the ZERO GRAVITY HOST (after `witness_service.py init` on the witness machine printed its key):
  python witness_client.py init  --state D --url http://WITNESS:8765 --witness-key-id witness-1 --witness-public-key HEX
        makes this host's client key and ledger key, prints their PUBLIC halves for add-client / add-ledger
  python witness_client.py check --state D        asks the witness for a fresh signed answer and checks it
In code:  remote, ledger_key = witness_client.open_remote(D)
          Guardian(..., core_witness=remote, ledger_key=ledger_key)   /   ZeroGravity(gw, witness=remote)
"""
import argparse
import hashlib
import http.client
import json
import os
import secrets
import socket
import sys
import threading
import urllib.parse
from pathlib import Path

from fortress import canonical, sign_document, verify_document
from evidence_witness import GENESIS, LOG_NAME, RECEIPT_KIND, WitnessError

PROTOCOL = 1
REPLY_KIND = 'zg-witness-reply-v1'
MAX_REPLY = 4 << 20
PAGE = 500
KINDS = frozenset({'rollback', 'fork', 'gap', 'rewrite', 'bad_signature', 'bad_format', 'invalid', 'corrupted',
                   'too_large'})


def http_transport(url, *, timeout=3.0, cafile=None):
    """bytes -> bytes over one HTTP POST, with a hard limit on the whole exchange.

    No redirects are followed and no environment proxy is used (http.client does neither). Each socket step is
    limited by `timeout`, and the whole exchange by 3 x timeout: a far side that trickles one byte at a time
    cannot stall the caller, which matters because the pipeline calls this after every action. The reply body
    is returned whatever the HTTP status; only a valid witness signature makes it mean anything."""
    parts = urllib.parse.urlsplit(url) if isinstance(url, str) else None
    if parts is None or parts.scheme not in ('http', 'https') or not parts.hostname or parts.username is not None \
            or parts.password is not None or parts.query or parts.fragment:
        raise ValueError('witness url must look like http(s)://host[:port][/path]')
    host, port = parts.hostname, parts.port or (443 if parts.scheme == 'https' else 80)
    path = parts.path.rstrip('/') + '/v1'
    context = None
    if parts.scheme == 'https':
        import ssl
        context = ssl.create_default_context(cafile=cafile)

    def send(raw):
        if context is not None:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)

        conn.connect()                                        # bounded by `timeout`
        sock = conn.sock                                      # keep it: http.client drops conn.sock once the
                                                              # reply headers arrive, and the body can still trickle
        def cut():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        guard = threading.Timer(timeout * 3, cut)
        guard.daemon = True
        guard.start()
        try:
            conn.request('POST', path, body=raw, headers={'Content-Type': 'application/json',
                                                          'Connection': 'close'})
            body = conn.getresponse().read(MAX_REPLY + 1)
        finally:
            guard.cancel()
            conn.close()
        if len(body) > MAX_REPLY:
            raise OSError('witness reply too large')
        return body
    return send


class RemoteWitness:
    off_host = True                                           # this process cannot sign as the witness

    def __init__(self, url, witness_keys, client_key, client_key_id, *, log_name='gateway', timeout=3.0,
                 cafile=None, transport=None):
        """witness_keys {key_id: Ed25519PublicKey} pinned by the operator; client_key is THIS host's key.
        transport: a callable bytes -> bytes (tests, or a tunnel of your own); default is HTTP to url."""
        if not LOG_NAME.match(log_name):
            raise ValueError('log_name: lowercase letters, digits, underscore')
        if not witness_keys:
            raise ValueError('pin at least one witness public key')
        if any(hasattr(k, 'sign') for k in witness_keys.values()):
            raise ValueError('witness_keys must be PUBLIC keys: the host must not hold the witness private key')
        self._witness_keys = dict(witness_keys)
        self._client_key, self._client_key_id = client_key, client_key_id
        self._send = transport if transport is not None else http_transport(url, timeout=timeout, cafile=cafile)
        self.url, self.log_name = url, log_name

    # ------------------------------------------------------------------------------------------ views
    def for_log(self, log_name):
        """Same witness, same keys, same connection settings, another log."""
        if not LOG_NAME.match(log_name):
            raise ValueError('log_name: lowercase letters, digits, underscore')
        other = object.__new__(RemoteWitness)
        other.__dict__.update(self.__dict__)
        other.log_name = log_name
        return other

    @property
    def public_keys(self):
        return dict(self._witness_keys)

    @property
    def key_id(self):
        return sorted(self._witness_keys)[0]

    @property
    def receipts(self):
        """Read-only view of the witness's receipt store (every log), for audit_export and Geeves.verify."""
        return RemoteReceiptStore(self)

    # ------------------------------------------------------------------------------------------ one call
    def _call(self, op, log, args):
        payload = {'v': PROTOCOL, 'op': op, 'log': log, 'nonce': secrets.token_hex(16), 'args': args}
        raw = canonical(sign_document(payload, self._client_key, self._client_key_id))
        try:
            body = self._send(raw)
        except Exception as e:
            raise WitnessError(f'witness unreachable ({type(e).__name__})', 'unavailable')
        try:
            reply = json.loads(body)
        except (ValueError, TypeError, RecursionError):
            raise WitnessError('witness answer is not JSON', 'unavailable')
        if isinstance(reply, dict) and set(reply) == {'error'}:   # unsigned refusal (unknown caller, too large...)
            raise WitnessError(f'witness refused the request ({str(reply["error"])[:40]})', 'unavailable')
        if not isinstance(reply, dict) or not verify_document(reply, self._witness_keys):
            raise WitnessError('answer is not signed by a pinned witness key', 'impostor')
        p = reply['payload']
        if not isinstance(p, dict) or p.get('kind') != REPLY_KIND or p.get('req') != hashlib.sha256(raw).hexdigest():
            raise WitnessError('answer does not belong to this request (replayed or swapped)', 'impostor')
        if p.get('ok') is True and isinstance(p.get('result'), dict):
            return p['result']
        err = p.get('error') if isinstance(p.get('error'), dict) else {}
        kind = err.get('kind') if err.get('kind') in KINDS else 'invalid'
        raise WitnessError(str(err.get('detail', 'refused'))[:300], kind)

    def _checked_receipt(self, receipt, seq, digest):
        """A receipt is only ours if the pinned witness signed it for this log, this seq and this digest."""
        if not isinstance(receipt, dict) or not verify_document(receipt, self._witness_keys):
            raise WitnessError('receipt is not signed by a pinned witness key', 'impostor')
        p = receipt['payload']
        if not isinstance(p, dict) or p.get('kind') != RECEIPT_KIND or p.get('log') != self.log_name \
                or p.get('seq') != seq or p.get('digest') != digest:
            raise WitnessError('receipt does not match what was sent', 'impostor')
        return receipt

    # ------------------------------------------------------------------------------------------ signing side
    def observe(self, head):
        if not isinstance(head, dict) or set(head) != {'seq', 'digest'} or type(head['seq']) is not int \
                or head['seq'] < 0 or not isinstance(head['digest'], str):
            raise WitnessError('invalid head', 'bad_format')
        result = self._call('observe', self.log_name, {'head': head})
        return self._checked_receipt(result.get('receipt'), head['seq'], head['digest'])

    def observe_extension(self, checkpoint, new_events, ledger_keys):
        """ledger_keys is checked here first (same early refusal as the in-process witness). The witness then
        checks the checkpoint again against the ledger keys pinned on ITS side, which are the ones that count."""
        if not verify_document(checkpoint, ledger_keys):
            raise WitnessError('checkpoint not signed by a trusted ledger key', 'bad_signature')
        p = checkpoint['payload']
        if not isinstance(p, dict) or set(p) != {'seq', 'digest'} or type(p['seq']) is not int:
            raise WitnessError('checkpoint payload malformed', 'bad_format')
        result = self._call('extend', self.log_name, {'checkpoint': checkpoint, 'events': list(new_events)})
        if result.get('receipt') is None:
            return None                                       # signed "nothing new": already witnessed
        return self._checked_receipt(result['receipt'], p['seq'], p['digest'])

    # ------------------------------------------------------------------------------------------ reading side
    def _status(self, log):
        logs = self._call('status', log, {}).get('logs')
        if not isinstance(logs, dict):
            raise WitnessError('malformed status', 'impostor')
        for name, st in logs.items():
            if not isinstance(st, dict) or type(st.get('seq')) is not int or not isinstance(st.get('digest'), str) \
                    or type(st.get('any')) is not bool:
                raise WitnessError('malformed status', 'impostor')
        return logs

    def last(self):
        """(seq, digest) of the newest witnessed head for this log, asked fresh; (0, 'GENESIS') if none."""
        st = self._status(self.log_name).get(self.log_name)
        if st is None:
            raise WitnessError('status does not cover this log', 'impostor')
        return (st['seq'], st['digest']) if st['any'] else (0, GENESIS)

    def latest(self):
        st = self._status(self.log_name).get(self.log_name)
        if st is None:
            raise WitnessError('status does not cover this log', 'impostor')
        return {'seq': st['seq'], 'digest': st['digest']} if st['any'] else None

    def receipts_for_log(self):
        """Every signed receipt for this log, each one checked, and checked to reach the witness's current head."""
        status = self._status(self.log_name)[self.log_name]
        out, after = [], -1
        while True:
            page = self._call('receipts', self.log_name, {'after': after, 'limit': PAGE})
            rows = page.get('receipts')
            if not isinstance(rows, list):
                raise WitnessError('malformed receipts page', 'impostor')
            for r in rows:
                if not isinstance(r, dict) or not verify_document(r, self._witness_keys) \
                        or not isinstance(r['payload'], dict) or r['payload'].get('kind') != RECEIPT_KIND \
                        or r['payload'].get('log', self.log_name) != self.log_name \
                        or type(r['payload'].get('seq')) is not int or r['payload']['seq'] <= after:
                    raise WitnessError('forged, foreign or out-of-order receipt', 'impostor')
                after = r['payload']['seq']
                out.append(r)
            if not page.get('more') or not rows:
                break
        if status['any'] and (not out or out[-1]['payload']['seq'] < status['seq']):
            raise WitnessError('receipt list stops short of the witnessed head', 'impostor')
        return out

    def reachable(self):
        """True only on a valid, fresh, signed answer."""
        try:
            self._status(self.log_name)
            return True
        except WitnessError:
            return False

    def close(self):
        pass


class RemoteReceiptStore:
    """Same reading method as WriteOnceDir. Writing is refused: receipts are made on the witness machine."""
    def __init__(self, witness):
        self._witness = witness

    def put_once(self, name, data):
        raise PermissionError('receipts are written by the off-host witness, never by this host')

    def list_records(self):
        logs = sorted(self._witness._status(None))
        out = []
        for name in logs:
            out.extend(self._witness.for_log(name).receipts_for_log())
        return out


# =====================================================================================================
# State folder on the Zero Gravity host: this host's client key, its ledger key, and the pinned witness
# =====================================================================================================
HOST_KEY_FILE, LEDGER_KEY_FILE, PIN_FILE = 'host_key.pem', 'ledger_key.pem', 'witness.json'


def init_host(state, url, witness_key_id, witness_public_hex, client_key_id='host-1', ledger_key_id='ledger-1'):
    """Create this host's keys (never overwritten) and pin the witness. Returns the PUBLIC halves to register
    on the witness machine."""
    import witness_service as ws                              # shared file helpers only; no witness key involved
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    http_transport(url)                                       # refuse a bad url before writing anything
    ws.public_from_hex(witness_public_hex)
    if not ws.KEY_ID.match(witness_key_id) or not ws.KEY_ID.match(client_key_id) or not ws.KEY_ID.match(ledger_key_id):
        raise ValueError('bad key id')
    state = Path(state)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != 'nt':
        os.chmod(state, 0o700)
    ws._check_state_dir(state)
    out = {}
    for name, label in ((HOST_KEY_FILE, 'client'), (LEDGER_KEY_FILE, 'ledger')):
        key = Ed25519PrivateKey.generate()
        ws._write_new(state / name, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()), 0o600)
        out[label + '_public_key'] = ws.public_hex(key)
    pin = {'url': url, 'witness_key_id': witness_key_id, 'witness_public_key': witness_public_hex,
           'client_key_id': client_key_id, 'ledger_key_id': ledger_key_id}
    ws._write_new(state / PIN_FILE, json.dumps(pin, indent=1, sort_keys=True).encode(), 0o600)
    return {**out, 'client_key_id': client_key_id, 'ledger_key_id': ledger_key_id}


def open_remote(state, **kwargs):
    """(RemoteWitness, ledger_key) from a folder made by init_host. kwargs go to RemoteWitness (timeout, cafile)."""
    import witness_service as ws
    from cryptography.hazmat.primitives import serialization
    state = ws._check_state_dir(state)
    pin = json.loads(ws._read(state, PIN_FILE, 1 << 16))
    keys = [serialization.load_pem_private_key(ws._read(state, name, 4096).encode(), password=None)
            for name in (HOST_KEY_FILE, LEDGER_KEY_FILE)]
    remote = RemoteWitness(pin['url'], {pin['witness_key_id']: ws.public_from_hex(pin['witness_public_key'])},
                           keys[0], pin['client_key_id'], **kwargs)
    return remote, keys[1]


def main(argv=None):
    ap = argparse.ArgumentParser(description='Zero Gravity host side of the off-host witness.')
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('init', help="make this host's keys and pin the witness")
    p.add_argument('--state', required=True); p.add_argument('--url', required=True)
    p.add_argument('--witness-key-id', required=True); p.add_argument('--witness-public-key', required=True)
    p = sub.add_parser('check', help='ask the witness for a fresh signed answer')
    p.add_argument('--state', required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == 'init':
            out = init_host(a.state, a.url, a.witness_key_id, a.witness_public_key)
            print(f"client key id: {out['client_key_id']}\nclient public key: {out['client_public_key']}\n"
                  f"ledger key id: {out['ledger_key_id']}\nledger public key: {out['ledger_public_key']}\n"
                  'Register both on the witness machine (add-client, add-ledger). The private keys stay here.')
        else:
            remote, _ = open_remote(a.state)
            try:
                logs = remote._status(None)
            except WitnessError as e:
                print(f'NOT OK: {e.kind}: {e.detail}', file=sys.stderr)
                return 1
            print('OK: fresh answer signed by the pinned witness. Logs witnessed so far: '
                  + (', '.join(f'{n} (seq {st["seq"]})' for n, st in sorted(logs.items())) or 'none yet'))
        return 0
    except (OSError, ValueError) as e:
        print(f'refused: {type(e).__name__}: {e}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main())
