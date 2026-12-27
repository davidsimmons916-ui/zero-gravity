"""Off-host witness service (v2.7.0): the witness logic AND its signing key, on a machine that is not the
Zero Gravity host.

Why: until v2.6.7 the witness (evidence_witness.Witness) ran in the same process or on the same machine as the
thing it watches. Whoever took that machine took the witness key too and could re-sign a rewritten history.
This service is the same Witness, unchanged, behind a small network door. The Zero Gravity host talks to it with
witness_client.RemoteWitness and holds only the witness PUBLIC key: it can submit, it can check, it cannot sign.

What an attacker with full control of the Zero Gravity host can and cannot do
  cannot   rewrite or delete anything the witness has already signed without verification failing
  cannot   forge a receipt, or make the host accept an old answer as the current state (answers are signed
           and bound to the exact request, which carries a fresh nonce)
  can      stop sending (then the host's own bound on unwitnessed actions trips: see pipeline.max_unwitnessed)
  can      submit garbage as the NEXT head, because it now holds the host's submit key. That poisons the
           future of that log (every later honest head is refused), which is loud, not silent.
The witness protects history it has RECEIVED. Ship often; lockdown ships first.

Wire protocol (one HTTP POST to /v1, JSON, nothing else is served)
  request   fortress.sign_document({'v': 1, 'op', 'log', 'nonce', 'args'}, client_key, client_key_id)
  reply     fortress.sign_document({'kind': 'zg-witness-reply-v1', 'req': sha256(request bytes), 'ok',
                                    'result' | 'error'}, witness_key, witness_key_id)
  ops       observe  (submit)  args {'head': {'seq', 'digest'}}                  -> {'receipt'}
            extend   (submit)  args {'checkpoint', 'events'}                     -> {'receipt' | None}
            status   (read)    args {}            log or None for every log      -> {'logs': {log: {...}}}
            receipts (read)    args {'after', 'limit'}                           -> {'receipts', 'more'}
Callers the service does not know get a short UNSIGNED refusal: the witness key never signs for strangers.
For 'extend' the ledger keys are the ones pinned HERE. A caller cannot bring its own. A log that has a pinned
ledger key accepts 'extend' only, so nobody can fall back to the weaker bare-head mode for it.

Transport honesty: this is Python's standard-library HTTP server with hard limits (body size, one deadline per
connection, a cap on open connections). Integrity and freshness do not depend on the transport, because every
message is signed. Privacy of the traffic does: put it behind a VPN, an SSH tunnel or a TLS reverse proxy and
allow only the Zero Gravity host to reach it. Not hardened for the open internet.

Set-up, on the WITNESS machine (never on the Zero Gravity host):
  python witness_service.py init        --state D                      make the key, print the public half
  python witness_service.py add-client  --state D --key-id host-1 --public-key HEX --roles submit,read
  python witness_service.py add-ledger  --state D --log break_my_agent --key-id ledger-1 --public-key HEX
  python witness_service.py serve       --state D --host 0.0.0.0 --port 8765
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from fortress import canonical, sign_document, verify_document
from evidence_witness import GENESIS, LOG_NAME, Witness, WitnessError, WriteOnceDir

PROTOCOL = 1
REPLY_KIND = 'zg-witness-reply-v1'
OPS = {'observe': 'submit', 'extend': 'submit', 'status': 'read', 'receipts': 'read'}
ROLES = frozenset({'submit', 'read'})
MAX_BODY = 1 << 20            # bytes in one request
MAX_EVENTS = 1000             # events in one extension proof
MAX_PAGE = 500                # receipts in one reply
MAX_DIGEST = 128
CONNECTION_SECONDS = 10.0     # everything about one connection must finish inside this
MAX_CONNECTIONS = 32
KEY_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
NONCE = re.compile(r'^[0-9a-f]{32}$')
KEY_FILE, CONFIG_FILE, DB_FILE, RECEIPT_DIR = 'witness_key.pem', 'config.json', 'witness.db', 'receipts'


def public_hex(key):
    """Raw Ed25519 public key as 64 hex characters (accepts a private or a public key)."""
    pub = key.public_key() if hasattr(key, 'public_key') else key
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def public_from_hex(text):
    if not isinstance(text, str) or not re.fullmatch(r'[0-9a-f]{64}', text):
        raise ValueError('public key must be 64 lowercase hex characters')
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(text))


class Refused(Exception):
    """A request we will not answer with a signature. status = HTTP status, reason = short public word."""
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status, self.reason = status, reason


class WitnessService:
    """Transport-independent request handler around ONE evidence_witness.Witness.

    clients      {key_id: (public_key, roles)}   who may call, and for what ('submit', 'read')
    ledger_keys  {log: {key_id: public_key}}     whose checkpoints 'extend' accepts, per log
    logs         optional set of log names this witness will keep; None = any valid name
    """
    def __init__(self, witness, *, clients, ledger_keys=None, logs=None):
        self.witness = witness
        self.clients = {}
        for kid, (key, roles) in dict(clients).items():
            roles = frozenset(roles)
            if not KEY_ID.match(kid) or not roles or not roles <= ROLES:
                raise ValueError(f'bad client entry: {kid!r}')
            self.clients[kid] = (key, roles)
        if not self.clients:
            raise ValueError('at least one client key is required')
        self.ledger_keys = {}
        for log, keys in dict(ledger_keys or {}).items():
            if not LOG_NAME.match(log):
                raise ValueError(f'bad log name: {log!r}')
            self.ledger_keys[log] = dict(keys)
        self.logs = None if logs is None else frozenset(logs)
        if self.logs is not None and not all(LOG_NAME.match(x) for x in self.logs):
            raise ValueError('bad log name in logs')

    # ------------------------------------------------------------------------------------------ entry point
    def handle_bytes(self, raw):
        """raw request bytes -> (http_status, reply_bytes). Never raises."""
        try:
            return 200, self._answer(raw)
        except Refused as r:
            return r.status, canonical({'error': r.reason})
        except Exception:                                     # a bug must not become a signature or a traceback
            return 500, canonical({'error': 'internal'})

    def _answer(self, raw):
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_BODY:
            raise Refused(413, 'too_large')
        try:
            bundle = json.loads(bytes(raw))
        except (ValueError, RecursionError):
            raise Refused(400, 'bad_request')
        if not isinstance(bundle, dict) or not isinstance(bundle.get('key_id'), str):
            raise Refused(400, 'bad_request')
        entry = self.clients.get(bundle['key_id'])
        if entry is None or not verify_document(bundle, {bundle['key_id']: entry[0]}):
            raise Refused(401, 'unauthenticated')             # strangers never get a signed answer
        roles, p = entry[1], bundle['payload']
        if not isinstance(p, dict) or set(p) != {'v', 'op', 'log', 'nonce', 'args'} \
                or type(p['v']) is not int or p['v'] != PROTOCOL \
                or not isinstance(p['op'], str) or p['op'] not in OPS \
                or not isinstance(p['nonce'], str) or not NONCE.match(p['nonce']) \
                or not isinstance(p['args'], dict):   # v2.7.1: exact types (True == 1; a list is not hashable)
            raise Refused(400, 'bad_request')
        if OPS[p['op']] not in roles:
            raise Refused(403, 'forbidden')
        req = hashlib.sha256(bytes(raw)).hexdigest()          # binds our answer to exactly this request
        try:
            return self._reply(req, True, result=self._dispatch(p['op'], p['log'], p['args']))
        except WitnessError as e:
            return self._reply(req, False, error={'kind': e.kind, 'detail': str(e.detail)[:300]})
        except (KeyError, TypeError, ValueError) as e:
            return self._reply(req, False, error={'kind': 'bad_format', 'detail': type(e).__name__})

    def _reply(self, req, ok, **body):
        payload = {'kind': REPLY_KIND, 'req': req, 'ok': ok, **body}
        return canonical(sign_document(payload, self.witness._key, self.witness.key_id))

    # ------------------------------------------------------------------------------------------ operations
    def _log(self, log):
        if not isinstance(log, str) or not LOG_NAME.match(log) or (self.logs is not None and log not in self.logs):
            raise WitnessError('unknown log', 'bad_format')
        return self.witness.for_log(log)

    def _dispatch(self, op, log, args):
        if op == 'observe':
            if set(args) != {'head'}:
                raise WitnessError('observe takes head', 'bad_format')
            head = args['head']
            if isinstance(head, dict) and isinstance(head.get('digest'), str) and len(head['digest']) > MAX_DIGEST:
                raise WitnessError('digest too long', 'bad_format')
            view = self._log(log)
            if self.ledger_keys.get(log):                     # a log with a pinned ledger key is proof-only:
                raise WitnessError('this log only accepts extension proofs', 'bad_format')   # no downgrade
            return {'receipt': view.observe(head)}
        if op == 'extend':
            if set(args) != {'checkpoint', 'events'} or not isinstance(args['events'], list):
                raise WitnessError('extend takes checkpoint and events', 'bad_format')
            if len(args['events']) > MAX_EVENTS:
                raise WitnessError(f'more than {MAX_EVENTS} events in one proof', 'too_large')
            view = self._log(log)
            keys = self.ledger_keys.get(log)
            if not keys:                                      # pinned here, never supplied by the caller
                raise WitnessError('no ledger key is pinned for this log', 'bad_signature')
            return {'receipt': view.observe_extension(args['checkpoint'], args['events'], keys)}
        if op == 'status':
            if args:
                raise WitnessError('status takes no arguments', 'bad_format')
            heads = self.witness.heads()
            if log is None:
                names = sorted(n for n in heads if self.logs is None or n in self.logs)
            else:
                self._log(log)
                names = [log]
            return {'logs': {n: {'seq': heads[n][0] if n in heads else 0,
                                 'digest': heads[n][1] if n in heads else GENESIS,
                                 'any': n in heads} for n in names}}
        if op == 'receipts':
            if set(args) != {'after', 'limit'} or type(args['after']) is not int or type(args['limit']) is not int \
                    or args['after'] < -1 or not 1 <= args['limit'] <= MAX_PAGE:
                raise WitnessError('receipts takes after (>= -1) and limit (1..%d)' % MAX_PAGE, 'bad_format')
            rows = self._log(log).receipts_for_log(after=args['after'], limit=args['limit'] + 1)
            return {'receipts': rows[:args['limit']], 'more': len(rows) > args['limit']}
        raise WitnessError('unknown operation', 'bad_format')


# =====================================================================================================
# HTTP transport (standard library only)
# =====================================================================================================
class _Handler(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version = 'zg-witness', '', 'HTTP/1.0'   # one request per connection

    def setup(self):
        super().setup()
        self._deadline = time.monotonic() + self.server.connection_seconds
        self.connection.settimeout(self.server.connection_seconds)
        # Hard stop: a client that trickles bytes cannot keep this thread past the deadline (v2.6.4 lesson).
        self._guard = threading.Timer(self.server.connection_seconds, self._cut)
        self._guard.daemon = True
        self._guard.start()

    def _cut(self):
        try:
            self.connection.shutdown(2)
        except OSError:
            pass

    def finish(self):
        self._guard.cancel()
        try:
            super().finish()
        except OSError:
            pass

    def log_message(self, *args):                             # no request logging: nothing here is trusted text
        pass

    def _send(self, status, body):
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def _refuse(self, status, reason):
        self._send(status, canonical({'error': reason}))

    def do_POST(self):
        if self.path != '/v1':
            return self._refuse(404, 'not_found')
        if self.headers.get('Transfer-Encoding'):
            return self._refuse(400, 'bad_request')
        try:
            n = int(self.headers.get('Content-Length', ''))
        except ValueError:
            return self._refuse(411, 'length_required')
        if not 0 < n <= MAX_BODY:
            return self._refuse(413, 'too_large')
        raw = bytearray()
        try:
            while len(raw) < n:
                left = self._deadline - time.monotonic()
                if left <= 0:
                    return
                self.connection.settimeout(left)
                chunk = self.rfile.read1(min(65536, n - len(raw)))
                if not chunk:
                    return
                raw += chunk
        except OSError:
            return
        status, body = self.server.service.handle_bytes(bytes(raw))
        self._send(status, body)

    def do_GET(self):
        self._refuse(405, 'post_only')

    do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = do_GET


class WitnessHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address, service, *, connection_seconds=CONNECTION_SECONDS, max_connections=MAX_CONNECTIONS):
        self.service = service
        self.connection_seconds = float(connection_seconds)
        self._slots = threading.BoundedSemaphore(int(max_connections))
        super().__init__(address, _Handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):           # full: drop the newcomer, keep serving the rest
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:                                 # no thread was started: give the slot back
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):          # never print a traceback about a stranger's bytes
        pass


# =====================================================================================================
# State folder on the witness machine: key, pinned client and ledger keys, database, receipts
# =====================================================================================================
def _check_state_dir(state):
    state = Path(state)
    st = os.lstat(state)
    if not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f'{state} is not a folder')
    if os.name != 'nt' and (st.st_uid != os.getuid() or st.st_mode & 0o077):
        raise PermissionError(f'{state} must be owned by this account with mode 0700')
    return state                                              # Windows: protect the folder with an access list


def _read(state, name, limit):
    import zg_platform                                        # no symlinks, no hard links, bounded size
    return zg_platform.safe_read(str(state), name, limit)


def _write_new(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _save_config(state, config):
    tmp = Path(state) / (CONFIG_FILE + '.new')
    if tmp.exists():
        tmp.unlink()
    _write_new(tmp, json.dumps(config, indent=1, sort_keys=True).encode(), 0o600)
    os.replace(tmp, Path(state) / CONFIG_FILE)


def load_config(state):
    config = json.loads(_read(state, CONFIG_FILE, 1 << 18))
    if not isinstance(config, dict) or set(config) != {'key_id', 'clients', 'ledger_keys', 'logs'}:
        raise ValueError('config.json is malformed')
    return config


def init_state(state, key_id='witness-1'):
    """Create the witness key and an empty config. Refuses to touch an existing key."""
    if not KEY_ID.match(key_id):
        raise ValueError('bad key id')
    state = Path(state)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != 'nt':
        os.chmod(state, 0o700)
    _check_state_dir(state)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    _write_new(state / KEY_FILE, pem, 0o600)                  # O_EXCL: an existing key is never overwritten
    _save_config(state, {'key_id': key_id, 'clients': {}, 'ledger_keys': {}, 'logs': None})
    return key_id, public_hex(key)


def add_client(state, key_id, public_key_hex, roles):
    roles = sorted(set(roles))
    if not KEY_ID.match(key_id) or not roles or not set(roles) <= ROLES:
        raise ValueError('bad key id or roles (submit, read)')
    public_from_hex(public_key_hex)
    state = _check_state_dir(state)
    config = load_config(state)
    config['clients'][key_id] = {'public_key': public_key_hex, 'roles': roles}
    _save_config(state, config)


def add_ledger(state, log, key_id, public_key_hex):
    if not LOG_NAME.match(log) or not KEY_ID.match(key_id):
        raise ValueError('bad log name or key id')
    public_from_hex(public_key_hex)
    state = _check_state_dir(state)
    config = load_config(state)
    config['ledger_keys'].setdefault(log, {})[key_id] = public_key_hex
    _save_config(state, config)


def open_service(state, receipts=None):
    """Build the WitnessService from a state folder. Returns (service, witness)."""
    state = _check_state_dir(state)
    config = load_config(state)
    key = serialization.load_pem_private_key(_read(state, KEY_FILE, 4096).encode(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('witness key is not Ed25519')
    if receipts is None:
        receipts = WriteOnceDir(state / RECEIPT_DIR)
    witness = Witness(state / DB_FILE, key, config['key_id'], receipts=receipts)
    clients = {kid: (public_from_hex(c['public_key']), c['roles']) for kid, c in config['clients'].items()}
    ledger = {log: {kid: public_from_hex(h) for kid, h in keys.items()}
              for log, keys in config['ledger_keys'].items()}
    return WitnessService(witness, clients=clients, ledger_keys=ledger, logs=config['logs']), witness


def serve(state, host='127.0.0.1', port=8765, *, receipts=None, ready=None, **limits):
    """Run until interrupted. ready(port) is called once the socket is listening."""
    service, witness = open_service(state, receipts)
    httpd = WitnessHTTPServer((host, int(port)), service, **limits)
    try:
        if ready:
            ready(httpd.server_address[1])
        httpd.serve_forever(poll_interval=0.2)
    finally:
        httpd.server_close()
        witness.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description='Zero Gravity off-host witness service. Run on the WITNESS machine.')
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('init', help='make the witness key (once) and print its public half')
    p.add_argument('--state', required=True); p.add_argument('--key-id', default='witness-1')
    p = sub.add_parser('show', help='print the witness key id and public key')
    p.add_argument('--state', required=True)
    p = sub.add_parser('add-client', help='allow a Zero Gravity host (or an auditor) to call')
    p.add_argument('--state', required=True); p.add_argument('--key-id', required=True)
    p.add_argument('--public-key', required=True, help='64 hex characters')
    p.add_argument('--roles', default='submit,read', help='submit,read (host) or read (auditor)')
    p = sub.add_parser('add-ledger', help='pin the key whose checkpoints a log accepts')
    p.add_argument('--state', required=True); p.add_argument('--log', required=True)
    p.add_argument('--key-id', required=True); p.add_argument('--public-key', required=True)
    p = sub.add_parser('serve', help='run the service')
    p.add_argument('--state', required=True); p.add_argument('--host', default='127.0.0.1')
    p.add_argument('--port', type=int, default=8765)
    a = ap.parse_args(argv)
    try:
        return _run(a)
    except (OSError, ValueError) as e:                        # refuse in one line; no traceback, no partial state
        print(f'refused: {type(e).__name__}: {e}', file=sys.stderr)
        return 2


def _run(a):
    if a.cmd == 'init':
        kid, pub = init_state(a.state, a.key_id)
        print(f'witness key id: {kid}\nwitness public key: {pub}\n'
              'Give BOTH to the Zero Gravity host. The private key stays in this folder, on this machine.')
    elif a.cmd == 'show':
        state = _check_state_dir(a.state)
        key = serialization.load_pem_private_key(_read(state, KEY_FILE, 4096).encode(), password=None)
        print(f'witness key id: {load_config(state)["key_id"]}\nwitness public key: {public_hex(key)}')
    elif a.cmd == 'add-client':
        add_client(a.state, a.key_id, a.public_key, [r for r in a.roles.split(',') if r])
        print(f'client {a.key_id} added')
    elif a.cmd == 'add-ledger':
        add_ledger(a.state, a.log, a.key_id, a.public_key)
        print(f'ledger key {a.key_id} pinned for log {a.log}')
    elif a.cmd == 'serve':
        if a.host not in ('127.0.0.1', 'localhost', '::1'):
            print('note: reachable from the network. Allow only the Zero Gravity host to connect '
                  '(firewall, VPN or tunnel).', file=sys.stderr, flush=True)
        serve(a.state, a.host, a.port, ready=lambda port: print(f'LISTENING {port}', flush=True))
    return 0


if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main())
