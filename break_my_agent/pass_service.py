"""Out-of-process Pass Authority. The gate can no longer write its own permission slip.

  gate process                       authority process (this file)
  ------------                       ------------------------------
  asks for a pass  ---- JSON ---->   applies ITS OWN rules (tools, paths, revoked sessions,
                                     rate, consequential -> owner-signed approval)
                   <--- JSON -----   signs a pass, or refuses with a reason
  Executor verifies with the PUBLIC key only. The private key never leaves this process.

v2.6.1: the channel is the core's `zg_platform`, the same one policy_authority, trusted_signer
and the broker use. The OS reports who is on each end:
  - the authority serves only callers whose uid (Linux) / user SID (Windows) is on its allowlist;
  - the gate sends nothing until the OS confirms the authority runs as the expected identity,
    so a squatter process that grabbed the socket/pipe name first gets nothing.
This replaces v0.4.0's shared-secret (authkey) handshake. Messages are JSON, never pickle.

Two ways to run it:
  RemotePassAuthority(cfg)                      dev: spawns the authority as a child process on
                                                the same account (stops a subverted gate, not a
                                                full host takeover)
  RemotePassAuthority.connect(path, identity)   production: the authority runs under its OWN
                                                service account:
      python pass_service.py --path <socket> --config <cfg.json> --allow <gate uid or SID>
"""
import argparse, json, os, posixpath, sys, tempfile, threading, time
from pathlib import Path
from multiprocessing import get_context
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_MSG = 64 * 1024   # a save_note request can carry up to 20,000 characters


class AuthorityRefused(Exception):
    pass


def _pub_hex(pk):
    return pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _pub_from_hex(h):
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(h))


# ---------------------------------------------------------------- server side
class _Rules:
    """The authority's own copy of the rules. Deliberately small and independent of the gate."""
    def __init__(self, cfg, clock=time.time):
        from passes import PassAuthority
        self.inner = PassAuthority(clock=clock)
        self.clock = clock
        self.tools = frozenset(cfg['tools'])
        self.roots = dict(cfg['roots'])                                   # tool -> allowed path root
        self.consequential = frozenset(cfg['consequential'])
        self.owner_keys = {k: _pub_from_hex(v) for k, v in cfg.get('owner_keys', {}).items()}
        self.per_minute = int(cfg.get('per_session_per_minute', 60))
        self.revoked = set()
        # v2.7.1: with cfg['state_path'], used approvals are written to disk BEFORE the pass is issued, so a
        # restarted authority still refuses them. Without it they live in memory only (unit tests): a restart
        # inside an approval's 5-minute life would accept it again. Keep the file where only the authority's
        # own account can write.
        self.state_path = cfg.get('state_path')
        self.used_approvals = self._load_used()
        self.recent = {}
        self.lock = threading.Lock()

    def _load_used(self):
        used = set()
        if self.state_path and os.path.exists(self.state_path):
            from consequence import APPROVAL_TTL
            cutoff = self.clock() - 2 * APPROVAL_TTL                       # older ones can no longer be valid
            keep = []
            with open(self.state_path, encoding='utf-8') as handle:
                for line in handle:
                    pid, _, at = line.strip().partition(' ')
                    if pid and at.lstrip('-').isdigit() and int(at) >= cutoff:
                        used.add(pid); keep.append(f'{pid} {at}\n')
            with open(self.state_path, 'w', encoding='utf-8') as handle:   # drop the expired ones
                handle.writelines(keep); handle.flush(); os.fsync(handle.fileno())
        return used

    def _remember_used(self, pid, at):
        if self.state_path:
            with open(self.state_path, 'a', encoding='utf-8') as handle:
                handle.write(f'{pid} {int(at)}\n'); handle.flush(); os.fsync(handle.fileno())
        self.used_approvals.add(pid)

    def current(self):
        return {'key_id': self.inner.key_id, 'public_key': _pub_hex(self.inner.key.public_key())}

    def issue(self, m):
        from consequence import check_approval
        agent, principal, session = m['agent'], m['principal'], m['session']
        action, resource, request = m['action'], m['resource'], m['request']
        if session in self.revoked:
            raise AuthorityRefused('session revoked')
        if action not in self.tools:
            raise AuthorityRefused(f'tool not allowed: {action}')
        if not isinstance(resource, str) or '\x00' in resource or posixpath.normpath(resource) != resource:
            raise AuthorityRefused('resource not normalized')
        root = self.roots.get(action, '/w')
        if not (resource == root or resource.startswith(root + '/')):
            raise AuthorityRefused(f'resource outside {root}')
        if not isinstance(request, dict) or request.get('tool') != action or request.get('resource') != resource:
            raise AuthorityRefused('request does not match action/resource')
        now = self.clock()
        q = [t for t in self.recent.get(session, []) if now - t < 60]
        if len(q) >= self.per_minute:
            raise AuthorityRefused('pass rate exceeded')
        if action in self.consequential:
            p = check_approval(m.get('approval'), self.owner_keys, session=session, request=request, clock=self.clock)
            if p is None:
                raise AuthorityRefused('consequential action needs a valid owner approval')
            if p['pid'] in self.used_approvals:
                raise AuthorityRefused('approval already used')
            if not isinstance(p['pid'], str) or not p['pid'] or len(p['pid']) > 64 or any(c.isspace() for c in p['pid']):
                raise AuthorityRefused('approval id malformed')
            self._remember_used(p['pid'], p['at'])                         # on disk first, then the pass
        q.append(now)
        self.recent[session] = q
        return self.inner.issue(agent=agent, principal=principal, session=session, action=action,
                                resource=resource, request=request, ttl=int(m.get('ttl', 10)))

    def handle(self, m):
        op = m.get('op')
        with self.lock:
            if op == 'current':
                return self.current()
            if op == 'issue':
                return {'pass': self.issue(m)}
            if op == 'rotate':
                self.inner.rotate()
                return self.current()
            if op == 'revoke':
                self.revoked.add(str(m['session']))
                return {'revoked': m['session']}
            if op == 'ping':
                return {'pong': True, 'pid': os.getpid()}
        raise AuthorityRefused(f'unknown op: {op}')


def _serve_conn(conn, rules, allowed):
    with conn:
        out = {'ok': False, 'error': 'DENIED'}
        try:
            _pid, ident = conn.peer()                      # from the kernel / the client's token
            if ident not in allowed:
                raise PermissionError('caller not on the allowlist')
            m = json.loads(conn.recv_bounded(MAX_MSG))
            if not isinstance(m, dict):
                raise AuthorityRefused('bad message')
            out = {'ok': True, 'result': rules.handle(m)}
        except AuthorityRefused as e:
            out = {'ok': False, 'error': str(e)}
        except Exception:                                  # never crash the authority; refuse instead
            out = {'ok': False, 'error': 'DENIED'}
        try:
            conn.sendall(json.dumps(out).encode())
        except OSError:
            pass


def serve(path, allowed, cfg, ready=None, core_path=None):
    """Authority process entry point. Generates its own signing key; never exports it."""
    if core_path:
        sys.path[:0] = [str(Path(__file__).resolve().parent), core_path]
    import zg_platform
    rules = _Rules(cfg)
    allowed = frozenset(allowed)
    listener = zg_platform.Listener(path, allowed)
    listener.start()                                       # refuses if the name is already taken
    if ready is not None:
        ready.send(True)
        ready.close()
    while True:
        try:
            conn = listener.accept()
        except Exception:
            continue
        threading.Thread(target=_serve_conn, args=(conn, rules, allowed), daemon=True).start()


# ---------------------------------------------------------------- client side
class RemotePassAuthority:
    """Drop-in for passes.PassAuthority, backed by the separate authority process.

    Same calls the Guardian/Responder use: issue(...), rotate(), current(), revoke_session().
    """
    def __init__(self, cfg, *, start_timeout=20):
        import zg_platform
        self._zp = zg_platform
        me = zg_platform.my_identity()
        self._dir = tempfile.mkdtemp(prefix='zg-pa-')      # owned by us, mode 0700 (zg_platform checks)
        os.chmod(self._dir, 0o700)
        self.path = os.path.join(self._dir, 'authority.sock')
        self.service_identity = me
        core = str(Path(zg_platform.__file__).resolve().parent)
        ctx = get_context('spawn')
        parent, child = ctx.Pipe(duplex=False)
        self.process = ctx.Process(target=serve, args=(self.path, [me], cfg, child, core),
                                   name='zg-pass-authority', daemon=True)
        self.process.start()
        child.close()
        if not parent.poll(start_timeout):
            self.close()
            raise RuntimeError('pass authority did not start')
        parent.recv()
        self._lock = threading.Lock()
        self._load_current()

    @classmethod
    def connect(cls, path, service_identity):
        """Use an authority already running under its own service account."""
        import zg_platform
        self = cls.__new__(cls)
        self._zp, self._dir, self.process = zg_platform, None, None
        self.path, self.service_identity = str(path), service_identity
        self._lock = threading.Lock()
        self._load_current()
        return self

    def _load_current(self):
        cur = self._call({'op': 'current'})
        self.key_id, self._public_key = cur['key_id'], _pub_from_hex(cur['public_key'])

    def _call(self, m):
        with self._lock:
            out = self._zp.call(self.path, json.dumps(m).encode(), expected_identity=self.service_identity,
                                limit=MAX_MSG)
        if not isinstance(out, dict) or not out.get('ok'):
            raise AuthorityRefused(out.get('error', 'refused') if isinstance(out, dict) else 'refused')
        return out['result']

    def current(self):
        return self.key_id, self._public_key

    def issue(self, *, agent, principal, session, action, resource, request, ttl=10, approval=None):
        return self._call({'op': 'issue', 'agent': agent, 'principal': principal, 'session': session,
                           'action': action, 'resource': resource, 'request': request, 'ttl': ttl,
                           'approval': approval})['pass']

    def rotate(self):
        cur = self._call({'op': 'rotate'})
        self.key_id, self._public_key = cur['key_id'], _pub_from_hex(cur['public_key'])
        return self.key_id, self._public_key

    def revoke_session(self, session):
        return self._call({'op': 'revoke', 'session': session})

    def pid(self):
        return self._call({'op': 'ping'})['pid']

    def close(self):
        if self.process is not None and self.process.is_alive():
            self.process.terminate()
            self.process.join(5)


def authority_config(*, tools, roots, consequential, owner_public_keys=None, per_session_per_minute=60,
                     state_path=None):
    """Build the JSON-safe config the authority process starts with. state_path (v2.7.1): a file where used
    approvals are kept, so they stay used across a restart."""
    cfg = {'tools': sorted(tools), 'roots': dict(roots), 'consequential': sorted(consequential),
           'owner_keys': {k: _pub_hex(v) for k, v in (owner_public_keys or {}).items()},
           'per_session_per_minute': per_session_per_minute}
    if state_path:
        cfg['state_path'] = str(state_path)
    return cfg


def main(argv=None):
    """Run the authority as its own service (production): one account for it, another for the gate."""
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--path', required=True, help='socket path (Linux) / pipe base name (Windows)')
    ap.add_argument('--config', required=True, help='JSON from authority_config()')
    ap.add_argument('--allow', action='append', required=True,
                    help='gate identity allowed to call: uid on Linux, user SID on Windows (repeatable)')
    a = ap.parse_args(argv)
    here = Path(__file__).resolve().parent
    sys.path[:0] = [str(here), str(here.parent)]
    allowed = [int(x) if x.isdigit() else x for x in a.allow]
    serve(a.path, allowed, json.loads(Path(a.config).read_text()))


if __name__ == '__main__':
    main()
