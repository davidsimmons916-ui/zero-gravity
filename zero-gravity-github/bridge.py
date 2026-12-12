"""Prototype gateway-to-broker single-use signed grant boundary (v2.5: Linux and Windows)."""
import json, os, sqlite3, time, secrets, string
from pathlib import Path
from fortress import sign_document, verify_document, canonical
from broker import ProtectedBroker, peer_uid, protected_read, MAX_REQUEST
from service_identity import peer_process, process_start_ticks, read_bounded, call_service, valid_identity, my_identity

ACTION = 'protected.read'
RESOURCE = 'file://public-status.txt'




class GrantBroker(ProtectedBroker):
    def __init__(self, socket_path, data_dir, allowed_uids, grant_keys, replay_db):
        super().__init__(socket_path, data_dir, allowed_uids)
        self.grant_keys = grant_keys
        self.db = sqlite3.connect(str(replay_db), isolation_level=None, check_same_thread=False)
        self.db.execute('PRAGMA busy_timeout=3000')
        self.db.execute('CREATE TABLE IF NOT EXISTS used_grants (nonce TEXT PRIMARY KEY)')

    def authorize(self, grant, now=None, *, peer_identity=None, peer_pid=None, peer_start_ticks=None):
        now = int(time.time() if now is None else now)
        if not verify_document(grant, self.grant_keys):
            return False
        p = grant['payload']
        if not isinstance(p, dict) or set(p) != {'kind','nonce','action','resource','issued_at','expires_at','policy_version','gateway_uid','gateway_pid','gateway_start_ticks'}:
            return False
        if p['kind'] != 'zg-broker-grant-v1' or p['action'] != ACTION or p['resource'] != RESOURCE:
            return False
        if not isinstance(p['nonce'],str) or len(p['nonce']) != 48 or any(c not in string.hexdigits for c in p['nonce']):
            return False
        if type(p['issued_at']) is not int or type(p['expires_at']) is not int or type(p['policy_version']) is not int or not valid_identity(p['gateway_uid']) or type(p['gateway_pid']) is not int or type(p['gateway_start_ticks']) is not int:
            return False
        if p['gateway_uid'] not in self.allowed_uids or p['policy_version'] < 1: return False
        if peer_identity is None: peer_identity = my_identity()  # Direct test only; the service supplies the OS-verified peer
        if not valid_identity(peer_identity) or p['gateway_uid'] != peer_identity: return False
        if peer_pid is None: peer_pid = os.getpid()  # Direct tests only; service supplies SO_PEERCRED
        if peer_start_ticks is None: peer_start_ticks = process_start_ticks(peer_pid)
        if (type(peer_pid) is not int or type(peer_start_ticks) is not int or
            p['gateway_pid'] != peer_pid or p['gateway_start_ticks'] != peer_start_ticks or
            process_start_ticks(peer_pid) != peer_start_ticks): return False
        if p['issued_at'] > now + 2 or p['expires_at'] <= now or p['expires_at'] - p['issued_at'] != 15:
            return False
        try:
            self.db.execute('INSERT INTO used_grants(nonce) VALUES (?)', (p['nonce'],))
        except sqlite3.IntegrityError:
            return False
        return True

    def serve_once(self):
        with self._accept() as conn:
            result = {'ok':False, 'error':'DENIED'}
            try:
                authenticated_pid, authenticated_uid = conn.peer()
                if authenticated_uid not in self.allowed_uids:
                    raise PermissionError('unauthorized identity')
                req = json.loads(conn.recv_bounded(MAX_REQUEST))
                if not isinstance(req,dict) or set(req) != {'grant'}:
                    raise ValueError('invalid shape')
                if not self.authorize(req['grant'], peer_identity=authenticated_uid,
                                      peer_pid=authenticated_pid, peer_start_ticks=process_start_ticks(authenticated_pid)):
                    raise PermissionError('grant denied')
                result = {'ok':True, 'data':protected_read(self.data_dir, 'public-status.txt')}
            except (PermissionError, ValueError, TypeError, KeyError, OSError, UnicodeError, TimeoutError):
                pass
            try:
                conn.sendall(canonical(result))
            except OSError:
                pass

    def close(self):
        super().close()
        self.db.close()


def grant_request(socket_path, grant, *, expected_uid):
    """v2.4: only sent once the kernel confirms the broker runs as expected_uid (C3)."""
    return call_service(socket_path, canonical({'grant':grant}), expected_uid=expected_uid)
