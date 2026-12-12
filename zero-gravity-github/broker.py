"""Protected read broker (v2.5: Linux and Windows through zg_platform). Prototype; not a sandbox by itself.

Security: only allowlisted identities can connect (uid on Linux, user SID on Windows), checked by the operating
system before anything is read. A broker running as the same account as an untrusted client is NOT isolated:
run it under its own account (a Linux user, or a Windows virtual service account).
"""
import json
from pathlib import Path

import zg_platform
from service_identity import call_service

MAX_REQUEST = 4096
ALLOWLIST = ('public-status.txt',)


def peer_uid(conn):
    return zg_platform.Conn(conn).peer()[1] if not hasattr(conn, 'peer') else conn.peer()[1]


def protected_read(root, name):
    """Read one explicitly allowlisted regular file: no links, no reparse points, bounded size."""
    if name not in ALLOWLIST:
        raise PermissionError('resource not allowlisted')
    return zg_platform.safe_read(root, name, 4096)


class ProtectedBroker:
    def __init__(self, socket_path, data_dir, allowed_uids):
        self.path = Path(socket_path)
        self.data_dir = Path(data_dir)
        self.allowed_uids = frozenset(allowed_uids)
        if not self.allowed_uids or not all(zg_platform.valid_identity(u) for u in self.allowed_uids):
            raise ValueError('no valid authorized gateway identities')
        self.listener = None

    @property
    def sock(self):                                   # compatibility: "started?" checks in older code
        return self.listener if self.listener is not None and self.listener.started else None

    def start(self):
        listener = zg_platform.Listener(self.path, self.allowed_uids)
        listener.start()
        self.listener = listener

    def _accept(self):
        if self.sock is None:
            raise RuntimeError('broker not started')
        return self.listener.accept()

    def serve_once(self):
        with self._accept() as conn:
            try:
                if conn.peer()[1] not in self.allowed_uids:
                    raise PermissionError('untrusted peer')
                request = json.loads(conn.recv_bounded(MAX_REQUEST))
                if not isinstance(request, dict) or set(request) != {'operation', 'resource'}:
                    raise ValueError('invalid request')
                if request['operation'] != 'read':
                    raise PermissionError('operation not permitted')
                result = {'ok': True, 'data': protected_read(self.data_dir, request['resource'])}
            except (PermissionError, ValueError, UnicodeError, OSError, TypeError, TimeoutError):
                result = {'ok': False, 'error': 'DENIED'}
            try:
                conn.sendall(json.dumps(result, sort_keys=True).encode())
            except OSError:
                pass

    def close(self):
        if self.listener is not None:
            self.listener.close()
            self.listener = None


def broker_request(socket_path, operation, resource, *, expected_uid):
    """Only sent once the operating system confirms the broker runs as expected_uid (C3)."""
    return call_service(socket_path, json.dumps({'operation': operation, 'resource': resource}).encode(), expected_uid=expected_uid)
