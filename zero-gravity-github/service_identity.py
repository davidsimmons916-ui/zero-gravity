"""Process identity helpers (v2.5: thin wrappers over zg_platform, kept so older code and tests still work).
On Linux an identity is a uid; on Windows it is a user SID string."""
import zg_platform
from zg_platform import MAX_SERVE_SECONDS, valid_identity, my_identity  # noqa: F401

process_start_ticks = zg_platform.process_start


def peer_process(conn):
    """(pid, identity) of the process on the other end of a service connection."""
    if hasattr(conn, 'peer'):
        return conn.peer()
    return zg_platform.Conn(conn).peer()           # a raw POSIX socket


def read_bounded(conn, limit, deadline=None):
    if hasattr(conn, 'recv_bounded'):
        return conn.recv_bounded(limit, deadline)
    return zg_platform.Conn(conn).recv_bounded(limit, deadline)


def call_service(path, message, *, expected_uid, limit=8192, timeout=2.0):
    """Client side: the request is only sent once the operating system confirms the service runs as expected_uid."""
    return zg_platform.call(path, message, expected_identity=expected_uid, limit=limit, timeout=timeout)


if not zg_platform.IS_WINDOWS:
    check_private_dir = zg_platform.check_private_dir

    def bind_private(sock, path):
        import os
        check_private_dir(path)
        old = os.umask(0o177)
        try:
            sock.bind(str(path))
        finally:
            os.umask(old)
        os.chmod(path, 0o600)
