"""Zero Gravity platform layer (v2.5): the only file that knows which operating system it is on.

Everything above this layer (gateway, pipeline, threat monitor, witness, budget) is plain Python and runs anywhere.
What differs between systems is how the separate Zero Gravity services talk to each other privately and how each
side proves who is on the other end. This module offers one interface with two implementations:

                         Linux (and other POSIX)                 Windows 10 / 11
  private channel        Unix socket in a 0700 folder            named pipe, local clients only, access list
  who is calling         SO_PEERCRED (uid, pid)                  the client's token, read by impersonating it at
                                                                 identification level only (user SID), client pid
  same process, not a    /proc start time                        process creation time (GetProcessTimes)
  reused number
  identity               numeric uid                             user SID string, e.g. S-1-5-80-... for a service
  squatting protection   folder owned by the service, 0700       FILE_FLAG_FIRST_PIPE_INSTANCE: if anyone else
                                                                 created the pipe first, the service refuses to start
  safe file read         O_NOFOLLOW + dir_fd, regular file,       no reparse points (symlinks, junctions), regular
                         one link only                           file, one link only, final path inside the root

Every check fails closed: if an identity, a time or a path can't be established, the answer is no.

Message framing: on Windows every message is a 4-byte length plus the bytes (pipes have no half-close).
On POSIX the client half-closes, as before, so v2.4 clients and servers still talk to each other.

Windows needs the pywin32 package (pip install pywin32). Apple is out of scope by David's decision.
"""
import hashlib
import json
import os
import stat
import struct
import time
from pathlib import Path

IS_WINDOWS = os.name == 'nt'
MAX_SERVE_SECONDS = 2.0


def valid_identity(x):
    """A uid (POSIX) or a user SID string (Windows). Booleans are not identities."""
    if IS_WINDOWS:
        return isinstance(x, str) and x.startswith('S-1-') and len(x) <= 184 and all(p.isdigit() for p in x[4:].split('-'))
    return type(x) is int and x >= 0


# =====================================================================================================
# POSIX (Linux, ChromeOS Linux, BSD with SO_PEERCRED)
# =====================================================================================================
if not IS_WINDOWS:
    import socket

    def my_identity():
        return os.getuid()

    def process_start(pid):
        """Linux /proc start ticks (field 22); None if it can't be read."""
        if type(pid) is not int or pid <= 0:
            return None
        try:
            with open(f'/proc/{pid}/stat', encoding='utf-8') as handle:
                raw = handle.read(4096)
            close = raw.rfind(')')
            if close < 0 or not raw[:raw.find('(')].strip().isdigit():
                return None
            value = int(raw[close + 1:].split()[19])
            return value if value >= 0 else None
        except (OSError, ValueError, IndexError):
            return None

    def _peer(sock):
        if not hasattr(socket, 'SO_PEERCRED'):
            raise RuntimeError('SO_PEERCRED not available on this system')
        pid, uid, _gid = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
        if pid <= 0 or uid < 0:
            raise PermissionError('invalid peer credentials')
        return pid, uid

    def check_private_dir(path):
        parent = Path(path).parent
        st = os.lstat(parent)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise PermissionError(f'socket folder {parent} must be owned by uid {os.getuid()} with mode 0700')

    def _read_eof(sock, limit, deadline):
        raw = bytearray()
        while len(raw) <= limit:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError('request deadline')
            sock.settimeout(left)
            chunk = sock.recv(limit + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > limit:
            raise ValueError('oversize')
        return bytes(raw)

    class Conn:
        def __init__(self, sock):
            self.sock = sock

        def peer(self):
            """(pid, identity) of the connected process, from the kernel."""
            return _peer(self.sock)

        def recv_bounded(self, limit, deadline=None):
            return _read_eof(self.sock, limit, time.monotonic() + MAX_SERVE_SECONDS if deadline is None else deadline)

        def sendall(self, data):
            self.sock.sendall(data)

        def close(self):
            self.sock.close()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.close()

    class Listener:
        def __init__(self, path, allowed=()):
            self.path = Path(path)
            self.allowed = frozenset(allowed)
            self.sock = None

        def start(self):
            if self.path.exists() or self.path.is_symlink():
                raise FileExistsError('refuse to overwrite socket path')
            check_private_dir(self.path)
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old = os.umask(0o177)
            try:
                self.sock.bind(str(self.path))
                os.chmod(self.path, 0o600)
                self.sock.listen(8)
            except BaseException:
                self.sock.close()
                self.sock = None
                raise
            finally:
                os.umask(old)

        @property
        def started(self):
            return self.sock is not None

        def accept(self):
            conn, _ = self.sock.accept()
            return Conn(conn)

        def close(self):
            if self.sock is not None:
                self.sock.close()
                self.sock = None
                self.path.unlink(missing_ok=True)

    def call(path, message, *, expected_identity, limit=8192, timeout=2.0):
        """Send one request; refuse unless the listening process runs as expected_identity (checked first)."""
        if not valid_identity(expected_identity):
            raise ValueError('expected_identity is required')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(str(path))
            _pid, ident = _peer(client)
            if ident != expected_identity:
                raise PermissionError(f'service is held by {ident}, expected {expected_identity}')
            try:
                client.sendall(message)
                client.shutdown(socket.SHUT_WR)
                return json.loads(_read_eof(client, limit, time.monotonic() + timeout))
            except (ConnectionResetError, BrokenPipeError):
                return {'ok': False, 'error': 'DENIED'}

    def safe_read(root, name, limit=4096):
        """One regular file directly inside root: no symlinks, no hard links, bounded size."""
        if not isinstance(name, str) or not name or '/' in name or '\\' in name or name in ('.', '..'):
            raise PermissionError('bad name')
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root_fd)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError('not a regular file')
                if st.st_nlink != 1:
                    raise PermissionError('file has other hard links')     # v2.5: hard-link swap refused
                content = os.read(fd, limit + 1)
                if len(content) > limit:
                    raise ValueError('file exceeds size limit')
                return content.decode('utf-8')
            finally:
                os.close(fd)
        finally:
            os.close(root_fd)


# =====================================================================================================
# Windows 10 / 11 (pywin32)
# =====================================================================================================
else:  # pragma: no cover - exercised by the Windows CI job and on David's PC
    import ntsecuritycon
    import pywintypes
    import win32api
    import win32con
    import win32file
    import win32pipe
    import win32process
    import win32security
    import winerror

    PIPE_PREFIX = '\\\\.\\pipe\\zerogravity-'
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
    FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
    ERROR_CANNOT_IMPERSONATE = 1368          # "Unable to impersonate ... until data has been read from that pipe"
    SECURITY_SQOS_PRESENT = 0x00100000
    SECURITY_IDENTIFICATION = 0x00010000
    FILE_ATTRIBUTE_REPARSE_POINT = 0x400
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    LOCAL_SYSTEM = 'S-1-5-18'

    def _sid_of_token(token):
        return win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])

    def my_identity():
        return _sid_of_token(win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY))

    def process_start(pid):
        """Process creation time in 100 ns units; None if it can't be read."""
        if type(pid) is not int or pid <= 0:
            return None
        try:
            h = win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            try:
                created = win32process.GetProcessTimes(h)['CreationTime']
                return int(created.timestamp() * 10_000_000)
            finally:
                win32api.CloseHandle(h)
        except (pywintypes.error, OSError, ValueError, AttributeError):
            return None

    def _process_identity(pid):
        h = win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        try:
            return _sid_of_token(win32security.OpenProcessToken(h, win32con.TOKEN_QUERY))
        finally:
            win32api.CloseHandle(h)

    def _pipe_name(path):
        return PIPE_PREFIX + hashlib.sha256(str(Path(path).resolve()).lower().encode()).hexdigest()[:32]

    def _security(allowed):
        """Access list: the service's own account plus the allowed client identities. Nobody else, not even
        Everyone or other administrators, can open the pipe."""
        sd = win32security.SECURITY_DESCRIPTOR()
        dacl = win32security.ACL()
        me = win32security.ConvertStringSidToSid(my_identity())
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, me)
        for ident in allowed:
            if ident != my_identity():
                dacl.AddAccessAllowedAce(win32security.ACL_REVISION,
                                         ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_WRITE,
                                         win32security.ConvertStringSidToSid(ident))
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = sd
        return sa

    def _read_exact(handle, n, deadline):
        out = bytearray()
        try:
            while len(out) < n:
                if time.monotonic() > deadline:
                    raise TimeoutError('request deadline')
                _, avail, _ = win32pipe.PeekNamedPipe(handle, 0)
                if not avail:
                    time.sleep(0.005)
                    continue
                _, chunk = win32file.ReadFile(handle, min(n - len(out), avail))
                out.extend(chunk)
        except pywintypes.error as e:   # v2.6.4: a raw Windows error becomes an OSError every service already refuses on
            raise ConnectionError(f'pipe error {e.winerror}: {e.strerror}') from e
        return bytes(out)

    def _read_frame(handle, limit, deadline, header=None):
        size = struct.unpack('>I', header if header is not None else _read_exact(handle, 4, deadline))[0]
        if size > limit:
            raise ValueError('oversize')
        return _read_exact(handle, size, deadline)

    def _write_frame(handle, data):
        win32file.WriteFile(handle, struct.pack('>I', len(data)) + data)

    class Conn:
        def __init__(self, handle):
            self.handle = handle
            self._deadline = time.monotonic() + MAX_SERVE_SECONDS   # one overall deadline per request (M4)
            self._header = None

        def peer(self):
            """(pid, user SID) of the client: the SID comes from the client's own token, read by impersonating it
            at identification level, so it can't be faked by the client process.

            v2.6.4 (first real Windows run): impersonation lives in win32security, and Windows refuses it until the
            server has read from the pipe (error 1368). So when needed we read ONLY the 4-byte length header first,
            under the request deadline, keep it for recv_bounded, then impersonate. A stalled client times out and
            is refused. Every Windows error becomes PermissionError/OSError/TimeoutError, which the services deny on.
            """
            try:
                pid = win32pipe.GetNamedPipeClientProcessId(self.handle)
                try:
                    win32security.ImpersonateNamedPipeClient(self.handle)
                except pywintypes.error as e:
                    if e.winerror != ERROR_CANNOT_IMPERSONATE:
                        raise
                    self._header = _read_exact(self.handle, 4, self._deadline)
                    win32security.ImpersonateNamedPipeClient(self.handle)
                try:
                    token = win32security.OpenThreadToken(win32api.GetCurrentThread(), win32con.TOKEN_QUERY, True)
                    ident = _sid_of_token(token)
                finally:
                    win32security.RevertToSelf()
            except pywintypes.error as e:
                raise PermissionError(f'cannot establish peer identity ({e.winerror})') from e
            if pid <= 0 or not valid_identity(ident):
                raise PermissionError('invalid peer credentials')
            return pid, ident

        def recv_bounded(self, limit, deadline=None):
            header, self._header = self._header, None
            return _read_frame(self.handle, limit, self._deadline if deadline is None else deadline, header)

        def sendall(self, data):
            # v2.6.4: no FlushFileBuffers here. It blocks until the client reads EVERYTHING, so one client that
            # connects and goes silent froze the service thread forever (found on the first real Windows run).
            try:
                _write_frame(self.handle, data)
            except pywintypes.error as e:   # client gone: an OSError the services already ignore
                raise ConnectionError(f'pipe error {e.winerror}: {e.strerror}') from e

        def close(self):
            # Give an honest client until the request deadline to read the reply and hang up (that is what the
            # old flush waited for, without a limit). A stalled client is cut off at the deadline.
            try:
                while time.monotonic() < self._deadline:
                    win32pipe.PeekNamedPipe(self.handle, 0)      # raises once the client has closed its end
                    time.sleep(0.005)
            except pywintypes.error:
                pass
            try:
                win32pipe.DisconnectNamedPipe(self.handle)
            except pywintypes.error:
                pass
            win32file.CloseHandle(self.handle)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.close()

    class Listener:
        def __init__(self, path, allowed=()):
            self.path = Path(path)                       # used only to derive a stable private pipe name
            self.name = _pipe_name(path)
            self.allowed = frozenset(allowed)
            self._first = True
            self._started = False

        def _create(self):
            flags = win32pipe.PIPE_ACCESS_DUPLEX | (FILE_FLAG_FIRST_PIPE_INSTANCE if self._first else 0)
            mode = win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
            try:
                h = win32pipe.CreateNamedPipe(self.name, flags, mode, win32pipe.PIPE_UNLIMITED_INSTANCES,
                                              65536, 65536, 0, _security(self.allowed))
            except pywintypes.error as e:
                if e.winerror == winerror.ERROR_ACCESS_DENIED:
                    raise FileExistsError('another process already owns this pipe name: refusing to start') from e
                raise
            self._first = False
            return h

        def start(self):
            # Create the first instance now so a squatter can't take the name between start() and accept().
            self._pending = self._create()
            self._started = True

        @property
        def started(self):
            return self._started

        def accept(self):
            h, self._pending = self._pending, self._create()
            try:
                win32pipe.ConnectNamedPipe(h, None)
            except pywintypes.error as e:
                if e.winerror != winerror.ERROR_PIPE_CONNECTED:
                    win32file.CloseHandle(h)
                    raise
            return Conn(h)

        def close(self):
            if self._started:
                win32file.CloseHandle(self._pending)
                self._started = False

    def call(path, message, *, expected_identity, limit=8192, timeout=2.0):
        if not valid_identity(expected_identity):
            raise ValueError('expected_identity is required')
        deadline = time.monotonic() + timeout
        name = _pipe_name(path)
        while True:
            try:
                # Identification level only: the service can read who we are but cannot act as us.
                h = win32file.CreateFile(name, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None,
                                         win32con.OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, None)
                break
            except pywintypes.error as e:
                if e.winerror == winerror.ERROR_PIPE_BUSY and time.monotonic() < deadline:
                    win32pipe.WaitNamedPipe(name, 100)
                    continue
                raise ConnectionRefusedError(str(e)) from e
        try:
            server_pid = win32pipe.GetNamedPipeServerProcessId(h)
            if _process_identity(server_pid) != expected_identity:
                raise PermissionError('service pipe is held by the wrong account')
            win32pipe.SetNamedPipeHandleState(h, win32pipe.PIPE_READMODE_BYTE, None, None)
            _write_frame(h, message)
            return json.loads(_read_frame(h, limit, deadline))
        except (pywintypes.error, ConnectionError):
            return {'ok': False, 'error': 'DENIED'}
        finally:
            win32file.CloseHandle(h)

    def _final_path(handle):
        return win32file.GetFinalPathNameByHandle(handle, 0).removeprefix('\\\\?\\').lower()

    def safe_read(root, name, limit=4096):
        if not isinstance(name, str) or not name or any(c in name for c in '/\\:') or name in ('.', '..'):
            raise PermissionError('bad name')
        rh = win32file.CreateFile(str(root), 0, win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE, None,
                                  win32con.OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, None)
        try:
            rinfo = win32file.GetFileInformationByHandle(rh)
            if rinfo[0] & FILE_ATTRIBUTE_REPARSE_POINT or not rinfo[0] & win32con.FILE_ATTRIBUTE_DIRECTORY:
                raise PermissionError('root is not a plain folder')
            root_final = _final_path(rh)
        finally:
            win32file.CloseHandle(rh)
        h = win32file.CreateFile(str(Path(root) / name), win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None,
                                 win32con.OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, None)
        try:
            info = win32file.GetFileInformationByHandle(h)
            attrs, links = info[0], info[7]
            if attrs & (FILE_ATTRIBUTE_REPARSE_POINT | win32con.FILE_ATTRIBUTE_DIRECTORY):
                raise PermissionError('not a regular file')
            if links != 1:
                raise PermissionError('file has other hard links')
            final = _final_path(h)
            if os.path.dirname(final) != root_final:
                raise PermissionError('file resolves outside the protected folder')
            _, data = win32file.ReadFile(h, limit + 1)
            if len(data) > limit:
                raise ValueError('file exceeds size limit')
            return bytes(data).decode('utf-8')
        finally:
            win32file.CloseHandle(h)
