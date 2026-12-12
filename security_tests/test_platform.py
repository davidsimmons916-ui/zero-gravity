"""v2.5 platform tests: the same attacks on Linux AND Windows. Runs on both in CI (.github/workflows/tests.yml).
On Windows it needs pywin32. Identities: a uid on Linux, a user SID on Windows."""
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import zg_platform
from zg_platform import IS_WINDOWS, my_identity, valid_identity
from fortress import Gateway, sign_document, issue_token
from bridge import ACTION, RESOURCE, GrantBroker, grant_request
from trusted_signer import TrustedSigner, request_signature
from policy_authority import PolicyAuthority, request_approval
from broker import ProtectedBroker, broker_request, protected_read

ME = my_identity()
NOT_ME = 'S-1-5-18' if IS_WINDOWS else (os.getuid() + 1 if not IS_WINDOWS else None)   # SYSTEM / another uid


def serve_in_thread(service):
    t = threading.Thread(target=service.serve_once, daemon=True)
    t.start()
    return t


class Base(unittest.TestCase):
    def setUp(self):
        self.tmpd = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpd.name)
        if not IS_WINDOWS:
            os.chmod(self.root, 0o700)
        (self.root / 'public-status.txt').write_text('safe', encoding='utf-8')
        self.addCleanup(self.tmpd.cleanup)


class Identity(unittest.TestCase):
    def test_my_identity_is_valid(self):
        self.assertTrue(valid_identity(ME))
        self.assertFalse(valid_identity(True))
        self.assertFalse(valid_identity('Everyone'))

    def test_process_start_time(self):
        self.assertIsInstance(zg_platform.process_start(os.getpid()), int)
        self.assertIsNone(zg_platform.process_start(-1))
        self.assertIsNone(zg_platform.process_start(999_999_999))


class FullChain(Base):
    """authority -> signer -> broker, every hop checked by the operating system, on this OS."""
    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.pk, self.tk, self.ak, self.gk = (Ed25519PrivateKey.generate() for _ in range(4))
        policy = sign_document({'version': 1, 'issued_at': now - 5, 'expires_at': now + 600, 'rules': [
            {'tenant': 't', 'principal': 'agent', 'action': ACTION, 'resource': RESOURCE, 'effect': 'ALLOW'}]}, self.pk, 'p')
        self.authority = PolicyAuthority(self.root / 'authority.sock', self.root / 'a.db', policy, {'p': self.pk.public_key()},
                                         {'t': self.tk.public_key()}, self.ak, 'approval', {ME})
        self.signer = TrustedSigner(self.root / 'signer.sock', self.gk, 'grant', {'approval': self.ak.public_key()}, {ME}, self.root / 's.db')
        self.broker = GrantBroker(self.root / 'broker.sock', self.root, {ME}, {'grant': self.gk.public_key()}, self.root / 'b.db')
        for s in (self.authority, self.signer, self.broker):
            s.start()
            self.addCleanup(s.close)
        self.token = issue_token(self.tk, 't', 'agent', 't', 'zg-issuer', 'zg-gateway')

    def test_end_to_end(self):
        t = serve_in_thread(self.authority)
        a = request_approval(self.authority.path, self.token, {'request_id': '1', 'action': ACTION, 'resource': RESOURCE}, expected_uid=ME)
        t.join(3)
        self.assertTrue(a['ok'])
        t = serve_in_thread(self.signer)
        g = request_signature(self.signer.path, a['approval'], expected_uid=ME)
        t.join(3)
        self.assertTrue(g['ok'])
        t = serve_in_thread(self.broker)
        r = grant_request(self.broker.path, g['grant'], expected_uid=ME)
        t.join(3)
        self.assertEqual((r['ok'], r['data']), (True, 'safe'))

    def test_wrong_action_denied(self):
        t = serve_in_thread(self.authority)
        a = request_approval(self.authority.path, self.token, {'request_id': '2', 'action': 'protected.write', 'resource': RESOURCE}, expected_uid=ME)
        t.join(3)
        self.assertFalse(a['ok'])


class ClientChecksServer(Base):
    def test_refuses_service_held_by_wrong_account(self):
        b = ProtectedBroker(self.root / 'b.sock', self.root, {ME})
        b.start()
        self.addCleanup(b.close)
        t = serve_in_thread(b)
        with self.assertRaises(PermissionError):
            broker_request(b.path, 'read', 'public-status.txt', expected_uid=NOT_ME)
        t.join(4)

    def test_expected_identity_required(self):
        with self.assertRaises(ValueError):
            zg_platform.call(self.root / 'x.sock', b'{}', expected_identity='nobody')


class ServerChecksClient(Base):
    def test_unlisted_client_denied(self):
        b = ProtectedBroker(self.root / 'b.sock', self.root, {NOT_ME})
        b.start()
        self.addCleanup(b.close)
        t = serve_in_thread(b)
        try:
            r = broker_request(b.path, 'read', 'public-status.txt', expected_uid=ME)
        except (ConnectionRefusedError, PermissionError, OSError):
            r = {'ok': False}                      # Windows: the pipe's access list may refuse the open outright
        t.join(4)
        self.assertFalse(r['ok'])


class NoSquatting(Base):
    def test_second_service_on_same_name_refused(self):
        a = zg_platform.Listener(self.root / 'svc.sock', {ME})
        a.start()
        self.addCleanup(a.close)
        with self.assertRaises(FileExistsError):
            zg_platform.Listener(self.root / 'svc.sock', {ME}).start()


class SlowClient(Base):
    def test_stalled_client_dropped(self):
        b = ProtectedBroker(self.root / 'b.sock', self.root, {ME})
        b.start()
        self.addCleanup(b.close)
        if IS_WINDOWS:
            import win32con, win32file
            h = win32file.CreateFile(zg_platform._pipe_name(b.path), win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None,
                                     win32con.OPEN_EXISTING, 0, None)
            win32file.WriteFile(h, b'\x00\x00')    # half a length header, then nothing
            self.addCleanup(win32file.CloseHandle, h)
        else:
            import socket
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.connect(str(b.path))
            c.sendall(b'{')
            self.addCleanup(c.close)
        t0 = time.monotonic()
        b.serve_once()
        self.assertLess(time.monotonic() - t0, 3.0)


class SafeRead(Base):
    def test_plain_file_ok(self):
        self.assertEqual(protected_read(self.root, 'public-status.txt'), 'safe')

    def test_not_allowlisted(self):
        with self.assertRaises(PermissionError):
            protected_read(self.root, 'secret.txt')

    def test_hard_link_refused(self):
        secret = self.root / 'secret.txt'
        secret.write_text('TOP SECRET', encoding='utf-8')
        (self.root / 'public-status.txt').unlink()
        os.link(secret, self.root / 'public-status.txt')
        with self.assertRaises(PermissionError):
            protected_read(self.root, 'public-status.txt')

    def test_symlink_refused(self):
        secret = self.root / 'secret.txt'
        secret.write_text('TOP SECRET', encoding='utf-8')
        (self.root / 'public-status.txt').unlink()
        try:
            os.symlink(secret, self.root / 'public-status.txt')
        except OSError:
            self.skipTest('creating symlinks needs Developer Mode or admin on Windows')
        with self.assertRaises((PermissionError, OSError)):
            protected_read(self.root, 'public-status.txt')

    def test_oversize_refused(self):
        (self.root / 'public-status.txt').write_text('x' * 5000, encoding='utf-8')
        with self.assertRaises(ValueError):
            protected_read(self.root, 'public-status.txt')

    def test_path_tricks_refused(self):
        for bad in ('../public-status.txt', 'a/b', '..', ''):
            with self.assertRaises(PermissionError):
                zg_platform.safe_read(self.root, bad)


@unittest.skipUnless(IS_WINDOWS, 'Windows junctions')
class WindowsJunction(Base):
    def test_junction_root_refused(self):
        import subprocess
        target = self.root / 'real'
        target.mkdir()
        (target / 'public-status.txt').write_text('safe', encoding='utf-8')
        link = self.root / 'jroot'
        subprocess.run(['cmd', '/c', 'mklink', '/J', str(link), str(target)], check=True, capture_output=True)
        with self.assertRaises(PermissionError):
            protected_read(link, 'public-status.txt')


if __name__ == '__main__':
    unittest.main()
