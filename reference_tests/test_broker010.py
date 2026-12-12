import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from broker import ProtectedBroker, broker_request, protected_read

@unittest.skipUnless(hasattr(socket, 'SO_PEERCRED'), 'Linux only')
class Broker010(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root/'public-status.txt').write_text('healthy')
        self.path = self.root/'broker.sock'
        self.broker = ProtectedBroker(self.path, self.root, {os.getuid()})
        self.broker.start()

    def tearDown(self):
        self.broker.close()
        self.tmp.cleanup()

    def exchange(self, operation, resource):
        thread = threading.Thread(target=self.broker.serve_once)
        thread.start()
        try:
            return broker_request(self.path, operation, resource, expected_uid=os.getuid())
        finally:
            thread.join(timeout=3)

    def test_allowlisted_read(self):
        self.assertEqual(self.exchange('read', 'public-status.txt'), {'ok':True,'data':'healthy'})

    def test_disallowed_operation(self):
        self.assertFalse(self.exchange('write','public-status.txt')['ok'])

    def test_disallowed_resource(self):
        self.assertFalse(self.exchange('read','secrets.txt')['ok'])

    def test_traversal(self):
        self.assertFalse(self.exchange('read','../public-status.txt')['ok'])

    def test_symlink(self):
        (self.root/'public-status.txt').unlink()
        (self.root/'public-status.txt').symlink_to('/etc/passwd')
        with self.assertRaises(OSError):
            protected_read(self.root,'public-status.txt')

    def test_unauthorized_uid(self):
        self.broker.allowed_uids = frozenset({os.getuid()+1})
        self.assertFalse(self.exchange('read','public-status.txt')['ok'])

    def test_socket_permissions(self):
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)

    def test_existing_socket_path_refused(self):
        other = ProtectedBroker(self.path,self.root,{os.getuid()})
        with self.assertRaises(FileExistsError): other.start()

    def test_non_regular_file(self):
        (self.root/'public-status.txt').unlink()
        (self.root/'public-status.txt').mkdir()
        with self.assertRaises((PermissionError, OSError)):
            protected_read(self.root,'public-status.txt')

    def test_size_limit(self):
        (self.root/'public-status.txt').write_bytes(b'a'*4097)
        with self.assertRaises(ValueError): protected_read(self.root,'public-status.txt')
