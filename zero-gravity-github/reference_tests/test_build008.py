import http.client
import json
import threading
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fortress import Gateway, issue_token, sign_document
from service import serve
from lab import run_cases
import time

class Build008(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.key = Ed25519PrivateKey.generate()
        now = int(time.time())
        pub = {'test': self.key.public_key()}
        policy = sign_document({'version': 1, 'issued_at': now-1, 'expires_at': now+600, 'rules': [
            {'tenant':'lab','principal':'agent','action':'repository.read','resource':'repo://demo','effect':'ALLOW'}]}, self.key, 'test')
        self.gateway = Gateway(Path(self.tmp.name)/'db.sqlite', policy, pub, pub, self.key, 'test')
        self.server = serve(self.gateway)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown(); self.thread.join(); self.server.server_close(); self.gateway.close(); self.tmp.cleanup()

    def send(self, payload, path='/v1/authorize'):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        body = json.dumps(payload)
        conn.request('POST', path, body=body, headers={'Content-Type':'application/json'})
        response = conn.getresponse()
        result = response.status, json.loads(response.read())
        conn.close()
        return result

    def token(self):
        return issue_token(self.key, 'test', 'agent', 'lab', 'zg-issuer', 'zg-gateway')

    def test_authorized(self):
        status, data = self.send({'token':self.token(), 'request':{'request_id':'a','action':'repository.read','resource':'repo://demo'}})
        self.assertEqual((status, data['decision']), (200, 'ALLOW'))

    def test_unauthorized(self):
        status, data = self.send({'token':self.token(), 'request':{'request_id':'b','action':'repository.write','resource':'repo://demo'}})
        self.assertEqual((status, data['decision']), (403, 'DENY'))

    def test_forgery(self):
        token = self.token(); token['signature'] = 'bad'
        self.assertEqual(self.send({'token':token, 'request':{'request_id':'c','action':'repository.read','resource':'repo://demo'}})[0], 403)

    def test_bad_envelope(self):
        self.assertEqual(self.send({'hello':'world'})[0], 400)

    def test_unknown_path(self):
        self.assertEqual(self.send({}, '/not-here')[0], 404)

    def test_no_external_bind(self):
        with self.assertRaises(ValueError): serve(self.gateway, '0.0.0.0')

    def test_lab_100(self):
        results = run_cases(Path(self.tmp.name)/'ledger.sqlite')
        self.assertEqual(len(results), 100)
        self.assertTrue(all(ok for _,ok in results))

    def test_ledger_persists(self):
        path = Path(self.tmp.name)/'ledger.sqlite'
        run_cases(path, 1)
        import sqlite3
        with sqlite3.connect(path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM cases').fetchone()[0], 10)
