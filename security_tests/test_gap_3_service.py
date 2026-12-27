"""Gap test, part 3 of 4: the witness service on a real socket, and the cut wire (42 cases).

  E  malformed, oversized, stalled and hostile HTTP                       26 cases
  F  the wire going up and down at random while the pipeline works        16 cases
"""
import json, random, socket, threading, time
import pytest
from gap_kit import Far, signed_request, core_gateway, read, ZeroGravity, ws, WitnessError
from witness_client import RemoteWitness
from fortress import verify_document
from pipeline import WITNESS_RETRY_SECONDS

DEADLINE = 0.6


@pytest.fixture(scope='module')
def http(tmp_path_factory):
    far = Far(tmp_path_factory.mktemp('far'))
    srv = ws.WitnessHTTPServer(('127.0.0.1', 0), far.service, connection_seconds=DEADLINE, max_connections=8)
    threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
    port = srv.server_address[1]
    far.remote = RemoteWitness(f'http://127.0.0.1:{port}', far.keys, far.host_key, 'host-1', timeout=3.0)
    far.remote.for_log('hardened').observe({'seq': 1, 'digest': 'a' * 64})
    yield far, port
    srv.shutdown(); srv.server_close(); far.close()


def _send(port, chunks, wait=4.0):
    """Send the chunks (bytes, or a float = pause), then read until the far side hangs up."""
    out = b''
    with socket.create_connection(('127.0.0.1', port), timeout=wait) as s:
        try:
            for c in chunks:
                if isinstance(c, float):
                    time.sleep(c)
                else:
                    s.sendall(c)
            while True:
                data = s.recv(65536)
                if not data:
                    break
                out += data
        except OSError:
            pass
    return out


def _post(body, extra=b'', version=b'1.0', path=b'/v1', length=None):
    n = len(body) if length is None else length
    return b'POST ' + path + b' HTTP/' + version + b'\r\nContent-Length: ' + str(n).encode() + b'\r\n' + extra + b'\r\n' + body


BIG = ws.MAX_BODY
ABUSE = {
    'get':                      [b'GET /v1 HTTP/1.0\r\n\r\n'],
    'head':                     [b'HEAD /v1 HTTP/1.0\r\n\r\n'],
    'put':                      [b'PUT /v1 HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}'],
    'delete':                   [b'DELETE /v1 HTTP/1.0\r\n\r\n'],
    'options':                  [b'OPTIONS * HTTP/1.0\r\n\r\n'],
    'lowercase_method':         [b'post /v1 HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}'],
    'made_up_method':           [b'SIGN /v1 HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}'],
    'wrong_path':               [_post(b'{}', path=b'/')],
    'path_with_query':          [_post(b'{}', path=b'/v1?admin=1')],
    'path_trailing_slash':      [_post(b'{}', path=b'/v1/')],
    'path_traversal':           [_post(b'{}', path=b'/v1/../../witness_key.pem')],
    'no_length':                [b'POST /v1 HTTP/1.0\r\n\r\n{}'],
    'length_not_a_number':      [b'POST /v1 HTTP/1.0\r\nContent-Length: two\r\n\r\n{}'],
    'length_negative':          [_post(b'{}', length=-5)],
    'length_zero':              [_post(b'', length=0)],
    'length_over_limit':        [_post(b'{}', length=BIG + 1)],
    'length_astronomical':      [_post(b'{}', length=10 ** 18)],
    'two_lengths':              [b'POST /v1 HTTP/1.0\r\nContent-Length: 2\r\nContent-Length: 999999\r\n\r\n{}'],
    'chunked':                  [b'POST /v1 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n'],
    'body_shorter_then_silence': [_post(b'{"a"', length=500), DEADLINE * 3],
    'headers_then_silence':     [b'POST /v1 HTTP/1.0\r\nContent-Length: 10\r\n', DEADLINE * 3],
    'one_byte_then_silence':    [b'P', DEADLINE * 3],
    'binary_garbage':           [bytes(range(256)) * 4],
    'tls_hello_on_plain_port':  [b'\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03' + b'\x00' * 200],
    'huge_request_line':        [b'POST /' + b'a' * 70000 + b' HTTP/1.0\r\n\r\n'],
    'two_hundred_headers':      [b'POST /v1 HTTP/1.0\r\n' + b''.join(b'X-%d: y\r\n' % i for i in range(200)) + b'\r\n'],
}


@pytest.mark.parametrize('name', sorted(ABUSE))
def test_E_http_abuse(http, name):
    """Rule: nothing but a correctly signed request gets a 200; no request can hold the service past its
    deadline; and the service answers an honest caller straight afterwards."""
    far, port = http
    before = far.snapshot()
    start = time.monotonic()
    reply = _send(port, ABUSE[name])
    took = time.monotonic() - start
    assert not reply.startswith(b'HTTP/1.0 200') and b'"signature"' not in reply
    assert took < DEADLINE * 3 + 1.5, f'held the connection for {took:.1f}s'
    assert far.remote.for_log('hardened').latest() == {'seq': 1, 'digest': 'a' * 64}    # still serving, same history
    assert far.snapshot() == before


# =====================================================================================================
# F. The cut wire. Rule: however the connection to the witness comes and goes, the pipeline never lets
#    more than max_unwitnessed actions in a row go without a receipt, never does anything while refusing,
#    never hammers a witness that is down, and recovers by itself once the witness is back.
# =====================================================================================================
class _CountingWire:
    def __init__(self, wire):
        self.wire, self.attempts = wire, 0

    def __call__(self, raw):
        self.attempts += 1
        return self.wire(raw)


@pytest.mark.parametrize('seed', range(4))
@pytest.mark.parametrize('bound', (1, 2, 3, 5))
def test_F_random_outages(tmp_path, bound, seed):
    rng = random.Random(seed * 100 + bound)
    far = Far(tmp_path / 'far')
    counting = _CountingWire(far.wire)
    remote = RemoteWitness('direct://test', far.keys, far.host_key, 'host-1', transport=counting)
    gw, tok = core_gateway(tmp_path)
    clock = [1000.0]
    zg = ZeroGravity(gw, witness=remote, max_unwitnessed=bound, mono=lambda: clock[0])
    assert read(zg, tok, 0)['decision'] == 'ALLOW'
    per_action = gw.head()['seq']                                           # audit records one action writes
    witnessed = lambda: far.witness.for_log('gateway').last()[0]
    for step in range(1, 60):
        if rng.random() < 0.3:
            far.wire.up = not far.wire.up
        clock[0] += rng.choice((0.0, 0.2, 1.0, WITNESS_RETRY_SECONDS + 0.5))
        head_before, attempts_before, t = gw.head(), counting.attempts, clock[0]
        out = read(zg, tok, step)
        assert out['decision'] == 'ALLOW' or (out['decision'], out['reason']) == ('DENY', 'WITNESS_UNAVAILABLE'), out
        if out['decision'] == 'DENY':
            assert gw.head() == head_before, 'a refused request still did something'
            assert counting.attempts - attempts_before <= 1, 'more than one call to a witness that is down'
        assert zg.unwitnessed <= bound
        assert gw.head()['seq'] - witnessed() <= bound * per_action, 'more unwitnessed actions than the bound allows'
    far.wire.up = True
    clock[0] += WITNESS_RETRY_SECONDS + 0.5
    assert read(zg, tok, 999)['decision'] == 'ALLOW' and zg.unwitnessed == 0   # recovers without help
    assert gw.verify_audit(witness=remote)
    gw.close(); far.close()
