"""Offline contract tests: literal wire oracles; no native socket is opened."""
import dataclasses
import copy
import enum
import errno
import hashlib
import hmac
import importlib.util
import json
import os
import pathlib
import selectors
import socket
import sys
import threading
import types
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('acceptance_proxy', ROOT / 'guest/proxy.py')
proxy = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = proxy
spec.loader.exec_module(proxy)
VECTORS = json.loads((ROOT / 'contracts/vectors.json').read_text())
# Test-only endpoints from M1 release/control fixtures, never production facts.
HOSTS = {'FRONTEND': 'frontend.example.test', 'BACKEND': 'backend.example.test'}
ORIGINS = tuple((key, 'https://' + value) for key, value in HOSTS.items())
REQUEST = b'CONNECT frontend.example.test:443 HTTP/1.1\r\nHost: frontend.example.test:443\r\n\r\n'
OK = b'HTTP/1.1 200 Connection Established\r\n\r\n'
CONTROL = next(v['canonical'].encode() for v in VECTORS['accepted'] if v['name'] == 'control')
# C3/C4 (E3, R6, P10). The run capability bytes([7])*32 stays with the bootstrap and the host; the
# proxy holds only k_vsock = derive(capability, 'vsock-stream'), the Task 3 vector 5814c714...4d00.
CAPABILITY = bytes([7]) * 32
VSOCK_KEY = hmac.new(CAPABILITY, b'acceptance:key-derivation:v1\0vsock-stream\0', hashlib.sha256).digest()
TOPOLOGY_KEY = hmac.new(CAPABILITY, b'acceptance:key-derivation:v1\0topology-admission\0', hashlib.sha256).digest()
# The host's per-stream challenge frame: a 2-byte big-endian length (16), then 16 bytes (00..0f here).
NONCE = bytes(range(16))


def challenge(nonce=NONCE):
    return len(nonce).to_bytes(2, 'big') + nonce


CHALLENGE = challenge()


def proof(sequence=1, nonce=NONCE, run_id='1' * 32, key=VSOCK_KEY):
    """Independent C4 oracle: HMAC-SHA256(k_vsock, domain || nonce || runId || sequence (8-byte BE))."""
    message = b'acceptance:vsock-stream:v1\0' + nonce + run_id.encode('ascii') + sequence.to_bytes(8, 'big')
    return hmac.new(key, message, hashlib.sha256).digest()


# --- Task 22d (S2-R99): the native socket constants as the real stdlib types them ---------------------------------------
# CPython 3.12's socket.py (lines 76-89) replaces _socket's integer AF_*, SOCK_* and MSG_* constants with members of its
# own IntEnum/IntFlag classes AddressFamily, SocketKind and MsgFlag; SOL_SOCKET, SO_ERROR and SHUT_WR stay plain int, and
# selectors.EVENT_READ/EVENT_WRITE are plain int. Boot 4's PROXY child refused the real module on exactly this, so every
# native socket double here carries these types, built the way socket.py builds them. The numbers are Linux's, used as
# test values only.
NATIVE_SOCKET_INTEGERS = dict(AF_INET=2, AF_VSOCK=40, SOCK_STREAM=1, SOCK_NONBLOCK=2048, SOCK_CLOEXEC=524288,
                              SOL_SOCKET=1, SO_ERROR=4, SHUT_WR=1, MSG_CTRUNC=8)
SOCKET_FAMILIES = ('AddressFamily', 'SocketKind', 'MsgFlag')
# The ruling's table, an independent oracle: each constant's family class, or None where only exactly int is admitted.
NATIVE_SOCKET_FAMILY = dict(AF_INET='AddressFamily', AF_VSOCK='AddressFamily', SOCK_STREAM='SocketKind',
                            SOCK_NONBLOCK='SocketKind', SOCK_CLOEXEC='SocketKind', SOL_SOCKET=None, SO_ERROR=None,
                            SHUT_WR=None, MSG_CTRUNC='MsgFlag')


def replica_socket_constants(integers=NATIVE_SOCKET_INTEGERS):
    """The nine constants and three family classes a stdlib socket module has over INTEGERS: _socket's plain ints, then
    socket.py's own IntEnum._convert_ and IntFlag._convert_ calls, with its filters, on a scratch module."""
    name = 'acceptance_proxy_test_socket_replica'
    module = types.ModuleType(name)
    vars(module).update(integers)
    sys.modules[name] = module
    try:
        enum.IntEnum._convert_('AddressFamily', name, lambda C: C.isupper() and C.startswith('AF_'))
        enum.IntEnum._convert_('SocketKind', name, lambda C: C.isupper() and C.startswith('SOCK_'))
        enum.IntFlag._convert_('MsgFlag', name, lambda C: C.isupper() and C.startswith('MSG_'))
    finally:
        del sys.modules[name]
    return {key: vars(module)[key] for key in (*integers, *SOCKET_FAMILIES)}


SOCKET_CONSTANTS = replica_socket_constants()
# Class doubles of the socket module inherit these; namespace doubles spread SOCKET_CONSTANTS.
SocketConstants = type('SocketConstants', (), dict(SOCKET_CONSTANTS))


class Clock:
    def __init__(self): self.wall, self.mono = 100, 10
    def sample(self): return self.wall, self.mono
    def wait(self, milliseconds):
        self.wall += milliseconds
        self.mono += milliseconds


class Stream:
    """Exact nonblocking bytes/ancillary boundary, with controllable partial I/O."""
    def __init__(self, data=(), *, partial=4096, ancillary=(), flags=0):
        self.parts = list(data)
        self.partial = partial
        self.ancillary, self.flags = ancillary, flags
        self.written = bytearray()
        self.closes = self.ends = 0
        self.read_bounds, self.write_bounds = [], []
    def read(self, max_bytes):
        self.read_bounds.append(max_bytes)
        if not self.parts: return None
        part = self.parts.pop(0)
        if isinstance(part, Exception): raise part
        if part is None: return None
        if len(part) > max_bytes:
            self.parts.insert(0, part[max_bytes:])
            part = part[:max_bytes]
        return proxy.ChannelMessage(part, self.ancillary, self.flags)
    def write(self, data):
        self.write_bounds.append(len(data))
        if isinstance(self.partial, Exception): raise self.partial
        if self.partial is None: return None
        n = min(self.partial, len(data))
        self.written.extend(data[:n])
        return n
    def end_write(self): self.ends += 1
    def close(self): self.closes += 1


class Listener:
    def __init__(self, clients, endpoint):
        self.clients, self.endpoint, self.closes = list(clients), endpoint, 0
    def accept(self): return self.clients.pop(0) if self.clients else None
    def close(self): self.closes += 1


class Sockets:
    def __init__(self, clients=(), *, complete=True, endpoint=('127.0.0.1', 3128)):
        self.clients = list(clients)
        self.complete, self.endpoint = complete, endpoint
        self.calls, self.listener = [], None
    def listen(self, address, port, backlog):
        self.calls.append((address, port, backlog))
        self.listener = Listener(self.clients, self.endpoint)
        return self.listener
    def stop_requested(self):
        return self.complete and all(c.closes == 1 for c in self.clients)


class Transport:
    """One-use fake transport. By default every opened stream first delivers the host's
    challenge frame (C4); challenge=None leaves each stream exactly as the test built it."""
    def __init__(self, streams=(), *, loss_at=None, challenge=CHALLENGE):
        self.streams = list(streams)
        self.calls, self.closes, self.claims, self.checks = [], 0, 0, 0
        self.loss_at, self.challenge = loss_at, challenge
    def claim(self):
        self.claims += 1
        if self.claims > 1: raise OSError('one use')
    def check(self):
        self.checks += 1
        if self.loss_at is not None and self.checks >= self.loss_at: raise OSError('lost')
    def open(self, cid, service, binding):
        self.calls.append((cid, service, binding))
        if not self.streams: raise OSError('no stream')
        result = self.streams.pop(0)
        if isinstance(result, Exception): raise result
        if self.challenge is not None and isinstance(result, Stream):
            result.parts.insert(0, self.challenge)
        return result
    def close(self): self.closes += 1


def config(sockets, clock=None, **changes):
    binding = proxy.RunBinding('1' * 32, VSOCK_KEY, 190, 1,
                               'b' * 64, 'a' * 64, ORIGINS)
    values = dict(destinations=HOSTS.copy(), binding=binding,
                  aggregate_bytes=10000, idle_timeout_ms=20, run_timeout_ms=50,
                  clock=clock or Clock(), sockets=sockets)
    values.update(changes)
    return proxy.ProxyConfig(**values)


BACKEND_REQUEST = REQUEST.replace(b'frontend', b'backend')
# T9-1: the CONNECT shape Chromium's proxy client sends (brief literal; test-only hosts).
CHROMIUM_HOSTS = {'FRONTEND': 'fe.example.test', 'BACKEND': 'be.example.test'}
CHROMIUM_CONNECT = (b'CONNECT fe.example.test:443 HTTP/1.1\r\nHost: fe.example.test:443\r\n'
                    b'Proxy-Connection: keep-alive\r\nUser-Agent: Mozilla/5.0 (X11; Linux aarch64)\r\n\r\n')
# One schema-valid denial per pinned inherited-frame field (T9-4).
FRAME_FIELD_DENIALS = (
    ('runId', '2' * 32), ('vsockKey', '08' * 32), ('expiresAt', 191), ('firstSequence', 2),
    ('manifestIdentity', 'e' * 64), ('configIdentity', 'e' * 64),
    ('origins', {'BACKEND': 'https://backend.example.test', 'FRONTEND': 'https://other.example.test'}),
    ('aggregateBytes', 9999), ('idleTimeoutMs', 21), ('runTimeoutMs', 51))


def control(destination='FRONTEND', sequence=1):
    """The literal Task 1 control vector, re-targeted; length-prefixed as on the wire."""
    value = CONTROL.replace(b'FRONTEND', destination.encode()).replace(
        b'"sequence":1', b'"sequence":' + str(sequence).encode())
    return len(value).to_bytes(2, 'big') + value


def setup(destination='FRONTEND', sequence=1, nonce=NONCE):
    """C4 stream setup as written after the host's challenge: the control frame, then the
    proof frame (2-byte length 32, then the 32-byte proof)."""
    return control(destination, sequence) + b'\x00\x20' + proof(sequence, nonce)


def connect_result(wire, hosts):
    """parse_connect's destination, or its rejection code, so a rejection is an assertion failure."""
    try:
        return proxy.parse_connect(wire, hosts)
    except proxy.ProxyError as error:
        return 'REJECTED:' + str(error)


def oserror(code):
    """Inert OSError carrying exactly one errno (Python maps it to its subclass)."""
    return OSError(code, 'inert ' + errno.errorcode[code])


class FaultStream(Stream):
    """Raises a chosen inert error on the nth call of one operation; optional failing close."""
    def __init__(self, data=(), *, faults=None, close_error=None, **kwargs):
        super().__init__(data, **kwargs)
        self.faults, self.counts, self.close_error = dict(faults or {}), {}, close_error
    def _fault(self, operation):
        self.counts[operation] = self.counts.get(operation, 0) + 1
        error = self.faults.get((operation, self.counts[operation]))
        if error is not None: raise error
    def read(self, max_bytes):
        self._fault('read'); return super().read(max_bytes)
    def write(self, data):
        self._fault('write'); return super().write(data)
    def end_write(self):
        self._fault('end'); return super().end_write()
    def close(self):
        super().close()
        if self.close_error is not None: raise self.close_error


class TickClock(Clock):
    """Calls on_tick(n) after the nth 1 ms loop wait; the loop's only sleep."""
    def __init__(self, on_tick=None):
        super().__init__(); self.ticks = 0; self.on_tick = on_tick
    def wait(self, milliseconds):
        super().wait(milliseconds); self.ticks += 1
        if self.on_tick: self.on_tick(self.ticks)


class CountingListener(Listener):
    def __init__(self, clients, endpoint):
        super().__init__(clients, endpoint); self.accepts = 0
    def accept(self):
        self.accepts += 1; return super().accept()


class CountingSockets(Sockets):
    """Counts accept() calls; stop_requested() is supplied by the test."""
    def __init__(self, clients, stop):
        super().__init__(clients, complete=False); self.stop = stop
    def listen(self, address, port, backlog):
        self.calls.append((address, port, backlog))
        self.listener = CountingListener(self.clients, self.endpoint)
        return self.listener
    def stop_requested(self): return self.stop()


class LateAncillary(Stream):
    """Carries ancillary data from its third read on (after the challenge and one empty read)."""
    def read(self, max_bytes):
        message = super().read(max_bytes)
        if message is None or len(self.read_bounds) < 3: return message
        return proxy.ChannelMessage(message.data, ((1, 1, b'fd'),), message.flags)


class AfterListener(Listener):
    """Hands out the next client only after every client handed out before has closed."""
    def __init__(self, clients, endpoint):
        super().__init__(clients, endpoint); self.given = []
    def accept(self):
        if not self.clients or any(c.closes == 0 for c in self.given): return None
        self.given.append(self.clients.pop(0)); return self.given[-1]


class AfterSockets(Sockets):
    def listen(self, address, port, backlog):
        self.calls.append((address, port, backlog))
        self.listener = AfterListener(self.clients, self.endpoint)
        return self.listener


class ProxyTests(unittest.TestCase):
    # Break: accepting a broadened target or normalizing ambiguous authority.
    def test_FE_BE_443_accept(self):
        for name, target in [('FRONTEND', 'frontend.example.test'), ('BACKEND', 'backend.example.test')]:
            wire = ('CONNECT ' + target + ':443 HTTP/1.1\r\nHost: ' + target + ':443\r\n\r\n').encode()
            self.assertEqual(proxy.parse_connect(wire, HOSTS), name)

    def test_alternate_host_suffix_dot_IP_port_reject(self):
        for authority in ['frontend.example.test.evil:443', 'frontend.example.test.:443',
                          'FRONTEND.example.test:443', '8.8.8.8:443', '[::1]:443',
                          '[::ffff:127.0.0.1]:443', 'frontend.example.test:0443',
                          'frontend.example.test:8443', 'user@frontend.example.test:443',
                          'https://frontend.example.test:443', 'frontend%2eexample.test:443',
                          'frontend.example.test:443/path', 'frontend.example.test:443#x']:
            with self.subTest(authority=authority), self.assertRaises(proxy.ProxyError):
                proxy.parse_connect(('CONNECT ' + authority + ' HTTP/1.1\r\nHost: ' + authority + '\r\n\r\n').encode(), HOSTS)

    def test_duplicate_malformed_oversized_headers_reject(self):
        for wire in [REQUEST.replace(b'\r\n\r\n', b'\r\nHost: frontend.example.test:443\r\n\r\n'),
                     REQUEST.replace(b'Host:', b'Host :'), REQUEST.replace(b'\r\n', b'\n'),
                     REQUEST.replace(b'Host:', b' host:'), REQUEST.replace(b'Host:', b'X-Target:'),
                     REQUEST.replace(b'Host: frontend', b'Host: backend'),
                     REQUEST[:-2], REQUEST + b'extra', REQUEST.replace(b'\r\n\r\n', b'\r\nContent-Length: 0\r\n\r\n'),
                     REQUEST.replace(b'\r\n\r\n', b'\r\nTransfer-Encoding: chunked\r\n\r\n'),
                     REQUEST.replace(b'\r\n\r\n', b'\r\nUser-Agent: ' + b'x' * 4096 + b'\r\n\r\n'),
                     REQUEST.replace(b'Host:', b'Host:\x00'), REQUEST.replace(b'Host:', b'Host:\xff')]:
            with self.subTest(wire=wire[:100]), self.assertRaises(proxy.ProxyError): proxy.parse_connect(wire, HOSTS)

    def test_header_exact_4096_boundary(self):
        wire = REQUEST[:-2] + b'User-Agent: ' + b'x' * (4096 - len(REQUEST) - 14) + b'\r\n\r\n'
        self.assertEqual(len(wire), 4096)
        self.assertEqual(proxy.parse_connect(wire, HOSTS), 'FRONTEND')
        with self.assertRaises(proxy.ProxyError): proxy.parse_connect(wire[:-4] + b'x\r\n\r\n', HOSTS)

    def test_ordinary_HTTP_SOCKS_CONNECT_UDP_reject(self):
        for wire in [b'GET https://frontend.example.test/ HTTP/1.1\r\n\r\n', b'\x05\x01\x00',
                     REQUEST.replace(b'CONNECT ', b'CONNECT-UDP '), REQUEST.replace(b'HTTP/1.1', b'HTTP/2'),
                     REQUEST.replace(b'CONNECT ', b'connect '), REQUEST.replace(b'CONNECT ', b'CONNECT  ')]:
            with self.subTest(wire=wire[:100]), self.assertRaises(proxy.ProxyError): proxy.parse_connect(wire, HOSTS)

    def run_case(self, clients, brokers, **changes):
        sockets = Sockets(clients)
        cfg = config(sockets, **changes)
        transport = Transport(brokers)
        return proxy.serve_proxy(cfg, transport), cfg, sockets, transport

    # Break: sending hostnames, TLS bytes before control, or physical EOF as logical EOF.
    def test_control_vector_fixed_endpoint_and_opaque_EOF_framing(self):
        client = Stream([REQUEST + b'\x16\x03\x01secret', b''])
        broker = Stream([b'\x00\x03\x80\xff\x01\x00\x00'])
        outcome, cfg, sockets, transport = self.run_case([client], [broker])
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual(bytes(broker.written), setup() + b'\x00\x09\x16\x03\x01secret\x00\x00')
        self.assertEqual(bytes(client.written), OK + b'\x80\xff\x01')
        self.assertEqual((client.ends, client.closes, broker.closes), (1, 1, 1))
        self.assertEqual([(cid, port) for cid, port, _ in transport.calls], [(2, 4050)])
        self.assertEqual(outcome.used_bytes, 12)

    def test_partial_header_control_data_and_writes_preserve_bytes(self):
        client = Stream([REQUEST[:7], REQUEST[7:], b'abc', b''], partial=2)
        broker = Stream([b'\x00', b'\x02', b'\x00', b'\xff', b'\x00', b'\x00'], partial=7)
        outcome, _, _, _ = self.run_case([client], [broker], idle_timeout_ms=120000, run_timeout_ms=1000)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual(bytes(client.written), OK + b'\x00\xff')
        self.assertEqual(bytes(broker.written), setup() + b'\x00\x03abc\x00\x00')
        self.assertLessEqual(max(client.read_bounds + broker.read_bounds + client.write_bounds + broker.write_bounds), 4096)

    def test_listens_127001_only(self):
        sockets, transport = Sockets(), Transport()
        outcome = proxy.serve_proxy(config(sockets), transport)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual(sockets.calls, [('127.0.0.1', 3128, 16)])
        for endpoint in [('0.0.0.0', 3128), ('::1', 3128), ('127.0.0.1', 9999)]:
            sockets, transport = Sockets(endpoint=endpoint), Transport()
            outcome = proxy.serve_proxy(config(sockets), transport)
            self.assertEqual(outcome.code, 'LISTENER_DENIED')
            self.assertEqual(sockets.listener.closes, 1)

    def test_no_DNS_api(self):
        client, broker = Stream([REQUEST, b'']), Stream([b'\x00\x00'])
        with patch.object(socket, 'socket', side_effect=AssertionError('real socket')), \
             patch.object(socket, 'getaddrinfo', side_effect=AssertionError('DNS')), \
             patch.object(socket, 'gethostbyname', side_effect=AssertionError('DNS')), \
             patch.object(socket, 'create_connection', side_effect=AssertionError('real connect')):
            outcome, _, _, _ = self.run_case([client], [broker])
        self.assertEqual(outcome.code, 'COMPLETE')

    def test_broker_loss_closes_all_tunnels_latches_failed(self):
        clients, brokers = [Stream([REQUEST]), Stream([REQUEST])], [Stream(), Stream()]
        sockets, transport = Sockets(clients), Transport(brokers, loss_at=8)
        cfg = config(sockets)
        outcome = proxy.serve_proxy(cfg, transport)
        self.assertEqual(outcome.code, 'TRANSPORT_LOST')
        self.assertEqual([c.closes for c in clients + brokers], [1, 1, 1, 1])
        self.assertEqual(sockets.listener.closes, 1)
        self.assertEqual(transport.closes, 1)
        self.assertEqual(proxy.serve_proxy(cfg, transport).code, 'TERMINAL')
        self.assertEqual(len(transport.calls), 2)

    def test_no_retry_or_restart_resume(self):
        client, broker = Stream([REQUEST]), Stream([OSError('lost')])
        outcome, cfg, sockets, transport = self.run_case([client], [broker])
        self.assertEqual(outcome.code, 'TRANSPORT_LOST')
        self.assertEqual(proxy.serve_proxy(cfg, transport).code, 'TERMINAL')
        fresh = config(Sockets([Stream([REQUEST])]))
        self.assertEqual(proxy.serve_proxy(fresh, transport).code, 'IDENTITY_MISMATCH')
        self.assertEqual(len(transport.calls), 1)

    def test_ancillary_fd_reject(self):
        for side in ['client', 'broker']:
            client = Stream([REQUEST], ancillary=((1, 1, b'fd'),) if side == 'client' else ())
            broker = Stream([b'\x00\x00'], ancillary=((1, 1, b'fd'),) if side == 'broker' else ())
            outcome, _, sockets, _ = self.run_case([client], [broker])
            self.assertEqual(outcome.code, 'CHANNEL_DENIED')
            self.assertEqual(client.closes, 1)
            self.assertEqual(sockets.listener.closes, 1)
        for flags in [1, 8, 32, True]:
            outcome, _, _, _ = self.run_case([Stream([REQUEST], flags=flags)], [Stream()])
            self.assertEqual(outcome.code, 'CHANNEL_DENIED')

    def test_forged_or_replayed_stream_proof_rejected_by_real_verifier(self):
        # T9-3 (replaces the fake-binding mismatch test): the proofs the proxy actually wrote are
        # checked against their recorded challenges with the real stream_proof, compared in
        # constant time as the host does (BrokerTests binds the host verifier to the same vector).
        n1, n2 = bytes(range(16)), bytes(range(16, 32))
        clients = [Stream([REQUEST, b'']), Stream([BACKEND_REQUEST, b''])]
        brokers = [Stream([challenge(n1), b'\x00\x00']), Stream([challenge(n2), b'\x00\x00'])]
        sockets, transport = Sockets(clients), Transport(brokers, challenge=None)
        self.assertEqual(proxy.serve_proxy(config(sockets), transport).code, 'COMPLETE')

        def recorded(stream):
            data = bytes(stream.written)
            size = int.from_bytes(data[:2], 'big')
            self.assertEqual(data[2 + size:4 + size], b'\x00\x20')
            return json.loads(data[2:2 + size]), data[4 + size:36 + size]

        def verify(nonce, frame, candidate):
            expected = proxy.stream_proof(VSOCK_KEY, nonce, frame['runId'], frame['sequence'])
            return hmac.compare_digest(candidate, expected)

        (c1, p1), (c2, p2) = recorded(brokers[0]), recorded(brokers[1])
        self.assertEqual((c1['sequence'], c2['sequence']), (1, 2))
        self.assertTrue(verify(n1, c1, p1))
        self.assertTrue(verify(n2, c2, p2))
        # Replays: a recorded proof never answers another challenge, sequence or run.
        self.assertFalse(verify(n2, c1, p1), 'replayed for another challenge')
        self.assertFalse(verify(n1, c2, p1), 'replayed for another sequence')
        self.assertFalse(verify(n1, dict(c1, runId='2' * 32), p1), 'replayed for another run')
        # Forgeries: the raw capability or the topology key in place of k_vsock, a flipped bit.
        for key in (CAPABILITY, TOPOLOGY_KEY):
            self.assertFalse(verify(n1, c1, proxy.stream_proof(key, n1, '1' * 32, 1)))
        self.assertFalse(verify(n1, c1, bytes([p1[0] ^ 1]) + p1[1:]))
        # Neither key nor capability ever reaches a stream.
        for stream in brokers:
            self.assertNotIn(VSOCK_KEY, bytes(stream.written))
            self.assertNotIn(CAPABILITY, bytes(stream.written))

    def test_sequence_controls_do_not_reset_across_tunnels(self):
        clients = [Stream([REQUEST, b'']), Stream([REQUEST.replace(b'frontend', b'backend'), b''])]
        brokers = [Stream([b'\x00\x00']), Stream([b'\x00\x00'])]
        outcome, _, _, _ = self.run_case(clients, brokers)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual(bytes(brokers[1].written), setup('BACKEND', 2) + b'\x00\x00')

    def test_aggregate_bytes_counts_both_directions_before_forwarding(self):
        client, broker = Stream([REQUEST + b'abcd']), Stream([b'\x00\x03xyz'])
        outcome, _, _, _ = self.run_case([client], [broker], aggregate_bytes=6)
        self.assertEqual(outcome.code, 'BYTE_LIMIT')
        self.assertEqual(outcome.used_bytes, 4)
        self.assertEqual(bytes(client.written), OK)
        self.assertEqual(bytes(broker.written), setup() + b'\x00\x04abcd')

    def test_aggregate_bytes_never_reset_between_completed_tunnels(self):
        # Hold the second CONNECT until the first has completed; common ceiling persists.
        first, second = Stream([REQUEST + b'abcd', b'']), Stream([None] * 8 + [REQUEST + b'xyz', b''])
        brokers = [Stream([b'\x00\x00']), Stream([b'\x00\x00'])]
        outcome, _, _, _ = self.run_case([first, second], brokers, aggregate_bytes=6)
        self.assertEqual(outcome.code, 'BYTE_LIMIT')
        self.assertEqual(outcome.used_bytes, 4)
        self.assertNotIn(b'xyz', bytes(brokers[1].written))

    def test_idle_incomplete_header_and_pending_write_close_only_that_tunnel(self):
        for name, client, broker, opened in [
                ('header', Stream([b'CON']), Stream(), 0),
                ('pending-write', Stream([REQUEST]), Stream(partial=None), 1),
                ('partial-record', Stream([REQUEST]), Stream([b'\x00']), 1)]:
            with self.subTest(path=name):
                outcome, _, sockets, transport = self.run_case([client], [broker], idle_timeout_ms=3)
                self.assertNotEqual(outcome.code, 'IDLE_TIMEOUT')
                self.assertEqual(outcome.code, 'COMPLETE')
                self.assertEqual((client.closes, broker.closes, len(transport.calls)), (1, opened, opened))
                self.assertEqual((sockets.listener.closes, transport.closes), (1, 1))

    def test_run_lifetime_expiry_without_tunnels(self):
        clock, sockets = Clock(), Sockets(complete=False)
        outcome = proxy.serve_proxy(config(sockets, clock, run_timeout_ms=3), Transport())
        self.assertEqual(outcome.code, 'EXPIRED')
        self.assertEqual(clock.mono, 13)
        self.assertEqual(sockets.listener.closes, 1)

    def test_wall_expiry_and_backward_clock_fail_closed(self):
        class JumpClock(Clock):
            def wait(self, milliseconds): self.wall = 190
        class BackwardClock(Clock):
            def wait(self, milliseconds): self.mono = 9
        for clock, code in [(JumpClock(), 'EXPIRED'), (BackwardClock(), 'CLOCK')]:
            sockets = Sockets([Stream([REQUEST])], complete=False)
            transport = Transport([Stream()])
            outcome = proxy.serve_proxy(config(sockets, clock), transport)
            self.assertEqual(outcome.code, code)
            self.assertEqual(sockets.listener.closes, 1)

    def test_physical_EOF_never_counts_as_logical_EOF(self):
        for data in [[b''], [b'\x00', b''], [b'\x00\x02x', b'']]:
            client, broker = Stream([REQUEST]), Stream(data)
            outcome, _, _, _ = self.run_case([client], [broker])
            self.assertEqual(outcome.code, 'TRANSPORT_LOST')
            self.assertEqual((client.closes, broker.closes), (1, 1))

    def test_oversized_broker_record_is_rejected_before_body(self):
        outcome, _, _, _ = self.run_case([Stream([REQUEST])], [Stream([b'\x10\x01forbidden'])])
        self.assertEqual(outcome.code, 'CHANNEL_DENIED')

    def test_zero_invalid_and_failed_writes_latch_failure(self):
        for partial in [0, OSError('write')]:
            client, broker = Stream([REQUEST]), Stream(partial=partial)
            outcome, _, _, transport = self.run_case([client], [broker])
            self.assertEqual(outcome.code, 'TRANSPORT_LOST')
            self.assertEqual((client.closes, broker.closes, transport.closes), (1, 1, 1))

    def test_config_rejects_unvalidated_limits_destinations_and_binding(self):
        for changes in [dict(aggregate_bytes=0), dict(aggregate_bytes=1073741825), dict(aggregate_bytes=True),
                        dict(idle_timeout_ms=120001), dict(idle_timeout_ms=0), dict(run_timeout_ms=1200001),
                        dict(run_timeout_ms=0), dict(destinations={'FRONTEND': HOSTS['FRONTEND']}),
                        dict(destinations={'FRONTEND': HOSTS['FRONTEND'], 'BACKEND': 'evil.example.test'}),
                        dict(destinations={'FRONTEND': '8.8.8.8', 'BACKEND': HOSTS['BACKEND']})]:
            sockets = Sockets()
            outcome = proxy.serve_proxy(config(sockets, **changes), Transport())
            self.assertEqual(outcome.code, 'CONFIG_DENIED')
            self.assertEqual(sockets.calls, [])

    def test_binding_invalid_fields_are_denied(self):
        for field, value in [('run_id', 'owner'), ('vsock_key', b'x'), ('vsock_key', bytearray(32)),
                             ('first_sequence', True), ('first_sequence', 0), ('first_sequence', 9007199254740992),
                             ('manifest_identity', 'z' * 64), ('expires_at', True), ('expires_at', 100)]:
            sockets = Sockets()
            cfg = config(sockets)
            cfg = dataclasses.replace(cfg, binding=dataclasses.replace(cfg.binding, **{field: value}))
            outcome = proxy.serve_proxy(cfg, Transport())
            self.assertEqual(outcome.code, 'CONFIG_DENIED')
            self.assertEqual(sockets.calls, [])

    def test_terminal_phase_or_abort_never_opens_listener(self):
        for phase, event in [('DONE', 'readResult'), ('FAILED', 'cleanup'), ('FINALIZE', 'finalize'),
                             ('PREFLIGHT', 'abort'), ('PREFLIGHT', 'login')]:
            sockets = Sockets()
            outcome = proxy.serve_proxy(config(sockets, phase=phase, event=event), Transport())
            self.assertEqual(outcome.code, 'CONFIG_DENIED')
            self.assertEqual(sockets.calls, [])

    # Independent deadline oracles: equality is expired, and ready data cannot
    # renew an already elapsed idle/run lease.
    def test_idle_and_run_deadlines_precede_late_header_data_broker_and_write(self):
        class DeadlineClock(Clock):
            def __init__(self, jump): super().__init__(); self.jump = jump
            def wait(self, milliseconds): self.wall += self.jump; self.mono += self.jump

        cases = [
            (Stream([b'CON', REQUEST]), Stream(), 'header'),
            (Stream([REQUEST, b'late']), Stream(), 'client'),
            (Stream([REQUEST]), Stream([b'\x00\x04late']), 'broker'),
            (Stream([REQUEST], partial=None), Stream(), 'write'),
        ]
        for client, broker, name in cases:
            with self.subTest(path=name):
                sockets, transport = Sockets([client]), Transport([broker])
                outcome = proxy.serve_proxy(config(sockets, DeadlineClock(20)), transport)
                # T9-2: the idle deadline closes only this tunnel; the run then stops normally.
                self.assertEqual(outcome.code, 'COMPLETE')
                self.assertNotIn(b'late', bytes(client.written) + bytes(broker.written))
                self.assertEqual((client.closes, broker.closes,
                                  sockets.listener.closes, transport.closes),
                                 (1, 0 if name == 'header' else 1, 1, 1))

        client, broker = Stream([REQUEST, b'late']), Stream()
        sockets, transport = Sockets([client]), Transport([broker])
        outcome = proxy.serve_proxy(
            config(sockets, DeadlineClock(20), idle_timeout_ms=100, run_timeout_ms=20),
            transport)
        self.assertEqual(outcome.code, 'EXPIRED')
        self.assertNotIn(b'late', broker.written)

    def test_deadline_and_wall_rollback_rechecked_after_fallible_read(self):
        class MutableClock(Clock): pass
        class ClockedStream(Stream):
            def __init__(self, clock, data, change):
                super().__init__(data); self.clock, self.change = clock, change
            def read(self, maximum):
                message = super().read(maximum)
                if self.read_bounds and len(self.read_bounds) == 2:
                    self.change(self.clock)
                return message

        for code, change in [
            ('COMPLETE', lambda clock: setattr(clock, 'mono', 30)),   # idle: per-tunnel close (T9-2)
            ('CLOCK', lambda clock: setattr(clock, 'wall', 99)),
        ]:
            with self.subTest(code=code):
                clock = MutableClock()
                client = ClockedStream(clock, [REQUEST, b'late'], change)
                broker = Stream()
                sockets, transport = Sockets([client]), Transport([broker])
                cfg = config(sockets, clock)
                outcome = proxy.serve_proxy(cfg, transport)
                self.assertEqual(outcome.code, code)
                self.assertNotIn(b'late', broker.written)
                self.assertEqual(proxy.serve_proxy(cfg, transport).code, 'TERMINAL')
                self.assertEqual((client.closes, broker.closes,
                                  sockets.listener.closes, transport.closes), (1, 1, 1, 1))

    def test_deadline_is_rechecked_before_fallible_terminal_decisions(self):
        class DeadlineTransport(Transport):
            def __init__(self, clock, path, streams=()):
                super().__init__(streams); self.clock, self.path = clock, path
            def claim(self):
                if self.path == 'claim':
                    self.clock.mono = 30
                    raise OSError('late claim failure')
                return super().claim()
            def check(self):
                if self.path == 'check':
                    self.clock.mono = 30
                    raise OSError('late check failure')
                return super().check()
            def open(self, cid, service, binding):
                if self.path == 'open':
                    self.clock.mono = 30
                    raise OSError('late open failure')
                return super().open(cid, service, binding)

        class DeadlineStream(Stream):
            def __init__(self, clock, path, data=()):
                super().__init__(data); self.clock, self.path = clock, path
            def read(self, maximum):
                if self.path == 'read' and len(self.read_bounds) == 1:
                    self.clock.mono = 30
                    raise OSError('late read failure')
                return super().read(maximum)
            def write(self, data):
                if self.path == 'write':
                    self.clock.mono = 30
                    raise OSError('late write failure')
                return super().write(data)
            def end_write(self):
                if self.path == 'end':
                    self.clock.mono = 30
                    raise OSError('late end failure')
                return super().end_write()

        for path in ('claim', 'check'):
            with self.subTest(path=path):
                clock, sockets = Clock(), Sockets(complete=False)
                outcome = proxy.serve_proxy(
                    config(sockets, clock, run_timeout_ms=20),
                    DeadlineTransport(clock, path))
                self.assertEqual(outcome.code, 'EXPIRED')

        for path in ('read', 'write', 'open', 'end'):
            # mono 30: idle (20) has elapsed; the run (50) has not, unless run_timeout_ms is 20.
            for run_timeout, code in ((50, 'TRANSPORT_LOST'), (20, 'EXPIRED')):
                with self.subTest(path=path, run_timeout=run_timeout):
                    clock = Clock()
                    client = DeadlineStream(clock, path, [REQUEST, b''])
                    broker = DeadlineStream(clock, path, [None])
                    sockets = Sockets([client])
                    transport = DeadlineTransport(clock, path, [broker])
                    outcome = proxy.serve_proxy(config(sockets, clock, run_timeout_ms=run_timeout), transport)
                    self.assertEqual(outcome.code, code)
                    self.assertEqual((client.closes, broker.closes if path != 'open' else 0,
                                      sockets.listener.closes, transport.closes),
                                     (1, 1 if path != 'open' else 0, 1, 1))

        class DeadlineListener(Listener):
            def __init__(self, clock): super().__init__((), ('127.0.0.1', 3128)); self.clock = clock
            def accept(self):
                self.clock.mono = 30
                raise OSError('late accept failure')
        class DeadlineSockets(Sockets):
            def __init__(self, clock, path): super().__init__(complete=False); self.clock, self.path = clock, path
            def listen(self, address, port, backlog):
                if self.path == 'listen':
                    self.clock.mono = 30
                    raise OSError('late listen failure')
                self.listener = DeadlineListener(self.clock)
                return self.listener
            def stop_requested(self):
                self.clock.mono = 30
                raise OSError('late stop failure')

        for path in ('listen', 'accept'):
            with self.subTest(path=path):
                clock = Clock(); sockets = DeadlineSockets(clock, path)
                outcome = proxy.serve_proxy(
                    config(sockets, clock, run_timeout_ms=20), Transport())
                self.assertEqual(outcome.code, 'EXPIRED')

        class StopSockets(DeadlineSockets):
            def listen(self, address, port, backlog):
                self.listener = Listener((), ('127.0.0.1', 3128))
                return self.listener
        clock = Clock()
        sockets = StopSockets(clock, 'stop')
        outcome = proxy.serve_proxy(
            config(sockets, clock, run_timeout_ms=20), Transport())
        self.assertEqual(outcome.code, 'EXPIRED')

    def test_backward_wall_between_iterations_fails_before_progress(self):
        class WallRollbackClock(Clock):
            def wait(self, milliseconds): self.wall = 99; self.mono += 1
        client, broker = Stream([REQUEST, b'late']), Stream([None, b'\x00\x00'])
        sockets, transport = Sockets([client]), Transport([broker])
        cfg = config(sockets, WallRollbackClock())
        outcome = proxy.serve_proxy(cfg, transport)
        self.assertEqual(outcome.code, 'CLOCK')
        self.assertNotIn(b'late', broker.written)
        self.assertEqual(proxy.serve_proxy(cfg, transport).code, 'TERMINAL')
        self.assertEqual((client.closes, broker.closes,
                          sockets.listener.closes, transport.closes), (1, 1, 1, 1))

    # ---- Task 5: T9-1 Chromium CONNECT shape.
    def chromium_config(self, sockets, clock=None, **changes):
        binding = dataclasses.replace(config(Sockets()).binding, origins=tuple(
            (name, 'https://' + host) for name, host in CHROMIUM_HOSTS.items()))
        return config(sockets, clock, destinations=CHROMIUM_HOSTS.copy(), binding=binding, **changes)

    def test_chromium_connect_with_proxy_connection_keep_alive_accepted(self):
        self.assertEqual(connect_result(CHROMIUM_CONNECT, CHROMIUM_HOSTS), 'FRONTEND')
        backend = CHROMIUM_CONNECT.replace(b'fe.example.test', b'be.example.test')
        self.assertEqual(connect_result(backend, CHROMIUM_HOSTS), 'BACKEND')
        # Optional and order-independent, like Host and User-Agent.
        reordered = (b'CONNECT fe.example.test:443 HTTP/1.1\r\nProxy-Connection: keep-alive\r\n'
                     b'Host: fe.example.test:443\r\n\r\n')
        self.assertEqual(connect_result(reordered, CHROMIUM_HOSTS), 'FRONTEND')
        # The serving loop admits it end to end: one control, the 200, opaque bytes, logical EOF.
        client, broker = Stream([CHROMIUM_CONNECT + b'\x16\x03\x01', b'']), Stream([b'\x00\x01\x17\x00\x00'])
        sockets, transport = Sockets([client]), Transport([broker])
        outcome = proxy.serve_proxy(self.chromium_config(sockets), transport)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual(bytes(broker.written), setup() + b'\x00\x03\x16\x03\x01\x00\x00')
        self.assertEqual(bytes(client.written), OK + b'\x17')
        self.assertEqual(len(transport.calls), 1)

    def test_proxy_connection_variants_rejected(self):
        self.assertEqual(connect_result(CHROMIUM_CONNECT, CHROMIUM_HOSTS), 'FRONTEND')
        line = b'Proxy-Connection: keep-alive\r\n'
        variants = {
            'duplicate': CHROMIUM_CONNECT.replace(line, line + line),
            'close': CHROMIUM_CONNECT.replace(line, b'Proxy-Connection: close\r\n'),
            'lowercase-name': CHROMIUM_CONNECT.replace(line, b'proxy-connection: keep-alive\r\n'),
            'proxy-authorization': CHROMIUM_CONNECT.replace(line, b'Proxy-Authorization: Basic AAAA\r\n'),
            'connection': CHROMIUM_CONNECT.replace(line, b'Connection: keep-alive\r\n'),
            'value-case': CHROMIUM_CONNECT.replace(line, b'Proxy-Connection: Keep-Alive\r\n'),
            'trailing-space': CHROMIUM_CONNECT.replace(line, b'Proxy-Connection: keep-alive \r\n'),
            'no-space': CHROMIUM_CONNECT.replace(line, b'Proxy-Connection:keep-alive\r\n'),
            'plus-connection': CHROMIUM_CONNECT.replace(line, line + b'Connection: keep-alive\r\n'),
        }
        for name, wire in variants.items():
            with self.subTest(variant=name), self.assertRaisesRegex(proxy.ProxyError, '^INVALID_CONNECT$'):
                proxy.parse_connect(wire, CHROMIUM_HOSTS)
        # In the serving loop a rejected variant is a protocol violation: the whole run latches.
        client, broker = Stream([variants['duplicate']]), Stream()
        sockets, transport = Sockets([client]), Transport([broker])
        outcome = proxy.serve_proxy(self.chromium_config(sockets), transport)
        self.assertEqual(outcome.code, 'CHANNEL_DENIED')
        self.assertEqual((transport.calls, client.closes), ([], 1))

    # ---- Task 5: T9-2 per-tunnel events stay local.
    def test_idle_tunnel_closes_only_itself_and_run_continues(self):
        clock, closed_at = Clock(), {}
        class Recorded(Stream):
            def __init__(self, name, data): super().__init__(data); self.name = name
            def close(self): super().close(); closed_at.setdefault(self.name, clock.mono)
        idle, idle_broker = Recorded('idle', [REQUEST + b'abc']), Recorded('idle-broker', [])
        active = Recorded('active', [BACKEND_REQUEST] + [b'x'] * 60 + [b''])
        active_broker = Recorded('active-broker', [b'\x00\x01y'] * 60 + [b'\x00\x00'])
        sockets, transport = Sockets([idle, active]), Transport([idle_broker, active_broker])
        outcome = proxy.serve_proxy(config(sockets, clock, run_timeout_ms=1000), transport)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual([s.closes for s in (idle, idle_broker, active, active_broker)], [1, 1, 1, 1])
        # A (last progress at mono 10, idle 20) closed at its own deadline, client and vsock
        # together, while B kept exchanging bytes and finished much later.
        self.assertEqual((closed_at['idle'], closed_at['idle-broker']), (30, 30))
        self.assertGreater(closed_at['active'], 60)
        self.assertEqual(bytes(idle_broker.written), setup() + b'\x00\x03abc')
        self.assertEqual(bytes(active.written), OK + b'y' * 60)
        self.assertEqual(bytes(active_broker.written), setup('BACKEND', 2) + b'\x00\x01x' * 60 + b'\x00\x00')
        # Bytes stay charged: A's 3 bytes count with B's 120.
        self.assertEqual(outcome.used_bytes, 3 + 60 + 60)
        self.assertEqual((sockets.listener.closes, transport.closes, len(transport.calls)), (1, 1, 2))

    def test_client_eof_before_header_closes_only_that_client(self):
        other, broker = Stream([REQUEST, None, None, b'']), Stream([None, None, b'\x00\x01z\x00\x00'])
        quiet, partial = Stream([b'']), Stream([REQUEST[:10], b''])
        outcome, _, sockets, transport = self.run_case([other, quiet, partial], [broker],
                                                       idle_timeout_ms=1000, run_timeout_ms=1000)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual([s.closes for s in (other, quiet, partial, broker)], [1, 1, 1, 1])
        self.assertEqual(len(transport.calls), 1, 'no vsock for a client that never sent a header')
        self.assertEqual(bytes(quiet.written) + bytes(partial.written), b'')
        self.assertEqual(bytes(other.written), OK + b'z')
        self.assertEqual(bytes(broker.written), setup() + b'\x00\x00')
        self.assertEqual(outcome.used_bytes, 1)

    def test_write_after_client_close_closes_only_that_tunnel(self):
        # Reviewer probe2: the browser closed a pooled tunnel; the server's late record
        # (TLS close_notify) is written after the client's EOF and gets EPIPE.
        class ClosedPeer(Stream):
            eof = False
            def read(self, max_bytes):
                message = super().read(max_bytes)
                if message is not None and message.data == b'': self.eof = True
                return message
            def write(self, data):
                if self.eof: raise BrokenPipeError(errno.EPIPE, 'inert EPIPE')
                return super().write(data)
        closing = ClosedPeer([REQUEST, None, None, b''])
        closing_broker = Stream([None] * 6 + [b'\x00\x05\x15\x03\x03\x00\x02', b'\x00\x00'])
        other = Stream([BACKEND_REQUEST] + [None] * 10 + [b''])
        other_broker = Stream([None] * 10 + [b'\x00\x01w\x00\x00'])
        outcome, _, sockets, transport = self.run_case(
            [closing, other], [closing_broker, other_broker], idle_timeout_ms=1000, run_timeout_ms=1000)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual([s.closes for s in (closing, closing_broker, other, other_broker)], [1, 1, 1, 1])
        self.assertEqual(bytes(closing.written), OK)
        self.assertEqual(bytes(closing_broker.written), setup() + b'\x00\x00')
        self.assertEqual(bytes(other.written), OK + b'w')
        self.assertEqual(outcome.used_bytes, 5 + 1, 'the undelivered late record stays charged')

    def p36_case(self, op, code):
        """Tunnel A fails on the client socket with errno CODE at OP; tunnel B completes."""
        error = oserror(code)
        if op == 'read-header':
            a, a_broker, charged = Stream([REQUEST[:7], error]), None, 0
        elif op == 'read-tunnel':
            a, a_broker, charged = Stream([REQUEST + b'ab', error]), Stream(), 2
        elif op == 'write-ok':
            a, a_broker, charged = FaultStream([REQUEST], faults={('write', 1): error}), Stream(), 0
        elif op == 'write-data':
            a, a_broker, charged = FaultStream([REQUEST], faults={('write', 2): error}), Stream([b'\x00\x03xyz']), 3
        else:  # shutdown of the client write side after the broker's logical EOF
            a, a_broker, charged = FaultStream([REQUEST], faults={('end', 1): error}), Stream([b'\x00\x02xy\x00\x00']), 2
        b, b_broker = Stream([BACKEND_REQUEST + b'q', None, b'']), Stream([None, b'\x00\x01r\x00\x00'])
        return a, a_broker, b, b_broker, charged

    def test_client_reset_pipe_or_notconn_closes_only_that_tunnel(self):
        for code in (errno.ECONNRESET, errno.EPIPE, errno.ENOTCONN):
            for op in ('read-header', 'read-tunnel', 'write-ok', 'write-data', 'shutdown'):
                with self.subTest(errno=errno.errorcode[code], op=op):
                    a, a_broker, b, b_broker, charged = self.p36_case(op, code)
                    brokers = [s for s in (a_broker, b_broker) if s is not None]
                    outcome, _, sockets, transport = self.run_case(
                        [a, b], brokers, idle_timeout_ms=1000, run_timeout_ms=1000)
                    self.assertEqual(outcome.code, 'COMPLETE')
                    self.assertEqual([s.closes for s in [a] + brokers + [b]], [1] * (len(brokers) + 2))
                    sequence = len(brokers)
                    self.assertEqual(bytes(b_broker.written),
                                     setup('BACKEND', sequence) + b'\x00\x01q\x00\x00')
                    self.assertEqual(bytes(b.written), OK + b'r')
                    self.assertEqual(outcome.used_bytes, charged + 2, 'bytes stay charged')
                    self.assertEqual((sockets.listener.closes, transport.closes), (1, 1))
        # The tunnel's vsock stream needs a proven close; a failed one is whole-run uncertainty.
        b, b_broker = Stream([BACKEND_REQUEST] + [None] * 5), Stream()
        a = Stream([REQUEST + b'ab', oserror(errno.ECONNRESET)])
        a_broker = FaultStream(close_error=OSError('inert unresolved vsock close'))
        outcome, _, sockets, _ = self.run_case([b, a], [b_broker, a_broker],
                                               idle_timeout_ms=1000, run_timeout_ms=1000)
        self.assertEqual(outcome.code, 'CLEANUP_UNCERTAIN')
        self.assertEqual((a.closes, b.closes, b_broker.closes, sockets.listener.closes), (1, 1, 1, 1))
        self.assertEqual(a_broker.closes, 2, 'only the unresolved vsock close is retried, once')

    def test_other_client_errno_still_latches(self):
        for code in (errno.EBADF, errno.EINVAL, None):
            for op in ('read-header', 'read-tunnel', 'write-ok', 'write-data', 'shutdown'):
                with self.subTest(errno=errno.errorcode.get(code), op=op):
                    a, a_broker, b, b_broker, _ = self.p36_case(op, errno.ECONNRESET)
                    error = oserror(code) if code is not None else OSError('inert, no errno')
                    if isinstance(a, FaultStream):
                        a.faults = {key: error for key in a.faults}
                    else:
                        a.parts = [error if isinstance(part, Exception) else part for part in a.parts]
                    # The bystander opens first, so a whole-run latch must close its vsock too.
                    bystander, bystander_broker = Stream([BACKEND_REQUEST] + [None] * 5), Stream()
                    brokers = [s for s in (bystander_broker, a_broker) if s is not None]
                    outcome, _, sockets, _ = self.run_case(
                        [bystander, a], brokers, idle_timeout_ms=1000, run_timeout_ms=1000)
                    self.assertEqual(outcome.code, 'TRANSPORT_LOST')
                    self.assertEqual([s.closes for s in [a, bystander] + brokers], [1] * (2 + len(brokers)))
        # The vsock side never uses the client set: these errnos on the broker stream are loss.
        for name, broker in [
                ('read-ECONNRESET', Stream([None, oserror(errno.ECONNRESET)])),
                ('write-EPIPE', FaultStream(faults={('write', 1): oserror(errno.EPIPE)})),
                ('shutdown-ENOTCONN', FaultStream([None, None], faults={('end', 1): oserror(errno.ENOTCONN)}))]:
            with self.subTest(vsock=name):
                client = Stream([REQUEST, None, b''])
                outcome, _, _, _ = self.run_case([client], [broker], idle_timeout_ms=1000, run_timeout_ms=1000)
                self.assertEqual(outcome.code, 'TRANSPORT_LOST')
                self.assertEqual((client.closes, broker.closes), (1, 1))

    def test_whole_run_latch_kept_for_transport_protocol_caps_and_clock(self):
        class BackwardAt3(Clock):
            waits = 0
            def wait(self, milliseconds):
                super().wait(milliseconds); self.waits += 1
                if self.waits == 3: self.mono -= 2
        cases = [
            ('vsock-loss:check', dict(loss_at=3), [REQUEST], Stream(), {}, 'TRANSPORT_LOST'),
            ('vsock-loss:physical-eof', {}, [REQUEST], Stream([None, b'']), {}, 'TRANSPORT_LOST'),
            ('vsock-loss:read-error', {}, [REQUEST], Stream([None, OSError('inert vsock loss')]), {}, 'TRANSPORT_LOST'),
            ('protocol:oversized-record', {}, [REQUEST], Stream([None, b'\x10\x01x']), {}, 'CHANNEL_DENIED'),
            # Ancillary data on a data read (the challenge read is the stream's first and clean).
            ('protocol:ancillary', {}, [REQUEST], LateAncillary([None, b'x']), {}, 'CHANNEL_DENIED'),
            ('protocol:connect', {}, [None, None, b'GET / HTTP/1.1\r\n\r\n'], None, {}, 'CHANNEL_DENIED'),
            ('aggregate-cap', {}, [REQUEST, None, b'abcd'], Stream(), dict(aggregate_bytes=3), 'BYTE_LIMIT'),
            ('run-expiry', {}, [REQUEST], Stream(), dict(run_timeout_ms=5), 'EXPIRED'),
            ('clock-fault', {}, [REQUEST], Stream(), dict(clock=BackwardAt3()), 'CLOCK'),
        ]
        for name, transport_options, a_parts, a_broker, changes, code in cases:
            with self.subTest(cause=name):
                a = Stream(a_parts)
                b, b_broker = Stream([BACKEND_REQUEST] + [None] * 10), Stream()
                brokers = [s for s in (a_broker, b_broker) if s is not None]
                sockets, transport = Sockets([a, b], complete=False), Transport(brokers, **transport_options)
                settings = dict(idle_timeout_ms=1000, run_timeout_ms=1000); settings.update(changes)
                cfg = config(sockets, **settings)
                outcome = proxy.serve_proxy(cfg, transport)
                self.assertEqual(outcome.code, code)
                # Whole run: the healthy bystander tunnel B is closed with it.
                self.assertEqual([s.closes for s in [a, b] + brokers], [1] * (2 + len(brokers)))
                self.assertEqual((sockets.listener.closes, transport.closes), (1, 1))
                self.assertEqual(proxy.serve_proxy(cfg, transport).code, 'TERMINAL')

    def test_per_tunnel_close_rechecks_transport_first(self):
        # P37: a transport fault visible when a tunnel would close on its own is whole-run.
        class ArmedTransport(Transport):
            armed = False
            def check(self):
                super().check()
                if self.armed: raise OSError('inert vsock loss seen at the per-tunnel close')
        class DisarmingClock(Clock):
            transport = None
            def wait(self, milliseconds):
                super().wait(milliseconds); self.transport.armed = False
        class Arming(Stream):
            """On read number AT: optionally make the transport fault visible, and advance the clock."""
            def __init__(self, data, transport, clock, at, advance, arm):
                super().__init__(data)
                self.transport, self.clock, self.at, self.advance, self.arm = transport, clock, at, advance, arm
            def read(self, max_bytes):
                if len(self.read_bounds) + 1 == self.at:
                    if self.arm: self.transport.armed = True
                    self.clock.mono += self.advance
                return super().read(max_bytes)
        for name, parts, at, advance in [('eof-before-header', [b''], 1, 0),
                                         ('client-reset', [REQUEST, oserror(errno.ECONNRESET)], 2, 0),
                                         ('idle', [REQUEST[:7], None], 2, 20)]:
            for arm in (True, False):
                with self.subTest(close=name, armed=arm):
                    clock, transport = DisarmingClock(), ArmedTransport([Stream()])
                    clock.transport = transport
                    client = Arming(parts, transport, clock, at, advance, arm)
                    sockets = Sockets([client])
                    outcome = proxy.serve_proxy(config(sockets, clock, run_timeout_ms=1000), transport)
                    # Armed: the fault is visible at the close itself (the loop-top check had passed).
                    self.assertEqual(outcome.code, 'TRANSPORT_LOST' if arm else 'COMPLETE')
                    self.assertEqual(client.closes, 1)

    def test_vsock_failure_after_idle_deadline_latches_not_absorbed(self):
        # P37: a vsock-side failure observed after the tunnel's idle deadline is loss; the idle
        # deadline only discards late *data*. Client-socket failures follow P36.
        def late(stream_type, clock, before=1, **kwargs):
            class Late(stream_type):
                def read(self, max_bytes):
                    if len(self.read_bounds) == before: clock.mono += 25
                    return super().read(max_bytes)
            return Late(**kwargs)
        cases = [
            ('vsock-read-error', 'broker', [None, OSError('inert vsock loss')], 'TRANSPORT_LOST'),
            ('vsock-physical-eof', 'broker', [None, b''], 'TRANSPORT_LOST'),
            ('client-other-errno', 'client', [REQUEST, oserror(errno.EBADF)], 'TRANSPORT_LOST'),
            ('client-reset', 'client', [REQUEST, oserror(errno.ECONNRESET)], 'COMPLETE'),
            ('vsock-late-data', 'broker', [None, b'\x00\x04late'], 'COMPLETE'),
        ]
        for name, side, parts, code in cases:
            with self.subTest(case=name):
                clock = Clock()
                if side == 'broker':
                    # The host's challenge is the stream's first read (C4).
                    a, a_broker = Stream([REQUEST, None, None]), late(Stream, clock, 2, data=parts)
                else:
                    a, a_broker = late(Stream, clock, data=parts), Stream()
                sockets, transport = Sockets([a]), Transport([a_broker])
                outcome = proxy.serve_proxy(config(sockets, clock, run_timeout_ms=1000), transport)
                self.assertEqual(outcome.code, code)
                self.assertNotIn(b'late', bytes(a.written))
                self.assertEqual((a.closes, a_broker.closes, transport.closes), (1, 1, 1))
        # A vsock write failure after the idle deadline is loss as well.
        clock = Clock()
        class LateFailingWrite(Stream):
            def write(self, data):
                clock.mono += 25; raise OSError('inert vsock write loss')
        a, a_broker = Stream([REQUEST]), LateFailingWrite()
        outcome = proxy.serve_proxy(config(Sockets([a]), clock, run_timeout_ms=1000), Transport([a_broker]))
        self.assertEqual(outcome.code, 'TRANSPORT_LOST')

    def test_protocol_violation_read_across_idle_deadline_latches_whole_run(self):
        # Fix round 1 (review I-1): bytes read across a tunnel's idle deadline are discarded,
        # never forwarded or charged, but a protocol violation in them (with the bytes already
        # buffered) is still a whole-run cause. Valid late bytes stay a per-tunnel idle close.
        def late(clock, parts, at):
            class Late(Stream):
                def read(self, max_bytes):
                    if len(self.read_bounds) + 1 == at: clock.mono += 25   # straddles idle (20)
                    return super().read(max_bytes)
            return Late(parts)
        # (name, late side, parts, expected outcome, client bytes, vsock opened, used bytes)
        cases = [
            # The reviewer's four probe cases.
            ('broker:oversized-record', 'broker', [None, b'\x10\x01x'], 'CHANNEL_DENIED', OK, 1, 0),
            ('broker:bytes-after-logical-eof', 'broker', [None, b'\x00\x00x'], 'CHANNEL_DENIED', OK, 1, 0),
            ('client:non-connect', 'client', [None, b'GET / HTTP/1.1\r\n\r\n'], 'CHANNEL_DENIED', b'', 0, 0),
            ('client:header-over-4096', 'client', [None, b'C' * 4096], 'CHANNEL_DENIED', b'', 0, 0),
            # The violation needs the bytes buffered before the deadline as well.
            ('broker:oversized-split', 'broker', [b'\x10', b'\x01x'], 'CHANNEL_DENIED', OK, 1, 0),
            ('broker:after-eof-split', 'broker', [b'\x00\x01y\x00', b'\x00x'], 'CHANNEL_DENIED', OK + b'y', 1, 1),
            ('client:non-connect-split', 'client', [b'GET / HTTP/1.1\r\n', b'\r\n'], 'CHANNEL_DENIED', b'', 0, 0),
            ('client:over-4096-split', 'client', [b'C' * 4000, b'C' * 96], 'CHANNEL_DENIED', b'', 0, 0),
            # Controls: valid late bytes are discarded by a per-tunnel close; the run continues.
            ('control:broker-record', 'broker', [None, b'\x00\x04late'], 'COMPLETE', OK, 1, 0),
            ('control:broker-logical-eof', 'broker', [None, b'\x00\x02la\x00\x00'], 'COMPLETE', OK, 1, 0),
            ('control:client-connect', 'client', [None, REQUEST], 'COMPLETE', b'', 0, 0),
            ('control:client-partial-header', 'client', [REQUEST[:7], REQUEST[7:20]], 'COMPLETE', b'', 0, 0),
            ('control:client-tunnel-data', 'client', [REQUEST, b'late'], 'COMPLETE', OK, 1, 0),
        ]
        for name, side, parts, code, client_bytes, opened, used in cases:
            with self.subTest(case=name):
                clock = Clock()
                if side == 'broker':
                    # The host's challenge is the stream's first read (C4): parts[1] is read 3.
                    client, broker = Stream([REQUEST, None, None]), late(clock, parts, 3)
                else:
                    client, broker = late(clock, parts, 2), Stream()
                sockets, transport = Sockets([client]), Transport([broker])
                outcome = proxy.serve_proxy(config(sockets, clock, run_timeout_ms=1000), transport)
                self.assertEqual(outcome.code, code)
                self.assertEqual(bytes(client.written), client_bytes)
                self.assertEqual(len(transport.calls), opened)
                if opened:
                    self.assertEqual(bytes(broker.written), setup(), 'late bytes never forwarded')
                self.assertEqual(outcome.used_bytes, used, 'late bytes never charged')
                self.assertEqual((client.closes, broker.closes, sockets.listener.closes, transport.closes),
                                 (1, opened, 1, 1))

    # ---- Task 5: capacity (P35 deferral, 1024 per-run cap).
    def test_seventeenth_concurrent_connection_deferred_not_latched(self):
        self.assertEqual(proxy._MAX_TUNNELS, 16)
        # (1) Fake loop: one live tunnel frees its slot after the 17th has waited.
        slot = Stream([None] * 20 + [b''])               # header phase; EOF at its 21st read
        live = [Stream([REQUEST]) for _ in range(15)]
        seventeenth, seventeenth_broker = Stream([REQUEST, b'']), Stream([b'\x00\x00'])
        brokers = [Stream() for _ in range(15)] + [seventeenth_broker]
        snapshots = []
        sockets = CountingSockets([slot] + live + [seventeenth], stop=lambda: seventeenth.closes == 1)
        clock = TickClock(lambda tick: snapshots.append(
            (tick, sockets.listener.accepts, len(sockets.listener.clients), slot.closes)))
        transport = Transport(brokers)
        outcome = proxy.serve_proxy(config(sockets, clock, idle_timeout_ms=1000, run_timeout_ms=1000), transport)
        self.assertEqual(outcome.code, 'COMPLETE')
        at_capacity = [s for s in snapshots if s[1] == 16 and s[3] == 0]
        self.assertGreaterEqual(len(at_capacity), 4)
        # Deferred: while 16 are live, accept() is never called (no spin on a readable
        # listener; the loop still sleeps once per iteration) and the 17th stays queued.
        self.assertTrue(all(s[2] == 1 for s in at_capacity))
        self.assertEqual([s[1] for s in snapshots[:16]], list(range(1, 17)))
        first_after = next(s for s in snapshots if s[3] == 1)
        self.assertEqual(first_after[1], 16, 'no accept in the iteration that freed the slot')
        self.assertEqual(sockets.listener.accepts, 17)
        self.assertEqual(len(transport.calls), 16)
        self.assertEqual(bytes(seventeenth_broker.written), setup('FRONTEND', 16) + b'\x00\x00')
        self.assertEqual([s.closes for s in [slot] + live + [seventeenth] + brokers], [1] * 33)
        self.assertEqual((sockets.listener.closes, transport.closes), (1, 1))

        # (2) STOP while at capacity is serviced at once; the deferred client is never accepted.
        live = [Stream([REQUEST]) for _ in range(16)]
        deferred, brokers = Stream([REQUEST]), [Stream() for _ in range(16)]
        clock = TickClock()
        sockets = CountingSockets(live + [deferred], stop=lambda: clock.ticks >= 20)
        outcome = proxy.serve_proxy(config(sockets, clock, idle_timeout_ms=1000, run_timeout_ms=1000),
                                    Transport(brokers))
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual((sockets.listener.accepts, deferred.read_bounds, deferred.closes), (16, [], 0))
        self.assertEqual([s.closes for s in live + brokers], [1] * 32)
        self.assertEqual(sockets.listener.closes, 1)

        # (3) Production path: the actual composition loop, FD ledger and native adapters.
        state = dict(iteration=0, stop=False, accepts=[], snapshots=[])
        slot, seventeenth = [], [REQUEST]
        def sink(h, owner):
            h.clients.extend([slot] + [[REQUEST] for _ in range(15)] + [seventeenth])
            rows = owner._context._inventory.rows
            endpoint, selector = owner._listener.socket, owner._sockets.stop_selector
            original_accept, original_select = endpoint.accept, selector.select
            def accept():
                state['accepts'].append((state['iteration'],
                    sum(row['kind'] == 'PROXY_ACCEPTED_STREAM' for row in rows.values())))
                return original_accept()
            endpoint.accept = accept
            # FD3 stays quiet until the test asks for STOP.
            selector.select = lambda timeout: [row for row in original_select(timeout)
                                               if state['stop'] or row[0].fd != 3]
        h = CompositionHarness(self, commands=[b'STOP'], sink=sink, limits=(1000, 1000))
        def tick():
            state['iteration'] += 1; i = state['iteration']
            state['snapshots'].append((i, len(h.clients), h.budget.deadline))
            if i == 20: slot.append(b'')                 # EOF before header frees one slot
            if i == 23: state['stop'] = True
        h.on_sleep = tick
        h.run(); self.assertEqual(len(h.owners), 1)
        self.assertEqual([i for i, _ in state['accepts']], list(range(16)) + [21])
        self.assertTrue(all(live < 16 for _, live in state['accepts']), 'accept() called at capacity')
        self.assertEqual([n for i, n, _ in state['snapshots'] if 16 <= i <= 21], [1] * 6)
        self.assertEqual(state['snapshots'][21][1], 0)
        self.assertEqual({deadline for _, _, deadline in state['snapshots']}, {None},
                         'a per-tunnel close never starts the shared cleanup budget')
        self.assertEqual((h.exit, h.frames[-1]['payload']['code'], h.frames[-1]['payload']['cleanupStatus']),
                         (0, 'COMPLETE', 'PROVEN'))
        self.assertEqual(sum(e.family == 40 for e in h.endpoints), 16)
        self.assertTrue(all(e.closes == 1 for e in h.endpoints))

    def test_total_tunnels_per_run_bounded_at_1024(self):
        self.assertEqual(getattr(proxy, '_MAX_TUNNELS_PER_RUN', None), 1024)
        ceiling = proxy._MAX_SAFE_INTEGER - (1024 - 1)
        class Sequential(Listener):
            """Hands out the next client only after every earlier one has closed."""
            def __init__(self, clients): super().__init__(clients, ('127.0.0.1', 3128)); self.given = []
            def accept(self):
                if not self.clients or any(c.closes == 0 for c in self.given): return None
                self.given.append(self.clients.pop(0)); return self.given[-1]
        class SequentialSockets(Sockets):
            def listen(self, address, port, backlog):
                self.calls.append((address, port, backlog)); self.listener = Sequential(self.clients)
                return self.listener
            def stop_requested(self): return False
        clients = [Stream([REQUEST, b'']) for _ in range(1025)]
        brokers = [Stream([b'\x00\x00']) for _ in range(1024)]
        sockets, transport = SequentialSockets(clients), Transport(brokers)
        binding = dataclasses.replace(config(Sockets()).binding, expires_at=10 ** 12, first_sequence=ceiling)
        cfg = config(sockets, binding=binding, idle_timeout_ms=1000, run_timeout_ms=1200000)
        outcome = proxy.serve_proxy(cfg, transport)
        self.assertEqual(outcome.code, 'CAPACITY')
        self.assertEqual(len(transport.calls), 1024, 'the 1025th CONNECT never opens a vsock')
        self.assertEqual(bytes(brokers[-1].written), setup('FRONTEND', proxy._MAX_SAFE_INTEGER) + b'\x00\x00')
        self.assertEqual((bytes(clients[-1].written), clients[-1].closes), (b'', 1))
        self.assertTrue(all(s.closes == 1 for s in clients + brokers))
        self.assertEqual((sockets.listener.closes, transport.closes), (1, 1))
        self.assertEqual(proxy.serve_proxy(cfg, transport).code, 'TERMINAL')
        # The firstSequence ceiling admits exactly 1024 sequences, at every entry point.
        for value, code in ((ceiling, 'COMPLETE'), (ceiling + 1, 'CONFIG_DENIED')):
            with self.subTest(first_sequence=value):
                sockets = Sockets()
                cfg = config(sockets, binding=dataclasses.replace(binding, first_sequence=value))
                self.assertEqual(proxy.serve_proxy(cfg, Transport()).code, code)
        self.assertEqual(proxy._BOOTSTRAP_RULE['fields']['firstSequence']['max'], ceiling)
        admit = lambda first: proxy.qualify_native_admission(
            dataclasses.replace(binding, first_sequence=first), HOSTS.copy(), 10000, 20, 50,
            runtime_identity='d' * 64, role_policy_identity='c' * 64, handoff_validator=lambda *_: True)
        self.assertEqual(admit(ceiling).binding.first_sequence, ceiling)
        with self.assertRaisesRegex(proxy.ProxyError, '^ADMISSION_DENIED$'): admit(ceiling + 1)

    # ---- Task 5: T9-6 STOP or FD3 EOF ends admission at once.
    def test_stop_or_eof_stops_new_admission_in_every_mode(self):
        # Legacy loop: STOP at the 2nd check while a tunnel is live; a client at the 5th accept.
        class Scheduled(Listener):
            def __init__(self, schedule):
                super().__init__((), ('127.0.0.1', 3128)); self.schedule, self.accepts = schedule, 0
            def accept(self):
                self.accepts += 1; return self.schedule.pop(self.accepts, None)
        class StopSockets(Sockets):
            def __init__(self, schedule, stop_at):
                super().__init__(complete=False); self.schedule, self.stop_at, self.checks = schedule, stop_at, 0
            def listen(self, address, port, backlog):
                self.calls.append((address, port, backlog)); self.listener = Scheduled(self.schedule)
                return self.listener
            def stop_requested(self):
                self.checks += 1; return self.checks >= self.stop_at
        first, late = Stream([REQUEST]), Stream([REQUEST + b'after-stop'])
        brokers = [Stream(), Stream()]
        sockets, transport = StopSockets({1: first, 5: late}, 2), Transport(brokers)
        outcome = proxy.serve_proxy(config(sockets, idle_timeout_ms=1000, run_timeout_ms=1000), transport)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual((sockets.listener.accepts, len(transport.calls), late.read_bounds), (2, 1, []))
        self.assertNotIn(b'after-stop', bytes(brokers[1].written))
        self.assertEqual((first.closes, brokers[0].closes, sockets.listener.closes), (1, 1, 1))

        # Native legacy and composition loops: STOP and FD3 EOF, with a client still queued.
        for mode in ('legacy', 'composition'):
            for commands in ([b'STOP'], []):
                with self.subTest(mode=mode, signal='STOP' if commands else 'EOF'):
                    if mode == 'legacy':
                        h = CompositionHarness(self)
                        h.clients = [[REQUEST], [REQUEST + b'after-stop']]
                        h.run(legacy=True, legacy_commands=list(commands))
                        self.assertEqual((h.exit, h.frames[-1]['code']), (0, 'COMPLETE'))
                    else:
                        sink = lambda h, owner: h.clients.extend([[REQUEST], [REQUEST + b'after-stop']])
                        h = CompositionHarness(self, commands=list(commands), sink=sink)
                        h.run()
                        self.assertEqual(h.frames[-1]['payload']['code'], 'COMPLETE')
                    # The first client was admitted and its vsock opened before STOP/EOF; the
                    # queued one never was, and nothing after STOP reached a vsock.
                    self.assertEqual(h.clients, [[REQUEST + b'after-stop']])
                    vsocks = [e for e in h.endpoints if e.family == 40]
                    self.assertEqual(len(vsocks), 1)
                    self.assertNotIn(b'after-stop', bytes(vsocks[0].sent))
                    self.assertTrue(all(e.closes == 1 for e in h.endpoints))

    # ---- Task 5: T9-5 serving-loop header bound.
    def test_serving_loop_header_without_terminator_denied_at_4096(self):
        for parts in ([b'C' * 4096], [b'C' * 2048, b'C' * 2048], [b'C' * 4096, b'D' * 4096]):
            with self.subTest(reads=[len(p) for p in parts]):
                client = Stream(parts)
                outcome, _, sockets, transport = self.run_case([client], [Stream()],
                                                               idle_timeout_ms=1000, run_timeout_ms=1000)
                self.assertEqual(outcome.code, 'CHANNEL_DENIED')
                self.assertEqual((transport.calls, bytes(client.written)), ([], b''))
                self.assertEqual((client.closes, sockets.listener.closes, transport.closes), (1, 1, 1))
        # One byte under the limit is still an incomplete header, not a denial.
        client = Stream([b'C' * 4095])
        outcome, _, _, transport = self.run_case([client], [Stream()], idle_timeout_ms=5)
        self.assertEqual((outcome.code, transport.calls, client.closes), ('COMPLETE', [], 1))

    def test_serving_loop_header_split_across_reads_crossing_4096(self):
        exact = REQUEST[:-2] + b'User-Agent: ' + b'x' * (4096 - len(REQUEST) - 14) + b'\r\n\r\n'
        over = exact[:-4] + b'x\r\n\r\n'
        self.assertEqual((len(exact), len(over)), (4096, 4097))
        for split in (1, 2048, 4092, 4095):
            with self.subTest(accepted_split=split):
                client, broker = Stream([exact[:split], exact[split:], b'']), Stream([b'\x00\x00'])
                outcome, _, _, transport = self.run_case([client], [broker], idle_timeout_ms=1000)
                self.assertEqual(outcome.code, 'COMPLETE')
                self.assertEqual(bytes(broker.written), setup() + b'\x00\x00')
        for parts in ([b'C' * 4000, b'C' * 96], [b'C' * 4000, b'C' * 200], [over[:3000], over[3000:]],
                      [over[:4096], over[4096:]], [b'C' * 3, b'C' * 4093]):
            with self.subTest(denied=[len(p) for p in parts]):
                client = Stream(parts)
                outcome, _, sockets, transport = self.run_case([client], [Stream()], idle_timeout_ms=1000)
                self.assertEqual(outcome.code, 'CHANNEL_DENIED')
                self.assertEqual((transport.calls, client.closes, sockets.listener.closes), ([], 1, 1))

    # ---- Task 5: T9-10 cases C and M.
    def test_bytes_after_logical_eof_latch(self):
        for record in (b'\x00\x00x', b'\x00\x02ab\x00\x00\x00', b'\x00\x00\x00\x00'):
            with self.subTest(record=record):
                client, broker = Stream([REQUEST, None, b'']), Stream([None, record])
                outcome, _, sockets, transport = self.run_case([client], [broker], idle_timeout_ms=1000)
                self.assertEqual(outcome.code, 'CHANNEL_DENIED')
                self.assertEqual(bytes(client.written), OK, 'nothing from a record with trailing bytes')
                self.assertEqual((client.closes, broker.closes, sockets.listener.closes), (1, 1, 1))

    # ---- Task 6: C4 vsock stream challenge-response (E3, R6, P10, P38).
    def test_stream_proof_vector(self):
        # The plan author's vector, used verbatim; BrokerTests binds the host to the same bytes.
        self.assertEqual(proxy.VSOCK_PROOF_DOMAIN, b'acceptance:vsock-stream:v1\0')
        key = bytes.fromhex('5814c7147c97464dd6833b65cfd337b5d6f8277a080522efe9c3f7f498d54d00')
        self.assertEqual(VSOCK_KEY, key)
        self.assertEqual(
            proxy.stream_proof(key, bytes(range(16)), '0123456789abcdef0123456789abcdef', 1).hex(),
            '564c1588db8960fb3a6748fe644fa0b4ffa9d1ca23ce8ae7d21c97020fe42e72')
        self.assertEqual(proxy.stream_proof(VSOCK_KEY, NONCE, '1' * 32, 7), proof(7))
        for args in [(key[:31], NONCE, '1' * 32, 1), (bytearray(key), NONCE, '1' * 32, 1),
                     (key, NONCE[:15], '1' * 32, 1), (key, NONCE + b'\0', '1' * 32, 1),
                     (key, NONCE, 'A' * 32, 1), (key, NONCE, '1' * 31, 1), (key, NONCE, '1' * 32, 0),
                     (key, NONCE, '1' * 32, True), (key, NONCE, '1' * 32, proxy._MAX_SAFE_INTEGER + 1)]:
            with self.subTest(args=args), self.assertRaises(proxy.ProxyError):
                proxy.stream_proof(*args)

    def test_proxy_never_holds_capability(self):
        # R6/P10: the proxy receives only k_vsock. Its binding has no capability, the FD3 config
        # carries vsockKey (64 lowercase hex), and a frame that still carries capability is denied.
        names = [f.name for f in dataclasses.fields(proxy.RunBinding)]
        self.assertNotIn('capability', names)
        self.assertEqual(names[1], 'vsock_key')
        self.assertFalse(hasattr(config(Sockets()).binding, 'capability'))
        fields = proxy._BOOTSTRAP_RULE['fields']
        self.assertNotIn('capability', fields)
        self.assertEqual(fields['vsockKey'], {'ref': 'Digest'})
        self.assertFalse(hasattr(proxy.NativeVsockTransport, 'authenticate'))
        accepted = proxy._decode_bootstrap(self._bootstrap_wire()[2:], Clock(), Sockets())
        self.assertEqual(accepted.binding.vsock_key, VSOCK_KEY)
        renamed = lambda value: value.__setitem__('capability', value.pop('vsockKey'))
        both = lambda value: value.__setitem__('capability', CAPABILITY.hex())
        for name, change in (('renamed', renamed), ('alongside', both)):
            with self.subTest(frame=name):
                with self.assertRaisesRegex(proxy.ProxyError, '^INVALID_CONFIG$'):
                    proxy._decode_bootstrap(self._bootstrap_wire(change)[2:], Clock(), Sockets())
                # Through the composition entry: denied before any context, owner or frame.
                h = CompositionHarness(self, mutate=lambda initial, change=change: change(initial['proxyBootstrap']))
                h.run()
                self.assertEqual((h.exit, h.owners, h.events, h.frames, h.endpoints), (1, [], [], [], []))

    def test_control_and_proof_follow_host_challenge_on_every_stream(self):
        # C4: per stream the proxy first reads the host's challenge (bounded reads: the 18-byte
        # frame minus what it holds), then writes its control frame, then its proof frame. Nothing
        # moves before the challenge: no control, no proof, no early client bytes, no 200.
        nonces = [bytes([0xa0]) * 16, bytes([0xb1]) * 16]
        seen = []
        class Watched(Stream):
            def __init__(self, name, data, client):
                super().__init__(data); self.name, self.client = name, client
            def read(self, max_bytes):
                seen.append((self.name, max_bytes, len(self.written), len(self.client.written)))
                return super().read(max_bytes)
        a = Stream([REQUEST + b'abc', None, None, None, None, b''])
        b = Stream([BACKEND_REQUEST, None, None, None, None, b''])
        wa, wb = challenge(nonces[0]), challenge(nonces[1])
        a_broker = Watched('a', [None, wa[:5], None, wa[5:], b'\x00\x01z', b'\x00\x00'], a)
        b_broker = Watched('b', [wb[:1], wb[1:9], wb[9:], b'\x00\x00'], b)
        sockets, transport = Sockets([a, b]), Transport([a_broker, b_broker], challenge=None)
        outcome = proxy.serve_proxy(config(sockets, idle_timeout_ms=1000, run_timeout_ms=1000), transport)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual(bytes(a_broker.written),
                         control('FRONTEND', 1) + b'\x00\x20' + proof(1, nonces[0]) + b'\x00\x03abc\x00\x00')
        self.assertEqual(bytes(b_broker.written),
                         control('BACKEND', 2) + b'\x00\x20' + proof(2, nonces[1]) + b'\x00\x00')
        self.assertEqual((bytes(a.written), bytes(b.written)), (OK + b'z', OK))
        for name, bounds in (('a', [18, 18, 13, 13]), ('b', [18, 17, 9])):
            reads = [row for row in seen if row[0] == name]
            self.assertEqual([row[1] for row in reads[:len(bounds)]], bounds)
            # Until the frame is complete nothing was written to the stream or to its client.
            self.assertEqual({row[2:] for row in reads[:len(bounds)]}, {(0, 0)})

    def test_short_or_long_challenge_frame_latches(self):
        # C4: the challenge frame is a 2-byte length of exactly 16, then 16 bytes. Any other
        # length is a protocol violation that latches the whole run (the established bystander
        # closes too); a physical EOF inside it is vsock loss. Nothing is written on that stream.
        cases = [
            ('length-15', [b'\x00\x0f' + b'x' * 15], 'CHANNEL_DENIED'),
            ('length-17', [b'\x00\x11' + b'x' * 17], 'CHANNEL_DENIED'),
            ('length-0', [b'\x00\x00'], 'CHANNEL_DENIED'),
            ('length-65535', [b'\xff\xff'], 'CHANNEL_DENIED'),
            ('first-byte', [b'\x01'], 'CHANNEL_DENIED'),
            ('long-split', [b'\x00', None, b'\x20' + b'x' * 16], 'CHANNEL_DENIED'),
            ('truncated', [b'\x00\x10' + b'x' * 5, b''], 'TRANSPORT_LOST'),
            ('eof-first', [b''], 'TRANSPORT_LOST'),
        ]
        for name, parts, code in cases:
            with self.subTest(case=name):
                by, by_broker = Stream([BACKEND_REQUEST] + [None] * 10), Stream([CHALLENGE])
                a, a_broker = Stream([None, REQUEST] + [None] * 10), Stream(parts)
                sockets = Sockets([by, a], complete=False)
                transport = Transport([by_broker, a_broker], challenge=None)
                outcome = proxy.serve_proxy(config(sockets, idle_timeout_ms=1000, run_timeout_ms=1000), transport)
                self.assertEqual(outcome.code, code)
                self.assertEqual((bytes(a_broker.written), bytes(a.written)), (b'', b''))
                self.assertEqual(bytes(by_broker.written), setup('BACKEND', 1))
                self.assertEqual([s.closes for s in (a, a_broker, by, by_broker)], [1, 1, 1, 1])
        # Read across the idle deadline: a wrong length is still examined and latches; a valid
        # part of the frame, or no frame at all, is an ordinary idle close of that tunnel.
        for name, parts, code in (('late-long', [b'\x00\x11'], 'CHANNEL_DENIED'),
                                  ('late-valid-part', [b'\x00\x10xx'], 'COMPLETE'),
                                  ('late-none', [], 'COMPLETE')):
            with self.subTest(case=name):
                clock = Clock()
                class Late(Stream):
                    def read(self, max_bytes):
                        if not self.read_bounds: clock.mono += 25      # straddles idle (20)
                        return super().read(max_bytes)
                a, a_broker = Stream([REQUEST]), Late(parts)
                sockets = Sockets([a])
                outcome = proxy.serve_proxy(config(sockets, clock, run_timeout_ms=1000),
                                            Transport([a_broker], challenge=None))
                self.assertEqual(outcome.code, code)
                self.assertEqual((bytes(a_broker.written), bytes(a.written)), (b'', b''))
                self.assertEqual((a.closes, a_broker.closes, sockets.listener.closes), (1, 1, 1))

    def test_stream_setup_serialized_in_sequence_order(self):
        # C4 and the T9 broker sequence-ordering note: at most one stream is between its vsock
        # connect and its fully written proof, and streams open in sequence order. A CONNECT that
        # completes meanwhile waits without a vsock.
        class Recording(Transport):
            def __init__(self, streams):
                super().__init__(streams, challenge=None); self.opened, self.snapshots = [], []
            def open(self, cid, service, binding):
                self.snapshots.append([bytes(s.written) for s in self.opened])
                stream = super().open(cid, service, binding); self.opened.append(stream)
                return stream
        clients = [Stream([wire] + [None] * 30 + [b'']) for wire in (REQUEST, BACKEND_REQUEST, REQUEST)]
        nonces = [bytes([i]) * 16 for i in range(3)]
        # Each challenge comes after two empty reads; each setup is written 40 bytes at a time.
        brokers = [Stream([None, None, challenge(n), None, None, b'\x00\x00'], partial=40) for n in nonces]
        transport = Recording(brokers)
        outcome = proxy.serve_proxy(config(Sockets(clients), idle_timeout_ms=1000, run_timeout_ms=1000), transport)
        self.assertEqual(outcome.code, 'COMPLETE')
        expected = [setup(d, i + 1, nonces[i]) for i, d in enumerate(('FRONTEND', 'BACKEND', 'FRONTEND'))]
        self.assertEqual([bytes(s.written) for s in brokers], [e + b'\x00\x00' for e in expected])
        # When stream i opened, every earlier stream had written its whole control and proof.
        self.assertEqual(len(transport.snapshots), 3)
        for i, snapshot in enumerate(transport.snapshots):
            self.assertEqual([w[:len(expected[j])] for j, w in enumerate(snapshot)], expected[:i])

    def test_sequence_consumed_by_closed_setup_leaves_gap_never_repeat(self):
        # P38(a), guest side: a stream consumes its sequence when it opens. Closed per tunnel
        # before its control was delivered (no challenge within the idle deadline, or a setup
        # write that never drained), it leaves a gap: the next stream takes the next sequence.
        for name, first_broker in (('no-challenge', Stream()),
                                   ('setup-unwritten', Stream([CHALLENGE], partial=None))):
            with self.subTest(case=name):
                first = Stream([REQUEST])
                second, second_broker = Stream([BACKEND_REQUEST, b'']), Stream([CHALLENGE, b'\x00\x00'])
                sockets = AfterSockets([first, second])   # the second arrives after the first closed
                transport = Transport([first_broker, second_broker], challenge=None)
                outcome = proxy.serve_proxy(config(sockets, run_timeout_ms=1000), transport)
                self.assertEqual(outcome.code, 'COMPLETE')
                self.assertEqual(bytes(first_broker.written), b'')
                self.assertEqual(bytes(second_broker.written), setup('BACKEND', 2) + b'\x00\x00')
                self.assertEqual([s.closes for s in (first, first_broker, second, second_broker)], [1, 1, 1, 1])

    def test_host_first_logical_eof_ends_tunnel_normally_and_run_continues(self):
        # P38(b), guest side: a host that closes an idle slot first sends a zero-length logical
        # EOF. On the guest that is an ordinary tunnel end: the client gets its data and its
        # shutdown, later client bytes still go to the host (which discards them), the guest's own
        # logical EOF follows when the client closes, and the run continues for other tunnels.
        alert = b'\x15late-alert'
        a, a_broker = Stream([REQUEST, None, None, alert, None, b'']), Stream([b'\x00\x02hi', b'\x00\x00'])
        b, b_broker = Stream([None] * 12 + [BACKEND_REQUEST, b'']), Stream([b'\x00\x01k\x00\x00'])
        outcome, _, sockets, transport = self.run_case([a, b], [a_broker, b_broker],
                                                       idle_timeout_ms=1000, run_timeout_ms=1000)
        self.assertEqual(outcome.code, 'COMPLETE')
        self.assertEqual((bytes(a.written), a.ends), (OK + b'hi', 1))
        self.assertEqual(bytes(a_broker.written), setup() + len(alert).to_bytes(2, 'big') + alert + b'\x00\x00')
        self.assertEqual(bytes(b.written), OK + b'k')
        self.assertEqual(bytes(b_broker.written), setup('BACKEND', 2) + b'\x00\x00')
        self.assertEqual([s.closes for s in (a, a_broker, b, b_broker)], [1, 1, 1, 1])
        self.assertEqual((sockets.listener.closes, transport.closes), (1, 1))

    def test_per_tunnel_close_closes_vsock_without_logical_eof(self):
        # P38(c), guest side: a per-tunnel close (P36 client reset, or idle) closes the vsock
        # stream without a logical-EOF record. The host treats exactly that physical close as an
        # event of its slot only (BrokerTests); the guest run continues.
        for name, a in (('client-reset', Stream([REQUEST + b'ab', oserror(errno.ECONNRESET)])),
                        ('idle', Stream([REQUEST + b'ab']))):
            with self.subTest(close=name):
                a_broker = Stream()
                b, b_broker = Stream([BACKEND_REQUEST, b'']), Stream([b'\x00\x00'])
                # b arrives after a closed, so a's close is the only event that ends a.
                sockets, transport = AfterSockets([a, b]), Transport([a_broker, b_broker])
                outcome = proxy.serve_proxy(config(sockets, run_timeout_ms=1000), transport)
                self.assertEqual(outcome.code, 'COMPLETE')
                self.assertEqual(bytes(a_broker.written), setup() + b'\x00\x02ab', 'no logical EOF')
                self.assertEqual(bytes(b_broker.written), setup('BACKEND', 2) + b'\x00\x00')
                self.assertEqual([s.closes for s in (a, a_broker, b, b_broker)], [1, 1, 1, 1])

    def native_vsock(self, *, so_errors=(), ready=True):
        """Inert AF_VSOCK adapter: pending connect, readiness, and SO_ERROR per created socket."""
        created = []
        class Endpoint:
            def __init__(self, *args):
                self.args, self.closes, self.sent = args, 0, bytearray()
                self.error = so_errors[len(created)] if len(created) < len(so_errors) else 0
                self.incoming = [CHALLENGE]      # C4: the host's challenge, then nothing
                created.append(self)
            def setblocking(self, value): pass
            def connect_ex(self, address): return errno.EINPROGRESS
            def getsockopt(self, level, option): return self.error
            def send(self, data): self.sent.extend(data); return len(data)
            def recvmsg(self, size, ancillary):
                if not self.incoming: raise BlockingIOError()
                data = self.incoming.pop(0)
                if len(data) > size: self.incoming.insert(0, data[size:]); data = data[:size]
                return data, [], 0, None
            def shutdown(self, how): pass
            def close(self): self.closes += 1
        class SocketModule(SocketConstants):
            @staticmethod
            def CMSG_SPACE(size): return size + 16
            def socket(self, *args): return Endpoint(*args)
        class Selectors:
            EVENT_WRITE = 2
            class DefaultSelector:
                def register(self, *args): pass
                def select(self, timeout): return ((object(), 2),) if ready else ()
                def close(self): pass
        return SocketModule(), Selectors, created

    def test_async_vsock_so_error_latches(self):
        module, selectors, created = self.native_vsock(so_errors=(errno.ECONNREFUSED,))
        binding = config(Sockets()).binding
        transport = proxy.NativeVsockTransport(module, selectors, binding, 2, 4050, 20, clock=Clock())
        transport.claim()
        stream = transport.open(2, 4050, binding)
        with self.assertRaises(OSError) as raised: stream.write(b'x')
        self.assertEqual(raised.exception.errno, errno.ECONNREFUSED)
        self.assertEqual(bytes(created[0].sent), b'')
        transport.close()
        # In the serving loop the asynchronous connect error is vsock loss: the whole run
        # latches, the bystander's connected vsock closes too, and nothing is sent on it.
        module, selectors, created = self.native_vsock(so_errors=(0, errno.ECONNREFUSED))
        clock = Clock()
        bystander, client = Stream([BACKEND_REQUEST] + [None] * 5), Stream([None, REQUEST])
        sockets = Sockets([bystander, client], complete=False)
        transport = proxy.NativeVsockTransport(module, selectors, binding, 2, 4050, 20, clock=clock)
        outcome = proxy.serve_proxy(config(sockets, clock), transport)
        self.assertEqual(outcome.code, 'TRANSPORT_LOST')
        self.assertEqual([bytes(e.sent) for e in created], [setup('BACKEND', 1), b''])
        self.assertEqual([e.closes for e in created] + [bystander.closes, client.closes], [1, 1, 1, 1])

    def test_vsock_connect_timeout_enforced(self):
        module, selectors, created = self.native_vsock(ready=False)
        binding, clock = config(Sockets()).binding, Clock()
        transport = proxy.NativeVsockTransport(module, selectors, binding, 2, 4050, 20, clock=clock)
        transport.claim()
        stream = transport.open(2, 4050, binding)          # opened at mono 10: deadline 30
        clock.mono = 29
        self.assertIsNone(stream.write(b'x')); self.assertIsNone(stream.read(16)); transport.check()
        clock.mono = 30
        for operation in (lambda: stream.write(b'x'), lambda: stream.read(16), transport.check):
            with self.assertRaises(OSError) as raised: operation()
            self.assertEqual(raised.exception.errno, errno.ETIMEDOUT)
        self.assertEqual(bytes(created[0].sent), b'')
        transport.close(); self.assertEqual(created[0].closes, 1)
        # Serving loop with connect timeout == idle timeout (as _inherited_entry sets it): the
        # stalled connect latches TRANSPORT_LOST and is never turned into a per-tunnel idle close.
        module, selectors, created = self.native_vsock(ready=False)
        clock, client = Clock(), Stream([REQUEST])
        sockets = Sockets([client])
        transport = proxy.NativeVsockTransport(module, selectors, binding, 2, 4050, 20, clock=clock)
        outcome = proxy.serve_proxy(config(sockets, clock, run_timeout_ms=1000), transport)
        self.assertEqual((outcome.code, clock.mono), ('TRANSPORT_LOST', 30))
        self.assertEqual((bytes(created[0].sent), created[0].closes, client.closes), (b'', 1, 1))

    def _bootstrap_wire(self, change=None):
        value = {
            'aggregateBytes': 10000,
            'configIdentity': 'a' * 64,
            'expiresAt': 190,
            'firstSequence': 1,
            'handoff': {'commandFd': 3, 'confined': True, 'resultFd': 4,
                        'role': 'PROXY', 'uid': 10004, 'waiting': True},
            'idleTimeoutMs': 20,
            'kind': 'PROXY_BOOTSTRAP',
            'manifestIdentity': 'b' * 64,
            'origins': {'BACKEND': 'https://backend.example.test',
                        'FRONTEND': 'https://frontend.example.test'},
            'rolePolicyIdentity': 'c' * 64,
            'runId': '1' * 32,
            'runTimeoutMs': 50,
            'runtimeIdentity': 'd' * 64,
            'version': 1,
            # P10/R6: the derived vsock-stream key only; never the run capability.
            'vsockKey': VSOCK_KEY.hex(),
        }
        if change: change(value)
        body = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
        return len(body).to_bytes(2, 'big') + body

    def test_inherited_entry_exact_frame_fixed_fds_and_pinned_admission(self):
        class FakeOS:
            def __init__(self, wire):
                self.input=bytearray(wire); self.reads=[]; self.writes=[]; self.output=bytearray(); self.closes=[]
            def read(self, fd, size):
                self.reads.append((fd, size)); part=bytes(self.input[:min(size, 7)]); del self.input[:len(part)]; return part
            def write(self, fd, data):
                count=min(5, len(data)); content=bytes(data[:count])
                self.writes.append((fd, content)); self.output.extend(content); return count
            def close(self, fd): self.closes.append(fd)
        class FakeSocketModule(SocketConstants):
            @staticmethod
            def CMSG_SPACE(size): return size + 16
            def socket(self, *args): raise AssertionError('native socket must remain inert')
        class FakeSelectorModule:
            EVENT_READ=1; EVENT_WRITE=2
            class DefaultSelector:
                def __init__(self): pass
                def close(self): pass
        class FakeTime:
            def time(self): return .1
            def monotonic(self): return .01
            def sleep(self, seconds): raise AssertionError('runner is injected')

        captured=[]
        def runner(cfg, transport):
            captured.append((cfg, transport)); return proxy.ProxyOutcome('COMPLETE', 7)
        fake_os = FakeOS(self._bootstrap_wire())
        self.assertTrue(hasattr(proxy, 'qualify_native_admission'))
        self.assertTrue(hasattr(proxy, 'admitted_inherited_main'))
        expected_binding=proxy.RunBinding(
            '1'*32, VSOCK_KEY, 190, 1, 'b'*64, 'a'*64, ORIGINS)
        validations=[]
        policy=proxy.qualify_native_admission(
            expected_binding, HOSTS.copy(), 10000, 20, 50,
            runtime_identity='d'*64, role_policy_identity='c'*64,
            handoff_validator=lambda role,uid,command_fd,result_fd:
                validations.append((role,uid,command_fd,result_fd)) or True)
        for runtime, validator in [(None, lambda *_: True), ('d'*64, True)]:
            with self.subTest(runtime=runtime, validator=validator), self.assertRaises(proxy.ProxyError):
                proxy.qualify_native_admission(
                    expected_binding, HOSTS.copy(), 10000, 20, 50,
                    runtime_identity=runtime, role_policy_identity='c'*64,
                    handoff_validator=validator)
        bindings = proxy.qualify_native_bindings(
            fake_os, FakeSocketModule(), FakeSelectorModule(), FakeTime(),
            platform_name='linux', machine='aarch64', runner=runner)
        self.assertEqual(proxy.admitted_inherited_main(('--inherited',), bindings, policy), 0)
        self.assertEqual(validations, [('PROXY',10004,3,4)])
        self.assertEqual(bytes(fake_os.output[:8]), b'WAITING\n')
        self.assertEqual({fd for fd, _ in fake_os.reads}, {3})
        self.assertEqual({fd for fd, _ in fake_os.writes}, {4})
        self.assertEqual(fake_os.closes, [3, 4])
        cfg, transport = captured[0]
        self.assertEqual(cfg.destinations, HOSTS)
        self.assertEqual((cfg.aggregate_bytes, cfg.idle_timeout_ms, cfg.run_timeout_ms),
                         (10000, 20, 50))
        self.assertEqual((transport.host_cid, transport.service), (2, 4050))
        # T9-9: the vsock connect deadline runs on the run clock, bounded like the idle lease.
        self.assertIs(transport.clock, cfg.clock)
        self.assertEqual(transport.connect_timeout_ms, cfg.idle_timeout_ms)
        result = bytes(fake_os.output[8:])
        size = int.from_bytes(result[:2], 'big')
        self.assertEqual(json.loads(result[2:2+size]), {
            'code':'COMPLETE','kind':'PROXY_RESULT','runId':'1'*32,
            'usedBytes':7,'version':1})

        # T9-4: a denied case must never reach the runner. The runner records instead of
        # raising, so the entry's own exception handling cannot hide a reached runner.
        def setter(field, value):
            return lambda frame: frame.__setitem__(field, copy.deepcopy(value))
        denials = [('frame:' + field, setter(field, value)) for field, value in FRAME_FIELD_DENIALS] + [
            ('runtimeIdentity:absent', lambda value: value.pop('runtimeIdentity')),
            ('runtimeIdentity', setter('runtimeIdentity', 'e' * 64)),
            ('handoff:commandFd', lambda value: value['handoff'].__setitem__('commandFd', 9)),
            ('handoff:confined', lambda value: value['handoff'].__setitem__('confined', False)),
            ('rolePolicyIdentity', setter('rolePolicyIdentity', 'e' * 64)),
        ]
        self.assertEqual(len(denials), 15)
        for name, mutate in denials:
            with self.subTest(denial=name):
                reached=[]
                denied_os=FakeOS(self._bootstrap_wire(mutate))
                denied=proxy.qualify_native_bindings(
                    denied_os, FakeSocketModule(), FakeSelectorModule(), FakeTime(),
                    platform_name='linux', machine='aarch64',
                    runner=lambda cfg, transport: reached.append(cfg) or proxy.ProxyOutcome('COMPLETE'))
                self.assertEqual(proxy.admitted_inherited_main(
                    ('--inherited',), denied, policy), 1)
                self.assertEqual(reached, [])
                self.assertEqual(bytes(denied_os.output), b'WAITING\n')
                self.assertEqual(denied_os.closes, [3, 4])

        # Each comparison in the admission itself is bound on its own. Destinations and the
        # binding's origins both derive from the frame's origins, so only a direct case can
        # diverge them (reviewer mutant O3).
        native=proxy.NativeAdmission('d'*64, 'c'*64)
        def admitted(**changes):
            values=dict(destinations=HOSTS.copy(), binding=expected_binding, aggregate_bytes=10000,
                        idle_timeout_ms=20, run_timeout_ms=50, clock=Clock(), sockets=Sockets(),
                        native_admission=native)
            values.update(changes); return proxy.ProxyConfig(**values)
        self.assertIsNone(proxy._admit_native_config(admitted(), policy))
        rebound=lambda **change: dict(binding=dataclasses.replace(expected_binding, **change))
        for name, changes in [
                ('destinations', dict(destinations={'FRONTEND':'other.example.test','BACKEND':HOSTS['BACKEND']})),
                ('aggregateBytes', dict(aggregate_bytes=9999)), ('idleTimeoutMs', dict(idle_timeout_ms=21)),
                ('runTimeoutMs', dict(run_timeout_ms=51)),
                ('runId', rebound(run_id='2'*32)), ('vsockKey', rebound(vsock_key=b'\x08'*32)),
                ('expiresAt', rebound(expires_at=191)), ('firstSequence', rebound(first_sequence=2)),
                ('manifestIdentity', rebound(manifest_identity='e'*64)),
                ('configIdentity', rebound(config_identity='e'*64)),
                ('origins', rebound(origins=(('FRONTEND','https://other.example.test'), ORIGINS[1]))),
                ('runtimeIdentity', dict(native_admission=proxy.NativeAdmission('e'*64, 'c'*64))),
                ('rolePolicyIdentity', dict(native_admission=proxy.NativeAdmission('d'*64, 'e'*64))),
                ('admission-absent', dict(native_admission=None))]:
            with self.subTest(direct=name), self.assertRaisesRegex(proxy.ProxyError, '^ADMISSION_DENIED$'):
                proxy._admit_native_config(admitted(**changes), policy)

        reached=[]
        denied_os=FakeOS(self._bootstrap_wire())
        denied_bindings=proxy.qualify_native_bindings(
            denied_os, FakeSocketModule(), FakeSelectorModule(), FakeTime(),
            platform_name='linux', machine='aarch64',
            runner=lambda cfg, transport: reached.append(cfg) or proxy.ProxyOutcome('COMPLETE'))
        denied_policy=proxy.qualify_native_admission(
            expected_binding, HOSTS.copy(), 10000, 20, 50,
            runtime_identity='d'*64, role_policy_identity='c'*64,
            handoff_validator=lambda *_: False)
        self.assertEqual(proxy.admitted_inherited_main(
            ('--inherited',), denied_bindings, denied_policy), 1)
        self.assertEqual(denied_os.reads, [])
        self.assertEqual(reached, [])

    def test_task8_waiting_precedes_bootstrap_input(self):
        """Replaces test_task8_waiting_precedes_bootstrap_and_operational_entry_fails_closed, the deliberate Task 9
        fail-closed pin (AMEND:128) that Task 12b reverses under the owner's decision of 2026-11-30 ("Adopt from the
        pipe (Recommended)"): the native entry now reads its initializer, and WAITING still precedes every FD3 read."""
        h = NativeChild(self).run()
        self.assertIn(('read', 3), h.log)
        self.assertLess(h.log.index(('write', 4, b'WAITING\n')), h.log.index(('read', 3)))

    def test_native_entry_gate_and_socket_adapters_use_only_fixed_arguments(self):
        class Endpoint:
            def __init__(self, family, kind, protocol):
                self.created=(family,kind,protocol); self.calls=[]; self.closes=0
                self.recv=(b'x', (), 0, None); self.error=0
            def setsockopt(self,*args): self.calls.append(('setsockopt',args))
            def setblocking(self,value): self.calls.append(('setblocking',value))
            def bind(self,address): self.calls.append(('bind',address))
            def listen(self,backlog): self.calls.append(('listen',backlog))
            def getsockname(self): return ('127.0.0.1',3128)
            def accept(self): return Endpoint(2,1,0), ('127.0.0.1',40000)
            def recvmsg(self,*args): self.calls.append(('recvmsg',args)); return self.recv
            def send(self,data): self.calls.append(('send',bytes(data))); return len(data)
            def shutdown(self,how): self.calls.append(('shutdown',how))
            def connect_ex(self,address): self.calls.append(('connect_ex',address)); return 0
            def getsockopt(self,*args): return self.error
            def close(self): self.closes += 1
        class SocketModule(SocketConstants):
            def __init__(self): self.created=[]
            @staticmethod
            def CMSG_SPACE(size): return size + 16
            def socket(self,*args): endpoint=Endpoint(*args); self.created.append(endpoint); return endpoint
        class Selector:
            EVENT_READ=1; EVENT_WRITE=2
            class DefaultSelector:
                def __init__(self): self.calls=[]
                def register(self,*args): self.calls.append(('register',args))
                def select(self,*args): self.calls.append(('select',args)); return ((object(),2),)
                def close(self): self.calls.append(('close',))
        module=SocketModule()
        sockets=proxy.NativeSockets(module, Selector, stop_fd=3, os_module=object())
        listener=sockets.listen('127.0.0.1',3128,16)
        self.assertEqual(module.created[0].created, (2, 1|2048|524288, 0))
        self.assertIn(('bind',('127.0.0.1',3128)), module.created[0].calls)
        self.assertIn(('listen',16), module.created[0].calls)
        with self.assertRaises(proxy.ProxyError): sockets.listen('0.0.0.0',3128,16)

        stream=listener.accept(); stream.socket.recv=((b'x'), ((1,1,b'fd'),), 0, None)
        with self.assertRaises(Exception): stream.read(4096)
        stream.socket.recv=(b'x', (), 8, None)
        with self.assertRaises(Exception): stream.read(4096)
        stream.socket.send_limit=1
        original_send=stream.socket.send
        stream.socket.send=lambda data: min(stream.socket.send_limit, original_send(data))
        self.assertEqual(stream.write(b'abc'), 1)
        binding=config(Sockets()).binding
        bare=proxy.NativeVsockTransport(module, Selector, binding, 2, 4050)
        bare.claim(); created=len(module.created)
        with self.assertRaisesRegex(proxy.ProxyError, '^TRANSPORT_DENIED$'): bare.open(2,4050,binding)
        self.assertEqual(len(module.created), created, 'no vsock socket without a connect deadline clock')
        transport=proxy.NativeVsockTransport(module, Selector, binding, 2, 4050, clock=Clock())
        self.assertIsNone(transport.claim())
        with self.assertRaises(OSError): transport.claim()
        native=transport.open(2,4050,binding)
        self.assertEqual(module.created[-1].created, (40, 1|2048|524288, 0))
        self.assertIn(('connect_ex',(2,4050)), module.created[-1].calls)
        with self.assertRaises(proxy.ProxyError): transport.open(3,4050,binding)
        native.close(); listener.close(); transport.close()
        self.assertTrue(all(endpoint.closes == 1 for endpoint in module.created))

        empty=type('NoEffects',(),{'reads':[]})()
        self.assertEqual(proxy.inherited_main((), empty), 64)
        with self.assertRaises(proxy.ProxyError):
            proxy.qualify_native_bindings(
                object(), module, Selector, object(), platform_name='darwin',
                machine='arm64', runner=lambda *_: None)

    def test_native_stop_probe_accepts_only_fixed_task8_command_or_clean_eof(self):
        class ReadySelector:
            EVENT_READ=1
            class DefaultSelector:
                def register(self, *args): pass
                def select(self, timeout): return ((object(), 1),)
                def close(self): pass
        class StopOS:
            def __init__(self, parts): self.parts=list(parts); self.reads=[]
            def read(self, fd, size):
                self.reads.append((fd, size))
                return self.parts.pop(0)

        stop_os=StopOS([b'ST', b'OP'])
        sockets=proxy.NativeSockets(object(), ReadySelector, stop_fd=3, os_module=stop_os)
        self.assertFalse(sockets.stop_requested())
        self.assertTrue(sockets.stop_requested())
        self.assertEqual(stop_os.reads, [(3, 4), (3, 2)])

        eof_os=StopOS([b''])
        self.assertTrue(proxy.NativeSockets(
            object(), ReadySelector, stop_fd=3, os_module=eof_os).stop_requested())
        for denied in ([b'NO'], [b'S', b'']):
            with self.subTest(denied=denied):
                denied_sockets=proxy.NativeSockets(
                    object(), ReadySelector, stop_fd=3, os_module=StopOS(denied))
                with self.assertRaises(OSError):
                    while not denied_sockets.stop_requested(): pass

    def test_pending_native_connect_never_blocks_the_shared_serve_loop(self):
        selected=[]
        class Endpoint:
            def __init__(self): self.closes=0
            def setblocking(self, value): pass
            def connect_ex(self, address): return errno.EINPROGRESS
            def getsockopt(self, level, option): return 0
            def send(self, data): return len(data)
            def close(self): self.closes += 1
        class SocketModule(SocketConstants):
            def __init__(self): self.endpoint=Endpoint()
            def socket(self, *args): return self.endpoint
        class Selectors:
            EVENT_WRITE=2
            class DefaultSelector:
                def register(self, *args): pass
                def select(self, seconds): selected.append(seconds); return ((object(), 2),)
                def close(self): pass
        binding=config(Sockets()).binding
        transport=proxy.NativeVsockTransport(SocketModule(), Selectors, binding, 2, 4050, 20, clock=Clock())
        transport.claim()
        stream=transport.open(2,4050,binding)
        self.assertEqual(selected, [])
        self.assertEqual(stream.write(b'x'), 1)
        self.assertEqual(selected, [0])
        self.assertFalse(stream.closed)
        transport.close()

    def test_native_cleanup_attempts_every_resource_and_retries_only_unresolved(self):
        created=[]
        class FailingSelectorModule:
            EVENT_READ=1; EVENT_WRITE=2
            class DefaultSelector:
                def __init__(self): self.attempts=0; created.append(self)
                def register(self, *args): raise OSError('register')
                def close(self): self.attempts += 1
        sockets=proxy.NativeSockets(object(), FailingSelectorModule, stop_fd=3, os_module=object())
        with self.assertRaises(OSError): sockets.stop_requested()
        self.assertEqual(created[0].attempts, 1)

        binding=config(Sockets()).binding
        transport=proxy.NativeVsockTransport(object(), object(), binding, 2, 4050)
        class Closing:
            def __init__(self, failures): self.failures=failures; self.attempts=0; self.closed=0
            def close(self):
                self.attempts += 1; self.closed += 1
                if self.attempts <= self.failures: raise OSError('close')
        first, second, third=Closing(1), Closing(0), Closing(1)
        transport.streams=[first,second,third]
        with self.assertRaises(OSError): transport.close()
        self.assertEqual((first.attempts,second.attempts,third.attempts), (1,1,1))
        self.assertFalse(transport.closed)
        transport.close()
        self.assertEqual((first.attempts,second.attempts,third.attempts), (2,1,2))
        self.assertTrue(transport.closed)

        class ObservableClosing(Closing):
            def __init__(self, failures): super().__init__(failures); self.proven_closed=False
            def close(self): super().close(); self.proven_closed=True
        listener, selector=ObservableClosing(1), Closing(1)
        sockets=proxy.NativeSockets(object(), object(), stop_fd=3, os_module=object())
        sockets.listener=listener; sockets.listener_closed=False
        sockets.stop_selector=selector; sockets.stop_selector_closed=False
        with self.assertRaises(OSError): sockets.close()
        self.assertEqual((listener.attempts,selector.attempts), (1,1))
        self.assertFalse(sockets.closed)
        sockets.close()
        self.assertEqual((listener.attempts,selector.attempts), (2,2))
        self.assertTrue(sockets.closed)

    def test_listener_setup_retains_endpoint_when_compensating_close_fails(self):
        class Endpoint:
            def __init__(self, failures=1, permanent=False):
                self.failures=failures; self.permanent=permanent; self.attempts=0
            def setblocking(self, value): pass
            def bind(self, address): raise OSError('bind')
            def close(self):
                self.attempts += 1
                if self.permanent or self.attempts <= self.failures: raise OSError('close')
        class SocketModule(SocketConstants):
            def __init__(self, endpoint): self.endpoint=endpoint
            def socket(self, *args): return self.endpoint
        class Closing:
            def __init__(self, failures): self.failures=failures; self.attempts=0
            def close(self):
                self.attempts += 1
                if self.attempts <= self.failures: raise OSError('close')

        endpoint=Endpoint()
        sockets=proxy.NativeSockets(SocketModule(endpoint), object(), stop_fd=3, os_module=object())
        with self.assertRaises(OSError):
            sockets.listen('127.0.0.1',3128,16)
        self.assertEqual(endpoint.attempts, 1)
        self.assertTrue(proxy._cleanup_resources((sockets,)))
        self.assertEqual(endpoint.attempts, 2)
        self.assertTrue(proxy._cleanup_resources((sockets,)))
        self.assertEqual(endpoint.attempts, 2)

        closed=Endpoint(failures=0)
        sockets=proxy.NativeSockets(SocketModule(closed), object(), stop_fd=3, os_module=object())
        with self.assertRaises(OSError): sockets.listen('127.0.0.1',3128,16)
        self.assertTrue(proxy._cleanup_resources((sockets,)))
        self.assertEqual(closed.attempts, 1)

        unresolved=Endpoint(permanent=True); selector=Closing(1)
        sockets=proxy.NativeSockets(SocketModule(unresolved), object(), stop_fd=3, os_module=object())
        sockets.stop_selector=selector; sockets.stop_selector_closed=False
        with self.assertRaises(OSError):
            sockets.listen('127.0.0.1',3128,16)
        self.assertFalse(proxy._cleanup_resources((sockets,)))
        self.assertEqual(unresolved.attempts, 3)
        self.assertEqual(selector.attempts, 2)
        self.assertFalse(sockets.closed)

    def test_accept_setup_retains_child_when_compensating_close_fails(self):
        class Child:
            def __init__(self, failures=1, permanent=False):
                self.failures=failures; self.permanent=permanent; self.attempts=0
            def setblocking(self, value): raise OSError('setblocking')
            def close(self):
                self.attempts += 1
                if self.permanent or self.attempts <= self.failures: raise OSError('close')
        class Parent:
            def __init__(self, child, failures=0):
                self.child=child; self.failures=failures; self.attempts=0
            def accept(self): return self.child, ('127.0.0.1',40000)
            def close(self):
                self.attempts += 1
                if self.attempts <= self.failures: raise OSError('close')

        child=Child(); parent=Parent(child); listener=proxy.NativeListener(parent, object())
        with self.assertRaises(OSError): listener.accept()
        self.assertEqual(child.attempts, 1)
        self.assertTrue(proxy._cleanup_resources((listener,)))
        self.assertEqual((child.attempts,parent.attempts), (2,1))
        self.assertTrue(proxy._cleanup_resources((listener,)))
        self.assertEqual((child.attempts,parent.attempts), (2,1))

        child=Child(failures=0); parent=Parent(child)
        listener=proxy.NativeListener(parent, object())
        with self.assertRaises(OSError): listener.accept()
        self.assertTrue(proxy._cleanup_resources((listener,)))
        self.assertEqual((child.attempts,parent.attempts), (1,1))

        child=Child(permanent=True); parent=Parent(child, failures=1)
        listener=proxy.NativeListener(parent, object())
        with self.assertRaises(OSError): listener.accept()
        self.assertFalse(proxy._cleanup_resources((listener,)))
        self.assertEqual((child.attempts,parent.attempts), (3,2))
        self.assertFalse(listener.closed)


class CompositionHarness:
    """Real inherited decoder, selector parser and loop; inert OS bytes only.

    With `channel`, it is the stand-in PROXY child of a bootstrap composition
    test (E4): FD3 bytes come from the bootstrap's writes, FD4 frames go back to
    the bootstrap's reads, and the shared `clock` is advanced only by the test.
    `child_policy` is then the child's own trusted embedding: (binding record,
    childId, pipeId, channel key, its independently qualified admission policy).
    """
    def __init__(self, test, *, commands=None, mutate=None, sink=None, limits=(20, 50), vsock_key=VSOCK_KEY,
                 channel=None, clock=None, child_policy=None):
        self.test, self.owners, self.frames, self.events = test, [], [], []
        # (idleTimeoutMs, runTimeoutMs) for both the frame and the independent admission.
        self.limits = limits
        # P10: the key the bootstrap passes to the proxy entry, for the frame and the admission.
        self.vsock_key = vsock_key
        self.channel, self.child_policy = channel, child_policy
        self.clock = clock if clock is not None else Clock()
        if clock is None: self.clock.wall, self.clock.mono = 100, 10
        self.live = {fd: [1, fd + 100, 0 if fd != 4 else 1] for fd in range(5)}
        # Selector FD -> registered target FDs, served as fdinfo `tfd:` lines.
        self.targets = {}
        self.next_fd, self.endpoints, self.selectors = 5, [], []
        self.child, self.pipe = object(), (object(), object())
        self.key = b'\x09' * 32
        self.binding = dict(version=1, runId='1'*32, manifestDigest='b'*64,
                            configIdentity='a'*64, rolePolicyDigest='c'*64,
                            epoch=7, expiresAtMs=190)
        self.child_id, self.pipe_id = '2'*32, '3'*32
        if child_policy is not None:
            self.binding, self.child_id, self.pipe_id, self.key, self.admitted = child_policy
        self.output, self.input = bytearray(), bytearray()
        self.pending_commands = commands if commands is not None else [self.command('PROXY_CURRENT'), b'STOP']
        self.on_ready, self.on_sleep, self.on_write = sink, None, None
        self.fail_bind = self.fail_auth = self.fail_close = False
        self.fragment, self.write_fragment = 7, 13
        self.clients = []
        # Terminal-start double (C1): a set deadline means started; remaining()
        # never allocates. Tests may pre-set deadline to model an earlier start.
        self.budget = types.SimpleNamespace(clock=self.clock, deadline=None, real_deadline=None)
        self.budget.remaining = self.remaining
        self.budget.start_terminal = self.start_terminal
        self.budget.clamp_end = self.clamp_end
        self.budget.call = lambda fn: fn(self.remaining())
        bootstrap = json.loads(ProxyTests()._bootstrap_wire()[2:])
        bootstrap['idleTimeoutMs'], bootstrap['runTimeoutMs'] = limits
        bootstrap['vsockKey'] = vsock_key.hex()
        initial = dict(version=2, kind='PROXY_COMPOSITION_INIT', binding=self.binding.copy(),
                       childId='2'*32, pipeId='3'*32, channelKeyHex=self.key.hex(), proxyBootstrap=bootstrap)
        if mutate: mutate(initial)
        self.initial = initial
        if channel is None: self.input.extend(self.frame(initial))
        harness = self

        class Endpoint:
            def __init__(self, family=2):
                self.fd = harness.allocate(); self.family = family; self.closes = 0
                # C4: every vsock stream first carries the host's challenge frame.
                self.data, self.sent = ([CHALLENGE] if family == 40 else []), bytearray()
                harness.endpoints.append(self)
            def fileno(self): return self.fd
            def setblocking(self, value):
                if value: harness.live[self.fd][2] &= ~2048
                else: harness.live[self.fd][2] |= 2048
            def bind(self, address):
                harness.events.append('bind')
                if harness.fail_bind: raise OSError('inert bind')
            def listen(self, backlog): harness.events.append('listen')
            def getsockname(self): return ('127.0.0.1', 3128)
            def accept(self):
                if harness.clients:
                    client = harness.clients.pop(0)
                    if type(client) is list:
                        endpoint = Endpoint(); harness.live[endpoint.fd][2] &= ~2048
                        endpoint.data = client; client = endpoint
                    return client, ('127.0.0.1', 41000)
                raise BlockingIOError()
            def connect_ex(self, address): return errno.EINPROGRESS
            def getsockopt(self, *args): return 0
            def recvmsg(self, size, ancillary):
                if self.data:
                    item = self.data.pop(0)
                    if isinstance(item, BaseException): raise item
                    return item, (), 0, None
                raise BlockingIOError()
            def send(self, data): self.sent.extend(data); return len(data)
            def shutdown(self, how): pass
            def close(self):
                self.closes += 1
                if harness.fail_close: raise OSError('inert close')
                harness.live.pop(self.fd, None); self.fd = -1

        class Selector:
            """selectors.DefaultSelector as the pinned CPython 3.12.2 behaves (Task 22e, S2-R101): open, fileno() is
            its descriptor and get_map() a mapping; once closed, fileno() raises exactly ValueError (selectors.py:
            448-449 -> selectmodule.c:1418-1423, epfd < 0) and get_map() is None (selectors.py:268-273), never a
            socket's -1. A close that raises (fail_close) leaves it open, as a raising close leaves the real one's
            map. SelectorDoubleBindingTests binds this to the host's real DefaultSelector."""
            def __init__(self):
                self.fd = harness.allocate(); self.target = None; self.closes = 0
                self.keys = {}
                harness.selectors.append(self)
            def fileno(self):
                if self.fd == -1: raise ValueError('I/O operation on closed epoll object')
                return self.fd
            def get_map(self):
                return None if self.fd == -1 else types.MappingProxyType(self.keys)
            def register(self, target, event):
                self.target = target
                self.keys[target] = event
                harness.targets.setdefault(self.fd, set()).add(
                    target if type(target) is int else target.fileno())
            def select(self, timeout):
                if harness.channel is not None and not harness.channel.command_ready():
                    return [(types.SimpleNamespace(fd=4),2)]
                return [(types.SimpleNamespace(fd=3),1),(types.SimpleNamespace(fd=4),2)]
            def close(self):
                self.closes += 1
                if harness.fail_close: raise OSError('inert selector close')
                harness.live.pop(self.fd, None); harness.targets.pop(self.fd, None); self.fd = -1

        self.Endpoint = Endpoint
        class SelectWriter:
            def register(self, fd, event): pass
            def select(self, timeout): return [(types.SimpleNamespace(fd=4),2)]
            def close(self): pass
        self.socket = types.SimpleNamespace(**SOCKET_CONSTANTS, CMSG_SPACE=lambda size: size+16,
            socket=lambda family, kind, protocol: Endpoint(family))
        self.selector_module = types.SimpleNamespace(DefaultSelector=Selector,
            SelectSelector=SelectWriter, EVENT_READ=1, EVENT_WRITE=2)
        # Half-millisecond offsets keep int(x * 1000) exact on the shared clock.
        self.time = types.SimpleNamespace(time=lambda: (self.clock.wall+.5)/1000,
            monotonic=lambda: (self.clock.mono+.5)/1000, sleep=self.sleep)
        self.files, self.fd_closes = {}, []
        # P43: /proc/self/fd is listed through a directory FD the inventory opens and
        # closes itself; os.listdir(fd) reads through a private dup, as the pinned
        # CPython does. Both take the lowest free number, as the kernel allocates.
        self.directories, self.directory_closes, self.listings, self.dups = set(), [], [], set()
        self.directory_opens, self.on_listdir = 0, None
        # Fault models: a runtime whose listdir(fd) makes no private dup, and a
        # foreign descriptor that takes (keeps) the reserved number.
        self.listdir_dups, self.foreign_reserved = True, False
        self.os = types.SimpleNamespace(read=self.read, write=self.write, close=self.close,
            fstat=self.fstat, listdir=self.listdir, dup=self.dup,
            open=self.open, O_RDONLY=0, O_CLOEXEC=524288, O_DIRECTORY=65536)

    def start_terminal(self):
        if self.budget.deadline is None: self.budget.deadline = self.clock.mono + 60000
        return self.remaining()
    def clamp_end(self, end):
        self.start_terminal(); self.budget.deadline = min(self.budget.deadline, end)
    def remaining(self):
        if self.budget.deadline is None: raise ValueError('CLEANUP_NOT_STARTED')
        return max(0, self.budget.deadline - self.clock.mono)
    def allocate(self):
        fd = self.next_fd; self.next_fd += 1
        self.live[fd] = [1, fd+100, 2048|524288]; return fd
    def fstat(self, fd):
        if fd not in self.live: raise OSError('inert missing descriptor')
        dev, inode, flags = self.live[fd]
        return types.SimpleNamespace(st_dev=dev, st_ino=inode)
    def fdinfo(self, target):
        """Kernel-format fdinfo text: flags, plus one tfd: line per epoll target."""
        text = 'pos:\t0\nflags:\t0'+oct(self.live[target][2])[2:]+'\nmnt_id:\t15\nino:\t%d\n' % self.live[target][1]
        for registered in sorted(self.targets.get(target, ())):
            text += 'tfd: %8d events: %8x data: %16x  pos:0 ino:%x sdev:%x\n' % (
                registered, 4, registered, self.live.get(registered, [0, 0])[1], 1)
        return text.encode()
    def lowest_free(self):
        fd = 0
        while fd in self.live: fd += 1
        return fd
    def dup(self, fd):
        if fd not in self.live: raise OSError('inert missing descriptor')
        copy = self.lowest_free(); self.live[copy] = list(self.live[fd]); self.dups.add(copy); return copy
    def listdir(self, target):
        """Linux /proc/self/fd as seen by CPython: listing by path shows the opendir
        FD; listing an open directory FD shows it and the private dup read through."""
        if target == '/proc/self/fd':
            private = self.lowest_free(); self.live[private] = [1, 9500 + private, 0]
            try: return [str(fd) for fd in self.live]
            finally: del self.live[private]
        if type(target) is not int or target not in self.directories:
            raise OSError('inert listdir of an unknown directory')
        private = None
        if self.listdir_dups:
            private = self.dup(target); self.dups.discard(private)
        try:
            if self.on_listdir: self.on_listdir()
            names = [str(fd) for fd in self.live]
            self.listings.append((target, private, list(names)))
            return names
        finally:
            if private is not None: del self.live[private]
    def open(self, path, flags):
        if path == '/proc/self/fd':
            if flags != self.os.O_RDONLY | self.os.O_DIRECTORY | self.os.O_CLOEXEC:
                raise OSError('inert /proc/self/fd open flags')
            fd = self.lowest_free(); self.live[fd] = [1, 9000 + fd, flags]
            self.directories.add(fd); self.directory_opens += 1; return fd
        target = int(path.rsplit('/', 1)[1]); fd = 4000
        self.files[fd] = bytearray(self.fdinfo(target))
        return fd
    def read(self, fd, size):
        if fd == 3 and self.channel is not None:
            return self.channel.read_command(min(size, self.fragment))
        source = self.input if fd == 3 else self.files[fd]
        if fd == 3 and not source and self.pending_commands:
            item = self.pending_commands.pop(0)
            source.extend(item() if callable(item) else item)
        part = bytes(source[:min(size, self.fragment)]); del source[:len(part)]
        return part
    def write(self, fd, data):
        if self.on_write: self.on_write()
        part = bytes(data[:self.write_fragment]); self.output.extend(part)
        if self.channel is not None: self.channel.write_result(part)
        return len(part)
    def close(self, fd):
        if fd in self.files: del self.files[fd]
        elif fd in self.directories:
            self.directories.discard(fd); self.live.pop(fd, None); self.directory_closes.append(fd)
        elif fd in self.dups:
            self.dups.discard(fd)
            if self.foreign_reserved: self.live[fd] = [1, 8888, 0]  # another descriptor takes it
            else: self.live.pop(fd, None)
        else: self.fd_closes.append(fd)
    def sleep(self, seconds):
        if self.channel is not None: self.channel.idle()
        else: self.clock.wait(max(1, int(seconds*1000)))
        if self.on_sleep: self.on_sleep()
    @staticmethod
    def frame(value):
        body = json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')
        return len(body).to_bytes(2, 'big') + body
    def command(self, kind, sequence=1, request_id='4'*32, **changes):
        payload = dict(requestId=request_id, generation=1) if kind == 'PROXY_CURRENT' else dict(requestId=request_id, cleanupEndsAtMonotonicMs=25)
        value = dict(version=2, kind=kind, binding=self.binding, childId=self.child_id,
                     pipeId=self.pipe_id, sequence=sequence, payload=payload)
        value.update(changes)
        body = self.frame(value)[2:]
        value['mac'] = hmac.new(self.key, b'acceptance:bootstrap-composition:v1\0PROXY:FROM_BOOTSTRAP\0'+body, hashlib.sha256).hexdigest()
        return self.frame(value)
    def capture(self, owner):
        self.events.append('owner'); self.owners.append(owner)
        if self.on_ready: self.on_ready(self, owner)
    def run(self, *, legacy=False, policy_override=None, legacy_commands=None):
        if self.child_policy is not None:
            admitted = self.admitted
        else:
            base = config(Sockets()).binding
            fields = dataclasses.fields(base)
            keyed = proxy.RunBinding(base.run_id, self.vsock_key, *(getattr(base, f.name) for f in fields[2:]))
            admitted = proxy.qualify_native_admission(keyed, HOSTS, 10000, *self.limits,
                runtime_identity='d'*64, role_policy_identity='c'*64, handoff_validator=lambda *_: True)
        bindings = proxy.qualify_native_bindings(self.os, self.socket, self.selector_module, self.time,
            platform_name='linux', machine='aarch64')
        if legacy:
            self.input = bytearray(ProxyTests()._bootstrap_wire())
            self.pending_commands = [b'STOP'] if legacy_commands is None else legacy_commands
        kwargs = {}
        if hasattr(proxy, 'qualify_composition_proxy') and not legacy:
            self.nominal_binding = proxy.CompositionBinding.from_record(self.binding)
            self.policy = proxy.qualify_composition_proxy(self.nominal_binding,
                child=self.child, pipe=self.pipe, child_id=self.child_id, pipe_id=self.pipe_id,
                channel_key=self.key, admission_policy=admitted, cleanup_budget=self.budget,
                provenance_validator=lambda child, pipe: child is self.child and pipe is self.pipe,
                runtime_sink=self.capture)
            kwargs['composition_policy'] = policy_override or self.policy
        self.entry = 'admitted_inherited_main'
        self.exit = proxy.admitted_inherited_main(('--inherited',), bindings, admitted, **kwargs)
        data = bytes(self.output)
        self.test.assertTrue(data.startswith(b'WAITING\n'))
        data = data[8:]
        while data:
            size = int.from_bytes(data[:2], 'big')
            self.test.assertLessEqual(size, 16384)
            self.frames.append(json.loads(data[2:2+size])); data = data[2+size:]
        return self


# --- Task 12b: the native PROXY child (owner decision 2026-11-30, "Adopt from the pipe (Recommended)"; S2-R39) ------
# Test values only (public repository): the program bytes are this tree's own guest/proxy.py, the hosts are synthetic.
PROGRAM_PATH = '/opt/acceptance/guest/proxy.py'  # confinement.ARGV['PROXY'][1] (contract S14), an independent oracle
PROGRAM_BYTES = (ROOT / 'guest/proxy.py').read_bytes()
PROGRAM_SHA256 = hashlib.sha256(PROGRAM_BYTES).hexdigest()
# A kernel-shaped /proc/self/status of the confined, waiting PROXY child (fs/proc/array.c order; values as uid 10004
# under one seccomp filter with no privileges, NoNewPrivs set).
STATUS = (
    ('Name', 'python3'), ('Umask', '0022'), ('State', 'R (running)'), ('Tgid', '1'), ('Ngid', '0'), ('Pid', '1'),
    ('PPid', '0'), ('TracerPid', '0'), ('Uid', '10004\t10004\t10004\t10004'), ('Gid', '10004\t10004\t10004\t10004'),
    ('FDSize', '64'), ('Groups', ''), ('NStgid', '1'), ('NSpid', '1'), ('NSpgid', '1'), ('NSsid', '1'),
    ('Kthread', '0'), ('VmPeak', '   20000 kB'), ('Threads', '1'), ('SigQ', '0/15000'),
    ('SigPnd', '0000000000000000'), ('CapInh', '0000000000000000'), ('CapPrm', '0000000000000000'),
    ('CapEff', '0000000000000000'), ('CapBnd', '0000000000000000'), ('CapAmb', '0000000000000000'),
    ('NoNewPrivs', '1'), ('Seccomp', '2'), ('Seccomp_filters', '1'),
    ('Speculation_Store_Bypass', 'thread vulnerable'), ('Cpus_allowed_list', '0-3'),
    ('voluntary_ctxt_switches', '5'), ('nonvoluntary_ctxt_switches', '1'))
CAPS_FULL = '000001ffffffffff'


def broken(case):
    """One /proc/self or program fault of the native child, by the brief's case name."""
    def apply(h):
        status = dict(h.status)
        changes = {'uid 10001': ('Uid', '10001\t10001\t10001\t10001'), 'gid 10001': ('Gid', '10001\t10001\t10001\t10001'),
                   'groups': ('Groups', '10004 '), 'CapEff': ('CapEff', CAPS_FULL), 'CapBnd': ('CapBnd', CAPS_FULL),
                   'CapInh': ('CapInh', CAPS_FULL), 'CapPrm': ('CapPrm', CAPS_FULL), 'CapAmb': ('CapAmb', CAPS_FULL),
                   'NoNewPrivs 0': ('NoNewPrivs', '0'), 'Seccomp 0': ('Seccomp', '0'),
                   'Seccomp_filters 2': ('Seccomp_filters', '2')}
        if case in changes:
            key, value = changes[case]
            status[key] = value
            h.status = status
        elif case == 'extra fd 5':
            h.live[5] = [1, 905, 0]
        elif case == 'fd1 not /dev/null':
            h.links[1] = '/dev/hvc0'
        elif case == 'fd3 write-only':
            h.live[3][2] = 1
        elif case == 'fd4 read-only':
            h.live[4][2] = 0
        elif case == 'fd3 is fd4':
            # The two ends of one pipe: one inode, opposite access modes.
            h.live[4] = [h.live[3][0], h.live[3][1], 1]
        elif case == 'program unreadable':
            h.unreadable.add(PROGRAM_PATH)
        else:
            raise AssertionError(case)
    return apply


# Task 22d (S2-R99, part B): the PROXY child's exit code for each refusal before WAITING, an independent oracle of the
# ruling's table. 1 stays CPython's own (an uncaught exception or a startup failure); the codes after WAITING (0 for a
# complete run, else 1) are unchanged.
START_EXIT = dict(argv=64, bindings_refused=69, bindings_raised=70, STATUS=80, CHANNEL=81, LINKS=82, PROGRAM=83,
                  LISTING=84, audit_raised=85, entry_bindings=86, admitted_bindings=87, waiting_write=88)
# The audit step at which each broken() case refuses: the status facts; FD3/FD4 fdinfo flags and fstat identities; the
# FD0-4 links (with the distinct-identity check that shares their condition); the program read; the P43 listing.
PROVENANCE_CASE_STEPS = {
    'uid 10001': 'STATUS', 'gid 10001': 'STATUS', 'groups': 'STATUS', 'CapInh': 'STATUS', 'CapPrm': 'STATUS',
    'CapEff': 'STATUS', 'CapBnd': 'STATUS', 'CapAmb': 'STATUS', 'NoNewPrivs 0': 'STATUS', 'Seccomp 0': 'STATUS',
    'Seccomp_filters 2': 'STATUS', 'extra fd 5': 'LISTING', 'fd1 not /dev/null': 'LINKS', 'fd3 write-only': 'CHANNEL',
    'fd4 read-only': 'CHANNEL', 'fd3 is fd4': 'LINKS', 'program unreadable': 'PROGRAM'}


class NativeChild(CompositionHarness):
    """Task 12b (R-12b-10): the native PROXY child. CompositionHarness's inert OS plus this child's own /proc/self
    table (status text, the fd listing, the FD0-4 links and fdinfo) and its program file bytes. run() calls
    proxy.inherited_main(('--inherited',), bindings) and passes no policy object: FD3 carries only the v2 initializer
    (here built by the harness, or with `channel` the bootstrap's own bytes) and later commands.

    LOG records each effect in order: ('open', path), ('listdir', path), ('readlink', path), ('fstat', fd),
    ('read', fd), ('write', fd, bytes), ('close', fd). FDS[i] is the open descriptor set when LOG[i] was recorded.
    Before WAITING each open takes the lowest free descriptor, as the kernel does, so a leak shows in the listing."""
    def __init__(self, test, *, proc=None, nested=None, after_waiting=None, program=PROGRAM_BYTES, **options):
        self.program, self.after_waiting = program, after_waiting
        self.status, self.links, self.unreadable = dict(STATUS), {}, set()
        self.log, self.fds, self.audit_files = [], [], set()
        self.waiting = False
        runtime = hashlib.sha256(program).hexdigest()
        def mutate(initial):
            initial['proxyBootstrap']['runtimeIdentity'] = runtime
            initial['proxyBootstrap'].update(nested or {})
        super().__init__(test, mutate=mutate, **options)
        self.os.readlink, self.os.O_NOFOLLOW = self.readlink, 32768
        if proc is not None:
            proc(self)

    def record(self, *entry):
        self.log.append(entry)
        self.fds.append(frozenset(self.live))

    def open_fds_at(self, index):
        return set(self.fds[index])

    def status_text(self):
        return ''.join('%s:\t%s\n' % item for item in self.status.items()).encode('ascii')

    def open(self, path, flags):
        self.record('open', path)
        if path in self.unreadable:
            raise PermissionError(13, 'inert unreadable', path)
        if path == '/proc/self/fd' or self.waiting:
            return super().open(path, flags)
        if path == '/proc/self/status':
            data = self.status_text()
        elif path == PROGRAM_PATH:
            data = self.program
        elif path.startswith('/proc/self/fdinfo/'):
            data = self.fdinfo(int(path.rsplit('/', 1)[1]))
        else:
            raise FileNotFoundError(2, 'inert missing', path)
        fd = self.lowest_free()
        self.live[fd] = [1, 7000 + fd, 0]
        self.files[fd] = bytearray(data)
        self.audit_files.add(fd)
        return fd

    def read(self, fd, size):
        self.record('read', fd)
        if fd in self.audit_files:
            source = self.files[fd]
            part = bytes(source[:min(size, 4096)])
            del source[:len(part)]
            return part
        return super().read(fd, size)

    def close(self, fd):
        self.record('close', fd)
        if fd in self.audit_files:
            self.audit_files.discard(fd)
            del self.files[fd], self.live[fd]
            return
        super().close(fd)

    def listdir(self, target):
        self.record('listdir', '/proc/self/fd' if target in self.directories else target)
        return super().listdir(target)

    def readlink(self, path):
        self.record('readlink', path)
        fd = int(path.rsplit('/', 1)[1])
        if fd in self.links:
            return self.links[fd]
        if not path.startswith('/proc/self/fd/') or fd not in self.live:
            raise FileNotFoundError(2, 'inert missing', path)
        return '/dev/null' if fd < 3 else 'pipe:[%d]' % self.live[fd][1] if fd < 5 else 'anon_inode:[eventpoll]'

    def fstat(self, fd):
        self.record('fstat', fd)
        return super().fstat(fd)

    def write(self, fd, data):
        count = super().write(fd, data)
        self.record('write', fd, bytes(data[:count]))
        if not self.waiting and bytes(self.output[:8]) == b'WAITING\n':
            self.waiting = True
            if self.after_waiting is not None:
                self.after_waiting(self)
        return count

    def replace_fd(self, fd):
        """Another open file at FD, after the audit: a new identity, the same access mode."""
        self.live[fd] = [self.live[fd][0], 800 + fd, self.live[fd][2]]

    def run(self):
        bindings = proxy.qualify_native_bindings(self.os, self.socket, self.selector_module, self.time,
                                                 platform_name='linux', machine='aarch64')
        self.entry = 'inherited_main'
        self.exit = proxy.inherited_main(('--inherited',), bindings)
        data = bytes(self.output)
        if data.startswith(b'WAITING\n'):
            data = data[8:]
        while data:
            size = int.from_bytes(data[:2], 'big')
            self.test.assertLessEqual(size, 16384)
            self.frames.append(json.loads(data[2:2+size])); data = data[2+size:]
        return self

    @property
    def kinds(self):
        return [frame['kind'] for frame in self.frames]

    def initializer(self, **nested):
        """The v2 initializer body this harness put on FD3, or a copy with NESTED fields changed."""
        value = copy.deepcopy(self.initial)
        value['proxyBootstrap'].update(nested)
        return self.frame(value)[2:]


# The INIT proxyPolicy values of validate_policy_values (synthetic hosts; Task 13 maps them from RunConfiguration).
POLICY_ORIGINS = {'FRONTEND': 'https://f.acceptance.invalid', 'BACKEND': 'https://b.acceptance.invalid'}
GOOD_POLICY = dict(origins=POLICY_ORIGINS, first_sequence=1, aggregate_bytes=1073741824, idle_timeout_ms=120000,
                   run_timeout_ms=1200000)
# Outer and nested disagreement values for the five fields AMEND:136 binds (outer binding vs nested bootstrap).
OTHER = dict(runId='9' * 32, configIdentity='e' * 64, manifestIdentity='e' * 64, rolePolicyIdentity='e' * 64,
             expiresAt=191)


class NativeProxyChildTests(unittest.TestCase):
    """Task 12b: the native entry audits its own provenance before WAITING, then adopts its policy from the v2
    initializer through one sealed constructor (owner decision 2026-11-30; contract S7 "Proxy child admission")."""

    def test_native_entry_reaches_ready_from_initializer_bytes_alone(self):
        h = NativeChild(self).run()
        self.assertEqual([f['kind'] for f in h.frames], ['PROXY_READY', 'PROXY_CURRENT', 'PROXY_TERMINAL'])
        self.assertEqual((h.frames[0]['binding'], h.frames[-1]['payload']['cleanupStatus']),
                         (h.initial['binding'], 'PROVEN'))
        self.assertEqual((h.exit, h.frames[-1]['payload']['code'], h.entry, h.child_policy), (0, 'COMPLETE',
                                                                                            'inherited_main', None))
        # Every frame is MAC'd under the channel key the initializer carried (the bootstrap's own allocation).
        for f in h.frames:
            mac = f.pop('mac')
            self.assertEqual(mac, hmac.new(h.key, b'acceptance:bootstrap-composition:v1\0PROXY:TO_BOOTSTRAP\0'
                                           + h.frame(f)[2:], hashlib.sha256).hexdigest())

    def test_provenance_audit_precedes_waiting_and_holds_no_descriptor_at_waiting(self):
        h = NativeChild(self).run()
        self.assertIn(('write', 4, b'WAITING\n'), h.log); self.assertIn(('read', 3), h.log)
        w, r = h.log.index(('write', 4, b'WAITING\n')), h.log.index(('read', 3))
        self.assertEqual(h.open_fds_at(w), {0, 1, 2, 3, 4}); self.assertIn(('listdir', '/proc/self/fd'), h.log[:w])
        self.assertEqual([e for e in h.log[w:r] if e[0] in ('open', 'listdir', 'readlink', 'stat')], [])
        # R-12b-3's closed list, read before WAITING: status, the two pipe ends' fdinfo, the program bytes, the five
        # links, then the descriptor listing last; nothing else is opened.
        self.assertEqual([e[1] for e in h.log[:w] if e[0] == 'open'],
                         ['/proc/self/status', '/proc/self/fdinfo/3', '/proc/self/fdinfo/4', PROGRAM_PATH,
                          '/proc/self/fd'])
        self.assertEqual([e[1] for e in h.log[:w] if e[0] == 'readlink'],
                         ['/proc/self/fd/%d' % fd for fd in range(5)])
        self.assertEqual([e for e in h.log[:w] if e[0] == 'write'], [])

    def test_provenance_denials_write_nothing_and_never_read_fd3(self):
        # Each of the five capability sets is a case of its own (Task 12b review m6, Task 17 Step 5): a set left out of
        # proxy._PROVENANCE_CAPS would otherwise pass unseen.
        for case in ('uid 10001', 'gid 10001', 'groups', 'CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb',
                     'NoNewPrivs 0', 'Seccomp 0',
                     'Seccomp_filters 2', 'extra fd 5', 'fd1 not /dev/null', 'fd3 write-only', 'fd4 read-only',
                     'fd3 is fd4', 'program unreadable'):
            with self.subTest(case=case):
                # Task 22d (S2-R99): the refused step's own code (it was 1), still having written and read nothing.
                step = PROVENANCE_CASE_STEPS[case]
                h = NativeChild(self, proc=broken(case)).run()
                self.assertEqual((h.exit, bytes(h.output)), (START_EXIT[step], b'')); self.assertNotIn(('read', 3), h.log)
                with self.assertRaisesRegex(proxy.ProxyError, '^PROVENANCE_DENIED$') as refused:
                    proxy.audit_inherited_provenance(NativeChild(self, proc=broken(case)).os)
                self.assertEqual(getattr(refused.exception, 'step', None), step)

    def test_adoption_requires_this_process_sealed_provenance(self):
        h = NativeChild(self)
        frame, clock = h.initializer(), Clock()
        minted = proxy.audit_inherited_provenance(h.os)
        for forged in (None, copy.copy(minted), types.SimpleNamespace(**vars(minted))):
            with self.subTest(forged=type(forged).__name__):
                self.assertRaisesRegex(proxy.ProxyError, '^ADMISSION_DENIED$', proxy.qualify_inherited_composition,
                                       frame, forged, clock)
        admission, composition = proxy.qualify_inherited_composition(frame, minted, clock)
        self.assertIs(type(admission), proxy.NativeAdmissionPolicy)
        self.assertIs(type(composition), proxy.CompositionProxyPolicy)
        self.assertIs(composition.admission_policy, admission)
        self.assertIs(composition.child, minted)
        self.assertEqual(composition.pipe, (minted.command, minted.result))
        self.assertIsNone(composition.runtime_sink)
        self.assertIs(type(composition.cleanup_budget), proxy.ProxyCleanupBudget)
        # The handoff validator is a pure function of the provenance: PROXY, uid 10004, FD3, FD4 and nothing else.
        self.assertIs(admission.handoff_validator('PROXY', 10004, 3, 4), True)
        for other in (('PROXY', 10001, 3, 4), ('BROWSER', 10004, 3, 4), ('PROXY', 10004, 4, 3)):
            self.assertIs(admission.handoff_validator(*other), False, other)
        # One adoption per audited record: a second initializer is refused.
        self.assertRaisesRegex(proxy.ProxyError, '^ADMISSION_DENIED$', proxy.qualify_inherited_composition,
                               frame, minted, clock)

    def test_runtime_identity_must_equal_own_program_digest(self):
        h = NativeChild(self, nested=dict(runtimeIdentity='e' * 64)).run(); self.assertEqual((h.exit, h.kinds), (1, []))
        self.assertIn(('read', 3), h.log)
        other = NativeChild(self, program=PROGRAM_BYTES + b'\n')
        self.assertRaisesRegex(proxy.ProxyError, '^ADMISSION_DENIED$', proxy.qualify_inherited_composition,
                               other.initializer(runtimeIdentity=PROGRAM_SHA256),
                               proxy.audit_inherited_provenance(other.os), Clock())

    def test_outer_nested_disagreement_denied_per_field(self):
        self.assertIn('PROXY_READY', NativeChild(self).run().kinds)
        for name in ('runId', 'configIdentity', 'manifestIdentity', 'rolePolicyIdentity', 'expiresAt'):
            with self.subTest(field=name):
                self.assertNotIn('PROXY_READY', NativeChild(self, nested={name: OTHER[name]}).run().kinds)
                # The agreement is the adoption's own (qualify_composition_proxy over the two halves), not a later
                # consistency comparison.
                h = NativeChild(self)
                self.assertRaisesRegex(proxy.ProxyError, '^ADMISSION_DENIED$', proxy.qualify_inherited_composition,
                                       h.initializer(**{name: OTHER[name]}), proxy.audit_inherited_provenance(h.os),
                                       Clock())

    def test_fd3_identity_change_after_audit_denied(self):
        h = NativeChild(self, after_waiting=lambda os: os.replace_fd(3)).run(); self.assertNotIn('PROXY_READY', h.kinds)
        self.assertIn(('read', 3), h.log)
        h = NativeChild(self, after_waiting=lambda os: os.replace_fd(4)).run(); self.assertNotIn('PROXY_READY', h.kinds)

    def test_child_cleanup_budget_terminal_start_only_and_inline_call(self):
        clock = Clock()
        b = proxy.ProxyCleanupBudget(clock); self.assertRaisesRegex(proxy.ProxyError, 'CLEANUP_NOT_STARTED', b.remaining)
        self.assertIsNone(b.deadline)
        b.clamp_end(clock.mono + 500); b.clamp_end(clock.mono + 90000); self.assertEqual(b.deadline, clock.mono + 500)
        with patch.object(threading, 'Thread', side_effect=AssertionError('thread')): self.assertEqual(b.call(lambda ms: 7), 7)
        started = proxy.ProxyCleanupBudget(clock)
        # The real end bounds it too, so the allowance is at most the guest-monotonic 60000 ms.
        self.assertTrue(0 < started.start_terminal() <= 60000)
        self.assertEqual(started.deadline, clock.mono + 60000)
        self.assertIsInstance(started.real_deadline, int)
        clock.mono += 100
        self.assertEqual((started.start_terminal(), started.deadline), (59900, clock.mono + 59900))
        clock.mono += 60000
        self.assertEqual(started.remaining(), 0)
        self.assertRaisesRegex(proxy.ProxyError, 'CLEANUP_UNCERTAIN', started.call, lambda ms: 7)

    def test_policy_values_validator_bounds_and_origins(self):
        self.assertIsNone(proxy.validate_policy_values(**GOOD_POLICY))
        for bad in (dict(first_sequence=proxy._MAX_FIRST_SEQUENCE + 1), dict(aggregate_bytes=0),
                    dict(idle_timeout_ms=120001), dict(run_timeout_ms=1200001), dict(first_sequence=True),
                    dict(origins=POLICY_ORIGINS | {'BACKEND': 'https://198.18.0.1'}),
                    dict(origins=POLICY_ORIGINS | {'BACKEND': POLICY_ORIGINS['FRONTEND']}),
                    dict(origins=POLICY_ORIGINS | {'FRONTEND': 'https://f.acceptance.invalid:443'}),
                    dict(origins=POLICY_ORIGINS | {'FRONTEND': 'http://f.acceptance.invalid'}),
                    dict(origins=dict(POLICY_ORIGINS, extra='https://x.acceptance.invalid')),
                    dict(origins={'FRONTEND': POLICY_ORIGINS['FRONTEND']})):
            with self.subTest(**{k: str(v) for k, v in bad.items()}):
                self.assertRaisesRegex(proxy.ProxyError, 'INVALID_CONFIG', proxy.validate_policy_values,
                                       **(GOOD_POLICY | bad))


class ProxyCompositionTests(unittest.TestCase):
    def ready(self, h):
        self.assertEqual([f['kind'] for f in h.frames[:1]], ['PROXY_READY'],
                         'trusted v2 ingress must reach actual serving owner')
        self.assertEqual(len(h.owners), 1)
        return h.owners[0]

    def test_v1_runtime_owner_minted_only_after_auth_and_listen(self):
        h = CompositionHarness(self).run(); self.ready(h)
        self.assertEqual(h.events[:3], ['bind','listen','owner'])
        self.assertEqual(h.exit, 0)
        h = CompositionHarness(self); h.fail_bind = True; h.run()
        self.assertEqual(h.owners, [])
        self.assertEqual(h.frames[-1]['payload']['runtimeId'], '')

    def test_v1_equal_objects_cannot_substitute_serving_owner(self):
        failures = []
        def sink(h, owner):
            original = owner._config
            owner._config = dataclasses.replace(original)
            with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
            owner._config = original
            with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
            failures.append(True)
        h = CompositionHarness(self, sink=sink).run(); self.ready(h)
        self.assertEqual(failures, [True])
        self.assertNotIn('PROXY_CURRENT', [f['kind'] for f in h.frames])

    def test_v1_equal_objects_cannot_substitute_listener_transport_sockets_timeline(self):
        # P1 (compB I-7): an equal copy of any serving original is a substitution,
        # including the listener retained by the original sockets owner.
        for target in ('listener', 'sockets.listener', 'transport', 'sockets', 'timeline'):
            with self.subTest(target=target):
                seen = []
                def sink(h, owner, target=target):
                    self.assertEqual(owner.observe_current(h.nominal_binding).to_record()['status'], 'CURRENT')
                    if target == 'listener': owner._listener = copy.copy(owner._listener)
                    elif target == 'sockets.listener': owner._sockets.listener = copy.copy(owner._sockets.listener)
                    elif target == 'transport': owner._transport = copy.copy(owner._transport)
                    elif target == 'sockets': owner._sockets = copy.copy(owner._sockets)
                    else: owner._timeline = copy.copy(owner._timeline)
                    with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
                    seen.append(True)
                h = CompositionHarness(self, sink=sink).run(); self.ready(h)
                self.assertEqual(seen, [True])
                self.assertNotIn('PROXY_CURRENT', [f['kind'] for f in h.frames])
                self.assertNotEqual(h.frames[-1]['payload']['code'], 'COMPLETE')

    def test_v1_unknown_extra_fd_fails_runtime_current(self):
        # P7 (compB I-7): an unknown descriptor in the child's own table is never
        # tolerated; the owner is terminal even after it disappears again.
        seen = []
        def sink(h, owner):
            self.assertEqual(owner.observe_current(h.nominal_binding).to_record()['status'], 'CURRENT')
            h.live[19] = [1, 199, 0]
            with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
            del h.live[19]
            with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
            seen.append(True)
        h = CompositionHarness(self, sink=sink).run(); self.ready(h)
        self.assertEqual(seen, [True])
        self.assertNotIn('PROXY_CURRENT', [f['kind'] for f in h.frames])

    def test_p43_listing_own_directory_fd_and_private_dup_are_excluded(self):
        # P43: the native /proc/self/fd listing shows its own directory FD and the
        # private dup CPython's listdir(fd) reads through. Exactly those two are
        # excluded, both are closed again, and the strict current() succeeds.
        seen = []
        def sink(h, owner):
            rows = owner.observe_current(h.nominal_binding).to_record()['currentFDs']
            directory, private, names = h.listings[-1]
            self.assertEqual((directory, private), (7, 8))
            self.assertTrue({'7', '8'} <= set(names))
            self.assertEqual([r['fd'] for r in rows], [0, 1, 2, 3, 4, 5, 6])
            self.assertEqual((h.directories, h.dups), (set(), set()))
            self.assertEqual(h.directory_closes[-1], directory)
            self.assertNotIn(directory, h.live); self.assertNotIn(private, h.live)
            seen.append(True)
        h = CompositionHarness(self, sink=sink).run(); self.ready(h)
        self.assertEqual(seen, [True])
        self.assertEqual(h.directory_opens, len(h.directory_closes))

    def test_p43_other_extra_fd_and_foreign_reserved_number_still_fail(self):
        # Any descriptor that is not the listing's own stays visible: an unknown FD
        # at the number the listing would have used, or a foreign descriptor that
        # took the reserved number (with or without a private dup).
        for case in ('unknown-at-lowest-free', 'foreign-reserved', 'foreign-reserved-no-dup'):
            with self.subTest(case=case):
                seen = []
                def sink(h, owner, case=case):
                    self.assertEqual(owner.observe_current(h.nominal_binding).to_record()['status'], 'CURRENT')
                    if case == 'unknown-at-lowest-free': h.live[h.lowest_free()] = [1, 777, 0]
                    else:
                        h.foreign_reserved = True
                        h.listdir_dups = case == 'foreign-reserved'
                    with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
                    self.assertEqual(h.directories, set())
                    seen.append(True)
                h = CompositionHarness(self, sink=sink).run(); self.ready(h)
                self.assertEqual(seen, [True])
                self.assertNotIn('PROXY_CURRENT', [f['kind'] for f in h.frames])

    def test_p43_closed_fd_check_not_fooled_by_the_listing_reusing_its_number(self):
        # Retiring a closed endpoint lists /proc/self/fd while its number is the
        # lowest free one, so the listing's own directory FD takes that number.
        seen = []
        def sink(h, owner):
            stream = owner._transport.open(2, 4050, owner._config.binding)
            socket_fd, connector_fd = stream.socket.fileno(), stream.connector.fileno()
            self.assertEqual((socket_fd, connector_fd), (7, 8))
            stream.close()
            self.assertTrue(stream.closed)
            self.assertEqual([listing[0] for listing in h.listings[-2:]], [connector_fd, socket_fd])
            self.assertFalse({socket_fd, connector_fd} & set(owner._context._inventory.rows))
            self.assertEqual(owner.observe_current(h.nominal_binding).to_record()['status'], 'CURRENT')
            seen.append(True)
        h = CompositionHarness(self, sink=sink).run(); self.ready(h)
        self.assertEqual(seen, [True])

    def test_p43_directory_fd_closed_on_success_and_error(self):
        for fault in ('none', 'listdir', 'dup'):
            with self.subTest(fault=fault):
                seen = []
                def sink(h, owner, fault=fault):
                    before = h.directory_opens
                    if fault == 'listdir':
                        def fail(): raise OSError('inert listing failure')
                        h.on_listdir = fail
                    elif fault == 'dup':
                        h.os.dup = lambda fd: (_ for _ in ()).throw(OSError('inert dup failure'))
                    if fault == 'none':
                        self.assertEqual(owner.observe_current(h.nominal_binding).to_record()['status'], 'CURRENT')
                    else:
                        with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
                    h.on_listdir = None
                    h.os.dup = h.dup
                    self.assertEqual(h.directory_opens, before + 1)
                    self.assertEqual((h.directories, h.dups), (set(), set()))
                    self.assertFalse(any(row[1] >= 9000 for row in h.live.values()))
                    seen.append(True)
                h = CompositionHarness(self, sink=sink).run(); self.ready(h)
                self.assertEqual(seen, [True])
                self.assertEqual(h.directory_opens, len(h.directory_closes))

    def test_v1_foreign_binding_observe_current_denied(self):
        # P6 (compB I-7): only the original composition binding may observe.
        for change in (dict(epoch=8), dict(runId='5'*32), dict(expiresAtMs=191)):
            with self.subTest(change=change):
                seen = []
                def sink(h, owner, change=change):
                    foreign = dataclasses.replace(h.nominal_binding, **change)
                    with self.assertRaises(proxy.ProxyError): owner.observe_current(foreign)
                    with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
                    seen.append(True)
                h = CompositionHarness(self, sink=sink).run(); self.ready(h)
                self.assertEqual(seen, [True])
                self.assertNotIn('PROXY_CURRENT', [f['kind'] for f in h.frames])

    def test_v1_duplicate_request_id_denied(self):
        # P5 (compB M-4): a requestId is single-use even at the next command sequence.
        h = CompositionHarness(self)
        h.pending_commands = [h.command('PROXY_CURRENT', 1, '4'*32), h.command('PROXY_CURRENT', 2, '4'*32)]
        h.run(); self.ready(h)
        self.assertEqual([f['kind'] for f in h.frames], ['PROXY_READY', 'PROXY_CURRENT', 'PROXY_TERMINAL'])
        self.assertEqual(h.frames[-1]['payload']['code'], 'CHANNEL_DENIED')
        # Control: a fresh requestId at the same next sequence is served.
        h = CompositionHarness(self)
        h.pending_commands = [h.command('PROXY_CURRENT', 1, '4'*32), h.command('PROXY_CURRENT', 2, '5'*32), b'STOP']
        h.run(); self.ready(h)
        self.assertEqual([f['kind'] for f in h.frames],
                         ['PROXY_READY', 'PROXY_CURRENT', 'PROXY_CURRENT', 'PROXY_TERMINAL'])
        self.assertEqual(h.frames[-1]['payload']['code'], 'COMPLETE')

    def test_v1_report_rows_carry_kernel_facts_and_selector_targets(self):
        # C5 report rows: exactly {fd, kind, device, inode, flags, tfds}; a selector's
        # identity is its tfd: set (compA M-3), checked on both sides of the wire.
        checked = []
        def sink(h, owner):
            stream = owner._transport.open(2, 4050, owner._config.binding)
            rows = owner.observe_current(h.nominal_binding).to_record()['currentFDs']
            self.assertTrue(all(set(row) == {'fd','kind','device','inode','flags','tfds'} for row in rows))
            by_kind = {row['kind']: row for row in rows}
            self.assertEqual(by_kind['PROXY_STOP_SELECTOR']['tfds'], [3, 4])
            self.assertEqual(by_kind['PROXY_CONNECT_SELECTOR']['tfds'], [stream.socket.fileno()])
            self.assertEqual(by_kind['PROXY_LISTENER']['tfds'], [])
            selector = owner._sockets.stop_selector
            h.targets[selector.fileno()].add(9)
            with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
            checked.append(True)
        h = CompositionHarness(self, sink=sink).run(); self.ready(h)
        self.assertEqual(checked, [True])
        h = CompositionHarness(self).run(); ready = h.frames[0]
        for mutation in ('stop-target', 'connect-without-stream', 'target-on-socket', 'ownerId'):
            with self.subTest(mutation=mutation):
                frame = copy.deepcopy(ready)
                rows = frame['payload']['observation']['currentFDs']
                if mutation == 'stop-target': rows[6]['tfds'] = [3]
                elif mutation == 'connect-without-stream':
                    rows.append(dict(fd=7, kind='PROXY_CONNECT_SELECTOR', device=rows[6]['device'],
                                     inode=rows[6]['inode'], flags=rows[6]['flags'], tfds=[5]))
                elif mutation == 'target-on-socket': rows[5]['tfds'] = [3]
                else: rows[5]['ownerId'] = '1'*32
                frame.pop('mac')
                frame['mac'] = hmac.new(h.key, b'acceptance:bootstrap-composition:v1\0PROXY:TO_BOOTSTRAP\0'+h.frame(frame)[2:], hashlib.sha256).hexdigest()
                client = proxy.ProxyCompositionClient(h.policy, h.clock)
                h.clock.mono = 10
                with self.assertRaises(proxy.ProxyError): client.accept_frame(h.frame(frame))
        client = proxy.ProxyCompositionClient(h.policy, h.clock)
        h.clock.mono = 10
        self.assertEqual(client.accept_frame(h.frame(ready))['status'], 'READY')

    def test_v1_inherited_v2_epoch_checked_before_runtime_mint(self):
        self.ready(CompositionHarness(self).run())
        for change in [lambda v: v['binding'].__setitem__('epoch', 8),
                       lambda v: v.__setitem__('childId', '5'*32),
                       lambda v: v.__setitem__('pipeId', '5'*32),
                       lambda v: v.__setitem__('channelKeyHex', '00'*32),
                       lambda v: v['proxyBootstrap'].__setitem__('configIdentity', 'e'*64),
                       lambda v: v.__setitem__('extra', 1)]:
            with self.subTest(change=change):
                h = CompositionHarness(self, mutate=change).run()
                self.assertEqual((h.exit, h.owners, h.events, h.frames), (1, [], [], []))

    def test_v1_inherited_current_request_reaches_actual_loop(self):
        h = CompositionHarness(self).run(); self.ready(h)
        self.assertEqual([f['kind'] for f in h.frames], ['PROXY_READY','PROXY_CURRENT','PROXY_TERMINAL'])
        ready, current, terminal = h.frames
        self.assertEqual([f['sequence'] for f in h.frames], [1,2,3])
        observation = current['payload']['observation']
        self.assertEqual((observation['sequence'], observation['status']), (2,'CURRENT'))
        self.assertEqual((current['payload']['requestSequence'], current['payload']['requestId']), (1,'4'*32))
        self.assertEqual(observation['runtimeId'], ready['payload']['observation']['runtimeId'])
        self.assertEqual([r['kind'] for r in observation['currentFDs']],
            ['NULL','NULL','NULL','COMMAND','RESULT','PROXY_LISTENER','PROXY_STOP_SELECTOR'])
        for f in h.frames:
            mac = f.pop('mac')
            self.assertEqual(mac, hmac.new(h.key, b'acceptance:bootstrap-composition:v1\0PROXY:TO_BOOTSTRAP\0'+h.frame(f)[2:], hashlib.sha256).hexdigest())

    def test_v1_inherited_current_malformed_replay_stale_denied(self):
        self.ready(CompositionHarness(self).run())
        for bad in [b'\x10\x01', b'NOPE', b'\x00\x05{}', b'\x00\x00']:
            h = CompositionHarness(self, commands=[bad]).run()
            self.assertEqual(h.frames[-1]['kind'], 'PROXY_TERMINAL')
            self.assertNotEqual(h.frames[-1]['payload']['code'], 'COMPLETE')
        h = CompositionHarness(self)
        h.pending_commands = [h.command('PROXY_CURRENT'), h.command('PROXY_CURRENT')]
        h.run(); self.assertEqual(len([f for f in h.frames if f['kind']=='PROXY_CURRENT']), 1)
        self.assertEqual(h.frames[-1]['payload']['code'], 'CHANNEL_DENIED')

    def test_v1_inherited_eof_and_stop_keep_original_cleanup(self):
        for commands in ([], [b'STOP'], [b'ST']):
            h = CompositionHarness(self, commands=commands).run(); self.ready(h)
            self.assertEqual(h.budget.remaining(), 0)
            self.assertTrue(all(e.closes == 1 for e in h.endpoints))
            self.assertEqual(h.fd_closes, [3,4])

    def test_v1_legacy_result_never_qualifies_composition(self):
        self.ready(CompositionHarness(self).run())
        h = CompositionHarness(self).run(legacy=True)
        self.assertEqual((h.exit, h.owners), (0, []))
        self.assertEqual([f['kind'] for f in h.frames], ['PROXY_RESULT'])
        self.assertEqual(set(h.frames[0]), {'code','kind','runId','usedBytes','version'})

    def test_v1_runtime_terminal_never_revives(self):
        h = CompositionHarness(self).run(); owner = self.ready(h)
        for _ in range(2):
            with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
        self.assertEqual(owner.stop_owned(60000), {'status':'STOPPED','runId':'1'*32})
        self.assertEqual(len([f for f in h.frames if f['kind']=='PROXY_TERMINAL']), 1)

    def test_v1_runtime_cleanup_shares_composition_budget(self):
        h = CompositionHarness(self)
        h.pending_commands = [h.command('PROXY_STOP')]; h.budget.deadline = 20
        h.run(); owner = self.ready(h)
        self.assertEqual(h.budget.deadline, 20)
        self.assertEqual(h.frames[-1]['payload']['requestSequence'], 1)
        self.assertEqual(h.frames[-1]['payload']['requestId'], '4'*32)
        self.assertIs(owner._budget, h.budget)
        owner.stop_owned(60000); self.assertEqual(h.budget.deadline, 20)

    def test_v1_runtime_fd_inventory_follows_original_endpoint_lifecycle(self):
        seen = []
        def sink(h, owner):
            observation = owner.observe_current(h.nominal_binding)
            self.assertEqual(type(observation).__name__, 'ProxyRuntimeObservation')
            row = observation.to_record()['currentFDs'][5]
            self.assertEqual(row['kind'], 'PROXY_LISTENER')
            h.live[row['fd']][1] += 1
            with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
            seen.append(True)
        h = CompositionHarness(self, sink=sink).run(); self.ready(h)
        self.assertEqual(seen, [True])

    def test_v1_copied_context_and_endpoint_collections_never_admit(self):
        results = []
        def sink(h, owner):
            with self.assertRaises(proxy.ProxyError): copy.copy(owner).observe_current(h.nominal_binding)
            observation = owner.observe_current(h.nominal_binding)
            with self.assertRaises(proxy.ProxyError): dataclasses.replace(observation).to_record()
            context = owner._context
            copied = copy.copy(context)
            cfg = dataclasses.replace(owner._config, sockets=Sockets())
            transport = Transport()
            result = proxy.serve_proxy(cfg, transport, composition=copied)
            self.assertEqual(cfg.sockets.calls, [], 'foreign context must be denied before listener acquisition')
            self.assertEqual(result.code, 'CONFIG_DENIED')
            results.append(True)
        h = CompositionHarness(self, sink=sink).run(); self.ready(h)
        self.assertEqual(results, [True])

    def test_v1_current_client_requires_correlated_fresh_original_response(self):
        h = CompositionHarness(self).run(); self.ready(h)
        self.assertTrue(hasattr(proxy, 'ProxyCompositionClient'), 'no live response correlation/freshness boundary')
        for mutation in ('none','stale','request','binding','legacy','replay','boolean','extra'):
            with self.subTest(mutation=mutation):
                h.clock.mono = 10
                client = proxy.ProxyCompositionClient(h.policy, h.clock)
                ready = copy.deepcopy(h.frames[0]); current = copy.deepcopy(h.frames[1])
                client.accept_frame(h.frame(ready))
                command = client.current('4'*32, 1)
                self.assertEqual(json.loads(command[2:])['sequence'], 1)
                if mutation == 'stale': h.clock.mono += 101
                if mutation == 'request': current['payload']['requestId'] = '8'*32
                if mutation == 'binding': current['binding']['epoch'] = 8
                if mutation == 'legacy': current = dict(version=1, kind='PROXY_RESULT', runId='1'*32, code='COMPLETE',usedBytes=0)
                if mutation == 'replay': current = ready
                if mutation == 'boolean': current['payload']['requestSequence'] = True
                if mutation == 'extra': current['payload']['observation']['extra'] = 1
                if mutation not in ('none','legacy'):
                    current.pop('mac', None)
                    current['mac'] = hmac.new(h.key, b'acceptance:bootstrap-composition:v1\0PROXY:TO_BOOTSTRAP\0'+h.frame(current)[2:], hashlib.sha256).hexdigest()
                if mutation == 'none':
                    self.assertEqual(client.accept_frame(h.frame(current))['status'], 'CURRENT')
                    with self.assertRaises(proxy.ProxyError): client.accept_frame(h.frame(current))
                else:
                    with self.assertRaises(proxy.ProxyError): client.accept_frame(h.frame(current))
                    with self.assertRaises(proxy.ProxyError): client.current('5'*32, 1)
                h.clock.mono = 10

    def test_v1_current_command_union_and_fragment_deadline(self):
        mutations = [dict(sequence=True), dict(sequence=2), dict(kind='PROXY_READY'),
                     dict(payload={'requestId':'4'*32,'generation':True}),
                     dict(payload={'requestId':'4'*32,'generation':2}),
                     dict(payload={'requestId':'4'*32,'generation':1,'extra':0})]
        for change in mutations:
            with self.subTest(change=change):
                h = CompositionHarness(self)
                h.pending_commands = [h.command(change.get('kind', 'PROXY_CURRENT'), **{k:v for k,v in change.items() if k!='kind'})]
                h.run(); self.ready(h)
                self.assertEqual(h.frames[-1]['payload']['code'], 'CHANNEL_DENIED')
                self.assertEqual(len(h.frames), 2)
        h = CompositionHarness(self)
        command = h.command('PROXY_CURRENT'); h.pending_commands = [command]
        original_read = h.os.read
        def slow_read(fd, size):
            if fd == 3 and h.owners: h.clock.mono += 101
            return original_read(fd, size)
        h.os.read = slow_read
        h.run(); self.ready(h)
        self.assertIn(h.frames[-1]['payload']['code'], ('CHANNEL_DENIED','EXPIRED'))
        self.assertNotIn('PROXY_CURRENT', [f['kind'] for f in h.frames])

    def test_v1_pending_selector_retirement_and_uncertain_close(self):
        observations = []
        def sink(h, owner):
            # These are actual authored NativeStream/connector acquisitions.
            stream = owner._transport.open(2,4050,owner._config.binding)
            observation = owner.observe_current(h.nominal_binding).to_record()
            self.assertEqual([r['kind'] for r in observation['currentFDs']][-2:],
                             ['PROXY_VSOCK_STREAM','PROXY_CONNECT_SELECTOR'])
            selector = stream.connector
            self.assertEqual(stream.write(b'x'), 1)
            observation = owner.observe_current(h.nominal_binding).to_record()
            self.assertEqual(observation['currentFDs'][-1]['kind'], 'PROXY_VSOCK_STREAM')
            self.assertEqual(selector.closes, 1)
            owner._transport.streams = []
            with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
            observations.append(True)
        h = CompositionHarness(self, sink=sink).run(); self.ready(h)
        self.assertEqual(observations, [True])

    def test_v1_listener_and_transport_auth_fail_before_mint(self):
        with patch.object(proxy.NativeVsockTransport, 'claim', side_effect=OSError('inert claim failure')):
            h = CompositionHarness(self).run()
        self.assertEqual((h.owners, h.endpoints), ([], []))
        self.assertEqual(h.frames[-1]['payload']['code'], 'IDENTITY_MISMATCH')
        self.assertEqual(h.frames[-1]['payload']['runtimeId'], '')

    def test_v1_actual_task6_raw_observer_consumes_loop_inventory(self):
        import confinement_test as fixture
        checked = []
        def sink(h, owner):
            kernel, handoff, native = fixture.V1RoleTests().runtime(extra=False)
            original_read, original_stat = native.read_file, native.os.stat
            original_list = native.os.listdir
            def stat(path):
                if '/fd/' in path: return h.fstat(int(path.rsplit('/',1)[1]))
                return original_stat(path)
            def read(path, *args):
                if '/fdinfo/' in path:
                    fd = int(path.rsplit('/',1)[1])
                    return ('flags:\t'+oct(h.live[fd][2])[2:]+'\n').encode()
                return original_read(path,*args)
            native.os.stat = stat; native.read_file = read
            native.os.listdir = lambda path: [str(fd) for fd in h.live] if path.endswith('/fd') else original_list(path)
            rows = owner.observe_current(h.nominal_binding).to_record()['currentFDs']
            facts = fixture.c._native_observe(native,300,handoff.launch,
                handoff.attestation.filter_digest,{},False,current_fds=rows)
            self.assertFalse(facts['waiting'])
            self.assertEqual(tuple(d.fd for d in facts['fds']), (0,1,2,3,4))
            h.live[19] = [1,199,0]
            with self.assertRaisesRegex(fixture.c.ConfinementError,'NATIVE_CURRENT_INVENTORY_UNAVAILABLE'):
                fixture.c._native_observe(native,300,handoff.launch,
                    handoff.attestation.filter_digest,{},False,current_fds=rows)
            del h.live[19]; checked.append(True)
        h = CompositionHarness(self,sink=sink).run(); self.ready(h)
        self.assertEqual(checked,[True])

    def test_v1_uncertain_connector_close_stays_owned_and_forbids_current(self):
        checked=[]
        def sink(h, owner):
            stream = owner._transport.open(2,4050,owner._config.binding)
            connector = stream.connector
            original = connector.close
            def fail(): raise OSError('inert unresolved selector')
            connector.close = fail
            with self.assertRaises(OSError): stream.write(b'x')
            self.assertIs(stream.connector,connector)
            with self.assertRaises(proxy.ProxyError): owner.observe_current(h.nominal_binding)
            connector.close = original
            checked.append(True)
        h=CompositionHarness(self,sink=sink).run(); self.ready(h)
        self.assertEqual(checked,[True])
        self.assertTrue(all(e.closes==1 for e in h.endpoints))

    def test_v1_descriptor_substitution_cleans_only_original_endpoint(self):
        originals=[]; substitutes=[]
        def sink(h,owner):
            original=owner._listener.socket; originals.append(original)
            substitute=types.SimpleNamespace(fileno=original.fileno, close=lambda:substitutes.append(True))
            owner._listener.socket=substitute
            with self.assertRaises(proxy.ProxyError):owner.observe_current(h.nominal_binding)
        h=CompositionHarness(self,sink=sink).run();self.ready(h)
        self.assertEqual((originals[0].closes,substitutes),(1,[]))

    def test_v1_bad_duplicate_depth_second_init_and_output_loss_are_terminal(self):
        for kind in ('duplicate','depth','second-init','mac','output'):
            h=CompositionHarness(self)
            command=h.command('PROXY_CURRENT')
            if kind=='duplicate':
                body=command[2:].replace(b'"sequence":1',b'"sequence":1,"sequence":1')
                command=len(body).to_bytes(2,'big')+body
            if kind=='depth':command=h.frame({'x':[[[[[[[[[0]]]]]]]]]})
            if kind=='second-init':command=bytes(h.input)
            if kind=='mac':command=command.replace(b'"mac":"',b'"mac":"0',1)
            if kind=='output':
                def lose():
                    if h.owners:raise OSError('inert result loss')
                h.on_write=lose
            h.pending_commands=[command];h.run();self.ready(h)
            self.assertEqual(h.exit,1)
            self.assertTrue(all(e.closes==1 for e in h.endpoints))
            with self.assertRaises(proxy.ProxyError):h.owners[0].observe_current(h.nominal_binding)

    def test_v1_swapped_os_or_context_policy_cannot_reobserve(self):
        for target in ('os','policy','transport','clock'):
            seen=[]
            def sink(h,owner):
                if target=='os': owner._sockets.os=copy.copy(h.os)
                elif target=='policy': owner._context._policy=dataclasses.replace(h.policy)
                elif target=='clock': owner._transport.clock=Clock()
                else: owner._transport.host_cid=3
                with self.assertRaises(proxy.ProxyError):owner.observe_current(h.nominal_binding)
                seen.append(True)
            h=CompositionHarness(self,sink=sink).run();self.ready(h)
            self.assertEqual(seen,[True],target)
            self.assertTrue(all(e.closes==1 for e in h.endpoints))

    def test_v1_cleanup_reentry_is_uncertain_without_overlapping_close(self):
        receipts=[]
        def sink(h,owner):
            endpoint=owner._listener.socket; original=endpoint.close
            def close():
                receipts.append(owner.stop_owned(60000));original()
            endpoint.close=close
        h=CompositionHarness(self,sink=sink).run();self.ready(h)
        self.assertEqual(receipts,[{'status':'TIMEOUT','runId':'1'*32}])
        self.assertEqual(h.endpoints[0].closes,1)

    def test_v1_result_backpressure_fails_without_waiting_or_reopening(self):
        h=CompositionHarness(self)
        def sink(h,owner):
            original=owner._sockets.stop_selector.select
            owner._sockets.stop_selector.select=lambda timeout:[x for x in original(timeout) if x[0].fd==3]
        h.on_ready=sink;h.run();self.ready(h)
        self.assertEqual(h.exit,1)
        self.assertNotIn('PROXY_CURRENT',[f['kind'] for f in h.frames])
        self.assertEqual(len(h.selectors),1)

    def test_v1_live_loop_current_lists_accepted_and_vsock_originals(self):
        h=CompositionHarness(self,sink=lambda h,owner:h.clients.append([REQUEST]))
        h.run();self.ready(h)
        currents=[f for f in h.frames if f['kind']=='PROXY_CURRENT']
        self.assertEqual(len(currents),1)
        current=currents[0]['payload']['observation']
        self.assertEqual([r['kind'] for r in current['currentFDs']][-2:],
                         ['PROXY_ACCEPTED_STREAM','PROXY_VSOCK_STREAM'])
        self.assertEqual(h.frames[-1]['payload']['cleanupStatus'],'PROVEN')
        self.assertTrue(all(e.closes==1 for e in h.endpoints))

    def test_v1_shared_real_budget_and_first_terminal_end_never_renew(self):
        import bootstrap_composition_test as fixture
        h=CompositionHarness(self)
        h.budget=fixture.t.CleanupBudget(h.clock)
        h.pending_commands=[h.command('PROXY_STOP')]
        h.run();owner=self.ready(h)
        self.assertEqual(h.budget.deadline,25)
        self.assertIsNotNone(h.budget.real_deadline)
        failed=h.frames[-1]['payload']['failedAtMonotonicMs']
        h.clock.mono+=1000
        self.assertEqual(owner.stop_owned(60000)['status'],'STOPPED')
        self.assertEqual(h.budget.deadline,25)
        self.assertEqual(owner._context._failed_at,failed)

    def test_v1_partial_result_failure_never_appends_a_new_frame(self):
        h=CompositionHarness(self); writes=[]
        def failure():
            if h.owners:
                writes.append(True)
                if len(writes)==2:
                    h.on_write=None
                    raise OSError('inert partial result failure')
        h.on_write=failure
        with self.assertRaises(ValueError):h.run()
        self.ready(h)
        self.assertNotIn(b'PROXY_TERMINAL',h.output)
        self.assertEqual(h.exit,1)
        self.assertTrue(all(e.closes==1 for e in h.endpoints))

    def test_v1_initial_inventory_close_uncertainty_retains_original_channel(self):
        h=CompositionHarness(self); attempts=[]; original=h.os.close
        def close(fd):
            if fd==4000:
                attempts.append(fd);raise OSError('inert unresolved proc read')
            original(fd)
        h.os.close=close;h.run()
        self.assertEqual(h.owners,[])
        self.assertEqual([f['kind'] for f in h.frames],['PROXY_TERMINAL'])
        self.assertEqual(h.frames[-1]['payload']['cleanupStatus'],'UNCERTAIN')
        self.assertEqual(h.frames[-1]['payload']['code'],'CLEANUP_UNCERTAIN')
        self.assertEqual(attempts,[4000])
        self.assertEqual(h.fd_closes,[3,4])

    def test_v1_r1_inventory_drift_cannot_redirect_cleanup(self):
        for target in ('listener','sockets','transport','stream','connector'):
            with self.subTest(target=target):
                originals=[]; substitutes=[]
                def sink(h,owner):
                    def substitute(endpoint):
                        return types.SimpleNamespace(fileno=endpoint.fileno,
                            close=lambda:substitutes.append(target))
                    if target=='listener':
                        originals.append(owner._listener.socket)
                        owner._listener.inventory=None
                        owner._listener.socket=substitute(originals[-1])
                    elif target=='sockets':
                        originals.extend((owner._listener.socket,owner._sockets.stop_selector))
                        owner._sockets.inventory=None
                        owner._sockets.listener=types.SimpleNamespace(close=lambda:substitutes.append(target))
                        owner._sockets.stop_selector=substitute(originals[-1])
                    else:
                        stream=owner._transport.open(2,4050,owner._config.binding)
                        originals.extend((stream.socket,stream.connector))
                        if target=='transport':
                            owner._transport.inventory=None
                            owner._transport.streams=[types.SimpleNamespace(close=lambda:substitutes.append(target))]
                        else:
                            stream.inventory=None
                            if target=='stream':stream.socket=substitute(originals[0])
                            else:stream.connector=substitute(originals[1])
                    with self.assertRaises(proxy.ProxyError):owner.observe_current(h.nominal_binding)
                h=CompositionHarness(self,sink=sink).run();self.ready(h)
                self.assertEqual(substitutes,[])
                # Each original double is closed (fd -1): a socket's fileno() then returns -1, and a selector's raises
                # ValueError, as the real one's does (Task 22e, S2-R101).
                self.assertTrue(all(e.closes==1 and e.fd==-1 for e in originals))
                self.assertEqual(h.frames[-1]['payload']['cleanupStatus'],'PROVEN')

    def test_v1_r1_proven_cleanup_requires_retired_original_obligations(self):
        h=CompositionHarness(self)
        def sink(h,owner):
            endpoint=owner._listener.socket
            # A broken effect boundary returns normally without closing. A
            # mutable inventory pointer must not suppress independent proof.
            endpoint.close=lambda:None
            owner._listener.inventory=None
        h.on_ready=sink;h.run();self.ready(h)
        self.assertEqual(h.frames[-1]['payload']['cleanupStatus'],'UNCERTAIN')
        self.assertEqual(h.frames[-1]['payload']['code'],'CLEANUP_UNCERTAIN')
        self.assertIn(h.endpoints[0].fd,h.live)

    def delayed_client(self):
        h=CompositionHarness(self).run();h.clock.wall,h.clock.mono=100,10
        delay={'wall':0,'mono':0}; callbacks=[]
        def provenance(child,pipe):
            callbacks.append((child,pipe))
            h.clock.wall+=delay['wall'];h.clock.mono+=delay['mono']
            return child is h.child and pipe is h.pipe
        policy=proxy.qualify_composition_proxy(h.nominal_binding,
            child=h.child,pipe=h.pipe,child_id='2'*32,pipe_id='3'*32,
            channel_key=h.key,admission_policy=h.policy.admission_policy,
            cleanup_budget=h.budget,provenance_validator=provenance)
        return h,proxy.ProxyCompositionClient(policy,h.clock),delay,callbacks

    def test_v1_r2_final_client_guard_follows_provenance(self):
        for stage in ('READY','REQUEST','CURRENT'):
            for change in ('wall','mono'):
                with self.subTest(stage=stage,change=change):
                    h,client,delay,_=self.delayed_client()
                    if stage!='READY':client.accept_frame(h.frame(h.frames[0]))
                    if stage=='CURRENT':client.current('4'*32,1)
                    delay[change]=90 if change=='wall' else 101
                    # Request publication has no previous round-trip deadline;
                    # monotonic progress is legal, and its send time must be fresh.
                    if stage=='REQUEST' and change=='mono':
                        client.current('4'*32,1)
                        self.assertEqual(client._pending[3],111)
                    else:
                        with self.assertRaises(proxy.ProxyError):
                            if stage=='REQUEST':client.current('4'*32,1)
                            else:client.accept_frame(h.frame(h.frames[0 if stage=='READY' else 1]))
                        deadline=h.budget.deadline
                        delay['wall']=delay['mono']=0
                        with self.assertRaises(proxy.ProxyError):client.current('5'*32,1)
                        self.assertEqual(h.budget.deadline,deadline)

    def test_v1_r3_eof_clamps_even_after_expiry_clock_failure_or_terminal(self):
        for failure in ('expired','backward','throwing','terminal'):
            with self.subTest(failure=failure):
                h,client,_,callbacks=self.delayed_client()
                client.accept_frame(h.frame(h.frames[0]));client.current('4'*32,1)
                h.budget.deadline=60010
                if failure=='expired':h.clock.wall=190
                elif failure=='backward':h.clock.mono=9
                elif failure=='throwing':h.clock.sample=lambda:(_ for _ in ()).throw(OSError('inert clock'))
                else:
                    with self.assertRaises(proxy.ProxyError):client.accept_frame(b'bad')
                count=len(callbacks)
                with self.assertRaises(proxy.ProxyError):client.accept_frame(b'')
                self.assertEqual(h.budget.deadline,0)
                self.assertEqual(h.budget.remaining(),0)
                self.assertEqual(len(callbacks),count)
                with self.assertRaises(proxy.ProxyError):client.accept_frame(b'')
                self.assertEqual(h.budget.deadline,0)

    def test_v1_r4_accepted_flags_finalize_only_owned_nonblocking_transition(self):
        for mutation in ('none','inode','flags','substitute','later-flags','refinalize'):
            with self.subTest(mutation=mutation):
                registered=[]
                def sink(h,owner):
                    endpoint=h.Endpoint();h.live[endpoint.fd][2]=524288
                    def setblocking(value):
                        row=owner._context._inventory.rows[endpoint.fd]
                        self.assertEqual(row['flags'],524288)
                        registered.append((row['device'],row['inode']))
                        self.assertIs(value,False)
                        h.live[endpoint.fd][2]|=2048
                        if mutation=='inode':h.live[endpoint.fd][1]+=1
                        if mutation=='flags':h.live[endpoint.fd][2]|=1024
                        if mutation=='substitute':
                            stream=owner._context._inventory.endpoints[id(endpoint)][1]
                            stream.socket=types.SimpleNamespace(fileno=endpoint.fileno,
                                close=lambda:self.fail('substitute must not be closed'))
                    endpoint.setblocking=setblocking;endpoint.data=[REQUEST];h.clients.append(endpoint)
                    if mutation in ('later-flags','refinalize'):
                        def command():
                            if mutation=='later-flags':h.live[endpoint.fd][2]|=1024
                            else:owner._context._inventory.finalize_nonblocking(endpoint)
                            return h.command('PROXY_CURRENT')
                        h.pending_commands=[command]
                h=CompositionHarness(self,sink=sink).run();self.ready(h)
                self.assertEqual(len(registered),1)
                currents=[f for f in h.frames if f['kind']=='PROXY_CURRENT']
                if mutation=='none':
                    self.assertEqual(len(currents),1)
                    row=next(r for r in currents[0]['payload']['observation']['currentFDs'] if r['kind']=='PROXY_ACCEPTED_STREAM')
                    # C5 report rows carry kernel facts only: the original acquisition identity, never relearned.
                    self.assertEqual(((row['device'],row['inode']),row['flags'],row['tfds']),(registered[0],524288|2048,[]))
                else:self.assertEqual(currents,[])
                self.assertTrue(all(e.closes==1 for e in h.endpoints))


    def test_v1_composition_entry_pins_every_frame_field(self):
        self.ready(CompositionHarness(self).run())
        for field, value in FRAME_FIELD_DENIALS:
            with self.subTest(field=field):
                def mutate(initial, field=field, value=value):
                    initial['proxyBootstrap'][field] = copy.deepcopy(value)
                h = CompositionHarness(self, mutate=mutate).run()
                # Denied before any context, descriptor, listener, owner or frame exists.
                self.assertEqual((h.exit, h.owners, h.events, h.frames), (1, [], [], []))
                self.assertEqual(h.endpoints, [])

    def test_v1_per_tunnel_close_never_starts_shared_budget(self):
        import bootstrap_composition_test as fixture
        state = dict(iteration=0, stop=False, owner=None, seen=[])
        clients = dict(eof=[b''], reset=[REQUEST, ConnectionResetError(errno.ECONNRESET, 'inert reset')],
                       idle=[REQUEST])
        def sink(h, owner):
            state['owner'] = owner
            h.clients.extend(clients.values())
            selector = owner._sockets.stop_selector; original = selector.select
            selector.select = lambda timeout: [row for row in original(timeout)
                                               if state['stop'] or row[0].fd != 3]
        h = CompositionHarness(self, commands=[b'STOP'], sink=sink)
        h.budget = fixture.t.CleanupBudget(h.clock)
        def tick():
            state['iteration'] += 1
            rows = state['owner']._context._inventory.rows.values()
            state['seen'].append((state['iteration'], h.budget.started, h.budget.deadline,
                                  sum(r['kind'] in ('PROXY_ACCEPTED_STREAM', 'PROXY_VSOCK_STREAM') for r in rows)))
            if state['iteration'] == 30: state['stop'] = True
        h.on_sleep = tick
        h.run(); self.ready(h)
        # All three tunnels (EOF before header, client ECONNRESET, idle) closed on their own,
        # with proven ledger retirement, and the shared cleanup end was never started.
        self.assertEqual(len(state['seen']), 30, 'the run must survive all three per-tunnel closes')
        self.assertEqual(state['seen'][-1], (30, False, None, 0))
        self.assertTrue(all(started is False and deadline is None for _, started, deadline, _ in state['seen']))
        self.assertEqual(max(n for *_, n in state['seen']), 2)
        self.assertEqual(sum(e.family == 40 for e in h.endpoints), 2)
        self.assertEqual((h.exit, h.frames[-1]['payload']['code'], h.frames[-1]['payload']['cleanupStatus']),
                         (0, 'COMPLETE', 'PROVEN'))
        self.assertIs(h.budget.started, True, 'the terminal STOP starts it, once')
        self.assertTrue(all(e.closes == 1 for e in h.endpoints))


# --- Task 22d (S2-R99): the native bindings take the real stdlib's constant types; each start refusal has its code -----
def _inert(*_):
    raise AssertionError('qualification calls no effect')


def socket_double(**values):
    """A stdlib socket module double for qualify_native_bindings: its two callables, then VALUES."""
    return types.SimpleNamespace(socket=_inert, CMSG_SPACE=_inert, **values)


def qualified(socket_module, selectors_module=None):
    """qualify_native_bindings over inert os, time and runner (and selectors, unless given), as the pinned Linux AArch64
    worker: the NativeBindings, or the refusal's code."""
    os_module = types.SimpleNamespace(read=_inert, write=_inert, close=_inert)
    time_module = types.SimpleNamespace(time=_inert, monotonic=_inert, sleep=_inert)
    if selectors_module is None:
        selectors_module = types.SimpleNamespace(DefaultSelector=_inert, EVENT_READ=1, EVENT_WRITE=2)
    try:
        return proxy.qualify_native_bindings(os_module, socket_module, selectors_module, time_module,
                                             platform_name='linux', machine='aarch64', runner=_inert)
    except proxy.ProxyError as error:
        return str(error)


# A member of each family class in the replica, for the wrong-family cases.
FAMILY_MEMBER = {'AddressFamily': 'AF_INET', 'SocketKind': 'SOCK_STREAM', 'MsgFlag': 'MSG_CTRUNC'}


class NativeBindingTypesTests(unittest.TestCase):
    """Task 22d (S2-R99, part A): qualify_native_bindings admits each of the nine socket constants only as exactly int,
    or as exactly its family's class, read from the same socket module and itself an IntEnum or IntFlag subclass
    (AF_* AddressFamily, SOCK_* SocketKind, MSG_CTRUNC MsgFlag; SOL_SOCKET, SO_ERROR and SHUT_WR exactly int only), and
    EVENT_READ and EVENT_WRITE only as exactly int. Boot 4: the real module's AF_INET is an AddressFamily member."""

    def assertAccepted(self, module, selectors_module=None, note=''):
        result = qualified(module, selectors_module)
        if type(result) is not proxy.NativeBindings:
            self.fail('refused with %s: %s' % (result, note))
        self.assertIs(result.socket, module)

    def test_the_replica_has_the_stdlib_types(self):
        for name, family in NATIVE_SOCKET_FAMILY.items():
            with self.subTest(constant=name):
                self.assertIs(type(SOCKET_CONSTANTS[name]), int if family is None else SOCKET_CONSTANTS[family])
                self.assertEqual(SOCKET_CONSTANTS[name], NATIVE_SOCKET_INTEGERS[name])
        bases = {'AddressFamily': enum.IntEnum, 'SocketKind': enum.IntEnum, 'MsgFlag': enum.IntFlag}
        for family, base in bases.items():
            with self.subTest(family=family):
                self.assertTrue(issubclass(SOCKET_CONSTANTS[family], base))
                # The host's own socket module (CPython 3.12.2, the shipped socket.py) builds the same class kinds.
                self.assertTrue(issubclass(getattr(socket, family), base))
        self.assertEqual((type(selectors.EVENT_READ), type(selectors.EVENT_WRITE)), (int, int))

    def test_accepts_enum_typed_and_plain_int_constants(self):
        """RED at a3e7081: the enum-typed module, which has the real stdlib's types, was refused."""
        for case, values in [('enum-typed, as socket.py builds them', SOCKET_CONSTANTS),
                             ('plain ints, no family classes', NATIVE_SOCKET_INTEGERS),
                             ('plain ints beside the family classes', {**SOCKET_CONSTANTS, **NATIVE_SOCKET_INTEGERS})]:
            with self.subTest(case=case):
                self.assertAccepted(socket_double(**values), note=case)
        for name, family in NATIVE_SOCKET_FAMILY.items():
            if family is not None:
                with self.subTest(only_enum=name):
                    values = {**SOCKET_CONSTANTS, **NATIVE_SOCKET_INTEGERS, name: SOCKET_CONSTANTS[name]}
                    self.assertAccepted(socket_double(**values), note=name)

    def test_accepts_the_hosts_real_socket_constants(self):
        """The per-constant check over the host's real socket module (CPython 3.12.2; its socket.py is byte-identical to
        the shipped one) for the six constants darwin has, with the real family classes; AF_VSOCK, SOCK_NONBLOCK and
        SOCK_CLOEXEC are Linux-only and stay replica ints here. The real selectors module gives EVENT_READ and
        EVENT_WRITE. RED at a3e7081, which refused the real AF_INET, SOCK_STREAM and MSG_CTRUNC."""
        darwin = ('AF_INET', 'SOCK_STREAM', 'MSG_CTRUNC', 'SOL_SOCKET', 'SO_ERROR', 'SHUT_WR')
        classes = {family: getattr(socket, family) for family in SOCKET_FAMILIES}
        real = {name: getattr(socket, name) for name in darwin}
        for name in darwin:
            with self.subTest(constant=name):
                family = NATIVE_SOCKET_FAMILY[name]
                self.assertIs(type(real[name]), int if family is None else classes[family])
                self.assertAccepted(socket_double(**{**NATIVE_SOCKET_INTEGERS, **classes, name: real[name]}),
                                    selectors, note='the real ' + name)
        self.assertAccepted(socket_double(**{**NATIVE_SOCKET_INTEGERS, **classes, **real}), selectors, note='all six')

    def refusals(self, name):
        """(case, values) pairs for NAME: the replica module with NAME, and for some cases a family class, replaced."""
        value, family = NATIVE_SOCKET_INTEGERS[name], NATIVE_SOCKET_FAMILY[name]
        own = family or 'AddressFamily'  # the class name a case may replace: NAME's family, or any for an int-only name
        base = enum.IntFlag if own == 'MsgFlag' else enum.IntEnum
        class Int(int): pass
        class Base(base): pass  # an IntEnum/IntFlag subclass with no members, so it can be subclassed
        derived = Base(own, {name: value})
        lookalike = type(own, (int,), {})
        int_valued = enum.Enum(own, {name: value}, type=int)  # an int Enum, neither IntEnum nor IntFlag
        cases = [('absent', None), ('None', {name: None}), ('bool True', {name: True}), ('bool False', {name: False}),
                 ('int subclass', {name: Int(value)}), ('float', {name: float(value)}),
                 ('non-enum lookalike class', {own: lookalike, name: lookalike(value)}),
                 ('int Enum, not IntEnum or IntFlag', {own: int_valued, name: int_valued[name]}),
                 ('member of a subclass of the family class', {own: Base, name: derived[name]}),
                 ('family class absent', {own: None, name: SOCKET_CONSTANTS[FAMILY_MEMBER[own]]}),
                 ('family attribute not a class', {own: SOCKET_CONSTANTS[FAMILY_MEMBER[own]],
                                                   name: SOCKET_CONSTANTS[FAMILY_MEMBER[own]]})]
        for other in SOCKET_FAMILIES:
            if other == family:
                continue
            cases.append(('member of another family: ' + other, {name: SOCKET_CONSTANTS[FAMILY_MEMBER[other]]}))
            wrong = (enum.IntFlag if other == 'MsgFlag' else enum.IntEnum)(other, {name: value})
            cases.append(('the right name in the wrong family: ' + other, {other: wrong, name: wrong[name]}))
        return cases

    def test_refuses_every_other_constant_type(self):
        for name in NATIVE_SOCKET_FAMILY:
            for case, change in self.refusals(name):
                with self.subTest(constant=name, case=case):
                    values = dict(SOCKET_CONSTANTS)
                    if change is None:
                        del values[name]
                    else:
                        values.update(change)
                    self.assertEqual(qualified(socket_double(**values)), 'NATIVE_DENIED')

    def test_selector_events_stay_exactly_int(self):
        class Int(int): pass
        flags = enum.IntFlag('EventFlag', {'EVENT_READ': 1, 'EVENT_WRITE': 2})
        self.assertAccepted(socket_double(**SOCKET_CONSTANTS), selectors, note='the real selectors module')
        for name, value in (('EVENT_READ', 1), ('EVENT_WRITE', 2)):
            for case, changed in (('absent', None), ('None', None), ('bool', True), ('int subclass', Int(value)),
                                  ('IntFlag member', flags[name])):
                with self.subTest(event=name, case=case):
                    events = dict(EVENT_READ=1, EVENT_WRITE=2)
                    if case == 'absent':
                        del events[name]
                    else:
                        events[name] = changed
                    module = types.SimpleNamespace(DefaultSelector=_inert, **events)
                    self.assertEqual(qualified(socket_double(**SOCKET_CONSTANTS), module), 'NATIVE_DENIED')


def stepped(code, step):
    """A ProxyError CODE carrying STEP as the audit's refusal does."""
    error = proxy.ProxyError(code)
    error.step = step
    return error


class ProxyStartExitCodeTests(unittest.TestCase):
    """Task 22d (S2-R99, part B): each PROXY refusal before WAITING exits with its own code, having written nothing to
    FD4 and read nothing from FD3. The codes carry no data. Only MEASURE reads them (the helper's exit pipe exists only
    under a measuring port); GATE's verdict for a role that ends before WAITING is unchanged."""

    def test_the_codes_are_distinct_and_clear_of_every_other_meaning(self):
        codes = list(START_EXIT.values())
        self.assertEqual(len(set(codes)), len(codes))
        # Never 0 or 1 (the codes after WAITING; 1 is also CPython's own), 2 or 120 (CPython's usage and flush
        # failures), 25 (the helper's) or 78 (the probe family's).
        self.assertEqual(set(codes) & {0, 1, 2, 25, 78, 120}, set())
        self.assertTrue(all(type(code) is int and 2 < code < 126 for code in codes))

    def test_main_maps_the_bindings_refusal_and_every_other_bindings_failure(self):
        def started():
            # main returns a code for every failure of the selection; an escaping exception would be CPython's 1.
            try:
                return proxy.main(('--inherited',))
            except Exception as error:
                return 'raised ' + type(error).__name__
        self.assertEqual((proxy.main(()), proxy.main(('--inherited', 'x'))), (START_EXIT['argv'],) * 2)
        for raised, code in [(proxy.ProxyError('NATIVE_DENIED'), 'bindings_refused'),
                             (proxy.ProxyError('INVALID_CONFIG'), 'bindings_raised'),
                             (ImportError('platform'), 'bindings_raised'), (RuntimeError('raised'), 'bindings_raised'),
                             (TypeError('raised'), 'bindings_raised')]:
            with self.subTest(raised=repr(raised)), patch.object(proxy, '_system_bindings', side_effect=raised):
                self.assertEqual(started(), START_EXIT[code])
        # main passes the native entry's own codes through: a refused audit step, with nothing written.
        h = NativeChild(self, proc=broken('Seccomp 0'))
        bindings = proxy.qualify_native_bindings(h.os, h.socket, h.selector_module, h.time,
                                                 platform_name='linux', machine='aarch64')
        with patch.object(proxy, '_system_bindings', return_value=bindings):
            self.assertEqual(proxy.main(('--inherited',)), START_EXIT['STATUS'])
        self.assertEqual(bytes(h.output), b''); self.assertNotIn(('read', 3), h.log)

    @unittest.skipIf((sys.platform, __import__('platform').machine()) == ('linux', 'aarch64'),
                     'only off the pinned worker platform is the real path refused before any effect')
    def test_main_on_the_host_refuses_its_real_bindings_with_69(self):
        # The real modules, on a platform the check refuses first (NATIVE_DENIED): no socket, file or descriptor use.
        self.assertEqual(proxy.main(('--inherited',)), START_EXIT['bindings_refused'])

    def test_each_audit_step_exits_with_its_own_code(self):
        cases = [('status unreadable', lambda h: h.unreadable.add('/proc/self/status'), 'STATUS'),
                 ('Seccomp 0', broken('Seccomp 0'), 'STATUS'),
                 ('fdinfo 4 unreadable', lambda h: h.unreadable.add('/proc/self/fdinfo/4'), 'CHANNEL'),
                 ('fd4 read-only', broken('fd4 read-only'), 'CHANNEL'),
                 ('fd3 link not a pipe', lambda h: h.links.__setitem__(3, '/dev/null'), 'LINKS'),
                 ('fd3 is fd4', broken('fd3 is fd4'), 'LINKS'),
                 ('program unreadable', broken('program unreadable'), 'PROGRAM'),
                 ('fd listing unreadable', lambda h: h.unreadable.add('/proc/self/fd'), 'LISTING'),
                 ('extra fd 5', broken('extra fd 5'), 'LISTING')]
        for name, proc, step in cases:
            with self.subTest(case=name):
                h = NativeChild(self, proc=proc).run()
                self.assertEqual((h.exit, bytes(h.output)), (START_EXIT[step], b''))
                self.assertNotIn(('read', 3), h.log)
                with self.assertRaisesRegex(proxy.ProxyError, '^PROVENANCE_DENIED$') as refused:
                    proxy.audit_inherited_provenance(NativeChild(self, proc=proc).os)
                self.assertEqual(getattr(refused.exception, 'step', None), step)

    def test_an_audit_failure_not_attributed_to_a_step_exits_85(self):
        for raised in (RuntimeError('raised'), proxy.ProxyError('PROVENANCE_DENIED'),
                       stepped('PROVENANCE_DENIED', 'OTHER'), stepped('PROVENANCE_DENIED', ['STATUS']),
                       stepped('PROVENANCE_DENIED', None), stepped('NATIVE_DENIED', 'STATUS')):
            with self.subTest(raised=repr(raised)):
                h = NativeChild(self)
                with patch.object(proxy, 'audit_inherited_provenance', side_effect=raised):
                    h.run()
                self.assertEqual((h.exit, bytes(h.output)), (START_EXIT['audit_raised'], b''))
                self.assertNotIn(('read', 3), h.log)
        # The real audit, failing after its last step, where no step is named: its record's registration raises.
        h = NativeChild(self)
        with patch.object(proxy, '_PROVENANCES', types.SimpleNamespace(add=lambda record: 1 / 0)):
            h.run()
        self.assertEqual((h.exit, bytes(h.output)), (START_EXIT['audit_raised'], b''))
        self.assertNotIn(('read', 3), h.log)

    def test_unsealed_bindings_exit_86_from_the_native_entry_and_87_from_the_injected_one(self):
        h = NativeChild(self)
        forged = proxy.NativeBindings(h.os, h.socket, h.selector_module, h.time, proxy.serve_proxy, object())
        for name, bindings in (('object', object()), ('None', None), ('forged seal', forged)):
            with self.subTest(bindings=name):
                self.assertEqual(proxy.inherited_main(('--inherited',), bindings), START_EXIT['entry_bindings'])
                self.assertEqual(proxy.admitted_inherited_main(('--inherited',), bindings, None),
                                 START_EXIT['admitted_bindings'])
        self.assertEqual((bytes(h.output), h.log), (b'', []))

    def test_a_failed_waiting_write_exits_88_from_either_entry(self):
        def raises(fd, data):
            raise OSError(errno.EPIPE, 'inert pipe')
        for entry in ('inherited_main', 'admitted_inherited_main'):
            for failure, write in (('raises', raises), ('writes nothing', lambda fd, data: 0)):
                with self.subTest(entry=entry, failure=failure):
                    h = NativeChild(self)
                    h.os.write = write
                    bindings = proxy.qualify_native_bindings(h.os, h.socket, h.selector_module, h.time,
                                                             platform_name='linux', machine='aarch64')
                    code = (proxy.inherited_main(('--inherited',), bindings) if entry == 'inherited_main'
                            else proxy.admitted_inherited_main(('--inherited',), bindings, None))
                    self.assertEqual(code, START_EXIT['waiting_write'])
                    self.assertNotIn(('read', 3), h.log)
                    # The tail still closes the two inherited pipe ends, as before.
                    self.assertEqual([e for e in h.log if e in (('close', 3), ('close', 4))], [('close', 3), ('close', 4)])


# --- Task 22e (S2-R101): a selector's close is proven by the selector's own closed contract -----------------------------
# Boot 5's PROXY child reported CLEANUP_UNCERTAIN on every stop: retire proved each close by fileno() == -1, a socket's
# closed contract, but its stop selector is selectors.DefaultSelector() (EpollSelector on the guest), whose closed
# fileno() raises ValueError. The two kinds registered from DefaultSelector() (_ensure_selector, attach_connector), an
# independent oracle of the code's set; the other three registered kinds are sockets.
SELECTOR_KINDS = ('PROXY_STOP_SELECTOR', 'PROXY_CONNECT_SELECTOR')
SOCKET_KINDS = ('PROXY_LISTENER', 'PROXY_ACCEPTED_STREAM', 'PROXY_VSOCK_STREAM')


def closed_contract(selector):
    """What retire may rely on, open and then closed: (the open fileno() is a non-negative int, the open get_map() is not
    None, the closed fileno()'s raised type or ('returned', value), the closed get_map())."""
    fd = selector.fileno()
    opened = (type(fd) is int and fd >= 0, selector.get_map() is not None)
    selector.close()
    try:
        value = selector.fileno()
    except Exception as error:
        closed = type(error)
    else:
        closed = ('returned', value)
    return opened + (closed, selector.get_map())


class RealDescriptorOS:
    """The inventory's os calls over this process's real descriptor table: fstat, dup, close and listdir are the real
    os's, and /proc/self/fd is opened as /dev/fd (this host's per-process descriptor directory; on Linux a link to
    /proc/self/fd), so the P43 listing reads the real kernel table. Only fdinfo is synthetic (darwin has no /proc): a
    fixed text, read through a handle that is never a real descriptor."""
    O_RDONLY, O_DIRECTORY, O_CLOEXEC = os.O_RDONLY, os.O_DIRECTORY, os.O_CLOEXEC
    FDINFO = b'pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1\n'
    dup, listdir = staticmethod(os.dup), staticmethod(os.listdir)

    @staticmethod
    def fstat(fd):
        """The real fstat (it raises on a closed number). darwin's dev_t is a signed 32-bit int and a socket's is
        NODEV (-1), so its unsigned value is given, as Linux gives a socket's sockfs device."""
        stat = os.fstat(fd)
        return types.SimpleNamespace(st_dev=stat.st_dev & 0xffffffff, st_ino=stat.st_ino)

    def __init__(self):
        self.files, self.handle = {}, 1 << 30

    def open(self, path, flags):
        if path == '/proc/self/fd':
            return os.open('/dev/fd', flags)
        if not path.startswith('/proc/self/fdinfo/'):
            raise AssertionError('unexpected open')
        self.handle += 1
        self.files[self.handle] = bytearray(self.FDINFO)
        return self.handle

    def read(self, fd, size):
        part = bytes(self.files[fd][:size]); del self.files[fd][:len(part)]
        return part

    def close(self, fd):
        if fd in self.files: del self.files[fd]
        else: os.close(fd)


class SelectorDoubleBindingTests(unittest.TestCase):
    """Task 22e (S2-R101): the CompositionHarness selector double is bound to the host's real selectors.DefaultSelector(),
    and retire runs on real objects over the real descriptor table."""

    def test_the_harness_double_closes_as_the_hosts_real_default_selector(self):
        # The host's DefaultSelector delegates fileno() to its C object (kqueue on darwin, epoll on Linux), as the
        # guest's EpollSelector does.
        self.assertIn(selectors.DefaultSelector.__name__, ('KqueueSelector', 'EpollSelector'))
        real = closed_contract(selectors.DefaultSelector())
        self.assertEqual(real, (True, True, ValueError, None))
        self.assertEqual(closed_contract(CompositionHarness(self).selector_module.DefaultSelector()), real)

    def retire_real(self, endpoint, kind):
        """ENDPOINT registered as KIND in an inventory over the real descriptor table, closed, then retired: None once
        retired (the ledger then holds nothing), else the refusal's exception type (the ledger still holds it)."""
        inventory = proxy._RuntimeDescriptors(RealDescriptorOS())
        inventory.acquire(endpoint, kind, types.SimpleNamespace(endpoint=endpoint), 'endpoint')
        fd = endpoint.fileno()
        endpoint.close()
        try:
            inventory.retire(endpoint)
        except Exception as error:
            self.assertEqual((inventory.endpoints[id(endpoint)][0] is endpoint, fd in inventory.rows), (True, True))
            return type(error)
        self.assertEqual((inventory.endpoints, inventory.rows, getattr(inventory, 'kinds', {})), ({}, {}, {}))
        return None

    def test_retire_proves_the_hosts_real_closed_default_selector(self):
        for kind in SELECTOR_KINDS:
            with self.subTest(kind=kind):
                refused = self.retire_real(selectors.DefaultSelector(), kind)
                self.assertIsNone(refused, 'a real closed selector was refused (%s)' % getattr(refused, '__name__', ''))

    def test_retire_keeps_the_socket_rule_on_real_objects_and_never_crosses_the_two(self):
        for kind in SOCKET_KINDS:
            with self.subTest(kind=kind, endpoint='a real closed socket'):
                ours, theirs = socket.socketpair(); theirs.close()
                self.assertIsNone(self.retire_real(ours, kind))
            with self.subTest(kind=kind, endpoint='a real closed selector registered as a socket'):
                # The socket rule is unchanged: the selector's raising fileno() escapes and nothing is retired.
                self.assertIs(self.retire_real(selectors.DefaultSelector(), kind), ValueError)
        for kind in SELECTOR_KINDS:
            with self.subTest(kind=kind, endpoint='a real closed socket registered as a selector'):
                ours, theirs = socket.socketpair(); theirs.close()
                self.assertIs(self.retire_real(ours, kind), proxy.ProxyError)


class RetireDescriptor:
    """One descriptor double on a CompositionHarness H, closed under a chosen contract. Open, fileno() is its number and
    get_map() a mapping. close() releases the number from H's /proc table unless KEEP. Closed, fileno() raises CLOSED
    (an exception class), returns it (an int), or returns its own number (None); get_map() raises MAP (an exception
    class; AttributeError is a missing get_map) or returns it."""

    def __init__(self, h, closed, closed_map=None, keep=False):
        self.h, self.fd, self.open = h, h.allocate(), True
        self.closed, self.closed_map, self.keep = closed, closed_map, keep

    def fileno(self):
        if self.open or self.closed is None: return self.fd
        if isinstance(self.closed, type): raise self.closed('closed descriptor double')
        return self.closed

    def get_map(self):
        if self.open: return types.MappingProxyType({})
        if isinstance(self.closed_map, type): raise self.closed_map('closed map double')
        return self.closed_map

    def close(self):
        self.open = False
        if not self.keep: self.h.live.pop(self.fd, None)


class SubValueError(ValueError):
    pass


# Each refusal of the ruling for a selector kind: (case, closed, closed map, number kept listed, closed at all).
SELECTOR_REFUSALS = (
    ('fileno returns -1 (a socket contract)', -1, None, False, True),
    ('fileno returns another int', 0, None, False, True),
    ('fileno still returns its number', None, None, False, True),
    ('never closed', ValueError, None, False, False),
    ('fileno raises OSError', OSError, None, False, True),
    ('fileno raises TypeError', TypeError, None, False, True),
    ('fileno raises RuntimeError', RuntimeError, None, False, True),
    ('fileno raises AttributeError', AttributeError, None, False, True),
    ('fileno raises a ValueError subclass (ProxyError)', proxy.ProxyError, None, False, True),
    ('fileno raises a ValueError subclass (UnicodeError)', UnicodeError, None, False, True),
    ('fileno raises a ValueError subclass (local)', SubValueError, None, False, True),
    ('ValueError with get_map an empty map', ValueError, {}, False, True),
    ('ValueError with get_map a map', ValueError, {3: 1}, False, True),
    ('ValueError with get_map False', ValueError, False, False, True),
    ('ValueError with get_map raising', ValueError, RuntimeError, False, True),
    ('ValueError with no get_map', ValueError, AttributeError, False, True),
    ('ValueError and get_map None, its number still listed', ValueError, None, True, True),
)


class SelectorRetireTests(unittest.TestCase):
    """Task 22e (S2-R101): _RuntimeDescriptors.retire proves an endpoint registered as a selector closed only when
    fileno() raises an exception whose type is exactly ValueError, get_map() is None and its number is absent from the
    /proc/self/fd listing; every other registered kind keeps the socket rule (fileno() == -1 and absent). The kind is the
    one the endpoint was registered as. Anything else is refused: the ledger keeps the endpoint, its kind and its row."""

    def registered(self, kind, closed, closed_map=None, keep=False):
        h = CompositionHarness(self)
        inventory = proxy._RuntimeDescriptors(h.os)
        endpoint = RetireDescriptor(h, closed, closed_map, keep)
        inventory.acquire(endpoint, kind, types.SimpleNamespace(endpoint=endpoint), 'endpoint')
        return inventory, endpoint

    def assert_retired(self, inventory, endpoint):
        fd = endpoint.fd
        try:
            inventory.retire(endpoint)
        except Exception as error:
            self.fail('refused with %s' % type(error).__name__)
        self.assertNotIn(id(endpoint), inventory.endpoints)
        self.assertNotIn(fd, inventory.rows)
        self.assertNotIn(id(endpoint), getattr(inventory, 'kinds', {}))

    def assert_refused(self, inventory, endpoint, kind, expected):
        fd, row = endpoint.fd, dict(inventory.rows.get(endpoint.fd, {}))
        with self.assertRaises(Exception, msg='accepted') as raised:
            inventory.retire(endpoint)
        self.assertIs(type(raised.exception), expected)
        if expected is proxy.ProxyError:
            self.assertEqual(str(raised.exception), 'CLEANUP_UNCERTAIN')
        self.assertIs(inventory.endpoints[id(endpoint)][0], endpoint)
        self.assertEqual(inventory.rows.get(fd), row or None)
        if hasattr(inventory, 'kinds'):   # the registered kind is kept too (the test below requires it)
            self.assertEqual(inventory.kinds.get(id(endpoint)), kind)

    def test_a_refused_retire_keeps_the_registered_kind_for_the_next_pass(self):
        """The cleanup's second pass retires again through the same rule: a selector refused while its number was still
        listed is proven once the number is gone."""
        for kind in SELECTOR_KINDS:
            with self.subTest(kind=kind):
                inventory, endpoint = self.registered(kind, ValueError, None, keep=True)
                endpoint.close()
                with self.assertRaises(Exception) as raised:
                    inventory.retire(endpoint)
                self.assertEqual((type(raised.exception), str(raised.exception)), (proxy.ProxyError, 'CLEANUP_UNCERTAIN'))
                self.assertEqual(getattr(inventory, 'kinds', {}).get(id(endpoint)), kind)
                del endpoint.h.live[endpoint.fd]
                self.assert_retired(inventory, endpoint)

    def test_the_selector_kinds_are_the_two_default_selector_sites(self):
        self.assertEqual(getattr(proxy, '_SELECTOR_KINDS', None), frozenset(SELECTOR_KINDS))
        # The bootstrap's bracket names the same two (confinement._SELECTOR_KINDS).
        self.assertEqual(sys.modules[proxy._CONFINEMENT_NAME]._SELECTOR_KINDS, frozenset(SELECTOR_KINDS))

    def test_a_selector_closed_by_its_own_contract_is_retired(self):
        for kind in SELECTOR_KINDS:
            with self.subTest(kind=kind):
                inventory, endpoint = self.registered(kind, ValueError, None)
                endpoint.close()
                self.assert_retired(inventory, endpoint)

    def test_every_other_selector_close_is_refused(self):
        for kind in SELECTOR_KINDS:
            for case, closed, closed_map, keep, close in SELECTOR_REFUSALS:
                with self.subTest(kind=kind, case=case):
                    inventory, endpoint = self.registered(kind, closed, closed_map, keep)
                    if close: endpoint.close()
                    self.assert_refused(inventory, endpoint, kind, proxy.ProxyError)

    def test_sockets_keep_the_socket_rule(self):
        for kind in SOCKET_KINDS:
            with self.subTest(kind=kind, case='fileno returns -1'):
                inventory, endpoint = self.registered(kind, -1)
                endpoint.close()
                self.assert_retired(inventory, endpoint)
            # A socket that closes as a selector does (ValueError, get_map None) is still refused: the selector rule is
            # the registered kind's, never the object's shape. Its exception escapes as before.
            for case, closed, closed_map, keep, expected in (
                    ('fileno raises ValueError, get_map None', ValueError, None, False, ValueError),
                    ('fileno raises OSError', OSError, None, False, OSError),
                    ('fileno still returns its number', None, None, False, proxy.ProxyError),
                    ('fileno returns -1, its number still listed', -1, None, True, proxy.ProxyError)):
                with self.subTest(kind=kind, case=case):
                    inventory, endpoint = self.registered(kind, closed, closed_map, keep)
                    endpoint.close()
                    self.assert_refused(inventory, endpoint, kind, expected)

    def test_the_kind_is_the_one_registered_even_without_a_row(self):
        """acquire retains the original before its fallible facts: a second stop selector is refused by the per-kind
        limit after it was retained, so it has no row. Its close is still proven by the kind it was registered as."""
        for kind in SELECTOR_KINDS:
            with self.subTest(kind=kind):
                h = CompositionHarness(self)
                inventory = proxy._RuntimeDescriptors(h.os)
                endpoints = [RetireDescriptor(h, ValueError) for _ in range(proxy._FD_LIMITS[kind] + 1)]
                for endpoint in endpoints[:-1]:
                    inventory.acquire(endpoint, kind, types.SimpleNamespace(endpoint=endpoint), 'endpoint')
                with self.assertRaisesRegex(proxy.ProxyError, '^CHANNEL_DENIED$'):
                    inventory.acquire(endpoints[-1], kind, types.SimpleNamespace(endpoint=endpoints[-1]), 'endpoint')
                self.assertNotIn(endpoints[-1].fd, inventory.rows)
                endpoints[-1].close()
                self.assert_retired(inventory, endpoints[-1])
                self.assertEqual(len(inventory.rows), len(endpoints) - 1)

    def test_a_listener_closing_as_a_selector_leaves_the_child_cleanup_uncertain(self):
        """End to end: a socket endpoint whose closed fileno() raises ValueError (get_map None) is never retired, so
        the child's TERMINAL is CLEANUP_UNCERTAIN / UNCERTAIN and it exits 1."""
        h = CompositionHarness(self)
        def fileno(endpoint):
            if endpoint.fd == -1: raise ValueError('closed')
            return endpoint.fd
        h.Endpoint.fileno = fileno
        h.Endpoint.get_map = lambda endpoint: None if endpoint.fd == -1 else {}
        h.run()
        payload = h.frames[-1]['payload']
        self.assertEqual((h.exit, payload['code'], payload['cleanupStatus']), (1, 'CLEANUP_UNCERTAIN', 'UNCERTAIN'))

    def test_the_stop_selector_and_the_connector_are_proven_on_a_clean_run(self):
        """The two DefaultSelector sites on the composition path: the stop selector at cleanup, and a tunnel's connector
        when its connect completes (NativeStream._connected) and when the stream closes. Every selector the run made is
        closed once and its number released; the run ends COMPLETE / PROVEN with exit 0."""
        def sink(h, owner):
            stream = owner._transport.open(2, 4050, owner._config.binding)
            self.assertEqual(stream.write(b'x'), 1)   # the connect completes: the connector is retired
            self.assertIsNone(stream.connector)
            second = owner._transport.open(2, 4050, owner._config.binding)
            self.assertIsNotNone(second.connector)    # still pending at the stop: retired by the stream's close
        h = CompositionHarness(self, sink=sink).run()
        payload = h.frames[-1]['payload']
        self.assertEqual((h.exit, payload['code'], payload['cleanupStatus']), (0, 'COMPLETE', 'PROVEN'))
        self.assertEqual(len(h.selectors), 3)
        self.assertTrue(all(s.closes == 1 and s.get_map() is None and s.fd == -1 for s in h.selectors))
        self.assertEqual(sorted(fd for fd in h.live if fd >= 5), [])

if __name__ == '__main__': unittest.main()
