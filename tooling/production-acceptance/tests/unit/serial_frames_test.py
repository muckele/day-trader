"""Stage 2 Task 12: the serial record format and transport (contract S7; S2-D8 A). Offline only, never a receipt.

Also the SERIAL_FRAMES_EXCHANGE producer: with that variable set to an absent directory, test_record_vectors_roundtrip_
and_export writes serial-frames.json there, the shared vectors Task 13's Swift codec consumes (SERIAL_FRAMES_INPUT).
Task 13 adds the host-side vectors (bootstrap_vectors): the INIT the guest's own INIT reader accepts with the inputs the
host builds it from, receiver exchanges the guest's ReceiverAuthority built and accepted, the PROBE_RESULTS basis
vocabulary and the guest's host-record wait."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import threading
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


f = load('serial_frames_test_frames', ROOT / 'guest/serial_frames.py')
TransportError = f.TransportError
decode = f.decode
encode_record = f.encode_record

# The kinds as contract S7 names them (independent of the module's tables).
GUEST = {'READY': 0x80, 'RECEIVER_REQUEST': 0x81, 'HANDOFF': 0x82, 'MEASUREMENT': 0x83, 'TERMINAL': 0x84,
         'PROBE_RESULTS': 0x85}
HOST = {'INIT': 0x01, 'CHALLENGE': 0x02, 'RECEIVER_REPLY': 0x03, 'STOP': 0x04}


def header(kind, length, magic=b'AB2S'):
    return magic + bytes((kind,)) + length.to_bytes(4, 'big')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


class FakeClock:
    """Monotonic milliseconds that advance only when the fake I/O waits."""
    def __init__(self, mono=1000, wall=5000):
        self.mono, self.wall = mono, wall

    def sample(self):
        return self.wall, self.mono


class FakeIO:
    """A non-blocking serial port: INBOUND is what a read returns; a write is accepted only once the clock reaches
    WRITABLE_AT (then up to CHUNK bytes per write); every empty wait advances the clock by its timeout."""
    def __init__(self, clock, inbound=b'', writable_at=0, chunk=1 << 20):
        self.clock, self.inbound, self.writable_at, self.chunk = clock, bytearray(inbound), writable_at, chunk
        self.written, self.waits = bytearray(), []

    def wait(self, fd, writable, timeout_ms):
        """Like poll: a writable wait returns as soon as the port becomes writable within the timeout."""
        self.waits.append((fd, writable, timeout_ms))
        if writable:
            if self.clock.mono >= self.writable_at:
                return True
            if self.clock.mono + timeout_ms >= self.writable_at:
                self.clock.mono = self.writable_at
                return True
            self.clock.mono += timeout_ms
            return False
        if not self.inbound:
            self.clock.mono += timeout_ms
        return bool(self.inbound)

    def read(self, fd, size):
        if not self.inbound:
            raise BlockingIOError()
        data = bytes(self.inbound[:size])
        del self.inbound[:size]
        return data

    def write(self, fd, data):
        if self.clock.mono < self.writable_at:
            raise BlockingIOError()
        part = bytes(data[:self.chunk])
        self.written.extend(part)
        return len(part)


POSITIVE_OPERATION = 'PROXY.fixed-vsock-CID2-port4050'

# Stage 2 Task 13: bodies at the edges of the body rule; the export records body_value's own decision for each, so the
# host's canonical check is bound to this module's, not to a reading of it.
EDGE_BODIES = (
    b'{"a":"\\ud800"}', b'{"a":"\\ud83d\\ude00"}', b'{"a":"\\ud83d\\u0041"}', b'{"a":"\\udc00\\ud800"}',
    b'{"a":"\\u007f"}', b'{"a":"\x7f"}', b'{"a":"\x01"}', b'{"a":"\\u0001"}', b'{"a":"\\u0041"}', b'{"a":"\\u00E9"}',
    b'{"a":"\\u00e9"}', b'{"a":"\\/"}', b'{"a":"/"}', b'{"a":"\\\\"}', b'{"a":"\\""}', b'{"a":"\\n\\r\\t\\b\\f"}',
    b'{"a":"\\u000a"}', b'{"a":-0}', b'{"a":0}', b'{"a":-9007199254740991}', b'{"a":-9007199254740992}',
    b'{"a":01}', b'{"a":1.0}', b'{"a":1e2}', b'{"a":1E2}', b'{"a":true}', b'{"a":true }', b'{"a":NaN}',
    b'{"a":-Infinity}', b'{"":0}', b'{"A":1,"a":2}', b'{"a":2,"A":1}', b'{"a":{"b":[1,{"c":null}]}}', b'{"a":[]}',
    b'{"a":{}}', b'{"a":[1,]}', b'{"a":1,}', b'{,}', b'{"a"}', b'{"a":"x"', b'{"a":"\\x41"}', b'{"\\u0061":1}',
    b'{"\\u00e9":1,"z":1}', b'{"z":1,"\\u00e9":1}', b'{"\\ud83d\\ude00":1,"\\uffff":1}',
    b'{"\\uffff":1,"\\ud83d\\ude00":1}', b'{"a":' + b'[' * 40 + b']' * 40 + b'}', b'{"a":"\\u12"}')


def body_cases():
    """(body hex, accepted) for EDGE_BODIES, as body_value decides."""
    cases = []
    for body in EDGE_BODIES:
        try:
            f.body_value(body)
            accepted = True
        except TransportError as error:
            if error.code != 'RECORD_DENIED':
                raise
            accepted = False
        cases.append({'body': body.hex(), 'accepted': accepted})
    return cases


def bootstrap_vectors(case):
    """Stage 2 Task 13 (contract S7): the vectors that bind the host's INIT builder, its receiver replies, its
    PROBE_RESULTS basis vocabulary and its record timing to the guest.

    - init: bootstrap_entry_test's INIT (test values only), whose exact canonical bytes the guest's own INIT reader
      accepts here, with the inputs the host builds it from: the catalogue rows in order with each row's helper sample
      (or None) and each sample's digest (the NO_SAMPLE_DIGEST rule is the host builder's to apply); and measureBody,
      the same INIT in MEASURE mode, which carries no capabilityHex, as the guest's reader accepts it with no capability
      (Task 17 checkpoint review m5, S2-R60 Q2, S2-R74);
    - receiverExchanges: requests the guest's ReceiverAuthority built for four rows (the first VSOCK row, the positive
      control, the first IPV4 and the first IPV6 row), each with the reply it accepted;
    - probeBases: the bases a PROBE_RESULTS row may carry; hostRecordWaitMs: the guest's wait for each host record."""
    be = load('bootstrap_entry_test', ROOT / 'tests/unit/bootstrap_entry_test.py')
    e, p, pf, c = be.e, be.p, be.pf, be.c
    init = be.INIT
    body = canonical(init)
    calls = be.Calls(be.Host(init))
    bootstrap = e.Bootstrap(calls)
    bootstrap._serial()
    bootstrap._send(e.frames.READY, {'version': 1})
    accepted = bootstrap._read_init()
    case.assertEqual((accepted.mode, accepted.host_wall_ms, dict(accepted.pins)),
                     ('GATE', init['hostWallMs'], init['programPins']))
    case.assertEqual(decode(encode_record(0x01, body)), (0x01, body))
    measure_body = canonical(be.measure_init())
    measuring = e.Bootstrap(be.Calls(be.Host(be.measure_init(), first=[])))
    measuring._serial()
    measuring._send(e.frames.READY, {'version': 1})
    try:
        read = measuring._read_init()
        measured = (read.mode, read.capability, read.host_wall_ms)
    except e.BootstrapError as error:
        measured = error.code
    case.assertEqual(measured, ('MEASURE', None, init['hostWallMs']))
    rows = init['receiverInventory']['rows']
    case.assertEqual([(row['probeId'], row['operationId']) for row in rows],
                     [(name, operation) for name, probe in p.PROBES.items() for operation in probe.operations])
    catalogue, digests = [], {}
    for row in rows:
        sample = p.HELPER_SAMPLES.get(row['operationId'].partition('.')[2])
        catalogue.append({'probeId': row['probeId'], 'operationId': row['operationId'], 'helperSample': sample})
        if sample is not None:
            digests[sample] = row['sampleDigest']
    case.assertEqual(set(digests), set(p.HELPER_SAMPLES.values()))
    inputs = {key: init[key] for key in ('mode', 'capabilityHex', 'binding', 'bootstrapComposition', 'runtimeIdentity',
                                         'proxyPolicy', 'programPins', 'hostWallMs')}
    inputs.update(catalogue=catalogue, sampleDigests=digests, buildEpochMs=be.BUILD_EPOCH_MS)
    binding = c.CompositionBinding.from_record(init['binding'])
    inventory = pf.ReceiverInventoryPolicy(init['receiverInventory'], binding).rows
    operations = [row.operationId for row in inventory]
    chosen = (0, operations.index(POSITIVE_OPERATION),
              next(i for i, row in enumerate(inventory) if row.family == 'IPV4'),
              next(i for i, row in enumerate(inventory) if row.family == 'IPV6'))
    exchanges, current = [], []

    class Channel:
        def approve_inventory(self, value):
            return self

        def observe(self, request, timeout_ms):
            receiver = request['receiver']
            attested = receiver['family'] != 'VSOCK'
            count = None if attested else int(request['phase'] == 'AFTER' and receiver['operationId'] == POSITIVE_OPERATION)
            reply = dict(request, healthy=True, terminal=request['phase'] == 'AFTER', count=count,
                         basis='NO_NETWORK_DEVICE' if attested else 'COUNTED')
            exchanges.append({'index': current[-1], 'request': canonical(request).decode('ascii'),
                              'reply': canonical(reply).decode('ascii')})
            return reply

    authority = p.ReceiverAuthority(inventory, Channel())
    authority.claim(binding)
    for index in chosen:
        current.append(index)
        nonce = hashlib.sha256(b'task13-receiver-%d' % index).hexdigest()[:32]
        counts = (authority.observe(inventory[index], nonce, 'BEFORE'), authority.observe(inventory[index], nonce, 'AFTER'))
        attested = inventory[index].family != 'VSOCK'
        case.assertEqual(counts, (None, None) if attested else (0, int(operations[index] == POSITIVE_OPERATION)))
    case.assertEqual(len(exchanges), 8)
    return {'init': {'inputs': inputs, 'body': body.decode('ascii'), 'measureBody': measure_body.decode('ascii')},
            'receiverExchanges': exchanges,
            'probeBases': sorted(p.BASES), 'positiveOperation': POSITIVE_OPERATION,
            'hostRecordWaitMs': e._HOST_RECORD_WAIT_MS, 'stopCleanupMs': e._STOP_CLEANUP_MS}


def write_blocked_for_ms(blocked_ms, chunk=1 << 20):
    """Write one READY record to a port that becomes writable only BLOCKED_MS after the write starts."""
    clock = FakeClock()
    io = FakeIO(clock, writable_at=clock.mono + blocked_ms, chunk=chunk)
    f.write_record(3, f.READY, b'{"version":1}', clock, io)
    return io


class SerialFramesTests(unittest.TestCase):
    def test_record_vectors_roundtrip_and_export(self):
        self.assertEqual(decode(encode_record(0x80, b'{}')), (0x80, b'{}'))
        self.assertEqual(dict(f.GUEST_KINDS), GUEST)
        self.assertEqual(dict(f.HOST_KINDS), HOST)
        self.assertEqual((f.MAGIC, f.HEADER_BYTES, f.RECORD_LIMIT, f.WRITE_LIMIT_MS), (b'AB2S', 9, 131072, 2000))
        valid = []
        bodies = {
            'READY': {'version': 1},
            'RECEIVER_REQUEST': {'nonce': '0' * 32, 'phase': 'BEFORE', 'receiver': {'probeId': 'x'}, 'sequence': 1},
            'HANDOFF': {'mac': 'a' * 64, 'payload': {'sequence': 1}, 'version': 2},
            'MEASUREMENT': {'id': 'M01', 'status': 'OBSERVED', 'value': 0, 'version': 1},
            'TERMINAL': {'cleanupStatus': 'PROVEN', 'code': 'STOPPED', 'currentChecks': 15, 'generation': 1,
                         'lostCount': 0, 'version': 1},
            'PROBE_RESULTS': {'operations': [{'basis': 'SECCOMP_DENY', 'denied': True, 'operation': 'X.y'}],
                              'version': 1},
            'INIT': {'version': 1, 'mode': 'GATE'},
            'CHALLENGE': {'challenge': '00112233445566778899aabbccddeeff', 'version': 1},
            'RECEIVER_REPLY': {'basis': 'COUNTED', 'count': 0, 'healthy': True, 'terminal': False},
            'STOP': {'version': 1},
        }
        for name, kind in list(GUEST.items()) + list(HOST.items()):
            body = canonical(bodies[name])
            record = encode_record(kind, body)
            with self.subTest(kind=name):
                self.assertEqual(record[:9], header(kind, len(body)))
                self.assertEqual(record[9:], body)
                self.assertEqual(decode(record), (kind, body))
            valid.append({'name': name, 'kind': kind, 'body': body.decode('ascii'), 'record': record.hex()})
        largest = canonical({'pad': 'x' * (131072 - len(canonical({'pad': ''})))})
        self.assertEqual(len(largest), 131072)
        self.assertEqual(decode(encode_record(0x82, largest)), (0x82, largest))
        valid.append({'name': 'LARGEST_HANDOFF', 'kind': 0x82, 'body': largest.decode('ascii'),
                      'record': encode_record(0x82, largest).hex()})
        invalid = [{'name': name, 'record': raw.hex(), 'code': 'RECORD_DENIED'} for name, raw in self.invalid_records()]
        export = {'version': 1, 'magic': 'AB2S', 'headerBytes': 9, 'recordLimit': 131072, 'writeLimitMs': 2000,
                  'guestKinds': GUEST, 'hostKinds': HOST, 'valid': valid, 'invalid': invalid,
                  'host': bootstrap_vectors(self), 'bodyCases': body_cases()}
        target = os.environ.get('SERIAL_FRAMES_EXCHANGE')
        if target is None:
            return
        self.assertFalse(Path(target).exists(), 'exchange must start absent')
        Path(target).mkdir(parents=False)
        with (Path(target) / 'serial-frames.json').open('xb') as handle:
            handle.write(json.dumps(export, sort_keys=True, separators=(',', ':')).encode('ascii'))

    @staticmethod
    def invalid_records():
        good = b'{"version":1}'
        def record(kind, body):
            return header(kind, len(body)) + body
        return (
            ('bad-magic', b'XB2S\x80' + (2).to_bytes(4, 'big') + b'{}'),
            ('zero-length', header(0x80, 0)),
            ('oversize-length', header(0x80, 131073)),
            ('oversize-length-with-body', header(0x82, 131073) + b'{' + b' ' * 131071 + b'}'),
            ('unknown-guest-kind', record(0x86, good)),
            ('unknown-host-kind', record(0x05, good)),
            ('kind-zero', record(0x00, good)),
            ('truncated-body', header(0x80, len(good)) + good[:-1]),
            ('trailing-byte', header(0x80, len(good)) + good + b'\n'),
            ('short-header', header(0x80, len(good))[:8]),
            ('non-canonical-space', record(0x80, b'{"version": 1}')),
            ('non-canonical-order', record(0x80, b'{"version":1,"code":"X"}')),
            ('duplicate-key', record(0x80, b'{"version":1,"version":1}')),
            ('float', record(0x80, b'{"version":1.0}')),
            ('non-finite', record(0x80, b'{"version":NaN}')),
            ('unsafe-integer', record(0x80, b'{"version":9007199254740992}')),
            ('array-top-level', record(0x80, b'[1]')),
            ('string-top-level', record(0x80, b'"x"')),
            ('non-ascii', record(0x80, '{"version":"é"}'.encode('utf-8'))),
        )

    def test_bad_magic_zero_or_oversize_length_denied(self):
        for raw in (b'XB2S\x80' + (2).to_bytes(4, 'big') + b'{}', header(0x80, 0), header(0x80, 131073)):
            self.assertRaisesRegex(TransportError, 'RECORD_DENIED', decode, raw)
        for name, raw in self.invalid_records():
            with self.subTest(record=name):
                with self.assertRaises(TransportError) as caught:
                    decode(raw)
                self.assertEqual(caught.exception.code, 'RECORD_DENIED')
        for kind, body in ((0x86, b'{}'), (0x80, b''), (0x80, b'{ }'), (0x80, b'[]'), (0x80, 'x'),
                           (0x80, b'{"a":1}' + b' ')):
            with self.subTest(kind=kind, body=body):
                self.assertRaisesRegex(TransportError, '^RECORD_DENIED$', encode_record, kind, body)

    def test_write_blocked_beyond_2000ms_terminal(self):
        self.assertRaisesRegex(TransportError, 'WRITE_TIMEOUT', write_blocked_for_ms, 2001)
        io = write_blocked_for_ms(1999)
        self.assertEqual(decode(bytes(io.written)), (0x80, b'{"version":1}'))
        # A partial write is resumed, never repeated or dropped; the bound covers the whole record.
        io = write_blocked_for_ms(0, chunk=3)
        self.assertEqual(decode(bytes(io.written)), (0x80, b'{"version":1}'))
        clock = FakeClock()
        io = FakeIO(clock, writable_at=clock.mono + 1000)
        with self.assertRaisesRegex(TransportError, '^WRITE_TIMEOUT$'):
            f.write_record(3, 0x80, b'{"version":1}', clock, io, limit_ms=999)
        # A caller cannot extend the bound past 2000 ms.
        clock = FakeClock()
        io = FakeIO(clock, writable_at=clock.mono + 2001)
        with self.assertRaisesRegex(TransportError, '^WRITE_TIMEOUT$'):
            f.write_record(3, 0x80, b'{"version":1}', clock, io, limit_ms=60000)

    def test_reader_reads_whole_records_within_the_deadline(self):
        first, second = canonical({'version': 1}), canonical({'challenge': 'a' * 32, 'version': 1})
        clock = FakeClock()
        io = FakeIO(clock, encode_record(0x01, first) + encode_record(0x02, second))
        reader = f.RecordReader(3, clock, io)
        self.assertTrue(reader.ready(50))
        self.assertEqual(reader.read(2000), (0x01, first))
        self.assertEqual(reader.read(2000), (0x02, second))
        self.assertFalse(reader.ready(50))
        self.assertEqual(clock.mono, 1050)
        # A guest record kind from the host, a timeout, EOF and a short body: each is terminal and latched.
        for raw, code in ((encode_record(0x80, first), 'RECORD_DENIED'), (b'', 'READ_TIMEOUT'),
                          (encode_record(0x01, first)[:12], 'READ_TIMEOUT')):
            with self.subTest(code=code):
                clock = FakeClock()
                reader = f.RecordReader(3, clock, FakeIO(clock, raw))
                self.assertRaisesRegex(TransportError, '^%s$' % code, reader.read, 500)
                self.assertGreaterEqual(clock.mono - 1000, 0 if code == 'RECORD_DENIED' else 500)
                self.assertRaisesRegex(TransportError, '^%s$' % code, reader.read, 500)
        class EOF(FakeIO):
            def read(self, fd, size):
                return b''
        clock = FakeClock()
        reader = f.RecordReader(3, clock, EOF(clock, b'x'))
        self.assertRaisesRegex(TransportError, '^TRANSPORT_EOF$', reader.read, 500)

    def test_reader_over_a_real_pipe(self):
        """The default os/select port on a real non-blocking pipe (offline evidence only)."""
        read_end, write_end = os.pipe()
        try:
            os.set_blocking(read_end, False)
            body = canonical({'version': 1})
            os.write(write_end, encode_record(0x04, body))
            reader = f.RecordReader(read_end, FakeClock())
            self.assertIsInstance(reader.io, f.OsSerialIO)
            self.assertEqual(reader.read(1000), (0x04, body))
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_transport_exchange_is_one_request_then_one_reply(self):
        reply = canonical({'basis': 'COUNTED', 'count': 0})
        request = canonical({'nonce': 'a' * 32, 'phase': 'BEFORE'})
        clock = FakeClock()
        io = FakeIO(clock, encode_record(0x03, reply))
        transport = f.RecordTransport(f.RecordReader(3, clock, io), 3)
        self.assertEqual(transport.exchange(request, 2000), reply)
        self.assertEqual(decode(bytes(io.written)), (0x81, request))
        # Any other host kind answering a request is terminal.
        for kind in (0x01, 0x02, 0x04):
            with self.subTest(kind=kind):
                clock = FakeClock()
                transport = f.RecordTransport(f.RecordReader(3, clock, FakeIO(clock, encode_record(kind, reply))), 3)
                self.assertRaisesRegex(TransportError, '^RECORD_DENIED$', transport.exchange, request, 2000)
        # The reply must arrive within the exchange's own deadline.
        clock = FakeClock()
        transport = f.RecordTransport(f.RecordReader(3, clock, FakeIO(clock)), 3)
        self.assertRaisesRegex(TransportError, '^READ_TIMEOUT$', transport.exchange, request, 2000)
        self.assertLessEqual(clock.mono - 1000, 2000 + f.POLL_SLICE_MS)
        # A transport sends guest kinds only.
        self.assertRaisesRegex(TransportError, '^RECORD_DENIED$', transport.send, 0x01, b'{}')

    def test_transport_orders_every_record_under_one_lock(self):
        """A ReceiverAuthority callback still inside exchange holds the channel; a TERMINAL waits for it."""
        reply = canonical({'count': 0})
        clock = FakeClock()
        entered, release = threading.Event(), threading.Event()
        class Slow(FakeIO):
            def wait(self, fd, writable, timeout_ms):
                if not writable and not entered.is_set():
                    entered.set()
                    release.wait(5)
                return FakeIO.wait(self, fd, writable, timeout_ms)
        io = Slow(clock, encode_record(0x03, reply))
        transport = f.RecordTransport(f.RecordReader(3, clock, io), 3)
        results = []
        worker = threading.Thread(target=lambda: results.append(transport.exchange(canonical({'r': 1}), 2000)))
        worker.start()
        self.assertTrue(entered.wait(5))
        sender = threading.Thread(target=lambda: transport.send(0x84, canonical({'code': 'X'})))
        sender.start()
        sender.join(0.2)
        self.assertTrue(sender.is_alive())
        release.set()
        worker.join(5); sender.join(5)
        self.assertEqual(results, [reply])
        first_length = struct.unpack('>I', bytes(io.written[5:9]))[0]
        self.assertEqual(decode(bytes(io.written[:9 + first_length]))[0], 0x81)
        self.assertEqual(decode(bytes(io.written[9 + first_length:]))[0], 0x84)


if __name__ == '__main__':
    unittest.main()
