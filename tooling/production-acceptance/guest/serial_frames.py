"""The host-guest serial records of the bootstrap transport (Stage 2 Task 12; contract S7; decision S2-D8 A).

The bootstrap owns /dev/hvc0 in Stage 2 (ruling Q9). Both sides exchange records over that one private serial pipe:

    record = b'AB2S' + kind (1 byte) + length (4 bytes, big-endian, 1..131072) + body

The body is canonical JSON whose top level is an object: ASCII, keys sorted, no insignificant whitespace, no
duplicate key, no float or non-finite constant, every integer within +/-(2**53 - 1). A record whose magic, kind,
length or body breaks any of these is RECORD_DENIED, and nothing of it is used.

    guest kinds: 0x80 READY, 0x81 RECEIVER_REQUEST, 0x82 HANDOFF, 0x83 MEASUREMENT, 0x84 TERMINAL,
                 0x85 PROBE_RESULTS (the one extra kind scan X15 allows; Task 12 sends it once, after the first HANDOFF)
    host kinds:  0x01 INIT, 0x02 CHALLENGE, 0x03 RECEIVER_REPLY, 0x04 STOP

A whole record is written within WRITE_LIMIT_MS (2000 ms) of the write's start, else WRITE_TIMEOUT. A read is bounded
by its caller's deadline, else READ_TIMEOUT. After any read failure the channel is desynchronized: every later read
fails with the same code, while writes (TERMINAL) stay possible.

RecordTransport is the bootstrap's one serial endpoint: one lock orders every write, read and exchange, so a
ReceiverAuthority callback that outlives its 2 s bound can never interleave with the bootstrap's own records.
exchange(request_body, deadline_ms) is Task 9's interface: one RECEIVER_REQUEST, then exactly one RECEIVER_REPLY.

No Linux value is spelled here. I/O goes through the SerialIO port the caller gives (wait, read, write on a
non-blocking descriptor); OsSerialIO is the os/select one, built only when asked for. Import is inert.
"""
import json
import struct
import threading
from types import MappingProxyType

MAGIC = b'AB2S'
HEADER = '>4sBI'
HEADER_BYTES = 9
RECORD_LIMIT = 131072
WRITE_LIMIT_MS = 2000
SAFE_INTEGER = 9007199254740991
# A ready poll returns within this slice, so a caller waiting on the channel can look at other state between slices.
POLL_SLICE_MS = 50
READ_CHUNK = 65536

GUEST_KINDS = MappingProxyType({'READY': 0x80, 'RECEIVER_REQUEST': 0x81, 'HANDOFF': 0x82, 'MEASUREMENT': 0x83,
                                'TERMINAL': 0x84, 'PROBE_RESULTS': 0x85})
HOST_KINDS = MappingProxyType({'INIT': 0x01, 'CHALLENGE': 0x02, 'RECEIVER_REPLY': 0x03, 'STOP': 0x04})
READY = GUEST_KINDS['READY']
RECEIVER_REQUEST = GUEST_KINDS['RECEIVER_REQUEST']
HANDOFF = GUEST_KINDS['HANDOFF']
MEASUREMENT = GUEST_KINDS['MEASUREMENT']
TERMINAL = GUEST_KINDS['TERMINAL']
PROBE_RESULTS = GUEST_KINDS['PROBE_RESULTS']
INIT = HOST_KINDS['INIT']
CHALLENGE = HOST_KINDS['CHALLENGE']
RECEIVER_REPLY = HOST_KINDS['RECEIVER_REPLY']
STOP = HOST_KINDS['STOP']
ALL_KINDS = frozenset(GUEST_KINDS.values()) | frozenset(HOST_KINDS.values())


class TransportError(Exception):
    """A finite transport code; it never carries record bytes."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _deny(code='RECORD_DENIED'):
    raise TransportError(code)


def canonical(value):
    """The canonical body bytes of VALUE."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def _integer(text):
    value = int(text, 10)
    if not -SAFE_INTEGER <= value <= SAFE_INTEGER:
        raise ValueError('integer')
    return value


def _forbidden(_text):
    raise ValueError('number')


def body_value(body):
    """The JSON object a record body holds; RECORD_DENIED unless BODY is exactly its canonical form."""
    if type(body) is not bytes or not 0 < len(body) <= RECORD_LIMIT:
        _deny()
    try:
        value = json.loads(body.decode('ascii'), object_pairs_hook=_pairs, parse_int=_integer,
                           parse_float=_forbidden, parse_constant=_forbidden)
    except (ValueError, UnicodeError, RecursionError):
        _deny()
    if type(value) is not dict or canonical(value) != body:
        _deny()
    return value


def encode_record(kind, body):
    """One record of a known KIND around a canonical BODY."""
    if type(kind) is not int or kind not in ALL_KINDS:
        _deny()
    body_value(body)
    return struct.pack(HEADER, MAGIC, kind, len(body)) + body


def _header(raw):
    magic, kind, length = struct.unpack(HEADER, raw)
    if magic != MAGIC or kind not in ALL_KINDS or not 0 < length <= RECORD_LIMIT:
        _deny()
    return kind, length


def decode(raw):
    """(kind, body) of exactly one record RAW; RECORD_DENIED for anything else."""
    if type(raw) is not bytes or len(raw) < HEADER_BYTES:
        _deny()
    kind, length = _header(raw[:HEADER_BYTES])
    if len(raw) != HEADER_BYTES + length:
        _deny()
    body = raw[HEADER_BYTES:]
    body_value(body)
    return kind, body


def _now(clock):
    sample = clock.sample()
    if (type(sample) is not tuple or len(sample) != 2 or type(sample[1]) is not int
            or not 0 <= sample[1] <= SAFE_INTEGER):
        _deny('CLOCK_DENIED')
    return sample[1]


def _bound(value):
    if type(value) is not int or not 0 < value <= SAFE_INTEGER:
        _deny('DEADLINE_DENIED')
    return value


class OsSerialIO:
    """The SerialIO port over os and select.poll, for a non-blocking descriptor. Built only when asked for."""
    def __init__(self):
        import os
        import select
        self._os, self._select = os, select

    def wait(self, fd, writable, timeout_ms):
        poller = self._select.poll()
        poller.register(fd, self._select.POLLOUT if writable else self._select.POLLIN)
        return bool(poller.poll(timeout_ms))

    def read(self, fd, size):
        return self._os.read(fd, size)

    def write(self, fd, data):
        return self._os.write(fd, data)


def write_record(fd, kind, body, clock, io, limit_ms=WRITE_LIMIT_MS):
    """Write one whole record within LIMIT_MS (never more than WRITE_LIMIT_MS) of this call, else WRITE_TIMEOUT."""
    data = memoryview(encode_record(kind, body))
    end = _now(clock) + min(_bound(limit_ms), WRITE_LIMIT_MS)
    sent = 0
    while sent < len(data):
        remaining = end - _now(clock)
        if remaining <= 0:
            _deny('WRITE_TIMEOUT')
        try:
            if not io.wait(fd, True, min(remaining, POLL_SLICE_MS)):
                continue
            count = io.write(fd, bytes(data[sent:]))
        except (BlockingIOError, InterruptedError):
            continue
        except OSError:
            _deny('TRANSPORT_FAILED')
        if type(count) is not int or not 0 < count <= len(data) - sent:
            _deny('TRANSPORT_FAILED')
        sent += count
    return sent


class RecordReader:
    """Reads one host record at a time from FD within a deadline; CLOCK.sample()[1] is monotonic milliseconds."""
    def __init__(self, fd, clock, io=None):
        self.fd, self.clock = fd, clock
        self.io = io if io is not None else OsSerialIO()
        self._buffer, self._failed = bytearray(), None

    def ready(self, timeout_ms):
        """True when a byte is buffered or readable within TIMEOUT_MS (one poll); never reads."""
        if self._failed is not None:
            _deny(self._failed)
        if self._buffer:
            return True
        try:
            return bool(self.io.wait(self.fd, False, max(0, min(timeout_ms, POLL_SLICE_MS))))
        except (InterruptedError, BlockingIOError):
            return False
        except OSError:
            self._failed = 'TRANSPORT_FAILED'
            _deny(self._failed)

    def read(self, deadline_ms, accept=frozenset(HOST_KINDS.values())):
        """(kind, body) of the next record, whose kind must be in ACCEPT, read within DEADLINE_MS of this call."""
        if self._failed is not None:
            _deny(self._failed)
        try:
            end = _now(self.clock) + _bound(deadline_ms)
            kind, length = _header(self._exact(HEADER_BYTES, end))
            if kind not in accept:
                _deny()
            body = self._exact(length, end)
            body_value(body)
            return kind, body
        except TransportError as error:
            self._failed = error.code
            raise

    def _exact(self, size, end):
        while len(self._buffer) < size:
            remaining = end - _now(self.clock)
            if remaining <= 0:
                _deny('READ_TIMEOUT')
            try:
                if not self.io.wait(self.fd, False, min(remaining, POLL_SLICE_MS)):
                    continue
                chunk = self.io.read(self.fd, min(READ_CHUNK, size - len(self._buffer)))
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                _deny('TRANSPORT_FAILED')
            if type(chunk) is not bytes:
                _deny('TRANSPORT_FAILED')
            if not chunk:
                _deny('TRANSPORT_EOF')
            self._buffer.extend(chunk)
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data


class RecordTransport:
    """The bootstrap's one serial endpoint over READER and WRITE_FD; one lock orders every record."""
    def __init__(self, reader, write_fd):
        if type(reader) is not RecordReader:
            _deny('TRANSPORT_DENIED')
        self.reader, self.write_fd = reader, write_fd
        self._lock = threading.Lock()

    def send(self, kind, body, limit_ms=WRITE_LIMIT_MS):
        if kind not in GUEST_KINDS.values():
            _deny()
        with self._lock:
            return write_record(self.write_fd, kind, body, self.reader.clock, self.reader.io, limit_ms)

    def ready(self, timeout_ms):
        with self._lock:
            return self.reader.ready(timeout_ms)

    def receive(self, deadline_ms, accept=frozenset(HOST_KINDS.values())):
        with self._lock:
            return self.reader.read(deadline_ms, accept)

    def exchange(self, request_body, deadline_ms):
        """One RECEIVER_REQUEST with REQUEST_BODY, then the RECEIVER_REPLY body, both within DEADLINE_MS."""
        deadline_ms = _bound(deadline_ms)
        with self._lock:
            end = _now(self.reader.clock) + deadline_ms
            write_record(self.write_fd, RECEIVER_REQUEST, request_body, self.reader.clock, self.reader.io,
                         min(deadline_ms, WRITE_LIMIT_MS))
            remaining = end - _now(self.reader.clock)
            if remaining <= 0:
                _deny('READ_TIMEOUT')
            return self.reader.read(remaining, frozenset((RECEIVER_REPLY,)))[1]
