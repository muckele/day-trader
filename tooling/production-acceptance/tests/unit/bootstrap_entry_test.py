"""Stage 2 Task 12: the trusted bootstrap entry (contract S6, S7, S12, S13). Offline only, never a receipt.

Every run here drives guest/bootstrap_entry.py over a recording bootstrap port (Calls) and a scripted host (Host)
that speaks the serial records. The GATE runs answer with a real offline BootstrapComposition, the one
bootstrap_composition_test's harness builds (inert kernel, offline event source), so every HANDOFF is a real capture,
every stop a real composition stop and every latched code the real event owner's. The native selection runs over the
real topology, confinement, probe and fixture modules with one stand-in: select_native_kernel returns a
NativeKernelPort made without its seal over recording bindings, which no offline path can otherwise build.
"""
import ast
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import runpy
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


e = load('bootstrap_entry_test_entry', ROOT / 'guest/bootstrap_entry.py')
frames = e.frames
t = e._load('_acceptance_bootstrap_topology', ROOT / 'guest/topology.py')
c, p = t._CONFINEMENT, t._PROBES
pf = e._load('_acceptance_bootstrap_probe_fixtures', ROOT / 'tests/guest/probe_fixtures.py')
ct = load('bootstrap_composition_test', ROOT / 'tests/unit/bootstrap_composition_test.py')
HT = ct.t  # the harness composition's own topology module instance (its TopologyError is a distinct class)
BootstrapError = e.BootstrapError
SCHEMA = json.loads((ROOT / 'appliance/manifest.schema.json').read_text())
COMPOSITION_FIELDS = SCHEMA['definitions']['policy']['fields']['bootstrapComposition']['fields']

# Test values only (public repository): the harness's synthetic capability and fixed synthetic identities.
CAPABILITY = b'7' * 32
CAPABILITY_HEX = CAPABILITY.hex()
BUILD_EPOCH_MS = 1764000000000
HOST_WALL_MS = BUILD_EPOCH_MS + 86400000
TIOCEXCL, TCSAFLUSH = 0x540C, 2  # independent of the module: include/uapi/asm-generic/ioctls.h:31, termbits.h:147
ATTRS = [0, 0, 0, 0, 13, 13, [b'\0'] * 32]
NO_SAMPLE = '0' * 64


def composition_record(index):
    """The manifest's bootstrapComposition record at INDEX of the schema's enums (0: v1, 1: v2); no digest literal."""
    return {key: rule['values'][index if len(rule['values']) > 1 else 0] for key, rule in COMPOSITION_FIELDS.items()}


V1_RECORD, V2_RECORD = composition_record(0), composition_record(1)


def receiver_inventory():
    """INIT's receiverInventory (Task 9 schema, contract S7): 94 rows in catalogue order, NETWORKLESS_V1 endpoints, one
    digest per helper sample and NO_SAMPLE_DIGEST elsewhere."""
    endpoints = {'IPV4': '198.18.0.1', 'IPV6': '2001:2::1', 'VSOCK': '2'}
    rows = []
    for name, case in p.PROBES.items():
        for operation in case.operations:
            family, transport, port = p.receiver_shape(operation)
            sample = p.HELPER_SAMPLES.get(operation.partition('.')[2])
            digest = NO_SAMPLE if sample is None else hashlib.sha256(sample.encode('ascii')).hexdigest()
            rows.append(dict(probeId=name, operationId=operation, family=family, transport=transport, port=port,
                             numericEndpoint=endpoints[family], sampleDigest=digest))
    return {'version': 1, 'profile': 'NETWORKLESS_V1', 'rows': rows}


PROGRAM_PINS = {path: hashlib.sha256(path.encode('ascii')).hexdigest() for path in sorted(c.PROGRAM_PATHS)}
WRONG_NODE_PIN = dict(PROGRAM_PINS, **{c.NODE: 'f' * 64})
INIT = {
    'version': 1, 'mode': 'GATE', 'profile': 'NETWORKLESS_V1', 'capabilityHex': CAPABILITY_HEX,
    'binding': {'version': 1, 'runId': '1' * 32, 'manifestDigest': 'b' * 64, 'configIdentity': 'a' * 64,
                'rolePolicyDigest': 'c' * 64, 'epoch': 7, 'expiresAtMs': HOST_WALL_MS + 1200000},
    'bootstrapComposition': V2_RECORD,
    'runtimeIdentity': {'libcPath': '/usr/lib/aarch64-linux-gnu/libc.so.6', 'libcSHA256': 'd' * 64,
                        'imageSHA256': 'e' * 64},
    # Task 12b (R-12b-5): exactly five keys; the proxy runtime identity is derived in the guest from programPins.
    'proxyPolicy': {'origins': {'FRONTEND': 'https://frontend.acceptance.invalid',
                                'BACKEND': 'https://backend.acceptance.invalid'},
                    'firstSequence': 1, 'aggregateBytes': 1024, 'idleTimeoutMs': 120000, 'runTimeoutMs': 1200000},
    'receiverInventory': receiver_inventory(),
    'programPins': PROGRAM_PINS,
    'hostWallMs': HOST_WALL_MS,
}
KIND_NAMES = {**{v: k for k, v in frames.GUEST_KINDS.items()}, **{v: k for k, v in frames.HOST_KINDS.items()}}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def init_with(**changes):
    value = json.loads(json.dumps(INIT))
    value.update(changes)
    return value


def measure_init(**changes):
    """A MEASURE INIT: INIT's keys without capabilityHex (S2-R60 Q2; Task 17 checkpoint review m5, S2-R74), with
    CHANGES."""
    value = {key: item for key, item in init_with(mode='MEASURE').items() if key != 'capabilityHex'}
    value.update(changes)
    return value


class Clock:
    def __init__(self):
        self.wall, self.mono = 0, 5000


class Host:
    """The scripted host: READY -> INIT and the first CHALLENGE; each HANDOFF -> the next CHALLENGE until CURRENTS
    currents, then STOP; RECEIVER_REQUEST -> RECEIVER_REPLY. ON_HANDOFF(n) may return 'silent' (send nothing) and
    ON_IDLE() runs whenever the guest waits on an empty channel."""
    def __init__(self, init=INIT, *, currents=15, on_handoff=None, on_idle=None, first=None):
        self.init, self.currents, self.on_handoff, self.on_idle, self.first = init, currents, on_handoff, on_idle, first
        self.records, self.handoffs, self.challenges, self.requests = [], [], [], []

    def challenge(self):
        value = '%032x' % (0xc0de0000 + len(self.challenges))
        self.challenges.append(value)
        return (frames.CHALLENGE, canonical({'challenge': value, 'version': 1}))

    def on_record(self, kind, body):
        self.records.append((kind, body))
        if kind == frames.READY:
            first = self.first if self.first is not None else [self.challenge()]
            return [(frames.INIT, canonical(self.init))] + first
        if kind == frames.HANDOFF:
            self.handoffs.append(json.loads(body))
            if self.on_handoff is not None and self.on_handoff(len(self.handoffs)) == 'silent':
                return []
            if len(self.handoffs) <= self.currents:
                return [self.challenge()]
            return [(frames.STOP, canonical({'version': 1}))]
        if kind == frames.RECEIVER_REQUEST:
            request = json.loads(body)
            self.requests.append(request)
            attested = request['receiver']['family'] != 'VSOCK'
            reply = dict(request, healthy=True, terminal=request['phase'] == 'AFTER',
                         count=None if attested else 0, basis='NO_NETWORK_DEVICE' if attested else 'COUNTED')
            return [(frames.RECEIVER_REPLY, canonical(reply))]
        return []

    def kinds(self):
        return [kind for kind, _ in self.records]

    def terminal(self):
        """The last TERMINAL body; with none, the TERMINAL shape with every field None (so a missing TERMINAL fails
        an assertion, never a lookup)."""
        bodies = [json.loads(body) for kind, body in self.records if kind == frames.TERMINAL]
        return bodies[-1] if bodies else dict.fromkeys(('version', 'code', 'generation', 'lostCount',
                                                         'cleanupStatus', 'currentChecks'))


class Calls:
    """The recording bootstrap port. LOG holds every effect call, ORDER the serial operations on FD3 by record
    ('TIOCEXCL', 'TCSAFLUSH', 'write:<KIND>', 'read:<KIND>'), WRITTEN every byte written to FD3."""
    def __init__(self, host, *, epoch=None, null=(0, 1, 2), fd4_open=False, null_fd=4, tiocexcl=True,
                 children=None, tasks=('1', '9'), drain=True):
        self.host, self.clock = host, Clock()
        host.calls = self
        self.log, self.order, self.written, self.written_at = [], [], bytearray(), []
        self.inbound, self.boundaries, self.consumed = bytearray(), [], 0
        self.epoch = canonical({'buildEpochMs': BUILD_EPOCH_MS, 'version': 1}) if epoch is None else epoch
        self.null, self.fd4_open, self.null_fd, self.tiocexcl = null, fd4_open, null_fd, tiocexcl
        self.children, self.tasks, self.pending, self.drain = children, tasks, bytearray(), drain

    def is_null(self, fd):
        self.log.append(('is_null', fd))
        return fd in self.null

    def fd_open(self, fd):
        self.log.append(('fd_open', fd))
        return self.fd4_open

    def open(self, path, flags):
        self.log.append(('open', path, flags))
        return self.null_fd

    def ioctl(self, fd, request):
        self.log.append(('ioctl', fd, request))
        self.order.append('TIOCEXCL' if request == TIOCEXCL else 'ioctl:%x' % request)
        if not self.tiocexcl:
            raise OSError(25, 'ENOTTY')

    def tcgetattr(self, fd):
        self.log.append(('tcgetattr', fd))
        return [list(value) if type(value) is list else value for value in ATTRS]

    def tcsetattr(self, fd, when, attributes):
        self.log.append(('tcsetattr', fd, when, attributes))
        self.order.append('TCSAFLUSH' if when == TCSAFLUSH else 'tcsetattr:%d' % when)

    def set_blocking(self, fd, blocking):
        self.log.append(('set_blocking', fd, blocking))

    def set_inheritable(self, fd, inheritable):
        self.log.append(('set_inheritable', fd, inheritable))

    # --- SerialIO on FD3 ---------------------------------------------------------------------------------------
    def _enqueue(self, records):
        for kind, body in records:
            raw = frames.encode_record(kind, body)
            self.inbound.extend(raw)
            self.boundaries.append((self.consumed + len(self.inbound), KIND_NAMES[kind]))

    def wait(self, fd, writable, timeout_ms):
        assert fd == 3, fd
        if writable:
            return True
        if not self.inbound and self.host.on_idle is not None:
            self._enqueue(self.host.on_idle() or ())
        if self.inbound:
            return True
        self.clock.mono += timeout_ms
        return False

    def read(self, fd, size):
        assert fd == 3, fd
        if not self.inbound:
            raise BlockingIOError()
        data = bytes(self.inbound[:size])
        del self.inbound[:size]
        self.consumed += len(data)
        # Each boundary is a host record's end offset in the whole inbound stream.
        while self.boundaries and self.boundaries[0][0] <= self.consumed:
            self.order.append('read:' + self.boundaries.pop(0)[1])
        return data

    def write(self, fd, data):
        assert fd == 3, fd
        self.written.extend(data)
        self.pending.extend(data)
        while len(self.pending) >= 9:
            length = int.from_bytes(self.pending[5:9], 'big')
            if len(self.pending) < 9 + length:
                break
            kind, body = frames.decode(bytes(self.pending[:9 + length]))
            del self.pending[:9 + length]
            self.order.append('write:' + KIND_NAMES[kind])
            self.written_at.append((KIND_NAMES[kind], self.clock.mono))
            self._enqueue(self.host.on_record(kind, body) or ())
        return len(data)

    # --- clock, files, PID 1 -----------------------------------------------------------------------------------
    def clock_settime(self, wall_ms):
        self.log.append(('clock_settime', wall_ms))
        self.clock.wall = wall_ms

    def wall_ms(self):
        self.log.append(('wall_ms',))
        return self.clock.wall

    def monotonic_ms(self):
        return self.clock.mono

    def read_file(self, path, limit):
        self.log.append(('read_file', path))
        if path == e._BUILD_EPOCH:
            if self.epoch is FileNotFoundError:
                raise FileNotFoundError(path)
            return self.epoch
        if path == e._MANIFEST_SCHEMA:
            return (ROOT / 'appliance/manifest.schema.json').read_bytes()
        if path.startswith('/proc/1/task/') and path.endswith('/children'):
            task = path.split('/')[4]
            pids = self.children() if self.children is not None else set()
            return (' '.join(str(pid) for pid in sorted(pids)) + ' ').encode('ascii') if task == '1' else b''
        raise FileNotFoundError(path)

    def listdir(self, path):
        self.log.append(('listdir', path))
        assert path == '/proc/1/task'
        return list(self.tasks)

    def platform(self):
        return 'linux', 'aarch64'

    def tcdrain(self, fd):
        self.log.append(('tcdrain', fd))
        if not self.drain:
            raise OSError(5, 'EIO')

    def reboot(self, command):
        self.log.append(('reboot', command))

    def park(self):
        self.log.append(('park',))

    def names(self):
        return [entry[0] for entry in self.log]


class Bindings:
    """Recording stand-in for LinuxBindings behind the unsealed NativeKernelPort: the installed program digests and the
    shipped helper inventory."""
    def __init__(self, installed=PROGRAM_PINS):
        self.installed, self.pinned, self.closed = dict(installed), None, []
        self.os = types.SimpleNamespace(close=self.closed.append, getpid=lambda: 1)
        self.check_appliance = lambda: None

    def pin_programs(self, pins):
        self.pinned = {pin.path: pin.sha256 for pin in pins}
        if any(self.installed.get(pin.path) != pin.sha256 for pin in pins):
            raise c.ConfinementError('PROGRAM_DENIED')
        return {pin.path: 64 + index for index, pin in enumerate(pins)}

    def read_file(self, path, limit=65536):
        if path == p.HELPER_SAMPLE_INVENTORY:
            return ct.helper_samples_json()
        raise FileNotFoundError(path)


def unsealed_kernel(bindings):
    kernel = object.__new__(c.NativeKernelPort)
    c._KernelPortCore.__init__(kernel, bindings)
    return kernel


@contextlib.contextmanager
def native_kernel(bindings=None):
    """select_native_kernel over recording bindings; the identity it was given is kept in .identities."""
    bindings = Bindings() if bindings is None else bindings
    kernel = unsealed_kernel(bindings)
    identities = []
    def select(mode, *, runtime_identity, validate_runtime):
        if (mode != 'bootstrap-check' or type(runtime_identity) is not c.GuestRuntimeIdentity
                or validate_runtime(runtime_identity) is not runtime_identity):
            raise c.ConfinementError('NATIVE_GATE_DENIED')
        identities.append(runtime_identity)
        return kernel
    with mock.patch.object(c, 'select_native_kernel', select):
        yield types.SimpleNamespace(kernel=kernel, bindings=bindings, identities=identities)


class Run:
    def __init__(self, **values):
        self.__dict__.update(values)

    @property
    def kinds(self):
        return self.host.kinds()

    @property
    def terminal(self):
        return self.host.terminal()


class BootstrapEntryTests(unittest.TestCase):
    # --- runners -------------------------------------------------------------------------------------------------
    def harness(self, native_proxy_child=False):
        h = ct.BootstrapOwnedCompositionTests.Harness(self, native_proxy_child=native_proxy_child)
        composition, stack = h.build()
        return h, composition, stack

    def gate_run(self, host=None, *, children=None, after_build=None, calls_options=None, use_main=False,
                 native_proxy_child=False):
        """A GATE run answered by the real offline composition (the native selection is the next tests' subject).
        With native_proxy_child its PROXY child runs the native entry (Task 12b, R-12b-10)."""
        h, composition, stack = self.harness(native_proxy_child)
        if after_build is not None:
            after_build(h, composition)
        host = Host() if host is None else host
        owned = lambda: e._owned_helpers(h.role_kernel)
        calls = Calls(host, children=(lambda: owned()) if children is None else (lambda: children(owned())),
                      **(calls_options or {}))
        currents = []
        original_current = composition.host_current
        def host_current(challenge):
            currents.append(challenge)
            return original_current(challenge)
        composition.host_current = host_current
        patches = (mock.patch.object(e.Bootstrap, '_native_kernel', lambda self, init: h.role_kernel),
                   mock.patch.object(e.Bootstrap, '_select_ports', lambda self, init, kernel: None),
                   mock.patch.object(e.Bootstrap, '_compose', lambda self, init, kernel, ports: composition))
        with stack, patches[0], patches[1], patches[2]:
            if use_main:
                code, entry = e.main(['bootstrap'], calls), None
            else:
                entry = e.Bootstrap(calls)
                code = entry.run()
        return Run(entry=entry, calls=calls, host=host, code=code, h=h, composition=composition, currents=currents)

    def native_run(self, init=INIT, *, bindings=None, host=None, compose=True):
        """A run over the real native selection (unsealed kernel). The host stops after INIT with a STOP record, so the
        run ends before begin with RECORD_DENIED unless an earlier step fails."""
        host = Host(init, first=[(frames.STOP, canonical({'version': 1}))]) if host is None else host
        calls = Calls(host)
        with native_kernel(bindings) as native:
            entry = e.Bootstrap(calls)
            code = entry.run()
        return Run(entry=entry, calls=calls, host=host, code=code, native=native)

    def records(self, run):
        return [body for kind, body in run.host.records]

    # --- 1. READY order and the descriptor plan -----------------------------------------------------------------
    def test_ready_sent_after_tiocexcl_and_tcsaflush_before_any_read(self):
        rec = self.native_run().calls
        self.assertEqual(rec.order[:4], ['TIOCEXCL', 'TCSAFLUSH', 'write:READY', 'read:INIT'])
        # The serial channel is the inherited FD3 itself (S2-R34): TIOCEXCL and TCSAFLUSH apply to it, every record
        # crosses it, and /dev/hvc0 is never reopened.
        self.assertEqual([entry for entry in rec.log if entry[0] in ('ioctl', 'tcgetattr', 'tcsetattr')],
                         [('ioctl', 3, TIOCEXCL), ('tcgetattr', 3), ('tcsetattr', 3, TCSAFLUSH, ATTRS)])
        self.assertNotIn('/dev/hvc0', [entry[1] for entry in rec.log if entry[0] == 'open'])
        self.assertEqual([entry[1] for entry in rec.log if entry[0] == 'open'], ['/dev/null'])

    def test_descriptor_plan_holds_fd4_and_consumes_fd3(self):
        """Task 3 carry m2 and S2-R34: FD0-2 must be /dev/null, FD4 is held on /dev/null before any other descriptor
        exists, FD3 becomes non-blocking and close-on-exec; any failure before READY powers off without a write."""
        rec = self.native_run().calls
        null_flags = 0 | 0o2000000 | 0o100000  # O_RDONLY | O_CLOEXEC | O_NOFOLLOW (asm-generic, arm64 fcntl.h)
        self.assertEqual(rec.log[:11], [
            ('is_null', 0), ('is_null', 1), ('is_null', 2), ('fd_open', 4), ('open', '/dev/null', null_flags),
            ('ioctl', 3, TIOCEXCL), ('tcgetattr', 3), ('tcsetattr', 3, TCSAFLUSH, ATTRS),
            ('set_blocking', 3, False), ('set_inheritable', 3, False), ('read_file', e._BUILD_EPOCH)])
        for name, options in (('FD1 not /dev/null', dict(null=(0, 2))), ('FD4 already open', dict(fd4_open=True)),
                              ('/dev/null not at FD4', dict(null_fd=5)), ('FD3 not a tty', dict(tiocexcl=False))):
            with self.subTest(case=name):
                host = Host()
                calls = Calls(host, **options)
                with native_kernel():
                    self.assertIsNone(e.Bootstrap(calls).run())
                self.assertEqual((bytes(calls.written), host.records), (b'', []))
                self.assertNotIn('read', ' '.join(calls.order))

    # --- 2. the clock (Review Focus 2) -----------------------------------------------------------------------------
    def parsed_init(self, init):
        host = Host(init)
        calls = Calls(host)
        entry = e.Bootstrap(calls)
        entry._descriptors(); entry._serial(); entry._send(frames.READY, {'version': 1})
        return entry, calls, entry._read_init()

    def run_clock(self, hostWallMs):
        entry, calls, init = self.parsed_init(init_with(hostWallMs=hostWallMs))
        entry._set_clock(init)
        return calls

    def test_clock_set_from_init_before_first_expiry_use_and_floor_checked(self):   # Review Focus 2
        rec = self.native_run().calls.names()
        self.assertIn('clock_settime', rec)
        self.assertLess(rec.index('clock_settime'), rec.index('wall_ms'))  # the first wall read is the expiry check
        run = self.native_run()
        self.assertEqual(run.calls.log[run.calls.names().index('clock_settime')], ('clock_settime', HOST_WALL_MS))
        self.assertRaisesRegex(BootstrapError, 'CLOCK_DENIED', self.run_clock, hostWallMs=BUILD_EPOCH_MS - 1)
        self.assertEqual(self.run_clock(BUILD_EPOCH_MS).log[-2:], [('clock_settime', BUILD_EPOCH_MS), ('wall_ms',)])
        # Whole runs: the floor, the binding expiry and an unreadable or malformed build epoch are each terminal,
        # and below the floor the clock is never set.
        for name, init, options, code in (
                ('below the floor', init_with(hostWallMs=BUILD_EPOCH_MS - 1), {}, 'CLOCK_DENIED'),
                ('at the expiry', init_with(hostWallMs=INIT['binding']['expiresAtMs']), {}, 'BINDING_EXPIRED'),
                ('no build epoch', INIT, dict(epoch=FileNotFoundError), 'BUILD_EPOCH_UNAVAILABLE'),
                ('extra key', INIT, dict(epoch=canonical({'buildEpochMs': 1, 'version': 1, 'x': 1})),
                 'BUILD_EPOCH_UNAVAILABLE'),
                ('not canonical', INIT, dict(epoch=b'{"buildEpochMs": 1, "version": 1}'), 'BUILD_EPOCH_UNAVAILABLE')):
            with self.subTest(case=name):
                host = Host(init)
                calls = Calls(host, **options)
                with native_kernel():
                    self.assertEqual(e.Bootstrap(calls).run(), code)
                self.assertEqual(host.terminal()['code'], code)
                if code != 'BINDING_EXPIRED':
                    self.assertNotIn('clock_settime', calls.names())

    # --- 3. program pins ------------------------------------------------------------------------------------------
    def run_code(self, **changes):
        run = self.native_run(init_with(**changes))
        return run.terminal['code']

    def test_programs_pinned_against_init_pins(self):
        run = self.native_run()
        rec = run.native.bindings
        self.assertEqual(rec.pinned, INIT['programPins'])
        self.assertEqual(rec.closed, [64 + index for index in range(len(PROGRAM_PINS))])
        self.assertEqual(self.run_code(programPins=WRONG_NODE_PIN), 'PIN_MISMATCH')
        # Scan X6: the runtime identity is INIT's, the interpreter pin INIT's PYTHON pin.
        identity = run.native.identities[0]
        self.assertEqual((identity.python, identity.libc, identity.image_sha256),
                         (c.ProgramPin(c.PYTHON, PROGRAM_PINS[c.PYTHON]),
                          c.ProgramPin('/usr/lib/aarch64-linux-gnu/libc.so.6', 'd' * 64), 'e' * 64))
        failed = self.native_run(init_with(programPins=WRONG_NODE_PIN))
        self.assertEqual((failed.terminal['generation'], failed.terminal['lostCount'], failed.terminal['cleanupStatus'],
                          failed.terminal['currentChecks']), (None, None, 'UNCERTAIN', 0))
        self.assertEqual(failed.entry.ports, ())

    # --- 4. the native selection uses topology's own modules only (C10-43, Q6, X22) ---------------------------------
    def test_entry_uses_topology_confinement_module_only(self):
        # As on the guest, __main__ is a second confinement instance (confinement.py run as a script, ruling Q6).
        saved = {name: sys.modules.get(name) for name in ('__main__', '__main__._storage',
                                                          '_acceptance_bootstrap_entry')}
        spec = importlib.util.spec_from_file_location('__main__', ROOT / 'guest/confinement.py')
        script = importlib.util.module_from_spec(spec)
        try:
            # Its __main__ block runs last, off the guest: main exits 78 after every definition exists.
            with self.assertRaises(SystemExit) as caught:
                spec.loader.exec_module(script)
            self.assertEqual(caught.exception.code, 78)
            sys.modules['__main__'] = script
            run = self.native_run()
            entry = run.entry
        finally:
            for name, module in saved.items():
                if module is None: sys.modules.pop(name, None)
                else: sys.modules[name] = module
        self.assertIsNot(script, entry.confinement_module)
        self.assertIs(entry.confinement_module, sys.modules['_acceptance_topology_confinement'])
        self.assertIs(entry.confinement_module, entry.topology._CONFINEMENT)
        self.assertIs(entry.probes, entry.topology._PROBES)
        self.assertNotIn('__main__', {type(port).__module__ for port in entry.ports})
        kernel, events, observation, devices, observations, authority, fixtures = entry.ports
        topology = entry.topology
        self.assertEqual([type(port) for port in entry.ports],
                         [entry.confinement_module.NativeKernelPort, topology.NativeEventFactory,
                          topology.NativeTopologyObservationPort, topology.NativeGuestDeviceSource,
                          topology.NativeTopologyBindings, entry.fixtures_module.NativeFixtureAuthority,
                          entry.probes.NativeProbeFixtures])
        self.assertIs(observation._kernel, kernel)
        self.assertIs(devices._kernel, kernel)
        self.assertIs(fixtures.kernel, kernel)
        self.assertIs(fixtures.c, entry.confinement_module)
        self.assertIs(fixtures.authority, authority)
        self.assertIs(fixtures.receivers, authority.receivers)
        self.assertIs(observations.observation_port, observation)
        # The native assembly passes BootstrapComposition's own chain checks (ADAPTER_DENIED otherwise): the run reached
        # the GATE loop (the host's STOP came first, so RECORD_DENIED) with a native composition, stopped and PROVEN.
        self.assertIs(type(entry.composition), topology.BootstrapComposition)
        self.assertIs(entry.composition.native, True)
        self.assertIs(entry.composition._fixtures, fixtures)
        self.assertIs(entry.composition._events, events)
        self.assertEqual((run.terminal['code'], run.terminal['cleanupStatus']), ('RECORD_DENIED', 'PROVEN'))

    def test_confinement_main_only_loads_the_entry_and_exits_78_off_guest(self):
        """Ruling Q6: confinement.py's __main__ block is exactly the by-path loader and main(argv), the load guarded
        (Task 12 review m5, S2-R38); run off the guest it exits 78 and the __main__ instance builds nothing."""
        source = (ROOT / 'guest/confinement.py').read_text()
        block = [node for node in ast.parse(source).body if isinstance(node, ast.If)
                 and ast.unparse(node.test) == "__name__ == '__main__'"]
        self.assertEqual(len(block), 1)
        self.assertEqual([type(statement).__name__ for statement in block[0].body], ['Try', 'Raise'])
        guard, last = block[0].body
        self.assertEqual([ast.unparse(statement) for statement in guard.body], [
            "_entry_spec = importlib.util.spec_from_file_location('_acceptance_bootstrap_entry', "
            "pathlib.Path(__file__).resolve().with_name('bootstrap_entry.py'))",
            '_entry = importlib.util.module_from_spec(_entry_spec)',
            'sys.modules[_entry_spec.name] = _entry',
            '_entry_spec.loader.exec_module(_entry)'])
        self.assertEqual([(ast.unparse(handler.type), [ast.unparse(s) for s in handler.body])
                          for handler in guard.handlers], [
            ('BaseException', ["sys.modules.pop('_acceptance_bootstrap_entry', None)",
                               'raise SystemExit(_bootstrap_unloaded(sys.argv[1:]))'])])
        self.assertEqual((guard.orelse, guard.finalbody), ([], []))
        self.assertEqual(ast.unparse(last), 'raise SystemExit(_entry.main(sys.argv[1:]))')
        saved = {name: sys.modules.get(name) for name in ('_acceptance_bootstrap_entry', '__main__._storage')}
        try:
            for argv in (['bootstrap'], ['other'], []):
                with self.subTest(argv=argv), mock.patch.object(sys, 'argv', ['confinement.py'] + argv):
                    with self.assertRaises(SystemExit) as caught:
                        runpy.run_path(str(ROOT / 'guest/confinement.py'), run_name='__main__')
                    self.assertEqual(caught.exception.code, 78)
        finally:
            for name, module in saved.items():
                if module is None: sys.modules.pop(name, None)
                else: sys.modules[name] = module
        self.assertEqual(e.main(['other'], Calls(Host())), 78)

    # --- 5. the capability ---------------------------------------------------------------------------------------
    def test_capability_never_written_to_any_record(self):
        run = self.gate_run()
        self.assertEqual(run.terminal['code'], 'STOPPED')
        written = bytes(run.calls.written)
        keys = [c.derive_channel_key(CAPABILITY, label).hex() for label in c.CHANNEL_KEY_LABELS]
        for secret in [CAPABILITY_HEX, CAPABILITY_HEX.upper(), CAPABILITY.decode('ascii')] + keys:
            with self.subTest(secret=secret[:8]):
                self.assertNotIn(secret.encode('ascii'), written)
        # A failure whose text holds the capability is reported as a fixed code, never echoed.
        def leaking(self, init, kernel, ports):
            raise t.TopologyError(CAPABILITY_HEX)
        host = Host()
        calls = Calls(host)
        with native_kernel(), mock.patch.object(e.Bootstrap, '_compose', leaking):
            self.assertEqual(e.Bootstrap(calls).run(), 'BOOTSTRAP_FAILED')
        self.assertNotIn(CAPABILITY_HEX.encode('ascii'), bytes(calls.written))
        self.assertEqual(host.terminal()['code'], 'BOOTSTRAP_FAILED')

    # --- 6. GATE: HANDOFF, 15 currents, STOP, TERMINAL, power-off ---------------------------------------------------
    def test_gate_mode_handoff_then_currents_then_stop_terminal_then_power_off(self):
        run = self.gate_run(use_main=True)
        sent_kinds = run.kinds
        # 0x85 PROBE_RESULTS follows the first HANDOFF once (scan X15, the record kind Task 12 chose).
        self.assertEqual([k for k in sent_kinds if k != 0x81], [0x80, 0x82, 0x85] + [0x82] * 15 + [0x84])
        terminal = run.terminal
        self.assertEqual(terminal['code'], 'STOPPED')
        self.assertEqual(terminal, {'version': 1, 'code': 'STOPPED', 'generation': 1, 'lostCount': 0,
                                    'cleanupStatus': 'PROVEN', 'currentChecks': 15})
        self.assertEqual(run.code, 0)
        # Task 12 review m7 (S2-R38): FD3 is drained before the power-off.
        self.assertEqual(run.calls.log[-3:], [('tcdrain', 3), ('reboot', 0x4321FEDC), ('park',)])
        self.assertEqual(run.calls.order[-1], 'write:TERMINAL')
        # Scan X21: every current is a fresh capture answering exactly its own challenge.
        handoffs = [json.loads(body)['payload'] for kind, body in run.host.records if kind == 0x82]
        self.assertEqual([payload['hostChallenge'] for payload in handoffs], run.host.challenges)
        sequences = [payload['sequence'] for payload in handoffs]
        self.assertEqual(sequences, sorted(set(sequences)))
        self.assertEqual(run.currents, run.host.challenges[1:])
        self.assertEqual(len(set(run.host.challenges)), 16)
        # The 94 operation rows (contract S7): the epoch's 6-tuples as {operation, basis, denied}, catalogue order.
        results = json.loads(next(body for kind, body in run.host.records if kind == 0x85))
        epoch_rows = [row for _, rows in run.composition._probe_epoch.cases for row in rows]
        self.assertEqual(results, {'version': 1, 'operations': [
            {'operation': row[0], 'basis': row[4], 'denied': row[2]} for row in epoch_rows]})
        self.assertEqual([row['operation'] for row in results['operations']],
                         [op for case in p.PROBES.values() for op in case.operations])
        self.assertEqual(len(results['operations']), 94)

    def test_stop_record_and_unexpected_host_records(self):
        """STOP must be exactly {version:1}; a host record other than CHALLENGE or STOP inside the window, or a first
        record other than CHALLENGE, is terminal; a silent host is HOST_TIMEOUT after _HOST_RECORD_WAIT_MS."""
        bad_stop = Host(currents=1)
        original = bad_stop.on_record
        def on_record(kind, body):
            out = original(kind, body)
            return [(k, canonical({'version': 2}) if k == frames.STOP else b) for k, b in out]
        bad_stop.on_record = on_record
        self.assertEqual(self.gate_run(bad_stop).terminal['code'], 'STOP_DENIED')
        init_again = Host(on_handoff=lambda n: 'silent' if n == 2 else None)
        original_init = init_again.on_record
        def on_record_init(kind, body):
            out = original_init(kind, body)
            if kind == frames.HANDOFF and len(init_again.handoffs) == 2:
                return [(frames.INIT, canonical(INIT))]
            return out
        init_again.on_record = on_record_init
        self.assertEqual(self.gate_run(init_again).terminal['code'], 'RECORD_DENIED')
        silent = self.gate_run(Host(on_handoff=lambda n: 'silent' if n == 3 else None))
        self.assertEqual((silent.terminal['code'], silent.terminal['currentChecks']), ('HOST_TIMEOUT', 2))
        self.assertEqual(self.native_run().terminal['code'], 'RECORD_DENIED')

    def test_a_silent_host_before_init_and_an_unfinished_record_end_read_timeout(self):
        """Task 17 checkpoint review m5 (contract S7): INIT is read directly, bounded at _HOST_RECORD_WAIT_MS, before any
        composition exists to watch, so a host silent before INIT ends READ_TIMEOUT once the bound has passed. In a
        later wait, a record that starts but does not finish ends READ_TIMEOUT too; only a wait in which no byte
        arrives ends HOST_TIMEOUT (test_stop_record_and_unexpected_host_records)."""
        silent = Host()
        answer = silent.on_record
        silent.on_record = lambda kind, body: [] if kind == frames.READY else answer(kind, body)
        run = self.native_run(host=silent)
        self.assertEqual((run.terminal['code'], run.calls.order[-2:]), ('READ_TIMEOUT', ['write:READY', 'write:TERMINAL']))
        self.assertGreaterEqual(run.calls.clock.mono, Clock().mono + e._HOST_RECORD_WAIT_MS)
        unfinished = Host(on_handoff=lambda n: 'silent' if n == 3 else None)
        reply = unfinished.on_record
        def on_record(kind, body):
            out = reply(kind, body)
            if kind == frames.HANDOFF and len(unfinished.handoffs) == 3:
                record = frames.encode_record(frames.CHALLENGE, canonical({'challenge': '0' * 32, 'version': 1}))
                unfinished.calls.inbound.extend(record[:5])
            return out
        unfinished.on_record = on_record
        run = self.gate_run(unfinished)
        self.assertEqual((run.terminal['code'], run.terminal['currentChecks']), ('READ_TIMEOUT', 2))

    # --- 7. an autonomous terminal inside the window ---------------------------------------------------------------
    def test_autonomous_terminal_inside_window_sent_immediately(self):
        latched, holder = {}, {}
        def after_build(h, composition):
            holder['composition'] = composition
        def on_idle():
            # The guest waits for the fourth current's challenge; the event owner's cadence latches drift meanwhile.
            if len(host.handoffs) == 4 and not latched:
                owner = holder['composition']._event_owner
                try: owner._terminate('EVENT_DRIFT')
                except HT.TopologyError: pass
                latched['mono'] = host.calls.clock.mono
            return ()
        host = Host(on_handoff=lambda n: 'silent' if n == 4 else None, on_idle=on_idle)
        drift_run = self.gate_run(host, after_build=after_build)
        self.assertEqual((drift_run.kinds[-1:], drift_run.terminal['code']), ([0x84], 'EVENT_DRIFT'))
        self.assertEqual((drift_run.terminal['generation'], drift_run.terminal['currentChecks'],
                          drift_run.terminal['cleanupStatus']), (2, 3, 'PROVEN'))
        terminal_at = dict(drift_run.calls.written_at)['TERMINAL']
        self.assertLessEqual(terminal_at - latched['mono'], frames.POLL_SLICE_MS)
        self.assertEqual(drift_run.calls.order[-1], 'write:TERMINAL')
        self.assertNotIn(frames.STOP, [kind for kind, _ in host.records])

    def test_terminal_composition_with_no_latched_code_ends_the_wait_topology_failed(self):
        """S2-R38 m1: a composition that turns terminal while the bootstrap waits, its event owner having latched
        nothing, ends the wait at once with TOPOLOGY_FAILED (read through the composition's public terminal accessor);
        the stop that follows still runs."""
        holder, turned = {}, {}
        def after_build(h, composition):
            holder['composition'] = composition
        def on_idle():
            composition = holder['composition']
            if len(host.handoffs) == 3 and not turned:
                with composition._lock:
                    composition._terminal = True
                turned['mono'] = host.calls.clock.mono
                turned['latched'] = composition.latched_code()
            return ()
        host = Host(on_handoff=lambda n: 'silent' if n == 3 else None, on_idle=on_idle)
        run = self.gate_run(host, after_build=after_build)
        self.assertIsNone(turned['latched'])
        self.assertEqual(run.terminal['code'], 'TOPOLOGY_FAILED')
        self.assertEqual(run.terminal['currentChecks'], 2)
        self.assertLessEqual(dict(run.calls.written_at)['TERMINAL'] - turned['mono'], frames.POLL_SLICE_MS)
        self.assertNotIn(frames.STOP, [kind for kind, _ in host.records])

    def test_bootstrap_reads_the_composition_and_kernel_through_public_accessors(self):
        """S2-R38 m1: the bootstrap reads the owner's latched code, the composition's terminal state, the probe epoch's
        cases and the kernel's owned helpers only through their read-only accessors: no private attribute of the
        composition, owner or kernel, and no getattr default. The accessors answer what the private state holds."""
        tree = ast.parse((ROOT / 'guest/bootstrap_entry.py').read_text())
        private = {'_event_owner', '_terminal', '_probe_epoch', '_owned', '_lock'}
        self.assertEqual([ast.unparse(node) for node in ast.walk(tree)
                          if isinstance(node, ast.Attribute) and node.attr in private], [])
        self.assertEqual([ast.unparse(node) for node in ast.walk(tree)
                          if isinstance(node, ast.Call) and getattr(node.func, 'id', None) == 'getattr'
                          and len(node.args) == 3 and isinstance(node.args[1], ast.Constant)
                          and node.args[1].value in private], [])
        run = self.gate_run()
        composition, kernel = run.composition, run.h.role_kernel
        self.assertEqual((composition.latched_code(), composition.terminal), ('STOPPED', True))
        self.assertIs(composition.probe_epoch_cases(), composition._probe_epoch.cases)
        self.assertEqual(kernel.owned_helpers(), frozenset(state['outer'] for state in kernel._owned.values()
                                                           if state.get('terminal') is None))
        self.assertIsNone(e._latched(None))
        fresh = self.harness()[1]
        self.assertEqual((fresh.latched_code(), fresh.terminal), (None, False))
        with self.assertRaisesRegex(HT.TopologyError, '^TOPOLOGY_FAILED$'):
            fresh.probe_epoch_cases()

    def test_terminal_code_from_latched_owner_not_stop_status(self):
        """Task 4 carry M3: a failed final fence returns status STOPPED with generation 2; TERMINAL's code is the
        owner's latched code, while cleanupStatus still follows the composition's stop."""
        def after_build(h, composition):
            original_begin = composition.begin
            def begin(challenge):
                proof = original_begin(challenge)
                owner = composition._event_owner
                stop = owner.stop_owned
                def failing_final_fence(remaining_ms):
                    try: owner._terminate('EVENT_SOURCE_TERMINAL')
                    except HT.TopologyError: pass
                    return stop(remaining_ms)
                owner.stop_owned = failing_final_fence
                return proof
            composition.begin = begin
        run = self.gate_run(after_build=after_build)
        self.assertEqual(run.terminal, {'version': 1, 'code': 'EVENT_SOURCE_TERMINAL', 'generation': 2,
                                        'lostCount': 0, 'cleanupStatus': 'PROVEN', 'currentChecks': 15})
        self.assertEqual(run.composition._event_owner._stop_receipt()['status'], 'STOPPED')

    # --- 8. PID 1 (ruling Q10) -----------------------------------------------------------------------------------
    def current_code(self, extra=frozenset(), missing=False, from_current=1):
        """The TERMINAL code when PID 1's children are the owned helpers plus EXTRA (or minus one owned helper) from
        the FROM_CURRENT-th current check on (the brief's current_code(pid1_children=OWNED_PIDS | {999}))."""
        host = Host()
        def children(owned):
            if len(host.handoffs) < from_current:
                return owned
            return (set(sorted(owned)[1:]) if missing else set(owned)) | set(extra)
        return self.gate_run(host, children=children)

    def test_reparented_orphan_terminal(self):
        run = self.current_code(extra={999})
        self.assertEqual(run.terminal['code'], 'ORPHAN_REPARENTED')
        self.assertEqual(run.terminal['currentChecks'], 0)
        self.assertEqual(self.current_code(missing=True).terminal['code'], 'ORPHAN_REPARENTED')
        control = self.current_code()
        self.assertEqual(control.terminal['code'], 'STOPPED')
        admission = self.current_code(extra={999}, from_current=0)
        self.assertEqual((admission.terminal['code'], admission.kinds.count(0x82)), ('ORPHAN_REPARENTED', 0))

    # --- 9. MEASURE ------------------------------------------------------------------------------------------------
    def test_measure_mode_never_composes_admission(self):
        measure_run = []
        def record(name):
            def call(*args, **kwargs):
                measure_run.append(name)
                raise AssertionError(name)
            return call
        host = Host(measure_init())
        calls = Calls(host)
        with native_kernel(), mock.patch.object(t, 'compose_bootstrap_v1', record('compose_bootstrap_v1')), \
                mock.patch.object(t, 'qualify_topology_authority', record('qualify_topology_authority')), \
                mock.patch.object(c, 'derive_channel_key', record('derive_channel_key')):
            entry = e.Bootstrap(calls)
            # Task 16a: the measurement runs (its items are measure_test's subject) and TERMINAL says MEASURED.
            self.assertEqual(entry.run(), 'MEASURED')
        self.assertEqual(measure_run.count('compose_bootstrap_v1'), 0)
        self.assertEqual(measure_run, [])
        self.assertEqual(host.terminal()['code'], 'MEASURED')
        self.assertNotIn(0x82, host.kinds())
        self.assertEqual(host.kinds().count(frames.MEASUREMENT), 28)
        # Scan X16: the wall clock before it is set is kept for the measurement dispatch.
        names = calls.names()
        self.assertLess(names.index('wall_ms'), names.index('clock_settime'))
        self.assertEqual(entry.preset_wall_ms, 0)

    def test_gate_path_never_loads_the_measurement_module(self):
        """Task 16a S2-R63 m5: measure.py is loaded only by the MEASURE dispatch, so a GATE run, from READY to its
        TERMINAL, never imports it; a MEASURE run does."""
        loaded, original = [], e._load
        def load(name, target):
            loaded.append(name)
            return original(name, target)
        with mock.patch.object(e, '_load', load):
            run = self.gate_run()
        self.assertEqual(run.terminal['code'], 'STOPPED')
        self.assertNotIn('_acceptance_bootstrap_measure', loaded)
        loaded.clear()
        with native_kernel(), mock.patch.object(e, '_load', load):
            e.Bootstrap(Calls(Host(measure_init()))).run()
        self.assertEqual(loaded.count('_acceptance_bootstrap_measure'), 1)

    def test_a_measure_init_carrying_a_capability_is_refused(self):
        """Task 17 checkpoint review m5 (S2-R60 Q2, S2-R74): a MEASURE INIT carries no capability. One that carries
        capabilityHex, whatever its value, is INIT_DENIED before the clock is set: no MEASUREMENT record, measure.py never
        loaded, no key derived. A MEASURE INIT otherwise malformed is refused the same way; one without a capability
        runs (MEASURED)."""
        loaded, original = [], e._load
        def load(name, target):
            loaded.append(name)
            return original(name, target)
        derived = []
        def derive(*args, **kwargs):
            derived.append(args[1:])
            raise AssertionError('derive_channel_key')
        cases = [('capability', measure_init(capabilityHex=CAPABILITY_HEX)),
                 ('null capability', measure_init(capabilityHex=None)),
                 ('empty capability', measure_init(capabilityHex='')),
                 ('other capability', measure_init(capabilityHex='ab' * 32)),
                 ('upper capability', measure_init(capabilityHex='AB' * 32))]
        cases += [('missing ' + key, {k: v for k, v in measure_init().items() if k != key}) for key in measure_init()]
        cases += [('extra key', measure_init(extra=1)), ('mode lower', measure_init(mode='measure'))]
        for name, init in cases:
            with self.subTest(case=name), native_kernel(), mock.patch.object(e, '_load', load), \
                    mock.patch.object(c, 'derive_channel_key', derive):
                loaded.clear()
                host = Host(init, first=[])
                calls = Calls(host)
                self.assertEqual(e.Bootstrap(calls).run(), 'INIT_DENIED')
                self.assertEqual(host.terminal()['code'], 'INIT_DENIED')
                self.assertNotIn('clock_settime', calls.names())
                self.assertNotIn(frames.MEASUREMENT, host.kinds())
                self.assertNotIn('_acceptance_bootstrap_measure', loaded)
                self.assertNotIn(CAPABILITY_HEX.encode('ascii'), bytes(calls.written))
        self.assertEqual(derived, [])
        # The control: the same MEASURE INIT without the capability runs.
        with native_kernel():
            host = Host(measure_init(), first=[])
            self.assertEqual(e.Bootstrap(Calls(host)).run(), 'MEASURED')
        self.assertEqual(host.kinds().count(frames.MEASUREMENT), 28)

    # --- 10. the composition record (scan X38; Task 3 carry m1) -------------------------------------------------------
    def test_v2_record_carrying_the_v1_digest_refused_before_selection(self):
        selected = []
        original = t.select_native_bootstrap_event_source
        def select(reference, platform_name, machine, *, kernel):
            selected.append(reference)
            return original(reference, platform_name, machine, kernel=kernel)
        mixed = dict(V2_RECORD, referenceDigest=V1_RECORD['referenceDigest'])
        self.assertNotEqual(V1_RECORD['referenceDigest'], V2_RECORD['referenceDigest'])
        cases = (('v2 label, v1 digest', mixed, 'COMPOSITION_DENIED', 0),
                 ('v2 label, v1 event source', dict(V2_RECORD, eventSource=V1_RECORD['eventSource']),
                  'COMPOSITION_DENIED', 0),
                 ('v1 label, v2 digest', dict(V1_RECORD, referenceDigest=V2_RECORD['referenceDigest']),
                  'COMPOSITION_DENIED', 0),
                 ('unknown digest', dict(V2_RECORD, referenceDigest='0' * 64), 'COMPOSITION_DENIED', 0),
                 ('bool version', dict(V2_RECORD, version=True), 'COMPOSITION_DENIED', 0),
                 ('extra key', dict(V2_RECORD, extra=1), 'COMPOSITION_DENIED', 0),
                 ('other frame size', dict(V2_RECORD, frameBytes=16385), 'COMPOSITION_DENIED', 0),
                 ('v1 record', V1_RECORD, 'NATIVE_EVENT_BARRIER_UNAVAILABLE', 1),
                 ('v2 record', V2_RECORD, 'RECORD_DENIED', 1))
        for name, record, code, calls in cases:
            with self.subTest(case=name), mock.patch.object(t, 'select_native_bootstrap_event_source', select):
                selected.clear()
                run = self.native_run(init_with(bootstrapComposition=record))
                self.assertEqual(run.terminal['code'], code)
                self.assertEqual(len(selected), calls)
        run = self.native_run()
        self.assertEqual([type(port) for port in run.entry.ports[1:2]], [t.NativeEventFactory])

    # --- 11. INIT ---------------------------------------------------------------------------------------------------
    def test_init_schema_exact(self):
        cases = [('missing ' + key, {k: v for k, v in INIT.items() if k != key}) for key in INIT]
        cases += [('extra key', init_with(extra=1)), ('version 2', init_with(version=2)),
                  ('mode', init_with(mode='gate')), ('profile', init_with(profile='OTHER')),
                  ('short capability', init_with(capabilityHex=CAPABILITY_HEX[:62])),
                  ('upper capability', init_with(capabilityHex="AB" * 32)),
                  ('binding without epoch', init_with(binding={k: v for k, v in INIT['binding'].items()
                                                              if k != 'epoch'})),
                  ('binding version 2', init_with(binding=dict(INIT['binding'], version=2))),
                  ('runtime extra', init_with(runtimeIdentity=dict(INIT['runtimeIdentity'], x=1))),
                  ('image digest', init_with(runtimeIdentity=dict(INIT['runtimeIdentity'], imageSHA256='E' * 64))),
                  ('origin scheme', init_with(proxyPolicy=dict(INIT['proxyPolicy'], origins={
                      'FRONTEND': 'http://frontend.acceptance.invalid',
                      'BACKEND': 'https://backend.acceptance.invalid'}))),
                  ('proxy bool', init_with(proxyPolicy=dict(INIT['proxyPolicy'], firstSequence=True))),
                  ('pins missing chrome', init_with(programPins={k: v for k, v in PROGRAM_PINS.items()
                                                                if k != c.CHROME})),
                  ('pin upper', init_with(programPins=dict(PROGRAM_PINS, **{c.NODE: 'A' * 64}))),
                  ('wall negative', init_with(hostWallMs=-1)), ('wall bool', init_with(hostWallMs=True))]
        for name, init in cases:
            with self.subTest(case=name):
                run = self.native_run(init)
                self.assertEqual(run.terminal['code'], 'INIT_DENIED')
                self.assertNotIn('clock_settime', run.calls.names())
                self.assertNotIn(CAPABILITY_HEX.encode('ascii'), bytes(run.calls.written))
        # A host record other than INIT after READY is terminal too.
        host = Host(first=[])
        host.init = None
        original = host.on_record
        host.on_record = lambda kind, body: ([(frames.CHALLENGE, canonical({'challenge': 'a' * 32, 'version': 1}))]
                                             if kind == frames.READY else original(kind, body))
        self.assertEqual(self.native_run(host=host).terminal['code'], 'INIT_DENIED')

    # --- 12. receiver records cross the serial transport (Task 9's interface) ---------------------------------------
    def test_receiver_observation_is_one_request_and_one_reply_on_fd3(self):
        run = self.native_run()
        self.assertEqual(len(run.entry.ports), 7)
        authority = run.entry.ports[5]
        binding = c.CompositionBinding.from_record(INIT['binding'])
        receivers = authority.receivers
        receivers.claim(binding)
        row = receivers._inventory[0]
        self.assertEqual(receivers.observe(row, 'a' * 32, 'BEFORE'), 0 if row.family == 'VSOCK' else None)
        self.assertEqual(run.host.requests[-1], {'receiver': row.to_record(), 'nonce': 'a' * 32, 'sequence': 1,
                                                 'phase': 'BEFORE'})
        self.assertEqual(run.calls.order[-2:], ['write:RECEIVER_REQUEST', 'read:RECEIVER_REPLY'])

    # --- 13. Task 12b: INIT proxyPolicy is final (R-12b-4, R-12b-5) ---------------------------------------------------
    def test_init_proxy_policy_exact_five_keys_and_proxy_bounds(self):
        P = INIT['proxyPolicy']
        drop = lambda policy, key: {k: v for k, v in policy.items() if k != key}
        origins = lambda **change: {'origins': dict(P['origins'], **change)}
        for name, policy in (('runtimeIdentity present', P | {'runtimeIdentity': '9' * 64}),
                             ('firstSequence missing', drop(P, 'firstSequence')),
                             ('firstSequence above proxy bound', P | {'firstSequence': MAX_FIRST_SEQUENCE + 1}),
                             ('IP origin', P | origins(BACKEND='https://198.18.0.1')),
                             ('origin with port', P | origins(FRONTEND='https://frontend.acceptance.invalid:443')),
                             ('origin scheme', P | origins(FRONTEND='http://frontend.acceptance.invalid')),
                             ('same host twice', P | origins(BACKEND=P['origins']['FRONTEND'])),
                             ('origins extra', P | origins(OTHER='https://other.acceptance.invalid')),
                             ('aggregateBytes zero', P | {'aggregateBytes': 0}),
                             ('aggregateBytes above bound', P | {'aggregateBytes': 1073741825}),
                             ('idleTimeoutMs above bound', P | {'idleTimeoutMs': 120001}),
                             ('runTimeoutMs above bound', P | {'runTimeoutMs': 1200001}),
                             ('firstSequence bool', P | {'firstSequence': True})):
            with self.subTest(case=name):
                run = self.native_run(init_with(proxyPolicy=policy))
                self.assertEqual(run.host.terminal()['code'], 'INIT_DENIED')
                self.assertNotIn('clock_settime', run.calls.names())
        # The bounds are the proxy's own: its largest first sequence still passes INIT (the run reaches the GATE loop).
        self.assertEqual(self.native_run(init_with(proxyPolicy=P | {'firstSequence': MAX_FIRST_SEQUENCE}))
                         .host.terminal()['code'], 'RECORD_DENIED')

    def test_proxy_runtime_identity_is_the_pinned_proxy_program(self):
        self.assertEqual(captured_policy(self).runtime_identity, INIT['programPins']['/opt/acceptance/guest/proxy.py'])

    def test_gate_run_with_native_proxy_child_terminal_stopped(self):
        run = self.gate_run(native_proxy_child=True)
        self.assertEqual((run.host.terminal()['code'], run.host.terminal()['cleanupStatus'], len(run.currents)),
                         ('STOPPED', 'PROVEN', 15))
        self.assertEqual((run.h.proxy_harness.entry, run.h.proxy_harness.child_policy, run.h.proxy_errors),
                         ('inherited_main', None, []))

    # --- 14. Task 12 review m5 (S2-R38): a failed entry load never lets PID 1 exit (Q6, Q8) -----------------------
    def test_entry_load_failure_off_guest_exits_78_with_no_effect(self):
        original = importlib.util.spec_from_file_location
        def spec(name, location, *args, **kwargs):
            if Path(location).name == 'bootstrap_entry.py':
                return importlib.util.spec_from_loader(name, FailingLoader())
            return original(name, location, *args, **kwargs)
        saved = {name: sys.modules.get(name) for name in ('_acceptance_bootstrap_entry', '__main__._storage')}
        outcome = []
        try:
            with mock.patch.object(sys, 'argv', ['confinement.py', 'bootstrap']), \
                    mock.patch.object(importlib.util, 'spec_from_file_location', spec):
                try:
                    runpy.run_path(str(ROOT / 'guest/confinement.py'), run_name='__main__')
                except BaseException as error:
                    outcome.append((type(error).__name__, getattr(error, 'code', None)))
                outcome.append('_acceptance_bootstrap_entry' in sys.modules)
        finally:
            for name, module in saved.items():
                if module is None: sys.modules.pop(name, None)
                else: sys.modules[name] = module
        self.assertEqual(outcome, [('SystemExit', 78), False])

    def test_entry_load_failure_on_guest_powers_off_through_the_init_port_else_parks(self):
        recorded, parked = [], []
        class Recorder:
            def reboot(self, command): recorded.append(('reboot', command))
            def park(self): recorded.append(('park',))
        class InitLoader:
            """The shipped init.py, its production port replaced by a recorder (no syscall runs on the Mac)."""
            def create_module(self, spec): return None
            def exec_module(self, module):
                exec(compile((ROOT / 'guest/init.py').read_text(), 'init.py', 'exec'), vars(module))
                module.LinuxInitCalls = Recorder
        original, loaded = importlib.util.spec_from_file_location, []
        def unloaded(argv, *, platform='linux', pid=1, init_loader=InitLoader()):
            """c._bootstrap_unloaded(ARGV) as PID PID on PLATFORM: (its return when parking returns, the init port's
            calls, the parks of its own fallback, the init loads)."""
            recorded.clear(); parked.clear(); loaded.clear()
            def spec(name, location, *args, **kwargs):
                if Path(location).name == 'init.py':
                    loaded.append(name)
                    if init_loader is None: raise ImportError('inert: init.py unreadable')
                    return importlib.util.spec_from_loader(name, init_loader)
                return original(name, location, *args, **kwargs)
            with mock.patch.object(sys, 'platform', platform), mock.patch('os.getpid', return_value=pid), \
                    mock.patch.object(importlib.util, 'spec_from_file_location', spec), \
                    mock.patch.object(c, '_park_unloaded', lambda: parked.append(True)):
                code = c._bootstrap_unloaded(argv)
            return code, list(recorded), list(parked), len(loaded)
        # On the guest: reboot(LINUX_REBOOT_CMD_POWER_OFF) through the init's own port, then its park; the fallback
        # park follows only because the recording park returns.
        self.assertEqual(unloaded(['bootstrap'])[1:], ([('reboot', 0x4321FEDC), ('park',)], [True], 1))
        # An init that cannot load: park, never exit.
        self.assertEqual(unloaded(['bootstrap'], init_loader=None)[1:], ([], [True], 1))
        # Off the guest, not PID 1, or another argv: nothing is loaded and it returns 78, as main would.
        for case in (dict(platform='darwin'), dict(pid=2), dict(argv=['other'])):
            with self.subTest(**case):
                argv = case.pop('argv', ['bootstrap'])
                self.assertEqual(unloaded(argv, **case), (78, [], [], 0))

    # --- 15. Task 12 review m6 (S2-R38): the TERMINAL code filter never echoes a hex value ------------------------
    def test_terminal_code_filter_rejects_hex_and_overlong_text(self):
        capability = bytes([0xab]) * 32  # its hex starts with a letter, so the upper-cased hex starts [A-Z]
        upper = capability.hex().upper()
        for text in (upper, upper[:48], upper[:40], 'DEADBEEF', 'A' + 'X' * 48):
            with self.subTest(text=text[:8] + '/%d' % len(text)):
                self.assertEqual(e._code(BootstrapError(text), c), 'BOOTSTRAP_FAILED')
        for code in ('STOPPED', 'INIT_DENIED', 'NATIVE_TOPOLOGY_PORT_ALREADY_CONFIGURED', 'A' + 'X' * 47):
            self.assertEqual(e._code(BootstrapError(code), c), code)
        host = Host(init_with(capabilityHex=capability.hex()))
        calls = Calls(host)
        def leaking(self, init, kernel, ports):
            raise t.TopologyError(upper)
        with native_kernel(), mock.patch.object(e.Bootstrap, '_compose', leaking):
            self.assertEqual(e.Bootstrap(calls).run(), 'BOOTSTRAP_FAILED')
        self.assertNotIn(upper.encode('ascii'), bytes(calls.written))
        self.assertEqual(host.terminal()['code'], 'BOOTSTRAP_FAILED')

    # --- 16. Task 12 review m7 (S2-R38): FD3 is drained before the power-off ---------------------------------------
    def test_power_off_drains_fd3_first_and_a_failed_drain_still_powers_off(self):
        for drain in (True, False):
            with self.subTest(drain=drain):
                calls = Calls(Host(), drain=drain)
                e._power_off(calls)
                self.assertEqual(calls.log, [('tcdrain', 3), ('reboot', 0x4321FEDC), ('park',)])
        drained = []
        port = object.__new__(e.LinuxBootstrapCalls)
        port._termios = types.SimpleNamespace(tcdrain=drained.append)
        port.tcdrain(3)
        self.assertEqual(drained, [3])


class FailingLoader:
    """An entry module whose execution fails, as a missing serial_frames.py would (Task 12 review m5)."""
    def create_module(self, spec):
        return None

    def exec_module(self, module):
        raise ImportError('inert: serial_frames.py missing')


MAX_FIRST_SEQUENCE = 9007199254740991 - 1023  # 2^53 - 1 minus 1023: the proxy's own _MAX_FIRST_SEQUENCE (T9-8, C9)


def captured_policy(test):
    """The NativeAdmissionPolicy _compose builds over INIT (a namespace of None fields if none was built)."""
    built = []
    original = t._PROXY.qualify_native_admission
    def capture(*args, **kwargs):
        policy = original(*args, **kwargs)
        built.append(policy)
        return policy
    with mock.patch.object(t._PROXY, 'qualify_native_admission', capture):
        test.native_run()
    return built[0] if built else types.SimpleNamespace(runtime_identity=None)


if __name__ == '__main__':
    unittest.main()
