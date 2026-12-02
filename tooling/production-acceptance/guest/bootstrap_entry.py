"""The trusted bootstrap entry: PID 1 after the appliance init (Stage 2 Task 12; contract S6, S7, S12, S13).

The init execs '/opt/acceptance/runtime/python/bin/python3 -I -B /opt/acceptance/guest/confinement.py bootstrap'.
confinement.py's __main__ only loads this file by path and calls main(argv) (ruling Q6); that __main__ instance of
the confinement module is never used. Every module here is topology's own: the confinement module is
topology._CONFINEMENT, sys.modules['_acceptance_topology_confinement'] (S2-R1, scan X22).

Descriptor plan (ruling S2-R34; Task 3 carry m2). The init hands over exactly FD0-2 on /dev/null and FD3 on the raw
/dev/hvc0, inherited. The bootstrap checks FD0-2 are /dev/null, holds FD4 itself on /dev/null (O_CLOEXEC) so the event
owner's own descriptors land at 5..4095, and consumes FD3 as the serial channel: TIOCEXCL and TCSAFLUSH apply to FD3,
which is then non-blocking and close-on-exec. It never reopens /dev/hvc0. Any failure before READY powers off
without writing.

main(argv) runs, in order (contract S7):
  1. READY, after TIOCEXCL and TCSAFLUSH, before any read; then INIT, read within _HOST_RECORD_WAIT_MS;
  2. the guest clock: CLOCK_REALTIME is set from INIT's hostWallMs before any guest-side expiry use; a value below
     BUILD_EPOCH_MS (the generated build-epoch.json beside this file, {"buildEpochMs":N,"version":1}) is CLOCK_DENIED;
  3. the native kernel over INIT's runtimeIdentity, then the seven programs pinned against INIT's programPins
     (S2-D20); a mismatch is PIN_MISMATCH;
  4. the native ports through topology's own selectors, the composition record authenticated before the event-source
     selection (scan X38, Task 3 carry m1);
  5. GATE: compose; the first CHALLENGE runs begin and sends HANDOFF, then the 94 operation rows once (0x85
     PROBE_RESULTS, scan X15); each later CHALLENGE runs host_current and sends a fresh HANDOFF; STOP stops the
     composition (the event owner's fenced stop, then the roles) and sends TERMINAL. An event owner that latches a
     terminal code while the bootstrap waits sends TERMINAL with that code at once, after the bounded stop;
  6. MEASURE (Tasks 16a, 16b-1; contract S11): no gate composition, no capability and no admission key; measure.main
     runs the fixed items M01..M28 over this bootstrap's port, the measurement port and topology's own modules, one
     MEASUREMENT record each, then TERMINAL with the code MEASURED (scan X16, X30; rulings S2-R59, S2-R60). Between M05
     and M06 it runs topology's sealed measurement composition over these native ports, with the proxy policy built for
     the measurement-only key topology mints (S2-R60 Q1, Q2; S2-R67);
  7. PID 1 (ruling Q10): at the admission and at each current check, the children of PID 1's tasks must be exactly
     the owned helpers, else ORPHAN_REPARENTED.
TERMINAL is {version:1, code, generation, lostCount, cleanupStatus, currentChecks}: code is the event owner's latched
code when it has one, STOPPED only for a clean stop at generation 1, else the failure (Task 4 carry M3); generation
and lostCount are the composition's event_state(); cleanupStatus is PROVEN iff the composition's stop_owned returned
STOPPED, else UNCERTAIN (scan X30). A code is at most 48 characters with one outside [A-F0-9] (Task 12 review m6). Then
FD3 is drained (tcdrain, review m7) and reboot(LINUX_REBOOT_CMD_POWER_OFF) runs (ruling Q8); PID 1 never exits.

INIT's proxyPolicy is exactly {origins, firstSequence, aggregateBytes, idleTimeoutMs, runTimeoutMs}, each value under
the proxy module's own bounds (Task 12b, R-12b-5); the proxy runtime identity is the proxy program's pin (R-12b-4).

Only a GATE INIT carries capabilityHex; a MEASURE INIT that carries one is INIT_DENIED (S2-R60 Q2; S2-R74). The
capability is never written into any record. No process is forked here.
"""
from dataclasses import dataclass, field
import importlib.util
import json
import pathlib
import re
import struct
import sys

# Linux 6.8 ABI values (coverage v2); abi_coverage_test binds each name (BOOTSTRAP_ABI_CONSTANTS).
_O_RDONLY = 0  # include/uapi/asm-generic/fcntl.h:20
_O_NOFOLLOW = 0o100000  # arch/arm64/include/uapi/asm/fcntl.h:24
_O_CLOEXEC = 0o2000000  # include/uapi/asm-generic/fcntl.h:63
_TIOCEXCL = 0x540C  # include/uapi/asm-generic/ioctls.h:31
_TCSAFLUSH = 2  # include/uapi/asm-generic/termbits.h:147
_CLOCK_REALTIME = 0  # include/uapi/linux/time.h:49
_LINUX_REBOOT_MAGIC1 = 0xfee1dead  # include/uapi/linux/reboot.h:9
_LINUX_REBOOT_MAGIC2 = 672274793  # include/uapi/linux/reboot.h:10
_LINUX_REBOOT_CMD_POWER_OFF = 0x4321FEDC  # include/uapi/linux/reboot.h:33

# R13 layout (LP64 AArch64): struct __kernel_timespec, include/uapi/linux/time_types.h:7-10, two 64-bit signed words.
_TIMESPEC = '<qq'

# Descriptor plan and bootstrap policy (abi_coverage_test BOOTSTRAP_POLICY_LITERALS).
_STDIO_DESCRIPTORS = (0, 1, 2)
_SERIAL_FD = 3
_HELD_FD = 4
_ROLE_COMMAND_FD = 3
_ROLE_RESULT_FD = 4
_MS_PER_SECOND = 1000
_NS_PER_MS = 1000000
_HOST_RECORD_WAIT_MS = 10000
_STOP_CLEANUP_MS = 60000
_SMALL_FILE_LIMIT = 65536
_SCHEMA_LIMIT = 1048576
_PROTOCOL_VERSION = 1
_EXIT_STOPPED = 0
_EXIT_UNAVAILABLE = 78
_SAFE_INTEGER = 9007199254740991

# Fixed names and paths.
_HERE = pathlib.Path(__file__).resolve()
_DEV_NULL = '/dev/null'
_NULL_FLAGS = _O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW
_READ_FLAGS = _O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW
_BUILD_EPOCH = str(_HERE.with_name('build-epoch.json'))
_TOOLING = _HERE.parent.parent
_MANIFEST_SCHEMA = str(_TOOLING / 'appliance/manifest.schema.json')
_TOPOLOGY = _HERE.with_name('topology.py')
_MEASURE = _HERE.with_name('measure.py')
_PROBE_FIXTURES = _TOOLING / 'tests/guest/probe_fixtures.py'
_PID1_TASKS = '/proc/1/task'
_BOOTSTRAP_ARGV = ('bootstrap',)
_MODES = ('GATE', 'MEASURE')
_PROFILE = 'NETWORKLESS_V1'
_INIT_KEYS = frozenset(('version', 'mode', 'profile', 'capabilityHex', 'binding', 'bootstrapComposition',
                        'runtimeIdentity', 'proxyPolicy', 'receiverInventory', 'programPins', 'hostWallMs'))
_MEASURE_INIT_KEYS = _INIT_KEYS - {'capabilityHex'}   # a MEASURE INIT carries no capability (S2-R60 Q2; S2-R74)
_RUNTIME_KEYS = frozenset(('libcPath', 'libcSHA256', 'imageSHA256'))
_PROXY_KEYS = frozenset(('origins', 'firstSequence', 'aggregateBytes', 'idleTimeoutMs', 'runTimeoutMs'))
_ORIGIN_NAMES = ('FRONTEND', 'BACKEND')
# A completed probe epoch's row (Task 9 carry) and the PROBE_RESULTS row taken from it (scan X15; contract S7).
_EPOCH_ROW = ('operation', 'attempted', 'denied', 'receiverDelta', 'basis', 'receiverBasis')
_PROBE_RESULT_KEYS = ('operation', 'basis', 'denied')
_ORIGIN_SCHEME = 'https://'
_HEX64 = re.compile('[0-9a-f]{64}')
_HEX32 = re.compile('[0-9a-f]{32}')
_DECIMAL = re.compile('[1-9][0-9]{0,9}')
# The TERMINAL code's bound: confinement's one failure-code rule (confinement.failure_code; Task 16b-1 fix round 1,
# review m9) within the host's 48 bytes (BootstrapSerial.swift, the guest's code rule).
_TERMINAL_CODE_LIMIT = 48


def _load(name, target):
    """The module at TARGET under NAME, loaded once; a module already registered under NAME must be that file."""
    target = pathlib.Path(target).resolve()
    module = sys.modules.get(name)
    if module is not None:
        if pathlib.Path(getattr(module, '__file__', '')).resolve() != target:
            raise ImportError('fixed dependency identity mismatch')
        return module
    spec = importlib.util.spec_from_file_location(name, target)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


frames = _load('_acceptance_bootstrap_serial_frames', _HERE.with_name('serial_frames.py'))


class BootstrapError(Exception):
    """A finite bootstrap code; it never carries INIT data."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _code(error, confinement):
    """ERROR's finite code, or BOOTSTRAP_FAILED for anything that is not one. A code is CONFINEMENT's failure code
    (failure_code) of at most 48 characters, at least one outside [A-F0-9] (Task 12 review m6, S2-R38), so no hex value
    (an upper-cased key or capability, or a prefix of one) is ever echoed into a record."""
    text = getattr(error, 'code', None)
    if type(text) is not str:
        args = getattr(error, 'args', ())
        text = args[0] if len(args) == 1 and type(args[0]) is str else None
    return text if confinement.failure_code(text, _TERMINAL_CODE_LIMIT) else 'BOOTSTRAP_FAILED'


def _require(condition, code):
    if not condition:
        raise BootstrapError(code)


def _strict(raw):
    """The JSON object RAW holds exactly in canonical form, or None."""
    try:
        return frames.body_value(raw)
    except frames.TransportError:
        return None


def _document(raw):
    """The JSON object of a shipped document (ASCII, no duplicate key, no float or constant; any layout), or None."""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate key')
            result[key] = value
        return result
    def forbidden(_text):
        raise ValueError('number')
    try:
        value = json.loads(raw.decode('ascii'), object_pairs_hook=pairs, parse_float=forbidden,
                           parse_constant=forbidden)
    except (ValueError, UnicodeError, RecursionError, AttributeError):
        return None
    return value if type(value) is dict else None


@dataclass(frozen=True)
class _Init:
    mode: str
    binding: object
    capability: bytes = field(repr=False)
    composition: dict = field(repr=False)
    runtime: dict = field(repr=False)
    proxy: dict = field(repr=False)
    inventory: dict = field(repr=False)
    pins: dict = field(repr=False)
    host_wall_ms: int


@dataclass(frozen=True)
class _Ports:
    config: object
    events: object
    observation: object
    devices: object
    observations: object
    authority: object
    fixtures: object


class _GuestClock:
    """(wall ms, monotonic ms) from the bootstrap port: the one clock of the topology authority, the cleanup budget,
    the probe epoch and the serial records."""
    def __init__(self, calls):
        self._calls = calls

    def sample(self):
        return self._calls.wall_ms(), self._calls.monotonic_ms()


class _SerialClock:
    """The serial records' clock: only its monotonic half is read (serial_frames), so the transport never reads the
    wall clock, set or not."""
    def __init__(self, calls):
        self._calls = calls

    def sample(self):
        return None, self._calls.monotonic_ms()


class _UnusedSource:
    """The role, probe and proxy sources select_native_topology requires; the composition reads none of them."""
    def __init__(self, error):
        self._error = error

    def collect(self, _authority):
        raise self._error('ADAPTER_DENIED')

    def cleanup_owned(self, _owned):
        raise self._error('ADAPTER_DENIED')

    def execute(self, _identifier):
        raise self._error('ADAPTER_DENIED')

    def observe(self, _value):
        raise self._error('ADAPTER_DENIED')


def _proxy_entry(roles, binding, budget, vsock_key):
    """The PROXY child starts on its v2 initializer, which the composition writes on its FD3 before this call; the
    entry starts nothing and returns no proxy object (E4, R11)."""
    return None


def _proxy_handoff(uid):
    """The proxy policy's handoff check: the PROXY role, its uid, command FD3 and result FD4 (confinement.role_fds)."""
    expected = ('PROXY', uid, _ROLE_COMMAND_FD, _ROLE_RESULT_FD)
    return lambda *handoff: handoff == expected


def _latched(composition):
    """The event owner's latched code (None before compose, before install or while healthy; STOPPED after a clean
    stop), through the composition's read-only accessor (S2-R38 m1)."""
    return None if composition is None else composition.latched_code()


def _owned_helpers(kernel):
    """The pids this PID 1 owns as direct children: each live owned helper of the kernel port (its read-only
    accessor, S2-R38 m1)."""
    return kernel.owned_helpers()


class Bootstrap:
    """One bootstrap run over CALLS, the bootstrap port (LinuxBootstrapCalls natively)."""
    def __init__(self, calls):
        self.calls = calls
        self.topology = _load('_acceptance_bootstrap_topology', _TOPOLOGY)
        self.confinement_module = self.topology._CONFINEMENT
        self.probes = self.topology._PROBES
        self.fixtures_module = _load('_acceptance_bootstrap_probe_fixtures', _PROBE_FIXTURES)
        self.clock = _GuestClock(calls)
        self.transport = self.composition = self.kernel = self.preset_wall_ms = self.build_epoch_ms = None
        self.ports, self.pinned = (), ()
        self.current_checks, self.cleanup_status = 0, 'UNCERTAIN'

    # --- descriptors and the serial channel ----------------------------------------------------------------------
    def _descriptors(self):
        calls = self.calls
        for fd in _STDIO_DESCRIPTORS:
            _require(calls.is_null(fd), 'DESCRIPTORS_DENIED')
        _require(not calls.fd_open(_HELD_FD), 'DESCRIPTORS_DENIED')
        _require(calls.open(_DEV_NULL, _NULL_FLAGS) == _HELD_FD, 'DESCRIPTORS_DENIED')

    def _serial(self):
        calls = self.calls
        calls.ioctl(_SERIAL_FD, _TIOCEXCL)
        calls.tcsetattr(_SERIAL_FD, _TCSAFLUSH, calls.tcgetattr(_SERIAL_FD))
        calls.set_blocking(_SERIAL_FD, False)
        calls.set_inheritable(_SERIAL_FD, False)
        self.transport = frames.RecordTransport(frames.RecordReader(_SERIAL_FD, _SerialClock(calls), calls),
                                                _SERIAL_FD)

    def _send(self, kind, value):
        self.transport.send(kind, frames.canonical(value))

    # --- INIT, clock and pins ------------------------------------------------------------------------------------
    def _read_init(self):
        kind, body = self.transport.receive(_HOST_RECORD_WAIT_MS)
        _require(kind == frames.INIT, 'INIT_DENIED')
        value = frames.body_value(body)
        c = self.confinement_module
        try:
            # A GATE INIT has exactly _INIT_KEYS, as before; a MEASURE INIT the same keys without capabilityHex, so one
            # that carries a capability, of any value, is INIT_DENIED (S2-R60 Q2; Task 17 checkpoint review m5, S2-R74).
            _require(set(value) == (_INIT_KEYS if value.get('mode') == 'GATE' else _MEASURE_INIT_KEYS)
                     and type(value['version']) is int
                     and value['version'] == _PROTOCOL_VERSION and value['mode'] in _MODES
                     and value['profile'] == _PROFILE, 'INIT_DENIED')
            capability = None
            if value['mode'] == 'GATE':
                capability = value.pop('capabilityHex')
                _require(type(capability) is str and _HEX64.fullmatch(capability) is not None, 'INIT_DENIED')
                capability = bytes.fromhex(capability)
            binding = c.CompositionBinding.from_record(value['binding'])
            runtime, proxy, pins = value['runtimeIdentity'], value['proxyPolicy'], value['programPins']
            _require(type(runtime) is dict and set(runtime) == _RUNTIME_KEYS
                     and type(runtime['libcPath']) is str
                     and all(type(runtime[key]) is str and _HEX64.fullmatch(runtime[key]) is not None
                             for key in ('libcSHA256', 'imageSHA256')), 'INIT_DENIED')
            # Task 12b (R-12b-5): exactly five keys, each value under the proxy module's own grammar and bounds, so a
            # bad value is INIT_DENIED here, never ADMISSION_DENIED later in _compose. The proxy runtime identity is
            # not INIT's: _compose takes the proxy program's pin (R-12b-4).
            _require(type(proxy) is dict and set(proxy) == _PROXY_KEYS, 'INIT_DENIED')
            self.topology._PROXY.validate_policy_values(proxy['origins'], proxy['firstSequence'],
                                                        proxy['aggregateBytes'], proxy['idleTimeoutMs'],
                                                        proxy['runTimeoutMs'])
            _require(type(pins) is dict and set(pins) == set(c.PROGRAM_PATHS)
                     and all(type(digest) is str and _HEX64.fullmatch(digest) is not None
                             for digest in pins.values()), 'INIT_DENIED')
            wall = value['hostWallMs']
            _require(type(wall) is int and 0 <= wall <= _SAFE_INTEGER
                     and type(value['bootstrapComposition']) is dict
                     and type(value['receiverInventory']) is dict, 'INIT_DENIED')
        except (c.ConfinementError, self.topology._PROXY.ProxyError):
            raise BootstrapError('INIT_DENIED') from None
        return _Init(value['mode'], binding, capability, value['bootstrapComposition'], runtime, proxy,
                     value['receiverInventory'], pins, wall)

    def _build_epoch_ms(self):
        try:
            value = _strict(self.calls.read_file(_BUILD_EPOCH, _SMALL_FILE_LIMIT))
        except Exception:
            value = None
        _require(type(value) is dict and set(value) == {'buildEpochMs', 'version'}
                 and type(value['version']) is int and value['version'] == _PROTOCOL_VERSION
                 and type(value['buildEpochMs']) is int and 0 < value['buildEpochMs'] <= _SAFE_INTEGER,
                 'BUILD_EPOCH_UNAVAILABLE')
        return value['buildEpochMs']

    def _set_clock(self, init):
        """Set CLOCK_REALTIME from hostWallMs, refusing a value below the build epoch, before any expiry use."""
        self.build_epoch_ms = self._build_epoch_ms()
        _require(init.host_wall_ms >= self.build_epoch_ms, 'CLOCK_DENIED')
        self.calls.clock_settime(init.host_wall_ms)
        wall = self.clock.sample()[0]
        _require(type(wall) is int and wall >= init.host_wall_ms, 'CLOCK_DENIED')
        _require(wall < init.binding.expiresAtMs, 'BINDING_EXPIRED')

    def _native_kernel(self, init):
        """The sealed NativeKernelPort over INIT's runtime identity (scan X6), then the seven program pins."""
        c = self.confinement_module
        identity = c.GuestRuntimeIdentity(c.ProgramPin(c.PYTHON, init.pins[c.PYTHON]),
                                          c.ProgramPin(init.runtime['libcPath'], init.runtime['libcSHA256']),
                                          init.runtime['imageSHA256'])
        kernel = c.select_native_kernel('bootstrap-check', runtime_identity=identity,
                                        validate_runtime=lambda value: value if value is identity else None)
        pins = tuple(c.ProgramPin(path, init.pins[path]) for path in sorted(init.pins))
        try:
            held = kernel.b.pin_programs(pins)
        except (c.ConfinementError, OSError):
            raise BootstrapError('PIN_MISMATCH') from None
        for descriptor in held.values():
            kernel.b.os.close(descriptor)
        self.pinned = pins
        return kernel

    # --- ports and composition -----------------------------------------------------------------------------------
    def _authenticate_composition(self, record):
        """Scan X38 (Task 3 carry m1): INIT's record is the host-verified manifest's policy.bootstrapComposition.
        Before any event-source selection it must take its version, event source and reference digest from one
        position of the manifest schema's enums, the rule assemble.py and the Swift decoder enforce; no digest is
        spelled here. A v2-labelled record carrying the v1 digest is COMPOSITION_DENIED."""
        try:
            schema = _document(self.calls.read_file(_MANIFEST_SCHEMA, _SCHEMA_LIMIT))
        except Exception:
            raise BootstrapError('COMPOSITION_DENIED') from None
        try:
            fields = schema['definitions']['policy']['fields']['bootstrapComposition']['fields']
            _require(type(record) is dict and set(record) == set(fields), 'COMPOSITION_DENIED')
            positions = {}
            for key, rule in fields.items():
                values = rule['values']
                matches = [index for index, value in enumerate(values)
                           if type(value) is type(record[key]) and value == record[key]]
                _require(rule['type'] == 'enum' and len(matches) == 1, 'COMPOSITION_DENIED')
                positions[key] = matches[0]
            _require(positions['eventSource'] == positions['version']
                     and positions['referenceDigest'] == positions['version'], 'COMPOSITION_DENIED')
        except (KeyError, TypeError):
            raise BootstrapError('COMPOSITION_DENIED') from None
        return dict(record)

    def _select_ports(self, init, kernel):
        """The native ports through topology's own selectors; no capability-bearing object is built here."""
        t, c, p, f = self.topology, self.confinement_module, self.probes, self.fixtures_module
        platform_name, machine = self.calls.platform()
        record = self._authenticate_composition(init.composition)
        events = t.select_native_bootstrap_event_source(record, platform_name, machine, kernel=kernel)
        observation = t.select_native_topology_port(platform_name, machine, kernel=kernel)
        devices = observation.devices
        policy = f.ReceiverInventoryPolicy(init.inventory, init.binding)
        authority = f.NativeFixtureAuthority(kernel, self.transport, policy)
        config = c.BootstrapConfig(kernel, init.binding.runId, self.pinned)
        fixtures = p.NativeProbeFixtures(c, kernel, config, authority)
        fixtures.receivers, fixtures.clock = authority.receivers, self.clock
        unused = _UnusedSource(t.TopologyError)
        observations = t.select_native_topology(observation, unused, devices, unused, unused, platform_name, machine)
        self.ports = (kernel, events, observation, devices, observations, authority, fixtures)
        return _Ports(config, events, observation, devices, observations, authority, fixtures)

    def _proxy_policy(self, init, vsock_key):
        """The PROXY child's NativeAdmissionPolicy for INIT under VSOCK_KEY: the GATE's key is derived from INIT's
        capability (_compose), MEASURE's is topology's measurement-only key (S2-R60 Q2, S2-R67 R4)."""
        t, c, binding, proxy = self.topology, self.confinement_module, init.binding, init.proxy
        origins = tuple((name, proxy['origins'][name]) for name in _ORIGIN_NAMES)
        run = t._PROXY.RunBinding(binding.runId, vsock_key, binding.expiresAtMs, proxy['firstSequence'],
                                  binding.manifestDigest, binding.configIdentity, origins)
        # Task 12b (R-12b-4): the proxy runtime identity is the proxy program's S2-D20 pin, which pin_programs has
        # enforced against the installed file; the native PROXY child compares it with its own program digest.
        return t._PROXY.qualify_native_admission(
            run, {name: url[len(_ORIGIN_SCHEME):] for name, url in origins}, proxy['aggregateBytes'],
            proxy['idleTimeoutMs'], proxy['runTimeoutMs'], runtime_identity=init.pins[c.ARGV['PROXY'][1]],
            role_policy_identity=binding.rolePolicyDigest, handoff_validator=_proxy_handoff(c.UIDS['PROXY']))

    def _compose(self, init, kernel, ports):
        """GATE only: the proxy policy, the topology authority (it holds the capability) and the inert composition."""
        t, c, binding = self.topology, self.confinement_module, init.binding
        policy = self._proxy_policy(init, c.derive_channel_key(init.capability, 'vsock-stream'))
        launches = tuple(c.prepare_role(role, c.RoleConfig(ports.config, c.role_fds(role, binding.runId)))
                         for role in c.UIDS)
        expected = t.qualify_topology_authority(
            run_id=binding.runId, manifest_identity=binding.manifestDigest, config_identity=binding.configIdentity,
            expires_at=binding.expiresAtMs, capability=init.capability, role_launches=launches, proxy_policy=policy,
            clock=self.clock, appliance_recheck=kernel.b.check_appliance)
        return t.compose_bootstrap_v1(
            binding=binding, expected=expected, role_config=ports.config, fixtures=ports.fixtures,
            proxy_entry=_proxy_entry, observations=ports.observations, host_devices=ports.devices,
            events=ports.events, cleanup_budget=t.CleanupBudget(self.clock))

    # --- the GATE loop -------------------------------------------------------------------------------------------
    def _challenge(self, body):
        value = frames.body_value(body)
        _require(set(value) == {'challenge', 'version'} and type(value['version']) is int
                 and value['version'] == _PROTOCOL_VERSION and type(value['challenge']) is str
                 and _HEX32.fullmatch(value['challenge']) is not None, 'CHALLENGE_DENIED')
        return value['challenge']

    def _stop(self, body):
        _require(frames.body_value(body) == {'version': _PROTOCOL_VERSION}, 'STOP_DENIED')

    def _autonomous_code(self):
        latched = _latched(self.composition)
        if latched is not None and latched != 'STOPPED':
            return latched
        # S2-R38 m1: a composition that turned terminal with no latched owner code (or a STOPPED one) ends the wait
        # TOPOLOGY_FAILED.
        return 'TOPOLOGY_FAILED' if self.composition is not None and self.composition.terminal else None

    def _next_host_record(self, watch):
        """The next host record within _HOST_RECORD_WAIT_MS; while WATCH, a latched terminal ends the wait at once."""
        end = self.calls.monotonic_ms() + _HOST_RECORD_WAIT_MS
        while True:
            if watch:
                code = self._autonomous_code()
                if code is not None:
                    raise BootstrapError(code)
            remaining = end - self.calls.monotonic_ms()
            _require(remaining > 0, 'HOST_TIMEOUT')
            if self.transport.ready(remaining):
                return self.transport.receive(remaining)

    def _pid1_children(self):
        children = set()
        for task in self.calls.listdir(_PID1_TASKS):
            _require(type(task) is str and _DECIMAL.fullmatch(task) is not None, 'ORPHAN_REPARENTED')
            text = self.calls.read_file(_PID1_TASKS + '/' + task + '/children', _SMALL_FILE_LIMIT)
            for token in text.decode('ascii').split():
                _require(_DECIMAL.fullmatch(token) is not None, 'ORPHAN_REPARENTED')
                children.add(int(token))
        return children

    def _check_children(self):
        """Ruling Q10: PID 1 waits only on owned pids; any other child of PID 1 is terminal."""
        _require(self._pid1_children() == _owned_helpers(self.kernel), 'ORPHAN_REPARENTED')

    def _send_handoff(self, proof, challenge, previous):
        """A HANDOFF answers exactly CHALLENGE with a fresh capture: its sequence above the previous one (scan X21)."""
        payload = frames.body_value(proof.handoff.encode('ascii'))['payload']
        _require(payload.get('hostChallenge') == challenge and type(payload.get('sequence')) is int
                 and payload['sequence'] == proof.sequence
                 and (previous is None or payload['sequence'] > previous), 'HANDOFF_DENIED')
        self.transport.send(frames.HANDOFF, proof.handoff.encode('ascii'))
        return payload['sequence']

    def _probe_results(self):
        """Scan X15: the 94 {operation, basis, denied} rows of the completed epoch, in catalogue order, from its
        6-tuples (operation, attempted, denied, receiverDelta, basis, receiverBasis). The receiver fields are the
        host's own (Task 13/15)."""
        catalogue = [operation for case in self.probes.PROBES.values() for operation in case.operations]
        rows = [dict(zip(_EPOCH_ROW, row)) for _, case_rows in self.composition.probe_epoch_cases() for row in case_rows
                if type(row) is tuple and len(row) == len(_EPOCH_ROW)]
        _require([row['operation'] for row in rows] == catalogue
                 and all(type(row['denied']) is bool and type(row['basis']) is str for row in rows),
                 'PROBE_RESULTS_DENIED')
        return [{key: row[key] for key in _PROBE_RESULT_KEYS} for row in rows]

    def _gate(self, composition):
        self.composition = composition
        kind, body = self._next_host_record(False)
        _require(kind == frames.CHALLENGE, 'RECORD_DENIED')
        challenge = self._challenge(body)
        proof = composition.begin(challenge)
        self._check_children()
        sequence = self._send_handoff(proof, challenge, None)
        self._send(frames.PROBE_RESULTS, {'operations': self._probe_results(), 'version': _PROTOCOL_VERSION})
        while True:
            kind, body = self._next_host_record(True)
            if kind == frames.STOP:
                self._stop(body)
                return 'STOPPED'
            _require(kind == frames.CHALLENGE, 'RECORD_DENIED')
            challenge = self._challenge(body)
            proof = composition.host_current(challenge)
            self._check_children()
            sequence = self._send_handoff(proof, challenge, sequence)
            self.current_checks += 1

    # --- MEASURE ----------------------------------------------------------------------------------------------------
    def _measure(self, init, ports):
        """MEASURE (contract S11; rulings S2-R59, S2-R60, S2-R63 m5): the fixed items over this bootstrap's serial records
        module, its port, the measurement port and topology's own module instance, with the wall clock read before it
        was set (M01). measure.py is loaded here only, so a GATE run never imports it. Nothing here holds a capability
        (a MEASURE INIT carries none) or builds the gate composition, so no HANDOFF can be sent; TERMINAL follows with
        MEASURED.

        Task 16b-1 (S2-R60 Q1, Q2; S2-R67): COMPOSE builds topology's sealed measurement composition, under the seal
        measure.main mints, over this bootstrap's own native ports (the role config, the probe fixtures and their
        serial receiver channel) and the proxy policy for the measurement-only key topology mints; DEVICES is the
        native device source, for M20's accessor. Task 16b-2: the composition also gets the native event factory
        (ports.events), which it binds only once the roles wait, as the gate's does."""
        m, t = _load('_acceptance_bootstrap_measure', _MEASURE), self.topology
        def compose(seal):
            return t.MeasurementComposition(
                seal, binding=init.binding, role_config=ports.config, fixtures=ports.fixtures, proxy_entry=_proxy_entry,
                proxy_policy=lambda key: self._proxy_policy(init, key), cleanup_budget=t.CleanupBudget(self.clock),
                events=ports.events)
        m.main(self.transport, m.MeasurePorts(frames, self.calls, m.LinuxMeasureCalls(self.calls), t,
                                              self.preset_wall_ms, self.build_epoch_ms, compose, ports.devices))
        return 'MEASURED'

    # --- the run -------------------------------------------------------------------------------------------------
    def _session(self):
        init = self._read_init()
        if init.mode == 'MEASURE':
            # The mode holds no capability and no admission key: a MEASURE INIT carries none, and _read_init refused one
            # that did (S2-R60 Q2; S2-R74). M01 (scan X16): the wall clock before it is set, for the measurement dispatch.
            self.preset_wall_ms = self.clock.sample()[0]
        self._set_clock(init)
        self.kernel = self._native_kernel(init)
        ports = self._select_ports(init, self.kernel)
        if init.mode == 'MEASURE':
            return self._measure(init, ports)
        return self._gate(self._compose(init, self.kernel, ports))

    def _final_code(self, outcome):
        """Task 4 carry M3: the latched code first; STOPPED only for a clean stop at generation 1."""
        latched = _latched(self.composition)
        if latched is not None and latched != 'STOPPED':
            valid = self.confinement_module.failure_code(latched, _TERMINAL_CODE_LIMIT)
            return latched if valid else 'BOOTSTRAP_FAILED'
        if outcome == 'STOPPED':
            state = self._event_state()
            return ('STOPPED' if latched == 'STOPPED' and state is not None and state['generation'] == 1
                    else 'EVENT_SOURCE_TERMINAL')
        return outcome

    def _event_state(self):
        state = None if self.composition is None else self.composition.event_state()
        return state if type(state) is dict else None

    def _finish(self, outcome):
        status = None
        if self.composition is not None:
            try:
                receipt = self.composition.stop_owned(_STOP_CLEANUP_MS)
                status = receipt.get('status') if type(receipt) is dict else None
            except Exception:
                status = None
        self.cleanup_status = 'PROVEN' if status == 'STOPPED' else 'UNCERTAIN'
        code = self._final_code(outcome)
        state = self._event_state() or {}
        return {'cleanupStatus': self.cleanup_status, 'code': code, 'currentChecks': self.current_checks,
                'generation': state.get('generation'), 'lostCount': state.get('lostCount'),
                'version': _PROTOCOL_VERSION}

    def run(self):
        """One whole run; returns the TERMINAL code, or None when nothing was written. Never powers off itself."""
        try:
            self._descriptors()
            self._serial()
            self._send(frames.READY, {'version': _PROTOCOL_VERSION})
        except BaseException:
            return None
        try:
            outcome = self._session()
        except BaseException as error:
            outcome = _code(error, self.confinement_module)
        terminal = self._finish(outcome)
        try:
            self._send(frames.TERMINAL, terminal)
        except BaseException:
            pass
        return terminal['code']


def _power_off(calls):
    """Drain FD3, then reboot(LINUX_REBOOT_CMD_POWER_OFF) after TERMINAL (ruling Q8); if it fails or returns, park.

    The drain (Task 12 review m7, S2-R38) is termios tcdrain, TCSBRK on the tty: it waits until hvc has taken
    TERMINAL's bytes from its output buffer, so none is left for khvcd when the power-off runs. A failed drain still
    powers off."""
    try:
        calls.tcdrain(_SERIAL_FD)
    except BaseException:
        pass
    try:
        calls.reboot(_LINUX_REBOOT_CMD_POWER_OFF)
    except BaseException:
        pass
    calls.park()


def _park_without_port():
    """Block forever when no port could be built: PID 1 must not exit."""
    import select
    while True:
        try:
            select.select([], [], [])
        except BaseException:
            pass


def main(argv, calls=None):
    """The bootstrap: exactly argv ('bootstrap',), as PID 1 of a Linux guest; anything else exits 78 with no effect.
    It returns only when the port's park returns (offline tests): 0 after a clean STOPPED run, else 78."""
    if tuple(argv) != _BOOTSTRAP_ARGV:
        return _EXIT_UNAVAILABLE
    if calls is None:
        import os
        if sys.platform != 'linux' or os.getpid() != 1:
            return _EXIT_UNAVAILABLE
        try:
            calls = LinuxBootstrapCalls()
        except BaseException:
            return _park_without_port()
    code = None
    try:
        code = Bootstrap(calls).run()
    except BaseException:
        code = None
    _power_off(calls)
    return _EXIT_STOPPED if code == 'STOPPED' else _EXIT_UNAVAILABLE


class LinuxBootstrapCalls:
    """The production port: the pinned Python's os, termios, fcntl, select and time, and libc's syscall(2) through
    ctypes for clock_settime(2) and reboot(2). Building it opens nothing; each method raises on failure. It is also the
    serial records' SerialIO port (wait, read, write on the non-blocking FD3)."""

    def __init__(self):
        import ctypes, fcntl, os, select, stat, termios, time
        self._ctypes, self._fcntl, self._os, self._select = ctypes, fcntl, os, select
        self._stat, self._termios, self._time = stat, termios, time
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._libc.syscall.restype = ctypes.c_long

    def syscall(self, number, *args):
        ct = self._ctypes
        values = [ct.c_char_p(value) if type(value) is bytes else ct.c_void_p(value) if value is None
                  else ct.c_ulong(value) for value in args]
        result = self._libc.syscall(ct.c_long(number), *values)
        if result < 0:
            code = ct.get_errno()
            raise OSError(code, self._os.strerror(code))
        return result

    def is_null(self, fd):
        observed, null = self._os.fstat(fd), self._os.stat(_DEV_NULL)
        return self._stat.S_ISCHR(observed.st_mode) and observed.st_rdev == null.st_rdev

    def fd_open(self, fd):
        try:
            self._os.fstat(fd)
        except OSError:
            return False
        return True

    def open(self, path, flags):
        return self._os.open(path, flags)

    def ioctl(self, fd, request):
        self._fcntl.ioctl(fd, request)

    def tcgetattr(self, fd):
        return self._termios.tcgetattr(fd)

    def tcsetattr(self, fd, when, attributes):
        self._termios.tcsetattr(fd, when, attributes)

    def set_blocking(self, fd, blocking):
        self._os.set_blocking(fd, blocking)

    def set_inheritable(self, fd, inheritable):
        self._os.set_inheritable(fd, inheritable)

    def wait(self, fd, writable, timeout_ms):
        poller = self._select.poll()
        poller.register(fd, self._select.POLLOUT if writable else self._select.POLLIN)
        return bool(poller.poll(timeout_ms))

    def read(self, fd, size):
        return self._os.read(fd, size)

    def write(self, fd, data):
        return self._os.write(fd, data)

    def clock_settime(self, wall_ms):
        timespec = struct.pack(_TIMESPEC, wall_ms // _MS_PER_SECOND, wall_ms % _MS_PER_SECOND * _NS_PER_MS)
        self.syscall(112, _CLOCK_REALTIME, timespec)

    def wall_ms(self):
        return self._time.time_ns() // _NS_PER_MS

    def monotonic_ms(self):
        return self._time.monotonic_ns() // _NS_PER_MS

    def read_file(self, path, limit):
        fd = self._os.open(path, _READ_FLAGS)
        try:
            data = bytearray()
            while len(data) <= limit:
                part = self._os.read(fd, limit + 1 - len(data))
                if not part:
                    return bytes(data)
                data.extend(part)
            raise OSError('file limit')
        finally:
            self._os.close(fd)

    def listdir(self, path):
        return self._os.listdir(path)

    def platform(self):
        return sys.platform, self._os.uname().machine

    def tcdrain(self, fd):
        self._termios.tcdrain(fd)

    def reboot(self, command):
        self.syscall(142, _LINUX_REBOOT_MAGIC1, _LINUX_REBOOT_MAGIC2, command, None)

    def park(self):
        while True:
            try:
                self._select.select([], [], [])
            except BaseException:
                pass
