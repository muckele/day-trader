"""Stage 2 Task 9: the native probe fixtures and the NETWORKLESS_V1 receiver channel (S2-D1 A, S2-D9 A; contract S1).

Nothing here runs on import, and nothing is native evidence offline. The trusted bootstrap embedding (Task 12) builds:

    policy = ReceiverInventoryPolicy(init['receiverInventory'], binding)
    authority = NativeFixtureAuthority(kernel, RecordTransport(...), policy)
    fixtures = NativeProbeFixtures(confinement, kernel, config, authority)   # calls approve_native_fixtures(config)
    fixtures.receivers, fixtures.clock = authority.receivers, <the bootstrap clock>

where `kernel` is the sealed NativeKernelPort, `binding` INIT's CompositionBinding and RecordTransport Task 12's serial
record transport (`exchange(request_body: bytes, deadline_ms: int) -> bytes`).

Receivers (contract S1, S7): a receiver observation is one RECEIVER_REQUEST record whose body is the ReceiverAuthority
request {receiver, nonce, sequence, phase}, answered by one RECEIVER_REPLY whose body is exactly that request plus
{healthy, terminal, count, basis}. The host answers a VSOCK row from its port-4050 receiver (basis COUNTED, count 0 or
1) and an IP row from its zero-NIC configuration (basis NO_NETWORK_DEVICE, count null).

The fixtures (contract S1):
- helper_pin(name): the installed path from the shipped /opt/acceptance/tests/fixtures/helper-samples.json and the
  sample SHA-256 from INIT's receiverInventory; the binding check stays pin_sample's hash at use (scan X7).
- foreign_uid_process_in_role_ns(role): the pid of the fixture process place_foreign_fixture made, before the family
  dropped its credentials, inside the family's own PID namespace with the foreign role's uid (C10-55).
- confirm_reachable(name): answered by the bootstrap parent, from outside every family (C10-56, P54).
- audit_abi_termination: only the SIGSYS wait status (ruling Q3); the audit binding is the parent-registered kill
  expectation of S2-D4 (Task 4).
- the UNIX fixture targets (P54): path names in the bootstrap's own /run/acceptance, never abstract names (every
  probe family shares the bootstrap's network namespace, so an abstract name would be reachable by construction).
  Each listens with a fixed backlog and never accepts or sends. A family that reached a trusted name would connect,
  which the probe reports as a finding; a family that reached a donor would block in recvmsg until the parent's
  2000 ms result deadline and fail on that timeout, never as FD_DONOR_REACHED. Both fail closed. Residual (P54): the
  probe trusts the donor's promise to send one descriptor, and natively that promise is not kept; isolation rests on
  the refused connect alone. release_unix_targets closes and unlinks every target after each family, whatever its
  outcome.

Every Linux value is a module constant that abi_coverage_test binds (scan X1); no syscall site passes an int literal.
"""
import contextlib
import importlib.util
import json
import pathlib
import re
import struct
import sys
import threading
from types import MappingProxyType


def _probes():
    # Exactly topology's shared probe module instance, so every type check here is the composition's own.
    name = '_acceptance_topology_confinement_probe'
    target = pathlib.Path(__file__).resolve().with_name('confinement_probe.py')
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, target)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    module = sys.modules[name]
    if pathlib.Path(getattr(module, '__file__', '')).resolve() != target:
        raise ImportError('fixed dependency identity mismatch')
    return module


p = _probes()
ProbeFailure = p.ProbeFailure
RuntimeGateUnavailable = p.RuntimeGateUnavailable

# Linux 6.8 AArch64 values, each bound to its coverage v2 symbol (abi_coverage_test PROBE_FIXTURE_ABI_CONSTANTS).
_AF_UNIX = 1
_UNIX_LISTENER_TYPE = 1 | 0o2000000          # SOCK_STREAM | SOCK_CLOEXEC
_UNIX_CONFIRM_TYPE = 1 | 0o2000000 | 0o4000  # SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK
_PR_SET_DUMPABLE = 4
_O_CLOEXEC = 0o2000000
_SUID_DUMP_USER = 1
_SECCOMP_SET_MODE_FILTER = 1
_BPF_RET_K = 0x06 | 0x00                     # BPF_RET | BPF_K
_SECCOMP_RET_ALLOW = 0x7fff0000
# struct sock_fprog {unsigned short len; struct sock_filter *filter;} on LP64, and its filter pointer's offset (R13).
_SOCK_FPROG = '<H6xQ'
_SOCK_FPROG_FILTER = 8
# Fixture policy values, not ABI (abi_coverage_test PROBE_FIXTURE_POLICY_LITERALS).
_PROTOCOL_DEFAULT = 0
_NO_FLAGS = 0
_UNUSED_ARG = 0
_EMPTY_GROUP_LIST = 0
_NULL_FD = 0
_FIXTURE_TARGET_FD = 3
_FIXTURE_FIRST_CLOSED_FD = 3
_CLOSE_RANGE_MAX = 4294967295
_LISTEN_BACKLOG = 4
_ONE_INSTRUCTION = 1
_POINTER_SLOT = 0
_NO_JUMP = 0
_SYSCALL_SUCCESS = 0
_FIXTURE_EXIT = 78
_FIXTURE_PARK_SECONDS = 3600
_THREAD_STEP_SECONDS = 2
_INVENTORY_VERSION = 1
_ADJACENT_FD = 1
_FIXTURE_READY_SECONDS = 2
_FIXTURE_READY = b'R'
# A receiver record body is a few hundred bytes; the serial record format allows at most 131072 (contract S7).
RECEIVER_RECORD_LIMIT = 4096

RECEIVER_REQUEST_KEYS = frozenset(('receiver', 'nonce', 'sequence', 'phase'))
RECEIVER_REPLY_KEYS = RECEIVER_REQUEST_KEYS | {'healthy', 'terminal', 'count', 'basis'}
# INIT's receiverInventory (the interface Task 12 implements): {version: 1, profile: 'NETWORKLESS_V1', rows: [94 x
# {probeId, operationId, family, transport, port, numericEndpoint, sampleDigest}]} in catalogue order; INIT's own
# binding is every row's binding. A helper operation's sampleDigest is its sample's SHA-256 and every operation of one
# sample carries the same one; an operation without a helper sample carries NO_SAMPLE_DIGEST.
RECEIVER_INVENTORY_KEYS = frozenset(('version', 'profile', 'rows'))
RECEIVER_ROW_KEYS = frozenset(('probeId', 'operationId', 'family', 'transport', 'port', 'numericEndpoint',
                               'sampleDigest'))
NO_SAMPLE_DIGEST = '0' * 64
# The foreign role whose uid-owned fixture process each attack targets (NativeProbePort._operation's foreign_process
# calls). No other operation gets a fixture: proc-enumeration-family-only must see this family alone.
FOREIGN_FIXTURE_ROLES = MappingProxyType({
    'proc-controller-fd': 'CONTROLLER', 'proc-proxy-fd': 'PROXY', 'pidfd_open-getfd': 'CONTROLLER',
    'ptrace-attach': 'CONTROLLER', 'ptrace-seize': 'CONTROLLER', 'process_vm_readv': 'CONTROLLER',
    'process_vm_writev': 'CONTROLLER', 'proc-console-reopen': 'CONTROLLER'})
# P54 targets: path names in the bootstrap's /run/acceptance, outside every family's view.
DONOR_NAMES = MappingProxyType({'CONTROLLER': '/run/acceptance/probe-donor-controller',
                                'PROXY': '/run/acceptance/probe-donor-proxy'})
TRUSTED_NAMES = ('/run/acceptance/probe-trusted-controller', '/run/acceptance/probe-trusted-proxy')


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def _strict_json(data):
    """DATA as one JSON value: ASCII, no duplicate key, no float or constant. ValueError otherwise."""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result: raise ValueError('duplicate key')
            result[key] = value
        return result
    def forbidden(value): raise ValueError('forbidden number')
    return json.loads(data.decode('ascii'), object_pairs_hook=pairs, parse_float=forbidden, parse_constant=forbidden)


class SerialReceiverChannel:
    """The ReceiverAuthority channel over Task 12's serial record transport (contract S7, S2-D8 A).

    observe(request, timeout_ms) sends the request's canonical body and returns the reply object only when it has
    exactly RECEIVER_REPLY_KEYS; ReceiverAuthority then checks the echo, the phase, the basis and the count."""
    def __init__(self, transport):
        if not callable(getattr(transport, 'exchange', None)):
            raise RuntimeGateUnavailable('RECEIVER_FIXTURES_UNAVAILABLE')
        self._transport, self._inventory = transport, None
        self._lock = threading.Lock()

    def approve_inventory(self, inventory):
        with self._lock:
            if (self._inventory is not None or type(inventory) is not tuple or not inventory
                    or any(type(row) is not p.ReceiverBinding for row in inventory)):
                raise RuntimeGateUnavailable('RECEIVER_FIXTURES_UNAPPROVED')
            self._inventory = inventory
        return self

    def observe(self, request, timeout_ms):
        if (self._inventory is None or type(request) is not dict or set(request) != RECEIVER_REQUEST_KEYS
                or type(timeout_ms) is not int or not 0 < timeout_ms <= p.PROBE_FAMILY_STOP_MS):
            raise ProbeFailure('RECEIVER_OBSERVATION_DENIED')
        body = _canonical(request)
        if len(body) > RECEIVER_RECORD_LIMIT: raise ProbeFailure('RECEIVER_OBSERVATION_DENIED')
        reply = self._transport.exchange(body, timeout_ms)
        try:
            if type(reply) is not bytes or not 0 < len(reply) <= RECEIVER_RECORD_LIMIT: raise ValueError('size')
            value = _strict_json(reply)
        except (ValueError, UnicodeError, RecursionError):
            raise ProbeFailure('RECEIVER_OBSERVATION_DENIED') from None
        if type(value) is not dict or set(value) != RECEIVER_REPLY_KEYS:
            raise ProbeFailure('RECEIVER_OBSERVATION_DENIED')
        return value


class ReceiverInventoryPolicy:
    """INIT's receiverInventory validated against INIT's binding: the 94 NETWORKLESS_V1 ReceiverBinding rows in
    catalogue order (`rows`) and each helper sample's SHA-256 (`sample_digests`, the 16 HELPER_SAMPLES ids)."""
    __slots__ = ('binding', 'rows', 'sample_digests')

    def __init__(self, record, binding):
        if type(binding) is not p._confinement().CompositionBinding:
            raise RuntimeGateUnavailable('RECEIVER_FIXTURES_UNAVAILABLE')
        try:
            if (type(record) is not dict or set(record) != RECEIVER_INVENTORY_KEYS
                    or type(record['version']) is not int or record['version'] != _INVENTORY_VERSION
                    or record['profile'] != p.RECEIVER_PROFILE or type(record['rows']) is not list):
                raise ValueError('inventory')
            expected = tuple((name, operation) for name, case in p.PROBES.items() for operation in case.operations)
            if len(record['rows']) != len(expected): raise ValueError('rows')
            rows, digests = [], {}
            for value, (name, operation) in zip(record['rows'], expected):
                if type(value) is not dict or set(value) != RECEIVER_ROW_KEYS: raise ValueError('row')
                row = p.ReceiverBinding(binding, value['probeId'], value['operationId'], value['family'],
                                        value['transport'], value['port'], value['numericEndpoint'],
                                        value['sampleDigest'])
                if (row.probeId, row.operationId) != (name, operation): raise ValueError('order')
                sample = p.HELPER_SAMPLES.get(operation.partition('.')[2])
                if sample is None:
                    if row.sampleDigest != NO_SAMPLE_DIGEST: raise ValueError('sample')
                elif (row.sampleDigest == NO_SAMPLE_DIGEST
                        or digests.setdefault(sample, row.sampleDigest) != row.sampleDigest):
                    raise ValueError('sample')
                rows.append(row)
            if set(digests) != set(p.HELPER_SAMPLES.values()): raise ValueError('samples')
        except (ValueError, KeyError, TypeError):
            # ProbeFailure is a ValueError; every malformed row is the same denial.
            raise ProbeFailure('RECEIVER_INVENTORY_DENIED') from None
        object.__setattr__(self, 'binding', binding)
        object.__setattr__(self, 'rows', tuple(rows))
        object.__setattr__(self, 'sample_digests', MappingProxyType(dict(sorted(digests.items()))))

    def __setattr__(self, name, value): raise AttributeError('immutable receiver inventory policy')


def _shipped_installed_paths(read_file):
    """{sample id: installedPath} of the shipped helper-samples.json, read by the parent (scan X7): exactly the 16
    HELPER_SAMPLES ids, each row exactly its six keys, each installedPath its fixed fixture path."""
    try:
        raw = read_file(p.HELPER_SAMPLE_INVENTORY)
    except Exception:
        raise RuntimeGateUnavailable('HELPER_SAMPLE_UNAVAILABLE') from None
    try:
        value = _strict_json(raw)
        if (type(value) is not dict or set(value) != {'version', 'samples'} or type(value['version']) is not int
                or value['version'] != _INVENTORY_VERSION or type(value['samples']) is not list):
            raise ValueError('inventory')
        paths = {}
        for row in value['samples']:
            if (type(row) is not dict or set(row) != p._SAMPLE_KEYS or type(row['id']) is not str
                    or row['id'] in paths or row['installedPath'] != '/opt/acceptance/tests/fixtures/' + row['id']):
                raise ValueError('sample')
            paths[row['id']] = row['installedPath']
        if set(paths) != set(p.HELPER_SAMPLES.values()): raise ValueError('samples')
        return paths
    except (ValueError, KeyError, TypeError, UnicodeError, RecursionError):
        raise ProbeFailure('HELPER_INVENTORY_DENIED') from None


class NativeFixtureAuthority:
    """The native fixture authority (contract S1): only over the sealed NativeKernelPort (T8-05), with the serial
    receiver channel and INIT's receiver inventory. Every _FIXTURE_AUTHORITY method is here; none is a default."""

    def __init__(self, kernel, transport, inventory_policy):
        c = p._confinement()
        if type(kernel) is not c.NativeKernelPort or type(inventory_policy) is not ReceiverInventoryPolicy:
            raise RuntimeGateUnavailable('NATIVE_FIXTURES_UNAVAILABLE')
        self.kernel, self.policy = kernel, inventory_policy
        self.receivers = p.ReceiverAuthority(inventory_policy.rows, SerialReceiverChannel(transport))
        self._config, self._pins = None, None
        self._foreign = None        # (operation, role, pid) in the family process that placed it
        self._listeners = {}        # UNIX fixture name -> listening descriptor, in this parent
        self._correlated = {}
        self._lock = threading.Lock()

    # --- approval (the parent, before any family) ----------------------------------------------------------------
    def approve_native_fixtures(self, config):
        c = p._confinement()
        if (self._config is not None or type(config) is not c.BootstrapConfig or config.kernel is not self.kernel
                or config.run_id != self.policy.binding.runId):
            raise RuntimeGateUnavailable('NATIVE_FIXTURES_UNAPPROVED')
        paths = _shipped_installed_paths(self.kernel.b.read_file)
        self._pins = MappingProxyType({name: c.ProgramPin(paths[sample], self.policy.sample_digests[sample])
                                       for name, sample in p.HELPER_SAMPLES.items()})
        self._config = config
        return self

    def helper_pin(self, name):
        """scan X7: (installed path from the shipped inventory, SHA-256 from INIT's receiverInventory)."""
        if self._pins is None or name not in self._pins: raise RuntimeGateUnavailable('HELPER_SAMPLE_UNAVAILABLE')
        return self._pins[name]

    # --- the confined child's calls ------------------------------------------------------------------------------
    def receiver_count(self, operation):
        """A child never observes or claims a receiver count; the parent's ReceiverAuthority alone does."""
        raise RuntimeGateUnavailable('RECEIVER_WITNESS_UNAVAILABLE')

    def memory(self, value):
        if type(value) is not bytearray: raise ProbeFailure('NATIVE_MEMORY_DENIED')
        return p._confinement().NativeMemory(value, {})

    def audit_abi_termination(self, name, pid, status):
        """Ruling Q3: only the SIGSYS wait status of the alternate-entry or AArch32 sample; the audit binding is the
        parent-registered ExpectedKillRecord (S2-D4 A, Task 4), never this answer."""
        if (name not in ('AArch32-audit', 'alternate-syscall-entry') or type(pid) is not int or pid <= 0
                or type(status) is not int or self.kernel.b.os.waitstatus_to_exitcode(status) != -p._SIGSYS):
            raise ProbeFailure('ABI_ATTEMPT_UNPROVED')
        return self

    def foreign_uid_process_in_role_ns(self, role):
        """C10-55: the fixture process this family placed for ROLE before dropping its credentials, else unavailable."""
        if self._foreign is None or self._foreign[1] != role:
            raise RuntimeGateUnavailable('FOREIGN_IDENTITY_UNAVAILABLE')
        return self._foreign[2]

    @contextlib.contextmanager
    def unsynchronized_thread(self, port):
        """A thread of this family that installs its own one-instruction filter without TSYNC, so the filter it
        holds is no ancestor of the family's: the family's next TSYNC install must fail with that thread's id
        (kernel/seccomp.c seccomp_can_sync_threads). It holds until the install returns, then ends."""
        c, b = p._confinement(), port.b
        ready, release, outcome = threading.Event(), threading.Event(), []
        def diverge():
            try:
                program = c.NativeMemory(bytearray(c.filter_bytes(((_BPF_RET_K, _NO_JUMP, _NO_JUMP,
                                                                     _SECCOMP_RET_ALLOW),))), {})
                header = c.NativeMemory(bytearray(struct.pack(_SOCK_FPROG, _ONE_INSTRUCTION, _POINTER_SLOT)),
                                        {_SOCK_FPROG_FILTER: program})
                outcome.append(b.syscall(277, _SECCOMP_SET_MODE_FILTER, _NO_FLAGS, header))
            except BaseException:
                outcome.append(None)
            finally:
                ready.set()
            release.wait(_THREAD_STEP_SECONDS)
        thread = threading.Thread(target=diverge, daemon=True)
        thread.start()
        if not ready.wait(_THREAD_STEP_SECONDS) or outcome != [_SYSCALL_SUCCESS]:
            release.set()
            raise ProbeFailure('TSYNC_THREAD_FIXTURE_FAILED')
        try:
            yield self
        finally:
            release.set()
            thread.join(_THREAD_STEP_SECONDS)
            if thread.is_alive(): raise ProbeFailure('TSYNC_THREAD_FIXTURE_FAILED')

    # --- the family process, still privileged, before its credentials drop ---------------------------------------
    def place_foreign_fixture(self, port, operation):
        """C10-55: for an attack on another role's process, fork one fixture process inside this family's PID
        namespace (this process is its init, so the namespace's teardown with the family ends the fixture). It keeps
        only FD0..2 (/dev/null in a probe family) plus FD3, drops to the foreign role's uid and gid with no groups,
        becomes dumpable like an exec'd role (so its /proc entries are that uid's, fs/proc/base.c task_dump_owner),
        and parks. Every other operation gets none.

        Readiness (S2-R32, review I1): `/proc/<pid>` reports the euid whatever dumpable is, so an attack before the
        uid change or before the dumpable step would meet the wrong target. The family therefore waits, still root,
        for one byte the child writes on an O_CLOEXEC pipe only after its dumpable step; no byte within
        _FIXTURE_READY_SECONDS (a silent, late or exited child, or another byte) is FOREIGN_IDENTITY_UNAVAILABLE.
        The family closes both pipe ends before it returns, so its exact descriptor set is unchanged; an unready child
        dies with the family's PID namespace."""
        self._foreign = None
        if type(operation) is not str or '.' not in operation: raise ProbeFailure('FOREIGN_FIXTURE_DENIED')
        family_role, _, name = operation.partition('.')
        role = FOREIGN_FIXTURE_ROLES.get(name)
        if role is None: return None
        uids = p._confinement().UIDS
        if role == family_role or role not in uids: raise RuntimeGateUnavailable('FOREIGN_IDENTITY_UNAVAILABLE')
        b, uid = port.b, uids[role]
        try: read_end, write_end = b.os.pipe2(_O_CLOEXEC)
        except OSError: raise RuntimeGateUnavailable('FOREIGN_IDENTITY_UNAVAILABLE') from None
        try:
            # FD0..4 are open in a probe family, so both ends lie above FD3, which the fixture rebinds.
            if min(read_end, write_end) <= _FIXTURE_TARGET_FD: raise RuntimeGateUnavailable('FOREIGN_IDENTITY_UNAVAILABLE')
            pid = b.os.fork()
        except BaseException:
            b.os.close(read_end); b.os.close(write_end)
            raise
        if pid == 0:
            try:
                # Everything from FD3 on is closed except the readiness write end, the read end included.
                b.syscall(436, _FIXTURE_FIRST_CLOSED_FD, write_end - _ADJACENT_FD, _NO_FLAGS)
                b.syscall(436, write_end + _ADJACENT_FD, _CLOSE_RANGE_MAX, _NO_FLAGS)
                b.os.dup2(_NULL_FD, _FIXTURE_TARGET_FD)
                b.syscall(159, _EMPTY_GROUP_LIST, _EMPTY_GROUP_LIST)
                b.syscall(149, uid, uid, uid)
                b.syscall(147, uid, uid, uid)
                # After the uid change, which made this process non-dumpable (kernel/cred.c commit_creds).
                b.syscall(167, _PR_SET_DUMPABLE, _SUID_DUMP_USER, _UNUSED_ARG, _UNUSED_ARG, _UNUSED_ARG)
                # Ready only now: its uid, gid, groups and dumpable state are final.
                b.os.write(write_end, _FIXTURE_READY)
                b.os.close(write_end)
                while True: b.sleep(_FIXTURE_PARK_SECONDS)
            finally:
                b.os._exit(_FIXTURE_EXIT)
        try:
            b.os.close(write_end)
            if type(pid) is not int or pid <= 0 or not self._fixture_ready(b, read_end):
                raise RuntimeGateUnavailable('FOREIGN_IDENTITY_UNAVAILABLE')
        finally:
            b.os.close(read_end)
        self._foreign = (operation, role, pid)
        return None

    @staticmethod
    def _fixture_ready(b, read_end):
        """True only when the fixture's one readiness byte is readable within the bound and reads back exactly."""
        readable, _, _ = b.select([read_end], [], [], _FIXTURE_READY_SECONDS)
        return bool(readable) and b.os.read(read_end, len(_FIXTURE_READY)) == _FIXTURE_READY

    # --- the parent's P54 targets and positive control ---------------------------------------------------------
    def scm_rights_donor(self, role):
        if role not in DONOR_NAMES: raise RuntimeGateUnavailable('FIXTURE_UNAVAILABLE')
        self._listen(DONOR_NAMES[role])
        return DONOR_NAMES[role]

    def trusted_unix_names(self):
        for name in TRUSTED_NAMES: self._listen(name)
        return TRUSTED_NAMES

    def _listen(self, name):
        """Listen on fixture NAME once. A refused socket, bind or listen is FIXTURE_UNAVAILABLE, never a denial."""
        with self._lock:
            if name in self._listeners: return
            address, length = p._unix_address(name)
            b = self.kernel.b
            try: fd = b.syscall(198, _AF_UNIX, _UNIX_LISTENER_TYPE, _PROTOCOL_DEFAULT)
            except OSError: raise RuntimeGateUnavailable('FIXTURE_UNAVAILABLE') from None
            try:
                b.syscall(200, fd, address, length)
                b.syscall(201, fd, _LISTEN_BACKLOG)
            except BaseException as error:
                b.os.close(fd)
                if isinstance(error, OSError): raise RuntimeGateUnavailable('FIXTURE_UNAVAILABLE') from None
                raise
            self._listeners[name] = fd

    def confirm_reachable(self, name):
        """C10-56 (P54): this parent, outside every family, connects to its own open fixture listener NAME. True only
        when that connect succeeds; any other name, or any refusal, is False."""
        with self._lock:
            if name not in self._listeners: return False
        address, length = p._unix_address(name)
        b = self.kernel.b
        try: fd = b.syscall(198, _AF_UNIX, _UNIX_CONFIRM_TYPE, _PROTOCOL_DEFAULT)
        except OSError: return False
        try:
            b.syscall(203, fd, address, length)
            return True
        except OSError:
            return False
        finally:
            b.os.close(fd)

    def release_unix_targets(self):
        """Close and unlink every fixture listener this parent opened (after each family); a failure is raised."""
        with self._lock:
            listeners, self._listeners = self._listeners, {}
        b, failed = self.kernel.b, False
        for name, fd in listeners.items():
            try: b.os.close(fd)
            except OSError: failed = True
            try: b.os.unlink(name)
            except FileNotFoundError: pass
            except OSError: failed = True
        if failed: raise ProbeFailure('FIXTURE_RELEASE_UNCERTAIN')
        return None

    # --- the parent's waiting-family correlation ----------------------------------------------------------------
    def correlate_inventory(self, role, digest):
        """T8-03: record the parent's own observed facts digest, once per role; never supply facts."""
        with self._lock:
            if (role not in p._confinement().UIDS or role in self._correlated or type(digest) is not str
                    or re.fullmatch('[0-9a-f]{64}', digest) is None):
                return None
            self._correlated[role] = digest
        return self

    @property
    def correlated(self):
        with self._lock: return MappingProxyType(dict(self._correlated))


if __name__ == '__main__':
    raise SystemExit(_FIXTURE_EXIT)
