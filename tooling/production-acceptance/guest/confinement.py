"""Offline Task 8 confinement policy and trusted, injected bootstrap boundary.

The native adapter is selected only by trusted bootstrap-check embedding with
a caller-validated pinned guest runtime. Import and the default CLI do nothing
native. Only select_native_kernel constructs the sealed NativeKernelPort, over
its own LinuxBindings. Offline tests and offline composition use the distinct,
unsealed OfflineKernelPort over inert bindings; it never qualifies a guest
(T8-05). KernelPort is trusted process code; fake observations never qualify.

Reference binding: corrected Linux 6.8 / glibc 2.39 / AAPCS64 map SHA256
7c8714c95a67d8a2e6c1b4c8b8481525a61976c81dfe2037c251add071ac9898;
manifest bb5fb8c47a329b8792f85a957d5674690b8aac59580a604fa405855e745e49d5.
This is the reviewed finite outer restriction policy, NOT Chromium's complete
syscall allowlist. Pointer targets (connect, clone3, recvmsg) are never inspected
by BPF. Fixed vsock destinations and authenticated no-donor IPC are separate
trusted contracts. Additional native compatibility and qualification are gated.
"""
from dataclasses import dataclass, field
import hashlib
import hmac
import importlib.util
import json
import pathlib
import re
import secrets
import stat as _statmod
import struct
import sys
import threading
import time
from types import MappingProxyType
from typing import NoReturn, Protocol


def _storage_module():
    """C7: the per-role storage module beside this file. It never imports this (P17). Stage 2 Task 5: each
    confinement instance loads its own storage instance, fresh from that file (never one already registered under
    the name), and alone seals that instance's native port gate below (_native_storage_bindings)."""
    name, target = __name__+'._storage', pathlib.Path(__file__).resolve().with_name('storage.py')
    spec = importlib.util.spec_from_file_location(name, target)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try: spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


storage = _storage_module()


class ConfinementError(ValueError):
    """Finite error codes, no raw worker or kernel data."""


class RoleStartFailure(ConfinementError):
    """KernelPort returns ownership on child setup failure for bounded reaping."""
    def __init__(self, owned):
        super().__init__('ROLE_START_FAILED')
        self.owned = owned


def _fail(code): raise ConfinementError(code)
def _run(value): return type(value) is str and re.fullmatch('[0-9a-f]{32}', value) is not None
def _deadline(value):
    if type(value) is not int or not 0 < value <= 1200000: _fail('EXIT_DENIED')


# --- the measurement mode's seal (Stage 2 Task 16b-1; contract S11; rulings S2-R3, S2-R60 Q1, S2-R67) -------------
_MEASURE_SEAL_TOKEN = object()


class MeasureSeal:
    """The measurement mode's seal (S2-R3). It holds nothing, so no admission key, capability or HANDOFF path can ride
    on it. measure_seal() mints one; only guest/measure.py's main calls it (abi_coverage_test binds the callers). Every
    owner-module measurement hook (this module's kernel port and role set, the probe epoch, topology's measurement
    composition and device source) refuses any other object, MEASURE_DENIED. It lives here, moved from measure.py
    (Task 16a), because confinement, the probe module and topology all load this one instance and each must check it."""
    __slots__ = ()

    def __init__(self, token=None):
        if token is not _MEASURE_SEAL_TOKEN: _fail('MEASURE_DENIED')


def measure_seal():
    """A new MeasureSeal for one measurement run (guest/measure.py main only)."""
    return MeasureSeal(_MEASURE_SEAL_TOKEN)


def measuring(seal):
    """False for None (the gate), True for a MeasureSeal; anything else is MEASURE_DENIED."""
    if seal is None: return False
    if type(seal) is not MeasureSeal: _fail('MEASURE_DENIED')
    return True


_KEY_DERIVATION_DOMAIN = b'acceptance:key-derivation:v1\0'
CHANNEL_KEY_LABELS = ('vsock-stream', 'topology-admission')


def derive_channel_key(capability, label):
    """C3 (E3, T10-10): one key per channel from the 32-byte run capability.

    derive(capability, label) = HMAC-SHA256(key=capability,
    msg="acceptance:key-derivation:v1\\0" || label || "\\0"), for the two fixed
    labels only. The PROXY receives only the vsock-stream key (R6); the
    topology-admission key, like the capability, stays with the bootstrap and host.
    """
    if (type(capability) is not bytes or len(capability) != 32
            or type(label) is not str or label not in CHANNEL_KEY_LABELS):
        _fail('KEY_DERIVATION_DENIED')
    return hmac.new(capability, _KEY_DERIVATION_DOMAIN + label.encode('ascii') + b'\0',
                    hashlib.sha256).digest()


@dataclass(frozen=True, slots=True)
class CompositionBinding:
    """Shared immutable wire identity; possession alone grants no authority."""
    version: int
    runId: str
    manifestDigest: str
    configIdentity: str
    rolePolicyDigest: str
    epoch: int
    expiresAtMs: int

    def __post_init__(self):
        if (type(self.version) is not int or self.version != 1
                or not _run(self.runId)
                or type(self.epoch) is not int or not 0 < self.epoch <= 9007199254740991
                or any(type(v) is not str or re.fullmatch('[0-9a-f]{64}', v) is None
                       for v in (self.manifestDigest, self.configIdentity, self.rolePolicyDigest))
                or type(self.expiresAtMs) is not int or not 0 < self.expiresAtMs <= 9007199254740991):
            _fail('COMPOSITION_BINDING_DENIED')

    @classmethod
    def from_record(cls, value):
        if type(value) is not dict or set(value) != set(cls.__dataclass_fields__):
            _fail('COMPOSITION_BINDING_DENIED')
        return cls(**value)

    def to_record(self):
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


@dataclass(frozen=True)
class ProgramPin:
    path: str
    sha256: str


@dataclass(frozen=True)
class Descriptor:
    fd: int
    kind: str
    purpose: str
    peer: str
    run_id: str


@dataclass(frozen=True)
class RoleViews:
    role: str
    root: str
    visible_roles: tuple
    private_mode: int = 0o700
    console: bool = False
    separate_pid: bool = True
    separate_mount: bool = True
    initial_user_namespace: bool = True
    controlling_tty: bool = False
    read_only_base: bool = True
    device_nodes: tuple = ('/dev/null',)
    private_tmpfs: bool = True
    no_external_ip_interface: bool = True
    no_fd_donor: bool = True


@dataclass(frozen=True)
class BootstrapConfig:
    kernel: object
    run_id: str
    programs: tuple


@dataclass(frozen=True)
class RoleConfig:
    bootstrap: BootstrapConfig
    fds: tuple
    argv: tuple = ()


_SEAL = object()


@dataclass(frozen=True)
class RoleLaunch:
    role: str
    run_id: str
    uid: int
    argv: tuple
    programs: tuple
    fds: tuple
    views: RoleViews
    filter: tuple
    _seal: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class RoleAttestation:
    pid: int
    run_id: str
    role: str
    uids: tuple
    gids: tuple
    groups: tuple
    capabilities: tuple  # effective, permitted, inheritable, ambient, bounding
    no_new_privs: int
    seccomp: int
    filter_digest: str
    fds: tuple
    views: RoleViews
    waiting: bool
    programs: tuple
    # Observed, never echoed from the launch (T8-09): /proc/<pid>/status
    # Seccomp_filters and /proc/<pid>/stat tty_nr.
    seccomp_filters: int
    tty_nr: int


class KernelPort(Protocol):
    """Native and injected implementations must uphold these effect contracts.

    spawn_waiting owns the child's process identity before entry and returns
    only private inherited pipe capabilities. On failure it raises
    RoleStartFailure(owned); it never loses an unreaped child. entry runs on a
    single-threaded child-bound port. establish_views establishes separate
    PID/mount/proc/device views and role-only 0700 tmpfs before UID drop; it
    enters the view by pivot_root inside the role's private mount namespace
    and detaches the old root; no chroot.
    close_unaudited_fds closes every nonlisted descriptor and audits endpoints,
    direction and CLOEXEC inheritance, not merely integer FD names.
    drop_credentials clears supplementary groups, ambient/bounding caps while
    privileged, then all real/effective/saved GIDs and UIDs; clear_capabilities
    clears/verifies all remaining capability sets in the initial user namespace.
    inspect_programs captures the actual read-only pinned executable/script
    identities. exec_pinned consumes those same verified handles/snapshots,
    with exact argv and empty environment, no pathname substitution or shell.
    The waiting browser worker may activate pinned Chromium only after the
    separate one-use confinement grant; no --no-sandbox/second spawn RPC.
    inspect independently observes credentials, caps, no_new_privs, filter,
    descriptor endpoints and views. A caller-supplied bool is not observation.
    C7 (E5, R8): each role view holds its own 64 MiB /dev/shm tmpfs and a bind
    of its own crash directory. Before exec the child port admits the role's own
    storage (storage_ports, uid, observe) as the role UID inside its view, and the
    ready frame carries the proof's fixed 32-byte digest (P17).
    wait/stop reap or stop only the exact owned process, never a recycled PID.
    Trusted intake/export is separately isolated controller-UID authority;
    none of these automation worker ports receives its serial capability.
    """
    def spawn_waiting(self, launch, entry): ...
    def inspect(self, pid): ...
    def wait_owned(self, owned, deadline): ...
    def stop_owned(self, owned, deadline): ...


UIDS = MappingProxyType({'CONTROLLER': 10001, 'BROWSER': 10002, 'VERIFIER': 10003, 'PROXY': 10004})
NODE = '/opt/acceptance/runtime/node/bin/node'
PYTHON = '/opt/acceptance/runtime/python/bin/python3'
CHROME = '/opt/acceptance/runtime/chromium/chrome'
ARGV = MappingProxyType({
    'CONTROLLER': (NODE, '/opt/acceptance/guest/controller.cjs', '--inherited'),
    'BROWSER': (NODE, '/opt/acceptance/guest/browser-worker.cjs', '--inherited'),
    'VERIFIER': (NODE, '/opt/acceptance/guest/verifier.cjs', '--inherited'),
    'PROXY': (PYTHON, '/opt/acceptance/guest/proxy.py', '--inherited'),
})
PROGRAM_PATHS = frozenset((NODE, PYTHON, CHROME, *(argv[1] for argv in ARGV.values())))


def role_fds(role, run_id):
    # T8-10: the physical peer of FD0..4 is the bootstrap parent for every role
    # (it relays the browser's frames itself, OriginalRoleSet). VMHost agrees.
    if role not in UIDS or not _run(run_id): _fail('ROLE_DENIED')
    return tuple(Descriptor(fd, kind, purpose, 'BOOTSTRAP', run_id) for fd, kind, purpose in (
        (0, 'null', 'stdin'), (1, 'null', 'stdout'), (2, 'null', 'stderr'),
        (3, 'pipe', 'command'), (4, 'pipe', 'result')))


def _programs(pins):
    if type(pins) is not tuple or len(pins) != len(PROGRAM_PATHS): _fail('PROGRAM_DENIED')
    if any(type(p) is not ProgramPin or type(p.path) is not str or type(p.sha256) is not str or
           re.fullmatch('[0-9a-f]{64}', p.sha256) is None for p in pins): _fail('PROGRAM_DENIED')
    if {p.path for p in pins} != PROGRAM_PATHS: _fail('PROGRAM_DENIED')
    return tuple(sorted(pins, key=lambda p: p.path))


def filter_bytes(program):
    """Pinned sock_filter layout: u16 code, u8 jt, u8 jf, u32 k, size8."""
    return b''.join(struct.pack('<HBBI', *i) for i in program)


# Linux 6.8 native arm64 syscall numbers: no compat/multiplexed ABI. In order:
# io_uring_setup, io_uring_enter, io_uring_register, ptrace, process_vm_readv,
# process_vm_writev, pidfd_getfd, pidfd_open, capset, setregid, setgid,
# setreuid, setuid, setresuid, setresgid, setfsuid, setfsgid, setgroups, setns,
# mknodat, umount2, mount, pivot_root, chroot.
BASE_DENY_SYSCALLS = (425, 426, 427, 117, 270, 271, 438, 434,
                      91, 143, 144, 145, 146, 147, 149, 151, 152, 159,
                      268, 33, 39, 40, 41, 51)
# E1 (contract C6, ruling R1): Chromium's namespace sandbox calls these inside
# its own user namespace, so they leave the BROWSER deny list only: chroot,
# capset, setregid, setgid, setreuid, setuid, setresuid, setresgid, setfsuid,
# setfsgid, setgroups. mount, umount2, pivot_root, setns, mknodat and
# pidfd_open stay denied for BROWSER. unshare, clone and clone3 were never
# filtered (R2). Roles hold no capability in the initial user namespace.
BROWSER_SANDBOX_SYSCALLS = (51, 91, 143, 144, 145, 146, 147, 149, 151, 152, 159)
# seccomp(2) filter flags each role may pass: 0 and TSYNC; BROWSER also
# SPEC_ALLOW and TSYNC|SPEC_ALLOW (C6). Never LOG, NEW_LISTENER or TSYNC_ESRCH.
SECCOMP_FLAGS_BY_ROLE = MappingProxyType({
    'CONTROLLER': (0, 1), 'BROWSER': (0, 1, 4, 5), 'VERIFIER': (0, 1), 'PROXY': (0, 1)})
# IPPROTO_TCP (Task 8c, contract C6, owner decision 2026-11-20). Chromium opens
# socket(AF_INET/AF_INET6, SOCK_STREAM|..., IPPROTO_TCP); for SOCK_STREAM it
# selects the same protocol as 0. BROWSER alone may name it, and only with
# SOCK_STREAM. No other protocol value is admitted; IPPROTO_UDP is not.
BROWSER_TCP_PROTOCOL = 6


def build_filter(role):
    """Deterministic, inspectable classic-BPF outer policy; no external generator.

    Loads match pinned little-endian seccomp_data nr0/arch4/args16; both words
    of every constrained scalar are checked. Only ALLOW, EPERM, KILL_PROCESS
    exits exist. No TRACE/USER_NOTIF or listener flags. New restriction filters
    can only tighten this one. No AF_NETLINK exception is selected. BROWSER
    differs only in its deny list and seccomp flag set (E1) and in admitting
    IPPROTO_TCP for AF_INET/AF_INET6 SOCK_STREAM (Task 8c), contract C6.
    """
    if role not in UIDS or role not in SECCOMP_FLAGS_BY_ROLE: _fail('ROLE_DENIED')
    code, labels, jumps = [], {}, []
    def load(offset): code.append((0x20, 0, 0, offset))
    def ret(value): code.append((0x06, 0, 0, value))
    def label(name): labels[name] = len(code)
    def eq(value, yes=None, no=None):
        jumps.append((len(code), yes, no)); code.append((0x15, 0, 0, value))
    def require(value): eq(value, no='deny')
    load(4); eq(0xc00000b7, yes='native'); ret(0x80000000)
    label('native')
    load(0); code.append((0x54, 0, 0, 0xc0000000)); eq(0, yes='syscall'); ret(0x80000000)
    label('syscall'); load(0)
    deny = BASE_DENY_SYSCALLS if role != 'BROWSER' else tuple(
        nr for nr in BASE_DENY_SYSCALLS if nr not in BROWSER_SANDBOX_SYSCALLS)
    for nr in deny: eq(nr, yes='deny')
    eq(198, yes='socket'); eq(199, yes='socket'); eq(167, yes='prctl'); eq(277, yes='seccomp')
    ret(0x7fff0000)
    label('prctl')
    load(20); require(0); load(16)
    for option in (8, 28): eq(option, yes='deny')
    eq(38, yes='nnp'); eq(4, yes='dumpable'); eq(47, yes='ambient'); eq(22, yes='inner-filter')
    ret(0x7fff0000)
    label('nnp'); load(28); require(0); load(24); require(1); ret(0x7fff0000)
    label('dumpable'); load(28); require(0); load(24); require(0); ret(0x7fff0000)
    label('ambient'); load(28); require(0); load(24); eq(2, yes='deny'); ret(0x7fff0000)
    # Chromium may tighten its inherited policy via prctl or seccomp; only
    # filter mode and the role's flags are allowed (0/TSYNC; BROWSER also
    # SPEC_ALLOW), never a NEW_LISTENER escape.
    label('inner-filter'); load(28); require(0); load(24); require(2); ret(0x7fff0000)
    label('seccomp'); load(20); require(0); load(16); require(1)
    load(28); require(0); load(24)
    for flags in SECCOMP_FLAGS_BY_ROLE[role]: eq(flags, yes='allow')
    ret(0x00050001)
    label('socket')
    for offset in (20, 28, 36): load(offset); require(0)
    load(16); eq(1, yes='unix'); eq(2, yes='ip'); eq(10, yes='ip')
    if role == 'PROXY': eq(40, yes='vsock')
    ret(0x00050001)
    label('unix'); load(32); require(0)
    load(24); code.append((0x54, 0, 0, 0xfff7f7ff))
    for kind in (1, 2, 5): eq(kind, yes='allow')
    ret(0x00050001)
    # Fail closed to the default protocol scalar 0. The one reviewed nonzero
    # scalar is BROWSER's IPPROTO_TCP, for SOCK_STREAM only (Task 8c, C6); no
    # other IPPROTO_* constant is consumed. The high words were checked above.
    label('ip'); load(32)
    if role == 'BROWSER': eq(BROWSER_TCP_PROTOCOL, yes='ip-tcp')
    require(0)
    load(24); code.append((0x54, 0, 0, 0xfff7f7ff))
    eq(1, yes='allow'); eq(2, yes='allow'); ret(0x00050001)
    if role == 'BROWSER':
        label('ip-tcp'); load(24); code.append((0x54, 0, 0, 0xfff7f7ff))
        eq(1, yes='allow'); ret(0x00050001)
    if role == 'PROXY':
        label('vsock'); load(0); require(198)
        load(24); code.append((0x54, 0, 0, 0xfff7f7ff)); require(1)
        load(32); require(0)
    label('allow'); ret(0x7fff0000)
    label('deny'); ret(0x00050001)
    for index, yes, no in jumps:
        instruction = code[index]
        jt = labels[yes]-index-1 if yes is not None else 0
        jf = labels[no]-index-1 if no is not None else 0
        if not (0 <= jt <= 255 and 0 <= jf <= 255): _fail('FILTER_INVALID')
        code[index] = (instruction[0], jt, jf, instruction[3])
    if len(code) > 4096: _fail('FILTER_INVALID')
    return tuple(code)


def prepare_role(role, config):
    if type(config) is not RoleConfig or role not in UIDS: _fail('ROLE_DENIED')
    b = config.bootstrap
    if type(b) is not BootstrapConfig or not _run(b.run_id): _fail('ROLE_DENIED')
    pins = _programs(b.programs)
    if config.argv not in ((), ARGV[role]): _fail('PROGRAM_DENIED')
    if type(config.fds) is not tuple or any(type(d) is not Descriptor or type(d.fd) is not int for d in config.fds) or config.fds != role_fds(role, b.run_id): _fail('FD_DENIED')
    return RoleLaunch(role, b.run_id, UIDS[role], ARGV[role], pins, config.fds,
                      RoleViews(role, '/run/acceptance/'+role.lower(), (role,)), build_filter(role), _SEAL)


def _attestation(facts):
    try:
        if type(facts) is not dict: _fail('ATTESTATION_FAILED')
        a = RoleAttestation(**facts)
        if type(a.pid) is not int or a.pid <= 0 or not _run(a.run_id) or a.role not in UIDS: _fail('ATTESTATION_FAILED')
        for vector in (a.uids, a.gids, a.groups, a.capabilities):
            if type(vector) is not tuple or any(type(x) is not int or x < 0 for x in vector): _fail('ATTESTATION_FAILED')
        if len(a.uids) != 3 or len(a.gids) != 3 or len(a.capabilities) != 5: _fail('ATTESTATION_FAILED')
        if type(a.no_new_privs) is not int or type(a.seccomp) is not int or type(a.waiting) is not bool: _fail('ATTESTATION_FAILED')
        if any(type(x) is not int or x < 0 for x in (a.seccomp_filters, a.tty_nr)): _fail('ATTESTATION_FAILED')
        if type(a.fds) is not tuple or any(type(d) is not Descriptor or type(d.fd) is not int for d in a.fds) or type(a.views) is not RoleViews or type(a.filter_digest) is not str: _fail('ATTESTATION_FAILED')
        if any(type(getattr(a.views,n)) is not bool for n in ('console','separate_pid','separate_mount','initial_user_namespace','controlling_tty','read_only_base','private_tmpfs','no_external_ip_interface','no_fd_donor')): _fail('ATTESTATION_FAILED')
        if type(a.views.private_mode) is not int or type(a.views.visible_roles) is not tuple or type(a.views.device_nodes) is not tuple: _fail('ATTESTATION_FAILED')
        _programs(a.programs)
        return a
    except (TypeError, ValueError, AttributeError): _fail('ATTESTATION_FAILED')


def _check(a, launch, *, waiting):
    # T8-09: while waiting exactly one filter (ours, no inner filter yet);
    # otherwise at least one (Chromium may stack its own). No controlling tty.
    if (a.run_id != launch.run_id or a.role != launch.role or a.uids != (launch.uid,)*3 or
        a.gids != (launch.uid,)*3 or a.groups != () or a.capabilities != (0,)*5 or
        a.no_new_privs != 1 or a.seccomp != 2 or a.filter_digest != hashlib.sha256(filter_bytes(launch.filter)).hexdigest() or
        (a.seccomp_filters != 1 if waiting else a.seccomp_filters < 1) or a.tty_nr != 0 or
        a.fds != launch.fds or a.views != launch.views or a.waiting is not waiting or _programs(a.programs) != launch.programs):
        _fail('ATTESTATION_FAILED')


def exec_role(launch, *, kernel) -> NoReturn:
    if type(launch) is not RoleLaunch or launch._seal is not _SEAL: _fail('ROLE_DENIED')
    # Recompute immutable launch contract to reject fabricated/replaced records.
    expected = prepare_role(launch.role, RoleConfig(BootstrapConfig(kernel,launch.run_id,launch.programs), launch.fds))
    if launch != expected: _fail('ROLE_DENIED')
    try:
        kernel.establish_views(launch.views)
        kernel.close_unaudited_fds(launch.fds)
        kernel.drop_credentials(launch.uid, launch.uid)
        kernel.clear_capabilities()
        kernel.no_new_privs()
        # TSYNC return must be the integer zero, not bool or unsynchronized TID.
        result = kernel.install_seccomp(launch.filter, 1)
        if type(result) is not int or result != 0: _fail('TSYNC_FAILED')
        if _programs(kernel.inspect_programs()) != launch.programs: _fail('PROGRAM_DENIED')
        _check(_attestation(kernel.inspect()), launch, waiting=False)
        # C7 (E5, R8): the pre-exec helper admits this role's own private storage as the role UID, inside its
        # view, after the filter and before exec. Only the proof's fixed 32-byte digest reaches exec (P17).
        policy, filesystem = kernel.storage_ports()
        kernel.exec_pinned(launch.argv, launch.programs, _admitted_digest(launch.role, policy, filesystem, kernel))
    except ConfinementError: raise
    except Exception: _fail('ROLE_START_FAILED')
    _fail('EXEC_RETURNED')


def _admitted_digest(role, policy, filesystem, kernel):
    """Admit ROLE's storage through the child port KERNEL (uid, observe), release every descriptor admission
    opened, and keep only the digest. STORAGE_INVALID on any refusal."""
    digest = None
    try:
        proof = storage.admit_role_storage(role, policy, filesystem, kernel)
        if storage.release_role_storage(proof) is True: digest = proof.digest
    except storage.StorageFailure: pass
    if digest is None: _fail('STORAGE_INVALID')
    return digest


def inspect_role(pid, *, kernel):
    if type(pid) is not int or pid <= 0: _fail('ATTESTATION_FAILED')
    try:
        a = _attestation(kernel.inspect(pid))
        if a.pid != pid: _fail('ATTESTATION_FAILED')
        return a
    except Exception: _fail('ATTESTATION_FAILED')


@dataclass(frozen=True)
class RoleHandoff:
    """Private nominal owned-child record, not serializable runtime approval."""
    launch: RoleLaunch
    attestation: RoleAttestation
    _kernel: object = field(repr=False)
    _owned: object = field(repr=False)
    def _exit(self, operation, deadline):
        _deadline(deadline)
        try:
            # Cleanup authority is the original nominal owned-child token, not
            # mutable confinement observations (nor a post-exit /proc entry).
            result = operation(self._owned, deadline)
            if type(result) is not dict or set(result) != {'status','pid','run_id'} or result['status'] not in ('EXITED','STOPPED','TIMEOUT') or type(result['pid']) is not int or result['pid'] != self.attestation.pid or result['run_id'] != self.launch.run_id:
                _fail('EXIT_DENIED')
            return MappingProxyType(dict(result))
        except Exception: _fail('EXIT_DENIED')
    def wait_exit(self, deadline): return self._exit(self._kernel.wait_owned, deadline)
    def stop_owned(self, deadline): return self._exit(self._kernel.stop_owned, deadline)


def _endpoint_key(endpoint):
    return ('fd',endpoint) if type(endpoint) is int else ('object',id(endpoint))


def _ownership_facts(owned):
    return (owned.pid,owned.run_id,owned.role,id(getattr(owned,'identity',owned)),
            _endpoint_key(owned.command),_endpoint_key(owned.result))


def start_roles(config, *, cleanup_budget=None, acquisition_owner=None):
    if type(config) is not BootstrapConfig or config.kernel is None: _fail('KERNEL_PORT_REQUIRED')
    k = config.kernel
    if any(not callable(getattr(k,n,None)) for n in ('spawn_waiting','inspect','wait_owned','stop_owned')): _fail('KERNEL_PORT_REQUIRED')
    # Validate the entire fixed four-role launch plan before the first effect.
    launches = tuple(prepare_role(role,RoleConfig(config,role_fds(role,config.run_id))) for role in UIDS)
    owned_children, handoffs, ownership = [], {}, {}
    pids, identities, endpoints = set(), set(), set()
    try:
        for launch in launches:
            try:
                owned = k.spawn_waiting(launch, lambda port, launch=launch: exec_role(launch,kernel=port))
            except RoleStartFailure as error:
                owned_children.append(error.owned)
                if acquisition_owner is not None: acquisition_owner._originals.append(error.owned)
                raise
            owned_children.append(owned)
            if acquisition_owner is not None: acquisition_owner._originals.append(owned)
            identity = getattr(owned, 'identity', owned)
            if (type(owned.pid) is not int or owned.pid <= 0 or owned.pid in pids or
                id(identity) in identities or owned.command is None or owned.result is None or
                _endpoint_key(owned.command)==_endpoint_key(owned.result) or _endpoint_key(owned.command) in endpoints or _endpoint_key(owned.result) in endpoints):
                _fail('HANDOFF_DENIED')
            pids.add(owned.pid); identities.add(id(identity))
            endpoints.update((_endpoint_key(owned.command),_endpoint_key(owned.result)))
            # Retain original endpoint/identity objects as well as their keys:
            # object-id reuse cannot turn late mutation into a false collision.
            ownership[id(owned)]=(_ownership_facts(owned),getattr(owned,'identity',owned),owned.command,owned.result)
            a = inspect_role(owned.pid,kernel=k)
            if owned.run_id != launch.run_id or owned.role != launch.role or owned.command is owned.result or owned.command is None or owned.result is None: _fail('HANDOFF_DENIED')
            _check(a,launch,waiting=True)
            handoffs[launch.role] = RoleHandoff(launch,a,k,owned)
        # Recheck the complete inventory before publishing any private handle.
        for handoff in handoffs.values():
            if _ownership_facts(handoff._owned)!=ownership[id(handoff._owned)][0]: _fail('HANDOFF_DENIED')
            _check(inspect_role(handoff.attestation.pid,kernel=k),handoff.launch,waiting=True)
    except Exception:
        # A failed acquisition is a terminal event: start the shared end (C1).
        if cleanup_budget is not None:
            try: cleanup_budget.start_terminal()
            except Exception: pass
        cleanup_failed = False
        cleaned, cleanup_pids, distinct = set(), set(), []
        for owned in owned_children:
            # Duplicate records are never a reason to signal the same child
            # twice. A contradictory PID/identity inventory is uncertain.
            # Claimed process identities may contradict each other. Distinct
            # nominal ownership tokens with distinct PIDs still require their
            # own authenticated stop receipt; never silently abandon either.
            key = id(owned)
            if key in cleaned or getattr(owned, 'pid', None) in cleanup_pids:
                cleanup_failed = True
                continue
            cleaned.add(key)
            cleanup_pids.add(getattr(owned, 'pid', None))
            distinct.append(owned)
        for owned in reversed(distinct):
            try:
                if acquisition_owner is not None:
                    result=acquisition_owner._stop_one(owned,acquisition_owner._cleanup_remaining())
                    if result['status'] not in ('STOPPED','EXITED'):cleanup_failed=True
                else:
                    result = (cleanup_budget.call(lambda ms,original=owned: k.stop_owned(original,ms))
                              if cleanup_budget is not None else k.stop_owned(owned,120000))
                    if type(result) is not dict or result.get('status') not in ('STOPPED','EXITED') or result.get('pid') != owned.pid or result.get('run_id') != config.run_id: cleanup_failed = True
            except Exception: cleanup_failed = True
        error=ConfinementError('REAP_UNCERTAIN' if cleanup_failed else 'BOOTSTRAP_FAILED')
        if acquisition_owner is not None: error.cleanup=acquisition_owner
        raise error
    return MappingProxyType(handoffs)


_COMPOSITION_SEAL=object()
_BOUND_ROLE_CONFIGS={}
_FRAME_DOMAIN=b'acceptance:bootstrap-composition:v1\0'
_PREPARE_FIELDS={'grantId','proofDigest','generation','expiresAtMs','monotonicDeadlineMs'}


def _v1_exact(value,fields):
    if type(value) is not dict or set(value)!=set(fields): _fail('FRAME_DENIED')


def _v1_int(value,minimum=1):
    if type(value) is not int or not minimum<=value<=9007199254740991: _fail('FRAME_DENIED')
    return value


def _v1_canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')


def _v1_encode(value):
    body=_v1_canonical(value)
    if not 0<len(body)<=16384: _fail('FRAME_DENIED')
    return struct.pack('>I',len(body))+body


def _v1_decode(data,ancillary=(),flags=0):
    if type(data) is not bytes or not 4<len(data)<=16388 or type(ancillary) is not tuple or ancillary or type(flags) is not int or flags!=0 or struct.unpack('>I',data[:4])[0]!=len(data)-4: _fail('FRAME_DENIED')
    try:
        text=data[4:].decode('ascii');depth=0;quoted=False;escaped=False
        for char in text:
            if quoted:
                if escaped: escaped=False
                elif char=='\\': escaped=True
                elif char=='"': quoted=False
            elif char=='"': quoted=True
            elif char in '[{':
                depth+=1
                if depth>8: _fail('FRAME_DENIED')
            elif char in ']}': depth-=1
        value=json.loads(text)
        if _v1_canonical(value)!=data[4:]: _fail('FRAME_DENIED')
        return value
    except (ValueError,UnicodeError,OverflowError,RecursionError): _fail('FRAME_DENIED')


def _v1_proof(value):
    _v1_exact(value,('proofDigest','generation','expiresAtMs','monotonicDeadlineMs'))
    if type(value['proofDigest']) is not str or re.fullmatch('[0-9a-f]{64}',value['proofDigest']) is None: _fail('FRAME_DENIED')
    for key in ('generation','expiresAtMs','monotonicDeadlineMs'): _v1_int(value[key])
    return dict(value)


class BootstrapBrowserPreparation:
    """Bootstrap-local obligation. Its five-field projection is only data."""
    __slots__=('_roles','_child','_pipe','_proof','_grant','_reservation','_used','_prepared','_committed')
    def __init__(self,roles,proof,seal=None):
        if seal is not _COMPOSITION_SEAL: _fail('AUTHORITY_LOST')
        self._roles,self._proof=roles,dict(proof)
        self._child=roles._handoffs['BROWSER'];self._pipe=(self._child._owned.command,self._child._owned.result)
        self._grant=secrets.token_hex(16);self._reservation=None;self._used=False;self._prepared=False;self._committed=False

    def to_prepare_result(self):
        self._roles._check(self._proof)
        if not self._prepared or self._roles._preparation is not self: _fail('AUTHORITY_LOST')
        return MappingProxyType(dict(grantId=self._grant,**self._proof))

    def stop_owned(self,remaining_ms): return self._roles.stop_owned(remaining_ms)


class OriginalRoleSet:
    """Exact Task8 children and finite physical forwarding, never PID/FD RPC."""
    def __init__(self,config,binding,budget,seal=None):
        if seal is not _COMPOSITION_SEAL: _fail('AUTHORITY_LOST')
        self.binding,self._config,self._budget=binding,config,budget
        self._originals=[];self._handoffs={};self._map={};self._facts={};self._keys={}
        self._send={'CONTROLLER':0,'BROWSER':0};self._receive={'CONTROLLER':0,'BROWSER':0}
        self._terminal=False;self._preparation=None;self._source=None;self._last=None;self._busy=set();self._stopped=set();self._event=None
        self._cleanup_lock=threading.RLock();self._stop_tokens={};self._clock_failed=False
        self._application={name:dict(stream=0,message=0,index=0,size=0,open=False)
                           for name in ('CONTROLLER','BROWSER')}
        # Task 16c (P76): clean BROWSER family inspections so far (LAUNCH 1, POST_LOAD 2, FINAL 3).
        self._family_ordinal=0
        # Task 16b-1: the measurement record of a set bound under a MeasureSeal (bind_original_roles), else None.
        self._measure=None

    @property
    def originals(self): return tuple(self._originals)

    def observe_waiting_inventory(self):
        """Task 16b-1 (M12; S2-R3): each role's descriptor rows above FD4 as its last unbound WAITING inspection saw
        them, (fd, link class, flags, errno) in fd order, recorded and never enforced against the S10 Node profile; a
        role never inspected is absent. Only a set bound under a MeasureSeal answers (MEASURE_DENIED otherwise).
        Read-only: it returns copies, and holds or returns no key, proof or frame."""
        if self._measure is None: _fail('MEASURE_DENIED')
        return {role:[list(row) for row in self._measure.waiting[role]]
                for role in UIDS if role in self._measure.waiting}

    def _sample(self):
        if self._clock_failed:_fail('CLOCK')
        try:
            clock=getattr(self._budget,'clock',None)
            value=clock.sample() if clock is not None else (time.time_ns()//1000000,time.monotonic_ns()//1000000)
            if type(value) not in (tuple,list) or len(value)!=2: _fail('CLOCK')
            for v in value: _v1_int(v,0)
            if self._last is not None and any(a<b for a,b in zip(value,self._last)): _fail('CLOCK')
            self._last=tuple(value);return self._last
        except Exception:
            self._clock_failed=True;_fail('CLOCK')

    def _cleanup_remaining(self):
        # Every caller is terminal (failure, cancel, stop, wait-exit, clamp):
        # the first one starts the one shared end (C1). No direct deadline write.
        with self._cleanup_lock:
            try:
                if self._clock_failed:self._budget.clamp_end(0)
                return _v1_int(self._budget.start_terminal(),0)
            except Exception:
                try:self._budget.clamp_end(0)
                except Exception:pass
                return 0

    def _failed(self,error):
        self._terminal=True
        if self._preparation is not None:self._preparation._used=True
        if str(error)=='CHANNEL_EOF':self._clamp(0)
        self._cleanup_remaining()
        error.cleanup=self._preparation if self._preparation is not None else self

    def _check(self,proof=None):
        if self._terminal: _fail('CANCELLED')
        wall,mono=self._sample()
        if wall>=self.binding.expiresAtMs or (proof and (wall>=proof['expiresAtMs'] or mono>=proof['monotonicDeadlineMs'])): _fail('EXPIRED')
        if proof and (proof['generation']!=1 or proof['expiresAtMs']>self.binding.expiresAtMs): _fail('AUTHORITY_LOST')
        for role,h in self._handoffs.items():
            if _ownership_facts(h._owned)!=self._facts[role]: _fail('AUTHORITY_LOST')

    def bind_current_source(self,source):
        # Only trusted composition embedding supplies this original owner. It
        # is never selected/constructed by a decoded controller request.
        if self._source is not None or not callable(getattr(source,'require_current',None)): _fail('AUTHORITY_LOST')
        self._source=source

    def _current(self,proof):
        self._check(proof)
        if self._source is None: _fail('NATIVE_EFFECT_FENCE_UNAVAILABLE')
        value=self._source.require_current();self._check(proof)
        _v1_exact(value,(*proof,'eventCheckpoint'))
        if any(value[k]!=proof[k] for k in proof): _fail('AUTHORITY_LOST')
        event=value['eventCheckpoint'];_v1_exact(event,('binding','generation','sequence','sourceIdentity','lostCount'))
        if CompositionBinding.from_record(event['binding'])!=self.binding or event['generation']!=1 or not _run(event['sourceIdentity']) or type(event['lostCount']) is not int or event['lostCount']!=0: _fail('AUTHORITY_LOST')
        _v1_int(event['generation']);_v1_int(event['sequence'])
        if self._event is not None and (event['sourceIdentity']!=self._event['sourceIdentity'] or event['sequence']<self._event['sequence']): _fail('AUTHORITY_LOST')
        self._event=dict(event)
        return event

    def _frame(self,channel,role,action,payload):
        self._send[channel]=_v1_int(self._send[channel]+1)
        value=dict(version=1,binding=self.binding.to_record(),sequence=self._send[channel],**self._map[role],action=action,payload=payload)
        value['mac']=hmac.new(self._keys[channel],_FRAME_DOMAIN+channel.encode()+b':FROM_BOOTSTRAP\0'+_v1_canonical(value),hashlib.sha256).hexdigest()
        return _v1_encode(value)

    def _decode(self,channel,data,ancillary=(),flags=0):
        value=_v1_decode(data,ancillary,flags)
        _v1_exact(value,('version','binding','sequence','role','childId','pipeId','action','payload','mac'))
        row=self._map.get(value['role'])
        if not row or (channel=='BROWSER' and value['role']!='BROWSER') or type(value['version']) is not int or value['version']!=1 or CompositionBinding.from_record(value['binding'])!=self.binding or any(value[k]!=row[k] for k in row) or type(value['mac']) is not str: _fail('FRAME_DENIED')
        if _v1_int(value['sequence'])!=self._receive[channel]+1: _fail('FRAME_DENIED')
        unsigned=dict(value);unsigned.pop('mac')
        expected=hmac.new(self._keys[channel],_FRAME_DOMAIN+channel.encode()+b':TO_BOOTSTRAP\0'+_v1_canonical(unsigned),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected,value['mac']): _fail('FRAME_DENIED')
        self._receive[channel]+=1;return value

    def _write(self,channel,role,action,payload,cleaning=False):
        if not cleaning:self._check(self._preparation._proof if self._preparation else None)
        data=self._frame(channel,role,action,payload)
        self._config.kernel.write_role(self._handoffs[channel]._owned,data)
        if not cleaning:self._check(self._preparation._proof if self._preparation else None)
        return self._send[channel]

    def _read_worker(self,remaining_ms):
        try:data=self._config.kernel.read_role(self._handoffs['BROWSER']._owned,remaining_ms)
        except ConfinementError as error:
            if str(error)=='CHANNEL_EOF':self._terminal=True;self._clamp(0)
            raise
        if data==b'':self._terminal=True;self._clamp(0);_fail('CHANNEL_EOF')
        return data

    def _worker(self):
        self._check(self._preparation._proof)
        wall,mono=self._sample();p=self._preparation._proof
        data=self._read_worker(min(p['expiresAtMs']-wall,p['monotonicDeadlineMs']-mono))
        self._check(p);value=self._decode('BROWSER',data)
        if value['action']=='FAILED':
            f=value['payload'];_v1_exact(f,('requestSequence','generation','code','failedAtMonotonicMs'))
            _v1_int(f['requestSequence']);_v1_int(f['failedAtMonotonicMs'],0)
            if f['generation']!=1 or f['code'] not in ('CANCELLED','EXPIRED','AUTHORITY_LOST','LAUNCH_FAILED','CLEANUP_UNCERTAIN'): _fail('FRAME_DENIED')
            self._clamp(f['failedAtMonotonicMs']+60000);_fail(f['code'])
        return value

    def _application_chunk(self,value,direction):
        _v1_exact(value,('streamSequence','messageSequence','chunkIndex','final','bytesHex'))
        for key in ('streamSequence','messageSequence'):_v1_int(value[key])
        _v1_int(value['chunkIndex'],0)
        if (type(value['final']) is not bool or type(value['bytesHex']) is not str
                or len(value['bytesHex'])>8192 or len(value['bytesHex'])%2
                or re.fullmatch('[0-9a-f]*',value['bytesHex']) is None):_fail('FRAME_DENIED')
        state=self._application[direction]
        if value['streamSequence']!=state['stream']+1:_fail('FRAME_DENIED')
        expected_message=state['message'] if state['open'] else state['message']+1
        expected_index=state['index'] if state['open'] else 0
        if value['messageSequence']!=expected_message or value['chunkIndex']!=expected_index:_fail('FRAME_DENIED')
        size=state['size']+len(value['bytesHex'])//2
        if size>16384:_fail('FRAME_DENIED')
        state.update(stream=value['streamSequence'],message=value['messageSequence'],
                     index=value['chunkIndex']+1,size=size,open=not value['final'])
        if value['final']:state.update(index=0,size=0)
        return value

    def audit(self,role,child_id=None,pipe_id=None):
        self._check()
        if role not in ('BROWSER','VERIFIER'): _fail('HANDOFF_DENIED')
        row=self._map[role]
        if (child_id is not None and child_id!=row['childId']) or (pipe_id is not None and pipe_id!=row['pipeId']): _fail('HANDOFF_DENIED')
        h=self._handoffs[role];_check(inspect_role(h.attestation.pid,kernel=self._config.kernel),h.launch,waiting=True)
        return dict(kind=role,runId=self.binding.runId,uid=UIDS[role],childId=row['childId'],pipeId=row['pipeId'],waiting=True,confined=True,attestationDigest=h.attestation.filter_digest)

    def prepare_browser(self,proof,browser_config=None):
        try:
            proof=_v1_proof(proof);self._check(proof)
            if browser_config is not None and type(browser_config) is not dict:_fail('FRAME_DENIED')
            if self._preparation is not None: _fail('AUTHORITY_LOST')
            self._preparation=BootstrapBrowserPreparation(self,proof,_COMPOSITION_SEAL)
            owner=self._preparation
            self._current(proof);self.audit('BROWSER')
            payload=dict(grantId=owner._grant,**proof)
            if browser_config is not None:payload['browserConfig']=browser_config
            seq=self._write('BROWSER','BROWSER','PREPARE',payload)
            response=self._worker();p=response['payload'];_v1_exact(p,('requestSequence','grantId','reservationId','generation'))
            _v1_int(p['requestSequence']);_v1_int(p['generation'])
            if response['action']!='PREPARED' or p['requestSequence']!=seq or p['grantId']!=owner._grant or not _run(p['reservationId']) or type(p['generation']) is not int or p['generation']!=1: _fail('AUTHORITY_LOST')
            self._current(proof);owner._reservation=p['reservationId'];owner._prepared=True;return owner
        except Exception as error:
            self._failed(error);raise

    def commit_browser(self,owner):
        try:
            if type(owner) is not BootstrapBrowserPreparation or owner is not self._preparation or owner._used or not owner._prepared: _fail('AUTHORITY_LOST')
            owner._used=True
            self._current(owner._proof)
            p=dict(grantId=owner._grant,reservationId=owner._reservation,commitId=secrets.token_hex(16),generation=1)
            seq=self._write('BROWSER','BROWSER','COMMIT',p);response=self._worker();v=response['payload']
            _v1_exact(v,('requestSequence',*p))
            _v1_int(v['requestSequence']);_v1_int(v['generation'])
            if response['action']!='REFRESH' or v!=dict(requestSequence=seq,**p): _fail('AUTHORITY_LOST')
            event=self._current(owner._proof)
            seq=self._write('BROWSER','BROWSER','CURRENT',dict(requestSequence=response['sequence'],**p,proofDigest=owner._proof['proofDigest'],eventCheckpoint=event,expiresAtMs=owner._proof['expiresAtMs'],monotonicDeadlineMs=owner._proof['monotonicDeadlineMs']))
            response=self._worker()
            _v1_exact(response['payload'],('requestSequence',*p));_v1_int(response['payload']['requestSequence']);_v1_int(response['payload']['generation'])
            if response['action']!='STARTED' or response['payload']!=dict(requestSequence=seq,**p): _fail('AUTHORITY_LOST')
            self._check(owner._proof)
            # Task 16c (P76, C9): the uid-10002 worker never inspects other processes; the bootstrap does (owner
            # decision 2026-11-20). LAUNCH: the family on the worker's STARTED, before ACTIVE and before the committed
            # transition, bounded by 1000 ms and the activation proof (never the cleanup budget, C1). No kernel-type
            # gate: a kernel without the method fails closed.
            wall,mono=self._sample()
            self._inspect_family('LAUNCH',min(owner._proof['monotonicDeadlineMs']-mono,owner._proof['expiresAtMs']-wall))
            self._check(owner._proof);self._family_ordinal=1
            owner._committed=True
            if type(self._config.kernel) in (NativeKernelPort,OfflineKernelPort):self._config.kernel._commit_browser_runtime(owner)
            return {'status':'ACTIVE','generation':1}
        except Exception as error:
            self._failed(error);raise

    def _inspect_family(self,point,bound_ms):
        """One bootstrap BROWSER family inspection (Task 16c), bounded by min(1000 ms, BOUND_MS); a bound <= 0 is
        EXPIRED. Only the kernel port's exact clean result counts; any failure raises."""
        limit=min(_FAMILY_LIMIT_MS,bound_ms)
        if limit<=0: _fail('EXPIRED')
        inspect=getattr(self._config.kernel,'inspect_browser_family',None)
        if not callable(inspect): _fail('AUTHORITY_LOST')
        result=inspect(self._handoffs['BROWSER'],point,limit_ms=limit)
        if (type(result) is not MappingProxyType or set(result)!={'point','members','attempts'} or result['point']!=point
                or type(result['members']) is not int or not 2<=result['members']<=_FAMILY_MAX_MEMBERS
                or type(result['attempts']) is not int or not 1<=result['attempts']<=_FAMILY_ATTEMPTS):
            _fail('AUTHORITY_LOST')
        return result['members']

    def _clamp(self,end):
        _v1_int(end,0)
        with self._cleanup_lock:
            self._cleanup_remaining()
            self._budget.clamp_end(end)

    def cancel(self,cleanup_ends_at=None):
        self._terminal=True
        if self._preparation is not None:self._preparation._used=True
        try:
            # Without an authenticated earlier end, cancellation can only ask
            # for nonblocking cleanup, never allocate a fresh waiting window.
            self._clamp(0 if cleanup_ends_at is None else cleanup_ends_at)
            self._write('BROWSER','BROWSER','CANCEL',dict(generation=1,cleanupEndsAtMonotonicMs=self._budget.deadline),True)
            value=self._decode('BROWSER',self._read_worker(self._cleanup_remaining()))
            if value['action']!='CANCELLED' or value['payload']!=dict(requestSequence=self._send['BROWSER'],generation=1): _fail('FRAME_DENIED')
            return {'status':'CANCELLED','generation':1}
        except Exception as error:
            self._failed(error);raise

    def _stop_one(self,owned,remaining_ms,wait=False):
        token=object()
        with self._cleanup_lock:
            if id(owned) in self._busy: _fail('CLEANUP_UNCERTAIN')
            if id(owned) in self._stopped:return {'status':'STOPPED','runId':self.binding.runId}
            self._busy.add(id(owned))
            self._stop_tokens[id(owned)]=token
        def stop(allowance):
            try:
                op=self._config.kernel.wait_owned if wait else self._config.kernel.stop_owned
                r=op(owned,min(remaining_ms,allowance))
                if type(r) is not dict or set(r)!={'status','pid','run_id'} or r['pid']!=owned.pid or type(r['pid']) is not int or r['run_id']!=self.binding.runId or r['status'] not in ('STOPPED','EXITED','TIMEOUT'): _fail('CLEANUP_UNCERTAIN')
                with self._cleanup_lock:
                    if self._stop_tokens.get(id(owned)) is not token:_fail('CLEANUP_UNCERTAIN')
                    if r['status']!='TIMEOUT':self._stopped.add(id(owned))
                return {'status':r['status'],'runId':self.binding.runId}
            finally:
                with self._cleanup_lock:
                    if self._stop_tokens.get(id(owned)) is token:
                        self._busy.discard(id(owned));del self._stop_tokens[id(owned)]
        # A timed-out budget.call may still own its callback thread. Only that
        # callback retires this token; callers must not release it on timeout.
        return self._budget.call(stop) if self._cleanup_remaining() else stop(0)

    def wait_exit(self,role,remaining_ms):
        _v1_int(remaining_ms,0)
        if role not in self._handoffs: _fail('EXIT_DENIED')
        return self._stop_one(self._handoffs[role]._owned,remaining_ms,True)

    def stop_owned(self,remaining_ms):
        _v1_int(remaining_ms,0);self._terminal=True;uncertain=False
        for owned in reversed(self._originals):
            try:
                if self._stop_one(owned,remaining_ms)['status']=='TIMEOUT':uncertain=True
            except Exception:uncertain=True
        return {'status':'TIMEOUT' if uncertain else 'STOPPED','runId':self.binding.runId}

    def handle_controller(self,data,ancillary=(),flags=0):
        try:
            f=self._decode('CONTROLLER',data,ancillary,flags);role,action,p=f['role'],f['action'],f['payload']
            if action=='ADOPT':_v1_exact(p,());result=self.audit(role)
            elif action=='PREPARE_BROWSER' and role=='BROWSER':
                if type(p) is not dict:_fail('FRAME_DENIED')
                browser_config=p.get('browserConfig')
                proof=dict(p);proof.pop('browserConfig',None)
                result=dict(self.prepare_browser(proof,browser_config).to_prepare_result())
            elif action=='COMMIT_BROWSER' and role=='BROWSER':
                _v1_exact(p,('grantId','generation'))
                _v1_int(p['generation'])
                if self._preparation is None or p!=dict(grantId=self._preparation._grant,generation=1):_fail('AUTHORITY_LOST')
                result=self.commit_browser(self._preparation)
            elif action=='CANCEL' and role=='BROWSER':
                _v1_exact(p,('generation','cleanupEndsAtMonotonicMs'))
                if type(p['generation']) is not int or p['generation']!=1:_fail('FRAME_DENIED')
                result=self.cancel(p['cleanupEndsAtMonotonicMs'])
            elif action in ('STOP_OWNED','WAIT_EXIT'):
                _v1_exact(p,('remainingMs','cleanupEndsAtMonotonicMs'));_v1_int(p['remainingMs'],0);self._clamp(p['cleanupEndsAtMonotonicMs'])
                if action=='STOP_OWNED':self._terminal=True
                result=self._stop_one(self._handoffs[role]._owned,p['remainingMs'],action=='WAIT_EXIT')
            elif action=='TOPOLOGY_CURRENT' and role=='CONTROLLER':
                _v1_exact(p,('generation',))
                _v1_int(p['generation'])
                if p['generation']!=1 or self._preparation is None:_fail('AUTHORITY_LOST')
                result=dict(proofDigest=self._preparation._proof['proofDigest'],eventCheckpoint=self._current(self._preparation._proof))
            elif action=='BROWSER_FAMILY' and role=='BROWSER':
                # Task 16c (P76, C9): the controller's fixed request, after READY (POST_LOAD) and before CLOSE (FINAL),
                # each once and in order after LAUNCH. Only CLEAN is ever answered; any failure is terminal through
                # _failed with no RESULT. No topology current check runs here (C5 unaffected).
                _v1_exact(p,('generation','point'))
                if type(p['generation']) is not int or p['generation']!=1 or p['point'] not in _FAMILY_REQUESTS:
                    _fail('FRAME_DENIED')
                ordinal=_FAMILY_REQUESTS[p['point']]
                if self._preparation is None or not self._preparation._committed or self._family_ordinal!=ordinal-1:
                    _fail('AUTHORITY_LOST')
                self._check(self._preparation._proof)
                wall,_=self._sample()
                members=self._inspect_family(p['point'],self.binding.expiresAtMs-wall)
                self._check(self._preparation._proof);self._family_ordinal=ordinal
                result=dict(members=members,ordinal=ordinal,point=p['point'],status='CLEAN')
            elif action=='PROXY_CURRENT' and role=='PROXY':_fail('NATIVE_PROXY_RUNTIME_UNAVAILABLE')
            elif action=='APP_WRITE' and role=='BROWSER':
                if self._preparation is None or not self._preparation._committed:_fail('AUTHORITY_LOST')
                self._application_chunk(p,'CONTROLLER')
                self._write('BROWSER','BROWSER','APP_CHUNK',p)
                result=dict(acceptedStreamSequence=p['streamSequence'])
            elif action=='APP_POLL' and role=='BROWSER':
                _v1_exact(p,())
                if self._preparation is None or not self._preparation._committed:_fail('AUTHORITY_LOST')
                self._check(self._preparation._proof)
                ready=self._config.kernel.poll_role(self._handoffs['BROWSER']._owned)
                if type(ready) is not bool:_fail('FRAME_DENIED')
                if not ready:result=dict(status='EMPTY')
                else:
                    value=self._decode('BROWSER',self._read_worker(0))
                    if value['action']!='APP_CHUNK':_fail('FRAME_DENIED')
                    self._application_chunk(value['payload'],'BROWSER')
                    result=dict(status='CHUNK',chunk=value['payload'])
            else:_fail('FRAME_DENIED')
            return self._frame('CONTROLLER',role,'RESULT',dict(requestSequence=f['sequence'],result=result))
        except Exception as error:
            self._failed(error);raise


def bind_original_roles(config,binding,cleanup_budget,*,measure=None):
    """The four original roles, waiting. MEASURE (Task 16b-1; S2-R3) is None in a gate run; a MeasureSeal binds them
    for the measurement composition: the config's kernel port must already record (observe_measurement), so its
    unbound WAITING inspections record each role's rows above FD4 instead of enforcing the Node profile, and the set
    answers observe_waiting_inventory. Nothing else changes: the same launches, checks, keys and initial frames."""
    measured=measuring(measure)
    if type(binding) is not CompositionBinding or type(config) is not BootstrapConfig or config.run_id!=binding.runId or any(not callable(getattr(cleanup_budget,name,None)) for name in ('remaining','call','start_terminal','clamp_end')): _fail('COMPOSITION_BINDING_DENIED')
    if measured and type(getattr(config.kernel,'_measure',None)) is not _PortMeasure: _fail('MEASURE_DENIED')
    if id(config) in _BOUND_ROLE_CONFIGS:_fail('AUTHORITY_LOST')
    # Retain the exact configuration through the whole run, including failure;
    # a second call cannot respawn its four original children or recycle IDs.
    _BOUND_ROLE_CONFIGS[id(config)]=config
    owner=OriginalRoleSet(config,binding,cleanup_budget,_COMPOSITION_SEAL)
    if measured: owner._measure=config.kernel._measure
    try:
        owner._check();owner._handoffs=start_roles(config,cleanup_budget=cleanup_budget,acquisition_owner=owner)
        for role,handoff in owner._handoffs.items():
            owner._map[role]=dict(role=role,childId=secrets.token_hex(16),pipeId=secrets.token_hex(16))
            owner._facts[role]=_ownership_facts(handoff._owned)
        owner._keys={role:secrets.token_bytes(32) for role in ('CONTROLLER','BROWSER','PROXY')}
        owner._check()
        config.kernel.write_role(owner._handoffs['CONTROLLER']._owned,_v1_encode(dict(version=1,kind='BOOTSTRAP_INIT',binding=binding.to_record(),channelKeyHex=owner._keys['CONTROLLER'].hex(),roles=list(owner._map.values()))))
        owner._check()
        config.kernel.write_role(owner._handoffs['BROWSER']._owned,_v1_encode(dict(version=1,kind='BROWSER_WORKER_INIT',binding=binding.to_record(),channelKeyHex=owner._keys['BROWSER'].hex(),**owner._map['BROWSER'])))
        owner._check();return owner
    except Exception as error:
        owner._failed(error);raise


@dataclass
class NativeMemory:
    """Explicit reviewed Linux LP64 bytes; pointer relocation is not host layout."""
    data: bytearray
    pointers: dict = field(default_factory=dict)


@dataclass(frozen=True, eq=False)
class NativeOwned:
    pid: int
    run_id: str
    role: str
    command: object
    result: object
    identity: object = field(default_factory=object)


_NATIVE_SEAL=object()


@dataclass(frozen=True)
class GuestRuntimeIdentity:
    python: ProgramPin
    libc: ProgramPin
    image_sha256: str
    coverage_sha256: str = '7c8714c95a67d8a2e6c1b4c8b8481525a61976c81dfe2037c251add071ac9898'


@dataclass(frozen=True)
class _ValidatedRuntime:
    identity: object
    seal: object


def select_native_kernel(mode, *, runtime_identity, validate_runtime):
    """No ambient env/CLI boolean grants native authority. The trusted caller
    must validate its pinned image/Python/libc/runtime identity and return that
    same nominal identity. A missing/failed validation precedes ALL effects.
    The only constructor of the sealed NativeKernelPort, over its own
    LinuxBindings loader; no injected factory exists (T8-05).
    """
    if (mode != 'bootstrap-check' or type(runtime_identity) is not GuestRuntimeIdentity or
        type(runtime_identity.python) is not ProgramPin or runtime_identity.python.path!=PYTHON or
        type(runtime_identity.libc) is not ProgramPin or runtime_identity.libc.path not in
            ('/lib/aarch64-linux-gnu/libc.so.6','/usr/lib/aarch64-linux-gnu/libc.so.6') or
        any(type(v) is not str or re.fullmatch('[0-9a-f]{64}',v) is None for v in
            (runtime_identity.python.sha256,runtime_identity.libc.sha256,runtime_identity.image_sha256)) or
        runtime_identity.coverage_sha256!='7c8714c95a67d8a2e6c1b4c8b8481525a61976c81dfe2037c251add071ac9898' or
        not callable(validate_runtime)):
        _fail('NATIVE_GATE_DENIED')
    try:
        if validate_runtime(runtime_identity) is not runtime_identity: _fail('NATIVE_GATE_DENIED')
    except Exception: _fail('NATIVE_GATE_DENIED')
    return NativeKernelPort(LinuxBindings(_ValidatedRuntime(runtime_identity,_NATIVE_SEAL)),seal=_NATIVE_KERNEL_SEAL)


def _native_apis(os_api,signal_api,resource_api):
    names=('fork','execve','pipe2','waitpid','waitstatus_to_exitcode','setsid','kill','open','read','write','close','dup2','dup',
           'set_inheritable','set_blocking','readlink','listdir','stat','fstat','makedirs','chown',
           'chdir','getpid','getppid','rmdir','unlink','_exit')
    if (any(not callable(getattr(os_api,name,None)) for name in names) or
        not hasattr(os_api,'WNOHANG') or not hasattr(signal_api,'SIGKILL') or
        not callable(getattr(getattr(os_api,'path',None),'isfile',None)) or
        not callable(getattr(getattr(os_api,'path',None),'lexists',None)) or
        any(not hasattr(resource_api,name) for name in ('RLIMIT_CORE','RLIMIT_NOFILE')) or
        not callable(getattr(resource_api,'setrlimit',None))): _fail('NATIVE_API_UNAVAILABLE')


class LinuxBindings:
    """Explicit Linux-only stdlib backend. Never constructed on import.

    Runtime identity validation belongs to the trusted native selector above;
    wrappers/errno/libffi behavior still require actual guest qualification.
    All numbers below are from the corrected reference, NOT Darwin constants.
    waitpid/kill/resource are selected by NAME only, as ruled by the owner.
    """
    def __init__(self, runtime_identity):
        import sys
        if (type(runtime_identity) is not _ValidatedRuntime or runtime_identity.seal is not _NATIVE_SEAL or
            sys.platform != 'linux'): _fail('NATIVE_GATE_DENIED')
        import os, signal, resource, time, select, ctypes
        if (os.uname().machine != 'aarch64' or sys.byteorder != 'little' or
            sys.executable != PYTHON or ctypes.sizeof(ctypes.c_long) != 8 or
            ctypes.sizeof(ctypes.c_void_p) != 8): _fail('NATIVE_GATE_DENIED')
        _native_apis(os,signal,resource)
        self.os, self.signal, self.resource = os, signal, resource
        self.monotonic, self.sleep, self.select = time.monotonic, time.sleep, select.select
        self._ctypes=ctypes
        self._runtime=runtime_identity
        # Hash actual guest interpreter and libc before native loading. The
        # immutable-image authority validates the remaining runtime/libffi.
        for pin in (runtime_identity.identity.python,runtime_identity.identity.libc):
            data=self.read_file(pin.path,1073741824)
            if hashlib.sha256(data).hexdigest()!=pin.sha256: _fail('NATIVE_RUNTIME_MISMATCH')
        self._libc=ctypes.CDLL(runtime_identity.identity.libc.path,use_errno=True)
        self._libc.syscall.restype=ctypes.c_long
        self._libc.syscall.argtypes=[ctypes.c_long]

    def syscall(self, nr, *args):
        # Keep relocated buffers alive until the call returns, including nested
        # fprog -> sock_filter. Explicit pointers/offsets are reviewed LP64.
        ct=self._ctypes; keep=[]
        def marshal(value):
            if type(value) is NativeMemory:
                data=bytearray(value.data)
                for offset,target in value.pointers.items():
                    if type(offset) is not int or offset < 0 or offset+8 > len(data): _fail('ABI_DENIED')
                    pointer=marshal(target)
                    struct.pack_into('<Q',data,offset,pointer.value)
                buf=ct.create_string_buffer(bytes(data),len(data)); keep.append((buf,value))
                return ct.c_void_p(ct.addressof(buf))
            if type(value) is bytearray: return marshal(NativeMemory(value))
            if type(value) is bytes:
                buf=ct.create_string_buffer(value); keep.append((buf,None)); return ct.c_void_p(ct.addressof(buf))
            if value is None: return ct.c_void_p(0)
            if type(value) is not int or not -(1<<63) <= value < (1<<64): _fail('ABI_DENIED')
            return ct.c_ulong(value & ((1<<64)-1))
        if type(nr) is not int or len(args)>6: _fail('ABI_DENIED')
        ct.set_errno(0)
        result=self._libc.syscall(ct.c_long(nr),*(marshal(a) for a in args))
        for buf,target in keep:
            if target is not None: target.data[:]=buf.raw
        if result == -1: raise OSError(ct.get_errno(),'NATIVE_OPERATION_FAILED')
        return int(result)

    def read_file(self,path,limit=65536):
        fd=self.os.open(path,524288|32768)
        try:
            out=bytearray()
            while len(out)<=limit:
                part=self.os.read(fd,min(65536,limit+1-len(out)))
                if not part: return bytes(out)
                out.extend(part)
            _fail('OBSERVATION_LIMIT')
        finally: self.os.close(fd)

    def check_appliance(self):
        # This observation is in addition to, not a substitute for the pinned
        # hypervisor device-list/image authority supplied at selection.
        mounts=self.read_file('/proc/self/mountinfo').decode('ascii').splitlines()
        parsed=[(r.split(' - ')[0].split(),r.split(' - ')[1].split()) for r in mounts]
        # T8-12: path lookup reaches only the last mount on a mount point
        # (mountinfo lists mounts in mount order); an earlier row proves nothing.
        top={a[4]:(a,b) for a,b in parsed}
        if ('/' not in top or 'ro' not in top['/'][0][5].split(',') or
            '/run' not in top or top['/run'][1][0]!='tmpfs' or
            '/run/acceptance/crash' not in top or top['/run/acceptance/crash'][1][0]!='tmpfs' or
            len(self.read_file('/proc/swaps').splitlines()) != 1 or
            set(self.os.listdir('/sys/class/net')) != {'lo'}): _fail('APPLIANCE_DENIED')
        self.run_device=self.os.stat('/run').st_dev
        # C7 (E5): the bootstrap's 1 MiB crash tmpfs, on which establish_views makes each role's crash directory;
        # every role's crash bind must be on this device (_native_observe).
        self.crash_device=self.os.stat('/run/acceptance/crash').st_dev
        self.initial_namespaces={name:self.os.readlink('/proc/self/ns/'+name) for name in ('pid','mnt','user')}

    def pin_programs(self,pins):
        fds={}
        try:
            for pin in _programs(pins):
                original=self.os.open(pin.path,524288|32768)
                try: fd=self.syscall(25,original,1030,64) # F_DUPFD_CLOEXEC above audited FD0..4
                finally: self.os.close(original)
                fds[pin.path]=fd
                before=self.os.fstat(fd)
                if not self.os.path.isfile('/proc/self/fd/'+str(fd)) or before.st_mode & 0o022 or before.st_size>1073741824:
                    _fail('PROGRAM_DENIED')
                digest=hashlib.sha256(); total=0
                while total<=1073741824:
                    data=self.os.read(fd,65536)
                    if not data: break
                    total+=len(data); digest.update(data)
                after=self.os.fstat(fd)
                if (total>1073741824 or digest.hexdigest()!=pin.sha256 or
                    (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=
                    (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns)):
                    _fail('PROGRAM_DENIED')
            return fds
        except BaseException:
            for fd in fds.values(): self.os.close(fd)
            raise

    def pin_sample(self,path,digest):
        # Probe-only caller first checks a finite sample path and its separately
        # approved immutable-image pin. This API is never a worker spawn RPC.
        fd=self.os.open(path,524288|32768)
        try:
            before=self.os.fstat(fd)
            if not self.os.path.isfile('/proc/self/fd/'+str(fd)) or before.st_mode&0o022 or before.st_size>1073741824: _fail('PROGRAM_DENIED')
            h=hashlib.sha256(); total=0
            while total<=1073741824:
                part=self.os.read(fd,65536)
                if not part: break
                total+=len(part); h.update(part)
            after=self.os.fstat(fd)
            if total>1073741824 or h.hexdigest()!=digest or (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino): _fail('PROGRAM_DENIED')
            high=self.syscall(25,fd,1030,64)
            return high
        finally: self.os.close(fd)


def _native_storage_bindings(bindings):
    """Stage 2 Task 5 (C10-65): the native storage port's gate, the seal NativeKernelPort checks: exactly this module's
    LinuxBindings over the validated runtime that select_native_kernel sealed."""
    runtime=getattr(bindings,'_runtime',None)
    return type(bindings) is LinuxBindings and type(runtime) is _ValidatedRuntime and runtime.seal is _NATIVE_SEAL


storage._seal_native_gate(_native_storage_bindings,ConfinementError)


# Task 22 (ruling S2-R95): the read-only base each role view binds from the appliance root, the one list, in bind
# order. establish_views binds and remounts each; the view's mount table (_view_mount_points), its read-only check
# (_native_observe), its skeleton (_view_skeleton) and the probe family's cleanup scopes take them from here, and the
# construction (assemble.py check-view-sources, finalize) reads this assignment from the code and refuses an image
# without each as a directory. Task 21 boot 1 bound a fifth source Ubuntu 24.04.3 arm64 does not have (ENOENT, exit 78
# in every confined child). The image's /lib is a link to usr/lib, which the bind follows, so the view's /lib is a
# read-only mount of /usr/lib (each program's PT_INTERP is /lib/ld-linux-aarch64.so.1).
VIEW_BIND_SOURCES=('opt','usr','lib','etc')
# Task 22 (S2-R95): the closed set of steps a confined child can be in between fork and exec, the step its failure
# frame names. CHILD_STDIO is spawn_waiting's inner child before its port exists; CHILD_ENTRY the entry's own checks
# before its first port step (exec_role's launch re-preparation); VIEW_* establish_views (VIEW_BIND_<SOURCE> each
# VIEW_BIND_SOURCES bind and its read-only remount); then the port's later methods; PROBE_FIXTURE and READY are the
# probe family's own placement and ready frame (a role's READY is write_ready); EXEC is execve itself. VIEW_STDIO
# (Task 22b, S2-R96) is the view's own stdio, after the detach.
PRE_EXEC_STEPS=('CHILD_STDIO','CHILD_ENTRY','VIEW_SETSID','VIEW_PRIVATE','VIEW_ROOT','VIEW_ROOT_BIND',
                *('VIEW_BIND_'+directory.upper() for directory in VIEW_BIND_SOURCES),'VIEW_STATE','VIEW_SHM',
                'VIEW_CRASH','VIEW_NULL','VIEW_PIVOT','VIEW_DETACH','VIEW_STDIO','VIEW_PROC','VIEW_RLIMIT','CLOSE_FDS',
                'DROP_CREDENTIALS','CLEAR_CAPABILITIES','NO_NEW_PRIVS','SECCOMP','INSPECT_PROGRAMS','ATTESTATION',
                'STORAGE','PROBE_FIXTURE','READY','EXEC')


class NativeChildPort:
    """Single-threaded, child-only effect port. No public later spawn/UID RPC."""
    def __init__(self, bindings, launch, pins, ready_fd=None):
        self.b,self.launch,self.pins,self.ready_fd=bindings,launch,pins,ready_fd
        self.digest=None
        self.step='CHILD_ENTRY'   # Task 22 (S2-R95): the pre-exec step this child is in (PRE_EXEC_STEPS)

    def establish_views(self,views,*,reuse_state=False):
        # reuse_state is the storage cleanup child's only (C7): it re-binds the state a stopped child of this role
        # left (its .state and crash directories) instead of requiring them fresh. The view root is always fresh.
        if views != self.launch.views or type(reuse_state) is not bool: _fail('VIEW_DENIED')
        b=self.b; root=views.root+'/.root'; uid=self.launch.uid
        self.step='VIEW_SETSID'
        b.os.setsid() # detach inherited controlling terminal before any worker
        self.step='VIEW_PRIVATE'
        b.syscall(40,None,b'/',None,262144|16384,None) # recursive private propagation
        self.step='VIEW_ROOT'
        b.os.makedirs(root,mode=0o755,exist_ok=False)
        # pivot_root needs the new root to be a mount root: bind it onto itself
        # (Linux 6.8 fs/namespace.c:4174-4177, 4235-4238).
        self.step='VIEW_ROOT_BIND'
        try: b.syscall(40,root.encode(),root.encode(),None,4096,None)
        except OSError: _fail('VIEW_ROOT_BIND_FAILED')
        # Read-only base is never copied to a writable overlay. Role mutable
        # state remains on the already bounded guest-private /run tmpfs.
        for directory in VIEW_BIND_SOURCES:
            self.step='VIEW_BIND_'+directory.upper()
            target=root+'/'+directory; b.os.makedirs(target,mode=0o755,exist_ok=False)
            b.syscall(40,('/'+directory).encode(),target.encode(),None,4096,None)
            b.syscall(40,None,target.encode(),None,4096|32|1,None)
        self.step='VIEW_STATE'
        state=views.root+'/.state'
        b.os.makedirs(state,mode=0o700,exist_ok=reuse_state); b.os.chown(state,uid,uid)
        for directory in ('tmp','var','run/acceptance/'+views.role.lower()):
            source=state+'/'+directory; target=root+'/'+directory
            b.os.makedirs(source,mode=0o700,exist_ok=reuse_state); b.os.chown(source,uid,uid)
            b.os.makedirs(target,mode=0o755,exist_ok=True)
            b.syscall(40,source.encode(),target.encode(),None,4096,None)
        # C7 (E5, P50): /dev/shm is the role's own 64 MiB tmpfs, mounted in place of a state bind (never stacked
        # on one). No parent ever unmounts it: the role's mount namespace teardown reclaims it (P16).
        self.step='VIEW_SHM'
        shm=root+'/dev/shm'; b.os.makedirs(shm,mode=0o755,exist_ok=False)
        b.syscall(40,b'tmpfs',shm.encode(),b'tmpfs',2|4|8,
                  ('size=%d,mode=0700,uid=%d,gid=%d'%(storage.SHM_BYTES,uid,uid)).encode('ascii'))
        # The role's own 0700 crash directory on the bootstrap-mounted 1 MiB crash tmpfs, bound here, before the
        # detach: after it the pre-pivot tree, the crash source included, is unreachable (K6).
        self.step='VIEW_CRASH'
        crash='/run/acceptance/crash/'+views.role.lower()
        b.os.makedirs(crash,mode=0o700,exist_ok=reuse_state); b.os.chown(crash,uid,uid)
        target=root+'/run/acceptance/crash'; b.os.makedirs(target,mode=0o755,exist_ok=False)
        b.syscall(40,crash.encode(),target.encode(),None,4096,None)
        self.step='VIEW_NULL'
        b.os.makedirs(root+'/proc',mode=0o755,exist_ok=False)
        null=b.os.open(root+'/dev/null',64|128|524288|32768,0o600); b.os.close(null)
        b.syscall(40,b'/dev/null',(root+'/dev/null').encode(),None,4096,None)
        # E-1 (C6): enter the view by pivot_root inside this role's private
        # mount namespace, never chroot: Linux 6.8 refuses a user namespace to
        # a chrooted caller (kernel/user_namespace.c:104-106), which would stop
        # Chromium's namespace sandbox. pivot_root(".", ".") stacks the old
        # root on "."; umount2(".", MNT_DETACH) detaches that whole old tree.
        # Runs before seccomp. No fallback after any failure.
        self.step='VIEW_PIVOT'
        try: b.os.chdir(root)
        except OSError: _fail('VIEW_PIVOT_FAILED')
        try: b.syscall(41,b'.',b'.')
        except OSError: _fail('VIEW_PIVOT_FAILED')
        self.step='VIEW_DETACH'
        try: b.syscall(39,b'.',2)
        except OSError: _fail('VIEW_OLD_ROOT_DETACH_FAILED')
        try: b.os.chdir('/')
        except OSError: _fail('VIEW_PIVOT_FAILED')
        # Task 22b (ruling S2-R96): stdio is the view's own /dev/null. spawn_waiting's inner child opened FD0..2 before
        # the view, on this namespace's copy of the devtmpfs mount, which the detach above disconnected: linux-6.8's
        # d_path of such a descriptor stops at that mount's root and reads "/null" (fs/d_path.c:104-138; Task 21 boot 2),
        # which the attestation's FD0..2 check refuses. Reopened here through the view's /dev/null bind, with the inner
        # child's own flags (the spare close-on-exec), dup2'd onto FD0..2 (inheritable), the spare closed. FD0..4 are
        # open, so the spare is at least FD5; anything below is FD_DENIED, never dup2'd onto itself.
        self.step='VIEW_STDIO'
        null=b.os.open('/dev/null',2|524288|32768)
        try:
            if null<5: _fail('FD_DENIED')
            for fd in (0,1,2): b.os.dup2(null,fd,inheritable=True)
        finally: b.os.close(null)
        self.step='VIEW_PROC'
        b.syscall(40,b'proc',b'/proc',b'proc',2|4|8,None)
        self.step='VIEW_RLIMIT'
        b.resource.setrlimit(b.resource.RLIMIT_CORE,(0,0))
        b.resource.setrlimit(b.resource.RLIMIT_NOFILE,(4096,4096))

    def close_unaudited_fds(self,fds):
        self.step='CLOSE_FDS'
        if fds != self.launch.fds: _fail('FD_DENIED')
        retained=set(self.pins.values())
        if self.ready_fd is not None: retained.add(self.ready_fd)
        if any(type(fd) is not int or fd<5 for fd in retained): _fail('FD_DENIED')
        first=5
        for fd in sorted(retained):
            if first<fd: self.b.syscall(436,first,fd-1,0)
            self.b.os.set_inheritable(fd,False); first=fd+1
        self.b.syscall(436,first,4294967295,0)
        for fd in range(5): self.b.os.set_inheritable(fd,True)

    def drop_credentials(self,uid,gid):
        self.step='DROP_CREDENTIALS'
        if uid!=self.launch.uid or gid!=uid: _fail('UID_DENIED')
        self.b.syscall(159,0,0)
        self.b.syscall(167,47,4,0,0,0)
        for cap in range(41): self.b.syscall(167,24,cap,0,0,0)
        self.b.syscall(149,gid,gid,gid); self.b.syscall(147,uid,uid,uid)

    def clear_capabilities(self):
        self.step='CLEAR_CAPABILITIES'
        self.b.syscall(91,NativeMemory(bytearray(struct.pack('<II',0x20080522,0))),NativeMemory(bytearray(24)))

    def no_new_privs(self):
        self.step='NO_NEW_PRIVS'
        self.b.syscall(167,38,1,0,0,0)

    def install_seccomp(self,program,flags):
        self.step='SECCOMP'
        if flags!=1 or not 0<len(program)<=4096: _fail('TSYNC_FAILED')
        instructions=NativeMemory(bytearray(filter_bytes(program)))
        header=NativeMemory(bytearray(struct.pack('<H6xQ',len(program),0)),{8:instructions})
        result=self.b.syscall(277,1,flags,header)
        if type(result) is int and result==0: self.digest=hashlib.sha256(filter_bytes(program)).hexdigest()
        return result

    def inspect_programs(self):
        self.step='INSPECT_PROGRAMS'
        verified=self.b.pin_programs(self.launch.programs)
        try:
            for path,fd in verified.items():
                if self.b.os.fstat(fd).st_ino != self.b.os.fstat(self.pins[path]).st_ino: _fail('PROGRAM_DENIED')
        finally:
            for fd in verified.values(): self.b.os.close(fd)
        return self.launch.programs

    def inspect(self):
        self.step='ATTESTATION'
        return _native_observe(self.b,self.b.os.getpid(),self.launch,self.digest,self.pins,False,local=True)

    def uid(self):
        """P17: the UID this child runs as, as Linux reports it (/proc/self/status Uid: real, effective, saved and
        filesystem all equal), never the launch's own value."""
        try:
            line=next(row for row in self.b.read_file('/proc/self/status').decode('ascii').splitlines()
                      if row.startswith('Uid:'))
            uids=line[len('Uid:'):].split()
        except Exception: uids=()
        if len(uids)!=4 or len(set(uids))!=1 or re.fullmatch('0|[1-9][0-9]{0,9}',uids[0]) is None: _fail('UID_DENIED')
        return int(uids[0])

    def storage_ports(self):
        # C7, Stage 2 Task 5 (C10-65): the native storage policy and the native descriptor-relative storage port over
        # this child's own sealed LinuxBindings (tests/guest/storage_test.py qualifies it natively). Over any other
        # bindings no native storage port exists: NATIVE_STORAGE_PORT_UNAVAILABLE.
        self.step='STORAGE'
        return storage.NATIVE_POLICY,self._storage_port()

    def observe(self):
        # C7 (P17): the role's own five scope mounts and the storage facts, observed inside its view by that port.
        return self._storage_port().observe(storage.ROLE_SCOPES[self.launch.role])

    def _storage_port(self):
        if not _native_storage_bindings(self.b): _fail('NATIVE_STORAGE_PORT_UNAVAILABLE')
        return storage.NativeStoragePort(self.b)

    def scope_digest(self):
        """P17 for a probe family, which runs no role program and admits nothing: the same fixed 32-byte binding of
        its own five scope roots, from its own stats inside the view, that the bootstrap recomputes."""
        role=self.launch.role
        return storage.scope_digest(role,self.launch.uid,tuple(
            (path,)+_stat_identity(self.b.os.stat(path)) for path in storage.ROLE_SCOPES[role]))

    def write_ready(self,storage_digest):
        """P17: the one helper-to-bootstrap record after admission, one write of _READY_FRAME_BYTES: the 64 hex
        filter digest, then the fixed 32-byte storage digest."""
        self.step='READY'
        if type(storage_digest) is not bytes or len(storage_digest)!=32: _fail('STORAGE_INVALID')
        if self.ready_fd is None or type(self.digest) is not str or re.fullmatch('[0-9a-f]{64}',self.digest) is None:
            _fail('ROLE_START_FAILED')
        frame=self.digest.encode('ascii')+storage_digest
        if len(frame)!=_READY_FRAME_BYTES or self.b.os.write(self.ready_fd,frame)!=_READY_FRAME_BYTES:
            _fail('ROLE_START_FAILED')

    def exec_pinned(self,argv,programs,storage_digest):
        self.step='READY'
        if argv!=self.launch.argv or programs!=self.launch.programs or argv[0] not in self.pins: _fail('PROGRAM_DENIED')
        if type(storage_digest) is not bytes or len(storage_digest)!=32: _fail('STORAGE_INVALID')
        if self.ready_fd is not None: self.write_ready(storage_digest)
        # Executable is the same held verified FD; script path is on the pinned
        # read-only base, rechecked immediately before exec. No shell/environment.
        self.step='EXEC'
        self.b.os.execve(self.pins[argv[0]],argv,{})
        _fail('EXEC_RETURNED')


def _view_mount_points(role):
    """P47: the role's whole mount table after pivot_root (Task 8b view), each once.

    Mount points are relative to the role's own root (Linux 6.8
    fs/proc_namespace.c show_mountinfo, root taken at open). Task 14 adds
    /run/acceptance/crash (P50); /dev/shm is now the role's own tmpfs.
    """
    return ('/',*('/'+directory for directory in VIEW_BIND_SOURCES),'/tmp','/var',
            '/run/acceptance/'+role.lower(),'/dev/shm','/run/acceptance/crash','/dev/null','/proc')


# P17: the ready frame, the one fixed helper-to-bootstrap record written after admission: the 64 hex filter
# digest, then the fixed 32-byte storage digest.
_READY_FRAME_BYTES=64+32
# Task 22 (ruling S2-R95): a measured child's failure frame, written on the ready pipe when it fails between fork and
# exec: FAIL, then the canonical JSON object {errno, kind, site, step} padded with spaces to a fixed length, the ready
# frame's 96 bytes plus 160 (a ready frame's first 64 bytes are lower-case hex, so FAIL never begins one). kind is the
# failure's fixed kind (failure_kind), step one of PRE_EXEC_STEPS, errno the original OSError's integer or null, site
# (Task 22b, S2-R96) the measure-only detail of an FD_DENIED at ATTESTATION (_attestation_site) or null. It holds no
# pid, path text or message. Only a measured spawn's child writes one (_FailureReporter); a gate spawn's never does.
_FAILURE_FRAME=b'FAIL'
_FAILURE_FRAME_BYTES=_READY_FRAME_BYTES+160
# The frame's integer bound (the measurement record's: JSON safe integer, 2**53 - 1), a policy bound, not a Linux value.
_FAILURE_ERRNO_LIMIT=9007199254740991


def _failure_origin(error):
    """The exception a failure frame reports: exec_role's catch-all turns any other exception into ROLE_START_FAILED
    (raised while handling it), and the frame reports the exception it replaced, its __context__."""
    context=getattr(error,'__context__',None)
    if (type(error) is ConfinementError and error.args==('ROLE_START_FAILED',) and context is not None
            and not isinstance(context,ConfinementError)): return context
    return error


def _failure_errno(error):
    """The errno of the first OSError along ERROR's __cause__ / __context__ chain (ERROR itself first), within the
    frame's bound; None when there is none."""
    seen=set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        number=error.errno if isinstance(error,OSError) else None
        if type(number) is int and 0<=number<=_FAILURE_ERRNO_LIMIT: return number
        error=error.__cause__ if error.__cause__ is not None else error.__context__
    return None


def failure_frame(step,error,site=None):
    """Task 22 (S2-R95): the one failure frame of a child that failed at STEP with ERROR (_FAILURE_FRAME_BYTES), with
    (Task 22b, S2-R96) SITE, an _attestation_site or null."""
    origin=_failure_origin(error)
    body=json.dumps({'errno':_failure_errno(origin),'kind':failure_kind(origin),'site':site,'step':step},
                    separators=(',',':'),sort_keys=True).encode('ascii')
    if len(_FAILURE_FRAME)+len(body)>_FAILURE_FRAME_BYTES:
        body=json.dumps({'errno':None,'kind':'FAILURE_FRAME_LIMIT','site':None,'step':None},separators=(',',':'),
                        sort_keys=True).encode('ascii')
    return _FAILURE_FRAME+body.ljust(_FAILURE_FRAME_BYTES-len(_FAILURE_FRAME),b' ')


def _failure_facts(frame):
    """The parent's strict reading of one failure frame: {errno, kind, site, step} when FRAME is exactly one (its length,
    its prefix, canonical JSON of exactly those keys, space padding, a step of PRE_EXEC_STEPS, a kind by the one code
    rule or a class name, errno a non-negative integer within the bound or null, a site of one exact shape or null,
    _site_valid); else None."""
    if type(frame) is not bytes or len(frame)!=_FAILURE_FRAME_BYTES or frame[:len(_FAILURE_FRAME)]!=_FAILURE_FRAME:
        return None
    body=frame[len(_FAILURE_FRAME):].rstrip(b' ')
    try: value=json.loads(body.decode('ascii'))
    except (ValueError,UnicodeError,RecursionError): return None
    if (type(value) is not dict or set(value)!={'errno','kind','site','step'} or not _site_valid(value['site'])
            or json.dumps(value,separators=(',',':'),sort_keys=True).encode('ascii')!=body
            or value['step'] not in PRE_EXEC_STEPS or type(value['kind']) is not str
            or not (failure_code(value['kind']) or FAILURE_NAME.fullmatch(value['kind']))
            or (value['errno'] is not None and (type(value['errno']) is not int
                                                or not 0<=value['errno']<=_FAILURE_ERRNO_LIMIT))):
        return None
    return value


class _FailureReporter:
    """Task 22 (S2-R95): a measured spawn's entry (spawn_waiting installs it only when its port measures). It lends
    itself to the child port (failure_reporter), runs ENTRY, and reports the first failure before exec once on the
    ready pipe while the port still holds it, as one failure frame naming the port's step; the inner child then exits
    78 as it does unmeasured. A test's _exit sentinel (no Exception) is never reported."""
    def __init__(self,entry,bindings,ready):
        self.entry,self.b,self.ready=entry,bindings,ready
        self.started=self.written=False

    def __call__(self,port):
        self.started=True
        try: port.failure_reporter=self
        except Exception: pass
        try: return self.entry(port)
        except Exception as error:
            if getattr(port,'ready_fd',None) is not None: self.report(getattr(port,'step',None),error,port)
            raise

    def report(self,step,error,port=None):
        """One frame, once; a failed write changes nothing. Task 22b (S2-R96): an FD_DENIED at ATTESTATION carries the
        site the child's own /proc shows now (_attestation_site, PORT's)."""
        if self.written: return
        self.written=True
        try:
            site=(_attestation_site(port) if port is not None and step=='ATTESTATION'
                  and failure_kind(_failure_origin(error))=='FD_DENIED' else None)
            self.b.os.write(self.ready,failure_frame(step,error,site))
        except BaseException: pass

    def report_unstarted(self,error):
        """spawn_waiting's inner child failed before ENTRY ran (its stdio setup): step CHILD_STDIO."""
        if not self.started: self.report('CHILD_STDIO',error)


def report_failure(port):
    """Task 22 (S2-R95): from a confined child's own failure handler (the probe family's, which exits by itself), report
    the exception being handled once on its ready pipe when its spawn is measured (the port holds a _FailureReporter)
    and its ready frame is not yet written (ready_fd still set). Never raises."""
    try:
        reporter=getattr(port,'failure_reporter',None)
        if type(reporter) is _FailureReporter and getattr(port,'ready_fd',None) is not None:
            reporter.report(getattr(port,'step',None),sys.exc_info()[1],port)
    except Exception: pass


def _stat_identity(value):
    return (value.st_dev,value.st_ino)


def _view_skeleton(views):
    """The root-owned view skeleton establish_views leaves on the /run tmpfs, children before parents; it holds no
    role data, and its dev/null node is unlinked first. Removed only after that view's mount namespace is gone."""
    root,name=views.root+'/.root',views.role.lower()
    return tuple(root+suffix for suffix in (
        '/run/acceptance/'+name,'/run/acceptance/crash','/run/acceptance','/run','/dev/shm','/dev','/proc',
        '/tmp','/var',*('/'+directory for directory in reversed(VIEW_BIND_SOURCES)),''))


def _view_backing(views):
    """The role-owned directories behind a view's state binds and its crash bind, children before parents."""
    state,name=views.root+'/.state',views.role.lower()
    return tuple(state+suffix for suffix in ('/run/acceptance/'+name,'/run/acceptance','/run','/var','/tmp',''))+(
        '/run/acceptance/crash/'+name,)


def _storage_cleanup_child(launch,port):
    """C7 (R8): the storage cleanup child's one fixed operation; never an exec, a caller entry or a caller path.

    The role's own view (re-binding the state its stopped children left; a fresh /dev/shm, since the old one went
    with its namespace, P16), descriptors, UID and filter; its own scope-root verification (P66: the roots exactly
    as admitted, never the pre-exec strictness on the content the role created); the ready frame; then (P67) the
    metadata-only crash aggregate and the removal, both inside the parent's result-frame wait, which the shared
    cleanup end clamps; one fixed result frame; then it waits for the parent's EXIT and exits.
    """
    code=78
    try:
        port.establish_views(launch.views,reuse_state=True)
        port.close_unaudited_fds(launch.fds)
        port.drop_credentials(launch.uid,launch.uid); port.clear_capabilities(); port.no_new_privs()
        result=port.install_seccomp(launch.filter,1)
        if type(result) is not int or result!=0: _fail('TSYNC_FAILED')
        _check(_attestation(port.inspect()),launch,waiting=False)
        policy,filesystem=port.storage_ports()
        proof=storage.verify_role_scopes(launch.role,policy,filesystem,port)
        port.write_ready(proof.digest)
        if port.b.os.write(4,b'WAITING\n')!=8: _fail('ROLE_START_FAILED')
        aggregate=storage.crash_aggregate(proof.crash_root_fd,proof=proof)
        cleanup=storage.remove_role_state(proof)
        frame=_v1_encode(dict(version=1,kind='STORAGE_CLEANUP',role=launch.role,
                              removed=cleanup.guest_private_state_removed,code=cleanup.code,
                              policyDigest=aggregate.policy_digest,fileCount=aggregate.file_count,
                              directoryCount=aggregate.directory_count,logicalBytes=aggregate.logical_bytes,
                              allocatedBytes=aggregate.allocated_bytes))
        if port.b.os.write(4,frame)!=len(frame): _fail('ROLE_START_FAILED')
        if port.b.os.read(3,4)!=b'EXIT': _fail('CHANNEL_DENIED')
        code=0
    except BaseException: code=78
    port.b.os._exit(code)


def _proc_decimal(value):
    """One canonical /proc decimal field (signed, as seq_put_decimal_ll prints)."""
    if type(value) is not str or re.fullmatch('0|-?[1-9][0-9]{0,18}',value) is None: _fail('ATTESTATION_FAILED')
    return int(value)


def _native_observe(b,pid,launch,digest,pins,waiting,local=False,current_fds=None,inventory=None,node_profile=True):
    """Read kernel facts, never a self-authored `confined: true` receipt.

    uids, gids, groups, capabilities, no_new_privs, seccomp, seccomp_filters
    and tty_nr are observed here. fds, views and programs are the launch
    contract, returned only after the checks below observed each of them;
    filter_digest is the installed program's digest (T8-09). waiting None is
    an unbound runtime's: it is observed as exactly one seccomp filter over
    the exact inherited descriptor set checked below (plus the role's S10 Node
    profile), never a caller's bool.

    NODE_PROFILE (Task 23, S2-R107 D1; contract S10) is False only for a probe family's waiting check: a family runs
    the bootstrap's own Python image, never Node, so under a Node role's launch it still holds exactly FD0..4. The
    role children themselves keep the default, their role's measured profile.

    INVENTORY (Task 16b-1, measurement M12; S2-R3) is a dict only when the kernel port records under a MeasureSeal:
    the unbound check then still requires FD0..4 but records every descriptor above FD4 as (fd, link class, flags,
    errno) under its 'rows' key instead of enforcing the S10 Node profile. Every other check is unchanged.
    """
    base='/proc/'+str(pid)
    fields={}
    for line in b.read_file(base+'/status').decode('ascii').splitlines():
        key,_,value=line.partition(':'); fields[key]=value.strip()
    uid=tuple(map(int,fields['Uid'].split()[:3])); gid=tuple(map(int,fields['Gid'].split()[:3]))
    caps=tuple(int(fields[k],16) for k in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))
    filters=_proc_decimal(fields.get('Seccomp_filters'))
    # /proc/<pid>/stat: comm sits in parentheses and may itself hold ')' and
    # spaces; tty_nr is the fifth field after the last ')' (fs/proc/array.c
    # do_task_stat: state, ppid, pgid, sid, tty_nr).
    stat=b.read_file(base+'/stat',4096)
    after=stat[stat.rfind(b')')+1:].decode('ascii').split() if b')' in stat else []
    if len(after)<5: _fail('ATTESTATION_FAILED')
    tty_nr=_proc_decimal(after[4])
    listed=set(b.os.listdir(base+'/fd'))
    expected={str(fd) for fd in range(5)}
    if local:
        expected.update(str(fd) for fd in pins.values())
        # Reading /proc/fd transiently opens an observer FD; listdir closes it.
        listed={fd for fd in listed if _native_fd_exists(b,base,fd)}
        if not expected<=listed or len(listed-expected)>1: _fail('FD_DENIED')
    elif current_fds is not None:
        rows={str(row['fd']):row for row in current_fds}
        if len(rows)!=len(current_fds) or not expected<=set(rows) or len(rows)>55: _fail('FD_DENIED')
        if listed-set(rows): _fail('NATIVE_CURRENT_INVENTORY_UNAVAILABLE')
        if listed!=set(rows): _fail('FD_DENIED')
        for fd,row in rows.items():
            metadata=b.os.stat(base+'/fd/'+fd)
            info=b.read_file(base+'/fdinfo/'+fd).decode('ascii')
            flags=int(next(x.split()[1] for x in info.splitlines() if x.startswith('flags:')),8)
            if (str(metadata.st_dev),str(metadata.st_ino),flags)!=(row['device'],row['inode'],row['flags']): _fail('FD_DENIED')
            # S10: a Node row's kind is observed again at every check. Its anonymous-inode kinds share one inode, so
            # device, inode and flags alone cannot tell an epoll instance from a timerfd at the same FD.
            if row['kind'] in NODE_RUNTIME_KINDS and _node_runtime_kind(b.os.readlink(base+'/fd/'+fd),flags)!=row['kind']:
                _fail('FD_DENIED')
    elif inventory is not None:
        # Task 16b-1 (M12): the rows above FD4 at WAITING, recorded and never compared with the Node profile.
        if not expected<=listed: _fail('FD_DENIED')
        inventory['rows']=[_waiting_row(b,base,name) for name in sorted(listed-expected,key=_fd_number)]
    else:
        # S10 (S2-D11 A): unbound, a role holds exactly FD0..4 plus its Node profile's descriptors, each of the
        # profile's kind and exact flags (Task 23, S2-R107 D1: M12's 14 rows for each Node role). PROXY has no
        # profile, and a probe family (NODE_PROFILE False) holds exactly FD0..4 under any role's launch.
        profile=_node_profile(launch.role) if node_profile else ()
        expected.update(str(fd) for fd,_,_ in profile)
        if listed!=expected: _fail('FD_DENIED')
        observed=[(fd,)+_node_runtime_row(b,base,fd) for fd,_,_ in profile]
        if node_profile: _require_node_profile(launch.role,[row[:3] for row in observed])
        # S2-R25 (M2): before any bind, a profile pipe row is never the inherited COMMAND or RESULT pipe itself.
        inherited=(b.os.readlink(base+'/fd/3'),b.os.readlink(base+'/fd/4')) if observed else ()
        if any(row[1] in _NODE_PIPE_KINDS and row[5] in inherited for row in observed): _fail('FD_DENIED')
    for fd in (0,1,2):
        if b.os.readlink(base+'/fd/'+str(fd))!='/dev/null': _fail('FD_DENIED')
    links=[b.os.readlink(base+'/fd/'+str(fd)) for fd in (3,4)]
    if any(not re.fullmatch(r'pipe:\[\d+\]',x) for x in links) or links[0]==links[1]: _fail('FD_DENIED')
    # Direction is independently observed from Linux fdinfo flags.
    for fd,direction in ((3,0),(4,1)):
        info=b.read_file(base+'/fdinfo/'+str(fd)).decode('ascii')
        flags=int(next(x.split()[1] for x in info.splitlines() if x.startswith('flags:')),8)
        if flags&3!=direction: _fail('FD_DENIED')
    if not local:
        if b.read_file(base+'/cmdline',4096).split(b'\0')[:-1] != [a.encode() for a in launch.argv]: _fail('PROGRAM_DENIED')
        for namespace in ('pid','mnt'):
            if b.os.readlink(base+'/ns/'+namespace)==b.os.readlink('/proc/self/ns/'+namespace): _fail('VIEW_DENIED')
        if b.os.readlink(base+'/ns/user')!=b.os.readlink('/proc/self/ns/user'): _fail('VIEW_DENIED')
        root,view=b.os.stat(base+'/root'),b.os.stat(launch.views.root+'/.root')
        if (root.st_dev,root.st_ino)!=(view.st_dev,view.st_ino): _fail('VIEW_DENIED')
    devices=set(b.os.listdir(('/' if local else base+'/root/')+'dev'))
    if devices!={'null','shm'}: _fail('VIEW_DENIED')
    prefix='' if local else base+'/root'
    mounts={};points=[]
    for line in b.read_file(base+'/mountinfo').decode('ascii').splitlines():
        left,right=line.split(' - ',1); mount_fields=left.split(); points.append(mount_fields[4])
        super_fields=right.split()
        mounts[mount_fields[4]]=(set(mount_fields[5].split(',')),super_fields[0],
                                 set(super_fields[2].split(',')) if len(super_fields)>2 else set())
    # P47: a missing, stacked (duplicate) or extra row, such as an old-root
    # /run, /dev or /sys left attached, is a view other than the pivoted one.
    if sorted(points)!=sorted(_view_mount_points(launch.role)): _fail('VIEW_DENIED')
    if any('ro' not in mounts.get('/'+directory,(set(),None))[0] for directory in VIEW_BIND_SOURCES): _fail('VIEW_DENIED')
    for path in ('/tmp','/var','/run/acceptance/'+launch.role.lower()):
        if mounts.get(path,(None,None))[1]!='tmpfs': _fail('VIEW_DENIED')
        metadata=b.os.stat(prefix+path)
        if (metadata.st_mode&0o777!=0o700 or metadata.st_uid!=launch.uid or metadata.st_gid!=launch.uid or
            metadata.st_dev!=getattr(b,'run_device',None)): _fail('VIEW_DENIED')
    # C7 (E5, P50): /dev/shm is the role's own 64 MiB tmpfs (Linux 6.8 mm/shmem.c:4223-4224 shows its size as
    # K(max_blocks), size=65536k), rw, nosuid, nodev and noexec, on neither the run nor the crash device;
    # /run/acceptance/crash is the role's 0700 directory of the bootstrap's 1 MiB crash tmpfs (size=1024k), whose
    # device check_appliance records. Both roots are the role's own 0700 directories.
    run_device,crash_device=getattr(b,'run_device',None),getattr(b,'crash_device',None)
    shm_options,shm_type,shm_super=mounts.get('/dev/shm',(set(),None,set()))
    _,crash_type,crash_super=mounts.get('/run/acceptance/crash',(set(),None,set()))
    shm,crash=b.os.stat(prefix+'/dev/shm'),b.os.stat(prefix+'/run/acceptance/crash')
    if (shm_type!='tmpfs' or not {'rw','nosuid','nodev','noexec'}<=shm_options or 'size=65536k' not in shm_super or
        crash_type!='tmpfs' or 'size=1024k' not in crash_super or crash_device is None or
        crash.st_dev!=crash_device or shm.st_dev in (run_device,crash_device) or
        any(m.st_mode&0o777!=0o700 or m.st_uid!=launch.uid or m.st_gid!=launch.uid for m in (shm,crash))):
        _fail('VIEW_DENIED')
    if set(b.os.listdir(prefix+'/run/acceptance'))!={launch.role.lower(),'crash'}: _fail('VIEW_DENIED')
    if local:
        initial=getattr(b,'initial_namespaces',{})
        if (any(b.os.readlink('/proc/self/ns/'+name)==initial.get(name) for name in ('pid','mnt')) or
            b.os.readlink('/proc/self/ns/user')!=initial.get('user')): _fail('VIEW_DENIED')
    if digest is None: _fail('ATTESTATION_FAILED')
    if waiting is None: waiting=filters==1
    return dict(pid=pid,run_id=launch.run_id,role=launch.role,uids=uid,gids=gid,
        groups=tuple(map(int,fields['Groups'].split())),capabilities=caps,
        no_new_privs=int(fields['NoNewPrivs']),seccomp=int(fields['Seccomp']),filter_digest=digest,
        fds=launch.fds,views=launch.views,waiting=waiting,programs=launch.programs,
        seccomp_filters=filters,tty_nr=tty_nr)


def _native_fd_exists(b,base,fd):
    try: b.os.readlink(base+'/fd/'+fd); return True
    except FileNotFoundError: return False


# Contract S10 (S2-D11 A): the closed vocabulary of a Node role's descriptor kinds above FD4 (CONTROLLER, BROWSER and
# VERIFIER run Node), and each Node role's exact profile of ordered (fd, kind, flags) rows. Task 23 (ruling S2-R107 D1,
# the owner's "Approve all, D12 B" of 2026-12-05): each Node role's profile is M12's 14 rows, byte-equal on boots 5, 6
# and 7 (flags as fdinfo prints them, octal). M12 carries no identity, so whether a read row and a write row are one
# pipe's two ends is not attested (S10 (c), a residual). The host compiles the same table (BootstrapHandoff.swift
# nodeRuntimeProfiles), checked against this export (NODE_PROFILE_INPUT).
NODE_RUNTIME_KINDS=('NODE_EPOLL','NODE_EVENTFD','NODE_PIPE_READ','NODE_PIPE_WRITE','NODE_SIGNALFD','NODE_TIMERFD')
_M12_NODE_PROFILE=(
    (5,'NODE_EPOLL',0o2000002),(6,'NODE_PIPE_READ',0o2000000),(7,'NODE_PIPE_WRITE',0o2000001),
    (8,'NODE_PIPE_READ',0o2004000),(9,'NODE_PIPE_WRITE',0o2004001),(10,'NODE_EVENTFD',0o2004002),
    (11,'NODE_EPOLL',0o2000002),(12,'NODE_PIPE_READ',0o2004000),(13,'NODE_PIPE_WRITE',0o2004001),
    (14,'NODE_EVENTFD',0o2004002),(15,'NODE_EPOLL',0o2000002),(16,'NODE_PIPE_READ',0o2004000),
    (17,'NODE_PIPE_WRITE',0o2004001),(18,'NODE_EVENTFD',0o2004002))
NODE_RUNTIME_PROFILES=MappingProxyType({'CONTROLLER':_M12_NODE_PROFILE,'BROWSER':_M12_NODE_PROFILE,
                                        'VERIFIER':_M12_NODE_PROFILE})
_NODE_ROLES=('CONTROLLER','BROWSER','VERIFIER')
_RUNTIME_FD_KINDS={
    'NULL','COMMAND','RESULT','PROXY_LISTENER','PROXY_STOP_SELECTOR',
    'PROXY_ACCEPTED_STREAM','PROXY_VSOCK_STREAM','PROXY_CONNECT_SELECTOR',
}|set(NODE_RUNTIME_KINDS)
# Above FD4 PROXY holds only its own kinds (compB M-2), and a Node role only its S10 profile's.
_PROXY_RUNTIME_KINDS=frozenset(kind for kind in _RUNTIME_FD_KINDS if kind.startswith('PROXY_'))
_SELECTOR_KINDS=frozenset(('PROXY_STOP_SELECTOR','PROXY_CONNECT_SELECTOR'))
# Task 22b (ruling S2-R96), measure only: the site of a failure frame's FD_DENIED at ATTESTATION (_attestation_site):
# which local descriptor check of _native_observe refuses, with only counts, fixed link classes (the M12 classes, at most
# _SITE_CLASS_LIMIT, '+'-joined) and booleans; never a path, pid, inode, device number or link text. Each check's exact
# keys and their types.
_SITE_CLASSES=frozenset(NODE_RUNTIME_KINDS)|{'PIPE_OTHER','SOCKET','ANON_INODE_OTHER','PATH','OTHER','UNREADABLE'}
_SITE_CLASS_LIMIT=4
_SITE_SHAPES=MappingProxyType({
    'SET_MISSING':{'missing':int},
    'SET_EXTRA':{'extra':int,'classes':str},
    'STDIO_LINK':{'fd%d%s'%(fd,name):bool for fd in (0,1,2) for name in ('Link','Device')},
    'CHANNEL_LINK':{'fd3Pipe':bool,'fd4Pipe':bool,'distinct':bool},
    'CHANNEL_FLAGS':{'fd3Read':bool,'fd4Write':bool},
    'NONE':{},
    'UNREADABLE':{}})


def _site_valid(site):
    """True when SITE is null or one exact site shape: its check, exactly that check's keys, each of its type; counts
    within the frame's bound (SET_MISSING at least one missing, SET_EXTRA at least two extra); classes 1 to
    _SITE_CLASS_LIMIT fixed classes, as many as the extras up to the limit."""
    if site is None: return True
    if type(site) is not dict or site.get('check') not in _SITE_SHAPES: return False
    shape=_SITE_SHAPES[site['check']]
    if set(site)!={'check',*shape} or any(type(site[key]) is not kind for key,kind in shape.items()): return False
    if 'missing' in shape and not 1<=site['missing']<=_FAILURE_ERRNO_LIMIT: return False
    if 'extra' in shape:
        names=site['classes'].split('+')
        if (not 2<=site['extra']<=_FAILURE_ERRNO_LIMIT or len(names)!=min(site['extra'],_SITE_CLASS_LIMIT)
                or any(name not in _SITE_CLASSES for name in names)): return False
    return True


def _attestation_site(port):
    """Task 22b (S2-R96), measure only: replay _native_observe's local descriptor checks (local=True: the set, FD0..2's
    link, FD3/FD4's links, their directions) in their order over this child's own /proc, and return the first that
    refuses as a site: SET_MISSING (how many of FD0..4 and the pins are absent), SET_EXTRA (how many others, the classes
    of the first _SITE_CLASS_LIMIT), STDIO_LINK (per FD0..2: does its link read /dev/null; is it a character device with
    the view /dev/null's st_rdev), CHANNEL_LINK, CHANNEL_FLAGS, NONE when all pass, UNREADABLE when the replay itself
    cannot read. It runs in the failed child right after the refusal, before its exit, with nothing opened between."""
    try:
        b=port.b; base='/proc/'+str(b.os.getpid())
        expected={str(fd) for fd in range(5)}|{str(fd) for fd in port.pins.values()}
        listed={fd for fd in b.os.listdir(base+'/fd') if _native_fd_exists(b,base,fd)}
        if not expected<=listed: return {'check':'SET_MISSING','missing':len(expected-listed)}
        extra=sorted(listed-expected,key=_fd_number)
        if len(extra)>1:
            return {'check':'SET_EXTRA','extra':len(extra),
                    'classes':'+'.join(_waiting_row(b,base,name)[1] for name in extra[:_SITE_CLASS_LIMIT])}
        null=b.os.stat('/dev/null'); stdio={}
        for fd in (0,1,2):
            node=b.os.fstat(fd)
            stdio['fd%dLink'%fd]=b.os.readlink(base+'/fd/'+str(fd))=='/dev/null'
            stdio['fd%dDevice'%fd]=bool(_statmod.S_ISCHR(node.st_mode)) and node.st_rdev==null.st_rdev
        if not all(stdio['fd%dLink'%fd] for fd in (0,1,2)): return {'check':'STDIO_LINK',**stdio}
        links=[b.os.readlink(base+'/fd/'+str(fd)) for fd in (3,4)]
        pipes=[re.fullmatch(r'pipe:\[\d+\]',link) is not None for link in links]
        if not all(pipes) or links[0]==links[1]:
            return {'check':'CHANNEL_LINK','fd3Pipe':pipes[0],'fd4Pipe':pipes[1],'distinct':links[0]!=links[1]}
        directions=[fdinfo_facts(b.read_file(base+'/fdinfo/'+str(fd),4096))[0]&3==direction
                    for fd,direction in ((3,0),(4,1))]
        if not all(directions): return {'check':'CHANNEL_FLAGS','fd3Read':directions[0],'fd4Write':directions[1]}
        return {'check':'NONE'}
    except Exception: return {'check':'UNREADABLE'}
# Kinds whose device:inode may repeat, each only within its class: distinct epoll selectors may share one anonymous
# inode; every anonymous-inode Node kind is the one singleton anon inode (linux-6.8 fs/anon_inodes.c:97, :147, :237);
# a pipe's two ends are one inode (fs/pipe.c:947-958).
_SHARED_IDENTITY_CLASSES=MappingProxyType(dict(
    {kind:'SELECTOR' for kind in _SELECTOR_KINDS},
    NODE_EPOLL='ANON_INODE',NODE_EVENTFD='ANON_INODE',NODE_SIGNALFD='ANON_INODE',NODE_TIMERFD='ANON_INODE',
    NODE_PIPE_READ='PIPE',NODE_PIPE_WRITE='PIPE'))
# S2-R25 (b), (M2): a Node pipe end's two kinds.
_NODE_PIPE_KINDS=frozenset(('NODE_PIPE_READ','NODE_PIPE_WRITE'))
# R13 kernel text formats: the /proc/<pid>/fd/N link of each anonymous-inode Node kind. fs/anon_inodes.c:33-37 prints
# 'anon_inode:%s' of the name passed at fs/eventpoll.c:2055, fs/eventfd.c:406, fs/signalfd.c:278, fs/timerfd.c:446.
_NODE_RUNTIME_LINKS={'anon_inode:[eventpoll]':'NODE_EPOLL','anon_inode:[eventfd]':'NODE_EVENTFD',
                     'anon_inode:[signalfd]':'NODE_SIGNALFD','anon_inode:[timerfd]':'NODE_TIMERFD'}


def _node_runtime_kind(link,flags):
    """S10: one Node descriptor's kind from its /proc/<pid>/fd/N link and fdinfo flags; anything else is FD_DENIED.

    An anonymous inode's link names its class. A pipe end (fs/pipe.c:879-882 'pipe:[%lu]') is the read end when
    flags & O_ACCMODE is O_RDONLY and the write end when it is O_WRONLY (fs/pipe.c:947-958).
    """
    if type(link) is str and link in _NODE_RUNTIME_LINKS: return _NODE_RUNTIME_LINKS[link]
    if type(link) is str and type(flags) is int and re.fullmatch(r'pipe:\[\d+\]',link):
        for mode,kind in ((0,'NODE_PIPE_READ'),(1,'NODE_PIPE_WRITE')):
            if flags&3==mode: return kind
    _fail('FD_DENIED')


def _node_runtime_row(b,base,fd):
    """(kind, flags, device, inode, link) of descriptor FD of the process whose /proc directory is BASE, from its
    link, its fdinfo and its own stat, never a fstat in this process."""
    path=base+'/fd/'+str(fd)
    flags,_=fdinfo_facts(b.read_file(base+'/fdinfo/'+str(fd),4096))
    metadata=b.os.stat(path)
    link=b.os.readlink(path)
    return _node_runtime_kind(link,flags),flags,str(metadata.st_dev),str(metadata.st_ino),link


def _fd_number(name):
    """One /proc/<pid>/fd entry name as its descriptor number; anything else is FD_DENIED."""
    if type(name) is not str or _FD_NAME.fullmatch(name) is None or int(name)>4095: _fail('FD_DENIED')
    return int(name)


def _link_class(link,flags):
    """Task 16b-1 (M12): one descriptor's fixed link class, never its link text (R13; contract S11, from the 16b-1 format
    transcription of linux-6.8). readlink of /proc/<pid>/fd/N is d_path of the open file's path (fs/proc/fd.c:171-192,
    fs/proc/base.c:1770): a pseudo file's dentry gives its d_dname text, built by dynamic_dname (fs/d_path.c:281-283,
    :301-316), and never carries d_path's " (deleted)" suffix (:288, the normal path only), so those classes match the
    whole text. Its S10 Node kind when the link and flags name one (_node_runtime_kind, so no Linux value is spelled
    again here); else PIPE_OTHER (another 'pipe:[%lu]' end, fs/pipe.c:879-883), SOCKET ('socket:[%lu]', net/socket.c:
    360-364), ANON_INODE_OTHER (another 'anon_inode:%s', fs/anon_inodes.c:33-37), PATH (d_path's normal path, which
    starts with '/', a deleted file's " (deleted)" included) or OTHER."""
    try: return _node_runtime_kind(link,flags)
    except ConfinementError: pass
    if type(link) is not str: return 'OTHER'
    if re.fullmatch(r'pipe:\[\d+\]',link): return 'PIPE_OTHER'
    if re.fullmatch(r'socket:\[\d+\]',link): return 'SOCKET'
    if link.startswith('anon_inode:'): return 'ANON_INODE_OTHER'
    return 'PATH' if link.startswith('/') else 'OTHER'


def _waiting_row(b,base,name):
    """(fd, link class, flags, errno) of descriptor NAME of the process whose /proc directory is BASE (Task 16b-1, M12).
    A link readlink cannot return is the fixed class UNREADABLE, with readlink's errno as the integer it raised (fix
    round 1, review m6): dynamic_dname refuses a d_dname text longer than 63 bytes with ENAMETOOLONG and never
    truncates (fs/d_path.c:308-312), so an over-long 'anon_inode:<name>' link is refused there, not cut; an access
    refusal or a descriptor closed meanwhile shows its own errno. The row is still recorded and the inspection goes on.
    A link read is errno None."""
    fd=_fd_number(name)
    flags,_=fdinfo_facts(b.read_file(base+'/fdinfo/'+name,4096))
    try: link=b.os.readlink(base+'/fd/'+name)
    except OSError as error:
        return (fd,'UNREADABLE',flags,error.errno if type(error.errno) is int and error.errno>=0 else None)
    return (fd,_link_class(link,flags),flags,None)


def _node_profile(role):
    """S10: ROLE's exact Node descriptor profile above FD4; none for PROXY or any role but the three Node roles."""
    return tuple(NODE_RUNTIME_PROFILES.get(role,())) if role in _NODE_ROLES else ()


def _require_node_profile(role,observed):
    """FD_DENIED unless OBSERVED, the (fd, kind, flags) rows above FD4 in FD order, equal ROLE's profile exactly:
    order, kind, flags and count."""
    if list(observed)!=list(_node_profile(role)): _fail('FD_DENIED')


_DECIMAL=re.compile('0|[1-9][0-9]{0,19}')
_FD_NAME=re.compile('0|[1-9][0-9]{0,3}')
_U64_MAX=18446744073709551615


def _decimal(value):
    """Canonical unsigned decimal of at most 20 digits that fits a u64 (Swift twin)."""
    return type(value) is str and _DECIMAL.fullmatch(value) is not None and int(value)<=_U64_MAX


def fdinfo_facts(data):
    """(flags, tfd targets) from one Linux /proc/<pid>/fdinfo/<fd> text.

    `flags:` is the octal open-file flags line, exactly once. `tfd:` lines exist
    only for an epoll instance (one per registered target); their sorted target
    FD numbers bind a selector's identity beyond its shared anonymous inode
    (E4/C5, compA M-3). A procfs text format, like `flags:` (ABI ruling R13).
    """
    if type(data) is not bytes or len(data)>4096: _fail('FD_DENIED')
    try: lines=data.decode('ascii').splitlines()
    except UnicodeError: _fail('FD_DENIED')
    flags=[line.split() for line in lines if line.startswith('flags:')]
    if len(flags)!=1 or len(flags[0])!=2 or re.fullmatch('[0-7]{1,22}',flags[0][1]) is None: _fail('FD_DENIED')
    targets=[]
    for line in lines:
        if line.startswith('tfd:'):
            fields=line.split()
            if len(fields)<2 or _FD_NAME.fullmatch(fields[1]) is None or int(fields[1])>4095: _fail('FD_DENIED')
            targets.append(int(fields[1]))
    if len(set(targets))!=len(targets): _fail('FD_DENIED')
    return int(flags[0][1],8),tuple(sorted(targets))


def runtime_rows(value,role,lifecycle,*,_allow_proxy_pre_listener=False):
    """Pure RoleRuntimeObservation wire checks for one fixed role (amendment 4.1).

    Shared by the bootstrap observer, the composition consumer and, through the
    exported divergence vectors, the Swift twin `validateRoleRuntimeV1`.
    """
    if (type(value) is not dict
            or set(value)!=set(('role','childId','pipeId','lifecycle',
                                'inheritedFDs','currentFDs'))
            or role not in UIDS or value['role']!=role
            or value['lifecycle']!=lifecycle
            or lifecycle not in ('WAITING','SERVICE','BROWSER_ACTIVE')
            or not _run(value['childId']) or not _run(value['pipeId'])
            or value['inheritedFDs']!=[0,1,2,3,4]
            or type(value['currentFDs']) is not list
            or not 5<=len(value['currentFDs'])<=55):
        _fail('FD_DENIED')
    seen=[];owners=set()
    for row in value['currentFDs']:
        if (type(row) is not dict
                or set(row)!=set(('fd','kind','device','inode','flags','ownerId',
                                  'acquiredGeneration'))
                or type(row['fd']) is not int or not 0<=row['fd']<=4095
                or row['kind'] not in _RUNTIME_FD_KINDS
                or not _decimal(row['device']) or not _decimal(row['inode'])
                or type(row['flags']) is not int or not 0<=row['flags']<=9007199254740991
                or not _run(row['ownerId']) or row['ownerId'] in owners
                or type(row['acquiredGeneration']) is not int
                or row['acquiredGeneration']!=1):
            _fail('FD_DENIED')
        seen.append(row['fd']);owners.add(row['ownerId'])
    if seen!=sorted(set(seen)) or seen[:5]!=[0,1,2,3,4]: _fail('FD_DENIED')
    if [row['kind'] for row in value['currentFDs'][:5]]!=[
            'NULL','NULL','NULL','COMMAND','RESULT']:
        _fail('FD_DENIED')
    if len({(row['device'],row['inode'])
            for row in value['currentFDs'][3:5]})!=2:
        _fail('FD_DENIED')
    # S10: with an empty profile a WAITING role holds exactly FD0..4, and unknown Node internals stay unavailable;
    # with a pinned profile its rows above FD4 must equal that profile exactly (below).
    profile=_node_profile(role)
    if lifecycle=='WAITING' and not profile and len(value['currentFDs'])!=5:
        _fail('NATIVE_CURRENT_INVENTORY_UNAVAILABLE')
    if role!='PROXY' and any(
            row['kind'].startswith('PROXY_') for row in value['currentFDs']):
        _fail('FD_DENIED')
    # compB M-2, T10 divergences: above FD4 PROXY holds only its own runtime kinds, never
    # a NULL/COMMAND/RESULT row and never another role's extra descriptor. S10: a Node
    # role holds exactly its own profile's rows there (none while the profiles are empty),
    # and a Node kind is never PROXY's.
    above=[row for row in value['currentFDs'] if row['fd']>=5]
    if role=='PROXY':
        if any(row['kind'] not in _PROXY_RUNTIME_KINDS for row in above): _fail('FD_DENIED')
    else:
        # S2-R25 (M1): only Node kinds, whatever the table says, as the host twin requires.
        if any(row['kind'] not in NODE_RUNTIME_KINDS for row in above): _fail('FD_DENIED')
        _require_node_profile(role,[(row['fd'],row['kind'],row['flags']) for row in above])
    if role=='PROXY':
        counts={kind:sum(row['kind']==kind for row in value['currentFDs'])
                for kind in _RUNTIME_FD_KINDS}
        if (lifecycle!='SERVICE'
                or counts['PROXY_LISTENER']!=(0 if _allow_proxy_pre_listener else 1)
                or counts['PROXY_STOP_SELECTOR']>1
                or counts['PROXY_ACCEPTED_STREAM']>16
                or counts['PROXY_VSOCK_STREAM']>16
                or counts['PROXY_CONNECT_SELECTOR']>16
                or counts['PROXY_VSOCK_STREAM']>counts['PROXY_ACCEPTED_STREAM']
                or counts['PROXY_CONNECT_SELECTOR']>counts['PROXY_ACCEPTED_STREAM']):
            _fail('FD_DENIED')
    # From FD3 on, pipe and socket identities are unique and a shared-identity row never
    # aliases one. A shared identity repeats only within its class: an epoll selector
    # (whose anonymous inode distinct selectors may share) only with a selector, an S10
    # anonymous-inode kind only with another, a Node pipe end only with a pipe end.
    plain=[(row['device'],row['inode']) for row in value['currentFDs'][3:]
           if row['kind'] not in _SHARED_IDENTITY_CLASSES]
    shared={}
    for row in value['currentFDs'][3:]:
        identity_class=_SHARED_IDENTITY_CLASSES.get(row['kind'])
        if (identity_class is not None
                and shared.setdefault((row['device'],row['inode']),identity_class)!=identity_class):
            _fail('FD_DENIED')
    if len(set(plain))!=len(plain) or set(shared)&set(plain): _fail('FD_DENIED')
    # S2-R25 (a): every anonymous-inode Node row is the one singleton anon inode, so they all
    # share one identity. (b): a pipe has one read end and one write end, so a pipe inode
    # carries at most one NODE_PIPE_READ row and one NODE_PIPE_WRITE row.
    if len({(row['device'],row['inode']) for row in value['currentFDs']
            if _SHARED_IDENTITY_CLASSES.get(row['kind'])=='ANON_INODE'})>1:
        _fail('FD_DENIED')
    ends=[(row['device'],row['inode'],row['kind']) for row in value['currentFDs']
          if row['kind'] in _NODE_PIPE_KINDS]
    if len(set(ends))!=len(ends): _fail('FD_DENIED')
    return {key:([dict(row) for row in value[key]] if key=='currentFDs'
                 else list(value[key]) if key=='inheritedFDs' else value[key])
            for key in ('role','childId','pipeId','lifecycle','inheritedFDs','currentFDs')}


def validate_runtime_observation(value,handoff,lifecycle,*,originals=None,_allow_proxy_pre_listener=False):
    """Strictly retain inherited authority separately from current inventory.

    With `originals`, the row must also equal that retained original record
    exactly (the Swift twin's canonical original equality).
    """
    if type(handoff) is not RoleHandoff: _fail('FD_DENIED')
    row=runtime_rows(value,handoff.launch.role,lifecycle,
                     _allow_proxy_pre_listener=_allow_proxy_pre_listener)
    if originals is not None and row!=originals: _fail('FD_DENIED')
    return row


# Task 16c (owner decision 2026-11-20, "Move check to the bootstrap"; P73-P80, C9): the BROWSER family's descriptor
# and status inventory, taken by this root bootstrap, never by the uid-10002 worker (a non-dumpable Chromium child's
# 0500 /proc/<pid>/fd belongs to root: fs/proc/base.c:1845-1861, :3250). Plan-chosen bounds (P75; Stage 2 may
# tighten them, widening needs a decision); RLIMIT_NOFILE 4096 bounds a member's descriptor names, as for PROXY.
_FAMILY_ATTEMPTS=5
_FAMILY_RETRY_MS=50
_FAMILY_LIMIT_MS=1000
_FAMILY_MAX_MEMBERS=256
_FAMILY_MAX_PIDS=4096
_FAMILY_STATUS_BYTES=8192
_FAMILY_TABLE_BYTES=1048576
_FAMILY_POINTS=('LAUNCH','POST_LOAD','FINAL')
# The controller's two requested points and the ordinal each returns (LAUNCH, bootstrap-internal, is ordinal 1).
_FAMILY_REQUESTS=MappingProxyType({'POST_LOAD':2,'FINAL':3})
_FAMILY_PID=re.compile('[1-9][0-9]{0,9}')
_FAMILY_DECIMAL=re.compile('0|[1-9][0-9]*')
_FAMILY_SOCKET=re.compile(r'socket:\[(0|[1-9][0-9]*)\]')
# fs/proc/array.c:126-140 task_state_array, as task_state prints it (:181-182). A zombie or dead task has already
# run exit_files and exit_task_namespaces (kernel/exit.c:866, :870): no descriptors, no net directory (K6). That is
# per task: a zombie group leader whose other threads still run, or a thread with its own descriptor table, can hold
# descriptors /proc/<tgid>/fd does not show (C10 residual, review E-2/M-2).
_FAMILY_STATES=frozenset(('R (running)','S (sleeping)','D (disk sleep)','T (stopped)','t (tracing stop)','X (dead)',
                          'Z (zombie)','P (parked)','I (idle)'))
_FAMILY_EXITED=frozenset(('X (dead)','Z (zombie)'))
# fs/proc/array.c:160-161 and :187 (PPid, the real parent's tgid in the reader's pid namespace), :189-196 (four Uid
# and four Gid fields, tab separated), :335-340 (NoNewPrivs, Seccomp, Seccomp_filters): each `Key:\t` exactly once.
_FAMILY_STATUS_ROWS=(b'Uid',b'Gid',b'NoNewPrivs',b'Seccomp',b'Seccomp_filters',b'PPid',b'State')
# The five socket tables a member's own /proc/<pid>/net shows (its own netns, fs/proc/proc_net.c:267-300), with the
# Linux 6.8 header texts compared after whitespace normalization: net/unix/af_unix.c:3282-3283; net/ipv4/
# tcp_ipv4.c:2945-2947; net/ipv6/tcp_ipv6.c:2271-2273; net/ipv4/udp.c:3098-3100; include/net/transp_v6.h:60-64.
# Rows: af_unix.c:3289-3318 (`%pK: %08X %08X %08X %04X %02X %5lu`, then a space and the raw path); tcp_ipv4.c:2896,
# tcp_ipv6.c:2212, udp.c:3082 and net/ipv6/datagram.c:1056 (the inode is the tenth field). Request and TIME_WAIT
# rows carry inode 0 (tcp_ipv4.c:2835, :2929), which attributes nothing. Socket inodes come from get_next_ino
# (net/socket.c:640), unique across network namespaces. These are procfs text formats, not ABI values (R13).
_FAMILY_TABLES=(
    ('unix','UNIX',b'Num RefCount Protocol Flags Type St Inode Path'),
    ('tcp','TCP',b'sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode'),
    ('tcp6','TCP',b'sl local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode'),
    ('udp','UDP',b'sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref '
                 b'pointer drops'),
    ('udp6','UDP',b'sl local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref '
                  b'pointer drops'))
# P80 (folds Task 16 m-4): the strict 6.8 unix row. A lowercase-hex %pK token (16 digits on LP64) and ':', five
# uppercase-hex fields of widths 8, 8, 8, 4 and 2, the %5lu inode (padded to five columns), then optionally a space
# and the raw path. A row a newline in a path split off fails this grammar.
_FAMILY_UNIX_ROW=re.compile(rb'[0-9a-f]{16}: [0-9A-F]{8} [0-9A-F]{8} [0-9A-F]{8} [0-9A-F]{4} [0-9A-F]{2} ( *)'
                            rb'(0|[1-9][0-9]*)(?: [^\n]*)?')
_FAMILY_TABLE_INODE=re.compile(rb'0|[1-9][0-9]*')


class _FamilyStop(Exception):
    """A terminal family outcome; its code is the inspection's ConfinementError."""
    def __init__(self,code): super().__init__(code); self.code=code


class _FamilyRetry(Exception):
    """A transient attempt (P75): discarded and retried. unattributed: it failed on an UNATTRIBUTED socket."""
    def __init__(self,unattributed): super().__init__('FAMILY_RETRY'); self.unattributed=unattributed


def _family_rows(data,keys):
    """Exactly one `Key:\\tvalue` row for each of KEYS in one /proc/<pid>/status text; any other row is ignored
    unread (Name's comm has its newlines escaped, fs/proc/array.c:115, so no row can be injected through it)."""
    if type(data) is not bytes: raise _FamilyStop('FAMILY_UNREADABLE')
    rows={}
    for line in data.split(b'\n'):
        key,separator,value=line.partition(b':')
        if not separator or key not in keys: continue
        if key in rows or value[:1]!=b'\t': raise _FamilyStop('FAMILY_UNREADABLE')
        rows[key]=value[1:].decode('ascii')
    if set(rows)!=set(keys): raise _FamilyStop('FAMILY_UNREADABLE')
    if b'PPid' in rows and _FAMILY_DECIMAL.fullmatch(rows[b'PPid']) is None: raise _FamilyStop('FAMILY_UNREADABLE')
    if b'State' in rows and rows[b'State'] not in _FAMILY_STATES: raise _FamilyStop('FAMILY_UNREADABLE')
    return rows


def _family_member_status(data):
    """A member's status rules (C9): all four Uid and all four Gid fields 10002, NoNewPrivs 1, Seccomp exactly
    SECCOMP_MODE_FILTER, Seccomp_filters at least 1. A violation is FAMILY_DENIED; a missing, duplicate or
    non-canonical row is FAMILY_UNREADABLE. Capabilities are not checked (Chromium's zygote holds them in its own
    user namespace)."""
    rows=_family_rows(data,_FAMILY_STATUS_ROWS)
    def decimal(text):
        if _FAMILY_DECIMAL.fullmatch(text) is None: raise _FamilyStop('FAMILY_UNREADABLE')
        return int(text)
    ids=[]
    for key in (b'Uid',b'Gid'):
        fields=rows[key].split('\t')
        if len(fields)!=4: raise _FamilyStop('FAMILY_UNREADABLE')
        ids.extend(decimal(field) for field in fields)
    facts={'seccomp':decimal(rows[b'Seccomp']),'filters':decimal(rows[b'Seccomp_filters']),
           'no_new_privs':decimal(rows[b'NoNewPrivs']),'state':rows[b'State']}
    if facts['seccomp']!=2: raise _FamilyStop('FAMILY_DENIED')
    if any(value!=UIDS['BROWSER'] for value in ids) or facts['no_new_privs']!=1 or facts['filters']<1:
        raise _FamilyStop('FAMILY_DENIED')
    return facts


def _family_fd_names(names):
    """A member's /proc/<pid>/fd listing: unique canonical names 0..4095, at most 4096 of them."""
    if (type(names) is not list or len(names)>4096
            or any(type(name) is not str or _FD_NAME.fullmatch(name) is None or int(name)>4095 for name in names)
            or len(set(names))!=len(names)):
        raise _FamilyStop('FAMILY_UNREADABLE')
    return sorted(int(name) for name in names)


def _family_table_inodes(data,table,header):
    """The non-zero socket inodes of one member table, rows checked (P80 for unix)."""
    if type(data) is not bytes or not data.endswith(b'\n'): raise _FamilyStop('FAMILY_UNREADABLE')
    lines=data[:-1].split(b'\n')
    if b' '.join(lines[0].split())!=header: raise _FamilyStop('FAMILY_UNREADABLE')
    inodes=[]
    for line in lines[1:]:
        if table=='unix':
            match=_FAMILY_UNIX_ROW.fullmatch(line)
            if match is None or len(match.group(1))!=max(0,5-len(match.group(2))): raise _FamilyStop('FAMILY_UNREADABLE')
            inode=match.group(2)
        else:
            fields=line.split()
            if len(fields)<10 or _FAMILY_TABLE_INODE.fullmatch(fields[9]) is None: raise _FamilyStop('FAMILY_UNREADABLE')
            inode=fields[9]
        if inode!=b'0': inodes.append(int(inode))
    return inodes


_FAMILY_GONE=object()
_FAMILY_CLOSED=object()


class _PortMeasure:
    """A kernel port's measurement record (Task 16b-1): PHASE ('PROBE' or 'ROLES', set by the measurement composition);
    SPAWNS, one dict per spawn_waiting call in order {phase, role, threads, rehashMs, readyMs, waitingMs, outcome,
    exitCode, failure, frameRefusal, readRefusal, failMs} (Task 22: failure the child's failure frame {kind, errno,
    step}, frameRefusal FAILURE_FRAME_DENIED for a malformed one; Task 22c: readRefusal and failMs,
    _measure_start_refusal); READS (Task 22c), descriptor -> the EOF or TIMEOUT _read_exact refused it with; WAITING, role -> the (fd, link class, flags, errno) rows above FD4 its last unbound WAITING inspection
    saw; UNBOUND (Task 23b, S2-R111 m1), role -> the gate's own unbound check's verdict (True or False) at each of its
    unbound inspections, in order. It holds integers, booleans, fixed literals and role names only, never a pid, path,
    key or frame."""
    __slots__=('phase','spawns','waiting','reads','unbound')

    def __init__(self): self.phase,self.spawns,self.waiting,self.reads,self.unbound=None,[],{},{},{}


# Task 16b-1 (Task 12b C1): the outer helper's one record to a measuring parent when its inner child ended by itself:
# EXIT and the inner's wait status as four big-endian bytes, on the measurement-only status pipe.
_EXIT_FRAME=b'EXIT'
_EXIT_FRAME_BYTES=8


# The one failure-code rule (Task 16b-1 fix round 1, review m9): upper case, with at least one character outside
# [A-F0-9], so no hex value (an upper-cased key or capability, or a prefix of one) is ever echoed; at most 64
# characters.
# The bootstrap's TERMINAL code is this rule within the host's 48-byte bound (bootstrap_entry._TERMINAL_CODE_LIMIT).
FAILURE_CODE=re.compile('(?=[A-Z0-9_]*[G-Z_])[A-Z][A-Z0-9_]{0,63}')
# A failure's class name, when it has no code.
FAILURE_NAME=re.compile('[A-Za-z_][A-Za-z0-9_]{0,63}')


def failure_code(text,limit=64):
    """True when TEXT is a failure code (FAILURE_CODE) of at most LIMIT characters."""
    return type(text) is str and len(text)<=limit and FAILURE_CODE.fullmatch(text) is not None


def failure_kind(error):
    """A failure's fixed kind for a measurement record (Task 16b-1): its code when it carries one (a confinement, probe
    or topology code), else its class name; never any other text."""
    code=error.args[0] if len(getattr(error,'args',()))==1 else None
    if failure_code(code): return code
    name=type(error).__name__
    return name if FAILURE_NAME.fullmatch(name) else 'Exception'


def _monotonic_seconds(b):
    """The bindings' monotonic clock (seconds), or None when it cannot be read (Task 16b-1: a measurement stamp never
    changes a spawn)."""
    try:
        return b.monotonic()
    except Exception:
        return None


def _elapsed_ms(b,since):
    """Whole milliseconds on the bindings' monotonic clock since SINCE, or None when either cannot be read."""
    try:
        value=int((b.monotonic()-since)*1000)
    except Exception:
        return None
    return value if 0<=value<=9007199254740991 else None


class _KernelPortCore:
    """Root bootstrap parent + fixed per-role direct-parent reaper.

    The shared logic of both kernel ports (T8-05): NativeKernelPort is this over
    the sealed LinuxBindings, OfflineKernelPort this over injected inert
    bindings. Consumers tell them apart by exact type, never isinstance.

    The helper owns its unreaped inner child in the new PID namespace. A STOP
    frame has no PID/argv fields; only that direct child can be signalled. Parent
    waits only its original unreaped helper; terminal receipts are cached. Lost
    helper/control channel is cleanup uncertainty, never arbitrary kill fallback.
    """
    def __init__(self,bindings):
        self.b,self._owned,self._runtime_owners=bindings,{},{}
        # C7: roles whose storage cleanup ran (one use each) and their metadata-only crash aggregates.
        self._storage_cleaned,self._crash_aggregates=set(),{}
        # Task 16b-1: the measurement record, set only by observe_measurement under a MeasureSeal; None in a gate run.
        self._measure=None

    def observe_measurement(self,seal):
        """Task 16b-1 (S2-R3; contract S11): from now on record each spawn (M13, M15's re-hash, M21) and each unbound
        WAITING inventory (M12) in the returned _PortMeasure. Only under a MeasureSeal, once per port. It holds no key
        and changes no gate path: a port that never had it called records nothing and enforces as before."""
        if not measuring(seal) or self._measure is not None: _fail('MEASURE_DENIED')
        self._measure=_PortMeasure()
        return self._measure

    def owned_helpers(self):
        """S2-R38 m1: the pids this PID 1 owns as direct children, the outer helper of each owned child still live.
        Read-only."""
        return frozenset(state['outer'] for state in self._owned.values() if state.get('terminal') is None)

    def bind_runtime_owner(self,handoff,lifecycle,runtime_owner,child_id,pipe_id,generation):
        """Trusted acquisition handoff; never populated from a runtime report.

        Capture inherited identities while the original child is still waiting.
        That check is observed (exactly one filter over exactly FD0..4 plus the
        role's S10 Node profile, T8-09). PROXY is bound before its initializer;
        CONTROLLER after its BOOTSTRAP_INIT, which holds because a non-PROXY SERVICE
        inventory is exactly FD0..4 plus its profile too. A Node role's profile
        descriptors are captured here as observed acquisitions, each kind read from
        its link and flags. PROXY runtime descriptors are never registered: each
        bracketed observation of the child (`_adopt_child_inventory`) carries its
        complete inventory. Unknown Node/Chromium internals remain unavailable.
        """
        if type(handoff) is not RoleHandoff or handoff._kernel is not self or handoff._owned not in self._owned or id(handoff) in self._runtime_owners or runtime_owner is None or not _run(child_id) or not _run(pipe_id): _fail('AUTHORITY_LOST')
        expected='SERVICE' if handoff.launch.role in ('CONTROLLER','PROXY') else 'WAITING'
        if lifecycle!=expected or _v1_int(generation)!=1: _fail('AUTHORITY_LOST')
        _check(_attestation(self.inspect(handoff.attestation.pid)),handoff.launch,waiting=True)
        rows=[]
        for fd in range(5):
            path='/proc/'+str(handoff.attestation.pid)+'/fd/'+str(fd);metadata=self.b.os.stat(path)
            info=self.b.read_file('/proc/'+str(handoff.attestation.pid)+'/fdinfo/'+str(fd)).decode('ascii')
            flags=int(next(x.split()[1] for x in info.splitlines() if x.startswith('flags:')),8)
            rows.append(dict(fd=fd,kind='NULL' if fd<3 else 'COMMAND' if fd==3 else 'RESULT',device=str(metadata.st_dev),inode=str(metadata.st_ino),flags=flags,ownerId=secrets.token_hex(16),acquiredGeneration=1))
        for fd,_,_ in _node_profile(handoff.launch.role):
            kind,flags,device,inode,_=_node_runtime_row(self.b,'/proc/'+str(handoff.attestation.pid),fd)
            rows.append(dict(fd=fd,kind=kind,device=device,inode=inode,flags=flags,ownerId=secrets.token_hex(16),acquiredGeneration=1))
        _require_node_profile(handoff.launch.role,[(row['fd'],row['kind'],row['flags']) for row in rows[5:]])
        self._runtime_owners[id(handoff)]=dict(handoff=handoff,owner=runtime_owner,lifecycle=lifecycle,childId=child_id,pipeId=pipe_id,rows=rows,targets={},facts=_ownership_facts(handoff._owned))

    def observe_child_descriptors(self,handoff):
        """The PROXY child's complete descriptor table, read from /proc/<pid> (E4, C5).

        Identity is os.stat('/proc/<pid>/fd/N'), never fstat of the same number in
        this bootstrap process, whose own descriptor table is unrelated. Flags and an
        epoll selector's tfd: targets come from /proc/<pid>/fdinfo/N; the link names
        the object class. Kinds are not observable here: the caller binds them to
        the two MAC'd reports that bracket this read. Read-only; it holds nothing.
        """
        if type(handoff) is not RoleHandoff or handoff._kernel is not self or handoff.launch.role!='PROXY': _fail('AUTHORITY_LOST')
        state=self._owned.get(handoff._owned)
        if not state or state['terminal'] is not None or state['child']!=handoff.attestation.pid: _fail('AUTHORITY_LOST')
        base='/proc/'+str(handoff.attestation.pid)
        listed=self.b.os.listdir(base+'/fd')
        if (type(listed) is not list or len(listed)>4096
                or any(type(name) is not str or _FD_NAME.fullmatch(name) is None or int(name)>4095 for name in listed)
                or len(set(listed))!=len(listed)):
            _fail('FD_DENIED')
        rows=[]
        for fd in sorted(int(name) for name in listed):
            path=base+'/fd/'+str(fd)
            metadata=self.b.os.stat(path)
            flags,targets=fdinfo_facts(self.b.read_file(base+'/fdinfo/'+str(fd),4096))
            link=self.b.os.readlink(path)
            if (type(link) is not str or not link.isascii() or not 0<len(link)<=256
                    or type(metadata.st_dev) is not int or type(metadata.st_ino) is not int
                    or not 0<=metadata.st_dev<=_U64_MAX or not 0<=metadata.st_ino<=_U64_MAX
                    or (targets and link!='anon_inode:[eventpoll]')):
                _fail('FD_DENIED')
            rows.append(dict(fd=fd,device=str(metadata.st_dev),inode=str(metadata.st_ino),
                             flags=flags,tfds=list(targets),link=link))
        return tuple(rows)

    def _adopt_child_inventory(self,handoff,runtime_owner,report):
        """The bootstrap's PROXY ledger after one accepted report-A, /proc, report-B bracket.

        Every observation carries the complete inventory; nothing is registered or
        retired by call. FD0..4 must still be the inherited originals captured while
        the child waited. A runtime descriptor whose (fd, kind, device, inode) is
        unchanged keeps its ownerId and must keep its flags and tfd: targets; a new
        identity is an observed acquisition with a new ownerId, and one absent from
        /proc is retired by that absence.
        """
        state=self._runtime_owners.get(id(handoff))
        if (not state or state['handoff'] is not handoff or state['owner'] is not runtime_owner
                or handoff.launch.role!='PROXY' or state['lifecycle']!='SERVICE'
                or _ownership_facts(handoff._owned)!=state['facts']): _fail('AUTHORITY_LOST')
        if type(report) is not tuple or not 5<=len(report)<=55: _fail('FD_DENIED')
        rows=[dict(row) for row in state['rows'][:5]];adopted={}
        previous={(row['fd'],row['kind'],row['device'],row['inode']):row for row in state['rows'][5:]}
        for index,row in enumerate(report):
            if type(row) is not dict or set(row)!={'fd','kind','device','inode','flags','tfds'} or type(row['tfds']) is not list: _fail('FD_DENIED')
            key=(row['fd'],row['kind'],row['device'],row['inode'])
            if index<5:
                inherited=rows[index]
                if key+(row['flags'],tuple(row['tfds']))!=(inherited['fd'],inherited['kind'],inherited['device'],inherited['inode'],inherited['flags'],()): _fail('FD_DENIED')
                continue
            old=previous.get(key)
            if old is not None and (old['flags']!=row['flags'] or state['targets'].get(key)!=tuple(row['tfds'])): _fail('FD_DENIED')
            rows.append(dict(fd=row['fd'],kind=row['kind'],device=row['device'],inode=row['inode'],flags=row['flags'],
                             ownerId=old['ownerId'] if old is not None else secrets.token_hex(16),acquiredGeneration=1))
            adopted[key]=tuple(row['tfds'])
        runtime_rows(dict(role='PROXY',childId=state['childId'],pipeId=state['pipeId'],lifecycle='SERVICE',
                          inheritedFDs=[0,1,2,3,4],currentFDs=rows),'PROXY','SERVICE')
        state['rows'][:]=rows;state['targets']=adopted
        return tuple(dict(row) for row in rows)

    def runtime_record(self,handoff):
        """The retained current record for one bound original child; no /proc read."""
        state=self._runtime_owners.get(id(handoff))
        if not state or state['handoff'] is not handoff or handoff._kernel is not self: _fail('AUTHORITY_LOST')
        return dict(role=handoff.launch.role,childId=state['childId'],pipeId=state['pipeId'],
                    lifecycle=state['lifecycle'],inheritedFDs=[0,1,2,3,4],
                    currentFDs=[dict(row) for row in sorted(state['rows'],key=lambda row:row['fd'])])

    def inspect_runtime(self,original_handoff,lifecycle,runtime_owner):
        state=self._runtime_owners.get(id(original_handoff))
        if not state or state['handoff'] is not original_handoff or state['owner'] is not runtime_owner or state['lifecycle']!=lifecycle or _ownership_facts(original_handoff._owned)!=state['facts']: _fail('AUTHORITY_LOST')
        h=original_handoff;s=self._owned.get(h._owned)
        if not s or s['terminal'] is not None or s['child']!=h.attestation.pid: _fail('AUTHORITY_LOST')
        # No bootstrap-side fstat: the rows are the inherited capture plus the last
        # bracketed PROXY observation, and _native_observe re-reads every one of
        # them from the child's own /proc/<pid>/fd and fdinfo.
        rows=tuple(sorted(state['rows'],key=lambda row:row['fd']))
        facts=_native_observe(self.b,h.attestation.pid,s['launch'],s['digest'],{},lifecycle=='WAITING',current_fds=rows)
        _check(_attestation(facts),h.launch,waiting=lifecycle=='WAITING')
        executable=self.b.os.stat('/proc/'+str(h.attestation.pid)+'/exe')
        if (executable.st_dev,executable.st_ino)!=s['exec_identity']: _fail('PROGRAM_DENIED')
        return validate_runtime_observation(dict(role=h.launch.role,
            childId=state['childId'],pipeId=state['pipeId'],lifecycle=lifecycle,
            inheritedFDs=[0,1,2,3,4],currentFDs=[dict(row) for row in rows]),
            h,lifecycle,_allow_proxy_pre_listener=(
                h.launch.role=='PROXY' and not any(
                    row['kind']=='PROXY_LISTENER' for row in rows)))

    def runtime_lifecycle(self,original_handoff,runtime_owner):
        """Return only the lifecycle retained with the original acquisition."""
        state=self._runtime_owners.get(id(original_handoff))
        if (not state or state['handoff'] is not original_handoff
                or state['owner'] is not runtime_owner
                or state['lifecycle'] not in ('WAITING','SERVICE','BROWSER_ACTIVE')
                or _ownership_facts(original_handoff._owned)!=state['facts']):
            _fail('AUTHORITY_LOST')
        return state['lifecycle']

    def _commit_browser_runtime(self,preparation):
        if type(preparation) is not BootstrapBrowserPreparation or not preparation._committed or preparation._roles._preparation is not preparation: _fail('AUTHORITY_LOST')
        handoff=preparation._child;state=self._runtime_owners.get(id(handoff))
        if not state or state['handoff'] is not handoff or handoff._kernel is not self or state['lifecycle']!='WAITING': _fail('AUTHORITY_LOST')
        state['lifecycle']='BROWSER_ACTIVE'

    def inspect_browser_family(self,handoff,point,*,limit_ms):
        """Task 16c (owner decision 2026-11-20; P73-P80; C9): the BROWSER family's descriptor and status inventory,
        read by this root bootstrap at LAUNCH, POST_LOAD or FINAL. The uid-10002 worker never inspects other processes.

        One bounded snapshot. The family is the PPid closure of the worker root over two full /proc scans (P73; K8:
        a `children` read can skip living children). Every member's descriptors are read before any member's socket
        tables (concern 3), and each socket is attributed from the union of every member's own /proc/<pid>/net tables
        (concern 1; K5, K9). A character or block device other than /dev/null is denied by st_rdev, whatever its path
        (P74). At most _FAMILY_ATTEMPTS attempts, _FAMILY_RETRY_MS apart, never sleeping past LIMIT_MS on
        self.b.monotonic, and a result counts only if its attempt ended within LIMIT_MS (P75). Only a vanished member
        or descriptor, an unattributed socket or family churn between the scans is retried; a PermissionError on a
        member that still exists is terminal (P77). Errors are told apart by exception class and file types by stat
        predicates, with no errno number (P78).

        It uses only self.b.os.listdir, readlink and stat, self.b.read_file, self.b.monotonic and self.b.sleep. It
        never opens a member's descriptor, signals, attaches, writes /proc, reads /proc/self or /proc/net, or touches
        the cleanup budget (C1). Returns {'point', 'members', 'attempts'}; otherwise ConfinementError FAMILY_DENIED,
        FAMILY_UNREADABLE or AUTHORITY_LOST.
        """
        if (type(handoff) is not RoleHandoff or handoff._kernel is not self or handoff.launch.role!='BROWSER'
                or point not in _FAMILY_POINTS or type(limit_ms) is not int or not 1<=limit_ms<=_FAMILY_LIMIT_MS):
            _fail('AUTHORITY_LOST')
        state=self._owned.get(handoff._owned)
        if not state or state['terminal'] is not None or state['child']!=handoff.attestation.pid: _fail('AUTHORITY_LOST')
        code='FAMILY_UNREADABLE'
        try:
            b=self.b;end=b.monotonic()+limit_ms/1000
            null=b.os.stat('/dev/null')   # once per inspection: the one character device a member may hold
            if not _statmod.S_ISCHR(null.st_mode): raise _FamilyStop('FAMILY_UNREADABLE')
            attempts=0
            while True:
                attempts+=1;unattributed=False
                try:
                    members=self._family_attempt(handoff,state,null.st_rdev)
                    if b.monotonic()<=end:
                        return MappingProxyType({'point':point,'members':members,'attempts':attempts})
                except _FamilyRetry as retry: unattributed=retry.unattributed
                if attempts>=_FAMILY_ATTEMPTS or b.monotonic()+_FAMILY_RETRY_MS/1000>=end:
                    code='FAMILY_DENIED' if unattributed else 'FAMILY_UNREADABLE'
                    break
                b.sleep(_FAMILY_RETRY_MS/1000)
        except _FamilyStop as error: code=error.code
        except Exception: code='FAMILY_UNREADABLE'
        _fail(code)

    def _family_attempt(self,handoff,state,null_rdev):
        """One attempt (P73): root identity, scan A, descriptors, tables, scan B, sockets. Returns |B|."""
        b=self.b;root=handoff.attestation.pid;base='/proc/'+str(root)
        # 1. Root identity: the two control links and the pinned executable retained at spawn. The links are the
        #    control targets no other member may hold.
        try:
            links=tuple(b.os.readlink(base+'/fd/'+str(fd)) for fd in (3,4))
            executable=b.os.stat(base+'/exe');identity=(executable.st_dev,executable.st_ino)
        except Exception: raise _FamilyStop('FAMILY_UNREADABLE') from None
        if links!=state['links'] or identity!=state['exec_identity']: raise _FamilyStop('AUTHORITY_LOST')
        # 2. Scan A: the PPid closure from the root, and every member's status rules.
        family,statuses=self._family_scan(root,state['outer'])
        facts={pid:_family_member_status(statuses[pid]) for pid in family}
        # 3. Every member's descriptors, in ascending pid order, before any table is read (concern 3).
        gone,sockets,controls=set(),{},frozenset(links)
        for pid in sorted(family):
            inodes=self._family_descriptors(pid,root,controls,null_rdev)
            if inodes is _FAMILY_GONE: gone.add(pid)
            else: sockets[pid]=inodes
        # 4. Each member's own five tables, unless it is gone or already exited (no net directory, K6).
        union={}
        for pid in sorted(family-gone):
            if facts[pid]['state'] not in _FAMILY_EXITED and not self._family_tables(pid,root,union): gone.add(pid)
        # 5. Scan B: complete only if every member of B was in A and fully read. A member of A absent from B is
        #    dropped only when a fresh status proves it gone or exited (fix round 1, review M-1): a live one, missing
        #    from B because its parent was reaped mid-scan (a pid wrap), would leave its sockets unattributed.
        later,_=self._family_scan(root,state['outer'])
        if not later<=family-gone: raise _FamilyRetry(False)
        for pid in sorted(family-gone-later):
            if self._family_present(pid)=='LIVE': raise _FamilyRetry(False)
        # 6. The worker root plus Chromium at least, and every socket of B attributed.
        if len(later)<2: raise _FamilyStop('FAMILY_DENIED')
        for pid in sorted(later):
            if any(inode not in union for inode in sockets[pid]): raise _FamilyRetry(True)
        return len(later)

    def _family_scan(self,root,outer):
        """One full /proc scan (P73): the PPid closure of ROOT and every listed pid's status text. /proc lists tgids in
        ascending order, so a process alive across the scan is listed (fs/proc/base.c:3486-3507, K8)."""
        names=self.b.os.listdir('/proc')
        if type(names) is not list: raise _FamilyStop('FAMILY_UNREADABLE')
        pids=[int(name) for name in names if type(name) is str and _FAMILY_PID.fullmatch(name) is not None]
        if len(pids)>_FAMILY_MAX_PIDS or len(set(pids))!=len(pids): raise _FamilyStop('FAMILY_UNREADABLE')
        statuses,children={},{}
        for pid in pids:
            try: data=self.b.read_file('/proc/'+str(pid)+'/status',_FAMILY_STATUS_BYTES)
            except (FileNotFoundError,ProcessLookupError):
                if pid==root: raise _FamilyStop('FAMILY_UNREADABLE') from None
                continue   # exited after the listing
            statuses[pid]=data
            children.setdefault(int(_family_rows(data,(b'PPid',))[b'PPid']),[]).append(pid)
        if root not in statuses: raise _FamilyStop('FAMILY_UNREADABLE')
        if int(_family_rows(statuses[root],(b'PPid',))[b'PPid'])!=outer: raise _FamilyStop('AUTHORITY_LOST')
        family,queue={root},[root]
        while queue:
            for child in children.get(queue.pop(),()):
                if child not in family:
                    family.add(child);queue.append(child)
                    if len(family)>_FAMILY_MAX_MEMBERS: raise _FamilyStop('FAMILY_UNREADABLE')
        return frozenset(family),statuses

    def _family_present(self,pid):
        """A fresh status read: 'GONE' (reaped), 'EXITED' (zombie or dead) or 'LIVE'."""
        try: data=self.b.read_file('/proc/'+str(pid)+'/status',_FAMILY_STATUS_BYTES)
        except (FileNotFoundError,ProcessLookupError): return 'GONE'
        return 'EXITED' if _family_rows(data,(b'State',))[b'State'] in _FAMILY_EXITED else 'LIVE'

    def _family_read(self,pid,root,read):
        """One read of a member's /proc entry; _FAMILY_GONE when the member is gone (dropped from this attempt).

        FileNotFoundError or ProcessLookupError: a member that is gone or already exited is dropped, which is not
        itself a retry; one still shown and not a zombie is exiting (K6), which retries the attempt. PermissionError:
        a vanished task reads EACCES too (K3), so the member is dropped only when its status proves it gone; on a
        member that still exists it is terminal, never a skip (P77, the E1 class). The root is never dropped.
        """
        try: return read()
        except (FileNotFoundError,ProcessLookupError):
            if pid==root: raise _FamilyStop('FAMILY_UNREADABLE') from None
            if self._family_present(pid)!='LIVE': return _FAMILY_GONE
            raise _FamilyRetry(False) from None
        except PermissionError:
            if pid!=root and self._family_present(pid)=='GONE': return _FAMILY_GONE
            raise _FamilyStop('FAMILY_UNREADABLE') from None

    def _family_entry(self,pid,root,base,fd):
        """(link, stat) of one descriptor, the stat following the link. On FileNotFoundError the member's fds are
        listed again: an absent number closed (_FAMILY_CLOSED); a present one is read once more, and a second failure
        retries the attempt. _FAMILY_GONE when the member is gone."""
        b=self.b;path=base+'/fd/'+str(fd)
        for again in (False,True):
            try: return b.os.readlink(path),b.os.stat(path)
            except FileNotFoundError:
                if again: raise _FamilyRetry(False) from None
            except PermissionError:
                if pid!=root and self._family_present(pid)=='GONE': return _FAMILY_GONE
                raise _FamilyStop('FAMILY_UNREADABLE') from None
            names=self._family_read(pid,root,lambda:b.os.listdir(base+'/fd'))
            if names is _FAMILY_GONE: return _FAMILY_GONE
            if fd not in _family_fd_names(names): return _FAMILY_CLOSED

    def _family_descriptors(self,pid,root,controls,null_rdev):
        """Step 3 for one member: every descriptor classified; its socket inodes, or _FAMILY_GONE."""
        b=self.b;base='/proc/'+str(pid)
        names=self._family_read(pid,root,lambda:b.os.listdir(base+'/fd'))
        if names is _FAMILY_GONE: return _FAMILY_GONE
        inodes=[]
        for fd in _family_fd_names(names):
            entry=self._family_entry(pid,root,base,fd)
            if entry is _FAMILY_GONE: return _FAMILY_GONE
            if entry is _FAMILY_CLOSED: continue
            link,metadata=entry
            if type(link) is not str or not link: raise _FamilyStop('FAMILY_UNREADABLE')
            if link.startswith('socket:'):
                # net/socket.c:362 `socket:[%lu]`; attributed in step 6. Any other socket: form is unreadable.
                match=_FAMILY_SOCKET.fullmatch(link)
                if match is None: raise _FamilyStop('FAMILY_UNREADABLE')
                inodes.append(int(match.group(1)))
                continue
            if pid!=root and link in controls: raise _FamilyStop('FAMILY_DENIED')
            mode=metadata.st_mode
            if type(mode) is not int: raise _FamilyStop('FAMILY_UNREADABLE')
            # C9 (fix round 1, review I-1): every block device is denied; a character device only when it is not
            # /dev/null's number (a block device may share it: brd's /dev/ram3 is b 1:3).
            if _statmod.S_ISBLK(mode) or (_statmod.S_ISCHR(mode) and metadata.st_rdev!=null_rdev):
                raise _FamilyStop('FAMILY_DENIED')
        return inodes

    def _family_tables(self,pid,root,union):
        """Step 4 for one member: its own five tables into UNION (inode -> family); False when it is gone."""
        for table,family,header in _FAMILY_TABLES:
            data=self._family_read(pid,root,lambda table=table:self.b.read_file(
                '/proc/'+str(pid)+'/net/'+table,_FAMILY_TABLE_BYTES))
            if data is _FAMILY_GONE: return False
            for inode in _family_table_inodes(data,table,header):
                if union.setdefault(inode,family)!=family: raise _FamilyStop('FAMILY_UNREADABLE')
        return True

    def write_role(self,owned,data):
        state=self._owned.get(owned)
        if state is None or state['terminal'] is not None or type(data) is not bytes or not 0<len(data)<=16388: _fail('CHANNEL_DENIED')
        # No caller FD/PID; only the retained original physical command end.
        offset=0;end=self.b.monotonic()+1
        while offset<len(data) and self.b.monotonic()<end:
            _,ready,_=self.b.select([],[owned.command],[],0.01)
            if ready:
                count=self.b.os.write(owned.command,data[offset:])
                if type(count) is not int or count<=0: _fail('CHANNEL_DENIED')
                offset+=count
        if offset!=len(data): _fail('CHANNEL_DENIED')

    def read_role(self,owned,remaining_ms):
        state=self._owned.get(owned)
        if state is None or state['terminal'] is not None: _fail('CHANNEL_DENIED')
        remaining_ms=min(_v1_int(remaining_ms,0),1000)
        end=self.b.monotonic()+remaining_ms/1000
        header=self._read_exact(owned.result,4,remaining_ms,eof_code='CHANNEL_EOF')
        count=struct.unpack('>I',header)[0]
        if not 0<count<=16384: _fail('FRAME_DENIED')
        return header+self._read_exact(owned.result,count,max(0,int((end-self.b.monotonic())*1000)),eof_code='CHANNEL_EOF')

    def write_proxy_frame(self,owned,data):
        """One PROXY v2 FD3 frame (two-byte length, 1..4096 bytes) or the bare STOP.

        The class writer, never a per-instance replacement: only the retained
        original physical command end of the original PROXY child.
        """
        if (type(data) is not bytes or getattr(owned,'role',None)!='PROXY'
                or not (data==b'STOP' or (len(data)>=3 and int.from_bytes(data[:2],'big')==len(data)-2<=4096))):
            _fail('CHANNEL_DENIED')
        _KernelPortCore.write_role(self,owned,data)

    def read_proxy_frame(self,owned,remaining_ms):
        """One PROXY v2 FD4 frame: a two-byte length, then 1..16384 bytes (amendment 6.1).

        Only the retained original result end; same bounds as read_role otherwise.
        """
        state=self._owned.get(owned)
        if state is None or state['terminal'] is not None or owned.role!='PROXY': _fail('CHANNEL_DENIED')
        remaining_ms=min(_v1_int(remaining_ms,0),1000)
        end=self.b.monotonic()+remaining_ms/1000
        header=self._read_exact(owned.result,2,remaining_ms,eof_code='CHANNEL_EOF')
        count=int.from_bytes(header,'big')
        if not 0<count<=16384: _fail('FRAME_DENIED')
        return header+self._read_exact(owned.result,count,max(0,int((end-self.b.monotonic())*1000)),eof_code='CHANNEL_EOF')

    def poll_role(self,owned):
        if type(owned) is not NativeOwned or owned.result is None:_fail('HANDOFF_DENIED')
        try:ready,_,_=self.b.select([owned.result],[],[],0)
        except Exception:_fail('CHANNEL_EOF')
        if type(ready) is not list or any(endpoint is not owned.result and endpoint!=owned.result for endpoint in ready):_fail('CHANNEL_EOF')
        return bool(ready)

    @staticmethod
    def _start_step(limit_ms):
        """One fixed 2000 ms start-up wait. A terminal caller's shared cleanup end (P67, C1) can only shorten it."""
        if limit_ms is None: return 2000
        value=limit_ms()
        return min(2000,value) if type(value) is int and value>=0 else 0

    def spawn_waiting(self,launch,entry,*,limit_ms=None):
        if type(launch) is not RoleLaunch or launch._seal is not _SEAL: _fail('ROLE_DENIED')
        if limit_ms is not None and not callable(limit_ms): _fail('ROLE_DENIED')
        runtime=getattr(self.b,'_runtime',None)
        if runtime is not None and runtime.identity.python not in launch.programs: _fail('NATIVE_RUNTIME_MISMATCH')
        # Task 16b-1: under observe_measurement each spawn is recorded (M13, M15's re-hash of the seven programs, M21),
        # and its helper reports the inner child's own exit on a fifth, measurement-only pipe (Task 12b C1).
        b=self.b; record=self._spawn_record(launch)
        if record is not None: started,forked=_monotonic_seconds(b),None
        try: b.check_appliance(); pins=b.pin_programs(launch.programs)
        except BaseException as error:
            if record is not None: record['outcome']=failure_kind(error)
            raise
        if record is not None: record['rehashMs']=_elapsed_ms(b,started)
        pairs=[]; outer=None; owned=None
        try:
            for _ in range(4 if record is None else 5): pairs.append(b.os.pipe2(524288))
            command,result,stop,ready=pairs[:4]
            exits=pairs[4] if record is not None else None
            if record is not None: record['threads']=threading.active_count()
            # Task 22 (S2-R95): a measured child reports a failure before exec on its ready pipe (_FailureReporter).
            if record is not None: entry=_FailureReporter(entry,b,ready[1])
            outer=b.os.fork()
            if outer==0:
                inner=None; reaped=False; kill_sent=False; outcome=78; natural=None
                def reap_inner():
                    # Only the original unreaped DIRECT child captured by fork.
                    # No supplied PID or post-reap signal; named APIs only.
                    nonlocal inner,reaped,kill_sent
                    if reaped: return True
                    if inner is None or inner<=0: return False
                    try:
                        if not kill_sent:
                            kill_sent=True
                            try: b.os.kill(inner,b.signal.SIGKILL)
                            except BaseException: pass # still attempt actual wait proof
                        until=b.monotonic()+2
                        while b.monotonic()<until:
                            try: pid,status=b.os.waitpid(inner,b.os.WNOHANG)
                            except ChildProcessError:
                                inner=None # lost ownership: never signal again
                                return False
                            if pid==inner:
                                reaped=True; return True
                            if pid!=0:
                                inner=None; return False
                            b.sleep(min(0.01,max(0,until-b.monotonic())))
                    except BaseException: return False
                    return False
                try:
                    # Namespace creation happens only in the private trusted
                    # helper, never changes the bootstrap parent's namespaces.
                    b.syscall(97,131072|536870912|134217728)
                    inner=b.os.fork()
                    if inner==0:
                        null=b.os.open('/dev/null',2|524288|32768)
                        # Relocate source endpoints before dup2 (avoid clobber
                        # when bootstrap originally had only FD0..2).
                        sources=(null,null,null,command[0],result[1])
                        temporary=[b.os.dup(fd) for fd in sources]
                        for fd,source in enumerate(temporary): b.os.dup2(source,fd,inheritable=True)
                        for fd in temporary: b.os.close(fd)
                        entry(NativeChildPort(b,launch,pins,ready[1]))
                        b.os._exit(78)
                    retained={stop[0],ready[1]}
                    if exits is not None: retained.add(exits[1])
                    for fd in pins.values(): b.os.close(fd)
                    for fd in range(0,4096):
                        if fd not in retained:
                            try: b.os.close(fd)
                            except OSError: pass
                    b.os.set_blocking(stop[0],False)
                    # Helpers never accept generic RPCs, reap only their direct
                    # child, and cannot restart it. Named APIs, no guessed flags.
                    while True:
                        try: pid,status=b.os.waitpid(inner,b.os.WNOHANG)
                        except ChildProcessError:
                            inner=None # cannot safely signal a possibly recycled PID
                            raise
                        if pid==inner:
                            reaped=True; outcome=0; natural=status; break
                        if pid!=0:
                            inner=None; _fail('REAP_UNCERTAIN')
                        readable,_,_=b.select([stop[0]],[],[],0.01)
                        if readable:
                            frame=b.os.read(stop[0],5)
                            if frame!=b'STOP': _fail('STOP_FRAME_DENIED')
                            if exits is not None:
                                # Task 22c (S2-R97 C), measure only: an inner child that already ended by itself is
                                # reaped here, so its EXIT frame keeps its own exit code; a living one is stopped below.
                                try: pid,status=b.os.waitpid(inner,b.os.WNOHANG)
                                except ChildProcessError:
                                    inner=None # cannot safely signal a possibly recycled PID
                                    raise
                                if pid==inner:
                                    reaped=True; outcome=0; natural=status; break
                                if pid!=0:
                                    inner=None; _fail('REAP_UNCERTAIN')
                            # PID namespace init death kills its descendants;
                            # don't reap/reuse its PID before the signal.
                            outcome=0 if reap_inner() else 78
                            break
                except BaseException:
                    # Setup/control/wait errors never deliberately abandon the
                    # exact child while its direct-parent authority survives.
                    # Task 22: a measured inner child that failed before its entry ran (stdio) reports it too.
                    if exits is not None and inner==0: entry.report_unstarted(sys.exc_info()[1])
                    outcome=0 if reap_inner() else 78
                if exits is not None and natural is not None:
                    # Task 16b-1 (Task 12b C1): a measuring parent learns how the inner child ended by itself. One
                    # write to a descriptor, no path; a failed write changes nothing.
                    try: b.os.write(exits[1],_EXIT_FRAME+natural.to_bytes(4,'big'))
                    except BaseException: pass
                b.os._exit(outcome) # zero only after proven original family exit
            owned=NativeOwned(outer,launch.run_id,launch.role,command[1],result[0])
            state={'outer':outer,'stop':stop[1],'closed':False,'terminal':None,'launch':launch,
                   'ready':ready[0],'child':None,'digest':None,'links':None}
            if exits is not None: state['exits'],state['measure']=exits[0],record
            self._owned[owned]=state
            metadata=b.os.fstat(pins[launch.argv[0]])
            state['exec_identity']=(metadata.st_dev,metadata.st_ino)
            # Capture cleanup authority immediately after successful fork,
            # BEFORE any close/read/observation that may fail in the parent.
            for fd in pins.values(): b.os.close(fd)
            for fd in (command[0],result[1],stop[0],ready[1]): b.os.close(fd)
            if exits is not None: b.os.close(exits[1])
            b.os.set_blocking(stop[1],False)
            if record is not None: forked=_monotonic_seconds(b)
            frame=self._read_exact(ready[0],_READY_FRAME_BYTES,self._start_step(limit_ms))
            if record is not None and frame[:len(_FAILURE_FRAME)]==_FAILURE_FRAME:
                self._measure_failure(record,ready[0],frame,limit_ms)
            if record is not None: record['readyMs']=_elapsed_ms(b,forked)
            digest=frame[:64].decode('ascii')
            if not re.fullmatch('[0-9a-f]{64}',digest): _fail('ROLE_START_FAILED')
            # A worker-owned fixed waiting frame is necessary, never infer
            # readiness from a successful fork or an empty pipe.
            if self._read_exact(result[0],8,self._start_step(limit_ms))!=b'WAITING\n': _fail('ROLE_START_FAILED')
            if record is not None: record['waitingMs']=_elapsed_ms(b,forked)
            child=self._child_pid(outer)
            # P17 (C7): the frame's last 32 bytes must bind this child's own five scope roots exactly as this
            # bootstrap observes them through /proc/<child>/root. A role launch sends its admission proof's digest.
            identities=tuple((path,)+_stat_identity(b.os.stat('/proc/'+str(child)+'/root'+path))
                             for path in storage.ROLE_SCOPES[launch.role])
            if not hmac.compare_digest(frame[64:],storage.scope_digest(launch.role,launch.uid,identities)):
                _fail('STORAGE_PROOF_DENIED')
            state.update(child=child,digest=digest)
            state['links']=tuple(b.os.readlink('/proc/'+str(child)+'/fd/'+str(fd)) for fd in (3,4))
            # Public PID is the inner process identity; parent reaps the stable
            # outer helper through its private state, not by this mutable PID.
            replacement=NativeOwned(child,launch.run_id,launch.role,command[1],result[0],owned.identity)
            del self._owned[owned]; self._owned[replacement]=state
            if record is not None: record['outcome']='WAITING'
            return replacement
        except BaseException as error:
            if record is not None: record['outcome']=failure_kind(error)
            if record is not None and owned is not None: self._measure_start_refusal(record,ready[0],result[0],forked)
            if record is not None and owned is not None: self._measure_late_failure(record,ready[0],limit_ms)
            if owned is not None: raise RoleStartFailure(owned) from None
            # No child exists before fork returns. A failed fork closes every
            # endpoint and pin. The child branch never returns to this cleanup.
            for pair in pairs:
                for fd in pair:
                    try: b.os.close(fd)
                    except OSError: pass
            for fd in pins.values():
                try: b.os.close(fd)
                except OSError: pass
            raise

    def _child_pid(self,outer):
        # Only the trusted helper's one DIRECT, unreaped child. No ordering race
        # between helper PID bytes and the child's pre-exec digest on a pipe.
        words=self.b.read_file('/proc/'+str(outer)+'/task/'+str(outer)+'/children',128).split()
        if len(words)!=1 or not re.fullmatch(b'[1-9][0-9]{0,9}',words[0]): _fail('ROLE_START_FAILED')
        return int(words[0])

    def _read_exact(self,fd,count,deadline,*,eof_code='ROLE_START_FAILED'):
        until=self.b.monotonic()+deadline/1000; data=bytearray()
        while len(data)<count and self.b.monotonic()<until:
            ready,_,_=self.b.select([fd],[],[],min(0.01,max(0,until-self.b.monotonic())))
            if ready:
                part=self.b.os.read(fd,count-len(data))
                if not part:
                    if self._measure is not None: self._measure.reads[fd]='EOF'   # Task 22c (S2-R97 C)
                    _fail(eof_code)
                data.extend(part)
        if len(data)!=count:
            if self._measure is not None: self._measure.reads[fd]='TIMEOUT'
            _fail('ROLE_START_FAILED')
        return bytes(data)

    def inspect(self,pid):
        states=[s for owned,s in self._owned.items() if owned.pid==pid and s['terminal'] is None]
        if len(states)!=1 or states[0].get('child')!=pid: _fail('ATTESTATION_FAILED')
        s=states[0]
        runtimes=[r for r in self._runtime_owners.values() if r['handoff'].attestation.pid==pid]
        if runtimes:
            if len(runtimes)!=1:_fail('AUTHORITY_LOST')
            runtime=runtimes[0]
            observed=self.inspect_runtime(runtime['handoff'],runtime['lifecycle'],runtime['owner'])
            a=_native_observe(self.b,pid,s['launch'],s['digest'],{},runtime['lifecycle']=='WAITING',current_fds=observed['currentFDs'])
        elif self._measure is None:a=_native_observe(self.b,pid,s['launch'],s['digest'],{},None)  # waiting observed (T8-09)
        else:
            # Task 16b-1 (M12): measuring, the unbound inspection records the role's rows above FD4 instead of
            # enforcing its Node profile; a role's last recorded rows are kept.
            box={}
            try: a=_native_observe(self.b,pid,s['launch'],s['digest'],{},None,inventory=box)
            finally:
                if 'rows' in box: self._measure.waiting[s['launch'].role]=box['rows']
            # Task 23b (S2-R111 m1; M12): the gate's own unbound check of the same child, run once more and never
            # latched (exactly FD0..4 plus the role's S10 Node profile); its verdict is recorded in inspection order and
            # nothing else changes.
            try:
                _native_observe(self.b,pid,s['launch'],s['digest'],{},None);accepted=True
            except Exception:accepted=False
            self._measure.unbound.setdefault(s['launch'].role,[]).append(accepted)
        executable=self.b.os.stat('/proc/'+str(pid)+'/exe')
        if (executable.st_dev,executable.st_ino)!=s.get('exec_identity'): _fail('PROGRAM_DENIED')
        links=tuple(self.b.os.readlink('/proc/'+str(pid)+'/fd/'+str(fd)) for fd in (3,4))
        if links!=s['links']: _fail('FD_DENIED')
        return a

    def _exit(self,owned,deadline,stop):
        if type(deadline) is not int or not 0<=deadline<=1200000:_fail('EXIT_DENIED')
        if owned not in self._owned: _fail('EXIT_DENIED')
        s=self._owned[owned]
        if s['terminal'] is not None: return dict(s['terminal'])
        if stop and not s.get('stop_sent',False):
            try:
                if self.b.os.write(s['stop'],b'STOP')!=4: _fail('EXIT_DENIED')
                s['stop_sent']=True
            except (OSError,ConfinementError):
                # Still try original parent wait: closed control may simply
                # mean it has already exited. Never signal a supplied PID.
                pass
        until=self.b.monotonic()+deadline/1000
        first=True
        while first or self.b.monotonic()<until:
            first=False
            try: pid,status=self.b.os.waitpid(s['outer'],self.b.os.WNOHANG)
            except ChildProcessError: _fail('REAP_UNCERTAIN')
            if pid==s['outer']:
                # Helper error/kill cannot certify inner family exit.
                if status!=0: _fail('REAP_UNCERTAIN')
                outcome={'status':'STOPPED' if stop else 'EXITED','pid':owned.pid,'run_id':owned.run_id}
                s['terminal']=outcome
                if 'exits' in s: self._exit_frame(s)
                for name in ('stop','ready','exits'):
                    if name in s:
                        try: self.b.os.close(s[name])
                        except OSError: pass
                for endpoint in (owned.command,owned.result):
                    if type(endpoint) is int:
                        try: self.b.os.close(endpoint)
                        except OSError: pass
                return dict(outcome)
            if self.b.monotonic()<until:self.b.sleep(min(0.01,max(0,until-self.b.monotonic())))
        return {'status':'TIMEOUT','pid':owned.pid,'run_id':owned.run_id}

    def _exit_frame(self,s):
        """Task 16b-1 (Task 12b C1): once the measuring helper has exited, the inner child's own exit code from the
        helper's EXIT frame, as Python's os.waitstatus_to_exitcode gives it (negative for a signal), into the spawn's
        record. No frame (the helper stopped it, or wrote nothing) leaves exitCode null. Never raises."""
        try:
            ready,_,_=self.b.select([s['exits']],[],[],0)
            data=self.b.os.read(s['exits'],_EXIT_FRAME_BYTES) if ready else b''
            if len(data)==_EXIT_FRAME_BYTES and data[:4]==_EXIT_FRAME:
                s['measure']['exitCode']=self.b.os.waitstatus_to_exitcode(int.from_bytes(data[4:],'big'))
        except Exception:
            pass

    def _measure_read(self,fd,count,limit_ms):
        """Task 22 (measure only): up to COUNT bytes from FD within one start step, stopping at its EOF; (bytes, EOF
        seen). Never raises."""
        data=bytearray()
        try:
            until=self.b.monotonic()+self._start_step(limit_ms)/1000
            while len(data)<count and self.b.monotonic()<until:
                ready,_,_=self.b.select([fd],[],[],min(0.01,max(0,until-self.b.monotonic())))
                if ready:
                    part=self.b.os.read(fd,count-len(data))
                    if not part: return bytes(data),True
                    data.extend(part)
        except Exception: pass
        return bytes(data),False

    def _measure_frame(self,record,frame,fd,limit_ms):
        """Task 22: record FRAME, read whole, as the spawn's failure when it is exactly one failure frame followed by
        the ready pipe's EOF (the helper's exit, so its EXIT frame is in place); anything else is FAILURE_FRAME_DENIED."""
        facts=_failure_facts(frame)
        if facts is not None:
            extra,_=self._measure_read(fd,1,limit_ms)
            if extra: facts=None
        if facts is None: record['frameRefusal']='FAILURE_FRAME_DENIED'
        else: record['failure']=facts

    def _measure_failure(self,record,fd,head,limit_ms):
        """Task 22 (S2-R95): a measured child sent a failure frame in place of its ready frame. Its rest is read and the
        frame recorded (_measure_frame); the start fails ROLE_START_FAILED, exactly as the frame's absence would."""
        rest,_=self._measure_read(fd,_FAILURE_FRAME_BYTES-len(head),limit_ms)
        self._measure_frame(record,head+rest,fd,limit_ms)
        _fail('ROLE_START_FAILED')

    def _measure_start_refusal(self,record,ready,result,forked):
        """Task 22c (S2-R97 C), measure only: a start that failed after its fork records how its read was refused and
        when. readRefusal: EOF or TIMEOUT when the ready or the WAITING read ended so (_read_exact keeps it per
        descriptor); WRONG_BYTES when bytes came and were not the frame (a ready frame that failed its digest, or a
        WAITING read of other bytes: the ready frame read, no WAITING, no read refused, no failure frame); else NONE
        (a failure frame, or a later check). failMs: fork to the failure, on the port's clock. Never raises."""
        try:
            refusal=self._measure.reads.pop(ready,None)
            refusal=self._measure.reads.pop(result,None) or refusal
            if refusal is None:
                refusal=('WRONG_BYTES' if record['readyMs'] is not None and record['waitingMs'] is None
                         and record['failure'] is None and record['frameRefusal'] is None else 'NONE')
            record['readRefusal']=refusal
            record['failMs']=None if forked is None else _elapsed_ms(self.b,forked)
        except Exception: pass

    def _measure_late_failure(self,record,fd,limit_ms):
        """Task 22 (S2-R95): a measured start that failed after its ready frame arrived (an exec that failed): a failure
        frame already waiting behind the ready frame is recorded (_measure_frame). Nothing waiting, or EOF, records
        nothing. Never raises."""
        try:
            if record['readyMs'] is None or record['failure'] is not None or record['frameRefusal'] is not None: return
            ready,_,_=self.b.select([fd],[],[],0)
            if not ready: return
            frame,_=self._measure_read(fd,_FAILURE_FRAME_BYTES,limit_ms)
            if frame: self._measure_frame(record,frame,fd,limit_ms)
        except Exception: pass

    def measured_failure(self,owned):
        """Task 22 (S2-R95; M14): a measured spawn's start-failure facts for the probe epoch's row, from its record: the
        failure frame's step and errno and the child's own exit code, each or null. None when this port does not
        measure OWNED's spawn."""
        state=self._owned.get(owned) if type(owned) is NativeOwned else None
        record=None if state is None else state.get('measure')
        if type(record) is not dict: return None
        failure=record.get('failure') or {}
        return {'step':failure.get('step'),'errno':failure.get('errno'),'exit':record.get('exitCode')}

    def _spawn_record(self,launch):
        """Task 16b-1: a new spawn record in the measurement record, or None when this port is not measuring."""
        measure=self._measure
        if measure is None: return None
        record=dict(phase=measure.phase,role=launch.role,threads=None,rehashMs=None,readyMs=None,waitingMs=None,
                    outcome=None,exitCode=None,failure=None,frameRefusal=None,readRefusal='NONE',failMs=None)
        measure.spawns.append(record)
        return record

    def terminal_receipt(self,owned):
        """The cached terminal receipt of one original child, or None. Read-only; no wait."""
        state=self._owned.get(owned)
        if state is None: _fail('EXIT_DENIED')
        return None if state['terminal'] is None else dict(state['terminal'])

    def wait_owned(self,owned,deadline): return self._exit(owned,deadline,False)
    def stop_owned(self,owned,deadline): return self._exit(owned,deadline,True)

    def _remove_view(self,views,backing):
        """Bootstrap side, only after every child of that view has its terminal receipt: unlink the view's dev/null
        node and rmdir its root-owned skeleton, then BACKING. A missing node is already gone; any other refusal
        (a non-empty directory, say) is incomplete. Never an unmount: namespace teardown took the mounts (P16)."""
        complete=True
        steps=((self.b.os.unlink,views.root+'/.root/dev/null'),)+tuple(
            (self.b.os.rmdir,path) for path in _view_skeleton(views)+tuple(backing))
        for remove,path in steps:
            try: remove(path)
            except FileNotFoundError: pass
            except Exception: complete=False
        return complete

    def run_storage_cleanup(self,role,launch,*,budget):
        """C7 (E5, R8, P11): clean one role's private storage as that role, inside its own view; one use per role.

        A fixed operation in a fresh confined child (_storage_cleanup_child) with the role's views, UID and filter:
        its own scope-root verification (P66), a metadata-only crash aggregate, removal of whatever the role created
        there (never through a symlink, across a device or into another UID's entry), one fixed result frame. Never
        an exec, a caller entry, path or operation. It runs only once every child this port spawned in that role's
        view has its terminal receipt, so each such view's mount namespace, its /dev/shm tmpfs included, is gone
        (P16). The bootstrap removes only its own root-owned skeleton and, after the child, the emptied backing
        directories; it records the role's crash aggregate for crash_summary. Uses only core state (P11).

        P67 (C1): BUDGET is the run's one terminal-start cleanup budget, shared by all four roles' cleanups. Cleanup
        is terminal work, so it starts that shared end if no earlier terminal event did, and never allocates another.
        Every wait (the child's start and ready frame, its crash walk and removal, its result frame and exit) is
        clamped to budget.remaining(). On exhaustion the child is stopped (its helper kills it) and the result is
        sticky-incomplete with code CLEANUP_TIMEOUT.
        """
        incomplete=storage.CleanupResult(False,False,'CLEANUP_INCOMPLETE')
        timeout=storage.CleanupResult(False,False,'CLEANUP_TIMEOUT')
        try:
            if (role not in UIDS or type(launch) is not RoleLaunch or launch._seal is not _SEAL or launch.role!=role
                    or launch!=prepare_role(role,RoleConfig(BootstrapConfig(self,launch.run_id,launch.programs),launch.fds))
                    or any(not callable(getattr(budget,name,None)) for name in ('start_terminal','remaining'))):
                return incomplete
        except Exception: return incomplete
        if (role in self._storage_cleaned or
                any(state.get('terminal') is None for state in self._owned.values()
                    if getattr(state.get('launch'),'role',None)==role)):
            return incomplete
        self._storage_cleaned.add(role)
        def left():
            # The shared end only; 0 once it has passed or the budget cannot answer.
            try: value=budget.remaining()
            except Exception: return 0
            return value if type(value) is int and value>0 else 0
        try: budget.start_terminal()
        except Exception: return timeout
        if not left(): return timeout
        if not self._remove_view(launch.views,()): return incomplete
        owned=None
        try:
            try: owned=self.spawn_waiting(launch,lambda port,launch=launch: _storage_cleanup_child(launch,port),
                                          limit_ms=left)
            except RoleStartFailure as error:
                owned=error.owned
                raise
            header=self._read_exact(owned.result,4,left())
            count=struct.unpack('>I',header)[0]
            if not 0<count<=16384: _fail('FRAME_DENIED')
            value=_v1_decode(header+self._read_exact(owned.result,count,left()))
            _v1_exact(value,('version','kind','role','removed','code','policyDigest','fileCount','directoryCount',
                             'logicalBytes','allocatedBytes'))
            if (type(value['version']) is not int or value['version']!=1 or value['kind']!='STORAGE_CLEANUP'
                    or value['role']!=role or type(value['removed']) is not bool
                    or value['code']!=('COMPLETE' if value['removed'] else 'CLEANUP_INCOMPLETE')
                    or type(value['policyDigest']) is not str
                    or re.fullmatch('[0-9a-f]{64}',value['policyDigest']) is None
                    # S2-R23 (Task 5 review M6): natively the child's policy is storage.NATIVE_POLICY (storage_ports),
                    # so its frame carries exactly that digest.
                    or (_native_storage_bindings(self.b)
                        and value['policyDigest']!=storage.NATIVE_POLICY.policy_digest)): _fail('FRAME_DENIED')
            aggregate=storage.CrashAggregate(value['policyDigest'],*(_v1_int(value[name],0) for name in (
                'fileCount','directoryCount','logicalBytes','allocatedBytes')),False)
            if self.b.os.write(owned.command,b'EXIT')!=4: _fail('CHANNEL_DENIED')
            receipt=self.wait_owned(owned,min(2000,left()))
            if type(receipt) is not dict or receipt.get('status')!='EXITED' or receipt.get('pid')!=owned.pid:
                _fail('CLEANUP_UNCERTAIN')
        except Exception:
            if owned is not None:
                # Stop the original child: its helper kills it; no wait beyond the shared end.
                try: self.stop_owned(owned,min(2000,left()))
                except Exception: pass
            return incomplete if left() else timeout
        self._crash_aggregates[role]=aggregate
        complete=self._remove_view(launch.views,_view_backing(launch.views)) and value['removed']
        return storage.CleanupResult(complete,False,'COMPLETE' if complete else 'CLEANUP_INCOMPLETE')

    def crash_summary(self):
        """The bootstrap's only view of crash state (C7): the four roles' metadata aggregates, summed."""
        if set(self._crash_aggregates)!=set(UIDS): _fail('CLEANUP_INCOMPLETE')
        summary=None
        try: summary=storage.combine_crash_aggregates(tuple(self._crash_aggregates[role] for role in UIDS))
        except storage.StorageFailure: pass
        if summary is None: _fail('CLEANUP_INCOMPLETE')
        return summary


_NATIVE_KERNEL_SEAL=object()


class NativeKernelPort(_KernelPortCore):
    """The sealed native port (T8-05, D5): only select_native_kernel builds it.

    It holds the LinuxBindings that select_native_kernel loaded over a validated
    runtime identity, never injected bindings, and it has no subclasses.
    Consumers count a kernel as native only when `type(k) is NativeKernelPort`.
    """
    def __init_subclass__(cls,**kwargs): raise TypeError('NativeKernelPort is final')

    def __init__(self,bindings,*,seal=None):
        runtime=getattr(bindings,'_runtime',None)
        if (seal is not _NATIVE_KERNEL_SEAL or type(bindings) is not LinuxBindings
                or type(runtime) is not _ValidatedRuntime or runtime.seal is not _NATIVE_SEAL):
            _fail('NATIVE_GATE_DENIED')
        super().__init__(bindings)


class OfflineKernelPort(_KernelPortCore):
    """The unsealed port over injected inert bindings: offline tests and offline
    composition only. Never native evidence; no consumer counts it as native."""


def _bootstrap_unloaded(argv):
    """Task 12 review m5 (ruling S2-R38; Q6, Q8): bootstrap_entry.py could not be loaded by the __main__ block below.
    Off the guest, as another pid than 1, or with any argv but ('bootstrap',), return 78 with no effect, as the
    entry's main would. As PID 1 of a Linux guest, never exit (that panics the kernel): power off through the
    appliance init's own port (init.py beside this file: reboot(LINUX_REBOOT_CMD_POWER_OFF), the reboot(2) site
    abi_coverage_test binds, then its park), and park here if even that port cannot be built. Nothing is written."""
    import os
    if tuple(argv) != ('bootstrap',) or sys.platform != 'linux' or os.getpid() != 1:
        return 78
    try:
        spec = importlib.util.spec_from_file_location(
            '_acceptance_unloaded_init', pathlib.Path(__file__).resolve().with_name('init.py'))
        init = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(init)
        calls = init.LinuxInitCalls()
    except BaseException:
        return _park_unloaded()
    try:
        init._power_off(calls)
    except BaseException:
        pass
    return _park_unloaded()


def _park_unloaded():
    """Block forever: PID 1 must not exit (ruling Q8)."""
    import select
    while True:
        try:
            select.select([], [], [])
        except BaseException:
            pass


if __name__ == '__main__':
    # Ruling Q6 (Stage 2 Task 12): this __main__ instance is never used. It only loads bootstrap_entry.py by path
    # and calls main(argv); every module there is topology's own (topology._CONFINEMENT). Off the guest, or with
    # any other argv, main exits 78 with no effect: the CLI cannot fall back to the macOS host or manufacture proof.
    # Task 12 review m5 (S2-R38; Q8): a failure to load the entry never lets PID 1 exit (_bootstrap_unloaded).
    try:
        _entry_spec = importlib.util.spec_from_file_location(
            '_acceptance_bootstrap_entry', pathlib.Path(__file__).resolve().with_name('bootstrap_entry.py'))
        _entry = importlib.util.module_from_spec(_entry_spec)
        sys.modules[_entry_spec.name] = _entry
        _entry_spec.loader.exec_module(_entry)
    except BaseException:
        sys.modules.pop('_acceptance_bootstrap_entry', None)
        raise SystemExit(_bootstrap_unloaded(sys.argv[1:]))
    raise SystemExit(_entry.main(sys.argv[1:]))
