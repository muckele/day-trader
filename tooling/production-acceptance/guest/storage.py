"""Per-role private storage (C7, E5, R8) over caller-injected, descriptor-relative ports.

Each role admits, inventories and cleans only its own five scopes, ROLE_SCOPES[role], as seen inside its own view
and as its own UID: the per-role pre-exec helper admits before exec, and a fixed confined cleanup child removes
(guest/confinement.py). /tmp, /var and the role's run directory share the bounded /run tmpfs; /dev/shm is the role's
own 64 MiB tmpfs; /run/acceptance/crash is the role's directory of the 1 MiB crash tmpfs, read as metadata only.
The bootstrap only sums the four roles' metadata aggregates.

Pre-exec admission is strict about every node; post-run cleanup (P66) is not: it verifies each scope root exactly as
admitted, then removes whatever the role created there without following a symlink, crossing a device, exceeding
MAX_DEPTH or touching an entry another UID owns.

Importing this module performs no I/O. There is intentionally no host fallback, filesystem discovery, or automatic
cleanup adapter: a trusted embedding injects the filesystem and kernel ports. The role list is this module's own
(P17); it never imports confinement. The one native port, NativeStoragePort (Stage 2 Task 5, C10-65), is built only
over the sealed LinuxBindings of the confinement module that loaded this instance, which seals its gate at import.

Filesystem port contract (descriptor-relative, run as the role's UID; NativeStoragePort is the native one):
open_root(path) -> (parent_fd, root_fd, name); stat(fd) is fstat; stat_child(fd, name) is fstatat with
AT_SYMLINK_NOFOLLOW; list_names(fd); open_directory(fd, name, expected) is openat with O_DIRECTORY|O_NOFOLLOW and
must open exactly EXPECTED; open_file(fd, name, expected) likewise with O_NOFOLLOW; readable(fd); chmod(fd, mode)
changes that same descriptor's node, never a path (fchmod, or natively fchmodat2(fd, "", mode, AT_EMPTY_PATH), which
also serves an O_PATH descriptor); unlink(fd, name, expected) is unlinkat without AT_REMOVEDIR, which removes a
symlink itself and never its target; remove_directory(fd, name, expected) is unlinkat with AT_REMOVEDIR; close(fd).
Sockets, FIFOs and other non-regular nodes are kind OTHER.
"""
from dataclasses import dataclass, field
import hashlib
import json
import re
import stat as _statmod
import threading
from types import MappingProxyType


RUN_BYTES = 256 * 1024 * 1024
CRASH_BYTES = 1024 * 1024
SHM_BYTES = 64 * 1024 * 1024
MAX_SAFE_INTEGER = 9007199254740991
# Directories nested below a scope root, at most (T18-M3): an explicit bound, never RecursionError.
MAX_DEPTH = 64
UIDS = MappingProxyType({'CONTROLLER': 10001, 'BROWSER': 10002, 'VERIFIER': 10003, 'PROXY': 10004})
# Paths as seen inside each role's own view (C7).
ROLE_SCOPES = MappingProxyType({
    role: ('/run/acceptance/' + role.lower(), '/tmp', '/var', '/dev/shm', '/run/acceptance/crash')
    for role in UIDS})
_SHM_SCOPE = '/dev/shm'
_CRASH_SCOPE = '/run/acceptance/crash'
_DIGEST_DOMAIN = b'acceptance:role-storage-scopes:v1\0'
_HEX64 = re.compile(r'[0-9a-f]{64}')
_PROOF_STATES = {}
_PROOF_STATES_LOCK = threading.Lock()


class StorageFailure(ValueError):
    """Finite failure code that cannot include a private path or filename."""


def _fail():
    raise StorageFailure('STORAGE_INVALID')


@dataclass(frozen=True)
class NodeMetadata:
    kind: str
    mode: int
    uid: int
    gid: int
    device: int
    inode: int
    link_count: int
    logical_bytes: int
    allocated_bytes: int


@dataclass(frozen=True)
class MountObservation:
    path: str
    filesystem: str
    device: int
    writable: bool
    capacity_bytes: int
    inode_limit: int


@dataclass(frozen=True)
class KernelStorageState:
    """The appliance's storage facts and the role's own five scope mounts, as the role's kernel port reports them."""
    base_read_only: bool
    writable_disks: int
    active_swaps: tuple
    zram_swaps: tuple
    hibernation: bool
    save_restore: bool
    persistent_crash: bool
    host_shares: tuple
    mounts: tuple


@dataclass(frozen=True)
class StoragePolicy:
    policy_digest: str
    base_read_only: bool
    writable_disks: int
    run_state: str
    guest_swap: bool
    zram_swap: bool
    hibernation: bool
    save_restore: bool
    persistent_crash: bool
    host_shares: bool
    run_tmpfs_bytes: int
    crash_tmpfs_bytes: int
    shm_bytes: int
    tmpfs_inodes: int


@dataclass(frozen=True)
class CrashAggregate:
    policy_digest: str
    file_count: int
    directory_count: int
    logical_bytes: int
    allocated_bytes: int
    crash_contents_read: bool = False


@dataclass(frozen=True)
class CleanupResult:
    guest_private_state_removed: bool
    host_residue_erased: bool
    code: str


@dataclass(frozen=True)
class _ScopeBinding:
    path: str
    purpose: str
    parent_fd: int = field(repr=False)
    root_fd: int = field(repr=False)
    name: str = field(repr=False)
    identity: NodeMetadata = field(repr=False)


@dataclass(frozen=True, slots=True)
class RoleStorageProof:
    """One role's admission. digest is the fixed 32 bytes the ready frame carries (P17)."""
    role: str
    uid: int
    policy_digest: str
    scopes: tuple
    mounts: tuple
    crash_root_fd: int = field(repr=False)
    digest: bytes = field(repr=False)
    _identity: object = field(repr=False, compare=False)


@dataclass
class _ProofState:
    role: str
    uid: int
    policy_digest: str
    scopes: tuple
    mounts: tuple
    crash_root_fd: int
    digest: bytes
    filesystem: object = field(repr=False)
    bindings: tuple = field(repr=False)
    limits: dict = field(repr=False)
    inode_limit: int
    # True for a pre-exec admission (every node inventoried strictly); False for the cleanup child's scope-root
    # verification (P66), whose crash aggregate is the lenient cleanup walk without removal.
    contents: bool = True
    used: bool = False
    lock: object = field(default_factory=threading.Lock, repr=False)


@dataclass
class _Totals:
    files: int = 0
    directories: int = 0
    logical: int = 0
    allocated: int = 0
    inodes: int = 1

    def add(self, other):
        self.files += other.files
        self.directories += other.directories
        self.logical += other.logical
        self.allocated += other.allocated
        self.inodes += other.inodes
        return self


def _plain_integer(value, lower=0, upper=MAX_SAFE_INTEGER):
    return type(value) is int and lower <= value <= upper


def _metadata(value):
    if (type(value) is not NodeMetadata
            or value.kind not in ('DIRECTORY', 'FILE', 'SYMLINK', 'OTHER')
            or not _plain_integer(value.mode, 0, 0o7777)
            or not _plain_integer(value.uid)
            or not _plain_integer(value.gid)
            or not _plain_integer(value.device)
            or not _plain_integer(value.inode, 1)
            or not _plain_integer(value.link_count, 1)
            or not _plain_integer(value.logical_bytes)
            or not _plain_integer(value.allocated_bytes)):
        _fail()
    return value


def _same_identity(before, after):
    return (before.kind, before.mode, before.uid, before.gid,
            before.device, before.inode) == (
            after.kind, after.mode, after.uid, after.gid,
            after.device, after.inode)


def _validate_node(value, uid, kind):
    value = _metadata(value)
    if (value.kind != kind or value.uid != uid or value.gid != uid
            or value.mode != (0o700 if kind == 'DIRECTORY' else 0o600)):
        _fail()
    if kind == 'FILE' and value.link_count != 1:
        _fail()
    return value


def _name(value):
    if (type(value) is not str or not value or len(value) > 255
            or value in ('.', '..') or '/' in value or '\x00' in value):
        _fail()
    return value


def _check_totals(totals, byte_limit, inode_limit):
    if (totals.logical > byte_limit or totals.allocated > byte_limit
            or totals.inodes > inode_limit):
        _fail()


def _purpose(path):
    return 'CRASH' if path == _CRASH_SCOPE else 'SHM' if path == _SHM_SCOPE else 'RUN'


def _policy(value):
    if (type(value) is not StoragePolicy
            or type(value.policy_digest) is not str
            or _HEX64.fullmatch(value.policy_digest) is None
            or value.base_read_only is not True
            or value.writable_disks != 0 or type(value.writable_disks) is not int
            or value.run_state != 'TMPFS'
            or any(getattr(value, name) is not False for name in (
                'guest_swap', 'zram_swap', 'hibernation', 'save_restore',
                'persistent_crash', 'host_shares'))
            or value.run_tmpfs_bytes != RUN_BYTES
            or type(value.run_tmpfs_bytes) is not int
            or value.crash_tmpfs_bytes != CRASH_BYTES
            or type(value.crash_tmpfs_bytes) is not int
            or value.shm_bytes != SHM_BYTES or type(value.shm_bytes) is not int
            or not _plain_integer(value.tmpfs_inodes, 1024, 65536)):
        _fail()
    return value


def _kernel(value, policy, scopes):
    """The appliance facts, then exactly the role's five scope mounts, each once, in ROLE_SCOPES order."""
    if (type(value) is not KernelStorageState
            or value.base_read_only is not True
            or value.writable_disks != 0 or type(value.writable_disks) is not int
            or type(value.active_swaps) is not tuple or value.active_swaps
            or type(value.zram_swaps) is not tuple or value.zram_swaps
            or value.hibernation is not False
            or value.save_restore is not False
            or value.persistent_crash is not False
            or type(value.host_shares) is not tuple or value.host_shares
            or type(value.mounts) is not tuple
            or len(value.mounts) != len(scopes)):
        _fail()
    mounts = {}
    for mount in value.mounts:
        if (type(mount) is not MountObservation or mount.path in mounts
                or mount.path not in scopes
                or mount.filesystem != 'tmpfs' or mount.writable is not True
                or not _plain_integer(mount.device)
                or not _plain_integer(mount.capacity_bytes, 1)
                or not _plain_integer(mount.inode_limit, 1)):
            _fail()
        purpose = _purpose(mount.path)
        expected_capacity = (policy.crash_tmpfs_bytes if purpose == 'CRASH'
                             else policy.shm_bytes if purpose == 'SHM'
                             else policy.run_tmpfs_bytes)
        # C7 fixes the role tmpfs mount data (size, mode, uid, gid; no nr_inodes), so /dev/shm keeps the
        # kernel's default inode limit; its size bounds it, and every traversal stays bounded by tmpfs_inodes.
        if (mount.capacity_bytes != expected_capacity
                or (purpose != 'SHM' and mount.inode_limit != policy.tmpfs_inodes)):
            _fail()
        mounts[mount.path] = mount
    if set(mounts) != set(scopes):
        _fail()
    run_devices = {mounts[path].device for path in scopes if _purpose(path) == 'RUN'}
    crash_device = mounts[_CRASH_SCOPE].device
    shm_device = mounts[_SHM_SCOPE].device
    if (len(run_devices) != 1 or crash_device in run_devices
            or shm_device in run_devices or shm_device == crash_device):
        _fail()
    return tuple(mounts[path] for path in scopes)


def _inventory(filesystem, directory_fd, uid, purpose, expected_device,
               byte_limit, inode_limit, depth):
    """Bounded metadata walk as the role. RUN and SHM files are opened by the role itself and must be readable;
    CRASH content is never opened."""
    totals = _Totals()
    names = filesystem.list_names(directory_fd)
    if type(names) is not tuple or len(names) > inode_limit:
        _fail()
    if len(set(names)) != len(names):
        _fail()
    for raw_name in names:
        name = _name(raw_name)
        before = _metadata(filesystem.stat_child(directory_fd, name))
        if before.device != expected_device:
            _fail()
        if before.kind == 'FILE':
            _validate_node(before, uid, 'FILE')
            if purpose != 'CRASH':
                descriptor = filesystem.open_file(directory_fd, name, before)
                try:
                    opened = _validate_node(filesystem.stat(descriptor), uid, 'FILE')
                    if (not _same_identity(before, opened)
                            or filesystem.readable(descriptor) is not True):
                        _fail()
                finally:
                    filesystem.close(descriptor)
            after = _validate_node(filesystem.stat_child(directory_fd, name), uid, 'FILE')
            if not _same_identity(before, after):
                _fail()
            totals.files += 1
            totals.inodes += 1
            totals.logical += after.logical_bytes
            totals.allocated += after.allocated_bytes
        elif before.kind == 'DIRECTORY':
            _validate_node(before, uid, 'DIRECTORY')
            if depth + 1 > MAX_DEPTH:
                _fail()
            descriptor = filesystem.open_directory(directory_fd, name, before)
            try:
                opened = _validate_node(filesystem.stat(descriptor), uid, 'DIRECTORY')
                if not _same_identity(before, opened):
                    _fail()
                child = _inventory(filesystem, descriptor, uid, purpose,
                                   expected_device, byte_limit, inode_limit, depth + 1)
            finally:
                filesystem.close(descriptor)
            after = _validate_node(filesystem.stat_child(directory_fd, name), uid,
                                   'DIRECTORY')
            if not _same_identity(before, after):
                _fail()
            totals.directories += 1
            totals.logical += after.logical_bytes
            totals.allocated += after.allocated_bytes
            totals.add(child)
        else:
            _fail()
        _check_totals(totals, byte_limit, inode_limit)
    return totals


def _root_unchanged(filesystem, binding, uid):
    root = _validate_node(filesystem.stat(binding.root_fd), uid, 'DIRECTORY')
    child = _validate_node(filesystem.stat_child(binding.parent_fd, binding.name), uid, 'DIRECTORY')
    if not _same_identity(binding.identity, root) or not _same_identity(root, child):
        _fail()


def _binding_inventory(binding, filesystem, uid, limits, inode_limit):
    _root_unchanged(filesystem, binding, uid)
    limit = limits[binding.purpose]
    totals = _inventory(filesystem, binding.root_fd, uid, binding.purpose,
                        binding.identity.device, limit, inode_limit, 0)
    _root_unchanged(filesystem, binding, uid)
    _check_totals(totals, limit, inode_limit)
    return totals


def _close_descriptors(filesystem, descriptors):
    complete = True
    seen = set()
    for descriptor in descriptors:
        if descriptor in seen:
            continue
        seen.add(descriptor)
        try:
            filesystem.close(descriptor)
        except Exception:
            complete = False
    return complete


def _close_bindings(filesystem, bindings):
    results = [_close_descriptors(filesystem, (binding.root_fd, binding.parent_fd))
               for binding in bindings]
    return all(results)


def scope_digest(role, uid, identities):
    """P17: the fixed 32-byte binding of one role's five scope roots, (path, device, inode) in ROLE_SCOPES order.

    The pre-exec helper and the cleanup child send it from their admission proof; a probe family, which admits
    nothing, sends the same binding of its own view. The bootstrap recomputes it from /proc/<child>/root.
    """
    if (type(role) is not str or role not in UIDS or type(uid) is not int or uid != UIDS[role]
            or type(identities) is not tuple or len(identities) != len(ROLE_SCOPES[role])):
        _fail()
    rows = []
    for path, row in zip(ROLE_SCOPES[role], identities):
        if (type(row) is not tuple or len(row) != 3 or row[0] != path
                or not _plain_integer(row[1]) or not _plain_integer(row[2], 1)):
            _fail()
        rows.append([path, row[1], row[2]])
    record = json.dumps({'role': role, 'scopes': rows, 'uid': uid},
                        sort_keys=True, separators=(',', ':')).encode('ascii')
    return hashlib.sha256(_DIGEST_DOMAIN + record).digest()


def _open_scope(filesystem, path, uid, mount, opened):
    value = filesystem.open_root(path)
    if type(value) is tuple:
        opened.extend(descriptor for descriptor in value[:2] if type(descriptor) is int)
    if type(value) is not tuple or len(value) != 3:
        _fail()
    parent_fd, root_fd, name = value
    if (type(parent_fd) is not int or type(root_fd) is not int
            or parent_fd == root_fd):
        _fail()
    name = _name(name)
    if name != path.rsplit('/', 1)[1]:
        _fail()
    identity = _validate_node(filesystem.stat(root_fd), uid, 'DIRECTORY')
    child = _validate_node(filesystem.stat_child(parent_fd, name), uid, 'DIRECTORY')
    if identity.device != mount.device or not _same_identity(identity, child):
        _fail()
    return _ScopeBinding(path, _purpose(path), parent_fd, root_fd, name, identity)


def _admit(role, policy, filesystem, kernel_port, opened, contents):
    if type(role) is not str or role not in UIDS:
        _fail()
    uid = UIDS[role]
    # The port must run as exactly this role (P17): a privileged port could read any mode.
    observed = kernel_port.uid()
    if type(observed) is not int or observed != uid:
        _fail()
    policy = _policy(policy)
    scopes = ROLE_SCOPES[role]
    mounts = _kernel(kernel_port.observe(), policy, scopes)
    limits = {'RUN': policy.run_tmpfs_bytes, 'SHM': policy.shm_bytes, 'CRASH': policy.crash_tmpfs_bytes}
    run_totals = _Totals(inodes=0)
    bindings = []
    for path, mount in zip(scopes, mounts):
        binding = _open_scope(filesystem, path, uid, mount, opened)
        bindings.append(binding)
        if not contents:
            continue
        totals = _binding_inventory(binding, filesystem, uid, limits, policy.tmpfs_inodes)
        if binding.purpose == 'RUN':
            run_totals.add(totals)
            _check_totals(run_totals, policy.run_tmpfs_bytes, policy.tmpfs_inodes)
    digest = scope_digest(role, uid, tuple((b.path, b.identity.device, b.identity.inode) for b in bindings))
    crash_fd = next(b.root_fd for b in bindings if b.purpose == 'CRASH')
    state = _ProofState(role, uid, policy.policy_digest, scopes, mounts, crash_fd, digest, filesystem,
                        tuple(bindings), limits, policy.tmpfs_inodes, contents)
    identity = object()
    with _PROOF_STATES_LOCK:
        _PROOF_STATES[identity] = state
    return RoleStorageProof(role, uid, policy.policy_digest, scopes, mounts, crash_fd, digest, identity)


def admit_role_storage(role, policy, filesystem, kernel_port):
    """C7 (E5, R8): admit exactly ROLE_SCOPES[role], as UIDS[role], inside the role's own view.

    STORAGE_INVALID unless kernel_port.uid() is the role's UID. Every failure closes the descriptors opened so
    far and is raised outside any handler, so no native exception (nor a name it holds) is chained (T18-M1).
    """
    return _admitted(role, policy, filesystem, kernel_port, True)


def verify_role_scopes(role, policy, filesystem, kernel_port):
    """P66: the storage cleanup child's admission. The same UID, policy, mount and scope-root checks as
    admit_role_storage (each root's device, inode, owner and mode exactly as admitted), but no inventory of the
    contents: after a run they are whatever the role created, and cleanup only removes them (remove_role_state)."""
    return _admitted(role, policy, filesystem, kernel_port, False)


def _admitted(role, policy, filesystem, kernel_port, contents):
    opened = []
    proof = None
    try:
        proof = _admit(role, policy, filesystem, kernel_port, opened, contents)
    except Exception:
        pass
    if proof is None:
        _close_descriptors(filesystem, reversed(opened))
        _fail()
    return proof


def _state_for(value):
    if type(value) is not RoleStorageProof:
        _fail()
    with _PROOF_STATES_LOCK:
        state = _PROOF_STATES.get(value._identity)
    if (type(state) is not _ProofState
            or (value.role, value.uid, value.policy_digest, value.scopes, value.mounts,
                value.crash_root_fd, value.digest) !=
               (state.role, state.uid, state.policy_digest, state.scopes, state.mounts,
                state.crash_root_fd, state.digest)
            or type(state.bindings) is not tuple or len(state.bindings) != len(ROLE_SCOPES[state.role])
            or state.scopes != ROLE_SCOPES[state.role] or state.uid != UIDS[state.role]
            or state.limits != {'RUN': RUN_BYTES, 'SHM': SHM_BYTES, 'CRASH': CRASH_BYTES}
            or not _plain_integer(state.inode_limit, 1024, 65536) or type(state.contents) is not bool):
        _fail()
    return state


def _claim(proof):
    """The proof's one use (removal or release); None when it was used, forged or retired."""
    try:
        state = _state_for(proof)
    except Exception:
        return None
    with state.lock:
        if state.used:
            return None
        state.used = True
        return state


def _retire(proof):
    with _PROOF_STATES_LOCK:
        _PROOF_STATES.pop(proof._identity, None)


def crash_aggregate(root_fd: int, *, proof):
    """Return bounded crash metadata of the proof's own role without opening a crash file.

    For a pre-exec admission the crash scope is re-inventoried as strictly as it was admitted. For the cleanup
    child's scope verification (P66) it is the cleanup walk without removal: only entries the role owns on the crash
    device, within MAX_DEPTH, never through a symlink, after the crash root is verified as admitted.
    """
    aggregate = None
    try:
        state = _state_for(proof)
        with state.lock:
            if (type(root_fd) is int and root_fd == state.crash_root_fd and not state.used):
                binding = next(item for item in state.bindings if item.purpose == 'CRASH')
                if state.contents:
                    totals = _binding_inventory(binding, state.filesystem, state.uid, state.limits,
                                                state.inode_limit)
                else:
                    totals = _Totals()
                    _root_unchanged(state.filesystem, binding, state.uid)
                    _walk(state.filesystem, binding.root_fd, state.uid, binding.identity.device, 0,
                          _Budget(state.inode_limit), False, totals)
                    _root_unchanged(state.filesystem, binding, state.uid)
                    _check_totals(totals, state.limits['CRASH'], state.inode_limit)
                aggregate = CrashAggregate(state.policy_digest, totals.files, totals.directories,
                                           totals.logical, totals.allocated, False)
    except Exception:
        aggregate = None
    if aggregate is None:
        _fail()
    return aggregate


def combine_crash_aggregates(aggregates):
    """The bootstrap's sum of exactly the four roles' crash aggregates: metadata only, one policy, one 1 MiB tmpfs."""
    if type(aggregates) is not tuple or len(aggregates) != len(UIDS):
        _fail()
    for value in aggregates:
        if (type(value) is not CrashAggregate or type(value.policy_digest) is not str
                or _HEX64.fullmatch(value.policy_digest) is None
                or value.policy_digest != aggregates[0].policy_digest
                or value.crash_contents_read is not False
                or not all(_plain_integer(getattr(value, name)) for name in (
                    'file_count', 'directory_count', 'logical_bytes', 'allocated_bytes'))):
            _fail()
    total = CrashAggregate(aggregates[0].policy_digest,
                           *(sum(getattr(value, name) for value in aggregates) for name in (
                               'file_count', 'directory_count', 'logical_bytes', 'allocated_bytes')), False)
    if total.logical_bytes > CRASH_BYTES or total.allocated_bytes > CRASH_BYTES:
        _fail()
    return total


class _Budget:
    """At most LIMIT entries are visited in one scope walk (the scope's tmpfs inode bound)."""
    def __init__(self, limit):
        self.limit, self.count = limit, 0

    def take(self):
        self.count += 1
        return self.count <= self.limit


def _same_node(before, after):
    """The same node for removal: kind, owner, device and inode. Its mode may differ: cleanup restores u+rwx."""
    return (before.kind, before.uid, before.device, before.inode) == (
        after.kind, after.uid, after.device, after.inode)


def _walk(filesystem, directory_fd, uid, device, depth, budget, remove, totals):
    """P66: the post-run walk below one verified directory; True when every entry was handled (removed if REMOVE).

    An entry another UID owns, one on another device, or a directory deeper than MAX_DEPTH is left in place and
    makes the walk incomplete. A symlink is never followed. Any other entry the role owns is counted and, with
    REMOVE, removed: regular files, symlinks (the link itself), sockets, FIFOs and directories. Admission's mode,
    link-count, readability and size rules are deliberately not applied to what the role created.
    """
    names = filesystem.list_names(directory_fd)
    if type(names) is not tuple or len(set(names)) != len(names):
        return False
    complete = True
    for raw_name in names:
        if not budget.take():
            return False
        try:
            handled = _walk_entry(filesystem, directory_fd, raw_name, uid, device, depth, budget, remove, totals)
        except Exception:
            handled = False
        complete = complete and handled
    return complete


def _walk_entry(filesystem, directory_fd, raw_name, uid, device, depth, budget, remove, totals):
    name = _name(raw_name)
    entry = _metadata(filesystem.stat_child(directory_fd, name))
    # Never another UID's entry, never across st_dev: both are left exactly as found.
    if entry.uid != uid or entry.device != device:
        return False
    if entry.kind == 'DIRECTORY':
        if depth + 1 > MAX_DEPTH:
            return False
        descriptor = filesystem.open_directory(directory_fd, name, entry)
        try:
            opened = _metadata(filesystem.stat(descriptor))
            if not _same_node(entry, opened):
                return False
            if opened.mode & 0o700 != 0o700:
                # The role's own directory, through the descriptor just opened, never a path (fchmod, or natively
                # fchmodat2 with AT_EMPTY_PATH on that descriptor, O_PATH included).
                filesystem.chmod(descriptor, opened.mode | 0o700)
            emptied = _walk(filesystem, descriptor, uid, device, depth + 1, budget, remove, totals)
        finally:
            filesystem.close(descriptor)
        totals.directories += 1
        totals.inodes += 1
        totals.logical += entry.logical_bytes
        totals.allocated += entry.allocated_bytes
        if not remove:
            return emptied
        if not emptied:
            return False
        after = _metadata(filesystem.stat_child(directory_fd, name))
        if not _same_node(entry, after):
            return False
        filesystem.remove_directory(directory_fd, name, after)
        return True
    totals.files += 1
    totals.inodes += 1
    totals.logical += entry.logical_bytes
    totals.allocated += entry.allocated_bytes
    if not remove:
        return True
    # Removal-time re-stat (T18-M3, M18-4): the node unlinked is the node just checked.
    after = _metadata(filesystem.stat_child(directory_fd, name))
    if not _same_node(entry, after):
        return False
    filesystem.unlink(directory_fd, name, after)
    return True


def _remove_scope(state, binding):
    """Remove one scope's contents; the scope root, the role's mount point, stays and is verified as admitted
    (device, inode, owner, mode) before and after. False when anything was left."""
    try:
        _root_unchanged(state.filesystem, binding, state.uid)
        emptied = _walk(state.filesystem, binding.root_fd, state.uid, binding.identity.device, 0,
                        _Budget(state.inode_limit), True, _Totals())
        _root_unchanged(state.filesystem, binding, state.uid)
        return emptied
    except Exception:
        return False


def remove_role_state(proof):
    """Remove only the proof's own role's scope contents; never claim host erasure.

    P66: each scope root is verified as admitted, then whatever the role created inside it is removed without
    following a symlink, crossing a device or exceeding MAX_DEPTH; another UID's entry is left in place. Best effort
    across every entry and every scope root (T18-M2): anything left, or a descriptor close failure, makes the
    one-use result incomplete (sticky).
    """
    state = _claim(proof)
    if state is None:
        return CleanupResult(False, False, 'CLEANUP_INCOMPLETE')
    complete = True
    for binding in state.bindings:
        if not _remove_scope(state, binding):
            complete = False
    if not _close_bindings(state.filesystem, state.bindings):
        complete = False
    _retire(proof)
    return CleanupResult(complete, False, 'COMPLETE' if complete else 'CLEANUP_INCOMPLETE')


def release_role_storage(proof):
    """The pre-exec helper keeps only proof.digest: close every admitted descriptor and retire the proof.

    True only when this was the proof's one use and every descriptor closed.
    """
    state = _claim(proof)
    if state is None:
        return False
    closed = _close_bindings(state.filesystem, state.bindings)
    _retire(proof)
    return closed


# --- Stage 2 Task 5: the native storage port (contract S6; C10-65, C10-67) ------------------------------------------
# Linux 6.8 AArch64 ABI values (coverage v2); abi_coverage_test binds each name (STORAGE_PORT_ABI_CONSTANTS).
_O_RDONLY = 0  # include/uapi/asm-generic/fcntl.h:20
_O_NONBLOCK = 2048  # include/uapi/asm-generic/fcntl.h:39
_O_DIRECTORY = 16384  # arch/arm64/include/uapi/asm/fcntl.h:23 (the arm64 value, not asm-generic's)
_O_NOFOLLOW = 32768  # arch/arm64/include/uapi/asm/fcntl.h:24 (the arm64 value, not asm-generic's)
_O_CLOEXEC = 524288  # include/uapi/asm-generic/fcntl.h:63
_O_PATH = 2097152  # include/uapi/asm-generic/fcntl.h:85
_AT_EMPTY_PATH = 4096  # include/uapi/linux/fcntl.h:106
# R13 (kernel behaviour): st_blocks counts 512-byte units (fs/stat.c:802-808 __inode_add_bytes adds bytes >> 9 to
# i_blocks, which generic_fillattr reports as st_blocks, :64; tmpfs charges its pages so, mm/shmem.c:210-238).
_STAT_BLOCK_BYTES = 512
# readable(fd) is a zero-byte read(2): it needs the descriptor open for reading and reads no content.
_ZERO_BYTES = 0
# Every open is O_NOFOLLOW|O_CLOEXEC. A directory is O_DIRECTORY too, read-only, or O_PATH when its owner cannot read
# it (C10-67): O_PATH needs no access to the directory itself (fs/open.c:1266-1270), and these four flags are exactly
# the O_PATH_FLAGS the kernel keeps (:1186). A file is read-only and O_NONBLOCK, so a node swapped for a FIFO cannot
# block the open.
_DIRECTORY = _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
_READ_DIRECTORY = _O_RDONLY | _DIRECTORY
_PATH_DIRECTORY = _O_PATH | _DIRECTORY
_READ_FILE = _O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_EMPTY_PATH = b''
_SELF = '.'
_DOTS = ('.', '..')
_MOUNTINFO = '/proc/self/mountinfo'
_SWAPS = '/proc/swaps'
_SWAPS_HEADER = ('Filename', 'Type', 'Size', 'Used', 'Priority')  # mm/swapfile.c:2636
_DEVICE = re.compile('(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9})')  # mountinfo major:minor (fs/proc_namespace.c:143)
# Filesystems in the role's view (P47): the read-only base (ext4) and the memory-backed ones. Any other filesystem is
# a host share; any non-memory filesystem is a disk.
_MEMORY_FILESYSTEMS = ('tmpfs', 'devtmpfs', 'proc')
_GUEST_FILESYSTEMS = ('ext4',) + _MEMORY_FILESYSTEMS
_ZRAM = '/dev/zram'
_PSTORE = 'pstore'
# The native storage policy NativeChildPort.storage_ports() returns: C7's fixed values, and the run and crash tmpfs
# inode limit the appliance init must mount them with (nr_inodes); the digest binds every field.
NATIVE_TMPFS_INODES = 4096
_POLICY_DOMAIN = b'acceptance:role-storage-policy:v1\0'
# (accepts, error), installed once by the confinement module that loaded this instance (_seal_native_gate).
_NATIVE_GATE = []


def _native_policy():
    fields = dict(base_read_only=True, writable_disks=0, run_state='TMPFS', guest_swap=False, zram_swap=False,
                  hibernation=False, save_restore=False, persistent_crash=False, host_shares=False,
                  run_tmpfs_bytes=RUN_BYTES, crash_tmpfs_bytes=CRASH_BYTES, shm_bytes=SHM_BYTES,
                  tmpfs_inodes=NATIVE_TMPFS_INODES)
    record = json.dumps(fields, sort_keys=True, separators=(',', ':')).encode('ascii')
    return _policy(StoragePolicy(hashlib.sha256(_POLICY_DOMAIN + record).hexdigest(), **fields))


NATIVE_POLICY = _native_policy()


def _seal_native_gate(accepts, error):
    """Install this instance's native port gate, once: ACCEPTS is the loading confinement module's sealed-LinuxBindings
    predicate and ERROR its ConfinementError (P17: confinement calls this; this module never imports it). Until then,
    and in any instance loaded without confinement, no NativeStoragePort can be built."""
    if _NATIVE_GATE or not callable(accepts) or not (isinstance(error, type) and issubclass(error, Exception)):
        raise TypeError('NATIVE_GATE_DENIED')
    _NATIVE_GATE.append((accepts, error))


@dataclass(frozen=True)
class _MountRow:
    point: str
    filesystem: str
    major: int
    minor: int
    options: frozenset
    flags: frozenset


def _mount_rows(data):
    """/proc/self/mountinfo in mount order (fs/proc_namespace.c:135-188 show_mountinfo): mount id, parent id,
    major:minor, root, mount point, mount options, optional fields, '-', filesystem type, source, superblock options."""
    rows = []
    for line in data.decode('ascii').splitlines():
        left, separator, right = line.partition(' - ')
        if not separator:
            _fail()
        _, _, device, _, point, options, *_ = left.split()
        filesystem, _, flags, *_ = right.split()
        match = _DEVICE.fullmatch(device)
        if match is None:
            _fail()
        major, minor = (int(part) for part in match.groups())
        rows.append(_MountRow(point, filesystem, major, minor, frozenset(options.split(',')),
                              frozenset(flags.split(','))))
    return tuple(rows)


def _swap_names(data):
    """/proc/swaps (mm/swapfile.c:2636): its header, then one row per active swap area, the area's name first."""
    header, *rows = data.decode('ascii').splitlines()
    if tuple(header.split()) != _SWAPS_HEADER:
        _fail()
    return tuple(name for name, *_ in (row.split() for row in rows))


class NativeStoragePort:
    """The native descriptor-relative filesystem port and in-view storage observer (Stage 2 Task 5; contract S6,
    C10-65, C10-67), over the sealed LinuxBindings of the confinement module that loaded this instance; it has no
    subclasses. It runs inside the role's view as the role's UID (the pre-exec helper and the cleanup child), and
    implements exactly the filesystem port contract above:

    - open_root walks from '/' one component at a time, each opened O_DIRECTORY|O_NOFOLLOW, never through a symlink;
    - a directory its owner cannot read is opened O_PATH (needing no access to it), and chmod is
      fchmodat2(fd, "", mode, AT_EMPTY_PATH) on the descriptor itself, O_PATH included: fchmod(2) refuses an O_PATH
      descriptor (fs/open.c:667-677 through fdget, fs/file.c:1157-1160), while fchmodat2 resolves the empty path to
      the descriptor (fs/open.c:679-710 with LOOKUP_EMPTY, fs/namei.c:2420 fdget_raw) (C10-67);
    - list_names lists a fresh read-only descriptor of the same directory ('.', after any chmod), never naming '.' or
      '..' (C10-67): an O_PATH descriptor cannot be listed (fs/readdir.c:405 fdget_pos);
    - every open is O_CLOEXEC, and each opened node must be exactly the expected one or it is closed and refused.

    observe(scopes) reports KernelStorageState from inside the view: each scope's top mount (/proc/self/mountinfo,
    the last row on a mount point, T8-12; statfs capacity and inode limit), the base and disk facts from the mount
    table, and /proc/swaps. Hibernation is reported possible exactly when a swap area is active (swsusp needs one:
    kernel/power/swap.c:348-355, mm/swapfile.c:1672-1688). VM save/restore is a host fact the guest cannot observe
    (the host configuration never saves, VMConfiguration.swift saveRestore = false); it is reported false.
    """
    __slots__ = ('_b',)

    def __init_subclass__(cls, **kwargs):
        raise TypeError('NativeStoragePort is final')

    def __init__(self, bindings):
        if not _NATIVE_GATE:
            raise StorageFailure('NATIVE_GATE_DENIED')
        (accepts, error), = _NATIVE_GATE
        try:
            accepted = accepts(bindings) is True
        except Exception:
            accepted = False
        if not accepted:
            raise error('NATIVE_GATE_DENIED')
        self._b = bindings

    # --- filesystem port --------------------------------------------------------------------------------------------
    def open_root(self, path):
        if type(path) is not str or not path.startswith('/'):
            _fail()
        _, *parents, name = path.split('/')
        parents, name = [_name(part) for part in parents], _name(name)
        parent = self._b.os.open('/', _READ_DIRECTORY)
        try:
            for part in parents:
                previous, parent = parent, self._b.os.open(part, _READ_DIRECTORY, dir_fd=parent)
                self._b.os.close(previous)
            return parent, self._b.os.open(name, _READ_DIRECTORY, dir_fd=parent), name
        except BaseException:
            self._close_quietly(parent)
            raise

    def stat(self, fd):
        return self._node(self._b.os.fstat(fd))

    def stat_child(self, fd, name):
        return self._node(self._b.os.stat(_name(name), dir_fd=fd, follow_symlinks=False))

    def list_names(self, fd):
        listing = self._b.os.open(_SELF, _READ_DIRECTORY, dir_fd=fd)
        try:
            if self._identity(self._b.os.fstat(listing)) != self._identity(self._b.os.fstat(fd)):
                _fail()
            names = tuple(name for name in self._b.os.listdir(listing) if name not in _DOTS)
        finally:
            self._b.os.close(listing)
        return names

    def open_directory(self, fd, name, expected):
        expected = _metadata(expected)
        if expected.kind != 'DIRECTORY':
            _fail()
        flags = _READ_DIRECTORY if expected.mode & _statmod.S_IRUSR else _PATH_DIRECTORY
        return self._exactly(self._b.os.open(_name(name), flags, dir_fd=fd), expected)

    def open_file(self, fd, name, expected):
        expected = _metadata(expected)
        if expected.kind != 'FILE':
            _fail()
        return self._exactly(self._b.os.open(_name(name), _READ_FILE, dir_fd=fd), expected)

    def readable(self, fd):
        try:
            return self._b.os.read(fd, _ZERO_BYTES) == b''
        except OSError:
            return False

    def chmod(self, fd, mode):
        if not _plain_integer(mode, 0, 0o7777):
            _fail()
        self._b.syscall(452, fd, _EMPTY_PATH, mode, _AT_EMPTY_PATH)

    def unlink(self, fd, name, expected):
        if _metadata(expected).kind == 'DIRECTORY':
            _fail()
        self._b.os.unlink(_name(name), dir_fd=fd)

    def remove_directory(self, fd, name, expected):
        if _metadata(expected).kind != 'DIRECTORY':
            _fail()
        self._b.os.rmdir(_name(name), dir_fd=fd)

    def close(self, fd):
        self._b.os.close(fd)

    # --- in-view kernel storage observation ---------------------------------------------------------------------
    def observe(self, scopes):
        """KernelStorageState for SCOPES, the role's own scope paths; STORAGE_INVALID on any read or parse failure,
        raised outside any handler (T18-M1)."""
        state = None
        try:
            state = self._observe(scopes)
        except Exception:
            pass
        if state is None:
            _fail()
        return state

    def _observe(self, scopes):
        if type(scopes) is not tuple or not scopes or any(type(path) is not str for path in scopes):
            _fail()
        rows = _mount_rows(self._b.read_file(_MOUNTINFO))
        top = {}
        for row in rows:
            top[row.point] = row
        mounts = []
        for path in scopes:
            row, status = top[path], self._b.os.statvfs(path)
            mounts.append(MountObservation(path, row.filesystem, self._b.os.makedev(row.major, row.minor),
                                           'rw' in row.options and 'rw' in row.flags,
                                           status.f_blocks * status.f_frsize, status.f_files))
        disks = [row for row in rows if row.filesystem not in _MEMORY_FILESYSTEMS]
        swaps = _swap_names(self._b.read_file(_SWAPS))
        return KernelStorageState(
            base_read_only=bool(disks) and all('ro' in row.options and 'ro' in row.flags for row in disks),
            writable_disks=len({(row.major, row.minor) for row in disks if 'rw' in row.options or 'rw' in row.flags}),
            active_swaps=swaps,
            zram_swaps=tuple(name for name in swaps if name.startswith(_ZRAM)),
            hibernation=bool(swaps),
            save_restore=False,
            persistent_crash=any(row.filesystem == _PSTORE for row in rows),
            host_shares=tuple(row.point for row in rows if row.filesystem not in _GUEST_FILESYSTEMS),
            mounts=tuple(mounts))

    # --- helpers ------------------------------------------------------------------------------------------------
    @staticmethod
    def _identity(value):
        return value.st_dev, value.st_ino

    def _node(self, value):
        mode = value.st_mode
        kind = ('DIRECTORY' if _statmod.S_ISDIR(mode) else 'FILE' if _statmod.S_ISREG(mode)
                else 'SYMLINK' if _statmod.S_ISLNK(mode) else 'OTHER')
        return _metadata(NodeMetadata(kind, _statmod.S_IMODE(mode), value.st_uid, value.st_gid, value.st_dev,
                                      value.st_ino, value.st_nlink, value.st_size,
                                      value.st_blocks * _STAT_BLOCK_BYTES))

    def _exactly(self, descriptor, expected):
        """DESCRIPTOR when it is exactly EXPECTED (kind, mode, owner, group, device, inode); otherwise it is closed."""
        try:
            same = _same_identity(expected, self._node(self._b.os.fstat(descriptor)))
        except Exception:
            same = False
        if not same:
            self._close_quietly(descriptor)
            _fail()
        return descriptor

    def _close_quietly(self, fd):
        try:
            self._b.os.close(fd)
        except Exception:
            pass
