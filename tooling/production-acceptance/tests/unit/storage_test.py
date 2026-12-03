"""Synthetic Task 14 per-role storage contract tests (C7, E5, R8); no native filesystem is touched.

Stage 2 Task 5 (NativeStoragePortTests): the native storage port over an in-memory Linux view that stands in for the
sealed LinuxBindings. The bindings are forged with confinement's private seals only so that the port's gate sees the
native type; nothing here is native evidence (tests/guest/storage_test.py is the gated native qualification).

Each double is ONE role's view as that role sees it after the Task 8b pivot: '/' and the scope parents are
root-owned 0755, and the five scopes ROLE_SCOPES[role] are role-owned 0700 tmpfs roots. /tmp, /var and the role's
run directory share the bounded /run tmpfs (device 7), /dev/shm is the role's own 64 MiB tmpfs (device 9) and
/run/acceptance/crash its subdirectory of the 1 MiB crash tmpfs (device 8). The kernel port reports the UID the
port runs as (P17) and the role's own mounts.
"""
import ast
import dataclasses
import errno
import hashlib
import importlib.util
import json
import pathlib
import stat as statmod
import sys
import traceback
import types
import unittest
from unittest.mock import ANY


ROOT = pathlib.Path(__file__).resolve().parents[2]
STORAGE_PATH = ROOT / 'guest/storage.py'
storage = None
if STORAGE_PATH.exists():
    spec = importlib.util.spec_from_file_location('task18_storage', STORAGE_PATH)
    storage = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = storage
    spec.loader.exec_module(storage)


RUN_BYTES = 256 * 1024 * 1024
CRASH_BYTES = 1024 * 1024
SHM_BYTES = 64 * 1024 * 1024
UIDS = {'CONTROLLER': 10001, 'BROWSER': 10002, 'VERIFIER': 10003, 'PROXY': 10004}
RUN_DEV, CRASH_DEV, SHM_DEV = 7, 8, 9
INTERFACE = ('UIDS', 'ROLE_SCOPES', 'MAX_DEPTH', 'admit_role_storage', 'crash_aggregate', 'remove_role_state',
             'combine_crash_aggregates', 'release_role_storage', 'scope_digest', 'RoleStorageProof')


def scopes(role):
    return ('/run/acceptance/' + role.lower(), '/tmp', '/var', '/dev/shm', '/run/acceptance/crash')


def device_of(path):
    return CRASH_DEV if path == '/run/acceptance/crash' else SHM_DEV if path == '/dev/shm' else RUN_DEV


class Node:
    next_inode = 100

    def __init__(self, kind, mode, uid, *, gid=None, size=0, allocated=0, nlink=1,
                 device=RUN_DEV, readable=True, children=None, purpose='RUN', target=None):
        self.kind, self.mode, self.uid = kind, mode, uid
        self.gid = uid if gid is None else gid
        self.size, self.allocated, self.nlink = size, allocated, nlink
        self.device, self.readable, self.purpose = device, readable, purpose
        self.children = dict(children or {})
        self.target = target  # a SYMLINK's absolute target path in this view, which may not exist
        self.inode = Node.next_inode
        Node.next_inode += 1


def link(target, uid, **kwargs):
    return Node('SYMLINK', 0o777, uid, size=len(target), target=target, **kwargs)


class Filesystem:
    """One role's view (C7), descriptor-relative, with exact identity enforcement on opens only.

    unlink and remove_directory record what they remove without re-checking identity themselves, so a removal-time
    re-stat in storage is the only thing that can refuse a swapped node (Task 18 review M18-4). With shared=True the
    /run/acceptance parent also holds every other role's run root and an 'outside' sibling, each with a marker.
    With markers=False the scopes are fresh and empty, as at a role's first launch.

    The port runs as the role (P66): Linux owner bits apply to nodes the role owns, other bits to the rest. Listing
    needs r, a child lookup or open needs x, and an unlink or rmdir needs w and x on the directory. chmod(fd) is
    fchmod: EPERM unless the role owns the node. Every removal and chmod attempt is recorded in ATTEMPTS before it is
    checked. stat_child and open_directory are lstat and O_NOFOLLOW; their follow=True form, which models a path
    that follows a symlink, is offered only so that a mutant can use it.
    """
    def __init__(self, role='BROWSER', *, shared=False, markers=True):
        self.role, self.uid = role, UIDS[role]
        self.fds, self.next_fd, self.closed = {}, 10, []
        self.removed, self.file_opens, self.opened_roots = [], [], []
        self.attempts, self.chmods = [], []
        self.swap_node, self.swap_reads = None, 0
        self.root_name_override, self.open_shape = None, 'VALID'
        self.close_failures, self.stat_failure = set(), None
        self.tree = Node('DIRECTORY', 0o755, 0, device=RUN_DEV)
        for path in scopes(role):
            device = device_of(path)
            purpose = 'CRASH' if device == CRASH_DEV else 'RUN'
            children = {'marker': Node('FILE', 0o600, self.uid, size=4, allocated=4096, device=device,
                                       purpose=purpose)} if markers else {}
            self.place(path, Node('DIRECTORY', 0o700, self.uid, device=device, purpose=purpose,
                                  children=children))
        if shared:
            for other, uid in UIDS.items():
                if other != role:
                    self.place('/run/acceptance/' + other.lower(), Node(
                        'DIRECTORY', 0o700, uid, children={'marker': Node('FILE', 0o600, uid, size=4)}))
            self.place('/run/acceptance/outside', Node(
                'DIRECTORY', 0o700, 501, children={'marker': Node('FILE', 0o600, 501, size=99)}))

    def place(self, path, node):
        parent = self.tree
        parts = path.strip('/').split('/')
        for part in parts[:-1]:
            parent = parent.children.setdefault(part, Node('DIRECTORY', 0o755, 0, device=parent.device))
        parent.children[parts[-1]] = node
        return node

    def node(self, path):
        node = self.tree
        for part in path.strip('/').split('/'):
            if part: node = node.children[part]
        return node

    def everything(self, node=None):
        node = self.tree if node is None else node
        found = [node]
        for child in node.children.values():
            found.extend(self.everything(child))
        return found

    def _fd(self, node):
        value = self.next_fd
        self.next_fd += 1
        self.fds[value] = node
        return value

    def metadata(self, node, *, changed=False):
        if self.stat_failure is not None and node is self.stat_failure[0]:
            raise OSError(2, self.stat_failure[1])
        inode = node.inode + (100000 if changed else 0)
        return storage.NodeMetadata(node.kind, node.mode, node.uid, node.gid, node.device, inode, node.nlink,
                                    node.size, node.allocated)

    def open_root(self, path):
        self.opened_roots.append(path)
        parent_path, name = path.rsplit('/', 1)
        parent = self.node(parent_path or '/')
        if name not in parent.children: raise OSError(2, 'unknown root')
        if self.root_name_override is not None:
            parent.children[self.root_name_override] = parent.children[name]
            name = self.root_name_override
        parent_fd = self._fd(parent)
        if self.open_shape == 'BAD_SECOND':
            return parent_fd, 'invalid', name
        root_fd = self._fd(parent.children[name])
        if self.open_shape == 'SHORT':
            return parent_fd, root_fd
        return parent_fd, root_fd, name

    def stat(self, fd): return self.metadata(self.fds[fd])

    def need(self, node, bits):
        granted = (node.mode >> 6) & 7 if node.uid == self.uid else node.mode & 7
        if granted & bits != bits: raise PermissionError(13, 'inert permission denied')

    def resolve(self, path):
        try: return self.node(path)
        except KeyError: raise FileNotFoundError(2, 'dangling symlink') from None

    def list_names(self, fd):
        self.need(self.fds[fd], 4)
        return tuple(self.fds[fd].children)

    def stat_child(self, fd, name, follow=False):
        self.need(self.fds[fd], 1)
        node = self.fds[fd].children[name]
        if follow and node.kind == 'SYMLINK':
            return self.metadata(self.resolve(node.target))
        changed = False
        if node is self.swap_node:
            self.swap_reads += 1
            changed = self.swap_reads >= 2
        return self.metadata(node, changed=changed)

    def open_directory(self, fd, name, expected, follow=False):
        self.need(self.fds[fd], 1)
        node = self.fds[fd].children[name]
        if node.kind == 'SYMLINK':
            if not follow: raise OSError(40, 'O_NOFOLLOW: a symlink')
            node = self.resolve(node.target)
        if node.kind != 'DIRECTORY' or self.metadata(node) != expected:
            raise OSError('directory identity changed')
        return self._fd(node)

    def chmod(self, fd, mode):
        node = self.fds[fd]
        self.attempts.append(('chmod', node.inode))
        if node.uid != self.uid: raise PermissionError(1, 'inert fchmod EPERM: not the owner')
        node.mode = mode
        self.chmods.append((node.inode, mode))

    def open_file(self, fd, name, expected):
        node = self.fds[fd].children[name]
        if node.purpose == 'CRASH':
            raise AssertionError('crash file content-open attempted')
        if node.kind != 'FILE' or self.metadata(node) != expected:
            raise OSError('file identity changed')
        self.file_opens.append(node.inode)
        return self._fd(node)

    def readable(self, fd): return self.fds[fd].readable

    def close(self, fd):
        if fd in self.close_failures:
            raise OSError('synthetic close failure')
        self.closed.append(fd)
        self.fds.pop(fd, None)

    def unlink(self, fd, name, expected):
        # unlinkat(fd, name, 0): the name itself, a symlink's link and never its target; never a directory.
        self.attempts.append(('unlink', self.fds[fd].children[name].inode))
        self.need(self.fds[fd], 3)
        if self.fds[fd].children[name].kind == 'DIRECTORY': raise IsADirectoryError(21, 'inert EISDIR')
        node = self.fds[fd].children.pop(name)
        self.removed.append(('FILE', node.inode))

    def remove_directory(self, fd, name, expected):
        self.attempts.append(('rmdir', self.fds[fd].children[name].inode))
        self.need(self.fds[fd], 3)
        node = self.fds[fd].children[name]
        if node.kind != 'DIRECTORY' or node.children:
            raise OSError('directory not empty')
        del self.fds[fd].children[name]
        self.removed.append(('DIRECTORY', node.inode))


class Kernel:
    """The role's kernel port: the UID it runs as (P17) and its own five scope mounts as seen inside its view."""
    OWN = object()

    def __init__(self, role='BROWSER', *, uid=OWN):
        self.role, self.uid_value, self.calls = role, UIDS[role] if uid is Kernel.OWN else uid, []
        mounts = []
        for path in scopes(role):
            capacity = (CRASH_BYTES if path == '/run/acceptance/crash'
                        else SHM_BYTES if path == '/dev/shm' else RUN_BYTES)
            mounts.append((path, 'tmpfs', device_of(path), True, capacity, 4096))
        self.values = dict(base_read_only=True, writable_disks=0, active_swaps=(), zram_swaps=(),
                           hibernation=False, save_restore=False, persistent_crash=False, host_shares=(),
                           mounts=tuple(mounts))

    def uid(self):
        self.calls.append('uid')
        return self.uid_value

    def observe(self):
        self.calls.append('observe')
        return storage.KernelStorageState(
            self.values['base_read_only'], self.values['writable_disks'], self.values['active_swaps'],
            self.values['zram_swaps'], self.values['hibernation'], self.values['save_restore'],
            self.values['persistent_crash'], self.values['host_shares'],
            tuple(storage.MountObservation(*row) for row in self.values['mounts']))

    def mount(self, path, **changes):
        names = ('path', 'filesystem', 'device', 'writable', 'capacity_bytes', 'inode_limit')
        rows = list(self.values['mounts'])
        index = next(i for i, row in enumerate(rows) if row[0] == path)
        row = dict(zip(names, rows[index]))
        row.update(changes)
        rows[index] = tuple(row[name] for name in names)
        self.values['mounts'] = tuple(rows)


class StorageTests(unittest.TestCase):
    def setUp(self):
        if storage is None:
            self.fail('storage contract absent')
        self.fs, self.kernel = Filesystem(), Kernel()

    def need(self, *names):
        for name in names or INTERFACE:
            self.assertTrue(hasattr(storage, name), 'Task 14 per-role storage interface absent: ' + name)

    def policy(self, **changes):
        values = dict(
            policy_digest='a' * 64, base_read_only=True, writable_disks=0,
            run_state='TMPFS', guest_swap=False, zram_swap=False,
            hibernation=False, save_restore=False, persistent_crash=False,
            host_shares=False, run_tmpfs_bytes=RUN_BYTES,
            crash_tmpfs_bytes=CRASH_BYTES, shm_bytes=SHM_BYTES,
            tmpfs_inodes=4096)
        values.update(changes)
        return storage.StoragePolicy(**values)

    def denied(self, operation):
        with self.assertRaises(storage.StorageFailure) as raised: operation()
        self.assertEqual(str(raised.exception), 'STORAGE_INVALID')
        return raised.exception

    def admit(self, role='BROWSER', fs=None, kernel=None, policy=None):
        self.need('admit_role_storage')
        return storage.admit_role_storage(role, policy or self.policy(), self.fs if fs is None else fs,
                                          self.kernel if kernel is None else kernel)

    def admit_denied(self, fs, kernel, role='BROWSER', policy=None):
        self.need('admit_role_storage')
        return self.denied(lambda: storage.admit_role_storage(role, policy or self.policy(), fs, kernel))

    def removed_inodes(self, fs=None):
        return {inode for _, inode in (fs or self.fs).removed}

    # --- C7 (E5, R8): each role admits only its own scope, as its own UID -----------------------------------------
    def test_role_admits_only_its_own_scope_as_its_uid(self):
        self.need()
        self.assertEqual(dict(storage.UIDS), UIDS)
        self.assertEqual(dict(storage.ROLE_SCOPES), {role: scopes(role) for role in UIDS})
        for role, uid in UIDS.items():
            with self.subTest(role=role):
                fs, kernel = Filesystem(role, shared=True), Kernel(role)
                proof = storage.admit_role_storage(role, self.policy(), fs, kernel)
                self.assertEqual((proof.role, proof.uid, proof.scopes), (role, uid, scopes(role)))
                # Exactly this role's five scopes are opened, in order; never another role's root or a sibling.
                self.assertEqual(fs.opened_roots, list(scopes(role)))
                self.assertEqual(kernel.calls, ['uid', 'observe'])
                identities = tuple((path, fs.node(path).device, fs.node(path).inode) for path in scopes(role))
                self.assertEqual(proof.digest, storage.scope_digest(role, uid, identities))
        # A run root owned by another role is never this role's scope.
        fs = Filesystem('BROWSER')
        fs.node('/run/acceptance/browser').uid = fs.node('/run/acceptance/browser').gid = UIDS['CONTROLLER']
        self.admit_denied(fs, Kernel('BROWSER'))
        for role in ('ROOT', 'browser', None, ('BROWSER',)):
            with self.subTest(bad_role=role):
                self.admit_denied(Filesystem(), Kernel(), role=role)

    def test_admission_refuses_wrong_uid(self):
        self.need('admit_role_storage')
        for role, uid in UIDS.items():
            for wrong in tuple(other for other in UIDS.values() if other != uid) + (0, float(uid), str(uid), None):
                with self.subTest(role=role, uid=wrong):
                    fs, kernel = Filesystem(role), Kernel(role, uid=wrong)
                    self.admit_denied(fs, kernel, role=role)
                    # The UID is checked first: nothing is observed or opened under a wrong identity.
                    self.assertEqual((kernel.calls, fs.opened_roots, fs.fds), (['uid'], [], {}))

    def test_readability_tied_to_owning_uid(self):
        self.need('admit_role_storage')
        # An empty 0600 file the role itself cannot read fails, in every scope whose content the role reads.
        for path in ('/run/acceptance/browser', '/tmp', '/var', '/dev/shm'):
            with self.subTest(unreadable=path):
                fs = Filesystem()
                marker = fs.node(path).children['marker']
                marker.readable, marker.size, marker.allocated = False, 0, 0
                self.admit_denied(fs, Kernel())
                self.assertEqual(fs.fds, {})
        # A privileged port (uid 0) would read any mode, so it can never admit a role's scope.
        fs, kernel = Filesystem(), Kernel(uid=0)
        self.admit_denied(fs, kernel)
        self.assertEqual((kernel.calls, fs.opened_roots), (['uid'], []))
        # The readability check runs on descriptors the role opened itself; crash content is never opened.
        fs = Filesystem(); self.admit(fs=fs, kernel=Kernel())
        self.assertEqual(sorted(fs.file_opens), sorted(fs.node(path).children['marker'].inode for path in (
            '/run/acceptance/browser', '/tmp', '/var', '/dev/shm')))

    def test_task8_view_layout_admits(self):
        self.need('admit_role_storage')
        # Task 18 review P18-A: seen from outside the view, /run/acceptance/<role> held the root-owned .root and
        # admission always failed. Inside the role's own view (Task 8b pivot) the five scopes are the role-owned
        # binds and tmpfs roots under root-owned parents: a fresh launch is ADMITTED.
        for role in UIDS:
            with self.subTest(role=role):
                fs = Filesystem(role, markers=False)
                for directory in confinement.VIEW_BIND_SOURCES + ('proc',):   # Task 22 (S2-R95): no lib64
                    fs.place('/' + directory, Node('DIRECTORY', 0o755, 0, device=254))
                fs.place('/dev/null', Node('OTHER', 0o666, 0, device=5))
                proof = storage.admit_role_storage(role, self.policy(), fs, Kernel(role))
                self.assertEqual(proof.scopes, scopes(role))
        # The outside-the-view layout (a root-owned .root inside the run root) still fails.
        fs = Filesystem()
        fs.node('/run/acceptance/browser').children['.root'] = Node('DIRECTORY', 0o755, 0)
        self.admit_denied(fs, Kernel())

    def test_role_visible_dev_shm_bound_is_64MiB_tmpfs(self):
        self.need('admit_role_storage')
        proof = self.admit()
        self.assertEqual([(m.path, m.capacity_bytes) for m in proof.mounts if m.path == '/dev/shm'],
                         [('/dev/shm', SHM_BYTES)])
        for name, changes in (('bind on the run device', dict(device=RUN_DEV)),
                              ('shares the crash device', dict(device=CRASH_DEV)),
                              ('64 MiB + 1', dict(capacity_bytes=SHM_BYTES + 1)),
                              ('64 MiB - 1', dict(capacity_bytes=SHM_BYTES - 1)),
                              ('run size', dict(capacity_bytes=RUN_BYTES)),
                              ('not tmpfs', dict(filesystem='ext4')),
                              ('read-only', dict(writable=False)),
                              ('no inode limit', dict(inode_limit=0))):
            with self.subTest(shm=name):
                fs, kernel = Filesystem(), Kernel()
                kernel.mount('/dev/shm', **changes)
                if 'device' in changes:
                    for node in fs.everything(fs.node('/dev/shm')): node.device = changes['device']
                self.admit_denied(fs, kernel)
        for name, edit in (('missing row', lambda rows: [r for r in rows if r[0] != '/dev/shm']),
                           ('duplicate row', lambda rows: rows + [next(r for r in rows if r[0] == '/dev/shm')])):
            with self.subTest(shm=name):
                fs, kernel = Filesystem(), Kernel()
                kernel.values['mounts'] = tuple(edit(list(kernel.values['mounts'])))
                self.admit_denied(fs, kernel)
        # C7 fixes the role tmpfs mount data (size, mode, uid, gid; no nr_inodes), so /dev/shm keeps the kernel's
        # default inode limit; the run and crash tmpfs inode limits stay exactly the policy's.
        kernel = Kernel(); kernel.mount('/dev/shm', inode_limit=524288)
        self.admit(fs=Filesystem(), kernel=kernel)
        for path in ('/tmp', '/run/acceptance/crash'):
            with self.subTest(inode_limit=path):
                kernel = Kernel(); kernel.mount(path, inode_limit=524288)
                self.admit_denied(Filesystem(), kernel)
        # Content is bounded by the role tmpfs size.
        fs = Filesystem(); marker = fs.node('/dev/shm').children['marker']
        marker.size = marker.allocated = SHM_BYTES + 1
        self.admit_denied(fs, Kernel())

    def test_crash_scope_reachable_per_role_and_aggregated_by_metadata(self):
        self.need('admit_role_storage', 'crash_aggregate', 'combine_crash_aggregates')
        aggregates = []
        for role in UIDS:
            with self.subTest(role=role):
                fs, kernel = Filesystem(role), Kernel(role)
                fs.node('/run/acceptance/crash').children['nested'] = Node(
                    'DIRECTORY', 0o700, UIDS[role], size=17, allocated=4096, device=CRASH_DEV, purpose='CRASH')
                proof = storage.admit_role_storage(role, self.policy(), fs, kernel)
                aggregate = storage.crash_aggregate(proof.crash_root_fd, proof=proof)
                self.assertEqual(dataclasses.asdict(aggregate), {
                    'policy_digest': 'a' * 64, 'file_count': 1, 'directory_count': 1, 'logical_bytes': 21,
                    'allocated_bytes': 8192, 'crash_contents_read': False})
                self.assertNotIn(fs.node('/run/acceptance/crash').children['marker'].inode, fs.file_opens)
                self.denied(lambda: storage.crash_aggregate(proof.crash_root_fd + 1000, proof=proof))
                aggregates.append(aggregate)
        total = storage.combine_crash_aggregates(tuple(aggregates))
        self.assertEqual(dataclasses.asdict(total), {
            'policy_digest': 'a' * 64, 'file_count': 4, 'directory_count': 4, 'logical_bytes': 84,
            'allocated_bytes': 32768, 'crash_contents_read': False})
        one = aggregates[0]
        for name, value in (('three', tuple(aggregates[:3])), ('five', tuple(aggregates) + (one,)),
                            ('a list', list(aggregates)),
                            ('another policy', tuple(aggregates[:3]) + (dataclasses.replace(one, policy_digest='b' * 64),)),
                            ('contents read', tuple(aggregates[:3]) + (dataclasses.replace(one, crash_contents_read=True),)),
                            ('not an aggregate', tuple(aggregates[:3]) + (dataclasses.asdict(one),)),
                            ('boolean count', tuple(aggregates[:3]) + (dataclasses.replace(one, file_count=True),)),
                            ('negative bytes', tuple(aggregates[:3]) + (dataclasses.replace(one, logical_bytes=-1),)),
                            ('over the shared 1 MiB crash tmpfs',
                             tuple(dataclasses.replace(a, allocated_bytes=CRASH_BYTES // 4 + 1) for a in aggregates))):
            with self.subTest(combine=name):
                self.denied(lambda value=value: storage.combine_crash_aggregates(value))

    def test_deletion_owned_scope_only(self):
        self.need('admit_role_storage', 'remove_role_state')
        # Task 18 review T18-I3: one shared /run/acceptance parent holds every role's run root and an outside
        # sibling; after admission a device-drifted child and a symlink to the outside marker are planted in scope
        # and a file beside them. P66: the symlink itself is removed, never its target; the drifted subtree stays.
        fs, kernel = Filesystem('BROWSER', shared=True), Kernel('BROWSER')
        proof = self.admit(fs=fs, kernel=kernel)
        acceptance = fs.node('/run/acceptance')
        planted = acceptance.children['planted'] = Node('FILE', 0o600, UIDS['BROWSER'], size=3)
        kept = Node('FILE', 0o600, UIDS['BROWSER'], size=5, device=23)
        drifted = fs.node('/tmp').children['drifted'] = Node(
            'DIRECTORY', 0o700, UIDS['BROWSER'], device=23, children={'kept': kept})
        target = acceptance.children['outside'].children['marker']
        symlink = fs.node('/var').children['link'] = link('/run/acceptance/outside/marker', UIDS['BROWSER'])
        scope_nodes = {node.inode for path in scopes('BROWSER') for node in fs.everything(fs.node(path))}
        outside = [node for node in fs.everything() if node.inode not in scope_nodes]
        result = storage.remove_role_state(proof)
        self.assertEqual(dataclasses.asdict(result), {
            'guest_private_state_removed': False, 'host_residue_erased': False, 'code': 'CLEANUP_INCOMPLETE'})
        # Every node outside the role's five scopes survives, and so does the drifted subtree.
        survivors = {node.inode for node in fs.everything()}
        self.assertEqual([node.inode for node in outside if node.inode not in survivors], [])
        for node in (planted, drifted, kept, target, acceptance.children['outside'],
                     acceptance.children['controller'].children['marker']):
            self.assertIn(node.inode, survivors)
        self.assertEqual((target.size, target.mode), (99, 0o600))
        self.assertNotIn(symlink.inode, survivors)
        self.assertLessEqual(self.removed_inodes(fs), scope_nodes - {drifted.inode, kept.inode})
        # Nothing outside the scopes, nor the drifted subtree, is ever even attempted (removal or chmod).
        self.assertEqual([attempt for attempt in fs.attempts
                          if attempt[1] not in scope_nodes or attempt[1] in (drifted.inode, kept.inode)], [])
        # Scope roots are the role's mount points: never removed, identity unchanged.
        for path in scopes('BROWSER'):
            self.assertIn(fs.node(path).inode, survivors)
        # One-use: a second cleanup removes nothing more and reports incomplete.
        before = list(fs.removed)
        self.assertEqual(dataclasses.asdict(storage.remove_role_state(proof)), {
            'guest_private_state_removed': False, 'host_residue_erased': False, 'code': 'CLEANUP_INCOMPLETE'})
        self.assertEqual(fs.removed, before)

    def test_gid_mismatch_fails(self):
        self.need('admit_role_storage')
        # Task 18 review M18-3: the gid alone differs; the uid is the role's.
        for name, pick in (('file', lambda fs: fs.node('/tmp').children['marker']),
                           ('nested directory', lambda fs: fs.node('/var').children.setdefault(
                               'nested', Node('DIRECTORY', 0o700, UIDS['BROWSER']))),
                           ('scope root', lambda fs: fs.node('/dev/shm')),
                           ('crash file', lambda fs: fs.node('/run/acceptance/crash').children['marker'])):
            with self.subTest(node=name):
                fs = Filesystem()
                node = pick(fs); node.gid = UIDS['VERIFIER']
                self.admit_denied(fs, Kernel())

    def test_removal_time_swap_fails(self):
        self.need('admit_role_storage', 'remove_role_state')
        # Task 18 review M18-4: the node is swapped between its pre-removal and removal-time stats.
        fs = Filesystem(); proof = self.admit(fs=fs, kernel=Kernel())
        target = fs.node('/tmp').children['marker']
        fs.swap_node = target
        result = storage.remove_role_state(proof)
        self.assertEqual(result.code, 'CLEANUP_INCOMPLETE')
        self.assertFalse(result.guest_private_state_removed)
        self.assertNotIn(target.inode, self.removed_inodes(fs))
        self.assertIs(fs.node('/tmp').children.get('marker'), target)
        # Every other scope is still cleaned (best effort across scope roots).
        for path in ('/run/acceptance/browser', '/var', '/dev/shm', '/run/acceptance/crash'):
            self.assertEqual(fs.node(path).children, {}, path)
        # A directory swapped at removal time is refused the same way.
        fs = Filesystem()
        nested = fs.node('/var').children['nested'] = Node('DIRECTORY', 0o700, UIDS['BROWSER'])
        proof = self.admit(fs=fs, kernel=Kernel())
        fs.swap_node = nested
        self.assertEqual(storage.remove_role_state(proof).code, 'CLEANUP_INCOMPLETE')
        self.assertNotIn(nested.inode, self.removed_inodes(fs))

    def test_depth_bound(self):
        self.need('MAX_DEPTH', 'admit_role_storage', 'remove_role_state')
        self.assertEqual(storage.MAX_DEPTH, 64)
        def chain(depth):
            fs = Filesystem(); parent = fs.node('/tmp')
            for _ in range(depth):
                parent.children['d'] = Node('DIRECTORY', 0o700, UIDS['BROWSER'])
                parent = parent.children['d']
            return fs
        fs = chain(64)
        proof = self.admit(fs=fs, kernel=Kernel())
        self.assertEqual(storage.remove_role_state(proof).code, 'COMPLETE')
        self.assertEqual(fs.node('/tmp').children, {})
        self.admit_denied(chain(65), Kernel())

    def test_failure_traceback_has_no_names(self):
        self.need('admit_role_storage', 'crash_aggregate')
        # Task 18 review T18-M1: a failure never chains the native exception that names a private path or file.
        secret = 'private-crash-name-7f3a'
        def raising_open(fs):
            def open_root(path): raise OSError(2, secret)
            fs.open_root = open_root
        def bad_crash_mode(fs):
            fs.node('/run/acceptance/crash').children[secret] = Node(
                'FILE', 0o644, UIDS['BROWSER'], device=CRASH_DEV, purpose='CRASH')
        def bad_name(fs):
            fs.node('/tmp').children['a/' + secret] = Node('FILE', 0o600, UIDS['BROWSER'])
        def raising_stat(fs):
            fs.stat_failure = (fs.node('/var').children['marker'], secret)
        for name, setup in (('open', raising_open), ('crash mode', bad_crash_mode), ('name', bad_name),
                            ('stat', raising_stat)):
            with self.subTest(failure=name):
                fs = Filesystem(); setup(fs)
                error = self.admit_denied(fs, Kernel())
                self.assertIsNone(error.__context__)
                self.assertIsNone(error.__cause__)
                self.assertNotIn(secret, ''.join(traceback.format_exception(error)))
        fs = Filesystem(); proof = self.admit(fs=fs, kernel=Kernel())
        fs.stat_failure = (fs.node('/run/acceptance/crash'), secret)
        error = self.denied(lambda: storage.crash_aggregate(proof.crash_root_fd, proof=proof))
        self.assertIsNone(error.__context__)
        self.assertNotIn(secret, ''.join(traceback.format_exception(error)))

    def test_cleanup_continues_across_roots(self):
        self.need('admit_role_storage', 'remove_role_state')
        # Task 18 review T18-M2: an entry cleanup must leave (P66: another UID's file) planted in the first scope
        # after admission leaves that scope incomplete; every later scope is still cleaned and the result stays
        # incomplete.
        fs = Filesystem(); proof = self.admit(fs=fs, kernel=Kernel())
        loose = fs.node('/run/acceptance/browser').children['loose'] = Node('FILE', 0o600, UIDS['CONTROLLER'])
        result = storage.remove_role_state(proof)
        self.assertEqual(dataclasses.asdict(result), {
            'guest_private_state_removed': False, 'host_residue_erased': False, 'code': 'CLEANUP_INCOMPLETE'})
        self.assertNotIn(loose.inode, self.removed_inodes(fs))
        for path in ('/tmp', '/var', '/dev/shm', '/run/acceptance/crash'):
            self.assertEqual(fs.node(path).children, {}, path)

    # --- P66: post-run cleanup removes what the role created, without admission strictness --------------------------
    @staticmethod
    def plant_profile(fs, uid):
        """Chromium-like profile content the role created after launch: Singleton* symlinks pointing outside every
        scope (to a file, to a directory, and dangling), a Unix socket and a FIFO (kind OTHER), a 0500 directory
        holding a 0000 file and 0644 files, directories nested a few levels deep, and a socket directory in /tmp.
        Returns the role-owned directory outside the scopes that the links point into."""
        elsewhere = fs.place('/run/acceptance/elsewhere', Node('DIRECTORY', 0o700, uid, children={
            'lock-target': Node('FILE', 0o600, uid, size=12),
            'socket-dir': Node('DIRECTORY', 0o700, uid, children={'SingletonSocket': Node('OTHER', 0o755, uid)})}))
        fs.node('/run/acceptance/browser').children.update({
            'SingletonLock': link('/run/acceptance/elsewhere/lock-target', uid),
            'SingletonSocket': link('/run/acceptance/elsewhere/socket-dir', uid),
            'SingletonCookie': link('/run/acceptance/elsewhere/missing', uid),
            'socket': Node('OTHER', 0o755, uid), 'fifo': Node('OTHER', 0o644, uid),
            'Default': Node('DIRECTORY', 0o500, uid, children={
                'Preferences': Node('FILE', 0o644, uid, size=300), 'Lock': Node('FILE', 0o000, uid),
                'Cache': Node('DIRECTORY', 0o700, uid, children={
                    'Cache_Data': Node('DIRECTORY', 0o755, uid, children={
                        'index': Node('FILE', 0o600, uid, size=24), 'data_0': Node('FILE', 0o644, uid, size=8192),
                        'Code Cache': Node('DIRECTORY', 0o700, uid, children={
                            'js': Node('FILE', 0o600, uid, size=5)})})})})})
        fs.node('/tmp').children['.org.chromium.Chromium.Ab12Cd'] = Node(
            'DIRECTORY', 0o700, uid, children={'SingletonSocket': Node('OTHER', 0o755, uid)})
        return elsewhere

    @staticmethod
    def snapshot(nodes):
        return {node.inode: (node.kind, node.mode, node.uid, node.size, tuple(sorted(node.children)), node.target)
                for node in nodes}

    def test_cleanup_removes_chromium_profile_content_without_following_links(self):
        self.need('verify_role_scopes', 'remove_role_state')
        uid = UIDS['BROWSER']
        for when in ('planted after a pre-exec admission', 'present at the cleanup verification'):
            with self.subTest(content=when):
                fs = Filesystem('BROWSER', shared=True)
                if when.startswith('planted'):
                    proof = self.admit(fs=fs, kernel=Kernel()); elsewhere = self.plant_profile(fs, uid)
                else:
                    elsewhere = self.plant_profile(fs, uid)
                    proof = storage.verify_role_scopes('BROWSER', self.policy(), fs, Kernel())
                scope_nodes = {node.inode for path in scopes('BROWSER') for node in fs.everything(fs.node(path))}
                outside = [node for node in fs.everything() if node.inode not in scope_nodes]
                before = self.snapshot(outside)
                default = fs.node('/run/acceptance/browser').children['Default']
                opened = list(fs.file_opens)
                result = storage.remove_role_state(proof)
                self.assertEqual(dataclasses.asdict(result), {
                    'guest_private_state_removed': True, 'host_residue_erased': False, 'code': 'COMPLETE'})
                for path in scopes('BROWSER'):
                    self.assertEqual(fs.node(path).children, {}, path)
                # Nothing outside the scopes changed: the link targets (a file, a directory and its socket) included.
                self.assertEqual(self.snapshot(outside), before)
                self.assertEqual(sorted(elsewhere.children), ['lock-target', 'socket-dir'])
                self.assertEqual(sorted(elsewhere.children['socket-dir'].children), ['SingletonSocket'])
                self.assertEqual([a for a in fs.attempts if a[1] not in scope_nodes], [])
                # Only the role's own 0500 directory was made u+rwx, through its descriptor; no content was opened.
                self.assertEqual(fs.chmods, [(default.inode, 0o700)])
                self.assertEqual(fs.file_opens, opened)

    def test_cleanup_leaves_foreign_owned_device_crossing_and_too_deep_entries(self):
        self.need('admit_role_storage', 'remove_role_state')
        uid = UIDS['BROWSER']
        fs = Filesystem(); proof = self.admit(fs=fs, kernel=Kernel())
        var = fs.node('/var')
        foreign_file = var.children['root-owned'] = Node('FILE', 0o644, 0, size=7)
        foreign_dir = var.children['foreign-dir'] = Node('DIRECTORY', 0o500, 0, children={'x': Node('FILE', 0o600, 0)})
        crossed = fs.node('/tmp').children['mnt'] = Node('DIRECTORY', 0o500, uid, device=23, children={
            'inside': Node('FILE', 0o600, uid, device=23)})
        chain = parent = fs.node('/dev/shm')
        for _ in range(storage.MAX_DEPTH + 1):
            parent.children['d'] = Node('DIRECTORY', 0o700, uid, device=SHM_DEV)
            parent = parent.children['d']
        deepest = parent
        left = [foreign_file, foreign_dir, foreign_dir.children['x'], crossed, crossed.children['inside']]
        before = self.snapshot(left)
        result = storage.remove_role_state(proof)
        self.assertEqual(dataclasses.asdict(result), {
            'guest_private_state_removed': False, 'host_residue_erased': False, 'code': 'CLEANUP_INCOMPLETE'})
        # Left exactly as found: never removed, never chmod'ed, never even attempted.
        self.assertEqual(self.snapshot(left), before)
        self.assertEqual([a for a in fs.attempts if a[1] in {node.inode for node in left}], [])
        self.assertEqual(fs.chmods, [])
        self.assertIn('root-owned', var.children); self.assertIn('foreign-dir', var.children)
        self.assertIn('mnt', fs.node('/tmp').children)
        # The directory past MAX_DEPTH stays, so its ancestors stay too; nothing below the bound was skipped.
        self.assertIs(fs.everything(chain)[-1], deepest)
        self.assertEqual(len(fs.everything(chain)), storage.MAX_DEPTH + 2)
        # Everything else in those scopes, and every other scope, is removed.
        for path in ('/var', '/tmp', '/dev/shm'):
            self.assertNotIn('marker', fs.node(path).children, path)
        for path in ('/run/acceptance/browser', '/run/acceptance/crash'):
            self.assertEqual(fs.node(path).children, {}, path)

    def test_cleanup_verification_checks_roots_as_admitted_and_admission_stays_strict(self):
        self.need('verify_role_scopes', 'admit_role_storage', 'remove_role_state')
        uid = UIDS['BROWSER']
        fs = Filesystem(); self.plant_profile(fs, uid)
        self.admit_denied(fs, Kernel())          # pre-exec admission is exactly as strict as before
        fs = Filesystem(); self.plant_profile(fs, uid)
        proof = storage.verify_role_scopes('BROWSER', self.policy(), fs, Kernel())
        self.assertEqual(proof.digest, storage.scope_digest('BROWSER', uid, tuple(
            (path, fs.node(path).device, fs.node(path).inode) for path in scopes('BROWSER'))))
        def device(fs, kernel):
            kernel.mount('/var', device=23)
        def shm_on_run(fs, kernel):
            kernel.mount('/dev/shm', device=RUN_DEV)
            for node in fs.everything(fs.node('/dev/shm')): node.device = RUN_DEV
        for name, change, port in (
                ('root mode 0755', lambda fs, k: setattr(fs.node('/tmp'), 'mode', 0o755), None),
                ('root owned by another role', lambda fs, k: setattr(fs.node('/var'), 'uid', UIDS['CONTROLLER']), None),
                ('root gid', lambda fs, k: setattr(fs.node('/var'), 'gid', UIDS['VERIFIER']), None),
                ('root not on its mount device', device, None),
                ('/dev/shm on the run device', shm_on_run, None),
                ('privileged port', None, Kernel(uid=0)),
                ('another role port', None, Kernel(uid=UIDS['PROXY']))):
            with self.subTest(verify=name):
                fs, kernel = Filesystem(), port or Kernel()
                self.plant_profile(fs, uid)
                if change: change(fs, kernel)
                self.denied(lambda: storage.verify_role_scopes('BROWSER', self.policy(), fs, kernel))
        # A root changed after verification leaves that scope untouched and incomplete; the others are cleaned.
        fs = Filesystem(); proof = storage.verify_role_scopes('BROWSER', self.policy(), fs, Kernel())
        fs.node('/var').mode = 0o755
        self.assertEqual(storage.remove_role_state(proof).code, 'CLEANUP_INCOMPLETE')
        self.assertIn('marker', fs.node('/var').children)
        self.assertEqual(fs.node('/tmp').children, {})

    def test_cleanup_crash_aggregate_is_metadata_only_without_admission_strictness(self):
        self.need('verify_role_scopes', 'crash_aggregate')
        uid = UIDS['BROWSER']
        fs = Filesystem(); crash = fs.node('/run/acceptance/crash')
        pending = Node('DIRECTORY', 0o500, uid, size=40, allocated=4096, device=CRASH_DEV, purpose='CRASH', children={
            'a.dmp': Node('FILE', 0o600, uid, size=10, allocated=4096, device=CRASH_DEV, purpose='CRASH')})
        crash.children.update({
            'report.dmp': Node('FILE', 0o644, uid, size=100, allocated=4096, device=CRASH_DEV, purpose='CRASH'),
            'pending': pending,
            'latest': link('/run/acceptance/browser/marker', uid, device=CRASH_DEV, purpose='CRASH'),
            'foreign': Node('FILE', 0o600, 0, size=5, allocated=4096, device=CRASH_DEV, purpose='CRASH')})
        self.admit_denied(fs, Kernel())          # the pre-exec admission still refuses this content
        opened = list(fs.file_opens)
        proof = storage.verify_role_scopes('BROWSER', self.policy(), fs, Kernel())
        aggregate = storage.crash_aggregate(proof.crash_root_fd, proof=proof)
        # marker, report.dmp, a.dmp and the link (its own 30 bytes); pending; never the foreign file.
        self.assertEqual(dataclasses.asdict(aggregate), {
            'policy_digest': 'a' * 64, 'file_count': 4, 'directory_count': 1, 'logical_bytes': 4 + 100 + 10 + 30 + 40,
            'allocated_bytes': 4096 * 4, 'crash_contents_read': False})
        self.assertEqual(fs.file_opens, opened)  # verification and the aggregate open no file at all
        self.assertEqual(fs.chmods, [(pending.inode, 0o700)])
        self.assertEqual(fs.node('/run/acceptance/browser').children['marker'].size, 4)

    # --- retained Task 18 contract, per role ----------------------------------------------------------------------
    def test_readonly_base_all_writable_tmpfs_no_swap(self):
        proof = self.admit()
        self.assertEqual(proof.policy_digest, 'a' * 64)
        self.assertEqual(self.kernel.calls, ['uid', 'observe'])
        self.assertEqual(tuple(m.path for m in proof.mounts), scopes('BROWSER'))
        for field, bad in [('base_read_only', False), ('writable_disks', 1),
                           ('active_swaps', ('/swap',)), ('zram_swaps', ('zram0',)),
                           ('hibernation', True), ('save_restore', True),
                           ('persistent_crash', True)]:
            with self.subTest(field=field):
                fs, kernel = Filesystem(), Kernel(); kernel.values[field] = bad
                self.admit_denied(fs, kernel)

    def test_0700_dirs_0600_files_correct_uid(self):
        self.admit()
        for change in [('root-mode', 0o755), ('file-mode', 0o640),
                       ('root-owner', 0), ('file-owner', 0)]:
            fs, kernel = Filesystem(), Kernel()
            root = fs.node('/run/acceptance/browser')
            if change[0] == 'root-mode': root.mode = change[1]
            if change[0] == 'file-mode': root.children['marker'].mode = change[1]
            if change[0] == 'root-owner': root.uid = root.gid = change[1]
            if change[0] == 'file-owner':
                root.children['marker'].uid = root.children['marker'].gid = change[1]
            with self.subTest(change=change[0]):
                self.admit_denied(fs, kernel)

    def test_unreadable_empty0600_wrong_owner_fail(self):
        for mutation in ('unreadable', 'empty-unreadable', 'wrong-owner'):
            fs, kernel = Filesystem(), Kernel()
            node = fs.node('/run/acceptance/browser').children['marker']
            if mutation == 'empty-unreadable': node.size = node.allocated = 0
            if mutation in ('unreadable', 'empty-unreadable'): node.readable = False
            else: node.uid = node.gid = UIDS['CONTROLLER']
            with self.subTest(mutation=mutation):
                self.admit_denied(fs, kernel)

    def test_symlink_hardlink_path_swap_fail(self):
        for mutation in ('symlink', 'hardlink', 'swap'):
            fs, kernel = Filesystem(), Kernel()
            node = fs.node('/tmp').children['marker']
            if mutation == 'symlink': node.kind = 'SYMLINK'
            if mutation == 'hardlink': node.nlink = 2
            if mutation == 'swap': fs.swap_node = node
            with self.subTest(mutation=mutation):
                self.admit_denied(fs, kernel)

    def test_proof_is_immutable_and_cleanup_scope_cannot_be_forged(self):
        proof = self.admit()
        self.assertFalse(hasattr(proof, '_filesystem'))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            proof.policy_digest = 'b' * 64
        for field, value in (('policy_digest', 'b' * 64), ('role', 'CONTROLLER'), ('uid', 10001),
                             ('scopes', scopes('CONTROLLER')), ('digest', bytes(32))):
            with self.subTest(forged=field):
                forged = dataclasses.replace(proof, **{field: value})
                self.assertEqual(dataclasses.asdict(storage.remove_role_state(forged)), {
                    'guest_private_state_removed': False,
                    'host_residue_erased': False, 'code': 'CLEANUP_INCOMPLETE'})
        self.assertEqual(self.fs.removed, [])
        self.assertTrue(storage.remove_role_state(proof).guest_private_state_removed)

    def test_run_mounts_share_one_bounded_device_and_shm_crash_are_separate(self):
        for path, device in [('/tmp', 17), ('/var', 17), ('/dev/shm', RUN_DEV),
                             ('/run/acceptance/crash', RUN_DEV), ('/run/acceptance/crash', SHM_DEV)]:
            fs, kernel = Filesystem(), Kernel()
            kernel.mount(path, device=device)
            for node in fs.everything(fs.node(path)): node.device = device
            with self.subTest(path=path, device=device):
                self.admit_denied(fs, kernel)

    def test_nested_device_drift_and_directory_bytes_are_bounded(self):
        fs, kernel = Filesystem(), Kernel()
        fs.node('/tmp').children['marker'].device = 23
        self.admit_denied(fs, kernel)

        fs, kernel = Filesystem(), Kernel()
        crash = fs.node('/run/acceptance/crash')
        crash.children['nested'] = Node('DIRECTORY', 0o700, UIDS['BROWSER'], size=17, allocated=4096,
                                        device=CRASH_DEV, purpose='CRASH')
        proof = self.admit(fs=fs, kernel=kernel)
        aggregate = storage.crash_aggregate(proof.crash_root_fd, proof=proof)
        self.assertEqual((aggregate.file_count, aggregate.directory_count,
                          aggregate.logical_bytes, aggregate.allocated_bytes), (1, 1, 21, 8192))

        fs, kernel = Filesystem(), Kernel()
        fs.node('/run/acceptance/crash').children['nested'] = Node(
            'DIRECTORY', 0o700, UIDS['BROWSER'], size=0, allocated=CRASH_BYTES + 1,
            device=CRASH_DEV, purpose='CRASH')
        self.admit_denied(fs, kernel)

    def test_partial_admission_closes_current_descriptors_and_binds_exact_name(self):
        fs, kernel = Filesystem(), Kernel()
        fs.node('/var').mode = 0o755
        self.admit_denied(fs, kernel)
        self.assertEqual(fs.fds, {})

        for shape in ('SHORT', 'BAD_SECOND'):
            fs, kernel = Filesystem(), Kernel(); fs.open_shape = shape
            with self.subTest(shape=shape):
                self.admit_denied(fs, kernel)
                self.assertEqual(fs.fds, {})

        fs, kernel = Filesystem(), Kernel(); fs.root_name_override = 'other'
        self.admit_denied(fs, kernel)
        self.assertEqual(fs.fds, {})

    def test_crash_open_content_raises_if_called(self):
        proof = self.admit()
        aggregate = storage.crash_aggregate(proof.crash_root_fd, proof=proof)
        self.assertEqual(dataclasses.asdict(aggregate), {
            'policy_digest': 'a' * 64, 'file_count': 1,
            'directory_count': 0, 'logical_bytes': 4,
            'allocated_bytes': 4096, 'crash_contents_read': False})
        crash_inode = self.fs.node('/run/acceptance/crash').children['marker'].inode
        self.assertNotIn(crash_inode, self.fs.file_opens)

    def test_1MiB_crash_256MiB_run_bounds(self):
        for path, value in [('/run/acceptance/crash', CRASH_BYTES + 1),
                            ('/run/acceptance/browser', RUN_BYTES + 1)]:
            fs, kernel = Filesystem(), Kernel()
            node = fs.node(path).children['marker']; node.size = node.allocated = value
            with self.subTest(path=path):
                self.admit_denied(fs, kernel)
        # The three run scopes share one 256 MiB tmpfs: each under the bound alone, over it together.
        fs, kernel = Filesystem(), Kernel()
        for path in ('/run/acceptance/browser', '/tmp', '/var'):
            node = fs.node(path).children['marker']; node.size = node.allocated = RUN_BYTES // 3 + 1
        self.admit_denied(fs, kernel)
        for field, value in [('run_tmpfs_bytes', RUN_BYTES + 1),
                             ('crash_tmpfs_bytes', CRASH_BYTES + 1),
                             ('shm_bytes', SHM_BYTES + 1)]:
            with self.subTest(field=field):
                self.admit_denied(Filesystem(), Kernel(), policy=self.policy(**{field: value}))

    def test_host_share_or_disk_backed_path_fail(self):
        for mutation in ('host-share', 'disk', 'readonly-mutable', 'missing'):
            fs, kernel = Filesystem(), Kernel()
            if mutation == 'host-share': kernel.values['host_shares'] = ('virtiofs',)
            if mutation == 'disk': kernel.mount('/tmp', filesystem='ext4')
            if mutation == 'readonly-mutable': kernel.mount('/tmp', writable=False)
            if mutation == 'missing':
                kernel.values['mounts'] = tuple(r for r in kernel.values['mounts'] if r[0] != '/tmp')
            with self.subTest(mutation=mutation):
                self.admit_denied(fs, kernel)

    def test_host_residue_not_claimed_erased(self):
        proof = self.admit()
        result = storage.remove_role_state(proof)
        self.assertEqual(set(dataclasses.asdict(result)), {
            'guest_private_state_removed', 'host_residue_erased', 'code'})
        self.assertIs(result.host_residue_erased, False)
        self.assertNotIn('physical', repr(result).lower())
        self.assertNotIn('host_erased', repr(result).lower())

    def test_descriptor_close_failure_cannot_report_complete(self):
        proof = self.admit()
        self.fs.close_failures.add(proof.crash_root_fd)
        result = storage.remove_role_state(proof)
        self.assertFalse(result.guest_private_state_removed)
        self.assertFalse(result.host_residue_erased)
        self.assertEqual(result.code, 'CLEANUP_INCOMPLETE')

    def test_complete_cleanup_removes_every_scope_child_and_keeps_scope_roots(self):
        self.need('admit_role_storage', 'remove_role_state')
        proof = self.admit()
        result = storage.remove_role_state(proof)
        self.assertEqual(dataclasses.asdict(result), {
            'guest_private_state_removed': True, 'host_residue_erased': False, 'code': 'COMPLETE'})
        for path in scopes('BROWSER'):
            self.assertEqual(self.fs.node(path).children, {}, path)
        self.assertEqual(self.fs.fds, {})

    def test_release_closes_every_descriptor_and_retires_the_proof(self):
        self.need('admit_role_storage', 'release_role_storage', 'remove_role_state')
        # The pre-exec helper keeps only the digest: every descriptor admission opened is closed before exec.
        proof = self.admit()
        self.assertIs(storage.release_role_storage(proof), True)
        self.assertEqual(self.fs.fds, {})
        self.assertEqual(self.fs.removed, [])
        self.assertEqual(storage.remove_role_state(proof).code, 'CLEANUP_INCOMPLETE')
        self.assertIs(storage.release_role_storage(proof), False)
        fs = Filesystem(); proof = self.admit(fs=fs, kernel=Kernel())
        fs.close_failures.add(proof.crash_root_fd)
        self.assertIs(storage.release_role_storage(proof), False)

    def test_scope_digest_is_fixed_32_bytes_bound_to_role_uid_and_identities(self):
        self.need('scope_digest')
        # P17: the ready frame's fixed 32 bytes. Vector: SHA-256 over the domain and the canonical record.
        import hashlib, json
        identities = tuple((path, device_of(path), 1000 + index) for index, path in enumerate(scopes('PROXY')))
        record = json.dumps({'role': 'PROXY', 'scopes': [list(row) for row in identities], 'uid': 10004},
                            sort_keys=True, separators=(',', ':')).encode('ascii')
        expected = hashlib.sha256(b'acceptance:role-storage-scopes:v1\0' + record).digest()
        self.assertEqual(storage.scope_digest('PROXY', 10004, identities), expected)
        self.assertEqual(len(expected), 32)
        for name, args in (('wrong uid', ('PROXY', 10003, identities)),
                           ('unknown role', ('ROOT', 10004, identities)),
                           ('reordered', ('PROXY', 10004, identities[1:] + identities[:1])),
                           ('another role scope', ('BROWSER', 10002, identities)),
                           ('short', ('PROXY', 10004, identities[:4])),
                           ('list', ('PROXY', 10004, list(identities))),
                           ('boolean device', ('PROXY', 10004, ((identities[0][0], True, 1),) + identities[1:])),
                           ('zero inode', ('PROXY', 10004, ((identities[0][0], 7, 0),) + identities[1:]))):
            with self.subTest(digest=name):
                self.denied(lambda args=args: storage.scope_digest(*args))


# --- Stage 2 Task 5: the native storage port (contract S6; C10-65, C10-67) ----------------------------------------
# confinement loads its own storage instance and seals that instance's native port gate with its own LinuxBindings
# seal; the standalone `storage` instance above has no gate, so it can never build a native port.
_conf_spec = importlib.util.spec_from_file_location('task5_storage_confinement', ROOT / 'guest/confinement.py')
confinement = importlib.util.module_from_spec(_conf_spec)
sys.modules[_conf_spec.name] = confinement
_conf_spec.loader.exec_module(confinement)
COVERAGE = ROOT / 'appliance/abi-coverage-v2.json'
_COVERAGE = None


def cov(name):
    """The coverage v2 value of NAME; a missing id fails as an assertion when a case runs."""
    global _COVERAGE
    if _COVERAGE is None:
        _COVERAGE = {r['id']: r['value'] for r in json.loads(COVERAGE.read_bytes())['records']}
    if name not in _COVERAGE:
        raise AssertionError(name + ': symbol absent from coverage v2')
    return _COVERAGE[name]


def makedev(major, minor):
    """The view's own st_dev encoding (Linux new_encode_dev for small numbers); a test literal."""
    return (major << 8) | minor


# The view's devices as mountinfo prints them (major, minor): the run tmpfs, the crash tmpfs, the role's /dev/shm,
# the read-only base disk, devtmpfs and the role's proc. Test literals.
RUN_TMPFS, CRASH_TMPFS, SHM_TMPFS, BASE_DISK, DEVTMPFS, PROC = (0, 24), (0, 25), (0, 26), (254, 0), (0, 5), (0, 27)
PAGE = 4096
DEFAULT_SHM_INODES = 251658  # a kernel-default tmpfs inode count (no nr_inodes): /dev/shm is exempt (C7)
SWAPS_HEADER = 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'  # linux-6.8/mm/swapfile.c:2636
AT_REMOVEDIR = 'AT_REMOVEDIR'  # how the view records unlinkat's AT_REMOVEDIR (os.rmdir(name, dir_fd=fd))
TYPE_BITS = {'DIRECTORY': statmod.S_IFDIR, 'FILE': statmod.S_IFREG, 'SYMLINK': statmod.S_IFLNK,
             'OTHER': statmod.S_IFIFO}


class LinuxNode:
    next_inode = 7000

    def __init__(self, kind, mode, uid, device, *, size=0, blocks=0, nlink=1, children=None):
        self.kind, self.mode, self.uid, self.gid, self.device = kind, mode, uid, uid, makedev(*device)
        self.size, self.blocks, self.nlink = size, blocks, nlink
        self.children = dict(children or {})
        self.inode = LinuxNode.next_inode
        LinuxNode.next_inode += 1


class LinuxView:
    """One role's view after the Task 8b pivot, as Linux shows it to the native storage port, running as the role.

    Owner bits apply to nodes the role owns and other bits to the rest: a lookup needs x on the directory, a read-only
    open r on the node, getdents64 a descriptor opened for reading, an unlink or rmdir w and x on the directory.
    O_PATH needs no access to the node (linux-6.8/fs/open.c:1266-1270) and gives a descriptor that cannot be read or
    listed (EBADF, fs/file.c:1157-1160 and fs/readdir.c:405). fchmodat2 resolves an empty path only with
    AT_EMPTY_PATH (fs/namei.c:196-199) and changes only an owned node. Every call is recorded in CALLS in its
    syscall's shape; RETURNED pairs each open with the descriptor it returned. A FIFO opened without O_NONBLOCK, a
    path argument to fchmodat2, a path-following stat or any other syscall number fails the test.
    """
    def __init__(self, role='BROWSER'):
        self.role, self.uid = role, UIDS[role]
        self.calls, self.returned, self.fds, self.next_fd = [], [], {}, 20
        own = lambda device, **kw: LinuxNode('DIRECTORY', 0o700, self.uid, device, **kw)
        system = lambda **kw: LinuxNode('DIRECTORY', 0o755, 0, RUN_TMPFS, **kw)
        self.tree = system(children={
            'run': system(children={'acceptance': system(children={
                role.lower(): own(RUN_TMPFS), 'crash': own(CRASH_TMPFS)})}),
            'tmp': own(RUN_TMPFS), 'var': own(RUN_TMPFS),
            'dev': system(children={'shm': own(SHM_TMPFS)})})
        name = role.lower()
        mount = lambda ident, parent, device, root, point, fstype, opts, sup: (
            '%d %d %d:%d %s %s %s - %s %s %s' % ((ident, parent) + device + (root, point, opts, fstype, fstype, sup)))
        self.mounts = [mount(1, 0, RUN_TMPFS, '/' + name + '/.root', '/', 'tmpfs', 'rw,relatime', 'rw,size=262144k')]
        # Task 22 (S2-R95): the view's one bind list; the image's /lib is a link to usr/lib, which the bind follows.
        self.mounts += [mount(2 + i, 1, BASE_DISK, '/usr/lib' if d == 'lib' else '/' + d, '/' + d, 'ext4', 'ro,relatime',
                              'ro') for i, d in enumerate(confinement.VIEW_BIND_SOURCES)]
        self.mounts += [
            mount(7, 1, RUN_TMPFS, '/' + name + '/.state/tmp', '/tmp', 'tmpfs', 'rw,relatime', 'rw,size=262144k'),
            mount(8, 1, RUN_TMPFS, '/' + name + '/.state/var', '/var', 'tmpfs', 'rw,relatime', 'rw,size=262144k'),
            mount(9, 1, RUN_TMPFS, '/' + name + '/.state/run/acceptance/' + name, '/run/acceptance/' + name, 'tmpfs',
                  'rw,relatime', 'rw,size=262144k'),
            mount(10, 1, SHM_TMPFS, '/', '/dev/shm', 'tmpfs', 'rw,nosuid,nodev,noexec,relatime',
                  'rw,size=65536k,mode=700'),
            mount(11, 1, CRASH_TMPFS, '/' + name, '/run/acceptance/crash', 'tmpfs', 'rw,relatime', 'rw,size=1024k'),
            mount(12, 1, DEVTMPFS, '/null', '/dev/null', 'devtmpfs', 'rw,relatime', 'rw,size=4096k'),
            mount(13, 1, PROC, '/', '/proc', 'proc', 'rw,nosuid,nodev,noexec,relatime', 'rw')]
        run = (RUN_BYTES // PAGE, PAGE, 4096)
        self.statfs = {'/run/acceptance/' + name: run, '/tmp': run, '/var': run,
                       '/dev/shm': (SHM_BYTES // PAGE, PAGE, DEFAULT_SHM_INODES),
                       '/run/acceptance/crash': (CRASH_BYTES // PAGE, PAGE, 4096)}
        self.files = {'/proc/swaps': SWAPS_HEADER,
                      '/proc/self/status': 'Name:\tpython3\nUid:\t%d\t%d\t%d\t%d\n' % ((self.uid,) * 4)}
        self.os = types.SimpleNamespace(
            open=self._open, fstat=self._fstat, stat=self._stat, listdir=self._listdir, unlink=self._unlink,
            rmdir=self._rmdir, read=self._read, close=self._close, statvfs=self._statvfs, makedev=makedev)

    # --- the view ---------------------------------------------------------------------------------------------
    def node(self, path):
        node = self.tree
        for part in path.strip('/').split('/'):
            if part: node = node.children[part]
        return node

    def place(self, path, node):
        parent, name = path.rsplit('/', 1)
        self.node(parent or '/').children[name] = node
        return node

    def opened(self, name):
        """The descriptor the one open of NAME returned."""
        found = [fd for call, fd in self.returned if call[2 if call[0] == 'openat' else 1] == name]
        assert len(found) == 1, (name, found)
        return found[0]

    def _need(self, node, bits):
        granted = (node.mode >> 6) & 7 if node.uid == self.uid else node.mode & 7
        if granted & bits != bits: raise PermissionError(errno.EACCES, 'view: permission denied')

    def _entry(self, fd):
        if fd not in self.fds: raise OSError(errno.EBADF, 'view: bad descriptor')
        return self.fds[fd]

    def _child(self, directory, name):
        self._need(directory, 1)
        if name not in directory.children: raise FileNotFoundError(errno.ENOENT, 'view: no entry')
        return directory.children[name]

    def _result(self, node):
        return types.SimpleNamespace(st_mode=TYPE_BITS[node.kind] | node.mode, st_uid=node.uid, st_gid=node.gid,
                                     st_dev=node.device, st_ino=node.inode, st_nlink=node.nlink,
                                     st_size=node.size, st_blocks=node.blocks)

    # --- LinuxBindings.os -------------------------------------------------------------------------------------
    def _open(self, path, flags, mode=0o777, *, dir_fd=None):
        call = ('openat', dir_fd, path, flags) if dir_fd is not None else ('open', path, flags)
        self.calls.append(call)
        O_PATH, O_DIRECTORY, O_NOFOLLOW = cov('O_PATH'), cov('O_DIRECTORY'), cov('O_NOFOLLOW')
        if dir_fd is None:
            assert path == '/', path  # the port opens only '/' by path
            node = self.tree
        else:
            directory = self._entry(dir_fd)['node']
            if path == '.':
                self._need(directory, 1)
                node = directory
            else:
                node = self._child(directory, path)
        if node.kind == 'SYMLINK' and flags & O_NOFOLLOW:
            raise OSError(errno.ENOTDIR if flags & O_PATH else errno.ELOOP, 'view: symlink not followed')
        if flags & O_DIRECTORY and node.kind != 'DIRECTORY':
            raise NotADirectoryError(errno.ENOTDIR, 'view: not a directory')
        if flags & O_PATH:
            entry = dict(node=node, path=True, readable=False)
        else:
            assert flags & cov('O_ACCMODE') == cov('O_RDONLY'), flags
            if node.kind == 'OTHER' and not flags & cov('O_NONBLOCK'):
                raise AssertionError('a FIFO opened without O_NONBLOCK blocks')
            self._need(node, 4)
            entry = dict(node=node, path=False, readable=True)
        fd, self.next_fd = self.next_fd, self.next_fd + 1
        self.fds[fd] = entry
        self.returned.append((call, fd))
        return fd

    def _fstat(self, fd):
        return self._result(self._entry(fd)['node'])

    def _stat(self, name, *, dir_fd, follow_symlinks=True):
        self.calls.append(('fstatat', dir_fd, name, follow_symlinks))
        if follow_symlinks: raise AssertionError('a path-following stat')
        return self._result(self._child(self._entry(dir_fd)['node'], name))

    def _listdir(self, fd):
        self.calls.append(('getdents64', fd))
        entry = self._entry(fd)
        if not entry['readable']: raise OSError(errno.EBADF, 'view: O_PATH descriptor')
        # A raw directory listing names '.' and '..' too; the port must drop both (C10-67).
        return ['.', '..'] + list(entry['node'].children)

    def _unlink(self, name, *, dir_fd):
        self.calls.append(('unlinkat', dir_fd, name, 0))
        directory = self._entry(dir_fd)['node']
        self._need(directory, 3)
        if self._child(directory, name).kind == 'DIRECTORY': raise IsADirectoryError(errno.EISDIR, 'view: EISDIR')
        del directory.children[name]

    def _rmdir(self, name, *, dir_fd):
        self.calls.append(('unlinkat', dir_fd, name, AT_REMOVEDIR))
        directory = self._entry(dir_fd)['node']
        self._need(directory, 3)
        node = self._child(directory, name)
        if node.kind != 'DIRECTORY': raise NotADirectoryError(errno.ENOTDIR, 'view: ENOTDIR')
        if node.children: raise OSError(errno.ENOTEMPTY, 'view: ENOTEMPTY')
        del directory.children[name]

    def _read(self, fd, count):
        self.calls.append(('read', fd, count))
        if not self._entry(fd)['readable']: raise OSError(errno.EBADF, 'view: not open for reading')
        return b''

    def _close(self, fd):
        self.calls.append(('close', fd))
        self._entry(fd)
        del self.fds[fd]

    def _statvfs(self, path):
        self.calls.append(('statfs', path))
        blocks, frsize, files = self.statfs[path]
        return types.SimpleNamespace(f_blocks=blocks, f_frsize=frsize, f_files=files)

    # --- LinuxBindings.syscall and read_file ------------------------------------------------------------------
    def syscall(self, nr, *args):
        if nr != cov('__NR_fchmodat2'): raise AssertionError(('unexpected syscall', nr))
        fd, path, mode, flags = args
        self.calls.append(('fchmodat2', fd, path.decode('ascii') if type(path) is bytes else path, mode, flags))
        # AT_SYMLINK_NOFOLLOW is 0x100 (include/uapi/linux/fcntl.h:99), a test literal.
        allowed = cov('AT_EMPTY_PATH') | 256
        if flags & ~allowed: raise OSError(errno.EINVAL, 'view: EINVAL')
        if path != b'': raise AssertionError('fchmodat2 with a path')
        if not flags & cov('AT_EMPTY_PATH'): raise FileNotFoundError(errno.ENOENT, 'view: empty path')
        node = self._entry(fd)['node']
        if node.uid != self.uid: raise PermissionError(errno.EPERM, 'view: not the owner')
        node.mode = mode & 0o7777
        return 0

    def read_file(self, path, limit=65536):
        self.calls.append(('read_file', path))
        if path == '/proc/self/mountinfo': return ('\n'.join(self.mounts) + '\n').encode('ascii')
        if path not in self.files: raise FileNotFoundError(errno.ENOENT, 'view: no file')
        return self.files[path].encode('ascii')


def sealed(view, *, runtime=True, seal=None, kind=None, module=None):
    """LinuxBindings over VIEW, forged with a confinement module's private seals (test-only; MODULE defaults to this
    file's confinement instance), or an unsealed variant."""
    c = module or confinement
    identity = c.GuestRuntimeIdentity(c.ProgramPin(c.PYTHON, 'a' * 64),
                                      c.ProgramPin('/usr/lib/aarch64-linux-gnu/libc.so.6', 'b' * 64), 'c' * 64)
    cls = kind or c.LinuxBindings
    bindings = cls.__new__(cls)
    if runtime:
        bindings._runtime = c._ValidatedRuntime(identity, c._NATIVE_SEAL if seal is None else seal)
    bindings.os, bindings.syscall, bindings.read_file = view.os, view.syscall, view.read_file
    return bindings


def native_child(view, bindings=None, module=None):
    """The role's NativeChildPort over VIEW's sealed bindings; its storage side needs only the launch role and UID."""
    c = module or confinement
    launch = types.SimpleNamespace(role=view.role, uid=view.uid)
    return c.NativeChildPort(bindings or sealed(view, module=c), launch, {})


class GatedHarness:
    """The trusted native harness tests/guest/storage_test.py expects, over LinuxView doubles of each role's view, and
    over the given confinement module (the gated test's topology._CONFINEMENT): fixture() returns that instance's
    NATIVE_POLICY, its NativeStoragePort and the role's NativeChildPort. Only the fixtures the wiring test drives
    exist. Nothing here is native evidence."""
    def __init__(self, module):
        self.module, self.storage, self.views = module, module.storage, {}

    def fixture(self, role, name):
        view = self.views[role] = LinuxView(role)
        if name == 'cleanup_unreadable_directory':
            view.place('/run/acceptance/' + role.lower() + '/.state', LinuxNode(
                'DIRECTORY', 0o000, view.uid, RUN_TMPFS, children={
                    'Lock': LinuxNode('FILE', 0o600, view.uid, RUN_TMPFS, size=3, blocks=8)}))
        elif name != 'readonly_base_all_writable_tmpfs_no_swap':
            raise AssertionError(('fixture not offered offline', name))
        child = native_child(view, module=self.module)
        policy, filesystem = child.storage_ports()
        return policy, filesystem, child

    def assert_no_content_open(self, role):
        pass

    def assert_owned_only(self, role):
        pass


class NativeStoragePortTests(unittest.TestCase):
    def need_native(self):
        self.assertTrue(hasattr(confinement.storage, 'NativeStoragePort'), 'Stage 2 Task 5 native storage port absent')

    def port(self, view):
        self.need_native()
        return confinement.storage.NativeStoragePort(sealed(view))

    def flags(self, *names):
        value = 0
        for name in names:
            value |= cov(name)
        return value

    def cleanup(self, view):
        """The storage cleanup child's storage steps (_storage_cleanup_child) over the native child port."""
        child = native_child(view)
        policy, filesystem = child.storage_ports()
        proof = confinement.storage.verify_role_scopes(view.role, policy, filesystem, child)
        aggregate = confinement.storage.crash_aggregate(proof.crash_root_fd, proof=proof)
        return aggregate, confinement.storage.remove_role_state(proof)

    # --- the brief's three cases ------------------------------------------------------------------------------
    def test_native_cleanup_of_unreadable_dir_uses_o_path_and_fchmodat2(self):
        self.need_native()
        O_PATH, O_DIRECTORY, O_NOFOLLOW, O_CLOEXEC = (cov(n) for n in ('O_PATH', 'O_DIRECTORY', 'O_NOFOLLOW',
                                                                       'O_CLOEXEC'))
        AT_EMPTY_PATH = cov('AT_EMPTY_PATH')
        view = LinuxView('BROWSER')
        # A role-owned directory its owner cannot read (or list), holding a file: Chromium-style 0000 state.
        view.place('/run/acceptance/browser/.state', LinuxNode('DIRECTORY', 0o000, view.uid, RUN_TMPFS, children={
            'Lock': LinuxNode('FILE', 0o600, view.uid, RUN_TMPFS, size=3, blocks=8)}))
        rec = view
        aggregate, result = self.cleanup(view)
        self.assertIn(('openat', ANY, '.state', O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), rec.calls)
        fd = rec.opened('.state')
        self.assertIn(('fchmodat2', fd, '', 0o700, AT_EMPTY_PATH), rec.calls)
        self.assertEqual(result, confinement.storage.CleanupResult(True, False, 'COMPLETE'))
        self.assertEqual(view.node('/run/acceptance/browser').children, {})
        self.assertEqual(aggregate.crash_contents_read, False)
        # Listed only after the change, through a fresh read-only descriptor of the same directory; every descriptor
        # the port opened is closed; no other chmod path exists.
        listing = [fd2 for call, fd2 in rec.returned if call[0] == 'openat' and call[1] == fd and call[2] == '.']
        self.assertEqual(len(listing), 1)
        self.assertLess(rec.calls.index(('fchmodat2', fd, '', 0o700, AT_EMPTY_PATH)), rec.calls.index(
            ('openat', fd, '.', O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)))
        self.assertEqual([c[0] for c in rec.calls if c[0] == 'fchmodat2'], ['fchmodat2'])
        self.assertEqual(view.fds, {})

    def test_native_list_names_excludes_dot_and_dotdot(self):
        view = LinuxView('BROWSER')
        view.place('/tmp/a', LinuxNode('FILE', 0o600, view.uid, RUN_TMPFS))
        port = self.port(view)
        parent, fd, name = port.open_root('/tmp')
        self.assertEqual(port.list_names(fd), ('a',))
        # The listing descriptor is the same directory reopened read-only ('.'), and it is closed again.
        listing = [lfd for call, lfd in view.returned if call[:3] == ('openat', fd, '.')]
        self.assertEqual(len(listing), 1)
        self.assertEqual(view.calls[-2:], [('getdents64', listing[0]), ('close', listing[0])])
        self.assertEqual(set(view.fds), {parent, fd})
        # An empty directory lists nothing, never '.' or '..'.
        view.node('/tmp').children.clear()
        self.assertEqual(port.list_names(fd), ())

    def test_native_storage_port_only_from_linux_bindings(self):
        self.need_native()
        ConfinementError, NativeStoragePort = confinement.ConfinementError, confinement.storage.NativeStoragePort
        view = LinuxView('BROWSER')
        offline_bindings = types.SimpleNamespace(os=view.os, syscall=view.syscall, read_file=view.read_file)
        self.assertRaisesRegex(ConfinementError, 'NATIVE_GATE_DENIED', NativeStoragePort, offline_bindings)
        subclass = type('LinuxBindingsDouble', (confinement.LinuxBindings,), {})
        for name, bindings in (('offline namespace', offline_bindings), ('none', None),
                               ('LinuxBindings without a validated runtime', sealed(view, runtime=False)),
                               ('another seal', sealed(view, seal=object())),
                               ('a LinuxBindings subclass', sealed(view, kind=subclass))):
            with self.subTest(bindings=name):
                with self.assertRaisesRegex(ConfinementError, '^NATIVE_GATE_DENIED$'): NativeStoragePort(bindings)
        self.assertEqual(view.calls, [])
        # The sealed bindings build it; it is final, and its gate was sealed once, by confinement, at import.
        self.assertIs(type(NativeStoragePort(sealed(view))), NativeStoragePort)
        with self.assertRaises(TypeError): type('PortDouble', (NativeStoragePort,), {})
        with self.assertRaises(TypeError): confinement.storage._seal_native_gate(lambda b: True, ConfinementError)
        # A storage instance loaded without confinement has no gate: no bindings build a native port there.
        self.assertTrue(hasattr(storage, 'NativeStoragePort'))
        with self.assertRaisesRegex(storage.StorageFailure, '^NATIVE_GATE_DENIED$'):
            storage.NativeStoragePort(sealed(view))
        # Each confinement instance loads its own storage instance fresh from the file beside it (a module planted
        # under that name is never used) and seals it with its own LinuxBindings: another instance's sealed bindings
        # are refused with that instance's own ConfinementError.
        self.assertIsNot(confinement.storage, storage)
        planted = types.ModuleType('task5_second_confinement._storage')
        # Task 17 checkpoint review m8: the plant carries the gate function confinement calls at import (a no-op), so
        # reusing it would let the import finish and fail the assertIsNot below, not the import itself.
        planted._seal_native_gate = lambda *args: None
        sys.modules[planted.__name__] = planted
        spec = importlib.util.spec_from_file_location('task5_second_confinement', ROOT / 'guest/confinement.py')
        second = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = second
        spec.loader.exec_module(second)
        self.assertIsNot(second.storage, planted)
        self.assertIs(sys.modules[planted.__name__], second.storage)
        self.assertEqual(pathlib.Path(second.storage.__file__).resolve(), (ROOT / 'guest/storage.py').resolve())
        self.assertIsNot(second.storage, confinement.storage)
        with self.assertRaisesRegex(second.ConfinementError, '^NATIVE_GATE_DENIED$'):
            second.storage.NativeStoragePort(sealed(view))
        # The child port has no native port over offline bindings (NATIVE_STORAGE_PORT_UNAVAILABLE, unchanged).
        child = native_child(view, offline_bindings)
        for method in ('storage_ports', 'observe'):
            with self.subTest(offline=method):
                with self.assertRaisesRegex(ConfinementError, '^NATIVE_STORAGE_PORT_UNAVAILABLE$'):
                    getattr(child, method)()

    # --- wiring, observation and policy ---------------------------------------------------------------------
    def test_native_child_port_admits_through_the_native_port_and_observer(self):
        self.need_native()
        s = confinement.storage
        view = LinuxView('BROWSER')
        view.place('/dev/shm/marker', LinuxNode('FILE', 0o600, view.uid, SHM_TMPFS, size=4, blocks=8))
        child = native_child(view)
        policy, filesystem = child.storage_ports()
        self.assertIs(policy, s.NATIVE_POLICY)
        self.assertIs(type(filesystem), s.NativeStoragePort)
        state = child.observe()
        mounts = tuple(s.MountObservation(path, 'tmpfs', makedev(*device), True, capacity, files)
                       for path, device, capacity, files in (
                           ('/run/acceptance/browser', RUN_TMPFS, RUN_BYTES, 4096),
                           ('/tmp', RUN_TMPFS, RUN_BYTES, 4096),
                           ('/var', RUN_TMPFS, RUN_BYTES, 4096), ('/dev/shm', SHM_TMPFS, SHM_BYTES, DEFAULT_SHM_INODES),
                           ('/run/acceptance/crash', CRASH_TMPFS, CRASH_BYTES, 4096)))
        self.assertEqual(state, s.KernelStorageState(True, 0, (), (), False, False, False, (), mounts))
        digest = confinement._admitted_digest('BROWSER', policy, filesystem, child)
        identities = tuple((path, view.node(path).device, view.node(path).inode) for path in s.ROLE_SCOPES['BROWSER'])
        self.assertEqual(digest, s.scope_digest('BROWSER', view.uid, identities))
        self.assertEqual(view.fds, {})
        # Every open is O_NOFOLLOW|O_CLOEXEC; a directory is O_DIRECTORY and read-only here (all readable); the one
        # file is read-only and non-blocking, and readable is a zero-byte read on that descriptor.
        opens = [call for call in view.calls if call[0] in ('open', 'openat')]
        self.assertTrue(opens)
        for call in opens:
            self.assertEqual(call[-1] & self.flags('O_NOFOLLOW', 'O_CLOEXEC'), self.flags('O_NOFOLLOW', 'O_CLOEXEC'))
        self.assertEqual(sorted({call[-1] for call in opens}), sorted({
            self.flags('O_RDONLY', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC'),
            self.flags('O_RDONLY', 'O_NOFOLLOW', 'O_NONBLOCK', 'O_CLOEXEC')}))
        marker = view.opened('marker')
        self.assertIn(('read', marker, 0), view.calls)
        self.assertEqual([c for c in view.calls if c[0] == 'fstatat' and c[3] is not False], [])
        # The scope parents are walked from '/', one component at a time, never through a path.
        self.assertEqual([c[:3] for c in opens[:4]], [
            ('open', '/', self.flags('O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC')), ('openat', ANY, 'run'),
            ('openat', ANY, 'acceptance'), ('openat', ANY, 'browser')])

    def test_native_observer_reports_view_facts_and_admission_refuses_each_breach(self):
        self.need_native()
        s = confinement.storage

        def admit(view):
            child = native_child(view)
            policy, filesystem = child.storage_ports()
            return confinement._admitted_digest(view.role, policy, filesystem, child)

        def swap(view): view.files['/proc/swaps'] += '/dev/vdb\t\t\t\tpartition\t1048572\t\t0\t\t-2\n'
        def no_swaps(view): del view.files['/proc/swaps']
        def rw_base(view): view.mounts[1] = view.mounts[1].replace('ext4 ext4 ro', 'ext4 ext4 rw')
        def share(view): view.mounts.append('14 1 0:30 / /opt/share rw,relatime - virtiofs share rw')
        def pstore(view): view.mounts.append('15 1 0:31 / /sys/fs/pstore rw,relatime - pstore pstore rw')
        def default_run_inodes(view):  # the run tmpfs mounted without nr_inodes (mm/shmem.c:4312, :140-146)
            for path in ('/run/acceptance/browser', '/tmp', '/var'):
                view.statfs[path] = (RUN_BYTES // PAGE, PAGE, 251658)
        # Task 22 (S2-R95): rows found by mount point, not by position (the view's base list changed length).
        def at(view, point): return next(i for i, row in enumerate(view.mounts) if row.split()[4] == point)
        def read_only_tmp(view):
            view.mounts[at(view, '/tmp')] = view.mounts[at(view, '/tmp')].replace('/tmp rw,relatime', '/tmp ro,relatime')
        def missing_var(view): del view.mounts[at(view, '/var')]
        def stacked_tmp(view): view.mounts.append('16 7 0:26 / /tmp rw,relatime - tmpfs tmpfs rw,size=65536k')
        def bad_major(view): view.mounts[at(view, '/tmp')] = view.mounts[at(view, '/tmp')].replace(' 0:24 ', ' 00:24 ')
        def short_row(view): view.mounts[at(view, '/tmp')] = '7 1 0:24 /x /tmp rw,relatime'
        cases = (('an active swap', swap, dict(active_swaps=('/dev/vdb',), hibernation=True)),
                 ('no /proc/swaps', no_swaps, None),
                 ('a writable base disk', rw_base, dict(base_read_only=False, writable_disks=1)),
                 ('a host share', share, dict(base_read_only=False, writable_disks=1, host_shares=('/opt/share',))),
                 ('a persistent crash store', pstore, dict(base_read_only=False, writable_disks=1,
                                                          persistent_crash=True, host_shares=('/sys/fs/pstore',))),
                 ('run tmpfs default inodes', default_run_inodes, {}),
                 ('read-only /tmp', read_only_tmp, {}),
                 ('/var not mounted', missing_var, None),
                 ('/tmp stacked on another device', stacked_tmp, {}),
                 ('a non-canonical device number', bad_major, None),
                 ('a short mountinfo row', short_row, None))
        clean = native_child(LinuxView('BROWSER')).observe()
        for name, mutate, changes in cases:
            with self.subTest(breach=name):
                view = LinuxView('BROWSER')
                mutate(view)
                if changes is None:
                    with self.assertRaisesRegex(s.StorageFailure, '^STORAGE_INVALID$'): native_child(view).observe()
                elif changes:
                    self.assertEqual(native_child(view).observe(), dataclasses.replace(clean, **changes))
                with self.assertRaisesRegex(confinement.ConfinementError, '^STORAGE_INVALID$'): admit(view)
                self.assertEqual(view.fds, {})
        # The zram subset of the active swaps.
        view = LinuxView('BROWSER')
        view.files['/proc/swaps'] += '/dev/zram0\t\t\t\tpartition\t1048572\t\t0\t\t100\n'
        self.assertEqual(native_child(view).observe().zram_swaps, ('/dev/zram0',))

    def test_native_port_methods_follow_the_descriptor_contract(self):
        self.need_native()
        s = confinement.storage
        view = LinuxView('BROWSER')
        port = self.port(view)
        READ_DIRECTORY = self.flags('O_RDONLY', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC')
        PATH_DIRECTORY = self.flags('O_PATH', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC')
        parent, root, name = port.open_root('/run/acceptance/browser')
        self.assertEqual(name, 'browser')
        inode = view.node('/run/acceptance/browser').inode
        self.assertEqual(port.stat(root), s.NodeMetadata('DIRECTORY', 0o700, view.uid, view.uid, makedev(*RUN_TMPFS),
                                                         inode, 1, 0, 0))
        # Readable directories (owner r) are opened read-only; unreadable ones O_PATH (C10-67).
        for mode, flags in ((0o700, READ_DIRECTORY), (0o500, READ_DIRECTORY), (0o400, READ_DIRECTORY),
                            (0o300, PATH_DIRECTORY), (0o100, PATH_DIRECTORY), (0o000, PATH_DIRECTORY)):
            with self.subTest(directory_mode=oct(mode)):
                label = 'd%o' % mode
                view.place('/run/acceptance/browser/' + label, LinuxNode('DIRECTORY', mode, view.uid, RUN_TMPFS))
                fd = port.open_directory(root, label, port.stat_child(root, label))
                self.assertEqual(view.returned[-1], (('openat', root, label, flags), fd))
                port.close(fd)
        # chmod is one fchmodat2 on the descriptor, empty path, AT_EMPTY_PATH; a bad mode makes no call.
        fd = port.open_directory(root, 'd0', port.stat_child(root, 'd0'))
        port.chmod(fd, 0o700)
        self.assertEqual(view.calls[-1], ('fchmodat2', fd, '', 0o700, cov('AT_EMPTY_PATH')))
        self.assertEqual(view.node('/run/acceptance/browser/d0').mode, 0o700)
        before = len(view.calls)
        for bad in (-1, 0o10000, True, '700', None):
            with self.subTest(mode=bad), self.assertRaises(s.StorageFailure): port.chmod(fd, bad)
        self.assertEqual(len(view.calls), before)
        # O_PATH gives no read or listing: listing reopens the directory itself.
        self.assertIs(port.readable(fd), False)
        self.assertEqual(port.list_names(fd), ())
        port.close(fd)
        # A symlink is never followed; an identity change closes the descriptor and fails.
        view.place('/run/acceptance/browser/link', LinuxNode('SYMLINK', 0o777, view.uid, RUN_TMPFS))
        open_count = len(view.fds)
        with self.assertRaises(OSError): port.open_directory(root, 'link', port.stat_child(root, 'd0'))
        expected = port.stat_child(root, 'd700')
        with self.assertRaises(s.StorageFailure):
            port.open_directory(root, 'd700', dataclasses.replace(expected, inode=expected.inode + 1))
        with self.assertRaises(s.StorageFailure):
            port.open_directory(root, 'd700', dataclasses.replace(expected, kind='FILE'))
        self.assertEqual(len(view.fds), open_count)
        # A file is read-only, non-blocking, never followed; readable is a zero-byte read.
        view.place('/run/acceptance/browser/f', LinuxNode('FILE', 0o600, view.uid, RUN_TMPFS, size=9, blocks=8))
        meta = port.stat_child(root, 'f')
        self.assertEqual((meta.kind, meta.logical_bytes, meta.allocated_bytes), ('FILE', 9, 4096))
        fd = port.open_file(root, 'f', meta)
        self.assertEqual(view.returned[-1], (('openat', root, 'f', self.flags(
            'O_RDONLY', 'O_NOFOLLOW', 'O_NONBLOCK', 'O_CLOEXEC')), fd))
        self.assertIs(port.readable(fd), True)
        self.assertEqual(view.calls[-1], ('read', fd, 0))
        port.close(fd)
        with self.assertRaises(s.StorageFailure): port.open_file(root, 'f', dataclasses.replace(meta, inode=1))
        # unlink and rmdir are unlinkat on the directory descriptor, without and with AT_REMOVEDIR.
        port.unlink(root, 'f', port.stat_child(root, 'f'))
        self.assertEqual(view.calls[-1], ('unlinkat', root, 'f', 0))
        port.remove_directory(root, 'd700', port.stat_child(root, 'd700'))
        self.assertEqual(view.calls[-1], ('unlinkat', root, 'd700', AT_REMOVEDIR))
        with self.assertRaises(s.StorageFailure): port.unlink(root, 'd500', port.stat_child(root, 'd500'))
        with self.assertRaises(s.StorageFailure): port.remove_directory(root, 'link', port.stat_child(root, 'link'))
        # Names and paths are checked before any call: never '.', '..', empty, a slash or a relative root.
        before = len(view.calls)
        for bad in ('.', '..', '', 'a/b', 'a\x00'):
            with self.subTest(name=bad), self.assertRaises(s.StorageFailure): port.stat_child(root, bad)
        for bad in ('tmp', '/', '/tmp/', '/run//acceptance', '/run/../tmp', None):
            with self.subTest(path=bad), self.assertRaises(s.StorageFailure): port.open_root(bad)
        self.assertEqual(len(view.calls), before)
        # A symlinked parent component is never followed, and nothing stays open.
        view.node('/run').children['acceptance'], saved = (
            LinuxNode('SYMLINK', 0o777, 0, RUN_TMPFS), view.node('/run/acceptance'))
        port.close(root); port.close(parent)
        with self.assertRaises(OSError): port.open_root('/run/acceptance/browser')
        self.assertEqual(view.fds, {})

    def test_gated_native_qualification_uses_the_confinement_sealed_storage_instance(self):
        """S2-R23 (review I1): the gated tests/guest/storage_test.py loads no storage module of its own. It refuses a
        port naming any storage instance but its topology confinement's, and calls only that instance, so the sealed
        NativeStoragePort, NATIVE_POLICY and the observed state admit, and the C10-67 case runs end to end. A
        regression to a standalone load fails here: that instance's _policy refuses the sealed instance's policy."""
        self.need_native()
        path = ROOT / 'tests/guest/storage_test.py'
        spec = importlib.util.spec_from_file_location('task5_gated_storage_wiring', path)
        gated = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = gated
        spec.loader.exec_module(gated)
        sealed_module, Tests = gated.topology._CONFINEMENT, gated.StorageGuestTests
        self.assertFalse(hasattr(gated, 'storage'))
        self.assertEqual([n.value for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.Constant)
                          and isinstance(n.value, str) and n.value.endswith('storage.py')], [])
        for name, other in (('standalone instance', storage), ('another confinement instance', confinement.storage),
                            ('no storage', None)):
            with self.subTest(refused=name):
                harness = GatedHarness(sealed_module)
                harness.storage = other
                with self.assertRaisesRegex(gated.RuntimeGateUnavailable, '^NATIVE_STORAGE_PORT_UNAVAILABLE$'):
                    Tests.configure_native(harness)
                self.assertIsNone(Tests.storage_port)
        harness = GatedHarness(sealed_module)
        Tests.configure_native(harness)
        try:
            case = Tests('test_browser_storage')
            case.setUp()
            self.assertIs(case.storage, sealed_module.storage)
            proof, filesystem = case.admit_case('BROWSER', 'readonly_base_all_writable_tmpfs_no_swap')
            self.assertIs(type(proof), sealed_module.storage.RoleStorageProof)
            self.assertIs(type(filesystem), sealed_module.storage.NativeStoragePort)
            self.assertIs(sealed_module.storage.release_role_storage(proof), True)
            proof = case.unreadable_directory_case('BROWSER')
            view = harness.views['BROWSER']
            # The case's own open of the 0000 directory is O_PATH, and its chmod is fchmodat2 on that descriptor.
            call, fd = next((call, fd) for call, fd in view.returned if call[0] == 'openat' and call[2] == '.state')
            self.assertEqual(call[3], self.flags('O_PATH', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC'))
            self.assertIn(('fchmodat2', fd, '', 0o700, cov('AT_EMPTY_PATH')), view.calls)
            self.assertEqual(view.node('/run/acceptance/browser/.state').mode, 0)
            result = sealed_module.storage.remove_role_state(proof)
            self.assertEqual(result, sealed_module.storage.CleanupResult(True, False, 'COMPLETE'))
            self.assertEqual(view.node('/run/acceptance/browser').children, {})
            self.assertEqual(view.fds, {})
        finally:
            Tests.storage_port = None

    def test_native_policy_is_the_fixed_c7_policy(self):
        self.need_native()
        s = confinement.storage
        policy = s.NATIVE_POLICY
        fields = dict(base_read_only=True, writable_disks=0, run_state='TMPFS', guest_swap=False, zram_swap=False,
                      hibernation=False, save_restore=False, persistent_crash=False, host_shares=False,
                      run_tmpfs_bytes=RUN_BYTES, crash_tmpfs_bytes=CRASH_BYTES, shm_bytes=SHM_BYTES,
                      tmpfs_inodes=4096)
        record = json.dumps(fields, sort_keys=True, separators=(',', ':')).encode('ascii')
        digest = hashlib.sha256(b'acceptance:role-storage-policy:v1\0' + record).hexdigest()
        self.assertEqual(policy, s.StoragePolicy(digest, **fields))
        self.assertIs(s._policy(policy), policy)


if __name__ == '__main__': unittest.main()
