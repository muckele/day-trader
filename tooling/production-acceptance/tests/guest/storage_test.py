"""Separately gated Task 14 native guest storage qualification, one case per role (C7, E5, R8).

The final approved guest harness must inject a real per-role ``GuestStoragePort``: for each role, a filesystem and
kernel port observed inside that role's own view and running as that role's UID. Stage 2 Task 5: the filesystem is
the confinement-sealed ``NativeStoragePort`` and the kernel port the role's ``NativeChildPort`` (C10-65). The port
also names that confinement's storage module as ``port.storage``, which must be ``topology._CONFINEMENT.storage``:
every storage call and every StorageFailure here is that instance's (S2-R20, S2-R23), never a module loaded here.
Default discovery fails unavailable: there is no host fallback, fake success, skip, platform auto-selection, VM
launch, or filesystem mutation on import.

The fixture 'cleanup_unreadable_directory' (C10-67) is the cleanup case whose run scope root also holds a role-owned
0000 directory UNREADABLE_DIRECTORY with exactly the regular files UNREADABLE_ENTRIES.
"""
import importlib.util
import pathlib
import sys
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('task5_guest_storage_topology', ROOT / 'guest/topology.py')
topology = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = topology
spec.loader.exec_module(topology)
UNREADABLE_DIRECTORY = '.state'
UNREADABLE_ENTRIES = ('Lock',)


class RuntimeGateUnavailable(RuntimeError): pass


class StorageGuestTests(unittest.TestCase):
    """Actual mount/swap/UID/capacity cases, per role, supplied by the trusted bootstrap."""
    storage_port = None

    @classmethod
    def configure_native(cls, port):
        if cls.storage_port is not None:
            raise RuntimeGateUnavailable('NATIVE_STORAGE_ALREADY_CONFIGURED')
        required = ('fixture', 'assert_no_content_open', 'assert_owned_only')
        if (any(not callable(getattr(port, name, None)) for name in required)
                or getattr(port, 'storage', None) is not topology._CONFINEMENT.storage):
            raise RuntimeGateUnavailable('NATIVE_STORAGE_PORT_UNAVAILABLE')
        cls.storage_port = port

    def setUp(self):
        if self.storage_port is None:
            raise RuntimeGateUnavailable('NATIVE_STORAGE_PORT_UNAVAILABLE')

    @property
    def storage(self):
        """The harness confinement's own storage module, which configure_native checked (S2-R20, S2-R23)."""
        return self.storage_port.storage

    def admit_case(self, role, name):
        policy, filesystem, kernel = self.storage_port.fixture(role, name)
        return self.storage.admit_role_storage(role, policy, filesystem, kernel), filesystem

    def cleanup_case(self, role, name):
        """The storage cleanup child's admission (P66): the scope roots as admitted, never the content's strictness."""
        policy, filesystem, kernel = self.storage_port.fixture(role, name)
        return self.storage.verify_role_scopes(role, policy, filesystem, kernel), filesystem

    def unreadable_directory_case(self, role):
        """C10-67 through the native port itself, before removal: the 0000 directory opens O_PATH (no read access
        through it), changes through that descriptor (fchmodat2 with AT_EMPTY_PATH), lists exactly its entries (never
        '.' or '..') and is set back to 0000. Returns the cleanup child's proof, for removal."""
        proof, filesystem = self.cleanup_case(role, 'cleanup_unreadable_directory')
        parent, root, _ = filesystem.open_root(self.storage.ROLE_SCOPES[role][0])
        try:
            expected = filesystem.stat_child(root, UNREADABLE_DIRECTORY)
            self.assertEqual((expected.kind, expected.mode), ('DIRECTORY', 0))
            fd = filesystem.open_directory(root, UNREADABLE_DIRECTORY, expected)
            try:
                self.assertIs(filesystem.readable(fd), False)
                filesystem.chmod(fd, 0o700)
                self.assertEqual(filesystem.list_names(fd), UNREADABLE_ENTRIES)
                filesystem.chmod(fd, expected.mode)
            finally:
                filesystem.close(fd)
        finally:
            filesystem.close(root)
            filesystem.close(parent)
        return proof

    def role_case(self, role):
        storage = self.storage
        proof, _ = self.admit_case(role, 'readonly_base_all_writable_tmpfs_no_swap')
        self.assertEqual((proof.role, proof.uid, proof.scopes), (role, storage.UIDS[role], storage.ROLE_SCOPES[role]))
        self.assertEqual(proof.scopes, tuple(item.path for item in proof.mounts))
        for name in ('unreadable_empty0600', 'wrong_owner', 'wrong_gid', 'symlink', 'hardlink', 'path_swap',
                     'privileged_port', 'another_role_uid', 'shm_on_run_device', 'shm_not_64MiB', 'host_share',
                     'disk_backed', 'run_over_256MiB', 'crash_over_1MiB', 'depth_over_64'):
            with self.subTest(role=role, case=name), self.assertRaises(storage.StorageFailure):
                self.admit_case(role, name)
        proof, _ = self.admit_case(role, 'crash_metadata_only_and_capacity_bounds')
        aggregate = storage.crash_aggregate(proof.crash_root_fd, proof=proof)
        self.assertFalse(aggregate.crash_contents_read)
        self.assertLessEqual(aggregate.logical_bytes, 1024 * 1024)
        self.assertLessEqual(aggregate.allocated_bytes, 1024 * 1024)
        self.storage_port.assert_no_content_open(role)
        proof, _ = self.admit_case(role, 'cleanup_owned_synthetic_scope')
        result = storage.remove_role_state(proof)
        self.assertTrue(result.guest_private_state_removed)
        self.assertFalse(result.host_residue_erased)
        self.storage_port.assert_owned_only(role)
        # Stage 2 Task 5 (C10-67): the role-owned 0000 directory, holding content, is checked through the native port
        # (unreadable_directory_case), then removed by the cleanup walk.
        result = storage.remove_role_state(self.unreadable_directory_case(role))
        self.assertTrue(result.guest_private_state_removed)
        self.storage_port.assert_owned_only(role)

    def test_controller_storage(self): self.role_case('CONTROLLER')

    def test_browser_storage(self): self.role_case('BROWSER')

    def test_verifier_storage(self): self.role_case('VERIFIER')

    def test_proxy_storage(self): self.role_case('PROXY')


if __name__ == '__main__': unittest.main()
