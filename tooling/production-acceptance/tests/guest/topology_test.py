"""Separately gated native guest topology tests. NOT part of offline discovery.

Only the trusted bootstrap embedding, under the separate Stage 2 VM/kernel execution approval, may call
``TopologyGuestTests.configure_native`` with the sealed NativeKernelPort that confinement.select_native_kernel
returned and the composition's TopologyAuthority, and, for the Plan Task 10 cases, a reviewed case runner.
``select_native_topology_port`` accepts only that kernel, so by default every test here is an error,
RuntimeGateUnavailable('NATIVE_TOPOLOGY_PORT_UNAVAILABLE'): never a pass, never a skip. There is no fake factory,
environment bool or platform auto-selection. The recorder cases in tests/unit/topology_test.py
(NativeTopologyPortTests) and the inert driver checks there (InertGuestDriverTests) are never evidence for this gate.
"""
import importlib.util
import pathlib
import platform
import sys
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('task10_guest_topology', ROOT / 'guest/topology.py')
topology = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = topology
spec.loader.exec_module(topology)


class TopologyGuestTests(unittest.TestCase):
    """Stage 2 Task 6 port and device-source cases, and the Plan Task 10 cases, run only
    through an actual native topology port."""
    kernel = authority = cases = None

    @classmethod
    def configure_native(cls, kernel, authority, cases=None):
        """Trusted embedding only, once."""
        if cls.kernel is not None:
            raise topology.RuntimeGateUnavailable('NATIVE_TOPOLOGY_PORT_ALREADY_CONFIGURED')
        if (type(kernel) is not topology._CONFINEMENT.NativeKernelPort
                or type(authority) is not topology.TopologyAuthority):
            raise topology.RuntimeGateUnavailable('NATIVE_TOPOLOGY_PORT_UNAVAILABLE')
        cls.kernel, cls.authority, cls.cases = kernel, authority, cases

    def setUp(self):
        # Raises RuntimeGateUnavailable('NATIVE_TOPOLOGY_PORT_UNAVAILABLE') unless configured.
        self.port = topology.select_native_topology_port(sys.platform, platform.machine(), kernel=self.kernel)

    def run_case(self, name):
        if not callable(getattr(self.cases, 'run_case', None)):
            raise topology.RuntimeGateUnavailable('NATIVE_TOPOLOGY_CASES_UNAVAILABLE')
        self.cases.run_case(name)

    # --- Stage 2 Task 6: the fixed paths and the guest device set ---------------------------------
    def test_fixed_paths_open_nofollow_within_the_read_limit(self):
        for path in topology.NATIVE_OBSERVATION_PATHS:
            with self.subTest(path=path):
                owner, chunks = self.port.open_owned(path), []
                while True:
                    chunk = owner.read(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                self.assertLessEqual(len(b''.join(chunks)), topology.NATIVE_OBSERVATION_LIMIT)

    def test_unlisted_path_denied_before_any_open(self):
        with self.assertRaisesRegex(topology.TopologyError, '^OBSERVATION_DENIED$'):
            self.port.open_owned('/proc/self/environ')

    def test_guest_device_set_is_exactly_the_host_devices(self):
        """M20 measures the list; this asserts the Phase 1 pin on the real guest."""
        self.assertEqual(self.port.devices.observe(self.authority), topology.HOST_DEVICES)

    # --- Plan Task 10 cases (reviewed case runner) -------------------------------------------------
    def test_kernel_default_topology_admits(self):
        self.run_case('kernel_default_topology_admits')

    def test_unexpected_NIC_default_v4_v6_route_DNS_listener_fail_before_prompt(self):
        self.run_case('unexpected_NIC_default_v4_v6_route_DNS_listener_fail_before_prompt')

    def test_missing_proxy_fail(self):
        self.run_case('missing_proxy_fail')

    def test_extra_abstract_UNIX_agent_fail(self):
        self.run_case('extra_abstract_UNIX_agent_fail')

    def test_incorrect_uid_seccomp_fd_fail(self):
        self.run_case('incorrect_uid_seccomp_fd_fail')

    def test_role_probe_failed_or_skipped_fail(self):
        self.run_case('role_probe_failed_or_skipped_fail')

    def test_host_listener_not_guest_loopback(self):
        self.run_case('host_listener_not_guest_loopback')

    def test_topology_drift_latches_failure(self):
        self.run_case('topology_drift_latches_failure')


if __name__ == '__main__':
    unittest.main()
