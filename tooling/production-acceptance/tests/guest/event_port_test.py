"""Separately gated native event port tests (Stage 2 Task 3). NOT part of offline discovery.

Only the trusted bootstrap embedding, under the separate Stage 2 VM execution approval, may call
``EventPortGuestTests.configure_native`` with the NativeEventFactory that topology.select_native_bootstrap_event_source
returned for the v2 composition record and the original role set once it is ROLES_WAITING. Task 17 checkpoint review
m6 (ruling S2-R74; the S2-R23 and S2-R38 m4 instance-identity class): every case then runs on the composition's own
topology module instance, the one the factory's class belongs to, never the instance this file loads; that instance
must be loaded from guest/topology.py. Default discovery fails with RuntimeGateUnavailable('NATIVE_EVENT_PORT_UNAVAILABLE')
in every test: there is no fake factory, environment bool, platform auto-selection, skip or host fallback. The recorder
cases in tests/unit/event_port_test.py are never evidence for this gate.
"""
import importlib.util
import pathlib
import sys
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('task3_guest_event_topology', ROOT / 'guest/topology.py')
topology = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = topology
spec.loader.exec_module(topology)


class EventPortGuestTests(unittest.TestCase):
    """The native port over the real kernel: open, read back, request, mark and close."""
    native = None
    # The topology module instance the cases run on: this file's own until configured, then the factory's.
    topology = topology

    @classmethod
    def configure_native(cls, factory, roles):
        """Trusted embedding only, once: binds the one-use factory to the waiting original role set. FACTORY's own
        topology instance (its class's module) is the one every case uses; it must be loaded from guest/topology.py."""
        if cls.native is not None:
            raise topology.RuntimeGateUnavailable('NATIVE_EVENT_PORT_ALREADY_CONFIGURED')
        module = sys.modules.get(getattr(type(factory), '__module__', None))
        if (module is None or pathlib.Path(getattr(module, '__file__', '')).resolve() != ROOT / 'guest/topology.py'
                or type(factory) is not module.NativeEventFactory):
            raise topology.RuntimeGateUnavailable('NATIVE_EVENT_PORT_UNAVAILABLE')
        cls.native, cls.topology = factory.bind(roles), module

    def setUp(self):
        if self.native is None:
            raise topology.RuntimeGateUnavailable('NATIVE_EVENT_PORT_UNAVAILABLE')
        self.port = self.native.native

    def test_bound_port_carries_the_owner_members(self):
        self.assertIs(type(self.native), self.topology._NativeEventNative)
        self.assertTrue(self.topology._event_native_members(self.port))

    def test_audit_socket_reads_back_the_doubled_receive_buffer(self):
        # open_audit itself refuses any SO_RCVBUF read-back other than 4194304 (F3).
        owner = self.port.open_audit()
        try:
            self.assertGreaterEqual(owner.fileno(), 5)
        finally:
            self.port.close_owned(owner, 1000)

    def test_route_uevent_and_inotify_sources_open_and_close(self):
        owners = (self.port.open_route(self.topology._ROUTE_GROUPS), self.port.open_uevent(),
                  self.port.open_inotify())
        for owner in owners:
            self.port.close_owned(owner, 1000)
            self.assertEqual(owner.fileno(), -1)

    def test_delivery_barrier_stays_unavailable_natively(self):
        with self.assertRaisesRegex(self.topology.TopologyError, '^NATIVE_EVENT_BARRIER_UNAVAILABLE$'):
            self.port.delivery_barrier((), None, None)


if __name__ == '__main__':
    unittest.main()
