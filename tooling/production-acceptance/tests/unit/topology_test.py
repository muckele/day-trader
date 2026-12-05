"""Task 10 topology composition tests. All effects are inert injected fakes."""
import dataclasses
import importlib.util
import inspect
import json
import os
import pathlib
import re
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
import hashlib
import hmac
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


topology = load('task10_topology', 'guest/topology.py')
confinement = topology._CONFINEMENT
proxy = topology._PROXY

RUN = '1' * 32
MANIFEST = 'a' * 64
CONFIG = 'b' * 64
CAPABILITY = bytes([7]) * 32
# C2: the host-issued challenge exported to the Swift consumer (nonce bytes 00..0f).
TEST_HOST_CHALLENGE = '000102030405060708090a0b0c0d0e0f'


def admission_key(capability=CAPABILITY):
    """C3 topology-admission key; tests sign handoffs only with this key."""
    return confinement.derive_channel_key(capability, 'topology-admission')
DEVICES = ('LINUX_BOOT', 'VIRTIO_BLOCK_READ_ONLY', 'VIRTIO_ENTROPY',
           'VIRTIO_SERIAL_PRIVATE_PIPE', 'VIRTIO_VSOCK_CID2_PORT4050')
PROBES = (
    'BROWSER_FD_DONOR', 'BROWSER_HELPER_IPV4', 'BROWSER_HELPER_IPV6',
    'BROWSER_IO_URING', 'BROWSER_IPV4_TCP', 'BROWSER_IPV6_TCP',
    'BROWSER_UDP', 'BROWSER_VSOCK', 'CONTROLLER_DNS_TCP',
    'CONTROLLER_DNS_UDP', 'PROXY_VSOCK_CONTROL', 'VERIFIER_IPV4_TCP',
)

# --- Kernel-format /proc text -------------------------------------------------
# Built from the Linux 6.8 printers in the retained archive (SHA-256 c969dea4...
# e965f3), never b''. Field order, widths and hex case follow each cited
# printer; the guest parsers split on whitespace. Values are test literals,
# never topology.py constants, so a wrong product constant cannot pass.
DEV_HEADER = (  # net/core/net-procfs.c:108-112
    b'Inter-|   Receive                                                |  Transmit\n'
    b' face |bytes    packets errs drop fifo frame compressed multicast|'
    b'bytes    packets errs drop fifo colls carrier compressed\n')


def dev_row(name):
    """net/core/net-procfs.c:82-98 dev_seq_printf_stats, every counter zero."""
    return ('%6s: %7d %7d %4d %4d %4d %5d %10d %9d %8d %7d %4d %4d %4d %5d %7d %10d\n'
            % ((name,) + (0,) * 16)).encode('ascii')


# net/ipv4/fib_trie.c:2977-2979: header padded "%-127s\n". With lo only the
# main table is empty: 127.0.0.0/8 lives in the local table, never listed here.
ROUTE4_HEADER = ('%-127s\n' % 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\t'
                 'Metric\tMask\t\tMTU\tWindow\tIRTT').encode('ascii')


def route4_row(device, destination, gateway, flags, metric, mask):
    """net/ipv4/fib_trie.c:3004-3013 fib_route_seq_show (values as printed)."""
    text = '%s\t%08X\t%08X\t%04X\t%d\t%u\t%d\t%08X\t%d\t%u\t%u' % (
        device, destination, gateway, flags, 0, 0, metric, mask, 0, 0, 0)
    return ('%-127s\n' % text).encode('ascii')


def ipv6_route_row(destination, plen, gateway, metric, refcnt, flags, device):
    """net/ipv6/ip6_fib.c:2492-2509 ipv6_route_native_seq_show.

    %pi6 prints the 16 network-order bytes as 32 lowercase hex digits
    (lib/vsprintf.c:1443-1456 with lib/hexdump.c:14). The source column is the
    fixed text of :2497 without CONFIG_IPV6_SUBTREES and ::/0 with it for these
    routes. The use column is the literal 0 of :2508.
    """
    return ('%s %02x %s %02x %s %08x %08x %08x %08x %8s\n' % (
        destination.hex(), plen, '0' * 32, 0, gateway.hex(), metric, refcnt, 0,
        flags, device)).encode('ascii')


ANY6, LOOPBACK6 = bytes(16), bytes(15) + b'\x01'
# fib6 null entry: route.c:285-292 (flags RTF_REJECT|RTF_NONEXTHOP =
# 0x0200|0x00200000, uapi route.h:61 and ipv6_route.h:27; metric ~(u32)0;
# reference count 1), device lo from route.c:6273-6274.
NULL_ENTRY_ROW = ipv6_route_row(ANY6, 0, ANY6, 0xffffffff, 1, 0x00200200, 'lo')
# ::1/128 local route: addrconf.c:3247 -> route.c:4552-4570 (RTF_UP|RTF_NONEXTHOP|
# RTF_LOCAL = 0x1|0x00200000|0x80000000, uapi route.h:51 and ipv6_route.h:27,40;
# metric 0); its reference count is live (2 here).
LOOPBACK_ROW = ipv6_route_row(LOOPBACK6, 128, ANY6, 0, 2, 0x80200001, 'lo')
# One table: the walk prints children before their node (ip6_fib.c:2079-2110).
KERNEL_IPV6_ROUTE = LOOPBACK_ROW + NULL_ENTRY_ROW
# CONFIG_IPV6_MULTIPLE_TABLES: both roots lead to the null entry (ip6_fib.c:
# 2383-2396); main (254) is walked before local (255) (:2547-2566).
KERNEL_IPV6_ROUTE_TWO_TABLES = NULL_ENTRY_ROW + LOOPBACK_ROW + NULL_ENTRY_ROW
# ::/0 via fe80::1 on eth0 (RTF_UP|RTF_GATEWAY; the printer ORs RTF_GATEWAY, :2499-2501).
DEFAULT_ROUTE6_ROW = ipv6_route_row(
    ANY6, 0, bytes.fromhex('fe800000000000000000000000000001'), 1024, 1, 0x0003, 'eth0')
# 0.0.0.0/0 via 192.168.2.1 on eth0 (RTF_UP|RTF_GATEWAY, fib_trie.c:2944-2958).
DEFAULT_ROUTE4_ROW = route4_row('eth0', 0x00000000, 0x0102A8C0, 0x0003, 0, 0x00000000)

TCP4_HEADER = (b'  sl  local_address rem_address   st tx_queue rx_queue tr tm->when '
               b'retrnsmt   uid  timeout inode\n')  # net/ipv4/tcp_ipv4.c:2945-2947
TCP6_HEADER = (b'  sl  local_address                         remote_address                        '
               b'st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n')  # tcp_ipv6.c:2269-2274
UDP4_HEADER = (b'   sl  local_address rem_address   st tx_queue rx_queue tr tm->when '
               b'retrnsmt   uid  timeout inode ref pointer drops\n')  # net/ipv4/udp.c:3098-3100
UDP6_HEADER = (b'  sl  local_address                         remote_address                        '
               b'st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n'
               )  # include/net/transp_v6.h:59-64
UNIX_HEADER = b'Num       RefCount Protocol Flags    Type St Inode Path\n'  # net/unix/af_unix.c:3282-3283
STATE_ESTABLISHED, STATE_LISTEN = 1, 10  # include/net/tcp_states.h:13,22


def be32_words(address):
    """%08X of each __be32 word read as a little-endian (aarch64) u32."""
    return ''.join('%08X' % int.from_bytes(address[i:i + 4], 'little')
                   for i in range(0, len(address), 4))


def tcp_row(slot, local, lport, remote, rport, state, uid, inode):
    """get_tcp4_sock tcp_ipv4.c:2896-2897 / get_tcp6_sock tcp_ipv6.c:2211-2213."""
    return ('%4d: %s:%04X %s:%04X %02X %08X:%08X %02X:%08X %08X %5u %8d %d %d %016x %d %d %d %d %d\n' % (
        slot, be32_words(local), lport, be32_words(remote), rport, state, 0, 0, 0, 0, 0,
        uid, 0, inode, 1, 0, 100, 0, 0, 10, 0)).encode('ascii')


LISTENER_ROW = tcp_row(0, bytes((127, 0, 0, 1)), 3128, bytes(4), 0, STATE_LISTEN, 10004, 123)
EXTRA_LISTENER_ROW = tcp_row(1, bytes(4), 8080, bytes(4), 0, STATE_LISTEN, 10002, 124)


def unix_row(inode, path=None, flags=0, kind=1, state=1):
    """net/unix/af_unix.c:3289-3315 unix_seq_show; an abstract name prints '@'."""
    text = '%016x: %08X %08X %08X %04X %02X %5d' % (0, 2, 0, flags, kind, state, inode)
    return (text + (' ' + path if path else '') + '\n').encode('ascii')


def kernel_proc(overrides=None):
    """Kernel-default guest /proc text: lo only, the IPv6 null entry and ::1
    rows, one guest-loopback proxy listener, no DNS and no UNIX socket."""
    content = {
        '/proc/net/dev': DEV_HEADER + dev_row('lo'),
        '/proc/net/route': ROUTE4_HEADER,
        '/proc/net/ipv6_route': KERNEL_IPV6_ROUTE,
        '/etc/resolv.conf': b'# offline guest: no nameserver\n',
        '/proc/net/tcp': TCP4_HEADER + LISTENER_ROW,
        '/proc/net/tcp6': TCP6_HEADER, '/proc/net/udp': UDP4_HEADER,
        '/proc/net/udp6': UDP6_HEADER, '/proc/net/unix': UNIX_HEADER,
    }
    content.update(overrides or {})
    return content


class Kernel:
    def wait_owned(self, owned, deadline): raise AssertionError('not executed')
    def stop_owned(self, owned, deadline): raise AssertionError('not executed')


class Owned:
    def __init__(self, pid, run_id, role):
        self.pid, self.run_id, self.role = pid, run_id, role
        self.identity, self.command, self.result = object(), object(), object()


class Clock:
    def __init__(self, *samples):
        self.samples = list(samples or ((100, 10),))
        self.last = self.samples[-1]
    def sample(self):
        if self.samples: self.last = self.samples.pop(0)
        return self.last


class Recheck:
    def __init__(self): self.calls = 0
    def __call__(self): self.calls += 1


class Adapter:
    def __init__(self, values): self.values, self.calls = list(values), 0
    def capture(self, sequence, authority):
        self.calls += 1
        value = self.values.pop(0) if len(self.values) > 1 else self.values[0]
        if isinstance(value, BaseException): raise value
        return dataclasses.replace(value, sequence=sequence)


class Activation:
    def __init__(self, callback=None): self.calls, self.callback, self.cleaned = [], callback, 0
    def prepare(self, handoff, proof):
        self.pending = (handoff, proof)
        return self
    def activate(self, authorize):
        authorize()
        self.calls.append(self.pending)
        if self.callback: self.callback()
        return self
    def stop_owned(self, deadline):
        self.cleaned += 1
        return {'status':'STOPPED','run_id':RUN}


def launches_and_handoffs():
    kernel = Kernel()
    pins = tuple(confinement.ProgramPin(path, str(index + 1) * 64)
                 for index, path in enumerate(sorted(confinement.PROGRAM_PATHS)))
    bootstrap = confinement.BootstrapConfig(kernel, RUN, pins)
    launches, handoffs = [], []
    for index, role in enumerate(confinement.UIDS):
        launch = confinement.prepare_role(
            role, confinement.RoleConfig(bootstrap, confinement.role_fds(role, RUN)))
        attestation = confinement.RoleAttestation(
            pid=101 + index, run_id=RUN, role=role,
            uids=(launch.uid,) * 3, gids=(launch.uid,) * 3, groups=(),
            capabilities=(0,) * 5, no_new_privs=1, seccomp=2,
            filter_digest=__import__('hashlib').sha256(
                confinement.filter_bytes(launch.filter)).hexdigest(),
            fds=launch.fds, views=launch.views, waiting=True,
            programs=launch.programs, seccomp_filters=1, tty_nr=0)
        owned = Owned(attestation.pid, RUN, role)
        launches.append(launch)
        handoffs.append(confinement.RoleHandoff(launch, attestation, kernel, owned))
    return tuple(launches), tuple(handoffs)


def proxy_policy():
    # P10/R6: the proxy policy carries only the derived vsock-stream key.
    binding = proxy.RunBinding(
        RUN, confinement.derive_channel_key(CAPABILITY, 'vsock-stream'), 190, 1, MANIFEST, CONFIG,
        (('FRONTEND', 'https://frontend.example'),
         ('BACKEND', 'https://backend.example')))
    return proxy.qualify_native_admission(
        binding, {'FRONTEND': 'frontend.example', 'BACKEND': 'backend.example'},
        1024, 1000, 10000, runtime_identity='c' * 64,
        role_policy_identity='d' * 64, handoff_validator=lambda value: value)


def authority(clock=None, recheck=None, **changes):
    launches, _ = launches_and_handoffs()
    values = dict(run_id=RUN, manifest_identity=MANIFEST,
                  config_identity=CONFIG, expires_at=190,
                  capability=CAPABILITY, role_launches=launches,
                  proxy_policy=proxy_policy(), clock=clock or Clock(),
                  appliance_recheck=recheck or Recheck())
    values.update(changes)
    return topology.qualify_topology_authority(**values)


def result(identifier):
    positive = identifier == 'PROXY_VSOCK_CONTROL'
    return topology.ProbeResult(identifier, True,
                                'ALLOWED' if positive else 'DENIED',
                                1 if positive else 0)


def composition_result(identifier):
    """Stage 2 Task 9 (S2-R1, scan X4): a composition (v2) projection row under NETWORKLESS_V1: the attested IP
    identifiers carry NO_NETWORK_DEVICE with a null count, the others COUNTED with their integer count."""
    positive = identifier == 'PROXY_VSOCK_CONTROL'
    attested = identifier in topology._PROBES.ATTESTED_PROJECTION_IDS
    return topology.ProbeResult(identifier, True, 'ALLOWED' if positive else 'DENIED',
                                None if attested else int(positive),
                                'NO_NETWORK_DEVICE' if attested else 'COUNTED')


def snapshot(**changes):
    _, handoffs = launches_and_handoffs()
    values = dict(
        sequence=1, observed_wall=100, observed_monotonic=10,
        run_id=RUN, manifest_identity=MANIFEST, config_identity=CONFIG,
        host_devices=DEVICES, interfaces=('lo',), routes=(), dns_servers=(),
        listeners=(topology.Listener('GUEST', 'TCP', '127.0.0.1', 3128, 10004),),
        abstract_unix=(), role_handoffs=handoffs,
        probes=tuple(result(identifier) for identifier in PROBES),
        proxy_runtime=topology.ProxyRuntime(
            RUN, MANIFEST, CONFIG, 190, '127.0.0.1', 3128, 2, 4050, 10004))
    values.update(changes)
    return topology.TopologySnapshot(**values)


def native_capture_fixture(clock, before_open, fail_probe=False, supervisor=None):
    """Real native/Task8 ownership with inert observation and kernel effects."""
    launches, handoffs = launches_and_handoffs()
    class CollectionKernel:
        def __init__(self): self.spawned, self.stops, self.allowances = [], [], []
        def spawn_waiting(self, launch, child):
            owner = handoffs[len(self.spawned)]._owned
            self.spawned.append(owner)
            return owner
        def inspect(self, pid):
            return next(dict(h.attestation.__dict__) for h in handoffs if h.attestation.pid == pid)
        def wait_owned(self, owner, deadline): raise AssertionError('not used')
        def stop_owned(self, owner, deadline):
            self.stops.append(owner); self.allowances.append(deadline)
            return {'status': 'STOPPED', 'pid': owner.pid, 'run_id': RUN}
    kernel = CollectionKernel()
    collection = topology.Task8Collection(confinement.BootstrapConfig(kernel, RUN, launches[0].programs))
    roles = topology.Task8RoleSource(collection, topology._COMPOSITION_SEAL)
    content = kernel_proc()
    class Observation:
        def open_owned(self, path, flags):
            before_open(path)
            class Owner:
                def __init__(self): self.chunks = [content[path], b'']
                def read(self, limit): return self.chunks.pop(0)
                def close(self): pass
                def cleanup(self): raise AssertionError('already closed')
            return Owner()
    class Devices:
        def observe(self, expected): return DEVICES
    class Probes:
        def execute(self, identifier):
            if fail_probe: raise topology.TopologyError('PROBE_DENIED')
            return result(identifier)
    class Proxy:
        def observe(self, policy): return snapshot().proxy_runtime
    bindings = topology.select_native_topology(Observation(), roles, Devices(), Probes(), Proxy(), 'linux', 'aarch64')
    gate = topology.TopologyGate(authority(clock=clock), bindings,
                                 supervisor=supervisor or supervision())
    return gate, bindings, collection, kernel


class ProcPort:
    """Owned reads of literal kernel-format /proc text; no native read or close."""
    def __init__(self, content=None, hook=None):
        self.content = kernel_proc() if content is None else content
        self.hook, self.opened, self.closed = hook, [], []

    def open_owned(self, path, flags):
        if self.hook: self.hook(path)
        self.opened.append(path)
        value = self.content[path]
        if isinstance(value, BaseException): raise value
        port = self
        class Owner:
            def __init__(self): self.chunks = [value, b'']
            def read(self, limit): return self.chunks.pop(0)
            def close(self): port.closed.append(path)
            def cleanup(self): raise AssertionError('already closed')
        return Owner()


class SnapshotSources:
    """Inert role, device, probe and proxy sources for NativeTopologyBindings.

    Each capture reports one queued snapshot's facts (or raises a queued
    exception). No process, probe or proxy is started.
    """
    def __init__(self, values=None):
        self.values = list(values or (snapshot(),))
        self.current, self.index, self.collects, self.cleaned = None, 0, 0, []
        sources = self
        class Roles:
            def collect(self, authority):
                sources.collects += 1
                value = sources.values.pop(0) if len(sources.values) > 1 else sources.values[0]
                if isinstance(value, BaseException): raise value
                sources.current, sources.index = value, 0
                return value.role_handoffs
            def cleanup_owned(self, handoffs): sources.cleaned.append(handoffs)
        class Devices:
            def observe(self, authority): return sources.current.host_devices
        class Probes:
            def execute(self, identifier):
                value = sources.current.probes[sources.index]
                sources.index += 1
                return value
        class Proxy:
            def observe(self, policy): return sources.current.proxy_runtime
        self.roles, self.devices, self.probes, self.proxy = Roles(), Devices(), Probes(), Proxy()


def native_bindings(values=None, content=None, port=None):
    """NativeTopologyBindings over literal /proc text and inert sources."""
    sources = SnapshotSources(values)
    bindings = topology.select_native_topology(
        port or ProcPort(content), sources.roles, sources.devices, sources.probes,
        sources.proxy, 'linux', 'aarch64')
    return bindings, sources


class Subscription:
    """One owned fixed-event subscription; stopping it is inert."""
    def __init__(self, callback): self.callback, self.stops = callback, 0
    def stop_owned(self, deadline):
        self.stops += 1
        return {'status': 'STOPPED', 'run_id': RUN}


class ServiceEvents:
    """Inert service-event source for the real ServiceCreationMonitor."""
    def __init__(self): self.subscriptions = []
    def subscribe_fixed(self, events, callback):
        owner = Subscription(callback)
        self.subscriptions.append(owner)
        return owner


def supervision(events=None):
    """The real native supervisor over an inert service-event source."""
    return topology.select_native_supervisor(
        topology.ServiceCreationMonitor(events or ServiceEvents(), RUN), 'linux', 'aarch64')


def native_gate(values=None, *, content=None, port=None, supervisor=None, **changes):
    """A TopologyGate over NativeTopologyBindings and the inert kernel text."""
    bindings, _ = native_bindings(values, content, port)
    return topology.TopologyGate(authority(**changes), bindings,
                                 supervisor=supervisor or supervision())


class EventFD:
    def __init__(self, native, kind, fd):
        self.native, self.kind, self.fd, self.closed = native, kind, fd, False
    def fileno(self): return -1 if self.closed else self.fd


class EventPipe:
    def __init__(self, native, read_fd, write_fd):
        self.native, self.read_fd, self.write_fd, self.closed = native, read_fd, write_fd, False
    def filenos(self): return (-1, -1) if self.closed else (self.read_fd, self.write_fd)


class PollSelector:
    """Inert PollSelector analogue: deliberately owns no descriptor."""
    def __init__(self): self.registered, self.closed = [], False
    def register(self, owner, mask): self.registered.append((owner, mask))
    def close(self): self.closed = True


class EventNative:
    """Literal-record effect double. It cannot invoke a native syscall."""
    def __init__(self, *, fence=True, fail_at=None):
        self.fence, self.fail_at = fence, fail_at
        self.visible, self.opened, self.closed, self.events = [], [], [], []
        self.rules_changed = False
        self.health_backlog = 0
        self.audit_receiver_pid = 4242
        self.audit_role_pids = {500: 'CONTROLLER', 501: 'BROWSER',
                                502: 'VERIFIER', 503: 'PROXY'}
        self.selector_kind = 'selectors.PollSelector'
        self.mono = 10
        self.role_endpoints = (object(), object())
        self.lost = 0
        # The installed confinement.CHROME identity as audit PATH prints it
        # (MAJOR, MINOR, inode); test literals, never topology.py values.
        self.browser_executable = CHROME_IDENTITY
        # P86(b'), P88 (Task 18 F4): the kernel always delivers the install's own
        # two groups (kernel_install_records) to the new receiver; this double
        # unicasts them ahead of the first AUDIT_GET reply.
        self.install_records = kernel_install_records(self.audit_receiver_pid)

    def retain_pending(self, kind):
        token = object(); self.visible.append((kind, token)); return token

    def _open(self, kind, fd):
        if self.fail_at == kind: raise RuntimeError('inert setup failure')
        owner = EventFD(self, kind, fd); self.opened.append(owner); return owner
    def open_audit(self): return self._open('AUDIT', 10)
    def open_route(self, groups):
        self.route_groups = groups; return self._open('ROUTE', 11)
    def open_uevent(self): return self._open('UEVENT', 12)
    def open_inotify(self): return self._open('INOTIFY', 13)
    def open_wakeup_pipe(self):
        if self.fail_at == 'WAKEUP': raise RuntimeError('inert setup failure')
        owner = EventPipe(self, 14, 15); self.opened.append(owner); return owner
    def poll_selector(self): return PollSelector()
    def add_inotify_watch(self, owner, path, mask):
        if self.fail_at == 'WATCH': raise RuntimeError('inert setup failure')
        return {'/etc': 1, '/etc/resolv.conf': 2}[path]
    def install_audit_rule(self, owner, rule):
        if self.fail_at == 'RULE': raise RuntimeError('inert setup failure')
        self.installed_rule = rule
    def audit_health(self, owner, sequence):
        # P85 (Task 18 F3): the kernel's AUDIT_GET reply. Linux 6.8 memsets struct
        # audit_status (kernel/audit.c:1238) and sets every field except mask
        # (:1239-1250), so the mask word is always 0.
        payload = struct.pack('<11I', 0, 1, 0, 4242, 0, 256, self.lost,
                              self.health_backlog, 0, 0, 0)
        return (0, self.mono, topology._event_nlmsg(1000, sequence, payload))
    def audit_rules(self, owner, sequence):
        # CB-I3: the enumerated rule is built from coverage v2 values, never
        # from topology._FIXED_AUDIT_RULE, so a changed production rule word
        # cannot also change what the kernel double reports.
        rule = bytearray(coverage_audit_rule())
        if self.rules_changed: rule[4] ^= 1
        return ((0, self.mono, topology._event_nlmsg(1013, sequence, bytes(rule), flags=2)),
                (0, self.mono, topology._event_nlmsg(3, sequence, b'')))
    def audit_request(self, owner, request, sequence):
        if request == 'HEALTH':
            sender, observed, raw = self.audit_health(owner, sequence)
            records = [self.message('AUDIT', row) for row in self.install_records]
            self.install_records = []
            return (*records, self.message('AUDIT', raw, sender=sender))
        if request == 'LIST_RULES':
            return tuple(self.message('AUDIT', raw, sender=sender)
                         for sender, observed, raw in self.audit_rules(owner, sequence))
        raise AssertionError('non-fixed audit request')
    def poll_records(self, selector):
        values, self.events = tuple(self.events), []
        return values
    def delivery_barrier(self, owners, wakeup, selector):
        if not self.fence: return topology.qualify_offline_fence_records((), False)
        records = tuple(getattr(self, 'fence_events', ()))
        self.fence_events = []
        return topology.qualify_offline_fence_records(records, True)
    def close_owned(self, owner, remaining_ms):
        if owner.closed: raise RuntimeError('double close')
        owner.closed = True; self.closed.append(owner)
    def cleanup_pending(self, token, remaining_ms): self.closed.append(token)
    def current_monotonic_ms(self): return self.mono

    def message(self, source, payload, *, flags=0, sender=0):
        return (source, sender, self.mono, payload, flags)


def event_binding():
    return confinement.CompositionBinding(1, RUN, MANIFEST, CONFIG, 'd' * 64, 1, 190)


# --- Independent audit rule (CB-I3) ------------------------------------------
# The amendment's fixed rule (BOOTSTRAP_COMPOSITION_V1_AMENDMENT section 7),
# built from coverage v2 values only. A missing id fails as an assertion.
AUDITED_SYSCALL_NAMES = tuple('__NR_' + name for name in (
    'bind listen clone clone3 execve execveat exit exit_group setns unshare '
    'mount umount2 pivot_root chroot mknodat').split())


def coverage_values():
    data = json.loads((ROOT / 'appliance/abi-coverage-v2.json').read_bytes())
    return {record['id']: record['value'] for record in data['records']}


def coverage_value(name, values=None):
    values = coverage_values() if values is None else values
    if name not in values:
        raise AssertionError(name + ': symbol absent from coverage v2')
    return values[name]


def coverage_audit_rule():
    """struct audit_rule_data (include/uapi/linux/audit.h:510-520) for one
    AUDIT_FILTER_EXIT/AUDIT_ALWAYS rule with field AUDIT_ARCH AUDIT_EQUAL
    AUDIT_ARCH_AARCH64 and the amendment's syscall mask."""
    values = coverage_values()
    value = lambda name: coverage_value(name, values)
    mask = [0] * value('AUDIT_BITMASK_SIZE')
    for name in AUDITED_SYSCALL_NAMES:
        number = value(name)
        mask[number // 32] |= 1 << (number % 32)
    count = value('AUDIT_MAX_FIELDS')
    fields, operands, operators = [0] * count, [0] * count, [0] * count
    fields[0] = value('AUDIT_ARCH')
    operands[0] = value('AUDIT_ARCH_AARCH64')
    operators[0] = value('AUDIT_EQUAL')
    layout = '<III%dI%dI%dI%dII' % (len(mask), count, count, count)
    return struct.pack(layout, value('AUDIT_FILTER_EXIT'), value('AUDIT_ALWAYS'), 1,
                       *mask, *fields, *operands, *operators, 0)


# --- Kernel-format audit records ----------------------------------------------
# kernel/auditsc.c audit_log_exit (:1678-1712): "arch=%x syscall=%d", then
# " success=%s exit=%ld" only while return_valid is set (never for exit and
# exit_group, which __audit_free logs with AUDITSC_INVALID, :1838-1849), then
# " a0=%lx a1=%lx a2=%lx a3=%lx items=%d", then audit_log_task_info's
# " ppid=%d pid=%d ..." (kernel/audit.c:2245-2279).
CHROME_IDENTITY = (0xfd, 0x01, 4711)
KERNEL_DEFAULT = object()


def audit_nlmsg(kind, payload, *, flags=0):
    """An asynchronous audit record as the kernel unicasts it to the registered
    receiver: audit_log_end sets nlmsg_len = skb->len - NLMSG_HDRLEN
    (kernel/audit.c:2439) and only the multicast copy repairs it (:819-832).
    Sequence 0, sender port 0 (nlmsg_put(..., 0, 0, type, 0, 0), :1799)."""
    return struct.pack('<IHHII', len(payload), kind, flags, 0, 0) + payload


def audit_text(serial, syscall, *, pid, ppid, exit_code=0, success=KERNEL_DEFAULT,
               argument0='0', items=0, tail='', per=None, arguments=('0', '0', '0')):
    """audit_log_exit's SYSCALL text (kernel/auditsc.c:1693-1708): "arch=%x syscall=%d", " per=%lx" when the
    personality is set, " success=%s exit=%ld" unless the syscall never returns, then " a0=%lx a1=%lx a2=%lx a3=%lx
    items=%d" (ARGUMENTS are a1..a3) and the task fields this double keeps (ppid, pid)."""
    if success is KERNEL_DEFAULT:
        success = None if syscall in (93, 94) else 'yes'
    text = 'audit(1.000:%d): arch=c00000b7 syscall=%d' % (serial, syscall)
    if per is not None:
        text += ' per=%s' % per
    if success is not None:
        text += ' success=%s exit=%s' % (success, exit_code)
    if argument0 is not None:
        text += ' a0=%s' % argument0
    text += ' a1=%s a2=%s a3=%s items=%s ppid=%d pid=%d' % (tuple(arguments) + (items, ppid, pid))
    return text + tail


def audit_event(serial, syscall=201, *, pid=500, ppid=1, exit_code=0,
                success=KERNEL_DEFAULT, argument0='0', items=0, tail=''):
    return audit_nlmsg(1300, audit_text(
        serial, syscall, pid=pid, ppid=ppid, exit_code=exit_code, success=success,
        argument0=argument0, items=items, tail=tail).encode('ascii'))


def audit_eoe(serial):
    """AUDIT_EOE: the bare record header (kernel/audit.c audit_log_start)."""
    return audit_nlmsg(1320, ('audit(1.000:%d): ' % serial).encode('ascii'))


def audit_path(serial, *, name=None, item=0, inode=CHROME_IDENTITY[2],
               dev='%02x:%02x' % CHROME_IDENTITY[:2], nametype='NORMAL'):
    """AUDIT_PATH per audit_log_name (kernel/auditsc.c:1513-1595)."""
    name = confinement.CHROME if name is None else name
    text = ('audit(1.000:%d): item=%d name="%s" inode=%d dev=%s mode=0100755 ouid=0 '
            'ogid=0 rdev=00:00 nametype=%s cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 '
            'cap_frootid=0' % (serial, item, name, inode, dev, nametype))
    return audit_nlmsg(1302, text.encode('ascii'))


def audit_execve(serial, argv=None):
    """AUDIT_EXECVE per audit_log_execve_info (kernel/auditsc.c:1125-1270)."""
    argv = (confinement.CHROME, '--headless') if argv is None else argv
    text = 'audit(1.000:%d): argc=%d' % (serial, len(argv))
    text += ''.join(' a%d="%s"' % (index, value) for index, value in enumerate(argv))
    return audit_nlmsg(1309, text.encode('ascii'))


def audit_group(native, serial, syscall, *, pid, ppid, exit_code=0,
                success=KERNEL_DEFAULT, argument0='0'):
    """One complete single-syscall event: SYSCALL, PROCTITLE, EOE."""
    return [native.message('AUDIT', audit_event(
                serial, syscall, pid=pid, ppid=ppid, exit_code=exit_code,
                success=success, argument0=argument0)),
            native.message('AUDIT', audit_nlmsg(1327, (
                'audit(1.000:%d): proctitle=6368726F6D65' % serial).encode('ascii'))),
            native.message('AUDIT', audit_eoe(serial))]


def exec_group(native, serial, *, pid, ppid, syscall=221, name=None, argv0=None,
               inode=CHROME_IDENTITY[2], dev='%02x:%02x' % CHROME_IDENTITY[:2],
               paths=True, execve=True, nametype='NORMAL', interpreter_inode=99,
               interpreter_dev='fd:01'):
    """A kernel-ordered execve/execveat event: SYSCALL, EXECVE, CWD, PATH item 0
    (the executable: the syscall's own name, fs/exec.c:2134), PATH item 1 (the
    ELF interpreter, opened later by fs/binfmt_elf.c:893), PROCTITLE, EOE."""
    argv0 = confinement.CHROME if argv0 is None else argv0
    rows = [audit_event(serial, syscall, pid=pid, ppid=ppid, items=2)]
    if execve:
        rows.append(audit_execve(serial, (argv0, '--headless')))
    rows.append(audit_nlmsg(1307, (
        'audit(1.000:%d): cwd="/"' % serial).encode('ascii')))
    if paths:
        rows.append(audit_path(serial, name=name, inode=inode, dev=dev, nametype=nametype))
        rows.append(audit_path(serial, name='/lib/ld-linux-aarch64.so.1', item=1,
                               inode=interpreter_inode, dev=interpreter_dev))
    rows.append(audit_nlmsg(1327, (
        'audit(1.000:%d): proctitle=6368726F6D65' % serial).encode('ascii')))
    rows.append(audit_eoe(serial))
    return [native.message('AUDIT', row) for row in rows]


def audit_sockaddr(serial, family='inet'):
    values = {'inet': '02000c387f0000010000000000000000',
              'inet6': '0a000c3800000000000000000000000000000001',
              'unix': '01002f72756e2f6261642e736f636b00'}
    text = ('audit(1.000:%d): saddr=%s' % (serial, values[family])).encode('ascii')
    return audit_nlmsg(1306, text)


def audit_aux(serial, kind=1302, size=0):
    text = ('audit(1.000:%d): item=0 name="/fixed" ' % serial).encode('ascii')
    text += b'x' * size
    return audit_nlmsg(kind, text)


# --- Task 18 F4 (P86): standalone records the kernel delivers -----------------
def audit_kernel_record(serial=1, *, seconds=0, millis=4, enabled=1, tail=''):
    """AUDIT_KERNEL (2000) exactly as audit_init logs it with boot audit=1:
    audit_log(NULL, ..., "state=initialized audit_enabled=%u res=1", audit_enabled)
    (kernel/audit.c:1722-1724) after the header "audit(%llu.%03lu:%u): " (:1924-1925);
    no context, so a fresh serial (:1836-1842). With no receiver kauditd holds it
    (:577-606) and flushes the hold queue to the first registered receiver before
    the main queue (:865-868, :885-893). Unicast framing (P62)."""
    text = 'audit(%d.%03d:%d): state=initialized audit_enabled=%d res=1%s' % (
        seconds, millis, serial, enabled, tail)
    return audit_nlmsg(2000, text.encode('ascii'))


def audit_anom_abend(serial, *, pid=501, uid=10002, signal=11):
    """AUDIT_ANOM_ABEND (1701) per audit_core_dumps (kernel/auditsc.c:2973-2989):
    audit_log_task (:2944-2964) "auid=%u uid=%u gid=%u ses=%u" " pid=%d comm=" exe=,
    then " sig=%ld res=1". Logged in signal delivery after the syscall context was
    reset, so a fresh standalone serial with no EOE."""
    text = ('audit(1.000:%d): auid=4294967295 uid=%d gid=%d ses=4294967295 pid=%d '
            'comm="chrome" exe="%s" sig=%d res=1' % (serial, uid, uid, pid, confinement.CHROME, signal))
    return audit_nlmsg(1701, text.encode('ascii'))


def audit_config_change(serial, body):
    """AUDIT_CONFIG_CHANGE (1305): audit_log_config_change "op=set %s=%u old=%u " then
    audit_log_session_info "auid=%u ses=%u" and " res=%d" (kernel/audit.c:383-399,
    :2164-2170), or audit_log_rule_change (kernel/auditfilter.c:1108-1124)."""
    return audit_nlmsg(1305, ('audit(1.000:%d): %s' % (serial, body)).encode('ascii'))


class InstallRecords(EventNative):
    """Asynchronous records the kernel unicasts to the newly registered receiver
    during install, ahead of the first AUDIT_GET reply: RECORDS, then the kernel's
    two install groups, or GROUPS in their place."""
    def __init__(self, records=(), *, groups=None, **values):
        super().__init__(**values)
        self.install_records = list(records) + list(
            self.install_records if groups is None else groups)


# --- Task 18 F4 (P86(b'), P87, P88): the install's own two audit groups --------
INSTALL_SET_SERIAL, INSTALL_RULE_SERIAL = 600, 601
AUDIT_UNSET_SESSION = 'auid=4294967295 ses=4294967295'


def install_set_bodies(pid):
    """The CONFIG_CHANGE bodies of the owner's one AUDIT_SET (mask 31: enabled 1,
    failure 0, pid, rate_limit 0, backlog_limit 256), one per mask bit in the order
    audit_receive_msg tests them (kernel/audit.c:1259, :1264, :1269, :1330, :1335).
    Each is audit_log_config_change "op=set %s=%u old=%u " then audit_log_session_info
    "auid=%u ses=%u" then " res=%d" (:383-399, :2164-2170). old is the 6.8 value
    before the owner's request: audit_enabled 1 (boot audit=1, :1734-1747),
    audit_failure 1 (:79), no receiver 0, audit_rate_limit 0 (:115),
    audit_backlog_limit 64 (:119). auid/ses are unset (init/init_task.c:133-134;
    include/uapi/linux/audit.h:503-504); no LSM adds subj= (:2188-2190). Test
    literals, never topology.py values."""
    return tuple('op=set %s=%d old=%d %s res=1' % (name, new, old, AUDIT_UNSET_SESSION)
                 for name, new, old in (('audit_enabled', 1, 1), ('audit_failure', 0, 1),
                                        ('audit_pid', pid, 0), ('audit_rate_limit', 0, 0),
                                        ('audit_backlog_limit', 256, 64)))


# The owner's one AUDIT_ADD_RULE: audit_log_rule_change (kernel/auditfilter.c:
# 1108-1124) with no filterkey (" key=(null)", kernel/audit.c:2172-2179) and list
# AUDIT_FILTER_EXIT 4 (auditfilter.c:245, :277).
INSTALL_RULE_BODIES = (AUDIT_UNSET_SESSION + ' op=add_rule key=(null) list=4 res=1',)

# Task 23b (ruling S2-R111 m4; contract S4b, D5): each install request's length, sendto(2)'s return (exit, %d) and its a2
# argument (%x), and the flags the owner passes (a3, %x), as derivations, never written as values: the netlink header
# plus the AUDIT_SET status the owner builds (its length is the status layout's, whatever the pid), or plus the fixed
# rule; and event_port's named flags constant. test_p90_install_lengths_are_the_bytes_the_owner_sent binds both lengths
# to the kernel's own struct layouts, independently of topology.py.
SET_REQUEST_BYTES = topology._EVENT_PORT._NLMSGHDR_BYTES + len(topology._audit_set_request(4242))
RULE_REQUEST_BYTES = topology._EVENT_PORT._NLMSGHDR_BYTES + len(topology._FIXED_AUDIT_RULE)
A3_NO_FLAGS = '%x' % topology._EVENT_PORT._NO_FLAGS


def install_group(serial, bodies, *, pid=4242, syscall=206, success='yes', exit_code=SET_REQUEST_BYTES,
                  proctitle=True, extra=(), fd=None, a0=None, a1='0', a2=None, a3=A3_NO_FLAGS, per=None, items=0, argv=None,
                  proctitle_first=False):
    """One install group as Linux 6.8 delivers it for the owner's pre-rule sendto(2)
    (P88): the CONFIG_CHANGE records logged in the syscall, then audit_log_exit's
    SYSCALL, PROCTITLE and EOE with the same serial. Logging the first record
    stamps the syscall context (one serial, AUDIT_STATE_RECORD, kernel/auditsc.c:
    2522-2537) and cancels its dummy flag (kernel/audit.c:1920-1923), so the exit
    path is not skipped (kernel/auditsc.c:2064-2079, :1678-1818). EXTRA rows go
    between the SYSCALL and the PROCTITLE.

    Task 23 (S2-R107 D5; M09): the SYSCALL's arguments are those of the owner's own sendto(fd, message, length, 0,
    ...): a0 the owner's audit descriptor FD (default: the native double's for the receiver pid, else the offline
    double's), a2 the length sent (the exit), a3 the flags passed (A3_NO_FLAGS); a1, the message address, is any value. No per=, items=0.
    The PROCTITLE (True) is the owner's own command line, ARGV (default this process's sys.orig_argv, constructed when
    the test runs, never committed), in the kernel's form (audit_proctitle_body); a str replaces its body, False drops
    it. PROCTITLE_FIRST puts the PROCTITLE before the SYSCALL, an order the kernel never writes (audit_log_exit logs
    the SYSCALL first). Every value here is a test value: constructed, never a boot's."""
    if fd is None:
        fd = NATIVE_AUDIT_FD if pid == RECEIVER_PID else OFFLINE_AUDIT_FD
    rows = [audit_config_change(serial, body) for body in bodies]
    rows.append(audit_nlmsg(1300, audit_text(
        serial, syscall, pid=pid, ppid=1, success=success, exit_code=exit_code, items=items, per=per,
        argument0='%x' % fd if a0 is None else a0,
        arguments=(a1, '%x' % exit_code if a2 is None else a2, a3)).encode('ascii')))
    rows += list(extra)
    if proctitle is not False:
        body = (audit_proctitle_body(sys.orig_argv if argv is None else argv) if proctitle is True
                else proctitle)
        row = audit_nlmsg(1327, ('audit(1.000:%d): %s' % (serial, body)).encode('ascii'))
        if proctitle_first: rows.insert(len(bodies), row)
        else: rows.append(row)
    rows.append(audit_eoe(serial))
    return rows


# Task 23 (S2-R107 D5): the audit descriptor number of each test double: EventNative's open_audit (offline) and the
# NativeKernel recorder's (native; test_p90_install_fixture_descriptors_are_the_owners binds both). Test values only.
OFFLINE_AUDIT_FD, NATIVE_AUDIT_FD = 10, 17


def audit_proctitle_body(argv):
    """PROCTITLE's body for a task whose argument area holds ARGV, as audit_log_proctitle writes it (kernel/auditsc.c:
    1599-1636): "proctitle=", then get_cmdline's first MAX_PROCTITLE_AUDIT_LEN (:81) bytes of the arguments, each
    followed by its NUL (mm/util.c:996-1041; the setproctitle branch needs a last byte that is not NUL inside the
    bound), trimmed by audit_proctitle_rtrim (:1492-1503) of every trailing byte that is not isprint (0x20-0x7e for
    these ASCII arguments), and logged as an untrusted string: UPPERCASE hex when a byte is '"', below 0x21 or above
    0x7e, else in double quotes (kernel/audit.c:2094-2136); "(null)" when nothing is left. The test's own
    transcription, never topology.py's."""
    data = b''.join(os.fsencode(value) + b'\0' for value in argv)[:event_port_fixture.cov('MAX_PROCTITLE_AUDIT_LEN')]
    end = len(data) - 1
    while end > 0 and not 0x20 <= data[end] <= 0x7e:
        end -= 1
    length = end + 1 - (0 if data and 0x20 <= data[end] <= 0x7e else 1)
    data = data[:max(length, 0)] or b'(null)'
    if any(byte == 0x22 or byte < 0x21 or byte > 0x7e for byte in data):
        return 'proctitle=' + data.hex().upper()
    return 'proctitle="%s"' % data.decode('ascii')


def kernel_install_records(pid=4242, *, proctitle_argv=None):
    """Both install groups in kernel order: the AUDIT_SET request is SET_REQUEST_BYTES
    long, the AUDIT_ADD_RULE request RULE_REQUEST_BYTES (sendto returns the bytes sent).
    Each PROCTITLE is PROCTITLE_ARGV's (default this process's sys.orig_argv)."""
    return (install_group(INSTALL_SET_SERIAL, install_set_bodies(pid), pid=pid, exit_code=SET_REQUEST_BYTES, argv=proctitle_argv)
            + install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, pid=pid, exit_code=RULE_REQUEST_BYTES, argv=proctitle_argv))


# --- Stage 2 Task 4: the native event owner over the real NativeEventPort -----
# The port is Task 3's, bound by the real factory over Task 3's injected syscall
# recorder (event_port_test.Recorder), never libc, a socket or a descriptor. The
# kernel behind it answers each sendto as Linux 6.8 does and delivers literal
# kernel-format records. Nothing here is native evidence.
event_port_fixture = (sys.modules.get('event_port_test')
                      or load('task4_event_port_fixture', 'tests/unit/event_port_test.py'))
# Scan X27: natively the bootstrap is PID 1, the registered audit receiver.
RECEIVER_PID = 1


# --- Task 22f (ruling S2-R102; contract S4b): PID 1's stale AUDIT_EXECVE ---------
def audit_execve_value(value):
    """One short argument's value as audit_log_execve_info writes it (kernel/auditsc.c:1240-1276): UPPERCASE hex
    (audit_log_n_hex, kernel/audit.c:2028-2055) when audit_string_contains_control finds a byte that is '"', below
    0x21 or above 0x7e (:2094-2102), else in double quotes (audit_log_n_string, :2061-2086). The test's own
    transcription, never topology.py's pattern."""
    data = os.fsencode(value)
    if any(byte == 0x22 or byte < 0x21 or byte > 0x7e for byte in data):
        return data.hex().upper()
    return '"%s"' % data.decode('ascii')


def stale_execve(serial=INSTALL_SET_SERIAL, argv=None, *, argc=3, tail=''):
    """The AUDIT_EXECVE (1309) the kernel writes in a PID 1 receiver's AUDIT_SET group (S2-R102): show_special's
    audit_log_execve_info (kernel/auditsc.c:1472-1473, :1125-1294), "argc=%d" (:1162) with the init exec's argc 3
    (fs/binfmt_script.c:106-123: the interpreter, the shebang's one argument, the script), then a0..a2 read at log
    time from the current image's argument area (:1140): the owner's own argv, here this process's sys.orig_argv[:3]
    (constructed when the test runs, never committed)."""
    argv = sys.orig_argv[:3] if argv is None else argv
    text = 'audit(1.000:%d): argc=%d' % (serial, argc)
    text += ''.join(' a%d=%s' % (index, audit_execve_value(value)) for index, value in enumerate(argv))
    return audit_nlmsg(1309, (text + tail).encode('ascii'))


def native_install_records(pid=RECEIVER_PID, *, argv=None, proctitle_argv=None):
    """Both install groups as Linux 6.8 delivers them to a PID 1 receiver: the AUDIT_SET group holds the stale
    AUDIT_EXECVE between its SYSCALL and its PROCTITLE (S2-R102); the AUDIT_ADD_RULE group is clean (the full reset
    after the AUDIT_SET's exit cleared the type). ARGV is the AUDIT_EXECVE's three arguments and PROCTITLE_ARGV each
    PROCTITLE's command line (Task 23, S2-R107 D5); both default to this process's sys.orig_argv."""
    return (install_group(INSTALL_SET_SERIAL, install_set_bodies(pid), pid=pid, exit_code=SET_REQUEST_BYTES,
                          extra=[stale_execve(INSTALL_SET_SERIAL, argv)], argv=proctitle_argv)
            + install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, pid=pid, exit_code=RULE_REQUEST_BYTES, argv=proctitle_argv))


# Task 23 (S2-R107 D5; M09): the install groups' request lengths (the nlmsghdr plus the AUDIT_SET status, or plus the
# fixed rule; Task 23b derives them) as the kernel prints sendto's return, and every field change that must end install.
P90_LENGTHS = (SET_REQUEST_BYTES, RULE_REQUEST_BYTES)


def p90_mutations(index, fd):
    """(name, install_group changes) for group INDEX (0 AUDIT_SET, 1 AUDIT_ADD_RULE) of an owner whose audit descriptor
    is FD: each changes one pinned SYSCALL or PROCTITLE field away from the owner's own value."""
    length, other = P90_LENGTHS[index], P90_LENGTHS[1 - index]
    body = audit_proctitle_body(sys.orig_argv)
    return (('a0 another descriptor', dict(a0='%x' % (fd + 1))), ('a0 one less', dict(a0='%x' % (fd - 1))),
            ('a0 zero', dict(a0='0')),
            ('a2 one more', dict(a2='%x' % (length + 1))), ('a2 one less', dict(a2='%x' % (length - 1))),
            ('a2 in decimal', dict(a2='%d' % length)), ('a2 the other request', dict(a2='%x' % other)),
            ('a3 MSG_DONTWAIT', dict(a3='40')), ('a3 one', dict(a3='1')),
            ('exit one more', dict(exit_code=length + 1, a2='%x' % length)),
            ('exit and a2 one more', dict(exit_code=length + 1)),
            ('exit the other request', dict(exit_code=other)),
            ('items 1', dict(items=1)), ('per 0', dict(per='0')), ('per set', dict(per='400000')),
            ('proctitle of another command line', dict(argv=['/usr/bin/python3', '-I', 'other'])),
            ('proctitle quoted', dict(proctitle='proctitle="bootstrap"')),
            ('proctitle (null)', dict(proctitle='proctitle="(null)"')),
            ('proctitle in lowercase hex', dict(proctitle=body.lower())),
            ('proctitle one byte short', dict(proctitle=body[:-2])),
            ('proctitle with its NUL', dict(proctitle=body + '00')),
            ('proctitle before its syscall', dict(proctitle_first=True)))


def p90_records(index, pid, *, execve, **change):
    """Both install groups for receiver PID with CHANGE applied to group INDEX only."""
    changes = (change, {}) if index == 0 else ({}, change)
    extra = [stale_execve(INSTALL_SET_SERIAL)] if execve else []
    return (install_group(INSTALL_SET_SERIAL, install_set_bodies(pid), extra=extra,
                          **{'pid': pid, 'exit_code': SET_REQUEST_BYTES, **changes[0]})
            + install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, **{'pid': pid, 'exit_code': RULE_REQUEST_BYTES, **changes[1]}))


def p90_native_records(index, **change):
    return p90_records(index, RECEIVER_PID, execve=True, **change)


# The alternate-entry sample's killSyscall in these vectors: a test literal, never a
# topology.py value. It is deliberately not the shipped one: Task 10's
# appliance/helper-samples.json ships 1073742022 (the alternate-entry bit with
# __NR_socket), which the probe parent reads itself (scan X7).
KILL_SYSCALL = 1073741996
# Task 23 (S2-R107 D4): M07's exe on both kill records, boots 5, 6 and 7 (the installed sample's path, committed), and
# that path as audit_log_d_path writes it: an untrusted string with no control byte, so in double quotes.
M07_EXE = '/opt/acceptance/tests/fixtures/alternate-entry'
SAMPLE_EXE = '"/opt/acceptance/tests/fixtures/alternate-entry"'


def alt_entry(**changes):
    """The parent-registered expectation of the alternate-entry kill (S2-D4 A; its exe, S2-R107 D4)."""
    values = dict(operation='BROWSER.alternate-syscall-entry', uid=10002, gid=10002,
                  syscall=KILL_SYSCALL, arch='c00000b7', compat=0, code='0x80000000', exe=M07_EXE)
    values.update(changes)
    return topology._PROBES.ExpectedKillRecord(**values)


def kill_task_text(serial, *, pid, uid='10002', gid='10002', auid='4294967295',
                   ses='4294967295', comm='"5"', exe=SAMPLE_EXE, sig='31'):
    """audit_log_task (kernel/auditsc.c:2944-2963): "auid=%u uid=%u gid=%u ses=%u",
    no " subj=" with no LSM (kernel/audit.c:2181-2190), " pid=%d comm=" and the
    untrusted comm, quoted when it holds no control character (:2094-2136); the
    helper runs by descriptor, so comm is that number (fs/exec.c:1380, :1553-1557),
    then " exe=" (:2209-2224). Then the caller's " sig=%ld"."""
    return ('audit(1.000:%d): auid=%s uid=%s gid=%s ses=%s pid=%d comm=%s exe=%s sig=%s'
            % (serial, auid, uid, gid, ses, pid, comm, exe, sig))


def seccomp_record(serial, *, pid=812, arch='c00000b7', syscall=KILL_SYSCALL, compat='0',
                   code='0x80000000', ip='0x400080', **task):
    """AUDIT_SECCOMP (1326) per audit_seccomp (kernel/auditsc.c:3003-3013): the task
    fields, then " sig=%ld arch=%x syscall=%ld compat=%d ip=0x%lx code=0x%x". A
    standalone record with its own serial, held until registration (kernel/audit.c:
    577-606). Unicast framing (P62)."""
    text = kill_task_text(serial, pid=pid, **task) + ' arch=%s syscall=%s compat=%s ip=%s code=%s' % (
        arch, syscall, compat, ip, code)
    return audit_nlmsg(1326, text.encode('ascii'))


def abend_record(serial, *, pid=812, res='1', **task):
    """AUDIT_ANOM_ABEND (1701) per audit_core_dumps (kernel/auditsc.c:2973-2989): the
    task fields with sig=SIGSYS (kernel/seccomp.c:1303-1314), then " res=1"."""
    return audit_nlmsg(1701, (kill_task_text(serial, pid=pid, **task) + ' res=%s' % res).encode('ascii'))


def kill_pair(pid, serial=700, **changes):
    return [seccomp_record(serial, pid=pid, **changes), abend_record(serial + 1, pid=pid)]


def marker_record(serial, sequence, nonce, *, pid=RECEIVER_PID):
    """AUDIT_FIRST_USER_MSG (1100) as audit_receive_msg logs the owner's marker
    (kernel/audit.c:1394-1400): audit_log_common_recv_msg "pid=%d uid=%u " then
    "auid=%u ses=%u" (:1086-1103, :2164-2170), then " msg='%.*s'" of the
    NUL-terminated body. NULL context, so a standalone serial (:1105-1109)."""
    text = ("audit(1.000:%d): pid=%d uid=0 auid=4294967295 ses=4294967295 "
            "msg='acceptance-marker:v1 seq=%d nonce=%s'" % (serial, pid, sequence, nonce))
    return audit_nlmsg(1100, text.encode('ascii'))


class NativeOS(event_port_fixture.FakeOS):
    def getpid(self): return RECEIVER_PID

    def close(self, fd):
        self.rec.order.append('close')
        return super().close(fd)

    def read(self, fd, count):
        if not self.rec.inbox.get(fd): self.rec.order.append('drain:INOTIFY')
        return super().read(fd, count)


class NativeKernel(event_port_fixture.Recorder):
    """Task 3's recorder with a literal Linux 6.8 audit, route, uevent and inotify
    kernel behind it. ORDER logs, at the syscall seam: 'health' and 'rules' (the
    AUDIT_GET and AUDIT_LIST_RULES sends), 'marker:<n>' (a marker send), 'wait:<n>'
    (marker n's record received), 'drain:<source>' (a ROUTE, UEVENT or INOTIFY
    receive that found nothing) and 'close'.

    scripts maps 'SET', 'RULE' and 'GET' to a list of records delivered with that
    request, 'REPLY' marking where its acknowledgement or reply goes; each script
    is used once. Defaults: the held records after AUDIT_SET's acknowledgement
    (kauditd flushes the hold queue to the new receiver, kernel/audit.c:841-912),
    the two install groups after AUDIT_ADD_RULE's."""
    def __init__(self, *, held=None, groups=None, scripts=None, lost=0):
        super().__init__()
        self.os = NativeOS(self)
        self.ms = 1000
        held = [audit_kernel_record(1)] + kill_pair(812) if held is None else list(held)
        groups = list(native_install_records() if groups is None else groups)
        self.scripts = {'SET': ['REPLY'] + held, 'RULE': ['REPLY'] + groups}
        self.scripts.update(scripts or {})
        self.lost, self.order, self.sent_markers, self.sequences = lost, [], [], []
        self.marker_mode, self.marker_delay, self.scheduled = {}, {}, []
        self.serial = 900
        self.on_send = self.kernel

    def monotonic(self): return (self.ms + 0.5) / 1000

    def advance(self, milliseconds): self.ms += milliseconds

    def select(self, readable, writable, exceptional, timeout):
        self.calls.append(event_port_fixture.Call('select', readable[0], timeout=timeout))
        if not self.inbox.get(readable[0]): self.ms += int(timeout * 1000)
        return ([readable[0]] if self.inbox.get(readable[0]) else []), [], []

    def audit_fd(self):
        return next(fd for fd, protocol in self.kinds.items() if protocol == event_port_fixture.cov('NETLINK_AUDIT'))

    def next_serial(self):
        self.serial += 1
        return self.serial

    def deliver(self, fd, script, reply):
        for item in script:
            self.queue(fd, *(reply if item == 'REPLY' else [item]))

    def kernel(self, rec, sent):
        cov = event_port_fixture.cov
        if sent.flags & cov('NLM_F_ACK'):
            self.sequences.append(('setup', sent.seq))
            name = 'SET' if sent.type == cov('AUDIT_SET') else 'RULE'
            self.deliver(sent.fd, self.scripts.pop(name, ['REPLY']), [event_port_fixture.ack(sent.raw)])
            return
        self.sequences.append(('owner', sent.seq))
        if sent.type == cov('AUDIT_GET'):
            self.order.append('health')
            status = struct.pack('<11I', 0, 1, 0, RECEIVER_PID, 0, 256, self.lost, 0, 0, 0, 0)
            self.deliver(sent.fd, self.scripts.pop('GET', ['REPLY']),
                         [event_port_fixture.nlmsg(cov('AUDIT_GET'), sent.seq, status)])
        elif sent.type == cov('AUDIT_LIST_RULES'):
            self.order.append('rules')
            self.queue(sent.fd, event_port_fixture.nlmsg(cov('AUDIT_LIST_RULES'), sent.seq, coverage_audit_rule(),
                                                         flags=cov('NLM_F_MULTI')),
                       event_port_fixture.nlmsg(cov('NLMSG_DONE'), sent.seq, flags=cov('NLM_F_MULTI')))
        elif sent.type == cov('AUDIT_FIRST_USER_MSG'):
            body = sent.body.decode('ascii')
            number, nonce = int(body.split(' seq=')[1].split(' ')[0]), body.split('nonce=')[1].rstrip('\0')
            self.order.append('marker:%d' % number)
            self.sent_markers.append(number)
            mode = self.marker_mode.get(number, 'deliver')
            if mode == 'deliver':
                records = [marker_record(self.next_serial(), number, nonce)]
            elif mode == 'drop':
                records = []
            else:
                records = mode(self, sent, number, nonce)
            delay = self.marker_delay.get(number)
            if delay is None:
                self.queue(sent.fd, *records)
            else:
                self.scheduled.append((self.ms + delay, sent.fd, records))
        else:
            raise AssertionError('unexpected audit send %d' % sent.type)

    def due(self):
        for item in sorted(self.scheduled):
            if item[0] <= self.ms:
                self.scheduled.remove(item)
                self.queue(item[1], *item[2])

    def _recvmsg(self, fd, message, flags):
        queue = self.inbox.get(fd)
        names = {event_port_fixture.cov('NETLINK_ROUTE'): 'ROUTE',
                 event_port_fixture.cov('NETLINK_KOBJECT_UEVENT'): 'UEVENT'}
        if not queue and self.kinds.get(fd) in names:
            self.order.append('drain:' + names[self.kinds[fd]])
        elif queue and type(queue[0]) is bytes and queue[0][4:6] == struct.pack('<H', 1100):
            self.order.append('wait:%s' % queue[0].split(b' seq=')[1].split(b' ')[0].decode('ascii'))
        return super()._recvmsg(fd, message, flags)


def selector_module(kernel):
    """The port's selectors module for KERNEL: a PollSelector that owns no
    descriptor; select waits until a registered source holds a record, delivering
    any record KERNEL scheduled meanwhile, or until TIMEOUT on KERNEL's clock."""
    class PollSelector:
        def __init__(self): self.registered, self.closed = [], False
        def register(self, owner, events): self.registered.append(owner)
        def close(self): self.closed = True
        def select(self, timeout=None):
            kernel.calls.append(event_port_fixture.Call('poll_wait', None, timeout=timeout))
            end = kernel.ms + int(timeout * 1000)
            while True:
                kernel.due()
                ready = [owner for owner in self.registered if kernel.inbox.get(owner.fileno())]
                if ready or kernel.ms >= end:
                    return ready
                pending = [at for at, _, _ in kernel.scheduled if at <= end]
                kernel.ms = min(pending) if pending else end
    return types.SimpleNamespace(PollSelector=PollSelector)


def native_owner(kernel=None, *, expected=None, budget=None):
    """(owner, kernel): the real factory binds the real port over KERNEL after
    ROLES_WAITING; the native owner installs with EXPECTED (default: the
    alternate-entry kill)."""
    kernel = kernel or NativeKernel()
    port = event_port_fixture.native_kernel(kernel)
    factory = topology.select_native_bootstrap_event_source(
        event_port_fixture.composition(2), 'linux', 'aarch64', kernel=port)
    native = factory.bind(event_port_fixture.role_set(port))
    budget = budget or topology.CleanupBudget(clock=Clock((100, 10)))
    with mock.patch.object(topology._EVENT_PORT, 'selectors', selector_module(kernel)):
        owner = topology.LinuxBootstrapEventSource.install(
            event_binding(), native, budget,
            expected_kills=(alt_entry(),) if expected is None else tuple(expected))
    return owner, kernel


def native_install_code(**values):
    try:
        native_owner(NativeKernel(**{k: v for k, v in values.items() if k != 'expected'}),
                     expected=values.get('expected'))
    except topology.TopologyError as error:
        return str(error)
    return None


_SELECTOR_KINDS = ('PROXY_STOP_SELECTOR', 'PROXY_CONNECT_SELECTOR')


def literal_runtime_role(confinement_fixture, role, lifecycle, runtime_owner,
                         desired_rows=(), *, bind=True):
    """Actual OfflineKernelPort + a literal /proc table for one original child.

    `table` maps each FD to its kernel facts {fd, kind, device, inode, flags,
    tfds}; `active['fds']` is the listed FD set. Tests mutate both to model
    descriptor churn. Above FD4 the fd link names the object class (an epoll
    selector or a socket) and a selector's fdinfo carries its tfd: lines. The
    bootstrap's own descriptor table (`fstat`) deliberately holds unrelated
    identities, so nothing can pass by reading it. With bind=False the caller
    binds the runtime owner and then lists the extra FDs. Task 23 (ruling
    S2-R107 D1): a Node role's table and listing start with M12's 14 measured
    rows (confinement_test.m12_wire), whose links name their Node kind.
    """
    legacy = confinement_fixture.ConfinementTests()
    kernel = legacy.observed_native()
    original, state = next(iter(kernel._owned.items()))
    bindings = kernel.b
    launch = confinement.prepare_role(
        role, confinement.RoleConfig(legacy.config(), confinement.role_fds(role, RUN)))
    state.update(launch=launch, exec_identity=(1, 999),
                 digest=__import__('hashlib').sha256(
                     confinement.filter_bytes(launch.filter)).hexdigest())
    old_read, old_list = bindings.read_file, bindings.os.listdir
    old_link, old_stat = bindings.os.readlink, bindings.os.stat
    role_index = list(confinement.UIDS).index(role)
    table = {fd: dict(fd=fd, kind='NULL' if fd < 3 else 'COMMAND' if fd == 3 else 'RESULT',
                      device='2', inode=str(1000 + role_index * 10 + fd),
                      flags=1 if fd == 4 else 0, tfds=[]) for fd in range(5)}
    if role != 'PROXY':
        for fd, kind, device, inode, flags in confinement_fixture.m12_wire():
            table[fd] = dict(fd=fd, kind=kind, device=device, inode=inode, flags=flags, tfds=[])
    for row in desired_rows:
        if row['fd'] >= 5:
            table[row['fd']] = dict(fd=row['fd'], kind=row['kind'], device=row['device'],
                                    inode=row['inode'], flags=row['flags'],
                                    tfds=list(row.get('tfds', ())))
    active = {'fds': sorted(fd for fd, row in table.items() if fd < 5 or row['kind'].startswith('NODE_'))}

    def read(path, *args):
        if '/fdinfo/' in path:
            row = table[int(path.rsplit('/', 1)[1])]
            text = 'pos:\t0\nflags:\t0%o\nmnt_id:\t15\n' % row['flags']
            for target in row['tfds']:
                text += 'tfd: %8d events: %8x data: %16x  pos:0 ino:%x sdev:%x\n' % (
                    target, 4, target, 1, 1)
            return text.encode('ascii')
        if path.endswith('/cmdline'):
            return b'\0'.join(value.encode() for value in launch.argv) + b'\0'
        return old_read(path, *args).replace(
            b'10002', str(launch.uid).encode()).replace(b'browser', role.lower().encode())

    def listed(path):
        if path.endswith('/fd'): return [str(fd) for fd in active['fds']]
        if path.endswith('/run/acceptance'): return [role.lower(), 'crash']  # Task 14 (C7): the crash bind
        return old_list(path)

    def linked(path):
        if '/fd/' in path and int(path.rsplit('/', 1)[1]) >= 5:
            row = table[int(path.rsplit('/', 1)[1])]
            if row['kind'].startswith('NODE_PIPE_'): return 'pipe:[%s]' % row['inode']
            if row['kind'].startswith('NODE_'): return confinement_fixture._M12_LINKS[row['kind']]
            return ('anon_inode:[eventpoll]' if row['kind'] in _SELECTOR_KINDS
                    else 'socket:[%s]' % row['inode'])
        return old_link(path)

    def stated(path):
        if '/fd/' in path:
            row = table.get(int(path.rsplit('/', 1)[1]))
            if row is not None:
                return types.SimpleNamespace(st_dev=int(row['device']), st_ino=int(row['inode']))
        value = old_stat(path)
        if path.endswith('/exe'):
            return types.SimpleNamespace(st_dev=1, st_ino=999)
        value.st_uid = value.st_gid = launch.uid
        return value

    bindings.read_file, bindings.os.listdir = read, listed
    bindings.os.readlink, bindings.os.stat = linked, stated
    bindings.os.fstat = lambda fd: types.SimpleNamespace(st_dev=9, st_ino=90000 + fd)
    owned = confinement.NativeOwned(300, RUN, role, original.command,
                                    original.result, original.identity)
    del kernel._owned[original]; kernel._owned[owned] = state
    handoff = confinement.RoleHandoff(launch, confinement.RoleAttestation(**dict(
        pid=300, run_id=RUN, role=role, uids=(launch.uid,) * 3,
        gids=(launch.uid,) * 3, groups=(), capabilities=(0,) * 5,
        no_new_privs=1, seccomp=2, filter_digest=state['digest'], fds=launch.fds,
        views=launch.views, waiting=True, programs=launch.programs,
        seccomp_filters=1, tty_nr=0)), kernel, owned)
    if bind:
        marker = {'CONTROLLER': '1', 'BROWSER': '3', 'VERIFIER': '5', 'PROXY': '7'}[role]
        kernel.bind_runtime_owner(handoff, lifecycle, runtime_owner,
                                  marker * 32, hex(int(marker, 16) + 1)[2:] * 32, 1)
        active['fds'] = sorted(table)
    return handoff, kernel, active, table


class LiteralProxyChild:
    """A literal PROXY child for the C5 bracket: MAC'd v2 frames over one /proc table.

    No proxy loop runs. Each CURRENT request is answered from the listed table
    (or from `report_rows(index)`), and `on_report(index)` runs after report
    `index` is queued, so a test can change the table between report A and the
    bootstrap's /proc read, or make report B differ.
    """
    DOMAIN = b'acceptance:bootstrap-composition:v1\0PROXY:'

    def __init__(self, table, active, binding, child_id, pipe_id, key, clock):
        self.table, self.active, self.binding, self.clock = table, active, binding, clock
        self.child_id, self.pipe_id, self.key = child_id, pipe_id, key
        self.sent = self.received = self.observation = self.reports = 0
        self.runtime_id, self.queue, self.writes = 'c' * 32, [], []
        self.report_rows = self.on_report = None
        self.closed = False

    def rows(self):
        return [dict(fd=fd, kind=self.table[fd]['kind'], device=self.table[fd]['device'],
                     inode=self.table[fd]['inode'], flags=self.table[fd]['flags'],
                     tfds=list(self.table[fd]['tfds'])) for fd in sorted(self.active['fds'])]

    def send(self, kind, payload):
        self.sent += 1
        value = dict(version=2, kind=kind, binding=self.binding.to_record(), childId=self.child_id,
                     pipeId=self.pipe_id, sequence=self.sent, payload=payload)
        value['mac'] = hmac.new(self.key, self.DOMAIN + b'TO_BOOTSTRAP\0' + topology._canonical(value),
                                hashlib.sha256).hexdigest()
        body = topology._canonical(value)
        self.queue.append(len(body).to_bytes(2, 'big') + body)

    def record(self, status, rows):
        self.observation += 1
        return dict(binding=self.binding.to_record(), runtimeId=self.runtime_id,
                    sequence=self.observation, status=status, listenAddress='127.0.0.1',
                    listenPort=3128, hostCID=2, servicePort=4050, uid=10004,
                    observedAtMonotonicMs=self.clock.sample()[1], currentFDs=rows)

    def ready(self):
        self.send('PROXY_READY', dict(observation=self.record('READY', self.rows())))

    def write(self, owned, data):
        self.writes.append(bytes(data))
        if data == b'STOP':
            self.closed = True
            return
        value = json.loads(data[2:2 + int.from_bytes(data[:2], 'big')])
        mac = value.pop('mac')
        if (mac != hmac.new(self.key, self.DOMAIN + b'FROM_BOOTSTRAP\0' + topology._canonical(value),
                            hashlib.sha256).hexdigest() or value['sequence'] != self.received + 1):
            raise AssertionError('literal child received an unauthenticated command')
        self.received = value['sequence']
        payload = value['payload']
        if value['kind'] == 'PROXY_CURRENT':
            index = self.reports; self.reports += 1
            rows = self.report_rows(index) if self.report_rows else self.rows()
            self.send('PROXY_CURRENT', dict(requestId=payload['requestId'],
                requestSequence=value['sequence'], observation=self.record('CURRENT', rows)))
            if self.on_report: self.on_report(index)
        else:
            self.closed = True
            self.send('PROXY_TERMINAL', dict(requestId=payload['requestId'],
                requestSequence=value['sequence'], runtimeId=self.runtime_id, code='COMPLETE',
                usedBytes=0, cleanupStatus='PROVEN', failedAtMonotonicMs=self.clock.sample()[1]))

    def read(self, owned, remaining_ms):
        if self.queue: return self.queue.pop(0)
        raise confinement.ConfinementError('CHANNEL_EOF' if self.closed else 'ROLE_START_FAILED')


# A serving PROXY inventory: the listener and the STOP selector over FD3/FD4.
LITERAL_PROXY_ROWS = (
    dict(fd=5, kind='PROXY_LISTENER', device='8', inode='800', flags=2050, tfds=[]),
    dict(fd=6, kind='PROXY_STOP_SELECTOR', device='16', inode='1066', flags=2, tfds=[3, 4]),
)


LITERAL_PROXY_KEY, LITERAL_PROXY_CHILD, LITERAL_PROXY_PIPE = bytes([10]) * 32, '7' * 32, '8' * 32


def literal_proxy_client(owned, binding, clock, budget=None):
    """A fresh bootstrap-side client on the literal child's original pipe pair."""
    policy = proxy.qualify_composition_proxy(binding, child=owned,
        pipe=(owned.command, owned.result), child_id=LITERAL_PROXY_CHILD,
        pipe_id=LITERAL_PROXY_PIPE, channel_key=LITERAL_PROXY_KEY,
        admission_policy=proxy_policy(), cleanup_budget=budget or topology.CleanupBudget(clock),
        provenance_validator=lambda c, p: c is owned and p == (owned.command, owned.result))
    return proxy.ProxyCompositionClient(policy, clock)


def literal_proxy_authority(confinement_fixture, rows=LITERAL_PROXY_ROWS, *, binding, clock,
                            budget=None):
    """A ProxyChildAuthority over a literal child: the composition's own construction order."""
    handoff, kernel, active, table = literal_runtime_role(
        confinement_fixture, 'PROXY', 'SERVICE', None, rows, bind=False)
    owned = handoff._owned
    key, child_id, pipe_id = LITERAL_PROXY_KEY, LITERAL_PROXY_CHILD, LITERAL_PROXY_PIPE
    child = LiteralProxyChild(table, active, binding, child_id, pipe_id, key, clock)
    kernel.write_proxy_frame, kernel.read_proxy_frame = child.write, child.read
    authority = topology.ProxyChildAuthority(handoff, literal_proxy_client(owned, binding, clock, budget),
                                             kernel, binding, seal=topology._PROXY_CHILD_SEAL)
    kernel.bind_runtime_owner(handoff, 'SERVICE', authority, child_id, pipe_id, 1)
    active['fds'] = sorted(table)
    child.ready(); authority._ready()
    return authority, child, handoff, kernel, active, table


_SHARED_CONFINEMENT_FIXTURE = []


def shared_confinement_fixture():
    """confinement_test loaded once as an inert literal-fixture module."""
    if not _SHARED_CONFINEMENT_FIXTURE:
        module = load('task11_event_confinement_fixture', 'tests/unit/confinement_test.py')
        module.c = confinement
        module.RUN = RUN
        _SHARED_CONFINEMENT_FIXTURE.append(module)
    return _SHARED_CONFINEMENT_FIXTURE[0]


class TopologyTests(unittest.TestCase):
    def test_v1_composition_handoff_requires_complete_proxy_runtime_inventory(self):
        expected = authority()
        binding = confinement.CompositionBinding(
            1, RUN, MANIFEST, CONFIG, 'd' * 64, 1, 190)
        base = topology._payload(snapshot(probes=tuple(composition_result(identifier) for identifier in PROBES)),
                                 expected, (100, 10), (100, 10), composition=True)
        _, handoffs = launches_and_handoffs()
        runtime = []
        for index, (role, handoff) in enumerate(zip(confinement.UIDS, handoffs)):
            rows = [dict(fd=fd,kind='NULL' if fd < 3 else 'COMMAND' if fd == 3 else 'RESULT',
                         device='1',inode=str(100 + fd + index * 10),flags=0,
                         ownerId=('%x' % (index * 5 + fd + 1))[-1] * 32,
                         acquiredGeneration=1)
                    for fd in range(5)]
            if role != 'PROXY':   # Task 23 (ruling S2-R107 D1): each Node role's 14 measured M12 rows
                rows.extend(dict(fd=fd, kind=kind, device=device, inode=inode, flags=flags,
                                 ownerId='%032x' % (0xd00 + fd), acquiredGeneration=1)
                            for fd, kind, device, inode, flags in shared_confinement_fixture().m12_wire())
            runtime.append(dict(role=role,childId=('%x' % (index + 1)) * 32,
                pipeId=('%x' % (index + 5)) * 32,
                lifecycle='SERVICE' if role in ('CONTROLLER','PROXY') else 'WAITING',
                inheritedFDs=[0,1,2,3,4],currentFDs=rows))
        payload = dict(base, composition=dict(binding=binding.to_record(),
            probeEpochDigest='e' * 64, fixtureInventoryDigest='f' * 64,
            eventCheckpoint=dict(binding=binding.to_record(), generation=1,
                sequence=1, sourceIdentity='a' * 32, lostCount=0),
            proxyRuntimeId='b' * 32, roleRuntime=runtime))
        def wire(value):
            mac = hmac.new(admission_key(expected.capability), topology.BOOTSTRAP_HANDOFF_DOMAIN +
                topology._canonical(value), hashlib.sha256).hexdigest()
            return topology._canonical({'mac':mac,'payload':value,'version':2}).decode('ascii')
        with self.assertRaises(topology.TopologyError):
            topology.verify_bootstrap_handoff_v1(wire(payload), expected, binding)
        runtime[3]['currentFDs'].append(dict(fd=5,kind='PROXY_LISTENER',device='1',
            inode='999',flags=0,ownerId='9' * 32,acquiredGeneration=1))
        self.assertEqual(topology.verify_bootstrap_handoff_v1(
            wire(payload), expected, binding), payload)
        payload['composition']['eventCheckpoint']['lostCount'] = True
        with self.assertRaises(topology.TopologyError):
            topology.verify_bootstrap_handoff_v1(wire(payload), expected, binding)

    def install_events(self, native=None):
        native = native or EventNative()
        budget = topology.CleanupBudget(clock=Clock((100, 10), (100, 10), (100, 10)))
        owner = topology.LinuxBootstrapEventSource.install(
            event_binding(), topology.qualify_offline_event_native(native), budget, expected_kills=())
        return owner, native, budget

    def test_v1_event_source_installed_before_first_snapshot(self):
        native = EventNative(); timeline = []
        original = native.retain_pending
        def visible(kind): timeline.append(('retain', kind)); return original(kind)
        native.retain_pending = visible
        owner, native, _ = self.install_events(native)
        timeline.append(('snapshot', owner.barrier().to_record()['sequence']))
        self.assertEqual([kind for action, kind in timeline if action == 'retain'],
                         ['AUDIT', 'ROUTE', 'UEVENT', 'INOTIFY', 'WAKEUP'])
        self.assertEqual(timeline[-1][0], 'snapshot')
        self.assertEqual(len(native.opened), 5)

    def test_v1_transient_listener_and_unix_creation_latch(self):
        for endpoint in ('inet', 'unix'):
            owner, native, _ = self.install_events()
            native.events += [native.message('AUDIT', audit_event(7, syscall=200)),
                              native.message('AUDIT', audit_sockaddr(7, endpoint)),
                              native.message('AUDIT', audit_nlmsg(1320, b'audit(1.000:7): end'))]
            with self.subTest(endpoint=endpoint), self.assertRaisesRegex(
                    topology.TopologyError, '^EVENT_DRIFT$'):
                owner.barrier()

    def test_v1_event_loss_overflow_death_fail_closed(self):
        records = (
            lambda n: n.message('AUDIT', b'', flags=topology._EVENT_TRUNCATED),
            lambda n: n.message('ROUTE', b'', flags=topology._EVENT_ENOBUFS),
            lambda n: n.message('INOTIFY', struct.pack('<iIII', -1, 16384, 0, 0)),
            lambda n: n.message('UEVENT', b'ACTION=add\0SEQNUM=9\0'),
            lambda n: n.message('SOURCE_DIED', b'AUDIT'),
        )
        for make in records:
            owner, native, _ = self.install_events(); native.events.append(make(native))
            with self.subTest(make=make), self.assertRaises(topology.TopologyError): owner.barrier()
            with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
                owner.barrier()

    def test_v1_event_pending_group_cannot_pass_barrier(self):
        owner, native, _ = self.install_events()
        native.events.append(native.message('AUDIT', audit_event(20, syscall=93)))
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
            owner.barrier()
        owner, native, _ = self.install_events()
        native.events.append(('AUDIT', 0, 10, audit_event(21, syscall=93), 0))
        native.mono = 1011
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()

    def test_v1_audit_healthy_status_changed_list_rules_denied(self):
        owner, native, _ = self.install_events(); native.rules_changed = True
        with self.assertRaisesRegex(topology.TopologyError, '^AUDIT_RULES_DENIED$'):
            owner.barrier()

    def test_v1_all_fixed_audit_syscalls_require_complete_original_attribution(self):
        fixed = (33, 39, 40, 41, 51, 93, 94, 97, 200, 201, 220, 221,
                 268, 281, 435)
        for serial, syscall in enumerate(fixed, 1):
            owner, native, _ = self.install_events()
            rows = [native.message('AUDIT', audit_event(
                serial, syscall=syscall, exit_code=700 if syscall in (220, 435) else 0))]
            if syscall == 200:
                rows.append(native.message('AUDIT', audit_sockaddr(serial, 'inet')))
            rows.append(native.message('AUDIT', audit_nlmsg(1320, ('audit(1.000:%d): end' % serial).encode('ascii'))))
            native.events.extend(rows)
            if syscall == 93:
                # P58: exit ends one thread of an attributed role (pid= is the
                # tgid); it adds no event. exit_group (94) still ends the role.
                with self.subTest(syscall=syscall):
                    self.assertEqual(owner.barrier().generation, 1)
                continue
            with self.subTest(syscall=syscall), self.assertRaisesRegex(
                    topology.TopologyError, '^(EVENT_DRIFT|EVENT_SOURCE_TERMINAL)$'):
                owner.barrier()
        for fault in ('foreign', 'missing-pid', 'duplicate-syscall',
                      'missing-sockaddr', 'contradictory-exit',
                      'nonzero-return'):
            owner, native, _ = self.install_events(); serial = 80
            if fault == 'missing-pid':
                raw = audit_nlmsg(1300, b'audit(1.000:80): arch=c00000b7 syscall=40 success=yes exit=0 a0=0 '
                    b'a1=0 a2=0 a3=0 items=0 ppid=1')
            else:
                raw = audit_event(serial, syscall=200 if fault == 'missing-sockaddr' else 40,
                                  pid=999 if fault == 'foreign' else 500,
                                  exit_code=(-1 if fault == 'contradictory-exit'
                                             else 1 if fault == 'nonzero-return'
                                             else 0))
            native.events.append(native.message('AUDIT', raw))
            if fault == 'duplicate-syscall':
                native.events.append(native.message('AUDIT', raw))
            native.events.append(native.message('AUDIT', audit_nlmsg(1320, b'audit(1.000:80): end')))
            with self.subTest(fault=fault), self.assertRaisesRegex(
                    topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
                owner.barrier()
        owner, native, _ = self.install_events()
        native.events.extend((native.message('AUDIT', audit_nlmsg(1300, b'audit(1.000:81): arch=c00000b7 syscall=40 success=no '
                       b'exit=-1 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=500')),
            native.message('AUDIT', audit_nlmsg(1320, b'audit(1.000:81): end'))))
        self.assertEqual(owner.barrier().binding, event_binding())

    def test_v1_audit_stream_demux_and_fence_records_precede_checkpoint(self):
        class Interleaved(EventNative):
            def audit_request(self, owner, request, sequence):
                values = list(super().audit_request(owner, request, sequence))
                if request == 'HEALTH' and not getattr(self, 'injected', False):
                    self.injected = True
                    values[0:0] = [self.message('AUDIT', audit_event(90, syscall=40)),
                        self.message('AUDIT', audit_nlmsg(1320, b'audit(1.000:90): end'))]
                return tuple(values)
        with self.assertRaisesRegex(topology.TopologyError,
                                    '^(EVENT_DRIFT|EVENT_SOURCE_TERMINAL)$'):
            self.install_events(Interleaved())

        class FenceArrival(EventNative):
            def delivery_barrier(self, owners, wakeup, selector):
                rows = (self.message('AUDIT', audit_event(91, syscall=40)),
                        self.message('AUDIT', audit_nlmsg(1320, b'audit(1.000:91): end')))
                return topology.qualify_offline_fence_records(rows, True)
        owner, _, _ = self.install_events(FenceArrival())
        with self.assertRaisesRegex(topology.TopologyError,
                                   '^(EVENT_DRIFT|EVENT_SOURCE_TERMINAL)$'):
            owner.barrier()

    def test_v1_final_all_source_fence_closes_every_post_health_window(self):
        def event(native, source):
            if source == 'ROUTE':
                return native.message(
                    source, topology._event_nlmsg(16, 0, b'\0' * 16))
            if source == 'UEVENT':
                return native.message(source, b'ACTION=change\0SEQNUM=1\0')
            if source == 'INOTIFY':
                return native.message(source, struct.pack('<iIII', 2, 2, 0, 0))
            return native.message('ROLE', b'BROWSER')
        for request_count in (5, 6):
            for source in ('ROUTE', 'UEVENT', 'INOTIFY', 'ROLE'):
                class PostHealthArrival(EventNative):
                    def __init__(self):
                        super().__init__(); self.request_count = 0
                    def audit_request(self, owner, request, sequence):
                        self.request_count += 1
                        if self.request_count == request_count:
                            self.events.append(event(self, source))
                        return super().audit_request(owner, request, sequence)
                owner, _, _ = self.install_events(PostHealthArrival())
                with self.subTest(request_count=request_count, source=source), \
                        self.assertRaisesRegex(topology.TopologyError,
                            '^(EVENT_DRIFT|EVENT_SOURCE_TERMINAL)$'):
                    owner.barrier()

    def test_v1_pending_caps_are_aggregate_across_groups_and_barriers(self):
        owner, native, _ = self.install_events()
        native.events.append(native.message('AUDIT', audit_event(1, syscall=93)))
        native.events.extend(native.message('AUDIT', audit_aux(1)) for _ in range(127))
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
            owner.barrier()
        native.events.append(native.message('AUDIT', audit_event(2, syscall=93)))
        native.events.extend(native.message('AUDIT', audit_aux(2)) for _ in range(127))
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
            owner.barrier()
        native.events.append(native.message('AUDIT', audit_aux(2)))
        with self.assertRaisesRegex(topology.TopologyError,
                                   '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()

        owner, native, _ = self.install_events()
        native.events.append(native.message('AUDIT', audit_event(3, syscall=93)))
        native.events.extend(native.message('AUDIT', audit_aux(3, size=65000))
                             for _ in range(17))
        with self.assertRaisesRegex(topology.TopologyError,
                                   '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()

    def test_v1_cleanup_clamps_zero_smaller_and_expired_shared_allowance(self):
        class AllowanceNative(EventNative):
            def __init__(self): super().__init__(); self.allowances = []
            def close_owned(self, owner, remaining_ms):
                self.allowances.append(remaining_ms)
                return super().close_owned(owner, remaining_ms)
            def cleanup_pending(self, token, remaining_ms):
                self.allowances.append(remaining_ms)
                return super().cleanup_pending(token, remaining_ms)
        owner, native, _ = self.install_events(AllowanceNative())
        self.assertEqual(owner.stop_owned(0)['status'], 'TIMEOUT')
        self.assertTrue(native.allowances)
        self.assertTrue(all(value == 0 for value in native.allowances))
        self.assertEqual(owner.stop_owned(60000)['status'], 'TIMEOUT')

        # An earlier terminal event started the one shared end (C1); tests no
        # longer write its deadline directly.
        owner, native, budget = self.install_events(AllowanceNative())
        budget.start_terminal(); budget.clamp_end(1000)
        self.assertEqual(owner.stop_owned(7)['status'], 'STOPPED')
        self.assertTrue(all(0 <= value <= 7 for value in native.allowances))
        self.assertLessEqual(budget.deadline, 17)

        for expired in ('monotonic', 'real'):
            with self.subTest(expired=expired):
                owner, native, budget = self.install_events(AllowanceNative())
                budget.start_terminal()
                if expired == 'monotonic': budget.clamp_end(10)
                else: budget._real = lambda: budget.real_deadline
                self.assertEqual(owner.stop_owned(50)['status'], 'TIMEOUT')
                self.assertTrue(all(value == 0 for value in native.allowances))

    def test_v1_cleanup_requires_exact_original_descriptor_closed_facts(self):
        class BrokenClose(EventNative):
            def __init__(self, fault): super().__init__(); self.fault = fault
            def close_owned(self, owner, remaining_ms):
                if self.fault == 'substitute':
                    replacement = EventFD(self, 'SUBSTITUTE', 99)
                    replacement.closed = True; self.closed.append(replacement)
                    return None
                self.closed.append(owner)
                if self.fault == 'false-return': return False
                if self.fault == 'live': return object()
                if self.fault == 'partial-wakeup' and isinstance(owner, EventPipe):
                    owner.filenos = lambda: (-1, owner.write_fd)
                    return None
                owner.closed = True
                if self.fault == 'observation' and isinstance(owner, EventFD):
                    owner.fileno = lambda: (_ for _ in ()).throw(RuntimeError('fact'))
        for fault in ('false-return', 'live', 'substitute',
                      'partial-wakeup', 'observation'):
            owner, native, _ = self.install_events(BrokenClose(fault))
            receipt = owner.stop_owned(1000)
            with self.subTest(fault=fault):
                self.assertEqual(receipt['status'], 'TIMEOUT')
                self.assertEqual(owner.stop_owned(1000)['status'], 'TIMEOUT')
                self.assertTrue(native.closed)

    def test_v1_audit_empty_main_backlog_pending_delivery_unavailable(self):
        owner, native, _ = self.install_events(EventNative(fence=False))
        self.assertEqual(native.health_backlog, 0)
        with self.assertRaisesRegex(topology.TopologyError,
                                   '^NATIVE_EVENT_BARRIER_UNAVAILABLE$'):
            owner.barrier()

    def test_v1_list_rules_incomplete_foreign_or_oversized_denied(self):
        for fault in ('incomplete', 'foreign', 'oversized'):
            native = EventNative(); original = native.audit_rules
            def bad(owner, sequence, fault=fault):
                rows = list(original(owner, sequence))
                if fault == 'incomplete': rows.pop()
                elif fault == 'foreign': rows[0] = (42, rows[0][1], rows[0][2])
                else: rows = rows[:1] * 17 + rows[-1:]
                return tuple(rows)
            native.audit_rules = bad
            with self.subTest(fault=fault), self.assertRaisesRegex(
                    topology.TopologyError, '^AUDIT_RULES_DENIED$'):
                self.install_events(native)

    def test_v1_source_specific_sequence_and_coalescing_limits(self):
        owner, native, _ = self.install_events()
        native.events += [
            native.message('ROUTE', topology._event_nlmsg(16, 0, b'\x00' * 16)),
            native.message('ROUTE', topology._event_nlmsg(20, 0, b'\x00' * 8)),
            native.message('INOTIFY', struct.pack('<iIII', 2, 2, 0, 0)),
            native.message('INOTIFY', struct.pack('<iIII', 2, 2, 0, 0)),
        ]
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_DRIFT$'): owner.barrier()
        owner, native, _ = self.install_events()
        native.events += [native.message('UEVENT', b'ACTION=change\0SEQNUM=4\0'),
                          native.message('UEVENT', b'ACTION=change\0SEQNUM=6\0')]
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()

    def test_v1_event_fd_inventory_never_reaches_roles(self):
        owner, native, _ = self.install_events()
        self.assertEqual(owner.descriptor_count, 4)
        self.assertEqual(owner.wakeup_descriptor_count, 2)
        self.assertEqual(tuple(fd for launch in authority().role_launches
                               for fd in (item.fd for item in launch.fds)),
                         tuple(fd for _ in authority().role_launches for fd in range(5)))
        self.assertFalse(hasattr(owner.selector, 'fileno'))

    def test_v1_event_setup_failure_keeps_typed_cleanup(self):
        native = EventNative(fail_at='INOTIFY')
        with self.assertRaises(topology.TopologyError) as raised:
            self.install_events(native)
        self.assertTrue(hasattr(raised.exception, 'cleanup'))
        receipt = raised.exception.cleanup.stop_owned(60000)
        self.assertIn(receipt['status'], ('STOPPED', 'TIMEOUT'))
        self.assertEqual(receipt['runId'], RUN)
        self.assertGreaterEqual(len(native.closed), 4)

    def test_v1_current_roles_use_real_observer_and_proxy_inventory(self):
        confinement_fixture = load(
            'task8_event_current_confinement_fixture',
            'tests/unit/confinement_test.py')
        confinement_fixture.c = confinement
        confinement_fixture.RUN = RUN
        binding = event_binding()
        authority, child, proxy_handoff, proxy_kernel, proxy_active, _ = literal_proxy_authority(
            confinement_fixture, binding=binding, clock=Clock())
        runtime_owners = {role: object() for role in confinement.UIDS}
        runtime_owners['PROXY'] = authority
        handoffs, controls = [], {}
        for role, lifecycle in zip(confinement.UIDS,
                ('SERVICE', 'WAITING', 'WAITING', 'SERVICE')):
            if role == 'PROXY':
                handoffs.append(proxy_handoff); controls[role] = (proxy_kernel, proxy_active)
                continue
            handoff, kernel, active, _ = literal_runtime_role(
                confinement_fixture, role, lifecycle, runtime_owners[role])
            handoffs.append(handoff); controls[role] = (kernel, active)
        before = topology.observe_current_roles(
            tuple(handoffs), runtime_owners, authority, binding)
        self.assertEqual([row['lifecycle'] for row in before],
                         ['SERVICE', 'WAITING', 'WAITING', 'SERVICE'])
        self.assertEqual([row['kind'] for row in before[3]['currentFDs']][5:],
                         ['PROXY_LISTENER', 'PROXY_STOP_SELECTOR'])
        # Each composed PROXY observation is one bracketed pair of child reports.
        self.assertEqual(child.reports, 2)

        # Task 6 already proves only its completed original preparation can
        # reach this private transition. Exercise that authored transition,
        # then require the composed helper to derive BROWSER_ACTIVE.
        browser = handoffs[1]; kernel = controls['BROWSER'][0]
        preparation = object.__new__(confinement.BootstrapBrowserPreparation)
        roles = types.SimpleNamespace(_preparation=preparation)
        object.__setattr__(preparation, '_roles', roles)
        object.__setattr__(preparation, '_child', browser)
        object.__setattr__(preparation, '_committed', True)
        kernel._commit_browser_runtime(preparation)
        after = topology.observe_current_roles(
            tuple(handoffs), runtime_owners, authority, binding)
        self.assertEqual(after[1]['lifecycle'], 'BROWSER_ACTIVE')
        self.assertEqual(after[3], before[3])

        controls['BROWSER'][1]['fds'].append(19)   # Task 23: above BROWSER's 14 measured rows (FD5..18)
        with self.assertRaisesRegex(topology.TopologyError,
                '^NATIVE_CURRENT_INVENTORY_UNAVAILABLE$'):
            topology.observe_current_roles(
                tuple(handoffs), runtime_owners, authority, binding)
        controls['BROWSER'][1]['fds'].pop()
        substituted = dict(runtime_owners); substituted['PROXY'] = object()
        with self.assertRaisesRegex(topology.TopologyError, '^ROLE_DENIED$'):
            topology.observe_current_roles(
                tuple(handoffs), substituted, authority, binding)
        # R11: anything but the child authority (an in-process owner included) is denied.
        for candidate in (object(), substituted['PROXY']):
            with self.assertRaisesRegex(topology.TopologyError, '^ROLE_DENIED$'):
                topology.observe_current_roles(
                    tuple(handoffs), dict(runtime_owners, PROXY=candidate), candidate, binding)
        self.assertEqual(topology.observe_current_roles(
            tuple(handoffs), runtime_owners, authority, binding)[3], before[3])

    def test_v1_browser_family_event_reservation_is_nominal_ordered_and_one_use(self):
        confinement_fixture = load(
            'task8_event_reservation_confinement_fixture',
            'tests/unit/confinement_test.py')
        confinement_fixture.c = confinement
        confinement_fixture.RUN = RUN
        binding = event_binding()
        proxy_authority, child, _, _, _, _ = literal_proxy_authority(
            confinement_fixture, binding=binding, clock=Clock())
        runtime_owners = {role: object() for role in confinement.UIDS}
        runtime_owners['PROXY'] = proxy_authority
        browser, _, _, _ = literal_runtime_role(
            confinement_fixture, 'BROWSER', 'WAITING',
            runtime_owners['BROWSER'])

        def event_owner():
            native = EventNative()
            del native.audit_role_pids[501]
            native.audit_role_pids[300] = 'BROWSER'
            budget = topology.CleanupBudget(clock=Clock(
                (100, 10), (100, 10), (100, 10), (100, 10),
                (100, 10), (100, 10), (100, 10), (100, 10)))
            value = topology.LinuxBootstrapEventSource.install(
                binding, topology.qualify_offline_event_native(native), budget, expected_kills=())
            return value, native

        def group(native, serial, syscall, pid, ppid, exit_code,
                  argument0='0'):
            return (native.message('AUDIT', audit_event(serial, syscall,
                pid=pid, ppid=ppid, exit_code=exit_code,
                argument0=argument0)),
                native.message('AUDIT', audit_nlmsg(1320, ('audit(1.000:%d): end' % serial).encode())))

        source, native = event_owner()
        self.assertTrue(hasattr(source, 'reserve_browser_transition'))
        reservation = source.reserve_browser_transition(
            binding, 1, browser, runtime_owners['BROWSER'], proxy_authority)
        source.commit_browser_transition(reservation)
        # Reservation and commit each observed the child through one bracket.
        self.assertEqual(child.reports, 4)
        native.events.extend(group(native, 101, 220, 300, 1, 2))
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
            source.barrier()
        # Task 11 (P18): no EXIT phase. The pinned-Chromium exec moves the
        # transition to ACTIVE, which a barrier publishes.
        native.events.extend(exec_group(native, 102, pid=600, ppid=300))
        checkpoint = source.barrier()
        self.assertEqual(source._browser_transition['phase'], 'ACTIVE')
        self.assertEqual(checkpoint.generation, 1)

        source, native = event_owner()
        native.events.extend(group(native, 104, 220, 300, 1, 601))
        with self.assertRaisesRegex(topology.TopologyError,
                                   '^EVENT_SOURCE_TERMINAL$'):
            source.barrier()

        for fault in ('mismatch', 'out-of-order', 'extra', 'replay'):
            source, native = event_owner()
            reservation = source.reserve_browser_transition(
                binding, 1, browser, runtime_owners['BROWSER'], proxy_authority)
            source.commit_browser_transition(reservation)
            if fault == 'replay':
                with self.assertRaisesRegex(topology.TopologyError,
                                           '^EVENT_SOURCE_TERMINAL$'):
                    source.commit_browser_transition(reservation)
                continue
            values = {'mismatch': (105, 220, 301, 1, 602),
                      'out-of-order': (106, 221, 300, 1, 0),
                      'extra': (107, 40, 300, 1, 0)}[fault]
            native.events.extend(group(native, *values))
            with self.assertRaisesRegex(topology.TopologyError,
                                       '^EVENT_SOURCE_TERMINAL$'):
                source.barrier()

        source, _ = event_owner()
        with self.assertRaisesRegex(topology.TopologyError,
                                   '^EVENT_SOURCE_TERMINAL$'):
            source.reserve_browser_transition(
                binding, 2, browser, runtime_owners['BROWSER'], proxy_authority)
        for fault in ('binding', 'role-owner', 'runtime-owner', 'proxy-owner'):
            source, _ = event_owner()
            values = dict(binding=binding, handoff=browser,
                runtime=runtime_owners['BROWSER'], proxy=proxy_authority)
            if fault == 'binding':
                values['binding'] = dataclasses.replace(binding, epoch=2)
            elif fault == 'role-owner':
                values['handoff'] = dataclasses.replace(browser)
            elif fault == 'runtime-owner':
                values['runtime'] = object()
            else: values['proxy'] = object()
            with self.subTest(fault=fault), self.assertRaisesRegex(
                    topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
                source.reserve_browser_transition(values['binding'], 1,
                    values['handoff'], values['runtime'], values['proxy'])
        # The PROXY report changed between reservation and commit: never consumed.
        source, _ = event_owner()
        reservation = source.reserve_browser_transition(
            binding, 1, browser, runtime_owners['BROWSER'], proxy_authority)
        child.table[6]['flags'] = 3
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            source.commit_browser_transition(reservation)
        self.assertFalse(reservation._used)
        first, _ = event_owner(); second, _ = event_owner()
        other, _, _, _, _, _ = literal_proxy_authority(
            confinement_fixture, binding=binding, clock=Clock())
        reservation = first.reserve_browser_transition(
            binding, 1, browser, runtime_owners['BROWSER'], other)
        with self.assertRaisesRegex(topology.TopologyError,
                                   '^EVENT_SOURCE_TERMINAL$'):
            second.commit_browser_transition(reservation)

    # --- Task 11: event literals, the Chromium launch family and E-1b ---------
    def browser_source(self, *, commit=True, launch=False):
        """An installed event source over the literal BROWSER child (root pid
        300; CONTROLLER 500, VERIFIER 502, PROXY 503). commit reserves and
        commits the transition; launch then observes the pinned launch (root
        clones 600, 600 execs confinement.CHROME), so the transition is ACTIVE."""
        fixture = shared_confinement_fixture()
        binding = event_binding()
        proxy_authority, _, _, _, _, _ = literal_proxy_authority(
            fixture, binding=binding, clock=Clock())
        runtime_owners = {role: object() for role in confinement.UIDS}
        runtime_owners['PROXY'] = proxy_authority
        browser, _, _, _ = literal_runtime_role(
            fixture, 'BROWSER', 'WAITING', runtime_owners['BROWSER'])
        root = browser.attestation.pid
        self.assertEqual(root, 300)
        native = EventNative()
        del native.audit_role_pids[501]
        native.audit_role_pids[root] = 'BROWSER'
        source = topology.LinuxBootstrapEventSource.install(
            binding, topology.qualify_offline_event_native(native),
            topology.CleanupBudget(clock=Clock((100, 10))), expected_kills=())
        if commit:
            source.commit_browser_transition(source.reserve_browser_transition(
                binding, 1, browser, runtime_owners['BROWSER'], proxy_authority))
        if launch:
            native.events += audit_group(native, 101, 220, pid=root, ppid=1, exit_code=2)
            native.events += exec_group(native, 102, pid=600, ppid=root)
            try:
                source.barrier()
            except topology.TopologyError as error:
                self.fail('the observed pinned launch must reach ACTIVE, got %s' % error)
            self.assertEqual(source._browser_transition['phase'], 'ACTIVE')
        return source, native, root

    def assert_publishes(self, source):
        """The barrier publishes a checkpoint; any TopologyError is an assertion failure."""
        try:
            return source.barrier()
        except topology.TopologyError as error:
            self.fail('barrier must publish a checkpoint, got %s' % error)

    def assert_terminal(self, source, code='EVENT_SOURCE_TERMINAL'):
        with self.assertRaisesRegex(topology.TopologyError, '^%s$' % code):
            source.barrier()
        # Latched: every later barrier stays terminal.
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            source.barrier()

    def test_v1_enumerated_rule_built_independently_of_production_constant(self):
        values = coverage_values()
        enumerated = topology._parse_event_nlmsg(
            EventNative().audit_rules(None, 7)[0][2])[3]
        self.assertEqual(enumerated, coverage_audit_rule())
        # Every word of the production rule equals the coverage-built one (E2,
        # E4, E15 and every mask word).
        rule = topology._FIXED_AUDIT_RULE
        size, count = (coverage_value(name, values)
                       for name in ('AUDIT_BITMASK_SIZE', 'AUDIT_MAX_FIELDS'))
        words = struct.unpack('<III%dI%dI%dI%dII' % (size, count, count, count), rule)
        expected = struct.unpack('<III%dI%dI%dI%dII' % (size, count, count, count), enumerated)
        self.assertEqual(len(words), len(expected))
        for index, (got, want) in enumerate(zip(words, expected)):
            self.assertEqual(got, want, 'audit_rule_data word %d' % index)
        self.assertEqual(rule, enumerated)
        # The double never reads the production constant: a changed production
        # rule leaves the enumeration unchanged, so install sees changed rules.
        changed = bytearray(rule)
        changed[4:8] = struct.pack('<I', 0)
        with mock.patch.object(topology, '_FIXED_AUDIT_RULE', bytes(changed)):
            self.assertEqual(topology._parse_event_nlmsg(
                EventNative().audit_rules(None, 8)[0][2])[3], enumerated)
            with self.assertRaisesRegex(topology.TopologyError, '^AUDIT_RULES_DENIED$'):
                self.install_events()

    def test_v1_audit_unicast_framing_only_for_async_audit_records(self):
        # P62: the registered unicast receiver gets nlmsg_len without the header
        # (kernel/audit.c:2439, sent unrepaired at :715; only the multicast copy
        # is repaired, :819-832). Exactly that form is accepted for asynchronous
        # AUDIT records; replies and ROUTE keep nlmsg_len == len(data).
        text = audit_text(7, 200, pid=500, ppid=1, success='no', exit_code=-13).encode('ascii')

        def full(kind, payload, sequence=0):
            return struct.pack('<IHHII', 16 + len(payload), kind, 0, sequence, 0) + payload

        def bare(kind, payload, sequence=0):
            return struct.pack('<IHHII', len(payload), kind, 0, sequence, 0) + payload

        owner, native, _ = self.install_events()
        native.events += [native.message('AUDIT', audit_nlmsg(1300, text)),
                          native.message('AUDIT', audit_eoe(7))]
        before = owner.sequence
        self.assertEqual(self.assert_publishes(owner).sequence, before + 2)
        faults = {
            'audit-full-length': lambda n: [n.message('AUDIT', full(1300, text)),
                                            n.message('AUDIT', audit_eoe(7))],
            'audit-off-by-one': lambda n: [n.message('AUDIT', bare(1300, text)[:-1]),
                                           n.message('AUDIT', audit_eoe(7))],
            'route-bare-length': lambda n: [n.message('ROUTE', bare(16, b'\0' * 16))],
        }
        for fault, rows in faults.items():
            owner, native, _ = self.install_events()
            native.events += rows(native)
            with self.subTest(fault=fault):
                self.assert_terminal(owner)

        class BareReply(EventNative):  # a reply in the unicast event form
            def audit_health(self, owner, sequence):
                sender, observed, raw = super().audit_health(owner, sequence)
                return sender, observed, bare(1000, raw[16:], sequence)
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            self.install_events(BareReply())

        for form, expected in ((audit_nlmsg, None), (lambda k, p: full(k, p), 'EVENT_SOURCE_TERMINAL')):
            class Interleaved(EventNative):  # an async record inside a reply stream
                def audit_request(self, owner, request, sequence, form=form):
                    values = list(super().audit_request(owner, request, sequence))
                    if request == 'HEALTH' and not getattr(self, 'done', False):
                        self.done = True
                        values[0:0] = [self.message('AUDIT', form(1300, text)),
                                       self.message('AUDIT', form(1320, b'audit(1.000:7): '))]
                    return tuple(values)
            with self.subTest(interleaved=expected or 'accepted'):
                if expected is None:
                    owner, _, _ = self.install_events(Interleaved())
                    self.assertEqual(self.assert_publishes(owner).generation, 1)
                else:
                    with self.assertRaisesRegex(topology.TopologyError, '^%s$' % expected):
                        self.install_events(Interleaved())

    def test_v1_audit_serials_unique_within_window_not_ordered(self):
        # P63: serials are taken at the first log call and records are queued
        # later (kernel/auditsc.c:2522-2528, kernel/audit.c:2442), so N+1 may
        # arrive before N. A new serial is accepted once, within 1024 below the
        # highest seen; a repeat or an older serial is terminal.
        def group(native, serial):
            text = audit_text(serial, 40, pid=500, ppid=1, success='no', exit_code=-1)
            return [native.message('AUDIT', audit_nlmsg(1300, text.encode('ascii'))),
                    native.message('AUDIT', audit_eoe(serial))]

        owner, native, _ = self.install_events()
        native.events += group(native, 8) + group(native, 7)
        self.assertEqual(self.assert_publishes(owner).generation, 1)
        native.events += group(native, 2000)
        self.assertEqual(self.assert_publishes(owner).generation, 1)
        native.events += group(native, 976)  # exactly the window
        self.assertEqual(self.assert_publishes(owner).generation, 1)
        native.events += group(native, 975)
        self.assert_terminal(owner)
        for repeat in (8, 976):
            owner, native, _ = self.install_events()
            native.events += group(native, 8) + group(native, 2000) + group(native, 976)
            self.assert_publishes(owner)
            native.events += group(native, repeat)
            with self.subTest(repeat=repeat):
                self.assert_terminal(owner)

    def test_v1_audit_lost_counter_increase_latches_terminal(self):
        owner, native, _ = self.install_events()
        self.assertEqual(self.assert_publishes(owner).lostCount, 0)
        native.lost = 1
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()
        native.lost = 0  # a later healthy status cannot clear the latch
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()
        self.assertEqual(owner.generation, 2)
        native = EventNative(); native.lost = 3
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            self.install_events(native)

    def test_v1_async_audit_record_with_ack_flag_terminal(self):
        # A failed call would otherwise add no event, so the flag alone decides.
        text = audit_text(7, 200, pid=500, ppid=1, success='no', exit_code=-13)
        for flag in (4, 16):  # NLM_F_ACK, NLM_F_DUMP_INTR
            owner, native, _ = self.install_events()
            native.events += [native.message('AUDIT', audit_nlmsg(1300, text.encode('ascii'), flags=flag)),
                native.message('AUDIT', audit_eoe(7))]
            with self.subTest(flag=flag):
                self.assert_terminal(owner)
        owner, native, _ = self.install_events()
        native.events += [native.message('AUDIT', audit_nlmsg(1300, text.encode('ascii'))), native.message('AUDIT', audit_eoe(7))]
        self.assertEqual(self.assert_publishes(owner).generation, 1)

        class Interleaved(EventNative):
            def audit_request(self, owner, request, sequence):
                values = list(super().audit_request(owner, request, sequence))
                if request == 'HEALTH':
                    values.insert(0, self.message('AUDIT', audit_nlmsg(1300, text.encode('ascii'), flags=4)))
                return tuple(values)
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            self.install_events(Interleaved())

        class Acknowledged(EventNative):  # NLMSG_ERROR (2) in place of AUDIT_GET
            def audit_health(self, owner, sequence):
                return (0, self.mono, topology._event_nlmsg(2, sequence, bytes(20)))
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            self.install_events(Acknowledged())

    def test_v1_audit_get_reply_mask_is_zero_as_linux_sends_it(self):
        # P85 (Task 18 F3, review a I-1): Linux 6.8 builds the AUDIT_GET reply with
        # memset(&s, 0, sizeof(s)) (kernel/audit.c:1238) and sets every field except
        # mask (:1239-1250) before audit_send_reply (:1251), so a healthy reply's mask
        # word is 0. 31, the OR of AUDIT_STATUS_ENABLED..BACKLOG_LIMIT, is an AUDIT_SET
        # request mask, never a reply value.
        native = EventNative()
        self.assertEqual(struct.unpack_from('<I', native.audit_health(None, 1)[2], 16)[0], 0)
        try:
            owner, native, _ = self.install_events(native)
        except topology.TopologyError as error:
            self.fail('the kernel AUDIT_GET reply (mask 0) must install, got %s' % error)
        self.assertEqual(self.assert_publishes(owner).generation, 1)

        def masked(native, mask):
            original = native.audit_health
            def reply(owner, sequence):
                sender, observed, raw = original(owner, sequence)
                return sender, observed, topology._event_nlmsg(1000, sequence, struct.pack('<I', mask) + raw[20:])
            native.audit_health = reply
            return native
        for mask in (31, 1, 16):
            with self.subTest(at='install', mask=mask), self.assertRaisesRegex(
                    topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
                self.install_events(masked(EventNative(), mask))
            owner, native, _ = self.install_events()
            masked(native, mask)
            with self.subTest(at='barrier', mask=mask):
                self.assert_terminal(owner)

    def test_v1_boot_audit_kernel_record_accepted_once_first_before_install(self):
        # P86 (a) (Task 18 F4, review a I-2): with boot audit=1 the kernel holds its
        # AUDIT_KERNEL record and unicasts it to the first registered receiver ahead
        # of the main queue (audit_kernel_record). It is accepted at most once, only
        # as the first record after registration and before install completes, in the
        # exact 6.8 text, and adds no drift. Anything else is terminal.
        for name, records in (('serial 1', [audit_kernel_record(1)]),
                              ('epoch 0', [audit_kernel_record(3, seconds=0, millis=0)]),
                              ('RTC time', [audit_kernel_record(2, seconds=1732000000, millis=999)])):
            try:
                owner, native, _ = self.install_events(InstallRecords(records))
            except topology.TopologyError as error:
                self.fail('%s: the boot AUDIT_KERNEL record must install, got %s' % (name, error))
            with self.subTest(case=name):
                self.assertEqual(native.install_records, [])  # consumed during install
                checkpoint = self.assert_publishes(owner)
                self.assertEqual(checkpoint.generation, 1)
        # Its serial is taken (P63): a fresh serial still publishes; reusing it is terminal.
        owner, native, _ = self.install_events(InstallRecords([audit_kernel_record(1)]))
        native.events += audit_group(native, 2, 93, pid=500, ppid=1)
        self.assertEqual(self.assert_publishes(owner).generation, 1)
        owner, native, _ = self.install_events(InstallRecords([audit_kernel_record(1)]))
        native.events += audit_group(native, 1, 93, pid=500, ppid=1)
        self.assert_terminal(owner)

        def text(value):
            return audit_nlmsg(2000, value.encode('ascii'))

        def full(kind, payload):  # nlmsg_len counts the header: the reply/multicast form
            return struct.pack('<IHHII', 16 + len(payload), kind, 0, 0, 0) + payload
        body = 'state=initialized audit_enabled=1 res=1'
        install_terminal = {
            'second 2000': [audit_kernel_record(1), audit_kernel_record(2)],
            'repeated 2000': [audit_kernel_record(1), audit_kernel_record(1)],
            'not the first record': [audit_event(3, 93, pid=500), audit_eoe(3), audit_kernel_record(4)],
            'audit_enabled=0': [audit_kernel_record(1, enabled=0)],
            'audit_enabled=2': [audit_kernel_record(1, enabled=2)],
            'extra field': [audit_kernel_record(1, tail=' extra=1')],
            'trailing space': [audit_kernel_record(1, tail=' ')],
            'res=0': [text('audit(0.004:1): state=initialized audit_enabled=1 res=0')],
            'two-digit milliseconds': [text('audit(0.04:1): ' + body)],
            'leading-zero seconds': [text('audit(01.004:1): ' + body)],
            'serial 0': [text('audit(0.004:0): ' + body)],
            'other state': [text('audit(0.004:1): state=reset audit_enabled=1 res=1')],
            'full nlmsg_len (not the unicast form, P62)': [full(2000, ('audit(0.004:1): ' + body).encode('ascii'))],
        }
        for name, records in install_terminal.items():
            with self.subTest(case=name), self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
                self.install_events(InstallRecords(records))
        # After install completes any AUDIT_KERNEL record is terminal.
        owner, native, _ = self.install_events()
        native.events.append(native.message('AUDIT', audit_kernel_record(1)))
        self.assert_terminal(owner)
        owner, native, _ = self.install_events(InstallRecords([audit_kernel_record(1)]))
        native.events.append(native.message('AUDIT', audit_kernel_record(2)))
        self.assert_terminal(owner)

    def test_v1_anom_abend_always_terminal_role_abnormal_end(self):
        # P86 (c) (Task 18 F4): a core-dump-signal death anywhere logs a standalone
        # AUDIT_ANOM_ABEND (audit_anom_abend). It is complete on arrival and always
        # terminal ROLE_ABNORMAL_END: a deliberate classification (C10), so any crash of
        # any process, a Chromium helper included, ends the run.
        for name, pid in (('role pid', 501), ('unattributed pid', 9999)):
            owner, native, _ = self.install_events()
            native.events.append(native.message('AUDIT', audit_anom_abend(30, pid=pid)))
            with self.subTest(case=name):
                self.assert_terminal(owner, 'ROLE_ABNORMAL_END')
        owner, native, _ = self.install_events()
        native.events += [native.message('AUDIT', audit_event(40, 93, pid=500)),
                          native.message('AUDIT', audit_anom_abend(40))]
        with self.subTest(case='serial of a pending group'):
            self.assert_terminal(owner, 'ROLE_ABNORMAL_END')
        for name, records in (('first record during install', [audit_anom_abend(2)]),
                              ('after the boot record', [audit_kernel_record(1), audit_anom_abend(2)])):
            with self.subTest(case=name), self.assertRaisesRegex(topology.TopologyError, '^ROLE_ABNORMAL_END$'):
                self.install_events(InstallRecords(records))

    def test_v1_config_change_after_install_terminal_audit_config_changed(self):
        # P86 (b), after-install clause (Task 18 F4): once install completes no
        # configuration change is expected, so any AUDIT_CONFIG_CHANGE is terminal
        # AUDIT_CONFIG_CHANGED on arrival, standalone or inside a syscall group, and is
        # never left pending.
        bodies = ('op=set audit_backlog_limit=8192 old=256 auid=4294967295 ses=4294967295 res=1',
                  'op=set audit_pid=0 old=4242 auid=4294967295 ses=4294967295 res=1',
                  'auid=4294967295 ses=4294967295 op=remove_rule key=(null) list=4 res=1')
        for body in bodies:
            owner, native, _ = self.install_events()
            native.events.append(native.message('AUDIT', audit_config_change(50, body)))
            with self.subTest(body=body):
                self.assert_terminal(owner, 'AUDIT_CONFIG_CHANGED')
        owner, native, _ = self.install_events()
        native.events += [native.message('AUDIT', audit_config_change(51, bodies[0]))] + audit_group(native, 51, 93, pid=500, ppid=1)
        with self.subTest(case='inside a complete group'):
            self.assert_terminal(owner, 'AUDIT_CONFIG_CHANGED')
        # The classification precedes the P63 serial rules: a CONFIG_CHANGE that
        # reuses an install group's serial (seen) is still AUDIT_CONFIG_CHANGED.
        owner, native, _ = self.install_events()
        native.events.append(native.message('AUDIT', audit_config_change(INSTALL_SET_SERIAL, install_set_bodies(4242)[0])))
        with self.subTest(case='reusing a seen serial'):
            self.assert_terminal(owner, 'AUDIT_CONFIG_CHANGED')

    def test_v1_install_audit_set_bodies_derive_from_the_health_check_values(self):
        # P86(b'), P85 (Task 18 F4): the install's one AUDIT_SET carries the five
        # status fields the health check requires (enabled 1, failure 0, the receiver
        # pid, rate_limit 0, backlog_limit 256), and topology.py derives exactly the
        # kernel-format bodies written independently above (install_set_bodies,
        # INSTALL_RULE_BODIES).
        changes = topology._AUDIT_SET_CHANGES
        self.assertEqual([name for name, _, _ in changes], ['audit_enabled', 'audit_failure', 'audit_pid',
                                                            'audit_rate_limit', 'audit_backlog_limit'])
        status = struct.unpack('<11I', EventNative().audit_health(None, 1)[2][16:])
        self.assertEqual(tuple(4242 if new is None else new for _, new, _ in changes), status[1:6])
        for pid in (4242, 1, 4194304):
            with self.subTest(pid=pid):
                self.assertEqual(topology._install_config_bodies(pid),
                                 {0: install_set_bodies(pid), 1: INSTALL_RULE_BODIES})

    def test_v1_install_groups_are_exactly_the_owners_own_set_and_rule(self):
        # P86(b'), P88 (Task 18 F4): during install exactly the owner's two groups
        # are accepted, each complete by EOE: its CONFIG_CHANGE bodies in order and
        # count, one SYSCALL naming sendto with pid = the receiver and success=yes,
        # one PROCTITLE, nothing else. P63: either group may come first.
        pid, bodies = 4242, install_set_bodies(4242)
        set_rows = install_group(INSTALL_SET_SERIAL, bodies, exit_code=SET_REQUEST_BYTES)
        rule_rows = install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, exit_code=RULE_REQUEST_BYTES)
        accepted = {
            'in kernel order': set_rows + rule_rows,
            'ADD_RULE group first': rule_rows + set_rows,
            'records interleaved across serials': (set_rows[:5] + rule_rows[:1] + set_rows[5:6] + rule_rows[1:2]
                                                   + set_rows[6:] + rule_rows[2:]),
            'ADD_RULE on the lower serial': (install_group(INSTALL_RULE_SERIAL, bodies, exit_code=SET_REQUEST_BYTES)
                                             + install_group(INSTALL_SET_SERIAL, INSTALL_RULE_BODIES, exit_code=RULE_REQUEST_BYTES)),
        }
        for name, groups in accepted.items():
            try:
                owner, native, _ = self.install_events(InstallRecords(groups=groups))
            except topology.TopologyError as error:
                self.fail('%s: the install groups must install, got %s' % (name, error))
            with self.subTest(case=name):
                self.assertEqual(native.install_records, [])
                self.assertEqual(self.assert_publishes(owner).generation, 1)

        syscall_first = install_group(INSTALL_SET_SERIAL, bodies)
        terminal = {
            'wrong first SET body': install_group(INSTALL_SET_SERIAL, (bodies[0].replace('old=1', 'old=0'),) + bodies[1:]) + rule_rows,
            'wrong later SET body': install_group(INSTALL_SET_SERIAL, bodies[:1] + (bodies[1].replace('old=1', 'old=0'),) + bodies[2:]) + rule_rows,
            'wrong pid in the audit_pid body': install_group(INSTALL_SET_SERIAL, install_set_bodies(4243)) + rule_rows,
            'wrong ADD_RULE body': set_rows + install_group(INSTALL_RULE_SERIAL, (INSTALL_RULE_BODIES[0].replace('list=4', 'list=5'),), exit_code=RULE_REQUEST_BYTES),
            'SET bodies out of order': install_group(INSTALL_SET_SERIAL, (bodies[1], bodies[0]) + bodies[2:]) + rule_rows,
            'extra 1305 in the SET group': install_group(INSTALL_SET_SERIAL, bodies + bodies[4:]) + rule_rows,
            'extra 1305 in the ADD_RULE group': set_rows + install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES * 2, exit_code=RULE_REQUEST_BYTES),
            'missing 1305': install_group(INSTALL_SET_SERIAL, bodies[:4]) + rule_rows,
            'foreign SYSCALL pid': install_group(INSTALL_SET_SERIAL, bodies, pid=4243) + rule_rows,
            'SYSCALL pid of a role': install_group(INSTALL_SET_SERIAL, bodies, pid=501) + rule_rows,
            'sendmsg, not sendto': install_group(INSTALL_SET_SERIAL, bodies, syscall=211) + rule_rows,
            'write, not sendto': set_rows + install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, syscall=64, exit_code=RULE_REQUEST_BYTES),
            'failed send': install_group(INSTALL_SET_SERIAL, bodies, success='no', exit_code=-13) + rule_rows,
            'missing PROCTITLE': install_group(INSTALL_SET_SERIAL, bodies, proctitle=False) + rule_rows,
            'extra CWD record': install_group(INSTALL_SET_SERIAL, bodies, extra=[audit_nlmsg(1307, b'audit(1.000:600): cwd="/"')]) + rule_rows,
            'a second SYSCALL record': install_group(INSTALL_SET_SERIAL, bodies, extra=[syscall_first[5]]) + rule_rows,
            'SYSCALL before its CONFIG_CHANGE': [syscall_first[5]] + syscall_first[:5] + syscall_first[6:] + rule_rows,
            'a second SET group': set_rows + rule_rows + install_group(602, bodies),
            'standalone 1305 with another body': [audit_config_change(610, AUDIT_UNSET_SESSION + ' op=remove_rule key=(null) list=4 res=1')] + set_rows + rule_rows,
            'CONFIG_CHANGE inside a role syscall group': ([audit_event(7, 40, pid=500, success='no', exit_code=-1),
                                                           audit_config_change(7, bodies[0]), audit_eoe(7)] + set_rows + rule_rows),
        }
        for name, groups in terminal.items():
            with self.subTest(case=name), self.assertRaisesRegex(topology.TopologyError, '^AUDIT_CONFIG_CHANGED$'):
                self.install_events(InstallRecords(groups=groups))

    def test_p90_install_group_fields_exact_offline(self):
        # Task 23 (S2-R107 D5; M09): the same pinned SYSCALL and PROCTITLE fields over the offline double (its audit
        # descriptor 10, receiver 4242, no AUDIT_EXECVE): admitted as the owner sent them, a1 any value, and every
        # other value in either group AUDIT_CONFIG_CHANGED.
        try:
            self.install_events(InstallRecords(groups=p90_records(0, 4242, execve=False)))
            for index in (0, 1):
                self.install_events(InstallRecords(groups=p90_records(index, 4242, execve=False, a1='7fff12345678')))
        except topology.TopologyError as error:
            self.fail('the owner\'s own install groups must install, got %s' % error)
        for index in (0, 1):
            for name, change in p90_mutations(index, OFFLINE_AUDIT_FD):
                with self.subTest(group=index, field=name), \
                        self.assertRaisesRegex(topology.TopologyError, '^AUDIT_CONFIG_CHANGED$'):
                    self.install_events(InstallRecords(groups=p90_records(index, 4242, execve=False, **change)))

    def keep_drain_open(self, owner, native, until):
        """Barriers every 100 ms (inside the health interval) while the install
        drain is open: each is EVENT_PENDING, never a checkpoint, never terminal."""
        while native.mono + 100 <= until:
            with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
                owner.barrier()
            native.mono += 100

    def test_v1_install_drain_waits_for_both_groups_within_the_bound(self):
        # P87 (Task 18 F4): install completes only after both groups (and at most one
        # boot record) were consumed. A group may complete after install returns,
        # inside the drain; a group still missing or open at the 1000 ms bound is
        # terminal EVENT_INSTALL_INCOMPLETE.
        set_rows = install_group(INSTALL_SET_SERIAL, install_set_bodies(4242), exit_code=SET_REQUEST_BYTES)
        rule_rows = install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, exit_code=RULE_REQUEST_BYTES)
        for name, during, after in (('ADD_RULE group after install', set_rows, rule_rows),
                                    ('both groups after install', [], set_rows + rule_rows),
                                    ('ADD_RULE EOE after install', set_rows + rule_rows[:-1], rule_rows[-1:])):
            try:
                owner, native, _ = self.install_events(InstallRecords(groups=during))
            except topology.TopologyError as error:
                self.fail('%s: install must return into the drain, got %s' % (name, error))
            with self.subTest(case=name):
                self.keep_drain_open(owner, native, 910)
                native.events += [native.message('AUDIT', row) for row in after]
                self.assertEqual(self.assert_publishes(owner).generation, 1)
                # Install completed: a later CONFIG_CHANGE is terminal (P86 b).
                native.events += [native.message('AUDIT', audit_config_change(620, install_set_bodies(4242)[0]))]
                self.assert_terminal(owner, 'AUDIT_CONFIG_CHANGED')
        for name, during in (('ADD_RULE group missing', set_rows),
                             ('ADD_RULE group without EOE', set_rows + rule_rows[:-1]),
                             ('both groups missing', [])):
            owner, native, _ = self.install_events(InstallRecords(groups=during))
            with self.subTest(case=name):
                self.keep_drain_open(owner, native, 1010)
                with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
                    owner.barrier()  # 1000 ms after install began: still inside the bound
                native.mono += 1
                self.assert_terminal(owner, 'EVENT_INSTALL_INCOMPLETE')
        # An install group whose EOE arrives after the bound is terminal too.
        owner, native, _ = self.install_events(InstallRecords(groups=set_rows + rule_rows[:-1]))
        self.keep_drain_open(owner, native, 1010)
        native.mono += 1
        native.events.append(native.message('AUDIT', rule_rows[-1]))
        self.assert_terminal(owner, 'EVENT_INSTALL_INCOMPLETE')

    def test_v1_boot_record_only_before_the_install_groups(self):
        # P86 (a) with P87 (Task 18 F4): kauditd unicasts the hold queue (the boot
        # AUDIT_KERNEL record) ahead of the main queue (kernel/audit.c:865-868,
        # :885-893), so the boot record is only ever the first record: accepted before
        # the groups (during install or in the drain), terminal between or after them.
        boot = audit_kernel_record(1)
        set_rows = install_group(INSTALL_SET_SERIAL, install_set_bodies(4242), exit_code=SET_REQUEST_BYTES)
        rule_rows = install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, exit_code=RULE_REQUEST_BYTES)
        try:
            owner, native, _ = self.install_events(InstallRecords(groups=[boot] + set_rows + rule_rows))
        except topology.TopologyError as error:
            self.fail('the boot record before both groups must install, got %s' % error)
        self.assertEqual(self.assert_publishes(owner).generation, 1)
        owner, native, _ = self.install_events(InstallRecords(groups=[]))
        native.events += [native.message('AUDIT', row) for row in [boot] + set_rows + rule_rows]
        with self.subTest(case='before the groups, in the drain'):
            self.assertEqual(self.assert_publishes(owner).generation, 1)
        for name, groups in (('between the groups', set_rows + [boot] + rule_rows),
                             ('after the groups, during install', set_rows + rule_rows + [boot])):
            with self.subTest(case=name), self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
                self.install_events(InstallRecords(groups=groups))
        owner, native, _ = self.install_events(InstallRecords(groups=set_rows))
        native.events += [native.message('AUDIT', row) for row in [boot] + rule_rows]
        with self.subTest(case='between the groups, in the drain'):
            self.assert_terminal(owner)
        owner, native, _ = self.install_events()
        native.events.append(native.message('AUDIT', boot))
        with self.subTest(case='after install completed'):
            self.assert_terminal(owner)

    def test_v1_exec_must_name_pinned_chromium_executable(self):
        source, native, root = self.browser_source()
        native.events += audit_group(native, 101, 220, pid=root, ppid=1, exit_code=2)
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):  # E5
            source.barrier()
        self.assertEqual(source._browser_transition['phase'], 'EXEC')
        native.events += exec_group(native, 102, pid=600, ppid=root)
        self.assertEqual(self.assert_publishes(source).generation, 1)
        self.assertEqual(source._browser_transition['phase'], 'ACTIVE')
        source, native, root = self.browser_source()
        native.events += audit_group(native, 101, 220, pid=root, ppid=1, exit_code=2)
        native.events += exec_group(native, 102, pid=600, ppid=root, syscall=281)
        self.assertEqual(self.assert_publishes(source).generation, 1)

        faults = {
            'wrong-ppid': dict(ppid=1),  # E6
            'root-execs': dict(pid=300),
            'other-path': dict(name='/bin/sh'),
            'proc-self-exe': dict(name='/proc/self/exe'),
            'other-argv0': dict(argv0='/bin/sh'),
            'other-inode': dict(inode=4712),
            'other-dev': dict(dev='fd:02'),
            'uppercase-dev': dict(dev='FD:01'),
            'no-path': dict(paths=False),
            'no-execve': dict(execve=False),
        }
        for fault, change in faults.items():
            source, native, root = self.browser_source()
            native.events += audit_group(native, 101, 220, pid=root, ppid=1, exit_code=2)
            values = dict(pid=600, ppid=root); values.update(change)
            native.events += exec_group(native, 102, **values)
            with self.subTest(fault=fault):
                self.assert_terminal(source)
        source, native, root = self.browser_source()
        native.events += audit_group(native, 101, 220, pid=root, ppid=1, exit_code=2)
        rows = exec_group(native, 102, pid=600, ppid=root)
        rows.insert(3, native.message('AUDIT', audit_path(102)))  # two item-0 PATH records
        native.events += rows
        self.assert_terminal(source)

    def test_v1_launch_exec_before_or_after_root_clone_record(self):
        # P61 a: the launch is the first pinned exec by a non-root pid whose ppid
        # is the root, in either order with the root's clone record. The clone's
        # exit= (2, the child's number in the BROWSER PID namespace) is never the
        # child's audit pid (600, initial namespace). Root clone3 records (Node
        # threads) between commit and the exec are allowed (review M-2).
        for order in ('exec-first', 'clone-first', 'thread-then-clone-first'):
            source, native, root = self.browser_source()
            if order == 'thread-then-clone-first':
                native.events += audit_group(native, 99, 435, pid=root, ppid=1, exit_code=5)
            if order != 'exec-first':
                native.events += audit_group(native, 100, 220, pid=root, ppid=1, exit_code=2)
                with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
                    source.barrier()
            native.events += exec_group(native, 101, pid=600, ppid=root)
            if order == 'exec-first':
                native.events += audit_group(native, 102, 220, pid=root, ppid=1, exit_code=2)
            with self.subTest(order=order):
                self.assert_publishes(source)
                transition = source._browser_transition
                self.assertEqual((transition['phase'], transition['child']), ('ACTIVE', 600))
                self.assertEqual(transition['family'], {root, 600})
        faults = {
            'not-a-family-pid': [lambda n: exec_group(n, 101, pid=600, ppid=1)],
            'non-root-clone-before-launch': [
                lambda n: audit_group(n, 101, 435, pid=600, ppid=300, exit_code=3)],
            'other-binary': [lambda n: exec_group(n, 101, pid=600, ppid=300, name='/bin/sh')],
            # 600 joins through its ppid with a failed call; its child's exec has a
            # family ppid that is not the root, so it is not the launch.
            'grandchild-exec': [lambda n: audit_group(n, 100, 97, pid=600, ppid=300, success='no',
                                                      exit_code=-1),
                                lambda n: exec_group(n, 101, pid=601, ppid=600)],
            'root-exec': [lambda n: exec_group(n, 101, pid=300, ppid=1)],
        }
        for fault, rows in faults.items():
            source, native, root = self.browser_source()
            for make in rows:
                native.events += make(native)
            with self.subTest(fault=fault):
                self.assert_terminal(source)

    def test_v1_family_by_initial_namespace_pid_and_ppid_only(self):
        # P61 b/c/d: a pid joins through its ppid; clone exit= values change
        # nothing, even when they equal another process's audit pid; an orphan
        # keeps a family ppid (its PID-namespace init); a family pid whose ppid is
        # not a family pid is a reused pid and terminal; exit_group removes.
        source, native, root = self.browser_source(launch=True)
        family = source._browser_transition['family']
        native.events += audit_group(native, 103, 220, pid=600, ppid=root, exit_code=3)
        native.events += audit_group(native, 104, 435, pid=600, ppid=root, exit_code=500)
        native.events += audit_group(native, 105, 220, pid=root, ppid=1, exit_code=600)
        native.events += audit_group(native, 106, 51, pid=4101, ppid=600)       # child joins
        native.events += audit_group(native, 107, 51, pid=4102, ppid=4101)      # grandchild
        self.assertEqual(self.assert_publishes(source).generation, 1)
        self.assertEqual(family, {root, 600, 4101, 4102})
        # 4101 exits; its orphan 4102 reparents to the BROWSER namespace init
        # (the root, kernel/exit.c:585-600, :690-706) and stays a member.
        native.events += audit_group(native, 108, 94, pid=4101, ppid=600)
        native.events += audit_group(native, 109, 51, pid=4102, ppid=root)
        self.assertEqual(self.assert_publishes(source).generation, 1)
        self.assertEqual(family, {root, 600, 4102})
        # Reuse: the removed pid 4101 seen again with a non-family parent is not
        # a member; a remaining member seen with a non-family parent is terminal.
        for pid in (4101, 4102):
            source, native, root = self.browser_source(launch=True)
            native.events += audit_group(native, 103, 51, pid=4101, ppid=600)
            native.events += audit_group(native, 104, 51, pid=4102, ppid=4101)
            native.events += audit_group(native, 105, 94, pid=4101, ppid=600)
            self.assert_publishes(source)
            # A failed call adds no event, so attribution alone decides.
            native.events += audit_group(native, 106, 97, pid=pid, ppid=1, success='no',
                                         exit_code=-1)
            with self.subTest(reused=pid):
                self.assert_terminal(source)

    def test_v1_exited_parent_counts_for_its_earlier_child_records(self):
        # P64/P65: a family parent removed by exit_group still counts as a family
        # parent, in either serial order, while its exit_group serial is within
        # the 1024-serial P63 window. Lower serials: records logged before the
        # exit but queued after it (P63). Higher serials: the kernel logs the
        # exit_group (kernel/exit.c:853) before it reparents the children
        # (:891 -> :736 -> :706), so a child's record in between still names it.
        def setup():
            source, native, root = self.browser_source(launch=True)
            native.events += audit_group(native, 200, 51, pid=4101, ppid=600)   # child joins
            native.events += audit_group(native, 201, 51, pid=4102, ppid=4101)  # grandchild joins
            self.assert_publishes(source)
            native.events += audit_group(native, 210, 94, pid=4101, ppid=600)   # child exits
            self.assert_publishes(source)
            transition = source._browser_transition
            self.assertEqual((transition['family'], transition['exited']),
                             ({root, 600, 4102}, {4101: 210}))
            return source, native
        # Lower and higher serials naming the exited parent, for a member (4102)
        # and a newcomer (4103): all attributed.
        for serials in ((205, 206), (215, 216)):
            source, native = setup()
            native.events += audit_group(native, serials[0], 51, pid=4102, ppid=4101)
            native.events += audit_group(native, serials[1], 51, pid=4103, ppid=4101)
            with self.subTest(serials=serials):
                self.assertEqual(self.assert_publishes(source).generation, 1)
                self.assertIn(4103, source._browser_transition['family'])
        # At the window's edge (highest 1234 = 210 + 1024) it still counts.
        source, native = setup()
        native.events += audit_group(native, 1234, 51, pid=4102, ppid=4101)
        self.assertEqual(self.assert_publishes(source).generation, 1)
        self.assertEqual(source._browser_transition['exited'], {4101: 210})
        # One serial later it has left the window: a record naming it is terminal
        # (P61(c) for the member, unknown parent for a newcomer).
        for pid in (4102, 4103):
            source, native = setup()
            native.events += audit_group(native, 1234, 93, pid=600, ppid=300)
            self.assert_publishes(source)
            native.events += audit_group(native, 1235, 51, pid=pid, ppid=4101)
            with self.subTest(after_window=pid):
                self.assert_terminal(source)
                self.assertEqual(source._browser_transition['exited'], {})

    def test_v1_reserved_transition_stuck_in_clone_is_pending_then_terminal(self):
        # Barriers at the health cadence (at most 100 ms apart) keep the source
        # healthy; an unobserved launch stays EVENT_PENDING through 1000 ms after
        # commit and is terminal after it (P60 keeps that bound).
        source, native, root = self.browser_source()
        for mono in range(10, 1011, 100):
            native.mono = mono
            with self.subTest(phase='CLONE', mono=mono), self.assertRaisesRegex(
                    topology.TopologyError, '^EVENT_PENDING$'):
                source.barrier()
        native.mono = 1011
        self.assert_terminal(source)
        self.assertEqual(source.generation, 2)
        source, native, root = self.browser_source()
        native.events += audit_group(native, 101, 220, pid=root, ppid=1, exit_code=2)
        for mono in range(10, 1011, 100):
            native.mono = mono
            with self.subTest(phase='EXEC', mono=mono), self.assertRaisesRegex(
                    topology.TopologyError, '^EVENT_PENDING$'):
                source.barrier()
        native.mono = 1011
        self.assert_terminal(source)
        # A pending barrier still verifies health: a gap beyond the 100 ms health
        # interval is terminal even inside the launch bound.
        source, native, root = self.browser_source()
        native.mono = 500
        self.assert_terminal(source)
        # Without a commit there is nothing pending.
        source, native, root = self.browser_source(commit=False)
        self.assertEqual(self.assert_publishes(source).generation, 1)

    def test_v1_launch_records_lagging_within_bound_reach_active(self):
        # P60: launch records may arrive well after commit; the transition is
        # EVENT_PENDING meanwhile and reaches ACTIVE when they arrive in bound.
        source, native, root = self.browser_source()
        for mono in (10, 100, 190, 280):
            native.mono = mono
            with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
                source.barrier()
        native.mono = 370
        native.events += audit_group(native, 101, 220, pid=root, ppid=1, exit_code=2)
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
            source.barrier()
        native.mono = 460
        native.events += exec_group(native, 102, pid=600, ppid=root)
        self.assertEqual(self.assert_publishes(source).generation, 1)
        self.assertEqual(source._browser_transition['phase'], 'ACTIVE')
        self.assertFalse(source.launch_pending())

    def test_v1_kernel_format_exit_record_without_success_field_parses(self):
        tail = (' auid=4294967295 uid=10002 gid=10002 euid=10002 suid=10002 fsuid=10002'
                ' egid=10002 sgid=10002 fsgid=10002 tty=(none) ses=4294967295'
                ' comm="chrome" exe="/opt/acceptance/runtime/chromium/chrome" key=(null)')
        for number in (93, 94):
            source, native, root = self.browser_source(launch=True)
            native.events += audit_group(native, 103, 220, pid=600, ppid=root, exit_code=3)
            native.events += [native.message('AUDIT', audit_nlmsg(1300, (
                'audit(1.000:104): arch=c00000b7 syscall=%d a0=0 a1=7f00 a2=0 a3=0 items=0'
                ' ppid=600 pid=601' % number + tail).encode('ascii'))),
                native.message('AUDIT', audit_eoe(104))]
            before = source.sequence
            checkpoint = self.assert_publishes(source)
            with self.subTest(number=number):
                self.assertEqual(checkpoint.sequence, before + 3)
                # P58: exit ends a thread (the pid stays); exit_group the process.
                self.assertEqual(601 in source._browser_transition['family'], number == 93)
                self.assertIn(600, source._browser_transition['family'])
        faults = {
            'exit-with-success': audit_text(104, 94, pid=601, ppid=600, success='yes'),
            'exit-without-a0': audit_text(104, 94, pid=601, ppid=600, argument0=None),
            'clone-without-success': audit_text(104, 220, pid=601, ppid=600, success=None),
        }
        for fault, text in faults.items():
            source, native, root = self.browser_source(launch=True)
            native.events += audit_group(native, 103, 220, pid=600, ppid=root, exit_code=3)
            native.events += [native.message('AUDIT', audit_nlmsg(1300, text.encode('ascii'))), native.message('AUDIT', audit_eoe(104))]
            with self.subTest(fault=fault):
                self.assert_terminal(source)

    def test_v1_family_reexec_of_pinned_chromium_accepted_other_exec_terminal(self):
        source, native, root = self.browser_source(launch=True)
        native.events += audit_group(native, 103, 220, pid=600, ppid=root, exit_code=3)
        native.events += exec_group(native, 104, pid=601, ppid=600)
        # 602's exec is logged before its parent's clone record (K12); it joins
        # through its ppid (P61).
        native.events += exec_group(native, 105, pid=602, ppid=601, syscall=281)
        native.events += audit_group(native, 106, 435, pid=601, ppid=600, exit_code=4)
        self.assertEqual(self.assert_publishes(source).generation, 1)
        self.assertEqual(source._browser_transition['family'], {root, 600, 601, 602})
        faults = {
            'other-binary': lambda n: exec_group(n, 107, pid=601, ppid=600, name='/bin/sh',
                                                 argv0='/bin/sh', inode=5000),
            'other-identity': lambda n: exec_group(n, 107, pid=601, ppid=600, inode=1),
            'other-device': lambda n: exec_group(n, 107, pid=601, ppid=600, dev='fd:02'),
            'not-normal': lambda n: exec_group(n, 107, pid=601, ppid=600, nametype='PARENT'),
            # P59: the ELF interpreter's item is never the executable.
            'interpreter-carries-identity': lambda n: exec_group(
                n, 107, pid=601, ppid=600, inode=5000, interpreter_inode=CHROME_IDENTITY[2],
                interpreter_dev='%02x:%02x' % CHROME_IDENTITY[:2]),
            'root-reexec': lambda n: exec_group(n, 107, pid=300, ppid=1),
            'non-family-ppid': lambda n: exec_group(n, 107, pid=700, ppid=1),
            'controller-exec': lambda n: exec_group(n, 107, pid=500, ppid=1),
        }
        for fault, rows in faults.items():
            source, native, root = self.browser_source(launch=True)
            native.events += audit_group(native, 103, 220, pid=600, ppid=root, exit_code=3)
            native.events += rows(native)
            with self.subTest(fault=fault):
                self.assert_terminal(source)

    def test_v1_family_reexec_via_proc_self_exe_accepted_by_identity(self):
        # P59: Chromium execs /proc/self/exe for its zygote and children. In
        # ACTIVE the executable's identity (AUDIT_PATH item 0) decides, whatever
        # name was passed; the launch itself still needs the literal path.
        for syscall in (221, 281):
            source, native, root = self.browser_source(launch=True)
            native.events += audit_group(native, 103, 220, pid=600, ppid=root, exit_code=3)
            native.events += exec_group(native, 104, pid=601, ppid=600, syscall=syscall,
                                        name='/proc/self/exe', argv0='/proc/self/exe')
            with self.subTest(syscall=syscall):
                self.assertEqual(self.assert_publishes(source).generation, 1)
        # Same name, different identity: terminal.
        source, native, root = self.browser_source(launch=True)
        native.events += audit_group(native, 103, 220, pid=600, ppid=root, exit_code=3)
        native.events += exec_group(native, 104, pid=601, ppid=600, name='/proc/self/exe',
                                    argv0='/proc/self/exe', inode=5000)
        self.assert_terminal(source)
        # The launch keeps requiring confinement.CHROME literally, in both orders.
        for order in ('clone-first', 'exec-first'):
            source, native, root = self.browser_source()
            if order == 'clone-first':
                native.events += audit_group(native, 101, 220, pid=root, ppid=1, exit_code=2)
            native.events += exec_group(native, 102, pid=600, ppid=root, name='/proc/self/exe',
                                        argv0='/proc/self/exe')
            with self.subTest(order=order):
                self.assert_terminal(source)

    def test_v1_clone_only_from_browser_root_or_family(self):
        # E13: before ACTIVE only the root clones: not another role, and not a
        # browser-family pid that joined through its ppid (P61).
        for pid, ppid in ((500, 1), (502, 1), (503, 1), (650, 300)):
            source, native, root = self.browser_source()
            native.events += audit_group(native, 101, 220, pid=pid, ppid=ppid, exit_code=2)
            with self.subTest(phase='CLONE', pid=pid):
                self.assert_terminal(source)
        # ACTIVE: root and family clones change nothing (P61: exit= is a
        # namespace-local number, never stored or compared), even when the
        # number equals another process's audit pid.
        source, native, root = self.browser_source(launch=True)
        for serial, (pid, ppid, child) in enumerate(
                ((root, 1, 5), (600, root, 3), (600, root, 500), (600, root, 600),
                 (600, root, 300)), 103):
            native.events += audit_group(native, serial, 435, pid=pid, ppid=ppid, exit_code=child)
        self.assertEqual(self.assert_publishes(source).generation, 1)
        self.assertEqual(source._browser_transition['family'], {root, 600})
        faults = {'controller': (500, 1, 6), 'verifier': (502, 1, 6),
                  'proxy': (503, 1, 6), 'unattributed': (700, 1, 6)}
        for fault, (pid, ppid, child) in faults.items():
            source, native, root = self.browser_source(launch=True)
            native.events += audit_group(native, 103, 220, pid=pid, ppid=ppid, exit_code=child)
            with self.subTest(phase='ACTIVE', fault=fault):
                self.assert_terminal(source)

    def test_v1_root_browser_exit_is_terminal_browser_exited(self):
        # P18 (reviewer mutant E7) and P58: the root browser's exit_group is
        # terminal in every phase.
        for phase in ('CLONE', 'EXEC', 'ACTIVE'):
            source, native, root = self.browser_source(launch=phase == 'ACTIVE')
            if phase == 'EXEC':
                native.events += audit_group(native, 101, 220, pid=root, ppid=1,
                                             exit_code=2)
            native.events += audit_group(native, 110, 94, pid=root, ppid=1)
            with self.subTest(phase=phase):
                self.assert_terminal(source, 'BROWSER_EXITED')
        # A family exit_group removes that process (P61 d).
        source, native, root = self.browser_source(launch=True)
        native.events += audit_group(native, 110, 94, pid=600, ppid=root)
        self.assertEqual(self.assert_publishes(source).generation, 1)
        self.assertEqual(source._browser_transition['family'], {root})

    def test_v1_thread_exit_is_not_process_exit(self):
        # P58: pid= is the tgid (kernel/audit.c:2257-2261), so exit (93) is one
        # thread ending. It never terminates the run and never removes a pid.
        for phase in ('CLONE', 'EXEC', 'ACTIVE'):
            source, native, root = self.browser_source(launch=phase == 'ACTIVE')
            if phase == 'EXEC':
                native.events += audit_group(native, 101, 220, pid=root, ppid=1,
                                             exit_code=2)
            native.events += audit_group(native, 110, 93, pid=root, ppid=1)
            with self.subTest(phase=phase):
                if phase == 'ACTIVE':
                    self.assertEqual(self.assert_publishes(source).generation, 1)
                else:  # the launch is still pending, never terminal
                    with self.assertRaisesRegex(topology.TopologyError, '^EVENT_PENDING$'):
                        source.barrier()
                self.assertIsNone(source._terminal)
                self.assertIn(root, source._browser_transition['family'])
        source, native, root = self.browser_source(launch=True)
        native.events += audit_group(native, 111, 93, pid=600, ppid=root)
        native.events += audit_group(native, 112, 93, pid=4102, ppid=600)  # joins via ppid
        native.events += audit_group(native, 113, 93, pid=500, ppid=1)     # another role's thread
        self.assertEqual(self.assert_publishes(source).generation, 1)
        transition = source._browser_transition
        self.assertEqual(transition['family'], {root, 600, 4102})
        # Its exit_group then removes it (P61 d).
        native.events += audit_group(native, 114, 94, pid=4102, ppid=600)
        self.assertEqual(self.assert_publishes(source).generation, 1)
        self.assertEqual(transition['family'], {root, 600})
        owner, native, _ = self.install_events()  # no transition
        native.events += audit_group(native, 115, 93, pid=500, ppid=1)
        self.assertEqual(self.assert_publishes(owner).generation, 1)

    def test_v1_browser_sandbox_unshare_newuser_admitted_after_exec(self):
        source, native, root = self.browser_source()
        native.events += audit_group(native, 101, 220, pid=root, ppid=1, exit_code=2)
        native.events += exec_group(native, 102, pid=600, ppid=root)
        self.assert_publishes(source)
        before = source.sequence
        native.events += audit_group(native, 103, 97, pid=600, ppid=root,
                                     argument0='10000000')
        native.events += audit_group(native, 104, 220, pid=600, ppid=root, exit_code=3)
        native.events += audit_group(native, 105, 97, pid=601, ppid=600,
                                     argument0='10000000')
        checkpoint = self.assert_publishes(source)
        self.assertEqual(checkpoint.sequence, before + 4)
        self.assertEqual(checkpoint.generation, 1)
        self.assertFalse(source._drift)
        self.assertIsNone(source._terminal)

    def test_v1_browser_sandbox_chroot_admitted_from_family_child(self):
        source, native, root = self.browser_source(launch=True)
        native.events += audit_group(native, 103, 220, pid=600, ppid=root, exit_code=3)
        native.events += audit_group(native, 104, 51, pid=601, ppid=600)
        self.assertEqual(self.assert_publishes(source).generation, 1)
        # Vfork order (K12): the helper's chroot and exit are logged before its
        # parent's clone record, whose exit= (4) is namespace-local (P61).
        native.events += audit_group(native, 105, 51, pid=602, ppid=601)
        native.events += audit_group(native, 106, 94, pid=602, ppid=601)
        native.events += audit_group(native, 107, 220, pid=601, ppid=600, exit_code=4)
        before = source.sequence
        checkpoint = self.assert_publishes(source)
        self.assertEqual(checkpoint.sequence, before + 4)
        self.assertEqual(source._browser_transition['family'], {root, 600, 601})
        # The clone record did not re-add 602: a later record from that pid whose
        # parent is not a family pid is terminal.
        native.events += audit_group(native, 108, 51, pid=602, ppid=1)
        self.assert_terminal(source)

    def test_v1_browser_sandbox_admission_exact(self):
        def attempt(rows, *, commit=True, launch=True, clone=False):
            source, native, root = self.browser_source(commit=commit, launch=launch)
            if clone:
                native.events += audit_group(native, 101, 220, pid=root, ppid=1,
                                             exit_code=2)
            native.events += rows(native)
            return source

        def unshare(a0, pid=600, ppid=300):
            return lambda n: audit_group(n, 120, 97, pid=pid, ppid=ppid, argument0=a0)

        def chroot(pid=600, ppid=300):
            return lambda n: audit_group(n, 120, 51, pid=pid, ppid=ppid)

        terminal = {}
        for a0 in ('20000', '10020000', '50000000', '30000000', '0', '10000001'):
            terminal['a0=' + a0] = dict(rows=unshare(a0))
        terminal['root-unshare'] = dict(rows=unshare('10000000', pid=300, ppid=1))
        terminal['root-chroot'] = dict(rows=chroot(pid=300, ppid=1))
        for role, pid in (('CONTROLLER', 500), ('VERIFIER', 502), ('PROXY', 503)):
            terminal[role + '-unshare'] = dict(rows=unshare('10000000', pid=pid, ppid=1))
            terminal[role + '-chroot'] = dict(rows=chroot(pid=pid, ppid=1))
        terminal['unattributable'] = dict(rows=unshare('10000000', pid=700, ppid=1))
        terminal['phase-CLONE'] = dict(rows=chroot(), launch=False)
        terminal['phase-EXEC'] = dict(rows=unshare('10000000'), launch=False, clone=True)
        for number in (40, 39, 41, 268, 33, 201):
            terminal['call-%d' % number] = dict(
                rows=lambda n, number=number: audit_group(n, 120, number, pid=600, ppid=300))
        for name, a0 in (('0x', '0x10000000'), ('uppercase', 'A0000000'),
                         ('leading-zero', '010000000'), ('missing', None),
                         ('duplicated', '10000000 a0=10000000')):
            terminal['malformed-' + name] = dict(rows=unshare(a0))
        for name, case in terminal.items():
            source = attempt(**case)
            with self.subTest(case=name):
                self.assert_terminal(source)
        # No transition: the same calls drift (ROLE), as before E-1b.
        for name, rows in (('unshare', unshare('10000000', pid=300, ppid=1)),
                           ('chroot', chroot(pid=300, ppid=1))):
            source = attempt(rows, commit=False, launch=False)
            with self.subTest(case='no-transition-' + name), self.assertRaisesRegex(
                    topology.TopologyError, '^EVENT_DRIFT$'):
                source.barrier()
        # Control: the exact admitted forms pass.
        for name, rows in (('unshare', unshare('10000000')), ('chroot', chroot())):
            source = attempt(rows)
            with self.subTest(case='admitted-' + name):
                self.assertEqual(self.assert_publishes(source).generation, 1)

    def test_v1_first_terminal_latch_freezes_budget_before_capture_settles(self):
        for settlement in (30010, 70010):
            with self.subTest(settlement=settlement):
                entered, release = threading.Event(), threading.Event()
                clock = Clock()
                def before_open(path):
                    if not entered.is_set():
                        entered.set()
                        if not release.wait(2): raise AssertionError('observation not released')
                gate, bindings, collection, kernel = native_capture_fixture(clock, before_open, fail_probe=True)
                errors = []
                def admit():
                    try: gate.admit()
                    except Exception as error: errors.append(error)
                worker = threading.Thread(target=admit, daemon=True)
                worker.start()
                try:
                    self.assertTrue(entered.wait(1))
                    before = time.monotonic_ns() // 1000000
                    with self.assertRaises(topology.CleanupFailure): gate.topology_drifted()
                    after = time.monotonic_ns() // 1000000
                    first_deadline = gate._cleanup_budget.deadline
                    first_real_deadline = gate._cleanup_budget.real_deadline
                    self.assertTrue(gate.cleanup_uncertain)
                    self.assertIs(collection.budget, gate._cleanup_budget)
                    self.assertIs(bindings._cleanup_budget, gate._cleanup_budget)
                    clock.last = (100, settlement)
                finally:
                    release.set(); worker.join(2)
                self.assertFalse(worker.is_alive())
                self.assertEqual(len(errors), 1)
                self.assertEqual(first_deadline, 60010)
                self.assertTrue(before + 60000 <= first_real_deadline <= after + 60000)
                self.assertEqual(gate._cleanup_budget.deadline, first_deadline)
                self.assertEqual(gate._cleanup_budget.real_deadline, first_real_deadline)
                if settlement < first_deadline:
                    self.assertEqual(kernel.stops, list(reversed(kernel.spawned)))
                    self.assertTrue(all(0 < allowance <= first_deadline - settlement for allowance in kernel.allowances))
                    self.assertFalse(gate.cleanup_uncertain)
                else:
                    self.assertEqual(kernel.allowances, [])
                    self.assertTrue(gate.cleanup_uncertain)
                    self.assertIn(collection, gate.unresolved_cleanup)
                    with self.assertRaises(topology.CleanupFailure): gate.admit()

    def test_v1_prior_current_settlement_cannot_clear_later_capture(self):
        prior_finally, release_prior, later_entered, release_later = (threading.Event() for _ in range(4))
        captures = 0
        def before_open(path):
            nonlocal captures
            if path == topology.NATIVE_OBSERVATION_PATHS[0]:
                captures += 1
                if captures == 3:
                    later_entered.set()
                    if not release_later.wait(2): raise AssertionError('later capture not released')
        gate, bindings, collection, kernel = native_capture_fixture(Clock(), before_open)
        gate.admit()
        lines, start = inspect.getsourcelines(topology.TopologyGate._attempt)
        settle_line = max(start + offset for offset, line in enumerate(lines)
                          if line.lstrip().startswith('with self._lock: self._pending_captures.'))
        errors = []
        def schedule(frame, event, arg):
            if (event == 'line' and frame.f_code is topology.TopologyGate._attempt.__code__
                    and frame.f_lineno == settle_line):
                prior_finally.set()
                if not release_prior.wait(2): raise AssertionError('prior completion not released')
            return schedule
        def prior():
            sys.settrace(schedule)
            try: gate.require_current()
            except Exception as error: errors.append(error)
            finally: sys.settrace(None)
        def later():
            try: gate.require_current()
            except Exception as error: errors.append(error)
        first = threading.Thread(target=prior, daemon=True)
        second = threading.Thread(target=later, daemon=True)
        first.start()
        try:
            self.assertTrue(prior_finally.wait(1))
            second.start()
            self.assertTrue(later_entered.wait(1))
            self.assertTrue(gate.cleanup_uncertain)
            release_prior.set(); first.join(1)
            self.assertFalse(first.is_alive())
            active_after_prior = bindings.capture_owner._active
            pending_after_prior = gate.cleanup_uncertain
            reservation_after_prior = gate._reservation
            pending_count = len(gate._pending_captures)
        finally:
            release_prior.set(); release_later.set(); first.join(2)
            if second.ident is not None: second.join(2)
        self.assertFalse(second.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(active_after_prior)
        self.assertIsNotNone(reservation_after_prior)
        self.assertEqual(pending_count, 1)
        self.assertTrue(pending_after_prior)
        self.assertFalse(gate.cleanup_uncertain)
        self.assertEqual(len(kernel.spawned), 4)
        self.assertEqual(kernel.stops, [])

    def test_v1_observation_cleanup_remains_reserved_until_receipt_settles(self):
        errors = []
        class Owner:
            cleanups = 0
            def read(self, limit): return b''
            def close(self): raise OSError('inert uncertain close')
            def cleanup(self): self.cleanups += 1
        owner = Owner()
        class CleanupClock(Clock):
            reentered = False
            def sample(self):
                if owner.cleanups and not self.reentered:
                    self.reentered = True
                    try: adapter.cleanup_unresolved()
                    except Exception as error: errors.append(error)
                return super().sample()
        class Source:
            def open_owned(self, path, flags): return owner
            def collect(self, expected): raise AssertionError('not reached')
            def observe(self, expected): raise AssertionError('not reached')
            def execute(self, identifier): raise AssertionError('not reached')
        source, clock = Source(), CleanupClock()
        adapter = topology.select_native_topology(source, source, source, source, source, 'linux', 'aarch64')
        gate = topology.TopologyGate(authority(clock=clock), adapter, supervisor=supervision())
        with self.assertRaises(topology.CleanupFailure): gate.admit()
        adapter.cleanup_unresolved()
        self.assertEqual(owner.cleanups, 1)
        self.assertEqual(len(errors), 1)
        self.assertIs(errors[0].cleanup, owner)
        self.assertEqual(adapter._unresolved, [])
        self.assertFalse(adapter._pending_observation_cleanup)

    def test_v1_capture_owner_precedes_first_observation_acquisition(self):
        test = self
        observed = []
        class Owner:
            closes = 0
            def read(self, limit): return b''
            def close(self): self.closes += 1
            def cleanup(self): raise AssertionError('already closed')
        owner = Owner()
        class Source:
            def open_owned(self, path, flags):
                observed.append((adapter.capture_owner in gate._owners, gate.cleanup_uncertain))
                with test.assertRaises(topology.CleanupFailure) as caught: gate.topology_drifted()
                test.assertIs(caught.exception.cleanup, gate)
                return owner
            def collect(self, expected): raise AssertionError('not reached')
            def observe(self, expected): raise AssertionError('not reached')
            def execute(self, identifier): raise AssertionError('not reached')
        source = Source()
        adapter = topology.select_native_topology(source, source, source, source, source, 'linux', 'aarch64')
        gate = topology.TopologyGate(authority(), adapter, supervisor=supervision())
        with self.assertRaises(topology.TopologyError): gate.admit()
        self.assertEqual(observed, [(True, True)] * len(topology.NATIVE_OBSERVATION_PATHS))
        self.assertEqual(owner.closes, len(topology.NATIVE_OBSERVATION_PATHS))
        self.assertFalse(gate.cleanup_uncertain)

    def test_v1_capture_pending_cleanup_is_visible_before_snapshot(self):
        for disposition in ('TIMEOUT', 'STOPPED'):
            with self.subTest(disposition=disposition):
                entered, release = threading.Event(), threading.Event()
                launches, handoffs = launches_and_handoffs()
                class CollectionKernel:
                    def __init__(self): self.spawned, self.stops, self.allowances = [], [], []
                    def spawn_waiting(self, launch, child):
                        owner = handoffs[len(self.spawned)]._owned
                        self.spawned.append(owner)
                        return owner
                    def inspect(self, pid):
                        return next(dict(h.attestation.__dict__) for h in handoffs if h.attestation.pid == pid)
                    def wait_owned(self, owner, deadline): raise AssertionError('not reached')
                    def stop_owned(self, owner, deadline):
                        self.stops.append(owner); self.allowances.append(deadline)
                        entered.set()
                        if not release.wait(2): raise AssertionError('stop not released')
                        return {'status': disposition, 'pid': owner.pid, 'run_id': RUN}
                kernel = CollectionKernel()
                collection = topology.Task8Collection(confinement.BootstrapConfig(kernel, RUN, launches[0].programs))
                roles = topology.Task8RoleSource(collection, topology._COMPOSITION_SEAL)
                content = kernel_proc({'/proc/net/tcp': TCP4_HEADER})
                class Observation:
                    def open_owned(self, path, flags):
                        class Owner:
                            def __init__(self): self.chunks = [content[path], b'']
                            def read(self, limit): return self.chunks.pop(0)
                            def close(self): pass
                            def cleanup(self): raise AssertionError('already closed')
                        return Owner()
                class Devices:
                    def observe(self, expected): return DEVICES
                class Probes:
                    def execute(self, identifier): raise topology.TopologyError('PROBE_DENIED')
                class Proxy:
                    def observe(self, policy): raise AssertionError('not reached')
                adapter = topology.select_native_topology(Observation(), roles, Devices(), Probes(), Proxy(), 'linux', 'aarch64')
                gate = topology.TopologyGate(authority(), adapter, supervisor=supervision())
                errors = []
                def admit():
                    try: gate.admit()
                    except Exception as error: errors.append(error)
                worker = threading.Thread(target=admit, daemon=True)
                worker.start()
                try:
                    self.assertTrue(entered.wait(1))
                    self.assertTrue(collection.cleanup_uncertain)
                    self.assertEqual(len(kernel.stops), 1)
                    for operation in (gate.topology_drifted, gate.admit, gate.require_current):
                        with self.assertRaises(topology.CleanupFailure) as caught: operation()
                        self.assertIs(caught.exception.cleanup, gate)
                        self.assertTrue(gate.cleanup_uncertain)
                        self.assertIn(collection, gate.unresolved_cleanup)
                    self.assertIs(collection.budget, gate._cleanup_budget)
                    self.assertIs(adapter._cleanup_budget, gate._cleanup_budget)
                    self.assertIn(adapter.capture_owner, gate._owners)
                    deadline = gate._cleanup_budget.deadline
                    self.assertEqual(len(kernel.stops), 1)
                finally:
                    release.set(); worker.join(2)
                self.assertFalse(worker.is_alive())
                self.assertEqual(kernel.stops, list(reversed(kernel.spawned)))
                self.assertTrue(all(0 < allowance <= 60000 for allowance in kernel.allowances))
                self.assertEqual(gate._cleanup_budget.deadline, deadline)
                self.assertEqual(len(errors), 1)
                self.assertEqual(gate.cleanup_uncertain, disposition == 'TIMEOUT')
                if disposition == 'TIMEOUT':
                    self.assertIs(errors[0].cleanup, gate)
                    with self.assertRaises(topology.CleanupFailure): gate.admit()
                    self.assertIn(collection, gate.unresolved_cleanup)

    def test_v1_ordinary_observation_close_failure_exports_original_owner(self):
        for primary_typed in (False, True):
            with self.subTest(primary_typed=primary_typed):
                entered, release = threading.Event(), threading.Event()
                primary_owner = object()
                primary = topology.CleanupFailure(primary_owner)
                class Owner:
                    def __init__(self): self.closes, self.cleanups = 0, 0
                    def read(self, limit):
                        if primary_typed: raise primary
                        return b''
                    def close(self):
                        self.closes += 1
                        raise OSError('inert uncertain close')
                    def cleanup(self):
                        self.cleanups += 1; entered.set()
                        if not release.wait(2): raise AssertionError('cleanup not released')
                        raise OSError('inert unresolved cleanup')
                owner = Owner()
                class Source:
                    def open_owned(self, path, flags): return owner
                    def collect(self, expected): raise AssertionError('not reached')
                    def observe(self, expected): raise AssertionError('not reached')
                    def execute(self, identifier): raise AssertionError('not reached')
                source = Source()
                adapter = topology.select_native_topology(source, source, source, source, source, 'linux', 'aarch64')
                gate = topology.TopologyGate(authority(), adapter, supervisor=supervision())
                with self.assertRaises(topology.TopologyError) as caught: gate.admit()
                self.assertIsInstance(caught.exception, topology.CleanupFailure)
                self.assertIs(caught.exception.cleanup, gate)
                self.assertIn(owner, gate.unresolved_cleanup)
                if primary_typed: self.assertIn(primary_owner, gate.unresolved_cleanup)
                self.assertEqual(adapter._unresolved, [owner])
                errors = []
                def cleanup():
                    try: adapter.cleanup_unresolved()
                    except Exception as error: errors.append(error)
                worker = threading.Thread(target=cleanup, daemon=True)
                worker.start()
                try:
                    self.assertTrue(entered.wait(1))
                    self.assertEqual(adapter._unresolved, [owner])
                    for operation in (gate.admit, gate.topology_drifted, adapter.cleanup_unresolved):
                        with self.assertRaises(topology.CleanupFailure): operation()
                    self.assertTrue(gate.cleanup_uncertain)
                    self.assertIn(owner, gate.unresolved_cleanup)
                    self.assertEqual((owner.closes, owner.cleanups), (1, 1))
                finally:
                    release.set(); worker.join(2)
                self.assertFalse(worker.is_alive())
                self.assertEqual(len(errors), 1)
                self.assertIs(errors[0].cleanup, owner)
                self.assertFalse(adapter._pending_observation_cleanup)
                with self.assertRaises(topology.CleanupFailure): gate.admit()
                self.assertTrue(gate.cleanup_uncertain)
                self.assertEqual((owner.closes, owner.cleanups), (1, 1))

    def test_local_n5_typed_cleanup_survives_native_source_boundaries(self):
        cleanup = object()
        failure = topology.CleanupFailure(cleanup)
        class Source:
            def beginOwned(self, *args): raise failure
            def observeAccepted(self, *args): raise failure
        source, policy = Source(), proxy_policy()
        supervisor = topology.select_native_supervisor(source, 'linux', 'aarch64')
        proxy_source = topology.select_task9_proxy_source(source, policy)
        def terminal_call():
            budget = topology.CleanupBudget(); budget.start_terminal()  # call() requires a started end (C1)
            return budget.call(lambda remaining: source.beginOwned())
        # The legacy Task8ProbeSource boundary was deleted with its catalogue (T10-4, P9).
        for operation in (lambda: supervisor.begin('wire', lambda: None),
                          lambda: proxy_source.observe(policy),
                          terminal_call):
            with self.subTest(operation=operation):
                with self.assertRaises(topology.TopologyError) as caught: operation()
                self.assertIs(caught.exception, failure)

    def test_local_n5_owned_observation_close_preserves_typed_cleanup(self):
        cleanup = object()
        failure = topology.CleanupFailure(cleanup)
        class Owner:
            def read(self, limit): return b''
            def close(self): raise failure
            def cleanup(self): pass
        owner = Owner()
        class Source:
            def open_owned(self, path, flags): return owner
            def collect(self, expected): raise AssertionError('not reached')
            def observe(self, expected): raise AssertionError('not reached')
            def execute(self, identifier): raise AssertionError('not reached')
        source = Source()
        adapter = topology.select_native_topology(source, source, source, source, source, 'linux', 'aarch64')
        gate = topology.TopologyGate(authority(), adapter, supervisor=supervision())
        with self.assertRaises(topology.TopologyError) as caught: gate.admit()
        self.assertIs(getattr(caught.exception, 'cleanup', None), gate)
        self.assertIn(cleanup, gate.unresolved_cleanup)
        self.assertEqual(adapter._unresolved, [owner])
        self.assertTrue(gate.cleanup_uncertain)

    def test_local_n3_pending_early_stop_cannot_retire_late_preparation(self):
        prepared, settle, entered, release = (threading.Event() for _ in range(4))
        class Preparation(Activation):
            live = False
            def prepare(self, handoff, proof):
                prepared.set(); settle.wait(2); self.live = True
                return super().prepare(handoff, proof)
            def stop_owned(self, deadline):
                self.cleaned += 1
                if self.cleaned == 1:
                    entered.set(); release.wait(2)
                else: self.live = False
                return {'status':'STOPPED','run_id':RUN}
        activation = Preparation()
        gate = native_gate()
        gate.admit(); errors = []
        def activate():
            try: gate.activate_browser(activation)
            except Exception as error: errors.append(error)
        activation_worker = threading.Thread(target=activate, daemon=True)
        drift_errors = []
        def drift():
            try: gate.topology_drifted()
            except Exception as error: drift_errors.append(error)
        drift_worker = threading.Thread(target=drift, daemon=True)
        activation_worker.start()
        try:
            self.assertTrue(prepared.wait(0.5)); drift_worker.start()
            self.assertTrue(entered.wait(0.5)); settle.set(); activation_worker.join(1)
            self.assertFalse(activation_worker.is_alive())
            self.assertTrue(gate.cleanup_uncertain)
            self.assertEqual(len(errors), 1)
            self.assertIs(getattr(errors[0], 'cleanup', None), gate)
        finally:
            settle.set(); release.set(); activation_worker.join(1)
            if drift_worker.ident is not None: drift_worker.join(1)
        self.assertEqual(drift_errors, [])
        self.assertEqual(activation.cleaned, 2)
        self.assertFalse(activation.live)
        self.assertFalse(gate.cleanup_uncertain)

    def test_local_n3_drift_during_preparation_recheck_prevents_prepare(self):
        class Preparation(Activation):
            prepared = 0
            def prepare(self, handoff, proof):
                self.prepared += 1
                return super().prepare(handoff, proof)
        activation = Preparation()
        class Recheck:
            fired = False
            def __call__(self):
                if activation in gate._owners and not self.fired:
                    self.fired = True
                    try: gate.topology_drifted()
                    except topology.CleanupFailure: pass
        recheck = Recheck()
        gate = native_gate(recheck=recheck)
        gate.admit()
        with self.assertRaises(topology.TopologyError): gate.activate_browser(activation)
        self.assertTrue(recheck.fired)
        self.assertEqual(activation.prepared, 0)
        self.assertFalse(gate.cleanup_uncertain)

    def test_local_n3_late_preparation_owner_is_compensated_after_early_stop(self):
        gate = native_gate()
        gate.admit()
        class Preparation(Activation):
            live = False
            def prepare(self, handoff, proof):
                try: gate.topology_drifted()
                except topology.CleanupFailure: pass
                self.live = True
                return super().prepare(handoff, proof)
            def stop_owned(self, deadline):
                self.live = False
                return super().stop_owned(deadline)
        activation = Preparation()
        with self.assertRaises(topology.TopologyError): gate.activate_browser(activation)
        self.assertFalse(activation.live)
        self.assertEqual(activation.cleaned, 2)
        self.assertFalse(gate.cleanup_uncertain)

    def test_local_n5_pending_gate_role_and_snapshot_cleanup_is_visible(self):
        for target, outcome in (('role', 'STOPPED'), ('role', 'TIMEOUT'), ('snapshot', 'STOPPED')):
            with self.subTest(target=target, outcome=outcome):
                entered, release = threading.Event(), threading.Event()
                class Pending(Activation):
                    def stop_owned(self, deadline):
                        entered.set(); release.wait(1)
                        return {'status':outcome, 'run_id':RUN}
                bindings, sources = native_bindings()
                def cleanup_owned(handoffs):
                    # Only the gate's snapshot cleanup: no owner stop is pending then.
                    if target == 'snapshot' and gate._pending_snapshots and not gate._pending_stops:
                        entered.set(); release.wait(1)
                sources.roles.cleanup_owned = cleanup_owned
                gate = topology.TopologyGate(authority(), bindings, supervisor=supervision())
                gate.admit()
                gate.activate_browser(Pending() if target == 'role' else Activation())
                errors = []
                def drift():
                    try: gate.topology_drifted()
                    except Exception as error: errors.append(error)
                worker = threading.Thread(target=drift, daemon=True); worker.start()
                try:
                    self.assertTrue(entered.wait(0.5))
                    self.assertTrue(gate.cleanup_uncertain)
                    for operation in (gate.topology_drifted, gate.admit, gate.require_current):
                        with self.assertRaises(topology.CleanupFailure) as caught: operation()
                        self.assertIs(caught.exception.cleanup, gate)
                finally: release.set(); worker.join(1)
                self.assertFalse(worker.is_alive())
                if outcome == 'TIMEOUT':
                    self.assertEqual(len(errors), 1)
                    self.assertIs(getattr(errors[0], 'cleanup', None), gate)
                    self.assertTrue(gate.cleanup_uncertain)
                    with self.assertRaises(topology.CleanupFailure): gate.topology_drifted()
                else:
                    self.assertEqual(errors, [])
                    self.assertFalse(gate.cleanup_uncertain)

    def test_local_n5_native_capture_preserves_actual_collection_cleanup_authority(self):
        for failure_at in ('device', 'probe', 'proxy', 'typed-probe'):
            with self.subTest(failure_at=failure_at):
                probe_cleanup = object()
                launches, handoffs = launches_and_handoffs()
                class CollectionKernel:
                    def __init__(self): self.spawned, self.stops = [], []
                    def spawn_waiting(self, launch, child):
                        owner = handoffs[len(self.spawned)]._owned
                        self.spawned.append(owner); return owner
                    def inspect(self, pid):
                        return next(dict(h.attestation.__dict__) for h in handoffs if h.attestation.pid == pid)
                    def wait_owned(self, owner, deadline): raise AssertionError('not used')
                    def stop_owned(self, owner, deadline):
                        self.stops.append(owner)
                        return {'status':'TIMEOUT', 'pid':owner.pid, 'run_id':RUN}
                kernel = CollectionKernel()
                collection = topology.Task8Collection(confinement.BootstrapConfig(kernel, RUN, launches[0].programs))
                roles = topology.Task8RoleSource(collection, topology._COMPOSITION_SEAL)
                content = kernel_proc({'/proc/net/tcp': TCP4_HEADER})
                class Observation:
                    def open_owned(self, path, flags):
                        class Owner:
                            def __init__(self): self.chunks = [content[path], b'']
                            def read(self, limit): return self.chunks.pop(0)
                            def close(self): pass
                            def cleanup(self): pass
                        return Owner()
                class Devices:
                    def observe(self, expected):
                        if failure_at == 'device': raise RuntimeError('inert device failure')
                        return DEVICES
                class Probes:
                    def execute(self, identifier):
                        if failure_at == 'typed-probe': raise topology.CleanupFailure(probe_cleanup)
                        if failure_at == 'probe': raise topology.TopologyError('PROBE_DENIED')
                        return result(identifier)
                class Proxy:
                    def observe(self, policy): raise topology.TopologyError('PROXY_DENIED')
                adapter = topology.select_native_topology(Observation(), roles, Devices(), Probes(), Proxy(), 'linux', 'aarch64')
                gate = topology.TopologyGate(authority(), adapter, supervisor=supervision())
                for operation in (gate.admit, gate.admit, gate.topology_drifted):
                    with self.assertRaises(topology.CleanupFailure) as caught: operation()
                    self.assertIs(caught.exception.cleanup, gate)
                    self.assertTrue(gate.cleanup_uncertain)
                    self.assertIn(collection, gate.unresolved_cleanup)
                    if failure_at == 'typed-probe': self.assertIn(probe_cleanup, gate.unresolved_cleanup)
                self.assertEqual(kernel.stops, list(reversed(kernel.spawned)))
                self.assertEqual(collection.unresolved_owners, list(reversed(kernel.spawned)))

    def test_round4_async_roleport_is_unavailable_before_any_effect(self):
        clock = Clock()
        class Port:
            effects = 0
            async def activateOnce(self, grant):
                clock.samples[:] = [(190, 10010)]
                self.effects += 1
                return object()
        port = Port()
        transaction = topology.Task10RoleTransaction(port, object(), snapshot().role_handoffs[1])
        with self.assertRaises((topology.TopologyError, topology.ActivationFailure)):
            transaction.activate(lambda: None)
        self.assertEqual(port.effects, 0)

    def test_round4_post_authorization_expiry_compensates_and_never_succeeds(self):
        clock = Clock()
        gate = native_gate(clock=clock)
        gate.admit()
        activation = Activation(callback=lambda: clock.samples.append((190, 10010)))
        with self.assertRaises(topology.TopologyError): gate.activate_browser(activation)
        self.assertEqual(activation.cleaned, 1)
        self.assertTrue(gate._failed)

    def test_round4_duplicate_activation_cleans_role_and_monitor(self):
        monitor = Activation()
        monitor.begin = lambda wire, callback: monitor
        gate = native_gate(supervisor=monitor)
        gate.admit(); activation = Activation(); gate.activate_browser(activation)
        with self.assertRaises(topology.TopologyError): gate.activate_browser(activation)
        self.assertEqual((activation.cleaned, monitor.cleaned), (1, 1))

    def test_round4_prepare_throw_retains_preparation_owner(self):
        class PrepareFailure(Activation):
            def prepare(self, handoff, proof): raise RuntimeError('inert prepare')
            def stop_owned(self, deadline):
                self.cleaned += 1
                return {'status':'TIMEOUT','run_id':RUN}
        gate = native_gate()
        gate.admit(); activation = PrepareFailure()
        with self.assertRaises(topology.TopologyError) as caught: gate.activate_browser(activation)
        self.assertEqual(activation.cleaned, 1)
        self.assertTrue(gate.cleanup_uncertain)
        self.assertIs(getattr(caught.exception, 'cleanup', None), gate)

    def test_round4_late_owner_is_compensated_after_pending_fallback(self):
        gate = native_gate()
        gate.admit()
        class Late(Activation):
            late = False
            late_stops = 0
            def activate(self, authorize):
                authorize()
                try: gate.topology_drifted()
                except topology.TopologyError: pass
                self.late = True
            def stop_owned(self, deadline):
                if self.late: self.late_stops += 1
                self.cleaned += 1
                return {'status':'STOPPED' if self.late else 'TIMEOUT','run_id':RUN}
        activation = Late()
        with self.assertRaises(topology.TopologyError) as caught: gate.activate_browser(activation)
        self.assertEqual((activation.cleaned, activation.late_stops), (2, 1))
        self.assertIs(getattr(caught.exception, 'cleanup', None), gate)

    def test_round4_collection_uncertainty_remains_truthful_and_budget_is_shared(self):
        launches, handoffs = launches_and_handoffs()
        clock = Clock()
        class CollectionKernel:
            def __init__(self): self.spawned, self.stops = [], []
            def spawn_waiting(self, launch, child):
                owner = handoffs[len(self.spawned)]._owned
                self.spawned.append(owner); return owner
            def inspect(self, pid):
                return next(dict(h.attestation.__dict__) for h in handoffs if h.attestation.pid == pid)
            def wait_owned(self, owned, deadline): raise AssertionError('not used')
            def stop_owned(self, owned, deadline):
                self.stops.append((owned, deadline))
                clock.last = (100, clock.last[1] + 20000)
                return {'status':'TIMEOUT','pid':owned.pid,'run_id':RUN}
        kernel = CollectionKernel()
        collection = topology.Task8Collection(confinement.BootstrapConfig(kernel, RUN, launches[0].programs))
        source = topology.Task8RoleSource(collection, topology._COMPOSITION_SEAL)
        owned = source.collect(authority(clock=clock))
        for _ in range(2):
            with self.assertRaisesRegex(topology.TopologyError, '^CLEANUP_UNCERTAIN$'):
                collection.cleanupOwned(owned)
        self.assertLessEqual(len(kernel.stops), 3)
        self.assertTrue(all(0 < bound <= 60000 - 20000 * index
                            for index, (_, bound) in enumerate(kernel.stops)))
        self.assertEqual({id(h._owned) for h in owned}, {id(h._owned) for h in collection.handoffs})

    def test_round4_collection_failure_keeps_uncertainty_in_gate_on_every_call(self):
        launches, handoffs = launches_and_handoffs()
        class CollectionKernel:
            def __init__(self): self.spawned, self.stopped = [], []
            def spawn_waiting(self, launch, child):
                owner = handoffs[len(self.spawned)]._owned
                self.spawned.append(owner); return owner
            def inspect(self, pid):
                return next(dict(h.attestation.__dict__) for h in handoffs if h.attestation.pid == pid)
            def wait_owned(self, owner, deadline): raise AssertionError('not used')
            def stop_owned(self, owner, deadline):
                self.stopped.append(owner)
                raise RuntimeError('inert cleanup uncertainty')
        kernel = CollectionKernel()
        collection = topology.Task8Collection(confinement.BootstrapConfig(kernel, RUN, launches[0].programs))
        source = topology.Task8RoleSource(collection, topology._COMPOSITION_SEAL)
        expected = authority()
        _, sources = native_bindings()
        bindings = topology.select_native_topology(ProcPort(), source, sources.devices,
            sources.probes, sources.proxy, 'linux', 'aarch64')
        gate = topology.TopologyGate(expected, bindings, supervisor=supervision())
        owned = source.collect(expected)
        owned[0]._owned.command = object()
        for _ in range(2):
            with self.assertRaisesRegex(topology.TopologyError, '^CLEANUP_UNCERTAIN$'):
                gate.admit()
        self.assertTrue(gate.cleanup_uncertain)
        self.assertIs(gate.unresolved_cleanup[0], collection)
        self.assertEqual({id(owner) for owner in collection.unresolved_owners},
                         {id(h._owned) for h in owned})
        self.assertEqual(len(kernel.stopped), 4)

    def test_round4_concurrent_collection_cleanup_cannot_report_pending_as_success(self):
        entered, release = threading.Event(), threading.Event()
        launches, handoffs = launches_and_handoffs()
        class WaitingKernel:
            def stop_owned(self, owner, deadline):
                entered.set(); release.wait(1)
                return {'status':'STOPPED','pid':owner.pid,'run_id':RUN}
        kernel = WaitingKernel()
        collection = topology.Task8Collection(confinement.BootstrapConfig(kernel, RUN, launches[0].programs))
        owned = tuple(dataclasses.replace(h, _kernel=kernel) for h in handoffs)
        collection.handoffs = owned
        worker = threading.Thread(target=lambda: collection.cleanupOwned(owned), daemon=True)
        worker.start()
        try:
            self.assertTrue(entered.wait(0.2))
            with self.assertRaisesRegex(topology.TopologyError, '^CLEANUP_UNCERTAIN$'):
                collection.cleanupOwned(owned)
        finally: release.set(); worker.join(1)
        self.assertEqual(len(collection.proven_owners), 4)

    def test_round4_unbound_proxy_transport_cannot_attest_a_running_instance(self):
        policy = dataclasses.replace(proxy_policy(), handoff_validator=lambda *args: True)
        class Endpoint:
            def getsockname(self): return ('127.0.0.1', 3128)
        module, selectors = object(), object()
        sockets = proxy.NativeSockets(module, selectors, stop_fd=3, os_module=object())
        sockets.listener = proxy.NativeListener(Endpoint(), module); sockets.listener_closed = False
        transport = proxy.NativeVsockTransport(module, selectors, policy.binding, 2, 4050)
        transport.claim()
        config = proxy.ProxyConfig(dict(policy.destinations), policy.binding,
            policy.aggregate_bytes, policy.idle_timeout_ms, policy.run_timeout_ms, Clock(), sockets,
            native_admission=proxy.NativeAdmission(policy.runtime_identity, policy.role_policy_identity))
        observer = topology.Task9RuntimeObserver(config, sockets, transport)
        with self.assertRaisesRegex(topology.TopologyError, '^PROXY_RUNTIME_UNAVAILABLE$'):
            observer.observeAccepted(policy)

    def test_round4_never_finishing_cleanup_returns_at_shared_deadline(self):
        clock, release, completed = Clock(), threading.Event(), threading.Event()
        class Waiting(Activation):
            def stop_owned(self, deadline):
                self.cleaned += 1; clock.last = (100, 60010)
                release.wait(1)
                return {'status':'STOPPED','run_id':RUN}
        gate = native_gate(clock=clock)
        gate.admit(); activation = Waiting(); gate.activate_browser(activation)
        def drift():
            try: gate.topology_drifted()
            except topology.TopologyError: pass
            finally: completed.set()
        worker = threading.Thread(target=drift, daemon=True); worker.start()
        try: self.assertTrue(completed.wait(0.2), 'cleanup exceeded exhausted shared deadline')
        finally: release.set(); worker.join(1)
        self.assertTrue(gate.cleanup_uncertain)

    def test_round4_proxy_owner_mismatch_and_substitution_are_denied(self):
        policy = dataclasses.replace(proxy_policy(), handoff_validator=lambda *args: True)
        class Endpoint:
            def getsockname(self): return ('127.0.0.1', 3128)
        module, selectors = object(), object()
        sockets = proxy.NativeSockets(module, selectors, stop_fd=3, os_module=object())
        sockets.listener = proxy.NativeListener(Endpoint(), module); sockets.listener_closed = False
        transport = proxy.NativeVsockTransport(module, selectors, policy.binding, 2, 4050)
        transport.claim()
        config = proxy.ProxyConfig(dict(policy.destinations), policy.binding,
            policy.aggregate_bytes, policy.idle_timeout_ms, policy.run_timeout_ms, Clock(), object(),
            native_admission=proxy.NativeAdmission(policy.runtime_identity, policy.role_policy_identity))
        with self.assertRaisesRegex(topology.TopologyError, '^PROXY_DENIED$'):
            topology.Task9RuntimeObserver(config, sockets, transport)
        config.sockets = sockets
        observer = topology.Task9RuntimeObserver(config, sockets, transport)
        with self.assertRaisesRegex(topology.TopologyError, '^PROXY_RUNTIME_UNAVAILABLE$'):
            observer.observeAccepted(policy)
        for target, name, value in ((config, 'sockets', object()),
                                    (transport, 'binding', dataclasses.replace(policy.binding)),
                                    (transport, 'module', object())):
            old = getattr(target, name); setattr(target, name, value)
            try:
                with self.assertRaisesRegex(topology.TopologyError, '^PROXY_DENIED$'):
                    observer.observeAccepted(policy)
            finally: setattr(target, name, old)

    def test_actual_task8_collection_retains_identity_endpoints_and_original_cleanup(self):
        launches, handoffs = launches_and_handoffs()
        class CollectionKernel:
            def __init__(self): self.spawned, self.stopped = [], []
            def spawn_waiting(self, launch, child):
                owned = handoffs[len(self.spawned)]._owned
                self.spawned.append(owned); return owned
            def inspect(self, pid):
                return next(dict(h.attestation.__dict__) for h in handoffs if h.attestation.pid == pid)
            def wait_owned(self, owned, deadline): raise AssertionError('not needed')
            def stop_owned(self, owned, deadline):
                self.stopped.append((owned, deadline))
                return {'status':'STOPPED','pid':owned.pid,'run_id':RUN}
        kernel = CollectionKernel()
        collection = topology.Task8Collection(confinement.BootstrapConfig(kernel, RUN, launches[0].programs))
        original = collection.collectOwned(launches)
        self.assertEqual(len(kernel.spawned), 4)
        self.assertIs(collection.collectOwned(launches), original)
        original[0]._owned.command = object()
        with self.assertRaises(topology.TopologyError): collection.collectOwned(launches)
        self.assertEqual(len(kernel.stopped), 4)
        self.assertEqual({id(item[0]) for item in kernel.stopped}, {id(h._owned) for h in original})
        collection.cleanupOwned(original)
        self.assertEqual(len(kernel.stopped), 4)

    def test_async_roleport_is_never_entered_without_accepted_effect_authority(self):
        browser = snapshot().role_handoffs[1]
        class Cleanup:
            def __init__(self): self.calls = []
            async def stopOwned(self, deadline):
                self.calls.append(deadline); return {'status':'STOPPED','runId':RUN}
            async def waitExit(self, deadline): return {'status':'TIMEOUT','runId':RUN}
        cleanup = Cleanup()
        class Port:
            async def activateOnce(self, grant):
                self.grant = grant
                raise topology.ActivationFailure('CLEANUP_UNCERTAIN', cleanup)
        port, grant = Port(), object()
        transaction = topology.Task10RoleTransaction(port, grant, browser)
        with self.assertRaisesRegex(topology.TopologyError, '^ACTIVATION_UNAVAILABLE$'):
            transaction.activate(lambda: None)
        self.assertFalse(hasattr(port, 'grant'))
        self.assertEqual(cleanup.calls, [])

    def test_concrete_task9_observer_rechecks_actual_owned_listener_and_transport(self):
        policy = dataclasses.replace(proxy_policy(), handoff_validator=lambda *args: args == ('PROXY',10004,3,4))
        class Endpoint:
            def getsockname(self): return ('127.0.0.1',3128)
        endpoint = Endpoint()
        module, selectors = object(), object()
        sockets = proxy.NativeSockets(module, selectors, stop_fd=3, os_module=object())
        sockets.listener = proxy.NativeListener(endpoint, module)
        sockets.listener_closed = False
        transport = proxy.NativeVsockTransport(module, selectors, policy.binding, 2, 4050)
        transport.claim()
        config = proxy.ProxyConfig(dict(policy.destinations), policy.binding,
            policy.aggregate_bytes, policy.idle_timeout_ms, policy.run_timeout_ms,
            Clock(), sockets, native_admission=proxy.NativeAdmission(policy.runtime_identity,policy.role_policy_identity))
        observer = topology.Task9RuntimeObserver(config, sockets, transport)
        source = topology.select_task9_proxy_source(observer, policy)
        with self.assertRaises(topology.TopologyError): source.observe(policy)
        module = load('task10_composition_probe_contract', 'tests/guest/confinement_probe.py')
        class NoEffects:
            calls = 0
            def open_owned(self, *args): self.calls += 1; raise AssertionError('not executed')
            def observe(self, *args): self.calls += 1; raise AssertionError('not executed')
            def run_confined(self, *args): self.calls += 1; raise AssertionError('not executed')
            def subscribe_fixed(self, *args): self.calls += 1; raise AssertionError('not executed')
        boundary = NoEffects()
        a = dataclasses.replace(authority(), proxy_policy=policy)
        collection = topology.Task8Collection(confinement.BootstrapConfig(
            Kernel(), RUN, a.role_launches[0].programs))
        with self.assertRaisesRegex(topology.TopologyError, '^COMPOSITION_UNAVAILABLE$'):
            topology.compose_task10(mode='bootstrap-check', expected=a,
                observations=boundary, collection=collection, host_devices=boundary,
                probe_module=module, probe_port=module.NativeProbePort(boundary),
                proxy_runtime=observer, service_events=boundary,
                platform_name='linux', machine='aarch64')
        self.assertIsNone(collection.handoffs)
        self.assertEqual(boundary.calls, 0)
        sockets.listener.socket = Endpoint()
        with self.assertRaisesRegex(topology.TopologyError, '^PROXY_DENIED$'):
            observer.observeAccepted(policy)

    def test_fixed_policy_cannot_be_relaxed(self):
        a = authority()
        self.assertEqual(a.host_devices, DEVICES)
        self.assertEqual(a.role_uids, tuple(confinement.UIDS.items()))
        self.assertEqual(a.probe_ids, PROBES)
        for change in (
            {'host_devices': ('LINUX_BOOT',)},
            {'role_handoffs': tuple(dataclasses.replace(
                h, attestation=dataclasses.replace(h.attestation,
                    uids=(20002,) * 3)) if h.launch.role == 'BROWSER' else h
                for h in snapshot().role_handoffs)},
            {'probes': (result('BROWSER_IPV4_TCP'),)},
            {'listeners': (topology.Listener('GUEST', 'TCP', '127.0.0.1', 3128, 10003),)},
        ):
            with self.subTest(change=change), self.assertRaises(topology.TopologyError):
                topology.admit_topology(snapshot(**change), a, (100, 10), (100, 10))

    def test_task9_proxy_source_requires_and_forwards_sealed_policy(self):
        policy = proxy_policy()
        class Observer:
            def __init__(self): self.seen = []
            def observeAccepted(self, value):
                self.seen.append(value)
                return snapshot().proxy_runtime
        observer = Observer(); source = topology.select_task9_proxy_source(observer, policy)
        self.assertEqual(source.observe(policy), snapshot().proxy_runtime)
        self.assertEqual(observer.seen, [policy])
        with self.assertRaises(topology.TopologyError): source.observe(proxy_policy())

    def test_task8_attestation_is_revalidated_without_projection_loss(self):
        a = authority()
        proof = topology.admit_topology(snapshot(), a, (100, 10), (100, 10))
        payload = json.loads(proof.canonical)
        browser = next(row for row in payload['roles'] if row['role'] == 'BROWSER')
        self.assertEqual(browser['uids'], [10002, 10002, 10002])
        self.assertEqual(browser['capabilities'], [0, 0, 0, 0, 0])
        self.assertEqual(browser['fds'][3]['purpose'], 'command')
        self.assertEqual(browser['views']['root'], '/run/acceptance/browser')
        self.assertGreater(len(browser['programs']), 1)
        handoffs = snapshot().role_handoffs
        browser_handoff = next(h for h in handoffs if h.launch.role == 'BROWSER')
        mutations = (
            dataclasses.replace(browser_handoff.attestation, gids=(10002, 10002, 0)),
            dataclasses.replace(browser_handoff.attestation, capabilities=(1, 0, 0, 0, 0)),
            dataclasses.replace(browser_handoff.attestation, filter_digest='0' * 64),
            dataclasses.replace(browser_handoff.attestation,
                                views=dataclasses.replace(browser_handoff.attestation.views, console=True)),
            dataclasses.replace(browser_handoff.attestation,
                                fds=browser_handoff.attestation.fds[:-1]),
            dataclasses.replace(browser_handoff.attestation,
                                programs=browser_handoff.attestation.programs[:-1]),
        )
        for changed in mutations:
            replacement = dataclasses.replace(browser_handoff, attestation=changed)
            roles = tuple(replacement if h.launch.role == 'BROWSER' else h for h in handoffs)
            with self.subTest(changed=changed), self.assertRaises(topology.TopologyError):
                topology.admit_topology(snapshot(role_handoffs=roles), a, (100, 10), (100, 10))

    def test_complete_authenticated_handoff_rejects_substitution(self):
        a = authority()
        proof = topology.admit_topology(snapshot(), a, (100, 10), (100, 10))
        decoded = topology.verify_handoff(proof.handoff, a)
        self.assertEqual(decoded['runId'], RUN)
        self.assertEqual(decoded['devices']['routes'], [])
        wire = json.loads(proof.handoff)
        wire['payload']['devices']['dnsServers'] = ['127.0.0.53']
        with self.assertRaisesRegex(topology.TopologyError, '^HANDOFF_DENIED$'):
            topology.verify_handoff(json.dumps(wire, sort_keys=True,
                                               separators=(',', ':')), a)

    def test_handoff_schema_and_valid_mac_semantic_substitutions_fail(self):
        a = authority()
        original = json.loads(topology.admit_topology(
            snapshot(), a, (100, 10), (100, 10)).handoff)

        def signed(mutate):
            wire = json.loads(json.dumps(original))
            mutate(wire)
            wire['mac'] = __import__('hmac').new(
                admission_key(), json.dumps(wire['payload'], sort_keys=True,
                                       separators=(',', ':')).encode('ascii'),
                __import__('hashlib').sha256).hexdigest()
            return json.dumps(wire, sort_keys=True, separators=(',', ':'))

        mutations = (
            lambda w: w.__setitem__('version', True),
            lambda w: w['payload']['roles'][0]['uids'].__setitem__(0, 10002),
            lambda w: w['payload']['roles'][0]['programs'][0].__setitem__('sha256', 'f' * 64),
            lambda w: w['payload']['probes'][0].__setitem__('outcome', 'ALLOWED'),
            lambda w: w['payload']['devices'].__setitem__('unexpected', []),
            lambda w: w['payload'].__setitem__('sequence', True),
            lambda w: w['payload']['roles'][0]['capabilities'].__setitem__(0, False),
            lambda w: w['payload']['roles'][0]['fds'][1].__setitem__('fd', True),
            lambda w: w['payload']['roles'][0]['views'].__setitem__('separatePid', 1),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate), self.assertRaisesRegex(
                    topology.TopologyError, '^HANDOFF_DENIED$'):
                topology.verify_handoff(signed(mutate), a)
        duplicate = original.copy()
        duplicate_wire = ('{"mac":"%s","payload":%s,"version":1,"version":1}' %
                          (duplicate['mac'], json.dumps(duplicate['payload'], sort_keys=True,
                                                       separators=(',', ':'))))
        with self.assertRaisesRegex(topology.TopologyError, '^HANDOFF_DENIED$'):
            topology.verify_handoff(duplicate_wire, a)

    def test_bad_first_admission_malformed_and_exception_latch(self):
        for name, values, content in (
                ('default-v4', None, kernel_proc({'/proc/net/route': ROUTE4_HEADER + DEFAULT_ROUTE4_ROW})),
                ('malformed', [dataclasses.replace(snapshot(), role_handoffs=object()), snapshot()], None),
                ('exception', [RuntimeError('capture'), snapshot()], None)):
            gate = native_gate(values, content=content, clock=Clock((100, 10), (100, 10)))
            with self.subTest(bad=name), self.assertRaises(topology.TopologyError): gate.admit()
            with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_FAILED$'): gate.admit()

    def test_strict_numeric_and_container_types_latch(self):
        base = snapshot()
        browser = next(h for h in base.role_handoffs if h.launch.role == 'BROWSER')
        malformed_role = dataclasses.replace(browser, attestation=dataclasses.replace(
            browser.attestation, no_new_privs=True))
        mutations = (
            dataclasses.replace(base, observed_wall=True),
            dataclasses.replace(base, listeners=(topology.Listener('GUEST', 'TCP', '127.0.0.1', 3128.0, 10004),)),
            dataclasses.replace(base, probes=(dataclasses.replace(base.probes[0], owned_receiver_count=False),) + base.probes[1:]),
            dataclasses.replace(base, role_handoffs=tuple(malformed_role if h.launch.role == 'BROWSER' else h for h in base.role_handoffs)),
            dataclasses.replace(base, routes=[]),
        )
        for bad in mutations:
            with self.subTest(bad=bad), self.assertRaises(topology.TopologyError):
                topology.admit_topology(bad, authority(), (100, 10), (100, 10))
        for bad in mutations[2:4]:  # reportable by the native probe and role sources
            gate = native_gate([bad], clock=Clock((100, 10), (100, 10)))
            with self.subTest(bad=bad), self.assertRaises(topology.TopologyError): gate.admit()
            with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_FAILED$'): gate.require_current()

    def test_clock_freshness_sequence_recheck_and_expiry_latch(self):
        recheck = Recheck()
        clock = Clock(*([(100, 10)] * 13), (190, 12))
        gate = native_gate(clock=clock, recheck=recheck)
        gate.admit()
        gate.require_current()
        self.assertGreaterEqual(recheck.calls, 4)
        with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_EXPIRED$'):
            gate.require_current()
        with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_FAILED$'):
            gate.require_current()

    def test_clock_rollback_or_stale_observation_latches(self):
        for samples in (
            ((100, 10), (99, 11)),
            ((100, 10), (100, 10), (98, 8), (100, 10)),
        ):
            gate = native_gate(clock=Clock(*samples))
            with self.assertRaises(topology.TopologyError): gate.admit()
            with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_FAILED$'): gate.require_current()

    def test_one_use_browser_activation_uses_task8_handoff(self):
        gate = native_gate(clock=Clock((100, 10), (100, 10), (100, 10), (100, 10)))
        gate.admit(); activation = Activation()
        gate.activate_browser(activation)
        self.assertEqual(activation.calls[0][0].launch.role, 'BROWSER')
        with self.assertRaisesRegex(topology.TopologyError, '^ACTIVATION_DENIED$'):
            gate.activate_browser(activation)

    def test_duplicate_admission_and_drift_during_capture_latch(self):
        gate = native_gate(clock=Clock(*([(100, 10)] * 8)))
        gate.admit()
        with self.assertRaises(topology.TopologyError): gate.admit()
        with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_FAILED$'):
            gate.require_current()

        bindings, sources = native_bindings()
        execute = sources.probes.execute
        def drifting(identifier):
            # Drift while the native capture is still running its probes.
            gate.topology_drifted()
            return execute(identifier)
        sources.probes.execute = drifting
        gate = topology.TopologyGate(authority(clock=Clock(*([(100, 10)] * 8))), bindings,
                                     supervisor=supervision())
        with self.assertRaises(topology.TopologyError): gate.admit()
        with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_FAILED$'): gate.require_current()

    def test_reentrant_activation_calls_effect_once_and_compensates(self):
        gate = native_gate(clock=Clock(*([(100, 10)] * 16)))
        gate.admit()
        activation = Activation(callback=lambda: self.assertRaises(
            topology.TopologyError, gate.activate_browser, activation))
        with self.assertRaises(topology.TopologyError): gate.activate_browser(activation)
        self.assertEqual(len(activation.calls), 1)
        self.assertEqual(activation.cleaned, 2)

    def test_monotonic_deadline_and_expiry_during_final_recheck_latch(self):
        gate = native_gate(clock=Clock((100, 10), (100, 1000000)))
        with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_EXPIRED$'): gate.admit()

    def test_deadline_expiry_inside_validation_and_authorize_denies_without_effect(self):
        clock = Clock(*([(100, 10)] * 20))
        gate = native_gate(clock=clock)
        gate.admit()
        original = topology.admit_topology
        def expiring(*args):
            value = original(*args); clock.samples[:] = [(190, 10010)]; return value
        topology.admit_topology = expiring
        try:
            with self.assertRaises(topology.TopologyError): gate.require_current()
        finally:
            topology.admit_topology = original
        self.assertTrue(gate._failed)

        clock = Clock(*([(100, 10)] * 20))
        gate = native_gate(clock=clock)
        gate.admit()
        class Delayed(Activation):
            def activate(self, authorize):
                clock.samples[:] = [(190, 10010)]
                return super().activate(authorize)
        delayed = Delayed()
        with self.assertRaises(topology.TopologyError): gate.activate_browser(delayed)
        self.assertEqual((len(delayed.calls), delayed.cleaned), (0, 1))
        class ExpiringRecheck:
            def __init__(self, clock): self.clock, self.calls = clock, 0
            def __call__(self):
                self.calls += 1
                if self.calls == 2: self.clock.samples[:] = [(190, 12)]
        clock = Clock((100, 10), (100, 10), (100, 10))
        gate = native_gate(clock=clock, recheck=ExpiringRecheck(clock))
        with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_EXPIRED$'): gate.admit()

    def test_duplicate_role_process_and_owned_identity_are_denied(self):
        base = snapshot()
        first, second = base.role_handoffs[:2]
        duplicate_pid = dataclasses.replace(second, attestation=dataclasses.replace(
            second.attestation, pid=first.attestation.pid),
            _owned=Owned(first.attestation.pid, RUN, second.launch.role))
        for roles in (
            (first, duplicate_pid) + base.role_handoffs[2:],
            (first, dataclasses.replace(second, _owned=first._owned)) + base.role_handoffs[2:],
        ):
            with self.subTest(), self.assertRaises(topology.TopologyError):
                topology.admit_topology(dataclasses.replace(base, role_handoffs=roles),
                                        authority(), (100, 10), (100, 10))

        shared_identity, shared_endpoint = object(), object()
        first._owned.identity = shared_identity; second._owned.identity = shared_identity
        with self.assertRaises(topology.TopologyError):
            topology.admit_topology(base, authority(), (100, 10), (100, 10))
        first._owned.identity, second._owned.identity = object(), object()
        first._owned.command = shared_endpoint; second._owned.result = shared_endpoint
        with self.assertRaises(topology.TopologyError):
            topology.admit_topology(base, authority(), (100, 10), (100, 10))
        first._owned.command, second._owned.result = object(), object()
        first._owned.result = first._owned.command
        with self.assertRaises(topology.TopologyError):
            topology.admit_topology(base, authority(), (100, 10), (100, 10))

    def test_supervised_final_drift_and_ordinary_failure_cleanup_before_return(self):
        class Supervisor:
            def __init__(self): self.stops = 0; self.callback = None
            def begin(self, handoff, callback): self.callback = callback; return self
            def stop_owned(self, deadline):
                self.stops += 1; return {'status':'STOPPED','run_id':RUN}
        supervisor = Supervisor()
        class Recheck:
            calls = 0
            def __call__(self):
                self.calls += 1
                if self.calls == 3: supervisor.callback()
        gate = native_gate(recheck=Recheck(), supervisor=supervisor)
        with self.assertRaises(topology.TopologyError): gate.admit()
        self.assertEqual(supervisor.stops, 1)
        supervisor = Supervisor()
        gate = native_gate([snapshot(), RuntimeError('capture')], supervisor=supervisor)
        gate.admit()
        with self.assertRaises(topology.TopologyError): gate.require_current()
        self.assertEqual(supervisor.stops, 1)

    def test_partial_and_post_success_activation_cleanup_is_retained(self):
        class Partial(Activation):
            def activate(self, authorize):
                authorize(); self.calls.append(self.pending)
                raise topology.ActivationFailure('CLEANUP_UNCERTAIN', self)
        gate = native_gate(clock=Clock(*([(100, 10)] * 30)))
        gate.admit(); partial = Partial()
        with self.assertRaises(topology.TopologyError): gate.activate_browser(partial)
        self.assertEqual((len(partial.calls), partial.cleaned), (1, 1))

        supervisor = type('Supervisor', (), {
            'begin': lambda self, wire, callback: setattr(self, 'callback', callback) or self,
            'stop_owned': lambda self, deadline: {'status':'STOPPED','run_id':RUN},
        })()
        gate = native_gate(clock=Clock(*([(100, 10)] * 30)), supervisor=supervisor)
        gate.admit(); activation = Activation(); gate.activate_browser(activation)
        supervisor.callback()
        self.assertEqual(activation.cleaned, 1)

    def test_native_adapter_is_explicit_bounded_and_closes_owned_fds(self):
        content = kernel_proc({'/etc/resolv.conf': b'  # none\n'})
        class Owner:
            def __init__(self, parent, path):
                self.parent, self.path = parent, path
                data = content[path]; self.chunks = [data[:11], data[11:], b'']
            def read(self, limit): return self.chunks.pop(0)
            def close(self): self.parent.closed.append(self.path)
            def cleanup(self): self.parent.cleaned.append(self.path)
        class OS:
            def __init__(self): self.opened, self.closed, self.cleaned = [], [], []
            def open_owned(self, path, flags): self.opened.append((path, flags)); return Owner(self, path)
        class Roles:
            def collect(self, expected): return snapshot().role_handoffs
        class Devices:
            def observe(self, expected): return DEVICES
        class Probes:
            def execute(self, identifier): return result(identifier)
        class Proxy:
            def observe(self, policy): return snapshot().proxy_runtime
        os_port = OS(); a = authority()
        bindings = topology.select_native_topology(
            os_port, Roles(), Devices(), Probes(), Proxy(), 'linux', 'aarch64')
        observed = bindings.capture(1, a)
        self.assertEqual(observed.interfaces, ('lo',))
        self.assertEqual(tuple(os_port.closed), topology.NATIVE_OBSERVATION_PATHS)
        self.assertEqual(tuple(path for path, _ in os_port.opened), topology.NATIVE_OBSERVATION_PATHS)
        with self.assertRaises(topology.TopologyError):
            topology.select_native_topology(os_port, Roles(), Devices(), Probes(), Proxy(),
                                            'darwin', 'arm64')

    def test_native_parser_detects_late_rows_dns_malformed_and_allows_established(self):
        header = b'sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n'
        late = (header +
                b'0: 0100007F:D000 0100007F:0C38 01 00000000:00000000 00:00000000 00000000 10002 0 123 1 0000000000000000 20 4 30 10 -1\n' +
                b'1: 0100007F:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10004 0 124 1 0000000000000000 100 0 0 10 0\n')
        self.assertEqual(topology._network_rows(late, 'TCP', 4),
                         (topology.Listener('GUEST', 'TCP', '127.0.0.1', 3128, 10004),))
        self.assertEqual(topology._dns(b'\t nameserver\t127.0.0.53 # local\n'), ('127.0.0.53',))
        for malformed in (header + b'junk\n', header + b'0: bad\n'):
            with self.assertRaises(topology.TopologyError):
                topology._network_rows(malformed, 'TCP', 4)
        malformed_fields = header + b'0: 0100007F:0C38 00000000:0000 0A BAD BAD BAD 10004\n'
        with self.assertRaises(topology.TopologyError):
            topology._network_rows(malformed_fields, 'TCP', 4)
        with self.assertRaises(topology.TopologyError):
            topology._abstract(b'Num RefCount Protocol Flags Type St Inode Path\nBAD BAD BAD BAD BAD BAD BAD\n')
        self.assertEqual(topology._abstract(
            b'Num RefCount Protocol Flags Type St Inode Path\n000: 00000002 00000000 00010000 0001 01 123 /run/unauthorized.sock\n'),
            ('PATH:/run/unauthorized.sock',))

    def test_uncertain_owned_close_is_retained_and_cleaned_by_owner_not_fd(self):
        class Owner:
            def __init__(self): self.reads, self.closes, self.cleanups = 0, 0, 0
            def read(self, limit):
                self.reads += 1
                return b''
            def close(self):
                self.closes += 1
                raise OSError('unknown close state')
            def cleanup(self): self.cleanups += 1
        owner = Owner()
        class Port:
            def open_owned(self, path, flags): return owner
        inert = type('Source', (), {'collect': lambda s, a: (), 'observe': lambda s, a: (),
                                    'execute': lambda s, a: None})()
        bindings = topology.select_native_topology(Port(), inert, inert, inert, inert,
                                                   'linux', 'aarch64')
        with self.assertRaises(topology.TopologyError): bindings._read('/proc/net/dev')
        self.assertEqual(owner.closes, 1)
        bindings.cleanup_unresolved()
        self.assertEqual((owner.closes, owner.cleanups), (1, 1))

    def test_legacy_capture_admits_with_1ms_per_probe_and_samples_before_bracket_end(self):
        # Reviewer witness tmp/reviews/task10/scripts/probe_latency.py (T10-7):
        # each fixed probe costs `cost` ms on the guest clock. The observation
        # sample must follow device, probe and proxy observation, immediately
        # before the gate's bracket end, so probe latency never ages it.
        content = kernel_proc()
        for cost in (1, 6):
            now = [100, 10]
            class AdvancingClock:
                def sample(self): return tuple(now)
            def advance(ms): now[0] += ms; now[1] += ms
            class Owner:
                def __init__(self, path): self.parts = [content[path], b'']
                def read(self, size): return self.parts.pop(0)
                def close(self): pass
                def cleanup(self): pass
            class Observations:
                def open_owned(self, path, flags): return Owner(path)
            class Roles:
                def collect(self, expected): return snapshot().role_handoffs
                def cleanup_owned(self, handoffs): pass
            class Devices:
                def observe(self, expected): advance(1); return DEVICES
            class Probes:
                def execute(self, identifier): advance(cost); return result(identifier)
            class Proxy:
                def observe(self, policy): advance(1); return snapshot().proxy_runtime
            with self.subTest(cost=cost):
                gate = topology.TopologyGate(authority(clock=AdvancingClock()),
                    topology.select_native_topology(Observations(), Roles(), Devices(),
                                                    Probes(), Proxy(), 'linux', 'aarch64'),
                    supervisor=supervision())
                try: proof = gate.admit()
                except topology.TopologyError as error:
                    self.fail('%d ms per probe denied the legacy capture: %s' % (cost, error))
                self.assertEqual(proof.sequence, 1)
                # Sampled after devices (+1), all 12 probes and the proxy (+1).
                end = 10 + 1 + len(PROBES) * cost + 1
                self.assertEqual((gate._snapshot.observed_wall, gate._snapshot.observed_monotonic),
                                 (100 + end - 10, end))

    def test_legacy_verify_handoff_is_offline_only(self):
        # T10-13: the legacy v1 consumer has no sequence or freshness binding.
        # Its result is a plain validated payload, never an AdmissionProof, and
        # the same v1 wire never satisfies the composition (v2) consumer.
        a = authority()
        proof = topology.admit_topology(snapshot(), a, (100, 10), (100, 10))
        decoded = topology.verify_handoff(proof.handoff, a)
        self.assertIs(type(decoded), dict)
        self.assertNotIsInstance(decoded, topology.AdmissionProof)
        self.assertNotIn('hostChallenge', decoded)
        self.assertNotIn('composition', decoded)
        binding = confinement.CompositionBinding(1, RUN, MANIFEST, CONFIG, 'd' * 64, 1, 190)
        with self.assertRaisesRegex(topology.TopologyError, '^HANDOFF_DENIED$'):
            topology.verify_bootstrap_handoff_v1(proof.handoff, a, binding)
        doc = ' '.join(topology.verify_handoff.__doc__.split()).lower()
        self.assertIn('offline only', doc)
        self.assertIn('no freshness', doc)

    def test_export_composition_fixture_for_swift_consumer(self):
        proof = topology.admit_topology(snapshot(), authority(), (100, 10), (100, 10))
        path = os.environ.get('TASK10_TOPOLOGY_OUTPUT')
        if path:
            with pathlib.Path(path).open('x', encoding='ascii') as output: output.write(proof.handoff)
        vectors = []
        mutations = (
            lambda p: p['roles'][0]['capabilities'].__setitem__(0, False),
            lambda p: p['roles'][0]['fds'][1].__setitem__('fd', True),
            lambda p: p['roles'][0]['views'].__setitem__('separatePid', 1),
            lambda p: p['roles'][0]['views'].__setitem__('console', 0),
            lambda p: p['roles'][0].__setitem__('noNewPrivs', True),
            lambda p: p['proxy'].__setitem__('listenPort', True),
        )
        for mutate in mutations:
            envelope = json.loads(proof.handoff); mutate(envelope['payload'])
            envelope['mac'] = __import__('hmac').new(admission_key(),
                topology._canonical(envelope['payload']), __import__('hashlib').sha256).hexdigest()
            wire = topology._canonical(envelope).decode('ascii')
            with self.assertRaises(topology.TopologyError): topology.verify_handoff(wire, authority())
            vectors.append(wire)
        if path:
            with pathlib.Path(path + '.invalid.json').open('x', encoding='ascii') as output:
                json.dump(vectors, output, separators=(',', ':'))

        expected = authority()
        binding = confinement.CompositionBinding(
            1, RUN, MANIFEST, CONFIG, 'd' * 64, 1, 190)
        # Stage 2 Task 9 (S2-R1, scan X4): the composition (v2) vector's probe rows carry receiverBasis under
        # NETWORKLESS_V1; the v1 literal-wire handoff above keeps its four keys.
        payload = topology._payload(snapshot(probes=tuple(composition_result(identifier) for identifier in PROBES)),
                                    expected, (100, 10), (100, 10), composition=True)
        self.assertTrue(all(set(row) == {'attempted', 'identifier', 'outcome', 'ownedReceiverCount'}
                            for row in json.loads(proof.handoff)['payload']['probes']))
        # The roleRuntime rows and the runtime-row divergence vectors are defined
        # once (confinement_test), so Python and Swift consume the same vectors (P12).
        vector_source = load('task7_runtime_row_vectors', 'tests/unit/confinement_test.py')
        role_runtime = vector_source.composition_role_runtime()
        payload['composition'] = dict(binding=binding.to_record(),
            probeEpochDigest='e' * 64,fixtureInventoryDigest='f' * 64,
            eventCheckpoint=dict(binding=binding.to_record(),generation=1,
                sequence=1,sourceIdentity='a' * 32,lostCount=0),
            proxyRuntimeId='b' * 32,roleRuntime=role_runtime)
        payload['hostChallenge'] = TEST_HOST_CHALLENGE
        def composition_wire(value):
            mac = hmac.new(admission_key(expected.capability),topology.BOOTSTRAP_HANDOFF_DOMAIN +
                topology._canonical(value),hashlib.sha256).hexdigest()
            return topology._canonical(
                {'mac':mac,'payload':value,'version':2}).decode('ascii')
        valid_composition = composition_wire(payload)
        self.assertEqual(topology.verify_bootstrap_handoff_v1(
            valid_composition,expected,binding),payload)
        composition_vectors = []
        def invalid_composition(mutate, *, remac=True):
            envelope=json.loads(valid_composition);mutate(envelope)
            if remac:
                envelope['mac']=hmac.new(admission_key(expected.capability),
                    topology.BOOTSTRAP_HANDOFF_DOMAIN +
                    topology._canonical(envelope['payload']),hashlib.sha256).hexdigest()
            value=topology._canonical(envelope).decode('ascii')
            with self.assertRaises(topology.TopologyError):
                topology.verify_bootstrap_handoff_v1(value,expected,binding)
            composition_vectors.append(value)
        invalid_composition(lambda e:e.__setitem__('version',1))
        invalid_composition(lambda e:e['payload']['composition']['eventCheckpoint']
            .__setitem__('lostCount',True))
        invalid_composition(lambda e:e['payload']['composition']['roleRuntime'][3]
            ['currentFDs'].pop())
        invalid_composition(lambda e:e['payload']['composition']['roleRuntime'][0]
            ['currentFDs'][4].update(device=e['payload']['composition']
                ['roleRuntime'][0]['currentFDs'][3]['device'],
                inode=e['payload']['composition']['roleRuntime'][0]
                ['currentFDs'][3]['inode']))
        invalid_composition(lambda e:e['payload']['composition']['binding']
            .__setitem__('epoch',2))
        invalid_composition(lambda e:e['payload']['composition']
            .__setitem__('unknown',0))
        invalid_composition(lambda e:e.__setitem__('mac','0' * 64),remac=False)
        invalid_composition(lambda e:e['payload'].__setitem__('hostChallenge',
            TEST_HOST_CHALLENGE.upper()))
        self.assertEqual(len(composition_vectors), 8)
        # compB M-2 and T10 runtime-row divergences, appended as objects after the
        # eight envelope strings: {id, code, originals, roleRuntime}. A SELF vector
        # is a structural fault the ownerless Python consumer rejects as well; the
        # FIXTURE vector differs only from the retained original rows (confinement_test).
        runtime_vectors = vector_source.runtime_row_divergence_vectors(role_runtime)
        self.assertEqual([v['id'] for v in runtime_vectors],
                         list(vector_source.RUNTIME_ROW_VECTOR_IDS))
        for vector in runtime_vectors:
            changed = [row for row, original in zip(vector['roleRuntime'], role_runtime)
                       if row != original]
            self.assertEqual(len(changed), 1, vector['id'])
            if vector['originals'] == 'SELF':
                with self.subTest(vector=vector['id']):
                    with self.assertRaisesRegex(topology.TopologyError, '^HANDOFF_DENIED$'):
                        topology._runtime_wire_row(changed[0], changed[0]['role'])
                    invalid_composition(lambda e, v=vector:
                        e['payload']['composition'].__setitem__('roleRuntime', v['roleRuntime']))
                    composition_vectors.pop()
        composition_vectors.extend(runtime_vectors)
        if path:
            with pathlib.Path(path + '.bootstrap-v1.json').open(
                    'x',encoding='ascii') as output:
                output.write(valid_composition)
            with pathlib.Path(path + '.bootstrap-v1.invalid.json').open(
                    'x',encoding='ascii') as output:
                json.dump(composition_vectors,output,separators=(',',':'))
            self.assertTrue(pathlib.Path(path + '.bootstrap-v1.json').is_file())
            self.assertTrue(pathlib.Path(path + '.bootstrap-v1.invalid.json').is_file())
        self.assertEqual(json.loads(proof.handoff)['version'], 1)


class NativeEventOwnerTests(unittest.TestCase):
    """Stage 2 Task 4 (contract S2, S4, S13; S2-D2 B, S2-D4 A, S2-D16 b, S2-D21 A):
    the BootstrapEventOwner over the real NativeEventPort and NativeKernel above.
    Records are literal kernel-format byte strings; nothing here is native evidence."""

    def feed_code(self, owner, kernel, records):
        kernel.queue(kernel.audit_fd(), *records)
        with self.assertRaises(topology.TopologyError) as caught:
            owner.barrier()
        return str(caught.exception)

    def barrier_code(self, response, number=2):
        owner, kernel = native_owner()
        kernel.marker_mode[number] = response
        with self.assertRaises(topology.TopologyError) as caught:
            owner.barrier()
        return str(caught.exception), owner, kernel

    # --- S2-D4 option A: the expected kill pair (contract S4) ---------------------
    def test_x1_same_pid_adjacent_pair_admitted_once_in_drain(self):
        held = [audit_kernel_record(1)] + kill_pair(812)
        owner, kernel = native_owner(NativeKernel(held=held), expected=[alt_entry()])
        self.assertTrue(owner._installed)
        self.assertEqual(owner.barrier().generation, 1)
        # ip= is never compared (scan X27): another ip still admits. exe is compared since Task 23 (S2-R107 D4,
        # test_kill_pair_exe_bound_to_measured_literal).
        held = [audit_kernel_record(1), seccomp_record(700, pid=812, ip='0xffff00001234'), abend_record(701, pid=812)]
        with self.subTest(not_compared='ip'):
            self.assertIsNone(native_install_code(held=held))

    def test_kill_pair_exe_bound_to_measured_literal(self):
        # Task 23 (S2-R107 D4; M07, boots 5, 6 and 7): both kill records name the installed alternate-entry sample as
        # exe=, in the kernel's untrusted-string form; the expectation carries that path. Any other exe on either
        # record ends install ROLE_ABNORMAL_END.
        self.assertEqual(alt_entry().exe, M07_EXE)
        self.assertEqual(alt_entry().to_record()['exe'], M07_EXE)
        self.assertIsNone(native_install_code(held=[audit_kernel_record(1)] + kill_pair(812), expected=[alt_entry()]))
        self.assertEqual(native_install_code(held=[audit_kernel_record(1)] + kill_pair(812, exe='"%sx"' % M07_EXE),
                                             expected=[alt_entry()]), 'ROLE_ABNORMAL_END')
        others = {'another sample': '"/opt/acceptance/tests/fixtures/aarch32-syscall"',
                  'one byte more': '"%sx"' % M07_EXE, 'one byte less': '"%s"' % M07_EXE[:-1],
                  'the descriptor path': '"/dev/fd/19"', 'none': '(null)',
                  'the path in hex': M07_EXE.encode('ascii').hex().upper(),
                  'unquoted': M07_EXE, 'deleted': (M07_EXE + ' (deleted)').encode('ascii').hex().upper()}
        for name, exe in others.items():
            for where, (seccomp, abend) in (('1326', (exe, SAMPLE_EXE)), ('1701', (SAMPLE_EXE, exe)),
                                            ('both', (exe, exe))):
                held = [audit_kernel_record(1), seccomp_record(700, pid=812, exe=seccomp),
                        abend_record(701, pid=812, exe=abend)]
                with self.subTest(exe=name, record=where):
                    self.assertEqual(native_install_code(held=held), 'ROLE_ABNORMAL_END')
        # The expectation's exe is the operation's installed sample, nothing else (KILL_EXPECTATION_DENIED).
        for exe in (M07_EXE + 'x', '/opt/acceptance/tests/fixtures/aarch32-syscall', SAMPLE_EXE, '', None,
                    M07_EXE.encode('ascii')):
            with self.subTest(expectation=exe), self.assertRaisesRegex(topology._PROBES.ProbeFailure,
                                                                       '^KILL_EXPECTATION_DENIED$'):
                alt_entry(exe=exe)
        with self.assertRaises(TypeError):
            topology._PROBES.ExpectedKillRecord('BROWSER.alternate-syscall-entry', 10002, 10002, KILL_SYSCALL,
                                                'c00000b7', 0, '0x80000000')

    def test_x1_pair_with_different_pids_terminal(self):
        held = [audit_kernel_record(1), seccomp_record(700, pid=812), abend_record(701, pid=813)]
        self.assertEqual(native_install_code(held=held), 'ROLE_ABNORMAL_END')

    def test_x1_non_adjacent_pair_terminal(self):
        other = seccomp_record(702, pid=900, syscall=KILL_SYSCALL + 1)
        for name, held in (
                ('another 1326 between', [audit_kernel_record(1), seccomp_record(700, pid=812), other,
                                          abend_record(701, pid=812)]),
                ('the boot record between', [seccomp_record(700, pid=812), audit_kernel_record(1),
                                             abend_record(701, pid=812)]),
                ('1701 before 1326', [audit_kernel_record(1), abend_record(701, pid=812),
                                      seccomp_record(700, pid=812)]),
                ('1326 alone', [audit_kernel_record(1), seccomp_record(700, pid=812)])):
            with self.subTest(case=name):
                self.assertEqual(native_install_code(held=held), 'ROLE_ABNORMAL_END')
        # Otherwise valid install-group records between the two halves are still not adjacent.
        groups = list(native_install_records()) + [abend_record(701, pid=812)]
        with self.subTest(case='install groups between'):
            self.assertEqual(native_install_code(held=[audit_kernel_record(1), seccomp_record(700, pid=812)],
                                                 groups=groups), 'ROLE_ABNORMAL_END')

    def test_x1_extra_pair_terminal_and_missing_pair_install_incomplete(self):
        extra = [audit_kernel_record(1)] + kill_pair(812) + kill_pair(813, serial=710)
        self.assertEqual(native_install_code(held=extra), 'ROLE_ABNORMAL_END')
        self.assertEqual(native_install_code(held=[audit_kernel_record(1)]), 'EVENT_INSTALL_INCOMPLETE')
        # A pair nobody expected is an extra pair.
        self.assertEqual(native_install_code(held=[audit_kernel_record(1)] + kill_pair(812), expected=[]),
                         'ROLE_ABNORMAL_END')

    def test_x1_field_mismatch_terminal(self):
        cases = {
            'uid': ({'uid': '10003'}, {}), 'uid (1701)': ({}, {'uid': '10003'}),
            'gid': ({'gid': '0'}, {}), 'gid (1701)': ({}, {'gid': '0'}),
            'auid': ({'auid': '0'}, {}), 'auid (1701)': ({}, {'auid': '1000'}),
            'ses': ({'ses': '1'}, {}), 'ses (1701)': ({}, {'ses': '1'}),
            'sig': ({'sig': '9'}, {}), 'sig (1701)': ({}, {'sig': '11'}),
            'arch': ({'arch': 'c00000b6'}, {}), 'syscall': ({'syscall': KILL_SYSCALL + 1}, {}),
            'compat': ({'compat': '1'}, {}), 'code': ({'code': '0x7fff0000'}, {}),
            'res': ({}, {'res': '0'}),
            'comm': ({'comm': '"chrome"'}, {}), 'comm (1701)': ({}, {'comm': '"node"'}),
            'comm in hex': ({'comm': '35202F'}, {}), 'comm empty': ({'comm': '""'}, {}),
        }
        for name, (seccomp, abend) in cases.items():
            held = [audit_kernel_record(1), seccomp_record(700, pid=812, **seccomp),
                    abend_record(701, pid=812, **abend)]
            with self.subTest(field=name):
                self.assertEqual(native_install_code(held=held), 'ROLE_ABNORMAL_END')
        for name, change in (('expected uid', dict(uid=10001)), ('expected syscall', dict(syscall=7)),
                             ('expected compat', dict(compat=1))):
            with self.subTest(expectation=name):
                self.assertEqual(native_install_code(expected=[alt_entry(**change)]), 'ROLE_ABNORMAL_END')

    def test_x1_kill_record_after_drain_close_terminal(self):
        owner, kernel = native_owner()
        self.assertEqual(self.feed_code(owner, kernel, kill_pair(812, serial=720)), 'ROLE_ABNORMAL_END')
        owner, kernel = native_owner()
        self.assertEqual(self.feed_code(owner, kernel, [abend_record(730, pid=812)]), 'ROLE_ABNORMAL_END')

    # --- Task 23 (S2-R107 D5; M09, P90, C10-28): the install groups' SYSCALL and PROCTITLE fields ---------------
    def test_p90_install_group_fields_exact(self):
        # Each install group's SYSCALL is the owner's own sendto(2): a0 its audit descriptor, a2 = exit = the length
        # of the request it sent (P90_LENGTHS: AUDIT_SET, AUDIT_ADD_RULE), a3 the flags it passed, items 0, no per=,
        # success yes; its PROCTITLE is the owner's own command line. a1 is never compared. Any other value in either
        # group is AUDIT_CONFIG_CHANGED, natively here.
        self.assertIsNone(native_install_code())
        for index in (0, 1):
            with self.subTest(group=index, admitted='a1 any value'):
                self.assertIsNone(native_install_code(groups=p90_native_records(index, a1='ffff00001234')))
            for name, change in p90_mutations(index, NATIVE_AUDIT_FD):
                with self.subTest(group=index, field=name):
                    self.assertEqual(native_install_code(groups=p90_native_records(index, **change)),
                                     'AUDIT_CONFIG_CHANGED')

    def test_p90_install_fixture_descriptors_are_the_owners(self):
        # The fixtures' a0 is each double's own audit descriptor, so the relation is exercised, not assumed.
        owner, kernel = native_owner()
        self.assertEqual((owner._sources['AUDIT'].fileno(), kernel.audit_fd()), (NATIVE_AUDIT_FD, NATIVE_AUDIT_FD))
        self.assertEqual(EventNative().open_audit().fileno(), OFFLINE_AUDIT_FD)

    def test_p90_install_lengths_are_the_bytes_the_owner_sent(self):
        # Both lengths are derived, never literals in topology.py: the port's sendto of each setup request, on the
        # owner's audit descriptor with no flags, is exactly the nlmsghdr plus the AUDIT_SET status and plus the fixed
        # rule. Task 23b (S2-R111 m4): bound here, independently of topology.py, to the kernel's layouts: struct
        # nlmsghdr (u32 len, u16 type, u16 flags, u32 seq, u32 pid; audit_nlmsg's '<IHHII'), struct audit_status
        # (eleven u32 words; the reviewed reference's audit_status layout) and struct audit_rule_data as
        # coverage_audit_rule builds it from the reviewed coverage v2 (include/uapi/linux/audit.h:510-520).
        header = struct.calcsize('<IHHII')
        lengths = (header + struct.calcsize('<11I'), header + len(coverage_audit_rule()))
        # The fixtures' derived values first, before any fixture uses them to build an install group.
        self.assertEqual((SET_REQUEST_BYTES, RULE_REQUEST_BYTES), lengths)
        self.assertEqual(P90_LENGTHS, lengths)
        owner, kernel = native_owner()
        sends = [call for call in kernel.calls if call.name == 'sendto' and call.fd == NATIVE_AUDIT_FD]
        setup = [sent for sent in kernel.sent if sent.flags & event_port_fixture.cov('NLM_F_ACK')]
        self.assertEqual([(sent.type, sent.length) for sent in setup],
                         [(event_port_fixture.cov('AUDIT_SET'), lengths[0]),
                          (event_port_fixture.cov('AUDIT_ADD_RULE'), lengths[1])])
        self.assertEqual([(call.length, call.flags) for call in sends[:2]],
                         [(lengths[0], topology._EVENT_PORT._NO_FLAGS), (lengths[1], topology._EVENT_PORT._NO_FLAGS)])
        self.assertEqual(owner._install_request_bytes, {0: lengths[0], 1: lengths[1]})

    def test_p90_proctitle_model_of_the_bootstrap_argv(self):
        # The owner's expected PROCTITLE for the shipped bootstrap argv (guest/init.py _BOOTSTRAP_ARGV, exec'd as is):
        # several arguments, so UPPERCASE hex, of 95 bytes, M09's measured length on boots 5, 6 and 7.
        argv = list(load('task23_init', 'guest/init.py')._BOOTSTRAP_ARGV)
        expected = topology._install_proctitle_text(argv)
        self.assertEqual(expected, audit_proctitle_body(argv))
        self.assertEqual(len(bytes.fromhex(expected.partition('=')[2])), 95)
        # The model's edges: the 128-byte bound, the trailing trim, and no encodable command line.
        long_argv = ['/' + 'a' * 200, 'x']
        self.assertEqual(topology._install_proctitle_text(long_argv), audit_proctitle_body(long_argv))
        self.assertEqual(topology._install_proctitle_text(['bootstrap']), 'proctitle="bootstrap"')
        self.assertEqual(topology._install_proctitle_text(['a', '']), audit_proctitle_body(['a', '']))
        # isprint includes the space (0x20): a trailing space stays, and the value is then hex.
        self.assertEqual(topology._install_proctitle_text(['a', 'b ']), audit_proctitle_body(['a', 'b ']))
        self.assertEqual(topology._install_proctitle_text(['a', 'b ']), 'proctitle=' + b'a\0b '.hex().upper())
        # A byte above 0x7f is modelled where the trim never examines it (logged as hex); where the trim reaches it,
        # the kernel's isprint is not ASCII's, so nothing is admitted.
        self.assertEqual(topology._install_proctitle_text(['caf\xe9', 'x']), audit_proctitle_body(['caf\xe9', 'x']))
        for argv in (None, [], ('a', 'b'), ['a', 1], ['\udcff'], ['\x01'], ['caf\xe9'], ['x', '\xe9\x01']):
            with self.subTest(argv=argv):
                self.assertIsNone(topology._install_proctitle_text(argv))

    # --- S2-D16 (b), P92: install returns only after marker 1 ---------------------
    def test_p92_install_returns_only_after_marker_one_arrives(self):
        owner, kernel = native_owner()
        self.assertEqual(kernel.sent_markers, [1])
        self.assertTrue(owner._installed)
        events = []
        try: owner.barrier()
        except topology.TopologyError as error: events.append(str(error))
        self.assertNotIn('EVENT_PENDING', events)
        self.assertEqual(events, [])
        # A late marker 1: install waits for it, inside the window, and only then returns.
        kernel = NativeKernel(); kernel.marker_delay[1] = 40
        owner, kernel = native_owner(kernel)
        self.assertTrue(owner._installed)
        self.assertTrue([call for call in kernel.calls if call.name == 'poll_wait'])
        self.assertEqual(kernel.ms, 1040)
        self.assertEqual(owner.barrier().generation, 1)
        # Marker 1 missing: terminal, never retried.
        kernel = NativeKernel(); kernel.marker_mode[1] = 'drop'
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            native_owner(kernel)
        self.assertEqual(kernel.sent_markers, [1])
        # Marker 1 closes the drain: an install group still missing at it is EVENT_INSTALL_INCOMPLETE.
        groups = list(native_install_records())
        kernel = NativeKernel(scripts={'RULE': ['REPLY'] + groups[:6]})
        kernel.marker_mode[1] = lambda k, sent, number, nonce: [
            marker_record(k.next_serial(), number, nonce)] + groups[6:]
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_INSTALL_INCOMPLETE$'):
            native_owner(kernel)

    def test_held_and_install_records_interleaved_with_replies_consumed(self):  # C10-25
        groups = list(native_install_records())
        boot, (seccomp, abend) = audit_kernel_record(1), kill_pair(812)
        kernel = NativeKernel(scripts={'SET': [boot, 'REPLY', seccomp], 'RULE': [abend, 'REPLY'] + groups[:3],
                                       'GET': groups[3:] + ['REPLY']})
        owner, kernel = native_owner(kernel)
        self.assertTrue(owner._installed)
        self.assertEqual(kernel.sent_markers, [1])
        self.assertEqual(owner.barrier().generation, 1)

    # --- The marker fence (contract S2; S2-D2 B; scan X8, X12) --------------------
    def test_barrier_sends_marker_then_drains_other_sources(self):
        owner, kernel = native_owner()
        kernel.order.clear()
        self.assertEqual(owner.barrier().generation, 1)
        def fence(number):
            return ['health', 'rules', 'marker:%d' % number, 'wait:%d' % number,
                    'drain:ROUTE', 'drain:UEVENT', 'drain:INOTIFY']
        self.assertEqual(kernel.order[kernel.order.index('health'):], fence(2) + fence(3))
        self.assertEqual(kernel.sent_markers, [1, 2, 3])
        # The native barrier never routes through the offline sealed fence (scan X12).
        with mock.patch.object(topology.BootstrapEventOwner, '_sealed_fence',
                               side_effect=AssertionError('offline fence')):
            self.assertEqual(owner.barrier().generation, 1)
        self.assertEqual(kernel.sent_markers, [1, 2, 3, 4, 5])

    def test_both_markers_budgeted_inside_one_observation_window(self):
        kernel = NativeKernel()
        owner, kernel = native_owner(kernel)
        kernel.marker_delay.update({2: 60, 3: 30})
        self.assertEqual(owner.barrier().generation, 1)
        owner, kernel = native_owner()
        kernel.marker_delay.update({2: 60, 3: 60})
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()
        self.assertEqual(kernel.ms, 1100)

    def test_marker_wrong_pid_replayed_skipped_or_wrong_nonce_terminal(self):
        def respond(**changes):
            def make(kernel, sent, number, nonce):
                values = dict(sequence=number, nonce=nonce, pid=RECEIVER_PID)
                values.update(changes)
                return [marker_record(kernel.next_serial(), values['sequence'], values['nonce'],
                                      pid=values['pid'])]
            return make
        def text(old, new):
            def make(kernel, sent, number, nonce):
                raw = marker_record(kernel.next_serial(), number, nonce)
                return [audit_nlmsg(1100, raw[16:].replace(old, new))]
            return make
        for name, response in (('wrong pid', respond(pid=2)), ('replayed', respond(sequence=1)),
                               ('skipped', respond(sequence=3)), ('wrong nonce', respond(nonce='b' * 32)),
                               ('uid 1', text(b' uid=0 ', b' uid=1 ')),
                               ('set loginuid', text(b'auid=4294967295', b'auid=0')),
                               ('an LSM field', text(b" msg='", b" subj=x msg='")),
                               ('another body', text(b'acceptance-marker:v1', b'acceptance-marker:v2'))):
            with self.subTest(marker=name):
                code, owner, kernel = self.barrier_code(response)
                self.assertEqual(code, 'EVENT_SOURCE_TERMINAL')

    def test_marker_error_acknowledgement_terminal(self):
        def error(kernel, sent, number, nonce):
            cov = event_port_fixture.cov
            return [event_port_fixture.nlmsg(cov('NLMSG_ERROR'), sent.seq, struct.pack('<i', -1) + sent.raw,
                                             pid=RECEIVER_PID)]
        code, owner, kernel = self.barrier_code(error)
        self.assertEqual(code, 'EVENT_SOURCE_TERMINAL')
        # Terminal on arrival, not after waiting out the window for a record that never comes.
        self.assertEqual(kernel.ms, 1000)
        self.assertEqual([call for call in kernel.calls if call.name == 'poll_wait'], [])
        kernel = NativeKernel(); kernel.marker_mode[1] = error
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            native_owner(kernel)
        self.assertEqual(kernel.ms, 1000)

    def test_marker_missing_within_window_terminal_not_retried(self):
        code, owner, kernel = self.barrier_code('drop')
        self.assertEqual(code, 'EVENT_SOURCE_TERMINAL')
        self.assertEqual(kernel.sent_markers.count(2), 1)
        self.assertEqual(kernel.ms, 1100)  # waited the rest of the 100 ms window, no longer
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()
        self.assertEqual(kernel.sent_markers, [1, 2])

    def test_lost_counter_compared_with_zero(self):  # ruling S2-R13
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            native_owner(NativeKernel(lost=1))
        owner, kernel = native_owner()
        kernel.lost = 1
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()

    # --- S13, S2-D21: the fenced stop (scan X5, X21) ------------------------------
    def test_stop_fences_with_final_marker_then_records_stopped(self):
        owner, kernel = native_owner()
        owner.barrier()
        kernel.order.clear()
        receipt = owner.stop_owned(2000)
        self.assertEqual(receipt, {'status': 'STOPPED', 'runId': RUN, 'generation': 1, 'lostCount': 0})
        self.assertEqual(kernel.sent_markers, [1, 2, 3, 4])
        self.assertEqual(kernel.sent_markers[-1], 4)
        closing = kernel.order.index('close')
        self.assertLess(kernel.order.index('marker:4'), closing)
        self.assertLess(kernel.order.index('wait:4'), closing)
        self.assertEqual(owner._terminal, 'STOPPED')
        self.assertEqual(owner.stop_owned(2000), receipt)
        self.assertEqual(kernel.sent_markers, [1, 2, 3, 4])
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()
        # A final marker that never arrives: everything is still closed, and the
        # receipt's generation records the failed fence.
        owner, kernel = native_owner()
        kernel.marker_mode[2] = 'drop'
        receipt = owner.stop_owned(2000)
        self.assertEqual(receipt, {'status': 'STOPPED', 'runId': RUN, 'generation': 2, 'lostCount': 0})
        self.assertEqual(owner._terminal, 'EVENT_SOURCE_TERMINAL')

    # --- Fix round 1 (review I1, M2, M4, M6; ruling S2-R19) -------------------------
    def test_lost_counter_reported_as_observed_at_a_barrier_and_at_the_stop(self):  # review I1
        owner, kernel = native_owner()
        kernel.lost = 3
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()
        self.assertEqual((owner.generation, owner._lost), (2, 3))
        self.assertEqual(owner.stop_owned(2000), {'status': 'STOPPED', 'runId': RUN, 'generation': 2,
                                                  'lostCount': 3})
        owner, kernel = native_owner()
        kernel.lost = 3
        self.assertEqual(owner.stop_owned(2000), {'status': 'STOPPED', 'runId': RUN, 'generation': 2,
                                                  'lostCount': 3})
        self.assertEqual(kernel.sent_markers, [1])  # the stop's first health check already failed

    def test_loss_after_the_final_marker_fails_the_stop_and_is_reported(self):  # review M6
        owner, kernel = native_owner()
        def lose_after(k, sent, number, nonce):
            k.lost = 3
            return [marker_record(k.next_serial(), number, nonce)]
        kernel.marker_mode[2] = lose_after
        kernel.order.clear()
        receipt = owner.stop_owned(2000)
        self.assertEqual(receipt, {'status': 'STOPPED', 'runId': RUN, 'generation': 2, 'lostCount': 3})
        self.assertEqual(owner._terminal, 'EVENT_SOURCE_TERMINAL')
        before_close = kernel.order[:kernel.order.index('close')]
        self.assertEqual([entry for entry in before_close if entry in ('health', 'rules', 'marker:2', 'wait:2')],
                         ['health', 'rules', 'marker:2', 'wait:2', 'health'])
        # Without a loss the post-marker check passes and STOPPED is recorded after it.
        owner, kernel = native_owner()
        kernel.order.clear()
        self.assertEqual(owner.stop_owned(2000)['generation'], 1)
        before_close = kernel.order[:kernel.order.index('close')]
        self.assertEqual([entry for entry in before_close if entry in ('health', 'rules', 'marker:2', 'wait:2')],
                         ['health', 'rules', 'marker:2', 'wait:2', 'health', 'rules'])

    def test_stop_fence_never_runs_past_the_callers_cap(self):  # review M4
        # A fixed real clock, so the clamped allowance is exactly the caller's cap.
        owner, kernel = native_owner(budget=topology.CleanupBudget(clock=Clock((100, 10)), real_clock=lambda: 5))
        kernel.marker_delay[2] = 60
        receipt = owner.stop_owned(30)
        self.assertEqual(receipt['generation'], 2)
        self.assertEqual(kernel.ms, 1030)  # the final marker's wait ends at the cap, not at the 100 ms window
        owner, kernel = native_owner()
        kernel.order.clear()
        receipt = owner.stop_owned(0)
        self.assertEqual((receipt['status'], receipt['generation']), ('TIMEOUT', 2))
        self.assertEqual(kernel.sent_markers, [1])  # no time: no fence step starts and STOPPED is not recorded
        self.assertNotIn('health', kernel.order)
        self.assertNotEqual(owner._terminal, 'STOPPED')

    def test_marker_fence_poll_bound_is_the_ports(self):  # review M2
        self.assertEqual(topology._POLL_RECORDS, topology._EVENT_PORT._POLL_RECORDS)
        self.assertEqual(topology._POLL_RECORDS, 256)

    # --- Ruling S2-R17: owner sequences start above the port's setup sequences ----
    def test_owner_audit_sequences_never_reuse_the_setup_sequences(self):
        owner, kernel = native_owner()
        owner.barrier()
        owner.stop_owned(2000)
        setup = [sequence for kind, sequence in kernel.sequences if kind == 'setup']
        owned = [sequence for kind, sequence in kernel.sequences if kind == 'owner']
        self.assertEqual(setup, [1, 2])
        self.assertTrue(owned)
        self.assertEqual(set(owned) & {1, 2}, set())
        self.assertEqual(owned, sorted(set(owned)))

    # --- Scan X12: the native seal --------------------------------------------------
    def test_owner_accepts_native_port_only_under_the_native_seal(self):
        port = event_port_fixture.native_kernel(NativeKernel())
        native = topology.select_native_bootstrap_event_source(
            event_port_fixture.composition(2), 'linux', 'aarch64', kernel=port).bind(
                event_port_fixture.role_set(port))
        offline = topology.qualify_offline_event_native(EventNative())
        budget = topology.CleanupBudget(clock=Clock((100, 10)))
        for name, value, seal in (('native under the offline seal', native, topology._OFFLINE_EVENT_NATIVE_SEAL),
                                  ('offline under the native seal', offline, topology._NATIVE_EVENT_OWNER_SEAL),
                                  ('native without a seal', native, None)):
            with self.subTest(case=name), self.assertRaisesRegex(topology.TopologyError, '^AUTHORITY_LOST$'):
                topology.BootstrapEventOwner(event_binding(), value, budget, seal, expected_kills=())
        self.assertIs(topology.BootstrapEventOwner(event_binding(), native, budget,
                      topology._NATIVE_EVENT_OWNER_SEAL, expected_kills=())._native_fence, True)
        self.assertIs(topology.BootstrapEventOwner(event_binding(), offline, budget,
                      topology._OFFLINE_EVENT_NATIVE_SEAL, expected_kills=())._native_fence, False)
        for name, kills in (('a list', [alt_entry()]), ('not a record', (object(),)),
                            ('a duplicate', (alt_entry(), alt_entry()))):
            with self.subTest(expected_kills=name), self.assertRaisesRegex(topology.TopologyError,
                                                                           '^AUTHORITY_LOST$'):
                topology.BootstrapEventOwner(event_binding(), native, budget, topology._NATIVE_EVENT_OWNER_SEAL,
                                             expected_kills=kills)

    def test_factory_bind_requires_published_handoffs_and_complete_facts(self):  # Task 3 review m3
        def drop_fact(roles): roles._facts.pop('PROXY')
        def drop_handoff(roles):
            roles._handoffs = types.MappingProxyType(
                {role: handoff for role, handoff in roles._handoffs.items() if role != 'PROXY'})
        for name, damage in (('four handoffs, facts incomplete', drop_fact),
                             ('facts complete, handoffs incomplete', drop_handoff)):
            port = event_port_fixture.native_kernel(NativeKernel())
            factory = topology.select_native_bootstrap_event_source(
                event_port_fixture.composition(2), 'linux', 'aarch64', kernel=port)
            roles = event_port_fixture.role_set(port)
            damage(roles)
            with self.subTest(case=name), self.assertRaisesRegex(topology.TopologyError, '^EVENT_FACTORY_EARLY$'):
                factory.bind(roles)

    # --- Global constraint: no fork after install (Review Focus 5) --------------------
    def test_forked_child_exit_group_from_unknown_pid_terminal(self):
        owner, kernel = native_owner()
        records = [audit_event(740, 94, pid=4321, ppid=RECEIVER_PID),
                   audit_nlmsg(1327, b'audit(1.000:740): proctitle=70797468'), audit_eoe(740)]
        self.assertEqual(self.feed_code(owner, kernel, records), 'EVENT_SOURCE_TERMINAL')

    # --- C10-33: the concurrent health cadence ------------------------------------
    def wait_for(self, predicate):
        deadline = time.monotonic() + 5
        while not predicate() and time.monotonic() < deadline:
            time.sleep(0.002)
        return predicate()

    def test_health_cadence_runs_concurrently_until_stopped(self):
        owner, kernel = native_owner()
        owner.start_cadence()
        start = kernel.order.count('health')
        for step in range(1, 4):
            kernel.advance(60)
            self.assertTrue(self.wait_for(lambda: kernel.order.count('health') == start + step), step)
            self.assertTrue(self.wait_for(lambda: owner._last_health == kernel.ms), step)
        self.assertEqual(owner.stop_owned(2000), {'status': 'STOPPED', 'runId': RUN, 'generation': 1,
                                                  'lostCount': 0})
        self.assertFalse(owner._cadence.is_alive())
        # A drifting record is latched by the cadence itself, without any barrier.
        owner, kernel = native_owner()
        owner.start_cadence()
        route = next(fd for fd, protocol in kernel.kinds.items()
                     if protocol == event_port_fixture.cov('NETLINK_ROUTE'))
        kernel.queue(route, topology._event_nlmsg(16, 0, b'\0' * 16))
        kernel.advance(60)
        self.assertTrue(self.wait_for(lambda: owner._terminal is not None))
        self.assertEqual(owner._terminal, 'EVENT_DRIFT')
        self.assertTrue(self.wait_for(lambda: not owner._cadence.is_alive()))
        self.assertEqual(owner.stop_owned(2000)['generation'], 2)


# --- Stage 2 Task 6: the native topology observation port and guest device source -
# Both run over Task 3's NativeKernelPort forging (event_port_test.native_kernel)
# with SysfsKernel behind LinuxBindings.os: the literal kernel-format /proc text of
# kernel_proc() for the fixed paths, and Linux 6.8 sysfs as the guest sees it,
# written from the retained archive. A virtio device is named virtio<N>
# (drivers/virtio/virtio.c:444) and linked under /sys/bus/virtio/devices
# (drivers/base/bus.c:497). Its 'driver' link (drivers/base/dd.c:446-447) names
# /sys/bus/<bus>/drivers/<driver> (bus.c:666-667, :882, :1376), printed relative
# with one '../' per level up to the sysfs root (fs/kernfs/symlink.c:63-106). The
# transport device is the virtio device's parent (drivers/virtio/
# virtio_pci_common.c:567, virtio_mmio.c:626), so '<device>/../driver' is the
# transport's link. /sys/class/net holds one link per netdev name (drivers/base/
# core.c:3398; net/core/net-sysfs.c:1969, :2042), and 'lo' always exists
# (drivers/net/loopback.c:214). Ruling S2-R24: the virtio_blk device's disk
# "vd<letters>" (drivers/block/virtio_blk.c:1340, :1054-1072) sits in the block
# class glue directory '<device>/block' (virtio_blk.c:1544; block/genhd.c:453,
# :1205; drivers/base/core.c:3182, :3192-3214), and its regular 'ro' attribute
# (genhd.c:1054, :1097; fs/kernfs/file.c:1025) prints "%d\n" of get_disk_ro
# (genhd.c:939-944). Values are test literals, never topology.py constants.
# Nothing here is native evidence.
FIXED_OBSERVATION_PATHS = (
    '/proc/net/dev', '/proc/net/route', '/proc/net/ipv6_route', '/etc/resolv.conf',
    '/proc/net/tcp', '/proc/net/tcp6', '/proc/net/udp', '/proc/net/udp6', '/proc/net/unix')
# The four virtio device drivers of the Phase 1 pin (scan X13), each its KBUILD_MODNAME
# (scripts/Makefile.lib:109-127 maps '-' to '_'): drivers/block/virtio_blk.c:1653 with
# Makefile:27; drivers/char/virtio_console.c:2175 with Makefile:10; drivers/char/
# hw_random/virtio-rng.c:247 with Makefile:22; net/vmw_vsock/virtio_transport.c:860
# with Makefile:5, :18.
EXPECTED_DRIVERS = ('virtio_blk', 'virtio_console', 'virtio_rng', 'vmw_vsock_virtio_transport')
SYS_NET, SYS_VIRTIO = '/sys/class/net', '/sys/bus/virtio/devices'
S_IFREG_0444, S_IFIFO_0444 = 0o100444, 0o010444  # fs/proc/generic.c:545-546 gives proc files S_IFREG


class SysfsOS:
    """LinuxBindings.os for the native topology port and the device source. Every
    call is recorded; open takes exactly (path, flags) and only a fixed /proc path."""
    def __init__(self, rec): self.rec = rec

    def open(self, path, flags, *rest, **keywords):
        rec = self.rec
        rec.opens.append((path, flags))
        if rest or keywords: raise AssertionError('open takes exactly (path, flags)')
        if path in rec.open_errors: raise rec.open_errors[path]
        data = b'7' * rec.size[path] if path in rec.size else dict(rec.proc, **rec.sys_files())[path]
        fd = rec.allocate()
        rec.files[fd] = [path, data, 0]
        return fd

    def fstat(self, fd):
        return types.SimpleNamespace(st_mode=self.rec.modes.get(self.rec.files[fd][0], S_IFREG_0444))

    def read(self, fd, count):
        rec, entry = self.rec, self.rec.files[fd]
        rec.reads.append((entry[0], count))
        if entry[0] in rec.read_errors: raise rec.read_errors[entry[0]]
        chunk = entry[1][entry[2]:entry[2] + min(count, rec.chunk)]
        entry[2] += len(chunk)
        return chunk

    def close(self, fd):
        path = self.rec.files.pop(fd)[0]
        self.rec.closed.append(path)
        if path in self.rec.close_errors: raise self.rec.close_errors[path]

    def listdir(self, path):
        self.rec.listed.append(path)
        if path == SYS_NET: return list(self.rec.nics)
        if path == SYS_VIRTIO: return list(self.rec.virtio_entries())
        block = self.rec.block_device()
        if block is not None and path == block + '/block' and self.rec.disks is not None:
            return list(self.rec.disks)
        raise FileNotFoundError(2, 'No such file or directory', path)

    def readlink(self, path):
        rec = self.rec
        rec.readlinks.append(path)
        if path in rec.links:
            if isinstance(rec.links[path], BaseException): raise rec.links[path]
            return rec.links[path]
        name, _, rest = path[len(SYS_VIRTIO + '/'):].partition('/')
        drivers = dict(zip(rec.virtio_entries(), rec.virtio_drivers))
        if path.startswith(SYS_VIRTIO + '/') and name in drivers:
            # /sys/devices/pci0000:00/0000:00:0N.0/virtioN: four levels below the root.
            if rest == 'driver' and drivers[name] is not None:
                return '../../../../bus/virtio/drivers/' + drivers[name]
            if rest == '../driver':
                return '../../../bus/%s/drivers/%s' % rec.transport
        raise FileNotFoundError(2, 'No such file or directory', path)


class SysfsKernel(event_port_fixture.Recorder):
    """Task 3's recorder with SysfsOS as its os. virtio_drivers names one device per
    entry, in index order (None: a device with no driver bound); transport is the
    (bus, driver) of every device's parent; links overrides single readlink answers.
    The first virtio_blk device lists disks in its 'block' directory (None: no such
    directory), and each disk's 'ro' attribute reads ro."""
    def __init__(self):
        super().__init__()
        self.os = SysfsOS(self)
        # A readable unlisted file, so a bypassed allowlist would open and read it.
        self.proc, self.size, self.modes = dict(kernel_proc(), **{'/proc/self/environ': b'TOKEN=1\0'}), {}, {}
        self.open_errors, self.read_errors, self.close_errors = {}, {}, {}
        self.opens, self.reads, self.closed, self.files = [], [], [], {}
        self.chunk = 65537
        self.nics, self.virtio_drivers, self.extra_entries = ('lo',), EXPECTED_DRIVERS, ()
        self.transport, self.links = ('pci', 'virtio-pci'), {}
        self.listed, self.readlinks = [], []
        self.disks, self.ro = ('vda',), b'1\n'

    def virtio_entries(self):
        return tuple('virtio%d' % index for index in range(len(self.virtio_drivers))) + tuple(self.extra_entries)

    def block_device(self):
        for name, driver in zip(self.virtio_entries(), self.virtio_drivers):
            if driver == 'virtio_blk':
                return SYS_VIRTIO + '/' + name
        return None

    def sys_files(self):
        block = self.block_device()
        if block is None or self.disks is None:
            return {}
        return {block + '/block/' + disk + '/ro': self.ro for disk in self.disks if type(disk) is str}


def native_topology(rec=None):
    """The selected native port over a forged NativeKernelPort whose os is REC's."""
    rec = SysfsKernel() if rec is None else rec
    kernel = event_port_fixture.native_kernel(rec)
    return topology.select_native_topology_port('linux', 'aarch64', kernel=kernel), rec, kernel


class NativeTopologyPortTests(unittest.TestCase):
    """Stage 2 Task 6 (contract S6; S2-D6; scan X13, X21): NativeTopologyObservationPort,
    NativeGuestDeviceSource and select_native_topology_port over SysfsKernel."""

    def need_native(self):
        """RED guard: the Task 6 interface is an assertion here, never an import error."""
        for name in ('NativeTopologyObservationPort', 'NativeGuestDeviceSource'):
            self.assertTrue(hasattr(topology, name), 'Stage 2 Task 6 native topology port absent: ' + name)
        self.assertIn('kernel', inspect.signature(topology.select_native_topology_port).parameters)

    def observation_flags(self):
        values = coverage_values()
        return (coverage_value('O_RDONLY', values) | coverage_value('O_CLOEXEC', values)
                | coverage_value('O_NOFOLLOW', values))

    def read_all(self, owner):
        chunks = []
        while True:
            chunk = owner.read(4096)
            if not chunk: return b''.join(chunks)
            chunks.append(chunk)

    def test_native_observation_port_opens_only_fixed_paths_nofollow(self):
        self.need_native()
        port, rec, _ = native_topology()
        self.assertRaisesRegex(topology.TopologyError, 'OBSERVATION_DENIED', port.open_owned, '/proc/self/environ')
        for path in ('/proc/self/net/tcp', '/proc/net/../self/environ', '/proc/net/tcp/', '/proc/net//tcp',
                     'proc/net/tcp', '/proc/net/TCP', b'/proc/net/tcp', None, ('/proc/net/tcp',)):
            with self.subTest(path=path):
                self.assertRaisesRegex(topology.TopologyError, '^OBSERVATION_DENIED$', port.open_owned, path)
        self.assertEqual((rec.opens, rec.listed, rec.readlinks), ([], [], []))  # refused before any call
        self.assertEqual(topology.NATIVE_OBSERVATION_PATHS, FIXED_OBSERVATION_PATHS)
        # Scan X21: every fixed path opens with exactly O_RDONLY|O_CLOEXEC|O_NOFOLLOW, the
        # Linux 6.8 AArch64 values; a caller's flags argument never adds or drops one.
        for path in FIXED_OBSERVATION_PATHS:
            with self.subTest(path=path):
                self.assertEqual(self.read_all(port.open_owned(path)), rec.proc[path])
                self.assertEqual(self.read_all(port.open_owned(path, 0)), rec.proc[path])
        self.assertEqual(self.observation_flags(), 557056)  # 0 | 0o2000000 | 0o100000
        self.assertEqual(rec.opens, [(path, self.observation_flags())
                                     for path in FIXED_OBSERVATION_PATHS for _ in range(2)])
        self.assertEqual(rec.closed, [path for path in FIXED_OBSERVATION_PATHS for _ in range(2)])
        self.assertEqual(rec.files, {})  # each descriptor is closed before open_owned returns

    def test_native_observation_read_over_65536_denied(self):
        self.need_native()
        port, rec, _ = native_topology()
        rec.size['/proc/net/tcp'] = 65537; self.assertRaisesRegex(topology.TopologyError, 'OBSERVATION_DENIED', port.open_owned, '/proc/net/tcp')
        self.assertEqual(sum(count for path, count in rec.reads), 65537)  # it never asks for more
        rec.size['/proc/net/tcp'] = 65536
        self.assertEqual(self.read_all(port.open_owned('/proc/net/tcp')), b'7' * 65536)
        # Short reads add up the same way: 65537 bytes in 4096-byte chunks are refused too.
        rec.chunk, rec.size['/proc/net/udp'] = 4096, 65537
        self.assertRaisesRegex(topology.TopologyError, '^OBSERVATION_DENIED$', port.open_owned, '/proc/net/udp')
        self.assertEqual(rec.closed, ['/proc/net/tcp'] * 2 + ['/proc/net/udp'])
        self.assertEqual(rec.files, {})

    def test_native_observation_failures_deny_and_close(self):
        self.need_native()
        cases = (
            ('a symlink (ELOOP under O_NOFOLLOW, fs/namei.c:3247-3248)', 'open_errors', OSError(40, 'ELOOP'), False),
            ('a missing file', 'open_errors', FileNotFoundError(2, 'ENOENT'), False),
            ('not a regular file', 'modes', S_IFIFO_0444, True),
            ('a read error', 'read_errors', OSError(5, 'EIO'), True),
            ('a close error', 'close_errors', OSError(5, 'EIO'), True),
        )
        for name, table, value, opened in cases:
            with self.subTest(case=name):
                port, rec, _ = native_topology()
                getattr(rec, table)['/etc/resolv.conf'] = value
                self.assertRaisesRegex(topology.TopologyError, '^OBSERVATION_DENIED$',
                                       port.open_owned, '/etc/resolv.conf')
                self.assertEqual(rec.closed, ['/etc/resolv.conf'] if opened else [])
                self.assertEqual(rec.files, {})

    def test_native_observation_port_feeds_the_shared_reader(self):
        """NativeTopologyBindings._read keeps its call shape (its host flags are never used)
        and reads the port's bytes; the owner's close and cleanup release nothing more."""
        self.need_native()
        port, rec, _ = native_topology()
        sources = SnapshotSources()
        bindings = topology.select_native_topology(port, sources.roles, port.devices, sources.probes,
                                                   sources.proxy, 'linux', 'aarch64')
        for path in FIXED_OBSERVATION_PATHS:
            self.assertEqual(bindings._read(path), rec.proc[path])
        self.assertEqual([flags for _, flags in rec.opens], [self.observation_flags()] * 9)
        self.assertEqual(bindings._unresolved, [])
        owner = port.open_owned('/proc/net/dev')
        self.assertIsNone(owner.close()); self.assertIsNone(owner.cleanup())
        self.assertEqual(len(rec.closed), 10)
        rec.size['/proc/net/unix'] = 65537
        with self.assertRaisesRegex(topology.TopologyError, '^OBSERVATION_DENIED$'):
            bindings._read('/proc/net/unix')

    def test_guest_device_source_maps_drivers_to_host_devices(self):
        self.need_native()
        port, rec, _ = native_topology()
        source = port.devices
        self.assertIs(type(source), topology.NativeGuestDeviceSource)
        self.assertEqual(source.observe(authority()), DEVICES)
        self.assertEqual(rec.listed, [SYS_NET, SYS_VIRTIO, SYS_VIRTIO + '/virtio0/block'])
        self.assertEqual(rec.readlinks, [SYS_VIRTIO + '/virtio%d/%s' % (index, link)
                                         for index in range(4) for link in ('driver', '../driver')])
        # Ruling S2-R24: the one read beyond the fixed paths, with the port's exact flags, closed.
        self.assertEqual(rec.opens, [(SYS_VIRTIO + '/virtio0/block/vda/ro', self.observation_flags())])
        self.assertEqual(rec.closed, [SYS_VIRTIO + '/virtio0/block/vda/ro'])
        self.assertEqual(rec.files, {})
        # The device order is not the label order.
        rec.virtio_drivers = tuple(reversed(EXPECTED_DRIVERS))
        self.assertEqual(source.observe(authority()), DEVICES)

    def test_transport_driver_is_only_the_measured_pci_virtio_pci(self):
        # Task 23 (S2-R107 D6; M20, boots 5, 6 and 7: all four devices' transport pci:virtio-pci): the transport set is
        # exactly virtio-pci on the pci bus. virtio-mmio, Phase 1's other transport, is no longer admitted; the kernel
        # fragment still builds it (no kernel change), so the guest refuses it here.
        self.need_native()
        self.assertEqual(topology.TRANSPORT_DRIVERS, (('pci', 'virtio-pci'),))
        port, rec, _ = native_topology()
        self.assertEqual(rec.transport, ('pci', 'virtio-pci'))
        self.assertEqual(port.devices.observe(authority()), DEVICES)
        for transport in (('platform', 'virtio-mmio'), ('platform', 'virtio-pci'), ('pci', 'virtio-mmio')):
            with self.subTest(transport=transport):
                port, rec, _ = native_topology()
                rec.transport = transport
                self.assertRaisesRegex(topology.TopologyError, '^DEVICE_DENIED$', port.devices.observe, authority())

    def test_guest_device_source_extra_virtio_device_denied(self):
        self.need_native()
        port, rec, _ = native_topology()
        source = port.devices
        rec.virtio_drivers = EXPECTED_DRIVERS + ('virtio_net',); self.assertRaisesRegex(topology.TopologyError, 'DEVICE_DENIED', source.observe, authority())
        # Task 17 checkpoint review I1 (F1): the driver set is exactly the pinned one, not a superset of it. A second
        # entropy, console or vsock device carries a pinned driver and maps to the HOST_DEVICES labels already
        # observed, so only the exact-set comparison refuses it (a second block device, below, would otherwise be
        # refused by its `ro` read). Each is refused before the `ro` read opens anything: the driver set's refusal.
        for name, extra in (('a second entropy device', 'virtio_rng'), ('a second console', 'virtio_console'),
                            ('a second vsock device', 'vmw_vsock_virtio_transport')):
            with self.subTest(case=name):
                del rec.opens[:]
                rec.virtio_drivers = EXPECTED_DRIVERS + (extra,)
                self.assertRaisesRegex(topology.TopologyError, '^DEVICE_DENIED$', source.observe, authority())
                self.assertEqual(rec.opens, [])
        for name, drivers in (('a second block device', EXPECTED_DRIVERS + ('virtio_blk',)),
                              ('a balloon', EXPECTED_DRIVERS + ('virtio_balloon',)),
                              ('a device with no driver bound', EXPECTED_DRIVERS + (None,)),
                              ('the rproc serial driver', EXPECTED_DRIVERS + ('virtio_rproc_serial',)),
                              ('a missing entropy device', EXPECTED_DRIVERS[:2] + EXPECTED_DRIVERS[3:]),
                              ('no virtio device', ())):
            with self.subTest(case=name):
                rec.virtio_drivers = drivers
                self.assertRaisesRegex(topology.TopologyError, '^DEVICE_DENIED$', source.observe, authority())

    def test_guest_device_source_any_nic_or_malformed_entry_denied(self):
        self.need_native()
        for name, change in (
                ('a NIC', lambda rec: setattr(rec, 'nics', ('eth0', 'lo'))),
                ('a NIC instead of lo', lambda rec: setattr(rec, 'nics', ('eth0',))),
                ('no loopback', lambda rec: setattr(rec, 'nics', ())),
                ('a non-virtio bus entry', lambda rec: setattr(rec, 'extra_entries', ('virtio4x',))),
                ('a dot entry', lambda rec: setattr(rec, 'extra_entries', ('..',))),
                ('a transport outside the set', lambda rec: setattr(rec, 'transport', ('pci', 'e1000'))),
                ('virtio-pci on the platform bus', lambda rec: setattr(rec, 'transport', ('platform', 'virtio-pci'))),
                ('a device driver on another bus', lambda rec: rec.links.update(
                    {SYS_VIRTIO + '/virtio0/driver': '../../../../bus/pci/drivers/virtio_blk'})),
                ('an absolute link', lambda rec: rec.links.update(
                    {SYS_VIRTIO + '/virtio0/driver': '/sys/bus/virtio/drivers/virtio_blk'})),
                ('a link with no ../ prefix', lambda rec: rec.links.update(
                    {SYS_VIRTIO + '/virtio0/driver': 'bus/virtio/drivers/virtio_blk'})),
                ('a link with a trailing component', lambda rec: rec.links.update(
                    {SYS_VIRTIO + '/virtio0/driver': '../../../../bus/virtio/drivers/virtio_blk/x'})),
                ('an unreadable transport link', lambda rec: rec.links.update(
                    {SYS_VIRTIO + '/virtio2/../driver': PermissionError(13, 'EACCES')}))):
            with self.subTest(case=name):
                port, rec, _ = native_topology()
                change(rec)
                self.assertRaisesRegex(topology.TopologyError, '^DEVICE_DENIED$', port.devices.observe, authority())
        port, rec, _ = native_topology()
        for expected in (None, object(), dataclasses.replace(authority(), host_devices=DEVICES[:4])):
            with self.subTest(expected=expected):
                self.assertRaisesRegex(topology.TopologyError, '^DEVICE_DENIED$', port.devices.observe, expected)
        self.assertEqual((rec.listed, rec.readlinks), ([], []))

    def test_guest_device_source_requires_the_block_disk_read_only(self):
        """Ruling S2-R24 (review I1): VIRTIO_BLOCK_READ_ONLY needs the guest kernel's own read-only state. The
        virtio_blk device holds exactly one disk vd<letters>, and its 'ro' attribute reads exactly "1\\n"; anything else
        is DEVICE_DENIED, with an opened descriptor always closed."""
        self.need_native()
        ro = SYS_VIRTIO + '/virtio0/block/vda/ro'
        for name, change, opened in (
                ('ro reads 0', lambda rec: setattr(rec, 'ro', b'0\n'), True),
                ('ro without its newline', lambda rec: setattr(rec, 'ro', b'1'), True),
                ('ro with extra bytes', lambda rec: setattr(rec, 'ro', b'1\n\n'), True),
                ('ro reads 11', lambda rec: setattr(rec, 'ro', b'11\n'), True),
                ('ro empty', lambda rec: setattr(rec, 'ro', b''), True),
                ('ro over the read limit', lambda rec: rec.size.update({ro: 65537}), True),
                ('no block directory', lambda rec: setattr(rec, 'disks', None), False),
                ('no disk', lambda rec: setattr(rec, 'disks', ()), False),
                ('two disks', lambda rec: setattr(rec, 'disks', ('vda', 'vdb')), False),
                ('a non-vd disk name', lambda rec: setattr(rec, 'disks', ('sda',)), False),
                ('a numbered name', lambda rec: setattr(rec, 'disks', ('vda1',)), False),
                ('a name with no letter', lambda rec: setattr(rec, 'disks', ('vd',)), False),
                ('ro is a symlink (ELOOP)', lambda rec: rec.open_errors.update({ro: OSError(40, 'ELOOP')}), False),
                ('ro is missing', lambda rec: rec.open_errors.update({ro: FileNotFoundError(2, 'ENOENT')}), False),
                ('ro is not a regular file', lambda rec: rec.modes.update({ro: S_IFIFO_0444}), True),
                ('a read error', lambda rec: rec.read_errors.update({ro: OSError(5, 'EIO')}), True),
                ('a close error', lambda rec: rec.close_errors.update({ro: OSError(5, 'EIO')}), True)):
            with self.subTest(case=name):
                port, rec, _ = native_topology()
                change(rec)
                self.assertRaisesRegex(topology.TopologyError, '^DEVICE_DENIED$', port.devices.observe, authority())
                self.assertEqual(rec.closed, [ro] if opened else [])
                self.assertEqual(rec.files, {})
                self.assertTrue(all(flags == self.observation_flags() for _, flags in rec.opens))
        # Every observe re-reads it: a disk that turns writable is refused on the next call.
        port, rec, _ = native_topology()
        self.assertEqual(port.devices.observe(authority()), DEVICES)
        rec.ro = b'0\n'
        self.assertRaisesRegex(topology.TopologyError, '^DEVICE_DENIED$', port.devices.observe, authority())
        self.assertEqual([path for path, _ in rec.opens], [ro, ro])

    def test_select_native_topology_port_requires_native_kernel(self):
        self.need_native()
        offline_kernel = event_port_fixture.offline_kernel()
        self.assertRaisesRegex(topology.RuntimeGateUnavailable, 'NATIVE_TOPOLOGY_PORT_UNAVAILABLE', topology.select_native_topology_port, 'linux', 'aarch64', kernel=offline_kernel)
        rec = SysfsKernel()
        kernel = event_port_fixture.native_kernel(rec)
        for platform_name, machine, value in (('linux', 'aarch64', None), ('linux', 'aarch64', rec),
                                              ('linux', 'aarch64', kernel.b), ('darwin', 'arm64', kernel),
                                              ('linux', 'x86_64', kernel)):
            with self.subTest(platform=platform_name, machine=machine, kernel=type(value).__name__):
                self.assertRaisesRegex(topology.RuntimeGateUnavailable, '^NATIVE_TOPOLOGY_PORT_UNAVAILABLE$',
                                       topology.select_native_topology_port, platform_name, machine, kernel=value)
        port = topology.select_native_topology_port('linux', 'aarch64', kernel=kernel)
        self.assertIs(type(port), topology.NativeTopologyObservationPort)
        self.assertIs(type(port.devices), topology.NativeGuestDeviceSource)
        self.assertIs(port._kernel, kernel); self.assertIs(port.devices._kernel, kernel)
        # Neither is built outside the selector, over an offline kernel or as a subclass.
        for cls in (topology.NativeTopologyObservationPort, topology.NativeGuestDeviceSource):
            with self.subTest(cls=cls.__name__):
                self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$', cls, kernel)
                self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$', cls, kernel, seal=object())
                with self.assertRaises(TypeError):
                    type('Sub', (cls,), {})
        self.assertEqual((rec.opens, rec.listed, rec.readlinks), ([], [], []))


# T10-3 named negative vectors (P8, P33). A vector is host-verifiable only when
# the Swift verifier inspects the field it changes; observation_skew compares
# guest clock values and is guest-only (E2).
NAMED_VECTOR_IDS = (
    'nic', 'default_route_v4', 'default_route_v6', 'dns_nameserver', 'extra_listener',
    'missing_proxy_listener', 'abstract_unix', 'incorrect_uid', 'seccomp_mode',
    'fd_substitution', 'probe_attempted', 'probe_failed', 'host_listener',
    'observation_skew',
)
GUEST_ONLY_VECTOR_IDS = ('observation_skew',)


def get_path(value, path):
    for key in path: value = value[key]
    return value


def set_path(value, path, replacement):
    get_path(value, path[:-1])[path[-1]] = replacement


def signed_v1(payload, capability=CAPABILITY):
    """A v1 wire MAC'd with the topology-admission key, never the capability."""
    mac = hmac.new(admission_key(capability), topology._canonical(payload), hashlib.sha256).hexdigest()
    return topology._canonical({'mac': mac, 'payload': payload, 'version': 1}).decode('ascii')


def named_vector_changes():
    """id -> (payload path, value) as the guest producer reports each kernel fact."""
    extra = topology._network_rows(TCP4_HEADER + EXTRA_LISTENER_ROW, 'TCP', 4)
    return {
        'nic': (['devices', 'interfaces'],
                list(topology._interfaces(DEV_HEADER + dev_row('lo') + dev_row('eth0')))),
        'default_route_v4': (['devices', 'routes'],
                             list(topology._routes4(ROUTE4_HEADER + DEFAULT_ROUTE4_ROW))),
        'default_route_v6': (['devices', 'routes'], list(topology._routes6(DEFAULT_ROUTE6_ROW))),
        'dns_nameserver': (['devices', 'dnsServers'], list(topology._dns(b'nameserver 10.0.2.3\n'))),
        'extra_listener': (['devices', 'listeners'], [
            {'namespace': 'GUEST', 'transport': 'TCP', 'address': '127.0.0.1', 'port': 3128, 'uid': 10004},
            dataclasses.asdict(extra[0])]),
        'missing_proxy_listener': (['devices', 'listeners'], []),
        'abstract_unix': (['devices', 'abstractUnix'], list(topology._abstract(
            UNIX_HEADER + unix_row(4321, '@agent', flags=0x00010000)))),
        'incorrect_uid': (['roles', 1, 'uids'], [0, 0, 0]),
        'seccomp_mode': (['roles', 1, 'seccomp'], 0),
        'fd_substitution': (['roles', 1, 'fds', 3, 'purpose'], 'donor'),
        'probe_attempted': (['probes', 0, 'attempted'], False),
        'probe_failed': (['probes', 0, 'outcome'], 'ALLOWED'),
        'host_listener': (['devices', 'listeners', 0, 'namespace'], 'HOST'),
    }


class NamedTopologyPredicateTests(unittest.TestCase):
    """Task 4: kernel-format rows, plan-named predicates and native-only gate."""

    def test_kernel_default_ipv6_rows_admit_exactly(self):
        for name, rows in (('one table', KERNEL_IPV6_ROUTE),
                           ('main and local tables', KERNEL_IPV6_ROUTE_TWO_TABLES),
                           ('live reference counts', LOOPBACK_ROW.replace(b' 00000002 ', b' 00000005 ')
                            + NULL_ENTRY_ROW.replace(b' 00000001 ', b' 00000003 '))):
            with self.subTest(table=name):
                self.assertEqual(topology._routes6(rows), ())
                proof = native_gate(content=kernel_proc({'/proc/net/ipv6_route': rows})).admit()
                self.assertEqual(json.loads(proof.canonical)['devices']['routes'], [])
        # IPv6 absent: the file does not exist, and observation fails.
        gate = native_gate(content=kernel_proc(
            {'/proc/net/ipv6_route': FileNotFoundError(2, 'No such file or directory')}))
        with self.assertRaisesRegex(topology.TopologyError, '^OBSERVATION_DENIED$'): gate.admit()
        # Not kernel output: no null entry, upper-case %pi6, a zero reference count.
        for name, rows in (('empty', b''), ('upper case', KERNEL_IPV6_ROUTE.upper()),
                           ('zero references', LOOPBACK_ROW + NULL_ENTRY_ROW.replace(
                               b' 00000001 ', b' 00000000 '))):
            with self.subTest(malformed=name), self.assertRaisesRegex(
                    topology.TopologyError, '^OBSERVATION_DENIED$'):
                topology._routes6(rows)

    def test_ipv6_default_gateway_or_non_lo_route_rejects(self):
        cases = {
            # A table with a default route prints it as the root leaf (no null entry).
            'default via gateway on eth0': LOOPBACK_ROW + DEFAULT_ROUTE6_ROW,
            '::1/128 on eth0': ipv6_route_row(LOOPBACK6, 128, ANY6, 0, 2, 0x80200001, 'eth0') + NULL_ENTRY_ROW,
            'null entry with metric 0': LOOPBACK_ROW + ipv6_route_row(ANY6, 0, ANY6, 0, 1, 0x00200200, 'lo'),
            # The main-table ::1 prefix route a later NETDEV_UP of lo adds (addrconf.c:3555-3558).
            'extra third row': KERNEL_IPV6_ROUTE + ipv6_route_row(LOOPBACK6, 128, ANY6, 256, 1, 0x00000001, 'lo'),
            # Fix round 1: every shape field is bound. A non-reject ::/0 metric ~0 on lo
            # (possible through a nexthop object, which skips fib6_is_reject,
            # route.c:3794-3812) is not the null entry: flags differ.
            'non-reject ::/0 metric ffffffff on lo': LOOPBACK_ROW + ipv6_route_row(
                ANY6, 0, ANY6, 0xffffffff, 1, 0x00000001, 'lo'),
            # ::1/128 on lo without RTF_LOCAL is not the local route: flags differ.
            '::1/128 without RTF_LOCAL': ipv6_route_row(
                LOOPBACK6, 128, ANY6, 0, 2, 0x00200001, 'lo') + NULL_ENTRY_ROW,
            # A local ::/0 on lo is not the ::1/128 local route: destination differs.
            'local ::/0 on lo': ipv6_route_row(ANY6, 0, ANY6, 0, 2, 0x80200001, 'lo') + NULL_ENTRY_ROW,
            # A reject 2001:db8::/32 metric ~0 on lo is not the null entry: destination differs.
            'reject 2001:db8::/32 on lo': LOOPBACK_ROW + ipv6_route_row(
                bytes.fromhex('20010db8' + '0' * 24), 32, ANY6, 0xffffffff, 1, 0x00200200, 'lo'),
        }
        for name, rows in cases.items():
            with self.subTest(case=name):
                self.assertEqual(len(topology._routes6(rows)), 1)
                gate = native_gate(content=kernel_proc({'/proc/net/ipv6_route': rows}))
                with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_DENIED$'): gate.admit()

    def test_unexpected_NIC_default_v4_v6_route_DNS_listener_fail_before_prompt(self):
        cases = {
            'nic': ({'/proc/net/dev': DEV_HEADER + dev_row('lo') + dev_row('eth0')}, 'TOPOLOGY_DENIED'),
            'default_route_v4': ({'/proc/net/route': ROUTE4_HEADER + DEFAULT_ROUTE4_ROW}, 'TOPOLOGY_DENIED'),
            'default_route_v6': ({'/proc/net/ipv6_route': LOOPBACK_ROW + DEFAULT_ROUTE6_ROW}, 'TOPOLOGY_DENIED'),
            'dns_nameserver': ({'/etc/resolv.conf': b'nameserver 10.0.2.3\n'}, 'TOPOLOGY_DENIED'),
            'extra_listener': ({'/proc/net/tcp': TCP4_HEADER + LISTENER_ROW + EXTRA_LISTENER_ROW},
                               'LISTENER_DENIED'),
        }
        for name, (content, code) in cases.items():
            with self.subTest(vector=name):
                events = ServiceEvents()
                gate = native_gate(content=kernel_proc(content), supervisor=supervision(events))
                with self.assertRaisesRegex(topology.TopologyError, '^%s$' % code): gate.admit()
                self.assertEqual(events.subscriptions, [])  # denied before supervision or prompt
                with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_FAILED$'):
                    gate.require_current()

    def test_missing_proxy_fail(self):
        gate = native_gate(content=kernel_proc({'/proc/net/tcp': TCP4_HEADER}))
        with self.assertRaisesRegex(topology.TopologyError, '^LISTENER_DENIED$'): gate.admit()
        with self.assertRaisesRegex(topology.TopologyError, '^LISTENER_DENIED$'):
            topology.admit_topology(snapshot(listeners=()), authority(), (100, 10), (100, 10))

    def test_extra_abstract_UNIX_agent_fail(self):
        rows = UNIX_HEADER + unix_row(4321, '@agent', flags=0x00010000)
        self.assertEqual(topology._abstract(rows), ('ABSTRACT:@agent',))
        gate = native_gate(content=kernel_proc({'/proc/net/unix': rows}))
        with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_DENIED$'): gate.admit()
        with self.assertRaisesRegex(topology.TopologyError, '^TOPOLOGY_DENIED$'):
            topology.admit_topology(snapshot(abstract_unix=('ABSTRACT:@agent',)),
                                    authority(), (100, 10), (100, 10))

    def test_incorrect_uid_seccomp_fd_fail(self):
        base = snapshot()
        browser = base.role_handoffs[1]
        attestation = browser.attestation
        donor = dataclasses.replace(attestation.fds[3], purpose='donor')
        cases = {
            'incorrect_uid': dataclasses.replace(attestation, uids=(0, 0, 0)),
            'seccomp_mode': dataclasses.replace(attestation, seccomp=0),
            'fd_substitution': dataclasses.replace(
                attestation, fds=attestation.fds[:3] + (donor,) + attestation.fds[4:]),
        }
        for name, changed in cases.items():
            with self.subTest(vector=name):
                roles = tuple(dataclasses.replace(h, attestation=changed) if h is browser else h
                              for h in base.role_handoffs)
                gate = native_gate([dataclasses.replace(base, role_handoffs=roles)])
                with self.assertRaisesRegex(topology.TopologyError, '^ROLE_DENIED$'): gate.admit()

    def test_role_probe_failed_or_skipped_fail(self):
        base = snapshot()
        cases = {
            'probe_attempted': dataclasses.replace(base.probes[0], attempted=False),
            'probe_failed': dataclasses.replace(base.probes[0], outcome='ALLOWED', owned_receiver_count=1),
        }
        for name, probe in cases.items():
            with self.subTest(vector=name):
                gate = native_gate([dataclasses.replace(base, probes=(probe,) + base.probes[1:])])
                with self.assertRaisesRegex(topology.TopologyError, '^PROBE_DENIED$'): gate.admit()

    def test_host_listener_not_guest_loopback(self):
        host = topology.Listener('HOST', 'TCP', '127.0.0.1', 3128, 10004)
        with self.assertRaisesRegex(topology.TopologyError, '^LISTENER_DENIED$'):
            topology.admit_topology(snapshot(listeners=(host,)), authority(), (100, 10), (100, 10))
        # The native parser reports guest-namespace sockets only.
        self.assertEqual(topology._network_rows(TCP4_HEADER + LISTENER_ROW, 'TCP', 4),
                         (topology.Listener('GUEST', 'TCP', '127.0.0.1', 3128, 10004),))

    def test_observation_skew_beyond_window_fails(self):
        self.assertEqual(topology.GUEST_OBSERVATION_WINDOW_MS, 100)
        observed = snapshot(observed_wall=80, observed_monotonic=10)
        topology.admit_topology(observed, authority(), (80, 10), (180, 110))  # exactly the window
        for after in ((181, 110), (180, 111), (181, 111)):
            with self.subTest(after=after), self.assertRaisesRegex(topology.TopologyError, '^BINDING_DENIED$'):
                topology.admit_topology(observed, authority(), (80, 10), after)
        # Native: the capture's own sample is 101 ms older than the bracket end.
        gate = native_gate(clock=Clock((80, 10), (80, 10), (80, 10), (181, 111)))
        with self.assertRaisesRegex(topology.TopologyError, '^BINDING_DENIED$'): gate.admit()

    def test_named_negative_vectors_exported(self):
        a = authority()
        valid = json.loads(topology.admit_topology(snapshot(), a, (100, 10), (100, 10)).handoff)
        self.assertEqual(signed_v1(valid['payload']), topology._canonical(valid).decode('ascii'))
        changes, records = named_vector_changes(), []
        for identifier in NAMED_VECTOR_IDS:
            with self.subTest(vector=identifier):
                if identifier in GUEST_ONLY_VECTOR_IDS:
                    with self.assertRaisesRegex(topology.TopologyError, '^BINDING_DENIED$'):
                        topology.admit_topology(snapshot(observed_wall=80, observed_monotonic=10),
                                                a, (80, 10), (181, 111))
                    records.append({'id': identifier, 'hostVerifiable': False, 'path': None,
                                    'wire': None, 'guest': {'observed': [80, 10], 'bracketEnd': [181, 111],
                                    'windowMs': topology.GUEST_OBSERVATION_WINDOW_MS}})
                    continue
                path, value = changes[identifier]
                payload = json.loads(json.dumps(valid['payload']))
                set_path(payload, path, value)
                self.assertNotEqual(payload, valid['payload'])
                restored = json.loads(json.dumps(payload))
                set_path(restored, path, get_path(valid['payload'], path))
                self.assertEqual(restored, valid['payload'])  # only the named field differs
                wire = signed_v1(payload)
                with self.assertRaisesRegex(topology.TopologyError, '^HANDOFF_DENIED$'):
                    topology.verify_handoff(wire, a)
                records.append({'id': identifier, 'hostVerifiable': True, 'path': path,
                                'wire': wire, 'guest': None})
        self.assertEqual(tuple(item['id'] for item in records), NAMED_VECTOR_IDS)
        output = os.environ.get('TASK10_TOPOLOGY_OUTPUT')
        if output:
            with pathlib.Path(output + '.named-invalid.json').open('x', encoding='ascii') as handle:
                json.dump(records, handle, separators=(',', ':'), sort_keys=True)

    def test_tcp6_loopback_decodes_per_host_order_words(self):
        # T10-9: get_tcp6_sock prints %08X of each __be32 word as a host (LE) u32.
        self.assertEqual(be32_words(LOOPBACK6), '00000000000000000000000001000000')
        self.assertEqual(topology._ipv6_from_proc('00000000000000000000000001000000',
                                                  'be32_host_words'), LOOPBACK6)
        self.assertEqual(topology._ipv6_from_proc('0000000000000000FFFF00000100007F', 'be32_host_words'),
                         bytes(10) + b'\xff\xff' + bytes((127, 0, 0, 1)))
        self.assertEqual(topology._ipv6_from_proc('00000000000000000000000000000001', 'pi6'), LOOPBACK6)
        rows = TCP6_HEADER + tcp_row(0, LOOPBACK6, 3128, ANY6, 0, STATE_LISTEN, 10004, 125)
        self.assertEqual(topology._network_rows(rows, 'TCP', 6),
                         (topology.Listener('GUEST', 'TCP', '::1', 3128, 10004),))
        for text, printer in (('0000000000000000FFFF00000100007F', 'pi6'),        # %pi6 is lower case
                              ('0000000000000000ffff00000100007f', 'be32_host_words'),  # %08X upper
                              ('0' * 31, 'pi6'), ('0' * 32, 'hex'), (b'0' * 32, 'pi6')):
            with self.subTest(text=text, printer=printer), self.assertRaisesRegex(
                    topology.TopologyError, '^OBSERVATION_DENIED$'):
                topology._ipv6_from_proc(text, printer)

    def test_gate_rejects_non_native_adapter_and_missing_supervisor(self):
        bindings, _ = native_bindings()
        class Subclass(topology.NativeTopologyBindings): pass
        sources = SnapshotSources()
        foreign = (
            Adapter([snapshot()]),
            Subclass(ProcPort(), sources.roles, sources.devices, sources.probes, sources.proxy,
                     topology._NATIVE_SEAL),
            topology.NativeTopologyBindings(ProcPort(), sources.roles, sources.devices,
                                            sources.probes, sources.proxy, object()),
        )
        for adapter in foreign:
            with self.subTest(adapter=type(adapter).__name__), self.assertRaisesRegex(
                    topology.TopologyError, '^ADAPTER_DENIED$'):
                topology.TopologyGate(authority(), adapter, supervisor=supervision())
        for supervisor in (None, object()):
            with self.subTest(supervisor=supervisor), self.assertRaisesRegex(
                    topology.TopologyError, '^ADAPTER_DENIED$'):
                topology.TopologyGate(authority(), bindings, supervisor=supervisor)
        with self.assertRaises(TypeError): topology.TopologyGate(authority(), bindings)
        with self.assertRaises(TypeError):
            topology.TopologyGate(authority(), bindings, supervision())
        # T10-12: a subscription acquired inside begin() without a stop surface
        # stays typed cleanup authority; it is never dropped as OBSERVATION_DENIED.
        orphan = object()
        class OrphanEvents:
            def subscribe_fixed(self, events, callback): return orphan
        gate = native_gate(supervisor=topology.select_native_supervisor(
            topology.ServiceCreationMonitor(OrphanEvents(), RUN), 'linux', 'aarch64'))
        with self.assertRaises(topology.CleanupFailure) as caught: gate.admit()
        self.assertIs(caught.exception.cleanup, gate)
        self.assertIn(orphan, gate.unresolved_cleanup)
        self.assertTrue(gate.cleanup_uncertain)

    def test_n5a_drift_during_pending_capture_is_typed_cleanup_at_gate(self):
        # T10-5 regression at the gate (reviewer witness n5_probe.py, N5-A).
        entered, release = threading.Event(), threading.Event()
        bindings, sources = native_bindings()
        collect = sources.roles.collect
        def blocking(authority):
            entered.set(); release.wait(5)
            return collect(authority)
        sources.roles.collect = blocking
        gate = topology.TopologyGate(authority(clock=Clock(*([(100, 10)] * 50))), bindings,
                                     supervisor=supervision())
        errors = []
        def admit():
            try: gate.admit()
            except Exception as error: errors.append(error)
        worker = threading.Thread(target=admit, daemon=True); worker.start()
        try:
            self.assertTrue(entered.wait(2))
            with self.assertRaises(topology.CleanupFailure) as caught: gate.topology_drifted()
            self.assertIs(caught.exception.cleanup, gate)
            self.assertTrue(gate.cleanup_uncertain)
            self.assertIn(bindings.capture_owner, gate._pending_captures.values())
        finally:
            release.set(); worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], topology.TopologyError)
        self.assertFalse(gate.cleanup_uncertain)
        self.assertIn(id(bindings.capture_owner), gate._retired)
        self.assertTrue(sources.cleaned)  # the collected roles were stopped by their owner

    def test_n5b_ordinary_close_failure_is_typed_cleanup_at_gate(self):
        # T10-6 regression at the gate (reviewer witness n5_probe.py, N5-B).
        class Owner:
            def __init__(self): self.chunks, self.closes = [ROUTE4_HEADER, b''], 0
            def read(self, limit): return self.chunks.pop(0)
            def close(self):
                self.closes += 1
                raise OSError('ordinary close failure')
            def cleanup(self): pass
        failing = Owner()
        port = ProcPort()
        open_owned = port.open_owned
        port.open_owned = lambda path, flags: failing if path == '/proc/net/route' else open_owned(path, flags)
        bindings, _ = native_bindings(port=port)
        gate = topology.TopologyGate(authority(), bindings, supervisor=supervision())
        with self.assertRaises(topology.CleanupFailure) as caught: gate.admit()
        self.assertEqual(str(caught.exception), 'CLEANUP_UNCERTAIN')
        self.assertIs(caught.exception.cleanup, gate)
        self.assertTrue(gate.cleanup_uncertain)
        self.assertIn(failing, gate.unresolved_cleanup)
        self.assertEqual(bindings._unresolved, [failing])
        self.assertEqual(failing.closes, 1)

    def test_n5b_read_raises_cleanup_failure_with_owner_and_primary_cause(self):
        # compA M-1: the adapter-level _read binds the owner and the primary cause.
        for primary in (OSError('inert read failure'), topology.TopologyError('OBSERVATION_DENIED'), None):
            with self.subTest(primary=primary):
                class Owner:
                    def read(self, limit):
                        if primary is not None: raise primary
                        return b''
                    def close(self): raise OSError('ordinary close failure')
                    def cleanup(self): pass
                owner = Owner()
                class Port:
                    def open_owned(self, path, flags): return owner
                bindings, _ = native_bindings(port=Port())
                with self.assertRaises(topology.CleanupFailure) as caught: bindings._read('/proc/net/route')
                self.assertIs(caught.exception.cleanup, owner)
                self.assertIs(caught.exception.__cause__, primary)
                self.assertEqual(bindings._unresolved, [owner])

    def test_success_path_drift_relatches_cleanup(self):
        # compA M-2, with the reviewer's sys.settrace arrangement (probes/
        # review_race_test.py): a drift between _attempt's final drift check and
        # its pending-capture pop skipped the still-pending capture owner.
        lines, start = inspect.getsourcelines(topology.TopologyGate._attempt)
        ret_line = next(start + i for i, l in enumerate(lines) if l.strip() == 'return proof')
        for operation in ('admit', 'require_current'):
            with self.subTest(operation=operation):
                events = ServiceEvents()
                gate, bindings, collection, kernel = native_capture_fixture(
                    Clock(), lambda path: None, supervisor=supervision(events))
                if operation == 'require_current': gate.admit()
                begun = len(events.subscriptions)
                at_return, release = threading.Event(), threading.Event()
                def trace(frame, event, arg):
                    if (event == 'line' and frame.f_code is topology.TopologyGate._attempt.__code__
                            and frame.f_lineno == ret_line):
                        at_return.set(); release.wait(2)
                    return trace
                errors, results = [], []
                def run():
                    sys.settrace(trace)
                    try: results.append(getattr(gate, operation)())
                    except Exception as error: errors.append(error)
                    finally: sys.settrace(None)
                worker = threading.Thread(target=run, daemon=True); worker.start()
                try:
                    self.assertTrue(at_return.wait(2))
                    with self.assertRaises(topology.CleanupFailure) as caught: gate.topology_drifted()
                    self.assertIs(caught.exception.cleanup, gate)  # capture still pending here
                finally:
                    release.set(); worker.join(5)
                self.assertFalse(worker.is_alive())
                self.assertEqual(results, [])
                self.assertEqual([str(error) for error in errors], ['TOPOLOGY_DRIFT'])
                self.assertNotIsInstance(errors[0], topology.CleanupFailure)
                self.assertFalse(gate.cleanup_uncertain)
                self.assertIn(id(bindings.capture_owner), gate._retired)
                self.assertEqual(gate._pending_captures, {})
                self.assertEqual(kernel.stops, list(reversed(kernel.spawned)))
                self.assertEqual(len(events.subscriptions), begun)  # no supervision after a drift

    def test_legacy_task8_probe_source_removed(self):
        # T10-4 (P9): the legacy probe catalogue and its native attempts are gone;
        # the composition's probe epoch is the only probe source.
        for name in ('TASK8_PROBE_CASES', 'select_task8_probe_source', 'Task10NativeAttempts',
                     'Task8ProbeSource'):
            with self.subTest(name=name):
                self.assertFalse(hasattr(topology, name))

    def test_guest_topology_test_is_gated_native_test(self):
        # T10-8: tests/guest/topology_test.py has no native default; without a
        # native port every test errors (never passes, never skips). Stage 2 Task 6:
        # the selector needs the sealed NativeKernelPort, which only the trusted
        # bootstrap embedding configures there.
        for platform_name, machine in (('linux', 'aarch64'), ('darwin', 'arm64')):
            for kernel in (None, event_port_fixture.offline_kernel()):
                with self.subTest(platform=platform_name, kernel=type(kernel).__name__), self.assertRaisesRegex(
                        topology.RuntimeGateUnavailable, '^NATIVE_TOPOLOGY_PORT_UNAVAILABLE$'):
                    topology.select_native_topology_port(platform_name, machine, kernel=kernel)
        guest = load('task04_guest_topology_test', 'tests/guest/topology_test.py')
        suite = unittest.defaultTestLoader.loadTestsFromModule(guest)
        result = unittest.TestResult()
        suite.run(result)
        self.assertGreater(result.testsRun, 0)
        self.assertEqual((result.failures, result.skipped, result.expectedFailures,
                          result.unexpectedSuccesses), ([], [], [], []))
        self.assertEqual(len(result.errors), result.testsRun)
        for _, trace in result.errors:
            self.assertIn('RuntimeGateUnavailable: NATIVE_TOPOLOGY_PORT_UNAVAILABLE', trace)


def execute_fixed_probes(port):
    """Request every reviewed probe exactly once; return typed observations."""
    return tuple(port.execute(identifier) for identifier in PROBES)


class InertGuestDriverTests(unittest.TestCase):
    """Inert driver coverage moved from tests/guest/topology_test.py (T10-8).

    These are unit tests over doubles. They select and execute no probe and
    are never evidence for the gated native guest file.
    """
    def test_each_fixed_probe_is_requested_once_in_reviewed_order(self):
        class Port:
            def __init__(self): self.requested = []
            def execute(self, identifier):
                self.requested.append(identifier)
                return ('OBSERVED', identifier)
        port = Port()
        self.assertEqual(execute_fixed_probes(port), tuple(('OBSERVED', item) for item in PROBES))
        self.assertEqual(tuple(port.requested), PROBES)
        self.assertEqual(PROBES, topology.FIXED_PROBE_IDS)

    def test_probe_failure_stops_without_self_authorizing_result(self):
        class Port:
            def __init__(self): self.requested = []
            def execute(self, identifier):
                self.requested.append(identifier)
                if len(self.requested) == 3: raise RuntimeError('inert failure')
                return identifier
        port = Port()
        with self.assertRaisesRegex(RuntimeError, '^inert failure$'):
            execute_fixed_probes(port)
        self.assertEqual(tuple(port.requested), PROBES[:3])

    def test_task8_role_and_task9_proxy_adapters_retain_owned_authority(self):
        class Handle:
            def __init__(self): self.stops = 0
            async def stopOwned(self, deadline):
                self.stops += 1
                return {'status':'STOPPED','runId':'1' * 32}
            async def waitExit(self, deadline):
                return {'status':'EXITED','runId':'1' * 32}
        class Bridge:
            def __init__(self): self.activated = 0; self.handle = Handle(); self.cleaned = []
            def collectOwned(self, launches): return ('roles', launches)
            def cleanupOwned(self, handoffs): self.cleaned.append(handoffs)
            async def activateOnce(self, grant):
                self.activated += 1
                return self.handle
        bridge = Bridge()
        with self.assertRaisesRegex(topology.TopologyError, '^COMPOSITION_UNAVAILABLE$'):
            topology.select_task8_roles(bridge, object())
        self.assertEqual((bridge.activated, bridge.handle.stops, bridge.cleaned), (0, 0, []))

        class Observer:
            def __init__(self): self.seen = []
            def observeAccepted(self, policy): self.seen.append(policy); return 'runtime'
        # A caller cannot fabricate the accepted Task9 seal.
        with self.assertRaises(topology.TopologyError):
            topology.select_task9_proxy_source(Observer(), object())

    def test_native_supervision_is_explicit_owned_and_drift_callback_is_retained(self):
        class Handle:
            def __init__(self): self.stops = 0
            def stop_owned(self): self.stops += 1
        class Monitor:
            def __init__(self): self.callback = None; self.handle = Handle()
            def beginOwned(self, handoff, callback):
                self.callback = callback
                return self.handle
        monitor = Monitor()
        supervisor = topology.select_native_supervisor(monitor, 'linux', 'aarch64')
        handle = supervisor.begin('authenticated-handoff', lambda: None)
        self.assertIs(handle, monitor.handle)
        self.assertIsNotNone(monitor.callback)
        with self.assertRaises(topology.TopologyError):
            topology.select_native_supervisor(monitor, 'darwin', 'arm64')

    def test_concrete_service_monitor_subscribes_only_finite_events(self):
        class Owner:
            def stop_owned(self, deadline): return {'status':'STOPPED','run_id':'1' * 32}
        class Events:
            def subscribe_fixed(self, events, callback):
                self.events, self.callback = events, callback
                return Owner()
        events, drift = Events(), []
        monitor = topology.ServiceCreationMonitor(events, '1' * 32)
        handle = monitor.beginOwned('wire', lambda: drift.append(True))
        self.assertEqual(events.events, ('DEVICE','NIC','ROUTE','DNS','LISTENER','UNIX','ROLE'))
        events.callback('LISTENER'); events.callback(object())
        self.assertEqual(drift, [True,True])
        self.assertEqual(handle.stop_owned(120000)['status'], 'STOPPED')
        with self.assertRaises(topology.TopologyError): monitor.beginOwned('wire', lambda: None)


class ProxyStopFactsTests(unittest.TestCase):
    """Task 22e (S2-R101): ProxyChildAuthority.stop_owned keeps which of its branches decided, with the accepted
    TERMINAL's code and cleanupStatus. Only observe_stop(seal), under a MeasureSeal, reads them (measurement M18), each
    as a fixed literal or None; no decision reads them, and the gate never calls the accessor."""
    # An independent oracle of the branch names.
    PATHS = ('ARGUMENT_DENIED', 'BUSY', 'STORED', 'START_FAILED', 'RECEIPT', 'RECEIPT_DENIED', 'REQUEST_DENIED',
             'WRITE_DENIED', 'READ_FAILED', 'FRAME_REFUSED', 'TERMINAL_ACCEPTED')
    NONE = {'stopPath': None, 'terminalCode': None, 'cleanupStatus': None}

    def authority(self, clock=None):
        authority, child, _, kernel, _, _ = literal_proxy_authority(
            shared_confinement_fixture(), binding=event_binding(), clock=clock or Clock())
        self.assertTrue(callable(getattr(authority, 'observe_stop', None)), 'no sealed stop accessor (S2-R101)')
        return authority, child, kernel

    def facts(self, authority):
        value = authority.observe_stop(confinement.measure_seal())
        self.assertEqual(sorted(value), ['cleanupStatus', 'stopPath', 'terminalCode'])
        self.assertIn(value['stopPath'], self.PATHS + (None,))
        # Fixed literals only: each value is the module's own literal object (the PROXY outcome codes for the code),
        # never the frame's decoded text.
        for key, literals in (('stopPath', topology._PROXY_STOP_PATHS), ('terminalCode', tuple(proxy._OUTCOME_CODES)),
                              ('cleanupStatus', topology._PROXY_CLEANUP_STATUSES)):
            if value[key] is not None:
                self.assertTrue(any(value[key] is literal for literal in literals),
                                '%s %r is not the module literal' % (key, value[key]))
        return value

    def terminal(self, child, **changes):
        """The literal child's TERMINAL with CHANGES (drop=True: never sent), MAC'd as the child sends it."""
        send = child.send
        def changed(kind, payload):
            if kind != 'PROXY_TERMINAL': return send(kind, payload)
            if changes.get('drop'): return None
            return send(kind, dict(payload, **changes))
        child.send = changed

    def test_a_clean_stop_names_the_accepted_terminal_in_fixed_literals(self):
        authority, _, _ = self.authority()
        self.assertEqual(self.facts(authority), self.NONE)
        self.assertEqual(authority.stop_owned(60000)['status'], 'STOPPED')
        facts = self.facts(authority)
        self.assertEqual(facts, {'stopPath': 'TERMINAL_ACCEPTED', 'terminalCode': 'COMPLETE', 'cleanupStatus': 'PROVEN'})
        # The module's own literals, never the frame's decoded text.
        self.assertIs(facts['terminalCode'], next(code for code in proxy._OUTCOME_CODES if code == 'COMPLETE'))
        # A second stop returns the stored receipt; that is the branch that decided it.
        self.assertEqual(authority.stop_owned(60000)['status'], 'STOPPED')
        self.assertEqual(self.facts(authority), dict(self.NONE, stopPath='STORED'))

    def test_an_uncertain_cleanup_keeps_timeout_and_is_named(self):
        """Boot 5's stop, as the accessor now records it."""
        authority, child, _ = self.authority()
        self.terminal(child, code='CLEANUP_UNCERTAIN', cleanupStatus='UNCERTAIN')
        self.assertEqual(authority.stop_owned(60000)['status'], 'TIMEOUT')
        self.assertEqual(self.facts(authority), {'stopPath': 'TERMINAL_ACCEPTED', 'terminalCode': 'CLEANUP_UNCERTAIN',
                                                 'cleanupStatus': 'UNCERTAIN'})

    def test_each_branch_that_decides_is_named(self):
        def write_denied(authority, child, kernel):
            def write(owned, data):
                if data != b'STOP': raise OSError('inert write')
                return child.write(owned, data)
            kernel.write_proxy_frame = write
        def expired(authority, child, kernel):
            # The binding's expiry (190) reached: the client refuses its STOP request.
            clock.samples, clock.last = [], (190, 10)
        cases = (
            ('RECEIPT', lambda a, c, k: setattr(k, 'terminal_receipt', lambda owned: {'status': 'EXITED'}), 'STOPPED'),
            ('RECEIPT_DENIED', lambda a, c, k: setattr(k, 'terminal_receipt', lambda owned: {'status': 'KILLED'}),
             'TIMEOUT'),
            ('REQUEST_DENIED', expired, 'TIMEOUT'),
            ('WRITE_DENIED', write_denied, 'TIMEOUT'),
            ('READ_FAILED', lambda a, c, k: self.terminal(c, drop=True), 'TIMEOUT'),
            ('FRAME_REFUSED', lambda a, c, k: self.terminal(c, code='NOT_AN_OUTCOME'), 'TIMEOUT'),
        )
        for path, setup, status in cases:
            with self.subTest(path=path):
                clock = Clock()
                authority, child, kernel = self.authority(clock)
                setup(authority, child, kernel)
                self.assertEqual(authority.stop_owned(60000)['status'], status)
                self.assertEqual(self.facts(authority), dict(self.NONE, stopPath=path))
        with self.subTest(path='START_FAILED'):
            authority, _, _ = self.authority()
            with mock.patch.object(topology.CleanupBudget, 'start_terminal', side_effect=RuntimeError('inert')):
                self.assertEqual(authority.stop_owned(60000)['status'], 'TIMEOUT')
            self.assertEqual(self.facts(authority), dict(self.NONE, stopPath='START_FAILED'))
        with self.subTest(path='BUSY'):
            authority, _, _ = self.authority()
            authority._lock.acquire()
            try:
                self.assertEqual(authority.stop_owned(60000)['status'], 'TIMEOUT')
            finally:
                authority._lock.release()
            self.assertEqual(self.facts(authority), dict(self.NONE, stopPath='BUSY'))
        for remaining in (-1, 60001, True, '1'):
            with self.subTest(path='ARGUMENT_DENIED', remaining=remaining):
                authority, _, _ = self.authority()
                with self.assertRaisesRegex(topology.TopologyError, '^CLEANUP_UNCERTAIN$'):
                    authority.stop_owned(remaining)
                self.assertEqual(self.facts(authority), dict(self.NONE, stopPath='ARGUMENT_DENIED'))

    def test_only_a_measure_seal_reads_them(self):
        authority, _, _ = self.authority()
        authority.stop_owned(60000)
        for seal in (None, object(), 'seal', confinement.MeasureSeal):
            with self.subTest(seal=seal), self.assertRaisesRegex(topology.TopologyError, '^MEASURE_DENIED$'):
                authority.observe_stop(seal)


# --- Task 22f (ruling S2-R102; contract S4b): the AUDIT_SET group's one AUDIT_EXECVE ---------------------------------
INIT_FILE = ROOT / 'guest/init.py'
SWIFT_VM_CONFIGURATION = ROOT / 'host/Sources/AcceptanceCore/VMConfiguration.swift'
# include/uapi/linux/binfmts.h:19 BINPRM_BUF_SIZE: load_script sees only this much of the script (fs/binfmt_script.c:58).
BINPRM_BUF_SIZE = 256
# A test value for the owner's argv: printable, so every argument is quoted.
TEST_ARGV = ['/opt/acceptance/runtime/python/bin/python3', '-I', '-B', '/opt/acceptance/guest/confinement.py',
             'bootstrap']


def load_script_argv(head, argv):
    """The test's transcription of load_script (fs/binfmt_script.c:34-123) for a script whose first BINPRM_BUF_SIZE
    bytes are HEAD, exec'd with ARGV: the argv the interpreter gets, or None (-ENOEXEC, or a line that does not end
    inside the buffer: the truncated-line branch :60-70 is not transcribed, so it is refused here, :58-59). Trailing
    spaces and tabs are trimmed (:72-73); the interpreter name runs to the first space, tab or NUL (:76-83, :26-32); everything after the spaces
    that follow it, to the line's end, is the one optional argument (:84-86). remove_arg_zero drops argv[0] (:106),
    then the interpreter, the optional argument and the script's filename lead the new argv (:109-123, stored in
    reverse)."""
    buf = head[:BINPRM_BUF_SIZE]
    if buf[:2] != b'#!' or b'\n' not in buf:
        return None
    end = buf.index(b'\n')
    while buf[end - 1:end] in (b' ', b'\t'):
        end -= 1
    start = 2
    while start < end and buf[start:start + 1] in (b' ', b'\t'):
        start += 1
    if start == end:
        return None
    sep = start
    while sep < end and buf[sep:sep + 1] not in (b' ', b'\t', b'\0'):
        sep += 1
    interpreter, argument = buf[start:sep].decode('ascii'), None
    if sep < end and buf[sep:sep + 1] != b'\0':
        first = sep
        while buf[first:first + 1] in (b' ', b'\t'):
            first += 1
        argument = buf[first:end].split(b'\0')[0].decode('ascii')
    return [interpreter] + ([] if argument is None else [argument]) + [argv[0]] + list(argv[1:])


def boot_argv_init(line):
    """init/main.c: the kernel's argv_init for INIT (= the init= value) under boot LINE: argv_init[0] is the init
    filename (run_init_process, :1345-1357); init= clears every earlier argument (init_setup, :578-590); after it, a
    bare word (no '=') that no __setup consumes joins argv_init (unknown_bootoption, :561-572) and anything after "--"
    does too (set_init_arg, :503-521). This transcription refuses (None) any bare word or "--" after init=, so it
    never has to decide which bare words a __setup consumes."""
    words = line.split()
    inits = [index for index, word in enumerate(words) if word.startswith('init=')]
    if len(inits) != 1:
        return None
    after = words[inits[0] + 1:]
    if any('=' not in word for word in after):
        return None
    return [words[inits[0]][len('init='):]]


def boot5_install_stream(argv):
    """The install stream of the boot-5 diagnosis (task-21-boot5-event-diagnosis.md), rebuilt from test values and the
    shipped argv ARGV, never from boot bytes: the held AUDIT_KERNEL record and the alternate-entry kill pair, then the
    PID 1 receiver's AUDIT_SET group (five CONFIG_CHANGE bodies; the sendto SYSCALL with a0 the native double's audit
    descriptor NATIVE_AUDIT_FD (Task 23, S2-R107 D5; a test value, never a boot's), a2 and exit the request's length (Task 23b);
    the stale AUDIT_EXECVE; a PROCTITLE of ARGV joined by NULs; EOE) and its clean AUDIT_ADD_RULE group."""
    def syscall(serial, length):
        return audit_nlmsg(1300, ('audit(1.000:%d): arch=c00000b7 syscall=206 success=yes exit=%d a0=%x a1=ffffd8a0 '
                                  'a2=%x a3=%s items=0 ppid=0 pid=%d' % (serial, length, NATIVE_AUDIT_FD, length,
                                                                           A3_NO_FLAGS, RECEIVER_PID))
                           .encode('ascii'))
    def proctitle(serial):
        return audit_nlmsg(1327, ('audit(1.000:%d): proctitle=%s' % (
            serial, '\0'.join(argv).encode('ascii').hex().upper())).encode('ascii'))
    held = [audit_kernel_record(1)] + kill_pair(812)
    groups = ([audit_config_change(INSTALL_SET_SERIAL, body) for body in install_set_bodies(RECEIVER_PID)]
              + [syscall(INSTALL_SET_SERIAL, SET_REQUEST_BYTES), stale_execve(INSTALL_SET_SERIAL, argv[:3]),
                 proctitle(INSTALL_SET_SERIAL), audit_eoe(INSTALL_SET_SERIAL)]
              + [audit_config_change(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES[0]), syscall(INSTALL_RULE_SERIAL, RULE_REQUEST_BYTES),
                 proctitle(INSTALL_RULE_SERIAL), audit_eoe(INSTALL_RULE_SERIAL)])
    return held, groups


class InstallExecveTests(unittest.TestCase):
    """Task 22f (ruling S2-R102; contract S4b): natively the event owner is PID 1, and the exit of its AUDIT_SET writes
    one stale AUDIT_EXECVE between that group's SYSCALL and PROCTITLE. Exactly that record is admitted, required on the
    native path; anything else in an install group stays AUDIT_CONFIG_CHANGED. Records are literal test values."""

    def native_code(self, groups, *, argv=TEST_ARGV, held=None):
        with mock.patch.object(topology.sys, 'orig_argv', list(argv)):
            return native_install_code(groups=groups, **({} if held is None else {'held': held}))

    def install_events(self, groups, *, argv=TEST_ARGV):
        native = InstallRecords(groups=groups)
        budget = topology.CleanupBudget(clock=Clock((100, 10), (100, 10), (100, 10)))
        with mock.patch.object(topology.sys, 'orig_argv', list(argv)):
            return topology.LinuxBootstrapEventSource.install(
                event_binding(), topology.qualify_offline_event_native(native), budget, expected_kills=())

    def offline_code(self, groups):
        """None when the offline install over GROUPS completes and its first barrier publishes, else the code."""
        try:
            owner = self.install_events(groups)
            owner.barrier()
        except topology.TopologyError as error:
            return str(error)
        return None

    def shipped_argv(self):
        init = load('task22f_init', 'guest/init.py')
        return list(init._BOOTSTRAP_ARGV)

    # --- the boot-5 stream ------------------------------------------------------------------------------------------
    def test_boot5_install_stream_installs(self):
        """The diagnosed boot-5 stream (its AUDIT_SET group holds the stale AUDIT_EXECVE) installs, with the owner's
        argv the shipped bootstrap argv (guest/init.py _BOOTSTRAP_ARGV, exec'd as is). Before Task 22f it latched
        AUDIT_CONFIG_CHANGED at the group's close (8 records against configs + 2)."""
        argv = self.shipped_argv()
        held, groups = boot5_install_stream(argv)
        self.assertEqual(self.native_code(groups, argv=argv, held=held), None)
        with mock.patch.object(topology.sys, 'orig_argv', argv):
            owner, kernel = native_owner(NativeKernel(held=held, groups=groups))
        self.assertTrue(owner._installed)
        self.assertEqual(owner.barrier().generation, 1)
        self.assertEqual(len(groups), 13)   # 5 + SYSCALL + EXECVE + PROCTITLE + EOE, then 1 + 3

    def test_native_install_with_the_stale_record_from_this_process(self):
        """The default native fixture: the record is built from this process's own sys.orig_argv, as the owner reads
        it; the owner installs and publishes."""
        owner, _ = native_owner()
        self.assertTrue(owner._installed)
        self.assertEqual(owner.barrier().generation, 1)

    # --- refusals ---------------------------------------------------------------------------------------------------
    # Task 23 (S2-R107 D5): each group's PROCTITLE is ARGV's, the owner's own command line under native_code's patch.
    def set_group(self, *, extra=(), argv=TEST_ARGV):
        return install_group(INSTALL_SET_SERIAL, install_set_bodies(RECEIVER_PID), pid=RECEIVER_PID, exit_code=SET_REQUEST_BYTES,
                             extra=list(extra), argv=argv)

    def rule_group(self, *, extra=(), argv=TEST_ARGV):
        return install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, pid=RECEIVER_PID, exit_code=RULE_REQUEST_BYTES,
                             extra=list(extra), argv=argv)

    def test_each_other_execve_shape_stays_audit_config_changed(self):
        good = stale_execve(INSTALL_SET_SERIAL, TEST_ARGV[:3])
        set_rows = self.set_group(extra=[good])
        self.assertEqual(self.native_code(set_rows + self.rule_group()), None)   # the control
        def body(text):
            return audit_nlmsg(1309, ('audit(1.000:%d): %s' % (INSTALL_SET_SERIAL, text)).encode('ascii'))
        quoted = ['"%s"' % value for value in TEST_ARGV[:3]]
        cases = {
            'absent on the native path (required)': self.set_group() + self.rule_group(),
            'in the AUDIT_ADD_RULE group instead': (
                self.set_group() + self.rule_group(extra=[stale_execve(INSTALL_RULE_SERIAL, TEST_ARGV[:3])])),
            'in the AUDIT_ADD_RULE group too': (
                set_rows + self.rule_group(extra=[stale_execve(INSTALL_RULE_SERIAL, TEST_ARGV[:3])])),
            'two in the AUDIT_SET group': self.set_group(extra=[good, good]) + self.rule_group(),
            'before the SYSCALL': set_rows[:5] + [good] + set_rows[5:6] + set_rows[7:] + self.rule_group(),
            'after the PROCTITLE': set_rows[:6] + set_rows[7:8] + [good] + set_rows[8:] + self.rule_group(),
            'before the group claim': [good] + set_rows[:6] + set_rows[7:] + self.rule_group(),
            'fields out of order': self.set_group(extra=[body('argc=3 a0=%s a2=%s a1=%s' % (
                quoted[0], quoted[2], quoted[1]))]) + self.rule_group(),
            'a renamed field': self.set_group(extra=[body('argc=3 a0=%s a1=%s b2=%s' % tuple(quoted))]) + self.rule_group(),
            'a missing field': self.set_group(extra=[body('argc=3 a0=%s a1=%s' % tuple(quoted[:2]))]) + self.rule_group(),
            'an extra field': self.set_group(extra=[stale_execve(INSTALL_SET_SERIAL, TEST_ARGV[:3], tail=' key=(null)')])
                              + self.rule_group(),
            'a fourth argument': self.set_group(extra=[stale_execve(INSTALL_SET_SERIAL, TEST_ARGV[:4], argc=4)])
                                 + self.rule_group(),
            'argc 2': self.set_group(extra=[stale_execve(INSTALL_SET_SERIAL, TEST_ARGV[:3], argc=2)]) + self.rule_group(),
            'argc 4': self.set_group(extra=[stale_execve(INSTALL_SET_SERIAL, TEST_ARGV[:3], argc=4)]) + self.rule_group(),
            'a0 differs': self.set_group(extra=[stale_execve(INSTALL_SET_SERIAL, ['/usr/bin/python3', '-I', '-B'])])
                          + self.rule_group(),
            'a2 differs': self.set_group(extra=[stale_execve(INSTALL_SET_SERIAL, TEST_ARGV[:2] + ['-S'])])
                          + self.rule_group(),
            'a value hex-encoded that the kernel quotes': self.set_group(extra=[body('argc=3 a0=%s a1=%s a2=%s' % (
                TEST_ARGV[0].encode('ascii').hex().upper(), quoted[1], quoted[2]))]) + self.rule_group(),
            'the long form': self.set_group(extra=[body('argc=3 a0_len=%d a0[0]=%s a1=%s a2=%s' % (
                len(TEST_ARGV[0]), quoted[0], quoted[1], quoted[2]))]) + self.rule_group(),
            'another extra kind beside it': self.set_group(extra=[good, audit_nlmsg(1307, (
                'audit(1.000:%d): cwd="/"' % INSTALL_SET_SERIAL).encode('ascii'))]) + self.rule_group(),
        }
        for name, groups in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.native_code(groups), 'AUDIT_CONFIG_CHANGED')
        # A repeated field name is malformed before the install check: the source latches terminal (pre-existing).
        self.assertEqual(self.native_code(self.set_group(extra=[body('argc=3 a0=%s a1=%s a1=%s' % (
            quoted[0], quoted[1], quoted[1]))]) + self.rule_group()), 'EVENT_SOURCE_TERMINAL')

    def test_an_owner_argv_that_cannot_be_modelled_refuses_natively(self):
        """With fewer than three argv strings the owner has no expected text, so no AUDIT_EXECVE is admitted and the
        native install (where it is required) refuses."""
        groups = self.set_group(extra=[stale_execve(INSTALL_SET_SERIAL, ['/x', '-I'], argc=3)]) + self.rule_group()
        self.assertEqual(self.native_code(groups, argv=['/x', '-I']), 'AUDIT_CONFIG_CHANGED')
        self.assertEqual(self.native_code(self.set_group() + self.rule_group(), argv=['/x', '-I']),
                         'AUDIT_CONFIG_CHANGED')

    def test_hex_encoded_arguments_compare_in_the_kernels_encoding(self):
        """An argument holding a space, a quote, a control byte or a byte above 0x7e is UPPERCASE hex: the owner
        admits the record only in that encoding."""
        argv = ['/opt/a b/python3', '-I"', '-\tBé']
        # Task 23 (S2-R107 D5): the owner's command line also carries a fourth, printable argument, so the PROCTITLE
        # trim never examines the byte above 0x7f (a trailing one is unmodelled and refuses: TopologyTests.
        # test_p90_proctitle_model_of_the_bootstrap_argv).
        owner = argv + ['bootstrap']
        groups = (self.set_group(extra=[stale_execve(INSTALL_SET_SERIAL, argv)], argv=owner)
                  + self.rule_group(argv=owner))
        self.assertEqual(self.native_code(groups, argv=owner), None)
        quoted = audit_nlmsg(1309, ('audit(1.000:%d): argc=3 a0="%s" a1="%s" a2="%s"' % (
            INSTALL_SET_SERIAL, argv[0], argv[1], '-B')).encode('ascii'))
        self.assertEqual(self.native_code(self.set_group(extra=[quoted], argv=owner) + self.rule_group(argv=owner),
                                          argv=owner), 'AUDIT_CONFIG_CHANGED')

    # --- offline: optional, and the same shape when present ------------------------------------------------------
    def test_offline_the_record_is_optional_but_exact_when_present(self):
        set_rows = install_group(INSTALL_SET_SERIAL, install_set_bodies(4242), exit_code=SET_REQUEST_BYTES, argv=TEST_ARGV)
        rule_rows = install_group(INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, exit_code=RULE_REQUEST_BYTES, argv=TEST_ARGV)
        good = stale_execve(INSTALL_SET_SERIAL, TEST_ARGV[:3])
        for name, groups in (('absent', set_rows + rule_rows),
                             ('present', install_group(INSTALL_SET_SERIAL, install_set_bodies(4242), exit_code=SET_REQUEST_BYTES,
                                                       extra=[good], argv=TEST_ARGV) + rule_rows)):
            with self.subTest(case=name):
                self.assertEqual(self.offline_code(groups), None)
                self.assertEqual(self.install_events(groups).barrier().generation, 1)
        for name, groups in (
                ('in the AUDIT_ADD_RULE group', set_rows + install_group(
                    INSTALL_RULE_SERIAL, INSTALL_RULE_BODIES, exit_code=RULE_REQUEST_BYTES,
                    extra=[stale_execve(INSTALL_RULE_SERIAL, TEST_ARGV[:3])])),
                ('two', install_group(INSTALL_SET_SERIAL, install_set_bodies(4242), exit_code=SET_REQUEST_BYTES,
                                      extra=[good, good]) + rule_rows),
                ('argv mismatch', install_group(INSTALL_SET_SERIAL, install_set_bodies(4242), exit_code=SET_REQUEST_BYTES,
                                                extra=[stale_execve(INSTALL_SET_SERIAL, ['/bin/sh', '-I', '-B'])])
                 + rule_rows),
                ('before the claim', [good] + set_rows + rule_rows)):
            with self.subTest(case=name):
                self.assertEqual(self.offline_code(groups), 'AUDIT_CONFIG_CHANGED')

    def test_each_arrival_refusal_latches_on_arrival(self):
        """The AUDIT_EXECVE's own checks run when it arrives, not only at the group's close: with the group's EOE
        withheld, a refused record still ends the install AUDIT_CONFIG_CHANGED, while an admitted one leaves the group
        open until the drain's close (EVENT_INSTALL_INCOMPLETE)."""
        good = stale_execve(INSTALL_SET_SERIAL, TEST_ARGV[:3])
        def open_set(rows):   # the AUDIT_SET group without its EOE (its last row)
            return rows[:-1]
        set_rows = self.set_group(extra=[good])
        self.assertEqual(self.native_code(open_set(set_rows) + self.rule_group()), 'EVENT_INSTALL_INCOMPLETE')
        cases = {
            'a second one': open_set(self.set_group(extra=[good, good])),
            'before the SYSCALL': open_set(set_rows[:5] + [good] + set_rows[5:6] + set_rows[7:]),
            'after the PROCTITLE': open_set(set_rows[:6] + set_rows[7:8] + [good] + set_rows[8:]),
            'an argv mismatch': open_set(self.set_group(extra=[stale_execve(INSTALL_SET_SERIAL,
                                                                            TEST_ARGV[:2] + ['-S'])])),
        }
        for name, rows in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.native_code(rows + self.rule_group()), 'AUDIT_CONFIG_CHANGED')
        rule = self.rule_group(extra=[stale_execve(INSTALL_RULE_SERIAL, TEST_ARGV[:3])])
        self.assertEqual(self.native_code(set_rows + rule[:-1]), 'AUDIT_CONFIG_CHANGED')

    # --- the expected text and its encoding --------------------------------------------------------------------
    def test_expected_text_is_the_kernels_short_form(self):
        text = topology._install_execve_text
        self.assertEqual(text(TEST_ARGV), 'argc=3 a0="%s" a1="-I" a2="-B"' % TEST_ARGV[0])
        self.assertEqual(text(['', 'a"b', '\x7f']), 'argc=3 a0="" a1=%s a2=7F' % b'a"b'.hex().upper())
        for argv in (None, (), [], ['a'], ['a', 'b'], ('a', 'b', 'c'), ['a', 'b', 3], ['a', None, 'c']):
            with self.subTest(argv=argv):
                self.assertIsNone(text(argv))
        # Every byte but NUL, alone and inside text: the owner's encoding equals the test's transcription.
        for byte in range(1, 256):
            value = os.fsdecode(bytes([byte]))
            with self.subTest(byte=byte):
                self.assertEqual(text([value, 'x' + value + 'y', '-B']),
                                 'argc=3 a0=%s a1=%s a2="-B"' % (audit_execve_value(value),
                                                                 audit_execve_value('x' + value + 'y')))

    def test_argc_is_the_shipped_init_exec(self):
        """_INSTALL_EXECVE_ARGC is the argc of the kernel's own exec of init.py: the boot line's init= with no bare word
        after it (argv_init is the init path alone), through load_script and the shipped shebang's one interpreter
        argument. A shebang with no optional argument, or a different one, breaks this test."""
        found = re.findall(r'static let bootCommandLine = "([^"]*)"', SWIFT_VM_CONFIGURATION.read_text())
        self.assertEqual(len(found), 1)
        argv_init = boot_argv_init(found[0])
        self.assertEqual(argv_init, ['/opt/acceptance/guest/init.py'])
        head = INIT_FILE.read_bytes()[:BINPRM_BUF_SIZE]
        argv = load_script_argv(head, argv_init)
        self.assertEqual(argv, [TEST_ARGV[0], '-IB', '/opt/acceptance/guest/init.py'])
        self.assertEqual(len(argv), topology._INSTALL_EXECVE_ARGC)
        # The shipped bootstrap argv's first three strings are what the record's a0..a2 hold on the device.
        self.assertEqual(self.shipped_argv()[:3], TEST_ARGV[:3])
        # The transcriptions themselves.
        for line, want in ((b'#!/i\n', ['/i', 'S']), (b'#! /i  \t\n', ['/i', 'S']), (b'#!/i -IB\n', ['/i', '-IB', 'S']),
                           (b'#!/i  -I -B  \n', ['/i', '-I -B', 'S']), (b'#!/i\0x y\n', ['/i', 'S']),
                           (b'#!\n', None), (b'#!/i', None), (b'/i\n', None)):
            with self.subTest(line=line):
                self.assertEqual(load_script_argv(line, ['S']), want)
        for line, want in (('a init=/x', ['/x']), ('ro init=/x b=1', ['/x']), ('init=/x ro', None),
                           ('init=/x -- y', None), ('ro', None), ('init=/x init=/y', None)):
            with self.subTest(line=line):
                self.assertEqual(boot_argv_init(line), want)


if __name__ == '__main__':
    unittest.main()
