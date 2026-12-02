"""Stage 2 Task 3: the native event port and its late-binding factory (contract S2, S3; S2-D2, S2-D3).

Every case runs over an injected syscall recorder that stands in for the sealed LinuxBindings: it never reaches
libc, a socket or a descriptor. The NativeKernelPort around it is forged here with confinement's private seals,
only so that topology's exact-type checks see the native type (the same forging confinement_test uses for D5).
Nothing here is native evidence: the native port is qualified only in the gated tests/guest/event_port_test.py.

ABI values come from the committed coverage v2, looked up when a case runs; layouts are independent test literals.
"""
import hashlib
import importlib.util
import json
import pathlib
import struct
import sys
import types
import unittest
from types import MappingProxyType

ROOT = pathlib.Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


topology = load('task3_event_topology', 'guest/topology.py')
confinement = topology._CONFINEMENT

RUN = '3' * 32
MANIFEST = 'a' * 64
CONFIG = 'b' * 64
RECEIVER_PID = 4242
ROLE_PIDS = {500: 'CONTROLLER', 501: 'BROWSER', 502: 'VERIFIER', 503: 'PROXY'}
# The Chromium descriptor's identity in the recorder: st_dev with MAJOR 0xfd and MINOR 0x01 (the recorder's own
# major/minor decode it), st_ino 4711; test literals, never topology or event_port values.
CHROME_DEV, CHROME_INO = (0xfd << 8) | 0x01, 4711
COVERAGE = ROOT / 'appliance/abi-coverage-v2.json'
SCHEMA = ROOT / 'appliance/manifest.schema.json'
REFERENCES = {1: ROOT / 'appliance/bootstrap-event-reference.json',
              2: ROOT / 'appliance/bootstrap-event-reference-v2.json'}

# Independent R13 layouts (LP64 AArch64): struct user_msghdr (include/linux/socket.h:82-90), struct iovec
# (include/uapi/linux/uio.h:17-21), struct sockaddr_nl (include/uapi/linux/netlink.h:37-42), struct nlmsghdr
# (:52-58), struct nlmsgerr (:119-122) and struct inotify_event (include/uapi/linux/inotify.h).
MSGHDR, IOVEC, SOCKADDR_NL, NLMSGHDR, INOTIFY_EVENT = '<Qi4xQQQQI4x', '<QQ', '<HHII', '<IHHII', '<iIII'
MSG_NAME_OFFSET, MSG_IOV_OFFSET = 0, 16
# The kernel uevent socket broadcasts to group 1 (lib/kobject_uevent.c:331, :372, :717; cfg .groups = 1 at :761).
UEVENT_GROUP = 1

_COVERAGE = None


def cov(name):
    """The coverage v2 value of NAME; a missing id fails as an assertion when a case runs."""
    global _COVERAGE
    if _COVERAGE is None:
        _COVERAGE = {r['id']: r['value'] for r in json.loads(COVERAGE.read_bytes())['records']}
    if name not in _COVERAGE:
        raise AssertionError(name + ': symbol absent from coverage v2')
    return _COVERAGE[name]


def composition(version):
    """The manifest's policy.bootstrapComposition record for VERSION, built from the schema's matching positions
    (scan X38). The digest is read from the schema and checked against the reviewed file's bytes, never spelled."""
    fields = json.loads(SCHEMA.read_bytes())['definitions']['policy']['fields']['bootstrapComposition']['fields']
    position = fields['version']['values'].index(version)
    digest = fields['referenceDigest']['values'][position]
    assert hashlib.sha256(REFERENCES[version].read_bytes()).hexdigest() == digest, version
    return {'version': version, 'eventSource': fields['eventSource']['values'][position],
            'referenceDigest': digest, 'frameBytes': fields['frameBytes']['values'][0],
            'cleanupMs': fields['cleanupMs']['values'][0],
            'eventQueueCount': fields['eventQueueCount']['values'][0],
            'eventQueueBytes': fields['eventQueueBytes']['values'][0]}


def route_groups():
    """The netlink group numbers of topology's route mask: bit b of nl_groups is group b + 1
    (net/netlink/af_netlink.c:1048-1051, :1652)."""
    masks = [cov(name) for name in ('RTMGRP_LINK', 'RTMGRP_IPV4_IFADDR', 'RTMGRP_IPV4_ROUTE',
                                    'RTMGRP_IPV6_IFADDR', 'RTMGRP_IPV6_ROUTE')]
    return sorted(mask.bit_length() for mask in masks)


def nlmsg(kind, sequence, payload=b'', *, flags=0, pid=0, length=None):
    return struct.pack(NLMSGHDR, len(payload) + 16 if length is None else length, kind, flags, sequence, pid) + payload


def audit_record(text):
    """An asynchronous audit record as the kernel unicasts it: nlmsg_len excludes the header (kernel/audit.c:2439)."""
    payload = text.encode('ascii')
    return nlmsg(cov('AUDIT_SYSCALL'), 0, payload, length=len(payload))


def ack(request, *, error=0, flags=None):
    """The kernel's acknowledgement of REQUEST (net/netlink/af_netlink.c:2471-2490): NLMSG_ERROR at the request's
    sequence, the requester's port id, NLM_F_CAPPED on success, then the error and the request's header."""
    _, _, _, sequence, _ = struct.unpack_from(NLMSGHDR, request)
    capped = cov('NLM_F_CAPPED') if flags is None else flags
    return nlmsg(cov('NLMSG_ERROR'), sequence, struct.pack('<i', error) + request[:16], flags=capped, pid=777)


class Call:
    def __init__(self, name, fd=None, **info):
        self.name, self.fd, self.info = name, fd, info

    def __getattr__(self, name):
        try: return self.__dict__['info'][name]
        except KeyError: raise AttributeError(name) from None


class Sent:
    def __init__(self, fd, raw):
        self.fd, self.raw = fd, raw
        self.length, self.type, self.flags, self.seq, self.pid = struct.unpack_from(NLMSGHDR, raw)
        self.body = raw[16:]


class FakeOS:
    """The few os functions the port may use; a path-based call is recorded in path_calls and refused (a stat answers
    with a foreign identity instead, so the browser-executable test's assertions see it)."""
    def __init__(self, rec): self.rec = rec

    def getpid(self): return RECEIVER_PID

    def close(self, fd):
        self.rec.calls.append(Call('close', fd))
        if fd in self.rec.close_failures: raise OSError(5, 'injected close failure')

    def fstat(self, fd):
        self.rec.calls.append(Call('fstat', fd))
        return types.SimpleNamespace(st_dev=CHROME_DEV, st_ino=CHROME_INO)

    def major(self, dev): return dev >> 8

    def minor(self, dev): return dev & 0xff

    def pipe2(self, flags):
        self.rec.calls.append(Call('pipe2', None, flags=flags))
        return self.rec.allocate(), self.rec.allocate()

    def read(self, fd, count):
        self.rec.calls.append(Call('read', fd, count=count))
        queue = self.rec.inbox.setdefault(fd, [])
        if not queue: raise BlockingIOError(cov('EAGAIN'), 'empty')
        item = queue.pop(0)
        if type(item) is int: raise OSError(item, 'injected')
        return item

    def __getattr__(self, name):
        if name in ('stat', 'lstat', 'open', 'readlink', 'listdir'):
            def path_call(path, *args, **kwargs):
                self.rec.path_calls.append(name)
                if name == 'stat':
                    # Task 17 checkpoint review m8 (Task 3 M9): a path stat answers, with an identity unlike the
                    # pinned descriptor's, so a port that stats a path is caught by the test's own assertions.
                    return types.SimpleNamespace(st_dev=0, st_ino=1)
                raise AssertionError('path-based %s(%r)' % (name, path))
            return path_call
        raise AttributeError(name)


class Recorder:
    """Inert syscall recorder in place of LinuxBindings.syscall/os/select/monotonic/pin_programs."""
    def __init__(self):
        self.calls, self.sent, self.setsockopts, self.path_calls = [], [], [], []
        self.inbox, self.kinds, self.close_failures = {}, {}, set()
        self.getsockopt_value = 4194304
        self.next_fd, self.mono = 10, 1.0
        self.os = FakeOS(self)
        self.on_send = None
        self.chrome_fd = None

    def allocate(self):
        fd, self.next_fd = self.next_fd, self.next_fd + 1
        return fd

    def pairs(self): return [(call.name, call.fd) for call in self.calls]

    def names(self): return [call.name for call in self.calls]

    def queue(self, fd, *items): self.inbox.setdefault(fd, []).extend(items)

    def monotonic(self): return self.mono

    def select(self, readable, writable, exceptional, timeout):
        self.calls.append(Call('select', readable[0], timeout=timeout))
        if self.inbox.get(readable[0]): return readable, [], []
        self.mono += timeout
        return [], [], []

    def pin_programs(self, pins):
        self.calls.append(Call('pin_programs', None, pins=pins))
        fds = {}
        for pin in pins:
            fds[pin.path] = self.allocate()
        self.chrome_fd = fds[confinement.CHROME]
        return fds

    def syscall(self, nr, *args):
        handlers = {cov('__NR_socket'): self._socket, cov('__NR_bind'): self._bind,
                    cov('__NR_setsockopt'): self._setsockopt, cov('__NR_getsockopt'): self._getsockopt,
                    cov('__NR_sendto'): self._sendto, cov('__NR_recvmsg'): self._recvmsg,
                    cov('__NR_inotify_init1'): self._inotify_init1,
                    cov('__NR_inotify_add_watch'): self._inotify_add_watch}
        if nr not in handlers: raise AssertionError('unexpected syscall %d' % nr)
        return handlers[nr](*args)

    def _socket(self, family, kind, protocol):
        fd = self.allocate()
        self.kinds[fd] = protocol
        self.calls.append(Call('socket', fd, family=family, type=kind, protocol=protocol))
        return fd

    def _bind(self, fd, address, length):
        self.calls.append(Call('bind', fd, addr=struct.unpack(SOCKADDR_NL, address), length=length))
        return 0

    def _setsockopt(self, fd, level, name, value, length):
        (number,) = struct.unpack('<i', bytes(value)[:4])
        self.setsockopts.append((level, name, number))
        self.calls.append(Call('setsockopt', fd, level=level, optname=name, value=number, length=length))
        return 0

    def _getsockopt(self, fd, level, name, value, length):
        self.calls.append(Call('getsockopt', fd, level=level, optname=name))
        struct.pack_into('<i', value, 0, self.getsockopt_value)
        return 0

    def _sendto(self, fd, message, length, flags, address, address_length):
        family, _, pid, groups = struct.unpack(SOCKADDR_NL, address)
        self.calls.append(Call('sendto', fd, addr=(family, pid), groups=groups, flags=flags, length=length,
                               address_length=address_length))
        sent = Sent(fd, bytes(message)[:length])
        self.sent.append(sent)
        if self.on_send is not None: self.on_send(self, sent)
        return length

    def _recvmsg(self, fd, message, flags):
        self.calls.append(Call('recvmsg', fd, flags=flags))
        queue = self.inbox.setdefault(fd, [])
        if not queue: raise OSError(cov('EAGAIN'), 'empty')
        item = queue.pop(0)
        if type(item) is int: raise OSError(item, 'injected')
        sender, msg_flags, data = item if type(item) is tuple else (0, 0, item)
        name = message.pointers[MSG_NAME_OFFSET]
        vector = message.pointers[MSG_IOV_OFFSET]
        buffer = vector.pointers[0]
        size = struct.unpack(IOVEC, bytes(vector.data))[1]
        count = min(size, len(data))
        buffer.data[:count] = data[:count]
        struct.pack_into(SOCKADDR_NL, name.data, 0, cov('AF_NETLINK'), 0, sender, 0)
        fields = list(struct.unpack(MSGHDR, bytes(message.data)))
        fields[1], fields[6] = struct.calcsize(SOCKADDR_NL), msg_flags
        message.data[:] = struct.pack(MSGHDR, *fields)
        return count

    def _inotify_init1(self, flags):
        fd = self.allocate()
        self.calls.append(Call('inotify_init1', fd, flags=flags))
        return fd

    def _inotify_add_watch(self, fd, path, mask):
        self.calls.append(Call('inotify_add_watch', fd, path=bytes(path), mask=mask))
        return {b'/etc': 1, b'/etc/resolv.conf': 2}[bytes(path)]


def native_kernel(rec):
    """A NativeKernelPort whose sealed LinuxBindings delegate to REC (test-only forging of the private seals)."""
    identity = confinement.GuestRuntimeIdentity(
        confinement.ProgramPin(confinement.PYTHON, 'a' * 64),
        confinement.ProgramPin('/usr/lib/aarch64-linux-gnu/libc.so.6', 'b' * 64), 'c' * 64)
    bindings = confinement.LinuxBindings.__new__(confinement.LinuxBindings)
    bindings._runtime = confinement._ValidatedRuntime(identity, confinement._NATIVE_SEAL)
    bindings.syscall, bindings.os, bindings.select = rec.syscall, rec.os, rec.select
    bindings.monotonic, bindings.pin_programs = rec.monotonic, rec.pin_programs
    return confinement.NativeKernelPort(bindings, seal=confinement._NATIVE_KERNEL_SEAL)


def offline_kernel():
    return confinement.OfflineKernelPort(types.SimpleNamespace())


def pins():
    return tuple(confinement.ProgramPin(path, hashlib.sha256(path.encode()).hexdigest())
                 for path in sorted(confinement.PROGRAM_PATHS))


def role_set(kernel, *, waiting=True):
    """An OriginalRoleSet over KERNEL; WAITING publishes the four handoffs as bind_original_roles does."""
    config = confinement.BootstrapConfig(kernel, RUN, pins())
    binding = confinement.CompositionBinding(1, RUN, MANIFEST, CONFIG, 'd' * 64, 1, 190)
    roles = confinement.OriginalRoleSet(config, binding, topology.CleanupBudget(),
                                        confinement._COMPOSITION_SEAL)
    if not waiting:
        return roles
    handoffs = {}
    for pid, role in ROLE_PIDS.items():
        launch = confinement.prepare_role(role, confinement.RoleConfig(config, confinement.role_fds(role, RUN)))
        owned = confinement.NativeOwned(pid, RUN, role, object(), object())
        handoffs[role] = confinement.RoleHandoff(launch, types.SimpleNamespace(pid=pid), kernel, owned)
        roles._facts[role] = confinement._ownership_facts(owned)
    roles._handoffs = MappingProxyType(handoffs)
    return roles


def select(reference, platform_name, machine, *, kernel):
    return topology.select_native_bootstrap_event_source(reference, platform_name, machine, kernel=kernel)


def bound(rec=None):
    """(port, rec): a port bound by the real factory over the recorder; construction calls are kept."""
    rec = rec or Recorder()
    kernel = native_kernel(rec)
    native = select(composition(2), 'linux', 'aarch64', kernel=kernel).bind(role_set(kernel))
    return native.native, rec


def opened(rec=None):
    """A bound port with the four sources open in the owner's order; REC's call log is then cleared."""
    port, rec = bound(rec)
    owners = {'AUDIT': port.open_audit(), 'ROUTE': port.open_route(topology._ROUTE_GROUPS),
              'UEVENT': port.open_uevent(), 'INOTIFY': port.open_inotify()}
    selector = port.poll_selector()
    rec.calls.clear()
    return port, rec, owners, selector


def answering(rec, sent):
    """Kernel double: acknowledge each install request, answer AUDIT_GET and AUDIT_LIST_RULES at their sequence."""
    if sent.flags & cov('NLM_F_ACK'):
        rec.queue(sent.fd, ack(sent.raw))
    elif sent.type == cov('AUDIT_GET'):
        rec.queue(sent.fd, nlmsg(cov('AUDIT_GET'), sent.seq, struct.pack('<11I', *range(11))))
    elif sent.type == cov('AUDIT_LIST_RULES'):
        rec.queue(sent.fd, nlmsg(cov('AUDIT_LIST_RULES'), sent.seq, bytes(1040), flags=cov('NLM_F_MULTI')),
                  nlmsg(cov('NLMSG_DONE'), sent.seq, flags=cov('NLM_F_MULTI')))


class NativeEventPortTests(unittest.TestCase):
    # --- the brief's cases (review N1, N6; F2-F4; P88; C10-19, C10-36) ----------------------------------------------
    def test_audit_request_is_exactly_one_sendto_to_nl_pid_zero(self):
        port, rec, owners, _ = opened()
        rec.on_send = answering
        records = port.audit_request(owners['AUDIT'], 'HEALTH', 7)
        self.assertEqual([c.name for c in rec.calls if c.name not in ('recvmsg', 'select')], ['sendto'])
        self.assertEqual(rec.calls[0].addr, (cov('AF_NETLINK'), 0))
        self.assertEqual((rec.calls[0].groups, rec.calls[0].address_length), (0, 12))
        self.assertEqual((rec.sent[0].type, rec.sent[0].flags, rec.sent[0].seq, rec.sent[0].body),
                         (cov('AUDIT_GET'), cov('NLM_F_REQUEST'), 7, b''))
        self.assertEqual([(source, sender, flags) for source, sender, _, _, flags in records], [('AUDIT', 0, 0)])

    def test_marker_is_type_1100_without_ack_and_exact_body(self):
        port, rec, _, _ = opened()
        port.send_audit_marker(3, 'a' * 32, 9)
        self.assertEqual(rec.names(), ['sendto'])
        self.assertEqual(rec.sent[0].type, cov('AUDIT_FIRST_USER_MSG'))
        self.assertEqual(rec.sent[0].type, 1100)
        self.assertEqual(rec.sent[0].flags, cov('NLM_F_REQUEST'))
        self.assertEqual(rec.sent[0].flags, 0x1)
        self.assertEqual(rec.sent[0].seq, 9)
        self.assertNotEqual(rec.sent[0].seq, 0)
        self.assertEqual(rec.sent[0].body, b'acceptance-marker:v1 seq=3 nonce=' + b'a' * 32 + b'\0')
        self.assertEqual(rec.calls[0].addr, (cov('AF_NETLINK'), 0))

    def test_receive_from_nonzero_sender_or_truncated_terminal(self):
        def recv_code(sender_pid=0, msg_flags=0):
            port, rec, owners, selector = opened()
            rec.queue(owners['ROUTE'].fileno(), (sender_pid, msg_flags, nlmsg(cov('RTM_NEWLINK'), 0, b'x' * 16)))
            with self.assertRaises(topology.TopologyError) as caught:
                port.poll_records(selector)
            return str(caught.exception)
        self.assertEqual(recv_code(sender_pid=5), 'EVENT_SOURCE_TERMINAL')
        self.assertEqual(recv_code(msg_flags=cov('MSG_TRUNC')), 'EVENT_SOURCE_TERMINAL')

    def test_enobufs_on_each_source_terminal_never_retried(self):
        for kind in ('AUDIT', 'ROUTE', 'UEVENT'):
            with self.subTest(source=kind):
                port, rec, owners, selector = opened()
                rec.queue(owners[kind].fileno(), cov('ENOBUFS'), nlmsg(cov('RTM_NEWLINK'), 0, b'y' * 16))
                with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
                    port.poll_records(selector)
                failed = max(i for i, call in enumerate(rec.calls)
                             if call.name == 'recvmsg' and call.fd == owners[kind].fileno())
                for call in (lambda: port.poll_records(selector),
                             lambda: port.audit_request(owners['AUDIT'], 'HEALTH', 1),
                             lambda: port.send_audit_marker(1, 'b' * 32, 1)):
                    with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
                        call()
                self.assertEqual([c.name for c in rec.calls[failed + 1:] if c.name in ('recvmsg', 'read')], [])
                self.assertEqual(len(rec.inbox[owners[kind].fileno()]), 1)

    def test_setsockopt_allowlist_exact(self):
        port, rec = bound()
        rec.calls.clear()
        port.open_audit(); port.open_route(topology._ROUTE_GROUPS); port.open_uevent(); port.open_inotify()
        memberships = [(cov('SOL_NETLINK'), cov('NETLINK_ADD_MEMBERSHIP'), group)
                       for group in route_groups() + [UEVENT_GROUP]]
        self.assertEqual(rec.setsockopts, [(1, 33, 2097152), *memberships])
        self.assertEqual(rec.setsockopts[0], (cov('SOL_SOCKET'), cov('SO_RCVBUFFORCE'), 2097152))
        self.assertEqual(memberships[:5], [(cov('SOL_NETLINK'), cov('NETLINK_ADD_MEMBERSHIP'), g)
                                           for g in (1, 5, 7, 9, 11)])
        self.assertEqual({c.length for c in rec.calls if c.name == 'setsockopt'}, {4})
        # The whole effect list: three bound netlink sockets, one read-back, one inotify instance; nothing else.
        self.assertEqual(rec.names(), ['socket', 'bind', 'setsockopt', 'getsockopt',
                                       'socket', 'bind', *['setsockopt'] * 5,
                                       'socket', 'bind', 'setsockopt', 'inotify_init1'])
        sockets = [c for c in rec.calls if c.name == 'socket']
        kind = cov('SOCK_RAW') | cov('SOCK_CLOEXEC') | cov('SOCK_NONBLOCK')
        self.assertEqual([(c.family, c.type, c.protocol) for c in sockets],
                         [(cov('AF_NETLINK'), kind, cov('NETLINK_AUDIT')),
                          (cov('AF_NETLINK'), kind, cov('NETLINK_ROUTE')),
                          (cov('AF_NETLINK'), kind, cov('NETLINK_KOBJECT_UEVENT'))])
        self.assertEqual([(c.fd, c.addr, c.length) for c in rec.calls if c.name == 'bind'],
                         [(s.fd, (cov('AF_NETLINK'), 0, 0, 0), 12) for s in sockets])
        # The autobind (nl_pid 0, no group) comes right after each socket and before any of its socket options or
        # memberships: an unbound port keeps port id 0 and a kernel broadcast excluding port 0 skips it
        # (net/netlink/af_netlink.c:1448); NETLINK_ADD_MEMBERSHIP never binds (:1678-1701).
        for socket_call in sockets:
            own = [c.name for c in rec.calls if c.fd == socket_call.fd and c.name != 'socket']
            self.assertEqual(own[0], 'bind', socket_call.fd)
            self.assertEqual(own.count('bind'), 1, socket_call.fd)
            self.assertLess(rec.calls.index(socket_call), next(i for i, c in enumerate(rec.calls)
                                                                if c.fd == socket_call.fd and c.name == 'bind'))
        getsockopt = [c for c in rec.calls if c.name == 'getsockopt']
        self.assertEqual([(c.fd, c.level, c.optname) for c in getsockopt],
                         [(sockets[0].fd, cov('SOL_SOCKET'), cov('SO_RCVBUF'))])
        inotify = [c for c in rec.calls if c.name == 'inotify_init1']
        self.assertEqual([c.flags for c in inotify], [cov('IN_CLOEXEC') | cov('IN_NONBLOCK')])

    def test_rcvbuf_read_back_must_equal_4194304(self):
        for value in (2097152, 4194303, 4194305, 0):
            with self.subTest(value=value):
                port, rec = bound()
                rec.getsockopt_value = value
                self.assertRaisesRegex(topology.TopologyError, '^EVENT_SETUP_DENIED$', port.open_audit)
                audit = [c.fd for c in rec.calls if c.name == 'socket']
                self.assertIn(('close', audit[0]), rec.pairs())
        port, rec = bound()
        self.assertEqual(port.open_audit().fileno(), [c.fd for c in rec.calls if c.name == 'socket'][0])

    def test_factory_bind_before_roles_waiting_fails(self):
        rec = Recorder()
        kernel = native_kernel(rec)
        factory = select(composition(2), 'linux', 'aarch64', kernel=kernel)
        roles_not_waiting = role_set(kernel, waiting=False)
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_FACTORY_EARLY$', factory.bind, roles_not_waiting)
        # The one use is spent: a later bind of a waiting set is refused, and nothing was pinned or opened.
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_FACTORY_REUSED$', factory.bind, role_set(kernel))
        self.assertEqual(rec.calls, [])

    def test_factory_bind_twice_fails(self):
        rec = Recorder()
        kernel = native_kernel(rec)
        factory = select(composition(2), 'linux', 'aarch64', kernel=kernel)
        roles = role_set(kernel)
        native = factory.bind(roles)
        self.assertIs(type(native), topology._NativeEventNative)
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_FACTORY_REUSED$', factory.bind, roles)

    def test_gated_cases_run_on_the_factorys_own_topology_instance(self):
        """Task 17 checkpoint review m6 (ruling S2-R74; the S2-R23 and S2-R38 m4 class): the gated
        tests/guest/event_port_test.py takes the composition's own topology instance from the factory it is given, not
        the instance it loads itself, so with the real factory of another instance it configures and its bound-port
        case passes; a factory whose class is from no instance loaded from guest/topology.py is refused. Offline
        wiring only: the gated cases are evidence only on the guest."""
        guest = load('task17_guest_event_port_test', 'tests/guest/event_port_test.py')
        cases = guest.EventPortGuestTests
        self.assertIsNot(guest.topology, topology)
        kernel = native_kernel(Recorder())
        factory = select(composition(2), 'linux', 'aarch64', kernel=kernel)
        try:
            try:
                cases.configure_native(factory, role_set(kernel))
            except guest.topology.RuntimeGateUnavailable:
                self.fail("the composition's own factory was refused")
            self.assertIs(cases.topology, topology)
            self.assertIs(type(cases.native), topology._NativeEventNative)
            result = unittest.TestResult()
            cases('test_bound_port_carries_the_owner_members').run(result)
            self.assertEqual((result.testsRun, result.failures, result.errors), (1, [], []))
        finally:
            cases.native, cases.topology = None, guest.topology
        forged = type('NativeEventFactory', (), {'bind': lambda self, roles: self})()
        with self.assertRaisesRegex(guest.topology.RuntimeGateUnavailable, '^NATIVE_EVENT_PORT_UNAVAILABLE$'):
            cases.configure_native(forged, role_set(kernel))
        self.assertEqual((cases.native, cases.topology), (None, guest.topology))

    def test_browser_executable_from_pinned_fd_fstat_not_path(self):
        port, rec = bound()
        chrome_fd = rec.chrome_fd
        self.assertNotIn('stat', rec.path_calls)
        self.assertEqual(rec.path_calls, [])
        self.assertIn(('fstat', chrome_fd), rec.pairs())
        self.assertEqual([c.fd for c in rec.calls if c.name == 'fstat'], [chrome_fd])
        self.assertEqual(port.browser_executable, (0xfd, 0x01, CHROME_INO))
        # The pins are the role set's configured programs (the kernel port's SHA-256 pins), and every pinned
        # descriptor is closed again before the port is used.
        pinned = [c for c in rec.calls if c.name == 'pin_programs']
        self.assertEqual([c.pins for c in pinned], [pins()])
        closed = [c.fd for c in rec.calls if c.name == 'close']
        self.assertEqual(sorted(closed), list(range(10, 10 + len(pins()))))
        self.assertLess(rec.pairs().index(('fstat', chrome_fd)), rec.pairs().index(('close', chrome_fd)))

    def test_v1_reference_still_native_barrier_unavailable(self):
        self.assertRaisesRegex(topology.TopologyError, '^NATIVE_EVENT_BARRIER_UNAVAILABLE$', select,
                               composition(1), 'linux', 'aarch64', kernel=native_kernel(Recorder()))

    def test_offline_kernel_port_cannot_select_native_factory(self):
        self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$', select, composition(2), 'linux',
                               'aarch64', kernel=offline_kernel())

    # --- selection boundary ---------------------------------------------------------------------------------------
    def test_selection_requires_the_guest_platform_and_an_exact_v2_record(self):
        kernel = native_kernel(Recorder())
        self.assertIs(type(select(composition(2), 'linux', 'aarch64', kernel=kernel)),
                      topology.NativeEventFactory)
        for platform_name, machine in (('darwin', 'arm64'), ('linux', 'x86_64'), ('linux', 'arm64')):
            with self.subTest(platform=platform_name, machine=machine):
                self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$', select, composition(2),
                                       platform_name, machine, kernel=kernel)
        broken = []
        for key in composition(2):
            record = composition(2); del record[key]; broken.append(record)
        record = composition(2); record['extra'] = 1; broken.append(record)
        for value in (True, 3, 0, '2', 2.0):
            record = composition(2); record['version'] = value; broken.append(record)
        record = composition(2); record['eventSource'] = composition(1)['eventSource']; broken.append(record)
        record = composition(1); record['eventSource'] = composition(2)['eventSource']; broken.append(record)
        for digest in ('A' * 64, 'a' * 63, None):
            record = composition(2); record['referenceDigest'] = digest; broken.append(record)
        broken += [None, [], 'v2', MappingProxyType(composition(2))]
        for record in broken:
            with self.subTest(record=record):
                self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$', select, record, 'linux',
                                       'aarch64', kernel=kernel)
        for kernel in (None, object(), offline_kernel()):
            with self.subTest(kernel=kernel):
                self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$', select, composition(1),
                                       'linux', 'aarch64', kernel=kernel)

    def test_factory_and_port_are_sealed_and_final(self):
        kernel = native_kernel(Recorder())
        for seal in (None, object()):
            with self.subTest(seal=seal):
                self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$', topology.NativeEventFactory,
                                       kernel, seal=seal)
        with self.assertRaises(TypeError):
            type('ForgedFactory', (topology.NativeEventFactory,), {})
        with self.assertRaises(TypeError):
            type('ForgedPort', (topology._EVENT_PORT.NativeEventPort,), {})
        port, rec = bound()
        with self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$'):
            topology._EVENT_PORT.NativeEventPort(
                port._b, memory=confinement.NativeMemory, error=topology.TopologyError,
                chrome=confinement.CHROME, programs=pins(), receiver_pid=RECEIVER_PID, role_pids=ROLE_PIDS,
                route_groups=topology._ROUTE_GROUPS, audit_set=b'', seal=object())

    def test_native_and_offline_event_chains_never_mix(self):
        """Scan X12, the factory and port part: a native port is never offline-sealed, a factory binds only a role
        set over its own NativeKernelPort, and the bound result is the native wrapper only."""
        port, _ = bound()
        self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$', topology.qualify_offline_event_native,
                               port)
        rec = Recorder()
        kernel = native_kernel(rec)
        for roles in (role_set(native_kernel(Recorder())), role_set(offline_kernel()), object(), None):
            with self.subTest(roles=roles):
                factory = select(composition(2), 'linux', 'aarch64', kernel=kernel)
                self.assertRaisesRegex(topology.TopologyError, '^ADAPTER_DENIED$', factory.bind, roles)
        self.assertEqual(rec.calls, [])
        self.assertIsNot(topology._NativeEventNative, topology._OfflineEventNative)

    def test_bind_refuses_a_terminal_or_changed_role_set(self):
        rec = Recorder()
        kernel = native_kernel(rec)
        terminal = role_set(kernel); terminal._terminal = True
        changed = role_set(kernel); changed._facts['PROXY'] = ('other',)
        foreign = role_set(kernel)
        handoffs = dict(foreign._handoffs)
        handoffs['VERIFIER'] = confinement.RoleHandoff(handoffs['VERIFIER'].launch, types.SimpleNamespace(pid=500),
                                                       kernel, handoffs['VERIFIER']._owned)
        foreign._handoffs = MappingProxyType(handoffs)
        for roles, code in ((terminal, 'AUTHORITY_LOST'), (changed, 'ADAPTER_DENIED'), (foreign, 'ADAPTER_DENIED')):
            with self.subTest(code=code):
                factory = select(composition(2), 'linux', 'aarch64', kernel=kernel)
                self.assertRaisesRegex(topology.TopologyError, '^' + code + '$', factory.bind, roles)
        self.assertEqual(rec.calls, [])

    def test_bound_port_carries_exactly_the_owner_members(self):
        port, rec = bound()
        self.assertTrue(topology._event_native_members(port))
        self.assertEqual(port.audit_receiver_pid, RECEIVER_PID)
        self.assertEqual(port.audit_role_pids, ROLE_PIDS)
        self.assertEqual(port.selector_kind, 'selectors.PollSelector')
        for name in ('retain_pending', 'open_audit', 'open_route', 'open_uevent', 'open_inotify',
                     'open_wakeup_pipe', 'poll_selector', 'add_inotify_watch', 'install_audit_rule',
                     'audit_request', 'poll_records', 'delivery_barrier', 'close_owned', 'cleanup_pending',
                     'current_monotonic_ms', 'send_audit_marker'):
            self.assertTrue(callable(getattr(port, name, None)), name)
        self.assertFalse(hasattr(port, 'role_endpoints'))
        port.audit_role_pids[999] = 'CONTROLLER'
        self.assertEqual(port.audit_role_pids, ROLE_PIDS)

    # --- install, requests and receives -------------------------------------------------------------------------
    def test_install_sends_audit_set_then_add_rule_and_consumes_only_their_acknowledgements(self):
        port, rec, owners, selector = opened()
        audit = owners['AUDIT'].fileno()
        boot = audit_record('audit(1.000:1): state=initialized audit_enabled=1 res=1')

        def kernel(rec, sent):
            if sent.type == cov('AUDIT_SET'):
                rec.queue(sent.fd, ack(sent.raw), boot)
            else:
                rec.queue(sent.fd, audit_record('audit(1.001:2): op=add_rule'), ack(sent.raw))
        rec.on_send = kernel
        port.install_audit_rule(owners['AUDIT'], topology._FIXED_AUDIT_RULE)
        self.assertEqual([(s.type, s.flags) for s in rec.sent],
                         [(cov('AUDIT_SET'), cov('NLM_F_REQUEST') | cov('NLM_F_ACK')),
                          (cov('AUDIT_ADD_RULE'), cov('NLM_F_REQUEST') | cov('NLM_F_ACK'))])
        self.assertEqual(rec.sent[0].body, topology._audit_set_request(RECEIVER_PID))
        self.assertEqual(rec.sent[1].body, topology._FIXED_AUDIT_RULE)
        self.assertEqual(len({s.seq for s in rec.sent}), 2)
        self.assertNotIn(0, {s.seq for s in rec.sent})
        self.assertEqual([c.addr for c in rec.calls if c.name == 'sendto'], [(cov('AF_NETLINK'), 0)] * 2)
        # The held records reach the owner first, in arrival order, at its next poll; no acknowledgement does.
        records = port.poll_records(selector)
        self.assertEqual([raw for _, _, _, raw, _ in records], [boot, audit_record('audit(1.001:2): op=add_rule')])
        self.assertEqual(port.poll_records(selector), ())

    def test_audit_set_request_body_follows_the_reviewed_status_layout(self):
        reference = json.loads(REFERENCES[2].read_bytes())
        layout = next(r['value'] for r in reference['records'] if r['id'] == 'audit_status')
        fail_silent = next(r['value'] for r in reference['records'] if r['id'] == 'AUDIT_FAIL_SILENT')
        body = topology._audit_set_request(RECEIVER_PID)
        self.assertEqual(len(body), max(f['offset'] + f['size'] for f in layout))
        word = {f['name']: struct.unpack_from('<I', body, f['offset'])[0] for f in layout}
        mask = 0
        for name in ('AUDIT_STATUS_ENABLED', 'AUDIT_STATUS_FAILURE', 'AUDIT_STATUS_PID', 'AUDIT_STATUS_RATE_LIMIT',
                     'AUDIT_STATUS_BACKLOG_LIMIT'):
            mask |= cov(name)
        self.assertEqual((word['mask'], word['enabled'], word['failure'], word['pid'], word['rate_limit'],
                          word['backlog_limit']), (mask, 1, fail_silent, RECEIVER_PID, 0, 256))
        self.assertEqual((word['lost'], word['backlog'], word['feature_bitmap'], word['backlog_wait_time'],
                          word['backlog_wait_time_actual']), (0, 0, 0, 0, 0))

    def test_install_without_exactly_one_clean_acknowledgement_denied(self):
        cases = {
            'missing': lambda rec, sent: None,
            'error': lambda rec, sent: rec.queue(sent.fd, ack(sent.raw, error=-1, flags=0)),
            'uncapped': lambda rec, sent: rec.queue(sent.fd, ack(sent.raw, flags=0)),
            'twice': lambda rec, sent: rec.queue(sent.fd, ack(sent.raw), ack(sent.raw)),
            'late error': lambda rec, sent: rec.queue(sent.fd, ack(sent.raw), ack(sent.raw, error=-22, flags=0)),
            'other sequence': lambda rec, sent: rec.queue(sent.fd, ack(sent.raw[:8] + b'\x63\0\0\0' + sent.raw[12:])),
            'other header': lambda rec, sent: rec.queue(sent.fd, ack(sent.raw[:4] + b'\x10\x04' + sent.raw[6:])),
            'reply': lambda rec, sent: rec.queue(sent.fd, nlmsg(cov('AUDIT_GET'), sent.seq, bytes(44))),
            'short': lambda rec, sent: rec.queue(sent.fd, ack(sent.raw)[:30]),
        }
        for name, kernel in cases.items():
            with self.subTest(case=name):
                port, rec, owners, _ = opened()
                rec.on_send = kernel
                with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SETUP_DENIED$'):
                    port.install_audit_rule(owners['AUDIT'], topology._FIXED_AUDIT_RULE)
                self.assertEqual([s.type for s in rec.sent], [cov('AUDIT_SET')])

    def test_audit_requests_return_held_interleaved_and_reply_records_in_order(self):
        port, rec, owners, _ = opened()
        audit = owners['AUDIT'].fileno()
        held = audit_record('audit(1.000:1): held')

        def kernel(rec, sent):
            if sent.type == cov('AUDIT_SET'):
                rec.queue(sent.fd, ack(sent.raw), held)
            elif sent.flags & cov('NLM_F_ACK'):
                rec.queue(sent.fd, ack(sent.raw))
            else:
                rec.queue(sent.fd, audit_record('audit(1.002:3): between'))
                answering(rec, sent)
        rec.on_send = kernel
        port.install_audit_rule(owners['AUDIT'], topology._FIXED_AUDIT_RULE)
        rec.calls.clear()
        health = port.audit_request(owners['AUDIT'], 'HEALTH', 1)
        self.assertEqual([struct.unpack_from(NLMSGHDR, raw)[1] for _, _, _, raw, _ in health],
                         [cov('AUDIT_SYSCALL'), cov('AUDIT_SYSCALL'), cov('AUDIT_GET')])
        self.assertEqual(health[0][3], held)
        rules = port.audit_request(owners['AUDIT'], 'LIST_RULES', 2)
        self.assertEqual([struct.unpack_from(NLMSGHDR, raw)[1] for _, _, _, raw, _ in rules],
                         [cov('AUDIT_SYSCALL'), cov('AUDIT_LIST_RULES'), cov('NLMSG_DONE')])
        self.assertEqual([c.name for c in rec.calls if c.name not in ('recvmsg', 'select')], ['sendto', 'sendto'])
        self.assertEqual({c.flags for c in rec.calls if c.name == 'recvmsg'}, {cov('MSG_DONTWAIT')})
        self.assertTrue(all(c.fd == audit for c in rec.calls if c.name == 'recvmsg'))

    def test_audit_request_waits_only_within_the_window_and_refuses_foreign_replies(self):
        port, rec, owners, _ = opened()
        start = port.current_monotonic_ms()
        with self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            port.audit_request(owners['AUDIT'], 'HEALTH', 1)
        self.assertEqual([c.name for c in rec.calls].count('sendto'), 1)
        self.assertLessEqual(port.current_monotonic_ms() - start, 101)
        self.assertTrue(all(0 < c.timeout <= 0.1 for c in rec.calls if c.name == 'select'))
        for bad in (lambda rec, sent: rec.queue(sent.fd, nlmsg(cov('AUDIT_GET'), sent.seq + 1, bytes(44))),
                    lambda rec, sent: rec.queue(sent.fd, b'\0' * 8)):
            with self.subTest(reply=bad):
                port, rec, owners, _ = opened()
                rec.on_send = bad
                self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$', port.audit_request,
                                       owners['AUDIT'], 'HEALTH', 1)
        for request, sequence in (('MARKER', 1), ('HEALTH', 0), ('HEALTH', 2 ** 32), ('HEALTH', True)):
            with self.subTest(request=request, sequence=sequence):
                port, rec, owners, _ = opened()
                self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$', port.audit_request,
                                       owners['AUDIT'], request, sequence)
                self.assertEqual(rec.sent, [])

    def test_marker_arguments_checked_before_any_send(self):
        for sequence, nonce, nlmsg_seq in ((0, 'a' * 32, 1), (1, 'a' * 32, 0), (1, 'A' * 32, 1), (1, 'a' * 31, 1),
                                           (1, 'a' * 32, 2 ** 32), (True, 'a' * 32, 1), (1, b'a' * 32, 1)):
            with self.subTest(sequence=sequence, nonce=nonce, nlmsg_seq=nlmsg_seq):
                port, rec, _, _ = opened()
                self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$', port.send_audit_marker,
                                       sequence, nonce, nlmsg_seq)
                self.assertEqual(rec.sent, [])

    def test_poll_records_drains_every_source_in_order_and_splits_inotify_events(self):
        port, rec, owners, selector = opened()
        route = nlmsg(cov('RTM_NEWADDR'), 0, b'r' * 8)
        uevent = b'add@/devices/x\0ACTION=add\0SEQNUM=7\0'
        first = struct.pack(INOTIFY_EVENT, 1, cov('IN_CREATE'), 0, 16) + b'resolv.conf'.ljust(16, b'\0')
        second = struct.pack(INOTIFY_EVENT, 2, cov('IN_MODIFY'), 0, 0)
        rec.queue(owners['AUDIT'].fileno(), audit_record('audit(1.000:9): x'))
        rec.queue(owners['ROUTE'].fileno(), route)
        rec.queue(owners['UEVENT'].fileno(), uevent)
        rec.queue(owners['INOTIFY'].fileno(), first + second)
        records = port.poll_records(selector)
        self.assertEqual([(source, raw) for source, _, _, raw, _ in records],
                         [('AUDIT', audit_record('audit(1.000:9): x')), ('ROUTE', route), ('UEVENT', uevent),
                          ('INOTIFY', first), ('INOTIFY', second)])
        self.assertTrue(all(sender == 0 and flags == 0 for _, sender, _, _, flags in records))
        self.assertEqual({c.flags for c in rec.calls if c.name == 'recvmsg'}, {cov('MSG_DONTWAIT')})
        self.assertEqual(port.poll_records(selector), ())
        for torn in (first[:10], first + second[:4], struct.pack(INOTIFY_EVENT, 1, 2, 0, 64)):
            with self.subTest(torn=torn):
                port, rec, owners, selector = opened()
                rec.queue(owners['INOTIFY'].fileno(), torn)
                self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$', port.poll_records,
                                       selector)
        port, rec, owners, selector = opened()
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$', port.poll_records,
                               topology._EVENT_PORT.selectors.PollSelector())

    def test_poll_records_reads_at_most_the_owner_bound_per_call(self):
        port, rec, owners, selector = opened()
        route = nlmsg(cov('RTM_NEWLINK'), 0, b'z' * 16)
        rec.queue(owners['ROUTE'].fileno(), *[route] * 300)
        self.assertEqual(len(port.poll_records(selector)), 256)
        self.assertEqual(len(port.poll_records(selector)), 44)

    def test_other_receive_errors_are_terminal_and_latch(self):
        port, rec, owners, selector = opened()
        rec.queue(owners['UEVENT'].fileno(), 9)
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$', port.poll_records, selector)
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_SOURCE_TERMINAL$', port.open_wakeup_pipe)

    def test_delivery_barrier_has_no_sealed_native_fence(self):
        port, rec, owners, selector = opened()
        self.assertRaisesRegex(topology.TopologyError, '^NATIVE_EVENT_BARRIER_UNAVAILABLE$', port.delivery_barrier,
                               tuple(owners.values()), None, selector)
        self.assertEqual(rec.calls, [])

    def test_owners_close_once_and_report_closed_descriptors(self):
        port, rec, owners, selector = opened()
        wakeup = port.open_wakeup_pipe()
        self.assertEqual([c.flags for c in rec.calls if c.name == 'pipe2'], [cov('O_CLOEXEC') | cov('O_NONBLOCK')])
        self.assertEqual(wakeup.fileno(), wakeup.filenos()[0])
        for owner in (*owners.values(), wakeup):
            port.close_owned(owner, 1000)
        self.assertEqual([o.fileno() for o in owners.values()], [-1] * 4)
        self.assertEqual(wakeup.filenos(), (-1, -1))
        self.assertRaisesRegex(topology.TopologyError, '^CLEANUP_UNCERTAIN$', port.close_owned, wakeup, 1000)
        port, rec, owners, selector = opened()
        rec.close_failures.add(owners['ROUTE'].fileno())
        self.assertRaisesRegex(topology.TopologyError, '^CLEANUP_UNCERTAIN$', port.close_owned, owners['ROUTE'], 1)
        self.assertEqual(owners['ROUTE'].fileno(), -1)

    def test_pending_tokens_and_watches(self):
        port, rec = bound()
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_SETUP_DENIED$', port.retain_pending, 'ROLE')
        port, rec = bound()
        tokens = [port.retain_pending(kind) for kind in ('AUDIT', 'ROUTE', 'UEVENT', 'INOTIFY', 'WAKEUP')]
        port.cleanup_pending(tokens[0], 1000)
        self.assertRaisesRegex(topology.TopologyError, '^CLEANUP_UNCERTAIN$', port.cleanup_pending, tokens[0], 1)
        self.assertRaisesRegex(topology.TopologyError, '^CLEANUP_UNCERTAIN$', port.cleanup_pending, object(), 1)
        inotify = port.open_inotify()
        rec.calls.clear()
        mask = topology._INOTIFY_MASK
        self.assertEqual([port.add_inotify_watch(inotify, path, mask) for path in ('/etc', '/etc/resolv.conf')],
                         [1, 2])
        self.assertEqual([(c.fd, c.path, c.mask) for c in rec.calls],
                         [(inotify.fileno(), b'/etc', mask), (inotify.fileno(), b'/etc/resolv.conf', mask)])
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_SETUP_DENIED$', port.add_inotify_watch, object(),
                               '/etc', mask)

    def test_route_groups_are_the_owner_constant_only(self):
        port, rec = bound()
        rec.calls.clear()
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_SETUP_DENIED$', port.open_route,
                               topology._ROUTE_GROUPS | cov('RTMGRP_LINK') << 1)
        self.assertEqual(rec.calls, [])
        port, rec = bound()
        port.open_audit()
        self.assertRaisesRegex(topology.TopologyError, '^EVENT_SETUP_DENIED$', port.open_audit)


class NativeSelectionReferenceTests(unittest.TestCase):
    """The S3 carry (owner decision C7): topology's list of the ids whose UNAVAILABLE status keeps the native event
    source closed follows each reviewed reference; v1 behaviour is unchanged."""

    def test_closing_ids_follow_each_reference(self):
        for version, path in REFERENCES.items():
            with self.subTest(version=version):
                reference = json.loads(path.read_bytes())
                self.assertEqual(composition(version)['referenceDigest'], hashlib.sha256(path.read_bytes()).hexdigest())
                closing = {row['id'] for row in reference['semantics'] if row['status'] == 'UNAVAILABLE'
                           and not (row['id'] == 'COMBINED_EFFECT_FENCE'
                                    and 'Return NATIVE_EVENT_BARRIER_UNAVAILABLE' not in row['claim'])}
                self.assertEqual(set(topology._NATIVE_EVENT_SEMANTICS_UNAVAILABLE[version]), closing)
        self.assertEqual(set(topology._NATIVE_EVENT_SEMANTICS_UNAVAILABLE), {1, 2})

    def test_v1_closing_ids_unchanged_and_v2_none(self):
        self.assertEqual(topology._NATIVE_EVENT_SEMANTICS_UNAVAILABLE[1],
                         ('AUDIT_RULE_ENUMERATION', 'AUDIT_DELIVERY', 'ROUTE_DELIVERY', 'COMBINED_EFFECT_FENCE'))
        self.assertEqual(topology._NATIVE_EVENT_SEMANTICS_UNAVAILABLE[2], ())
        v2 = {row['id']: row for row in json.loads(REFERENCES[2].read_bytes())['semantics']}
        self.assertEqual(v2['COMBINED_EFFECT_FENCE']['status'], 'UNAVAILABLE')
        self.assertNotIn('Return NATIVE_EVENT_BARRIER_UNAVAILABLE', v2['COMBINED_EFFECT_FENCE']['claim'])
        self.assertIn('NATIVE_EFFECT_FENCE_UNAVAILABLE', v2['COMBINED_EFFECT_FENCE']['claim'])
        self.assertEqual(v2['AUDIT_RULE_ENUMERATION']['status'], 'SUPPORTED')
        self.assertTrue(any('R-RULE-ENUMERATION-NOT-EXHAUSTIVE' in limit
                            for limit in v2['AUDIT_RULE_ENUMERATION']['limits']))
        v1 = {row['id']: row for row in json.loads(REFERENCES[1].read_bytes())['semantics']}
        self.assertIn('Return NATIVE_EVENT_BARRIER_UNAVAILABLE', v1['COMBINED_EFFECT_FENCE']['claim'])


if __name__ == '__main__':
    unittest.main()
