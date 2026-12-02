"""Native Linux event port (Stage 2 Task 3; contract S2 and S3; decisions S2-D2 and S2-D3).

Import is inert: no socket, syscall or descriptor exists until the sealed topology.NativeEventFactory binds a port
over the sealed NativeKernelPort's own LinuxBindings, after the original roles are waiting. The port is mechanism
only. Every decision about a record stays with the event owner (topology.BootstrapEventOwner).

Rules (contract S2 F2-F4; P88; C10-19, C10-25, C10-36):
- each audit request, each of the two install requests and each marker is exactly one sendto(2) to
  sockaddr_nl{AF_NETLINK, nl_pid 0};
- every receive is one recvmsg(2) with MSG_DONTWAIT, and it is terminal unless the sender's nl_pid is 0 and
  MSG_TRUNC is clear; every error but EAGAIN, ENOBUFS (an overrun) included, is terminal too. A terminal failure
  latches the port: nothing is received or sent again (F2: never retried). The one exception is measure mode's M06
  exchange (measure_audit_status, which the gate never calls): its failure is returned and latches nothing;
- the setsockopt(2) calls are exactly SO_RCVBUFFORCE 2097152 on the audit socket, read back once through SO_RCVBUF
  as exactly 4194304 (F3), and the route and uevent group memberships; never NETLINK_NO_ENOBUFS, SO_ATTACH_FILTER or
  SO_ATTACH_BPF (F2, F4);
- browser_executable is fstat(2) of the kernel port's SHA-256-checked Chromium descriptor, never a path (C10-36).

Every Linux value is a named module constant here, bound to coverage v2 or to a cited R13 or policy entry by
abi_coverage_test (EVENT_PORT_CONSTANTS); each syscall site is a SITE_ARGS row there.
"""
import re
import selectors
import struct

# Linux 6.8 ABI values (coverage v2).
_AF_NETLINK = 16  # include/linux/socket.h:206
_NETLINK_ROUTE = 0  # include/uapi/linux/netlink.h:9
_NETLINK_AUDIT = 9  # include/uapi/linux/netlink.h:18
_NETLINK_KOBJECT_UEVENT = 15  # include/uapi/linux/netlink.h:24
_SOCKET_TYPE = 3 | 524288 | 2048  # SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, include/linux/net.h
_SOL_SOCKET = 1  # include/uapi/asm-generic/socket.h:9
_SO_RCVBUF = 8  # include/uapi/asm-generic/socket.h:18
_SO_RCVBUFFORCE = 33  # include/uapi/asm-generic/socket.h:20
_SOL_NETLINK = 270  # include/linux/socket.h:369
_NETLINK_ADD_MEMBERSHIP = 1  # include/uapi/linux/netlink.h:163
_MSG_TRUNC = 0x20  # include/linux/socket.h:309
_MSG_DONTWAIT = 0x40  # include/linux/socket.h:310
_NLM_F_REQUEST = 0x01  # include/uapi/linux/netlink.h:62
_NLM_F_ACK = 0x04  # include/uapi/linux/netlink.h:64
_NLM_F_CAPPED = 0x100  # include/uapi/linux/netlink.h:86
_NLMSG_ERROR = 0x2  # include/uapi/linux/netlink.h:113
_NLMSG_DONE = 0x3  # include/uapi/linux/netlink.h:114
_AUDIT_GET = 1000  # include/uapi/linux/audit.h:54
_AUDIT_SET = 1001  # include/uapi/linux/audit.h:55
_AUDIT_ADD_RULE = 1011  # include/uapi/linux/audit.h:65
_AUDIT_LIST_RULES = 1013  # include/uapi/linux/audit.h:67
_AUDIT_FIRST_USER_MSG = 1100  # include/uapi/linux/audit.h:75
_INOTIFY_FLAGS = 524288 | 2048  # IN_CLOEXEC | IN_NONBLOCK, include/uapi/linux/inotify.h:72-73
_PIPE_FLAGS = 524288 | 2048  # O_CLOEXEC | O_NONBLOCK, include/uapi/asm-generic/fcntl.h
_EAGAIN = 11  # include/uapi/asm-generic/errno-base.h:15

# R13 layout literals (LP64 AArch64), each checked by abi_coverage_test against the reviewed event reference's
# layout records (sockaddr_nl, nlmsghdr, nlmsgerr, inotify_event) or the probe's LAYOUT_LITERALS (iovec,
# user_msghdr).
_SOCKADDR_NL = '<HHII'  # include/uapi/linux/netlink.h:37-42
_NLMSGHDR = '<IHHII'  # include/uapi/linux/netlink.h:52-58
_NLMSGERR = '<i16s'  # include/uapi/linux/netlink.h:119-122: int error, then the request's struct nlmsghdr
_INOTIFY_EVENT = '<iIII'  # include/uapi/linux/inotify.h:21-26, before the name
_IOVEC = '<QQ'  # include/uapi/linux/uio.h:17-21
_USER_MSGHDR = '<Qi4xQQQQI4x'  # include/linux/socket.h:82-90
_SOCKOPT_INT = '<i'  # the int optval of SO_RCVBUFFORCE, SO_RCVBUF and NETLINK_ADD_MEMBERSHIP, and getsockopt's optlen
_MSG_NAME = 0  # offsetof(struct user_msghdr, msg_name), include/linux/socket.h:83
_MSG_IOV = 16  # offsetof(struct user_msghdr, msg_iov), include/linux/socket.h:85
_IOV_BASE = 0  # offsetof(struct iovec, iov_base), include/uapi/linux/uio.h:19
_SOCKADDR_NL_BYTES = struct.calcsize(_SOCKADDR_NL)
_NLMSGHDR_BYTES = struct.calcsize(_NLMSGHDR)
_NLMSGERR_BYTES = struct.calcsize(_NLMSGERR)
_INOTIFY_EVENT_BYTES = struct.calcsize(_INOTIFY_EVENT)
_SOCKOPT_BYTES = struct.calcsize(_SOCKOPT_INT)

# Kernel behaviour (R13) and port policy.
_KERNEL_PORT_ID = 0  # the kernel's netlink port: the destination nl_pid 0 (net/netlink/af_netlink.c:1856) and
#                      every kernel record's sender (:1971 from NETLINK_CB(skb).portid)
_UEVENT_GROUP = 1  # lib/kobject_uevent.c:331, :372, :717 broadcast to group 1; uevent_net_init cfg .groups 1 (:761)
_GROUP_BITS = 32  # nl_groups is a __u32 (net/netlink/af_netlink.c:1047-1048); bit b is group b + 1 (:1051, :1652)
_U32_MAX = 4294967295  # nlmsg_seq is a __u32 (include/uapi/linux/netlink.h:56)
_NL_PAD = 0  # sockaddr_nl nl_pad is zero (include/uapi/linux/netlink.h:39)
_NO_GROUPS = 0  # a sockaddr_nl naming no multicast group
_ASYNC_SEQUENCE = 0  # an asynchronous audit record carries nlmsg_seq 0 (kernel/audit.c:1799)
_NULL = 0  # a pointer slot the NativeMemory pointer map relocates at the call, or an absent buffer
_ONE_IOVEC = 1  # each recvmsg(2) passes exactly one iovec
_NO_FLAGS = 0  # sendto(2) flags, and a record's EVENT_TRUNCATED/EVENT_ENOBUFS flags (the port fails instead)
_UNSET_PORT_ID = 0  # a request's nlmsg_pid: the kernel takes the sender from the socket (af_netlink.c:1887)
_CLOSED = -1  # a closed owner's descriptor number (topology.BootstrapEventOwner.stop_owned checks it)
_RCVBUF_REQUEST = 2097152  # F3: SO_RCVBUFFORCE request on the audit socket
_RCVBUF_EFFECTIVE = 4194304  # F3: the kernel doubles it (net/core/sock.c:957-975, :1267-1276); read back once
_RECEIVE_BYTES = 65536  # one datagram: the owner admits records up to 65536 bytes (topology BootstrapEventOwner._record)
_REPLY_WAIT_MS = 100  # R4: the owner admits replies observed within 100 ms of its request (_verify_health_and_rules)
_POLL_RECORDS = 256  # records per poll and held records: the owner's per-poll bound (_consume_records)
_EXCHANGE_RECORDS = 273  # records per audit request: the owner's exchange bound (_audit_exchange)
_MS_PER_SECOND = 1000
_MARKER = b'acceptance-marker:v1 seq=%d nonce=%s\x00'  # contract S2: the marker body, NUL-terminated
_NONCE = re.compile('[0-9a-f]{32}')
_REQUESTS = {'HEALTH': _AUDIT_GET, 'LIST_RULES': _AUDIT_LIST_RULES}
_SOURCES = ('AUDIT', 'ROUTE', 'UEVENT', 'INOTIFY')
_PENDING_KINDS = _SOURCES + ('WAKEUP',)
# sockaddr_nl{AF_NETLINK, nl_pad 0, nl_pid 0, nl_groups 0}: as a sendto(2) destination the kernel (P88), as a bind(2)
# address an autobound port with no group (net/netlink/af_netlink.c:1063-1066).
_ZERO_ADDRESS = struct.pack(_SOCKADDR_NL, _AF_NETLINK, _NL_PAD, _KERNEL_PORT_ID, _NO_GROUPS)
_PORT_SEAL = object()


class _Source:
    """One owned event descriptor: a netlink socket or the inotify instance."""
    __slots__ = ('kind', '_fd')

    def __init__(self, kind, fd):
        self.kind, self._fd = kind, fd

    def fileno(self):
        return self._fd

    def _descriptors(self):
        return (self._fd,)

    def _retire(self):
        self._fd = _CLOSED


class _Pipe:
    """The wakeup pipe; the selector watches its read end."""
    __slots__ = ('_read', '_write')

    def __init__(self, read_fd, write_fd):
        self._read, self._write = read_fd, write_fd

    def fileno(self):
        return self._read

    def filenos(self):
        return (self._read, self._write)

    def _descriptors(self):
        return (self._read, self._write)

    def _retire(self):
        self._read = self._write = _CLOSED


class _Pending:
    __slots__ = ('kind', 'done')

    def __init__(self, kind):
        self.kind, self.done = kind, False


class NativeEventPort:
    """The native event port. Only topology.NativeEventFactory.bind constructs it; it has no subclasses."""
    selector_kind = 'selectors.PollSelector'

    def __init_subclass__(cls, **kwargs):
        raise TypeError('NativeEventPort is final')

    def __init__(self, bindings, *, memory, error, chrome, programs, receiver_pid, role_pids, route_groups,
                 audit_set, seal=None):
        if not (isinstance(error, type) and issubclass(error, Exception)):
            raise TypeError('ADAPTER_DENIED')
        if seal is not _PORT_SEAL:
            raise error('ADAPTER_DENIED')
        self._b, self._memory, self._error = bindings, memory, error
        self._route_groups, self._audit_set = route_groups, audit_set
        self._receiver_pid, self._role_pids = receiver_pid, dict(role_pids)
        self._sources, self._opened, self._owners, self._pending = {}, set(), [], []
        self._held, self._selector, self._wakeup, self._terminal = [], None, None, None
        self._setup_sequence = 0
        self._browser_executable = self._chromium_identity(chrome, programs)

    @property
    def audit_receiver_pid(self):
        return self._receiver_pid

    @property
    def audit_role_pids(self):
        return dict(self._role_pids)

    @property
    def browser_executable(self):
        return self._browser_executable

    def _chromium_identity(self, chrome, programs):
        """C10-36: fstat(2) of the kernel port's SHA-256-checked Chromium descriptor, as audit PATH prints it.

        LinuxBindings.pin_programs, the pinning every role launch uses, opens each configured program O_NOFOLLOW,
        duplicates it above FD0..4, reads it whole against its SHA-256 pin and compares its identity before and
        after the read. The identity is the descriptor's, never a path's. Every pinned descriptor is closed again
        before the port is used."""
        descriptors = self._b.pin_programs(programs)
        try:
            status = self._b.os.fstat(descriptors[chrome])
            return (self._b.os.major(status.st_dev), self._b.os.minor(status.st_dev), status.st_ino)
        finally:
            failed = False
            for fd in descriptors.values():
                try: self._b.os.close(fd)
                except Exception: failed = True
            if failed: raise self._error('EVENT_SETUP_DENIED')

    # --- failure ------------------------------------------------------------------------------------------------
    def _fail(self, code):
        """Latch the port terminal at its first failure; raise CODE."""
        if self._terminal is None:
            self._terminal = code
        raise self._error(code)

    def _live(self):
        if self._terminal is not None:
            raise self._error('EVENT_SOURCE_TERMINAL')

    def _close_quietly(self, fd):
        try: self._b.os.close(fd)
        except Exception: pass

    # --- setup --------------------------------------------------------------------------------------------------
    def retain_pending(self, kind):
        self._live()
        if kind not in _PENDING_KINDS or kind in self._opened:
            self._fail('EVENT_SETUP_DENIED')
        token = _Pending(kind)
        self._pending.append(token)
        return token

    def cleanup_pending(self, token, remaining_ms):
        """Every open is atomic (a failed one closes its own descriptor), so a pending acquisition holds nothing."""
        if not any(token is held for held in self._pending) or token.done:
            raise self._error('CLEANUP_UNCERTAIN')
        token.done = True

    def _own(self, kind, fd):
        owner = _Source(kind, fd)
        self._sources[kind] = owner
        self._owners.append(owner)
        return owner

    def _claim(self, kind):
        self._live()
        if kind in self._opened:
            self._fail('EVENT_SETUP_DENIED')
        self._opened.add(kind)

    def _netlink(self, protocol):
        """One nonblocking close-on-exec netlink socket, autobound with no group (af_netlink.c:1063-1066)."""
        try:
            fd = self._b.syscall(198, _AF_NETLINK, _SOCKET_TYPE, protocol)
        except Exception:
            self._fail('EVENT_SETUP_DENIED')
        try:
            self._b.syscall(200, fd, _ZERO_ADDRESS, len(_ZERO_ADDRESS))
        except Exception:
            self._close_quietly(fd)
            self._fail('EVENT_SETUP_DENIED')
        return fd

    def _setsockopt(self, fd, level, name, value):
        self._b.syscall(208, fd, level, name, struct.pack(_SOCKOPT_INT, value), _SOCKOPT_BYTES)

    def _getsockopt(self, fd, level, name):
        value = bytearray(_SOCKOPT_BYTES)
        length = bytearray(struct.pack(_SOCKOPT_INT, _SOCKOPT_BYTES))
        self._b.syscall(209, fd, level, name, value, length)
        (returned,) = struct.unpack(_SOCKOPT_INT, length)
        (number,) = struct.unpack(_SOCKOPT_INT, value)
        return number if returned == _SOCKOPT_BYTES else None

    def _join(self, fd, groups):
        """F4: the group memberships, one NETLINK_ADD_MEMBERSHIP setsockopt(2) each, after the autobind (an unbound
        port would be skipped by a kernel broadcast, af_netlink.c:1448)."""
        try:
            for group in groups:
                self._setsockopt(fd, _SOL_NETLINK, _NETLINK_ADD_MEMBERSHIP, group)
        except Exception:
            self._close_quietly(fd)
            self._fail('EVENT_SETUP_DENIED')

    def open_audit(self):
        """F3: SO_RCVBUFFORCE requests 2097152; the SO_RCVBUF read-back must be exactly 4194304."""
        self._claim('AUDIT')
        fd = self._netlink(_NETLINK_AUDIT)
        try:
            self._setsockopt(fd, _SOL_SOCKET, _SO_RCVBUFFORCE, _RCVBUF_REQUEST)
            effective = self._getsockopt(fd, _SOL_SOCKET, _SO_RCVBUF)
        except Exception:
            effective = None
        if effective != _RCVBUF_EFFECTIVE:
            self._close_quietly(fd)
            self._fail('EVENT_SETUP_DENIED')
        return self._own('AUDIT', fd)

    def open_route(self, groups):
        """The route groups are exactly the owner's fixed mask; each set bit b joins netlink group b + 1."""
        self._live()
        if groups != self._route_groups:
            self._fail('EVENT_SETUP_DENIED')
        self._claim('ROUTE')
        fd = self._netlink(_NETLINK_ROUTE)
        self._join(fd, [bit + 1 for bit in range(_GROUP_BITS) if groups >> bit & 1])
        return self._own('ROUTE', fd)

    def open_uevent(self):
        self._claim('UEVENT')
        fd = self._netlink(_NETLINK_KOBJECT_UEVENT)
        self._join(fd, (_UEVENT_GROUP,))
        return self._own('UEVENT', fd)

    def open_inotify(self):
        self._claim('INOTIFY')
        try:
            fd = self._b.syscall(26, _INOTIFY_FLAGS)
        except Exception:
            self._fail('EVENT_SETUP_DENIED')
        return self._own('INOTIFY', fd)

    def add_inotify_watch(self, owner, path, mask):
        self._live()
        if (owner is None or owner is not self._sources.get('INOTIFY') or type(path) is not str
                or '\x00' in path or type(mask) is not int or not 0 < mask <= _U32_MAX):
            self._fail('EVENT_SETUP_DENIED')
        try:
            return self._b.syscall(27, owner.fileno(), path.encode('ascii'), mask)
        except Exception:
            self._fail('EVENT_SETUP_DENIED')

    def open_wakeup_pipe(self):
        self._claim('WAKEUP')
        try:
            read_fd, write_fd = self._b.os.pipe2(_PIPE_FLAGS)
        except Exception:
            self._fail('EVENT_SETUP_DENIED')
        self._wakeup = _Pipe(read_fd, write_fd)
        self._owners.append(self._wakeup)
        return self._wakeup

    def poll_selector(self):
        self._live()
        if self._selector is not None:
            self._fail('EVENT_SETUP_DENIED')
        self._selector = selectors.PollSelector()
        return self._selector

    def install_audit_rule(self, owner, rule):
        """P86(b'), P88: one AUDIT_SET registering this process as the receiver, then one AUDIT_ADD_RULE of the
        owner's fixed rule, each one sendto(2) with NLM_F_ACK (AMEND:162: setup acknowledgements are accepted only
        while installing)."""
        self._live()
        if owner is None or owner is not self._sources.get('AUDIT') or type(rule) is not bytes or not rule:
            self._fail('EVENT_SETUP_DENIED')
        self._setup_request(owner.fileno(), _AUDIT_SET, self._audit_set)
        self._setup_request(owner.fileno(), _AUDIT_ADD_RULE, rule)

    def _setup_request(self, fd, kind, body):
        """The kernel acknowledges inside the sendto(2) call itself: AUDIT_SET's receiver registration acknowledges
        early (kernel/audit.c:514-519), anything else after audit_receive_msg (:1569-1576), both before the call
        returns (net/netlink/af_netlink.c:1329-1348, :1366-1367). So the drain to EAGAIN that follows holds every reply to the
        request: exactly one NLMSG_ERROR with error 0, NLM_F_CAPPED, this request's sequence and its header
        (af_netlink.c:2471-2490). Asynchronous records read meanwhile are held, in order, for the owner. Anything
        else, an error acknowledgement or a second one included, is terminal."""
        self._setup_sequence += 1
        request = self._send(fd, kind, _NLM_F_REQUEST | _NLM_F_ACK, self._setup_sequence, body,
                             'EVENT_SETUP_DENIED')
        acknowledged = False
        while True:
            raw = self._receive(fd)
            if raw is None:
                break
            length, message_kind, flags, sequence, _ = self._header(raw)
            if sequence == _ASYNC_SEQUENCE:
                if len(self._held) >= _POLL_RECORDS:
                    self._fail('EVENT_SETUP_DENIED')
                self._held.append(('AUDIT', _KERNEL_PORT_ID, self.current_monotonic_ms(), raw, _NO_FLAGS))
                continue
            if (acknowledged or message_kind != _NLMSG_ERROR or flags != _NLM_F_CAPPED
                    or sequence != self._setup_sequence or length != len(raw)
                    or length != _NLMSGHDR_BYTES + _NLMSGERR_BYTES):
                self._fail('EVENT_SETUP_DENIED')
            error, echoed = struct.unpack_from(_NLMSGERR, raw, _NLMSGHDR_BYTES)
            if error != 0 or echoed != request[:_NLMSGHDR_BYTES]:
                self._fail('EVENT_SETUP_DENIED')
            acknowledged = True
        if not acknowledged:
            self._fail('EVENT_SETUP_DENIED')

    # --- requests, markers and receives -------------------------------------------------------------------------
    def _send(self, fd, kind, flags, sequence, body, code):
        """P88, C10-19: one sendto(2) of one nlmsghdr and BODY to sockaddr_nl{AF_NETLINK, nl_pid 0}."""
        message = struct.pack(_NLMSGHDR, _NLMSGHDR_BYTES + len(body), kind, flags, sequence, _UNSET_PORT_ID) + body
        try:
            sent = self._b.syscall(206, fd, message, len(message), _NO_FLAGS, _ZERO_ADDRESS, len(_ZERO_ADDRESS))
        except Exception:
            sent = None
        if sent != len(message):
            self._fail(code)
        return message

    def _header(self, raw):
        if len(raw) < _NLMSGHDR_BYTES:
            self._fail('EVENT_SOURCE_TERMINAL')
        return struct.unpack_from(_NLMSGHDR, raw)

    def _receive(self, fd):
        """One recvmsg(2) with MSG_DONTWAIT: the datagram, or None at EAGAIN (nothing queued). Every other error,
        ENOBUFS included (F2: an overrun, reported once per congestion episode, af_netlink.c:350-360), a sender
        other than the kernel, MSG_TRUNC (af_netlink.c:1960-1962) or a malformed address is terminal."""
        self._live()
        name = self._memory(bytearray(_SOCKADDR_NL_BYTES), {})
        data = self._memory(bytearray(_RECEIVE_BYTES), {})
        vector = self._memory(bytearray(struct.pack(_IOVEC, _NULL, _RECEIVE_BYTES)), {_IOV_BASE: data})
        message = self._memory(bytearray(struct.pack(_USER_MSGHDR, _NULL, _SOCKADDR_NL_BYTES, _NULL, _ONE_IOVEC,
                                                     _NULL, _NULL, _NO_FLAGS)),
                               {_MSG_NAME: name, _MSG_IOV: vector})
        try:
            count = self._b.syscall(212, fd, message, _MSG_DONTWAIT)
        except OSError as error:
            if error.errno == _EAGAIN:
                return None
            self._fail('EVENT_SOURCE_TERMINAL')
        except Exception:
            self._fail('EVENT_SOURCE_TERMINAL')
        _, length, _, _, _, _, flags = struct.unpack(_USER_MSGHDR, bytes(message.data))
        family, _, sender, _ = struct.unpack(_SOCKADDR_NL, bytes(name.data))
        if (flags & _MSG_TRUNC or length != _SOCKADDR_NL_BYTES or family != _AF_NETLINK
                or sender != _KERNEL_PORT_ID or type(count) is not int or not 0 < count <= _RECEIVE_BYTES):
            self._fail('EVENT_SOURCE_TERMINAL')
        return bytes(data.data[:count])

    def _read_inotify(self, fd):
        """One read(2) of the inotify instance, split into whole events (fs/notify/inotify/inotify_user.c:173-184:
        the kernel copies only whole events)."""
        self._live()
        try:
            data = self._b.os.read(fd, _RECEIVE_BYTES)
        except OSError as error:
            if error.errno == _EAGAIN:
                return ()
            self._fail('EVENT_SOURCE_TERMINAL')
        except Exception:
            self._fail('EVENT_SOURCE_TERMINAL')
        if type(data) is not bytes or not data:
            self._fail('EVENT_SOURCE_TERMINAL')
        events, offset = [], 0
        while offset < len(data):
            if len(data) - offset < _INOTIFY_EVENT_BYTES:
                self._fail('EVENT_SOURCE_TERMINAL')
            *_, size = struct.unpack_from(_INOTIFY_EVENT, data, offset)
            end = offset + _INOTIFY_EVENT_BYTES + size
            if end > len(data):
                self._fail('EVENT_SOURCE_TERMINAL')
            events.append(data[offset:end])
            offset = end
        return tuple(events)

    def audit_request(self, source, request, sequence):
        """One HEALTH (AUDIT_GET) or LIST_RULES request at the owner's SEQUENCE, then the records until its reply
        completes, within the R4 window: held records first, then interleaved asynchronous ones, in arrival
        order (C10-25). AUDIT_GET is complete at its one reply; AUDIT_LIST_RULES at NLMSG_DONE. An error reply at
        the sequence also completes it (the owner refuses it)."""
        self._live()
        kind = _REQUESTS.get(request) if type(request) is str else None
        if (source is None or source is not self._sources.get('AUDIT') or kind is None
                or type(sequence) is not int or not 0 < sequence <= _U32_MAX):
            self._fail('EVENT_SOURCE_TERMINAL')
        fd = source.fileno()
        self._send(fd, kind, _NLM_F_REQUEST, sequence, b'', 'EVENT_SOURCE_TERMINAL')
        records, self._held = list(self._held), []
        deadline = self.current_monotonic_ms() + _REPLY_WAIT_MS
        while True:
            raw = self._receive(fd)
            if raw is None:
                self._wait(fd, deadline)
                continue
            _, message_kind, _, message_sequence, _ = self._header(raw)
            records.append(('AUDIT', _KERNEL_PORT_ID, self.current_monotonic_ms(), raw, _NO_FLAGS))
            if len(records) > _EXCHANGE_RECORDS:
                self._fail('EVENT_SOURCE_TERMINAL')
            if message_sequence == sequence and (kind == _AUDIT_GET
                                                 or message_kind in (_NLMSG_DONE, _NLMSG_ERROR)):
                return tuple(records)
            if message_sequence not in (_ASYNC_SEQUENCE, sequence):
                self._fail('EVENT_SOURCE_TERMINAL')

    def measure_audit_status(self, source, sequence):
        """Measure mode only (contract S11 M06; Task 17 checkpoint review m1, ruling S2-R74): the measuring owner's one
        AUDIT_GET before its AUDIT_SET. The gate never calls it. It is read as audit_request reads a HEALTH request
        (one sendto(2) to nl_pid 0, then MSG_DONTWAIT receives until the record at SEQUENCE, within the R4 window),
        except that it never latches the port: a failure leaves the port live, as it was before the call, and is
        returned, not raised. Every other record it reads first is held, in arrival order and after the records
        already held, for the owner's next read, so the gate path reads what it would have read without this
        exchange. It answers only on a live port whose AUDIT source is open and has made no setup request, so only
        before AUDIT_SET registers the receiver; anything else is MEASURE_DENIED, raised without latching.

        Returns (RAW, None, None), RAW the record at SEQUENCE (the reply, or an error reply the owner refuses), or
        (None, KIND, ERRNO): AUDIT_GET_SEND_DENIED when the sendto(2) is refused; AUDIT_GET_NO_REPLY when the window
        passes; AUDIT_GET_RECEIVE_DENIED for a receive or wait the port refuses (an errno but EAGAIN, ENOBUFS
        included, a sender other than the kernel, MSG_TRUNC, a short record, or the held-record bound reached).
        ERRNO is the errno of the OSError that caused the failure (a receive's or the wait's; _send keeps none), else
        None. A reply that comes after the window is left queued: the gate path's next read refuses it."""
        if (self._terminal is not None or self._setup_sequence != 0 or source is None
                or source is not self._sources.get('AUDIT') or type(sequence) is not int
                or not 0 < sequence <= _U32_MAX):
            raise self._error('MEASURE_DENIED')
        fd, read, step = source.fileno(), [], 'AUDIT_GET_SEND_DENIED'
        try:
            self._send(fd, _AUDIT_GET, _NLM_F_REQUEST, sequence, b'', step)
            step = 'AUDIT_GET_RECEIVE_DENIED'
            deadline = self.current_monotonic_ms() + _REPLY_WAIT_MS
            while True:
                raw = self._receive(fd)
                if raw is None:
                    step = 'AUDIT_GET_NO_REPLY'
                    self._wait(fd, deadline)
                    step = 'AUDIT_GET_RECEIVE_DENIED'
                    continue
                _, _, _, message_sequence, _ = self._header(raw)
                if message_sequence == sequence:
                    return raw, None, None
                if len(self._held) + len(read) >= _POLL_RECORDS:
                    raise self._error(step)
                read.append(('AUDIT', _KERNEL_PORT_ID, self.current_monotonic_ms(), raw, _NO_FLAGS))
        except Exception as failure:
            # The port's own failures latched it (_fail); this exchange is the measurement's, so the latch is undone.
            self._terminal = None
            cause = failure if isinstance(failure, OSError) else failure.__context__
            errno = cause.errno if isinstance(cause, OSError) and isinstance(cause.errno, int) else None
            # The wait fails with no cause only when its window has passed; a failed select(2) is a receive failure.
            timed_out = isinstance(failure, self._error) and failure.__context__ is None
            return None, (step if step != 'AUDIT_GET_NO_REPLY' or timed_out else 'AUDIT_GET_RECEIVE_DENIED'), errno
        finally:
            self._held.extend(read)

    def _wait(self, fd, deadline):
        remaining = deadline - self.current_monotonic_ms()
        if remaining <= 0:
            self._fail('EVENT_SOURCE_TERMINAL')
        try:
            self._b.select([fd], [], [], remaining / _MS_PER_SECOND)
        except Exception:
            self._fail('EVENT_SOURCE_TERMINAL')

    def send_audit_marker(self, sequence, nonce, nlmsg_seq):
        """Contract S2: one sendto(2) of an AUDIT_FIRST_USER_MSG with flags exactly NLM_F_REQUEST (no NLM_F_ACK,
        review N1), the owner's next audit sequence NLMSG_SEQ (non-zero; scan X24) and the fixed NUL-terminated
        body. A delivered marker is never acknowledged; a refused one is acknowledged with an error anyway
        (kernel/audit.c:1570-1576), which the owner treats as terminal."""
        self._live()
        source = self._sources.get('AUDIT')
        if (source is None or type(sequence) is not int or not 0 < sequence <= _U32_MAX
                or type(nonce) is not str or _NONCE.fullmatch(nonce) is None
                or type(nlmsg_seq) is not int or not 0 < nlmsg_seq <= _U32_MAX):
            self._fail('EVENT_SOURCE_TERMINAL')
        self._send(source.fileno(), _AUDIT_FIRST_USER_MSG, _NLM_F_REQUEST, nlmsg_seq,
                   _MARKER % (sequence, nonce.encode('ascii')), 'EVENT_SOURCE_TERMINAL')

    def poll_records(self, selector):
        """Held records first, then each source in order until EAGAIN, at most the owner's per-poll bound; what
        is not read stays queued in the kernel for the next poll."""
        self._live()
        if selector is None or selector is not self._selector:
            self._fail('EVENT_SOURCE_TERMINAL')
        records, self._held = list(self._held), []
        for kind in _SOURCES:
            owner = self._sources.get(kind)
            while owner is not None and len(records) < _POLL_RECORDS:
                if kind == 'INOTIFY':
                    raws = self._read_inotify(owner.fileno())
                else:
                    raw = self._receive(owner.fileno())
                    raws = () if raw is None else (raw,)
                if not raws:
                    break
                observed = self.current_monotonic_ms()
                records.extend((kind, _KERNEL_PORT_ID, observed, raw, _NO_FLAGS) for raw in raws)
        return tuple(records)

    def delivery_barrier(self, owners, wakeup, selector):
        """No sealed all-source fence exists natively: the v2 event barrier is the owner-message fence
        (ADMISSION_FENCE, S2-D2) that the event owner builds from send_audit_marker and poll_records (Task 4).
        This port never returns the offline fence type (scan X12)."""
        raise self._error('NATIVE_EVENT_BARRIER_UNAVAILABLE')

    # --- cleanup ------------------------------------------------------------------------------------------------
    def close_owned(self, owner, remaining_ms):
        """Close every descriptor of OWNER once. Its numbers are retired even if a close fails (close(2) always
        releases the number), and the failure is reported."""
        if not any(owner is held for held in self._owners) or owner.fileno() == _CLOSED:
            raise self._error('CLEANUP_UNCERTAIN')
        failed = False
        for fd in owner._descriptors():
            try: self._b.os.close(fd)
            except Exception: failed = True
        owner._retire()
        for kind in [kind for kind, source in self._sources.items() if source is owner]:
            del self._sources[kind]
        if failed:
            raise self._error('CLEANUP_UNCERTAIN')

    def current_monotonic_ms(self):
        return int(self._b.monotonic() * _MS_PER_SECOND)
