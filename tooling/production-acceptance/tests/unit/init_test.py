"""Stage 2 Task 11: the appliance init guest/init.py and the boot line (contract S6; decision S2-D7 A).

Every case drives init.main over an injected recorder port that stands in for the production LinuxInitCalls: it never
reaches libc, a descriptor, a mount, a socket or a tty. Nothing here is native evidence: the real boot is measured at
M02, M03, M05-M07, M19 and M24, and only the gate run proves it.

Bindings beyond the brief (preflight scan X14, X29; rulings S2-R1, S2-R21; Task 5 carry M3):
- X14: the crash tmpfs mount point is made before its mount (ten steps, each failure-injected); exactly one AF_INET
  SOCK_DGRAM socket is opened and closed for SIOCSIFFLAGS, and no AF_NETLINK socket exists;
- X29: the bootstrap's argv[0] is the absolute interpreter path, so sys.executable equals PYTHON without PATH;
- S2-R21: /run and the crash tmpfs mount with exactly nr_inodes=4096, storage.NATIVE_TMPFS_INODES;
- M3: the manifest's resources.tmpfsInodes is exactly that value.

ABI values come from the committed coverage v2, looked up when a case runs, never from init.py. The cfmakeraw bits
are termios(3)'s cfmakeraw (the glibc definition), spelled here with coverage v2 symbols.
"""
import ast
import contextlib
import copy
import errno
import importlib.util
import io
import json
import os
import pathlib
import re
import struct
import sys
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[2]
INIT_PATH = ROOT / 'guest/init.py'
COVERAGE = ROOT / 'appliance/abi-coverage-v2.json'
SCHEMA = ROOT / 'appliance/manifest.schema.json'
SWIFT_CONFIGURATION = ROOT / 'host/Sources/AcceptanceCore/VMConfiguration.swift'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


init = load('task11_init', INIT_PATH)
storage = load('task11_storage', ROOT / 'guest/storage.py')
confinement = load('task11_confinement', ROOT / 'guest/confinement.py')

BOOT_LINE = 'console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/acceptance/guest/init.py audit=1 loglevel=4'
SHEBANG = '#!/opt/acceptance/runtime/python/bin/python3 -IB'
PYTHON = '/opt/acceptance/runtime/python/bin/python3'
BOOTSTRAP = '/opt/acceptance/guest/confinement.py'
DEV_NULL, HVC0, CONSOLE, SOCKET = '/dev/null', '/dev/hvc0', '<console>', '<socket>'
RUN_DATA = b'mode=0755,size=268435456,nr_inodes=4096'
CRASH_DATA = b'size=1024k,mode=0700,nr_inodes=4096'
# R13 test literal (LP64 AArch64): sizeof(struct ifreq) (include/uapi/linux/if.h:234-256) is the IFNAMSIZ name, then
# the ifr_ifru union, 24 bytes: its largest member struct ifmap (:196-204) is two unsigned longs, an unsigned short
# and three unsigned chars (21 bytes) padded to the 8-byte alignment of unsigned long. ifru_flags (a short) is at the
# union's start; inet_ioctl copies the whole struct before devinet_ioctl (net/ipv4/af_inet.c:997-1000;
# net/socket.c:3345).
IFRU_BYTES = 24

_COVERAGE = None


def cov(name):
    """The coverage v2 value of NAME; a missing id fails as an assertion when a case runs."""
    global _COVERAGE
    if _COVERAGE is None:
        _COVERAGE = {r['id']: r['value'] for r in json.loads(COVERAGE.read_bytes())['records']}
    if name not in _COVERAGE:
        raise AssertionError(name + ': symbol absent from coverage v2')
    return _COVERAGE[name]


def ored(*names):
    value = 0
    for name in names:
        value |= cov(name)
    return value


def cfmakeraw(attributes):
    """termios(3) cfmakeraw on a termios.tcgetattr list [iflag, oflag, cflag, lflag, ispeed, ospeed, cc]."""
    iflag, oflag, cflag, lflag, ispeed, ospeed, cc = copy.deepcopy(attributes)
    iflag &= ~ored('IGNBRK', 'BRKINT', 'PARMRK', 'ISTRIP', 'INLCR', 'IGNCR', 'ICRNL', 'IXON')
    oflag &= ~cov('OPOST')
    lflag &= ~ored('ECHO', 'ECHONL', 'ICANON', 'ISIG', 'IEXTEN')
    cflag &= ~ored('CSIZE', 'PARENB')
    cflag |= cov('CS8')
    cc = list(cc)
    cc[cov('VMIN')] = 1
    cc[cov('VTIME')] = 0
    return [iflag, oflag, cflag, lflag, ispeed, ospeed, cc]


# Every flag bit set (each cleared bit, and nothing else, must change), then every bit clear (only CS8 is set). The
# control characters are distinct one-byte values, as termios.tcgetattr returns them.
INITIAL_ATTRS = [0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 15, 15, [bytes([i]) for i in range(32)]]
CLEAR_ATTRS = [0, 0, 0, 0, 0, 0, [bytes([255 - i]) for i in range(32)]]


def ifreq_lo_up():
    name = b'lo'.ljust(cov('IFNAMSIZ'), b'\0')
    return (name + struct.pack('<h', cov('IFF_UP'))).ljust(cov('IFNAMSIZ') + IFRU_BYTES, b'\0')


def null_flags():
    return ored('O_RDWR', 'O_CLOEXEC', 'O_NOFOLLOW')


def hvc0_flags():
    return ored('O_RDWR', 'O_NOCTTY', 'O_NOFOLLOW')


def expected_calls():
    """[(step, call)] of one successful boot, in order (contract S6 init steps; X14 adds step 6). The console holds
    0, 1 and 2, so /dev/null opens as 3; it is closed, so /dev/hvc0 opens as 3 and the socket as 4."""
    proc = ored('MS_NOSUID', 'MS_NODEV', 'MS_NOEXEC')
    argv = [PYTHON, '-I', '-B', BOOTSTRAP, 'bootstrap']
    return [
        (1, ('open', DEV_NULL, null_flags())), (1, ('dup2', 3, 0)), (1, ('dup2', 3, 1)), (1, ('dup2', 3, 2)),
        (1, ('close', DEV_NULL)),
        (2, ('mount', b'proc', b'/proc', b'proc', proc, None)),
        (3, ('mount', b'sysfs', b'/sys', b'sysfs', proc | cov('MS_RDONLY'), None)),
        (4, ('mount', b'tmpfs', b'/run', b'tmpfs', ored('MS_NOSUID', 'MS_NODEV'), RUN_DATA)),
        (5, ('mkdir', '/run/acceptance', 0o755)),
        (6, ('mkdir', '/run/acceptance/crash', 0o755)),
        (7, ('mount', b'tmpfs', b'/run/acceptance/crash', b'tmpfs', proc, CRASH_DATA)),
        (8, ('open', HVC0, hvc0_flags())), (8, ('tcgetattr', HVC0)),
        (8, ('tcsetattr', HVC0, cov('TCSAFLUSH'), cfmakeraw(INITIAL_ATTRS))),
        (9, ('socket', cov('AF_INET'), ored('SOCK_DGRAM', 'SOCK_CLOEXEC'), 0)),
        (9, ('ioctl', SOCKET, cov('SIOCSIFFLAGS'), ifreq_lo_up())), (9, ('close', SOCKET)),
        (10, ('execv', PYTHON, argv)),
    ]


class Stop(BaseException):
    """A port call that never returns (an exec, a power-off, a park); main must never swallow one."""


class Execed(Stop):
    pass


class PoweredOff(Stop):
    pass


class Parked(Stop):
    pass


class Injected(OSError):
    pass


class InjectedError(Exception):
    """A failure that is not an OSError (termios.error, ValueError, ...): main powers off on any Exception."""


class Recorder:
    """The port main(syscalls) drives, standing in for LinuxInitCalls. The kernel opened the console as 0, 1 and 2
    (init/main.c console_on_rootfs); open and socket return the lowest free descriptor. The effect call at index
    FAIL_AT is recorded, then raises ERROR. execv and park never return: each records, then raises its sentinel
    (execv returns instead with EXEC_RETURNS). reboot raises REBOOT_ERROR when given; otherwise it powers the machine
    off, as kernel_power_off never returns: it records, and every later call (park included) raises PoweredOff
    unrecorded, since _power_off now catches every BaseException around reboot (ruling S2-R35 M2). AT_EXEC is what
    survives the exec. CONSOLE=False: the kernel could not open the console (init/main.c:1512-1514).

    The port contract it assumes, which ProductionPortTests checks on the real LinuxInitCalls (ruling S2-R35): open
    honours O_CLOEXEC exactly (close-on-exec iff passed; socket likewise with SOCK_CLOEXEC); dup2 behaves as dup2(2),
    where dup2(fd, fd) changes nothing and another target is not close-on-exec, then the port makes the target
    inheritable (DUP2_SETS_INHERITABLE, the port's set_inheritable(target, True))."""

    def __init__(self, *, fail_at=None, error=Injected, reboot_error=None, exec_returns=False, attrs=None,
                 console=True, dup2_sets_inheritable=True):
        self.calls, self.fail_at, self.error = [], fail_at, error
        self.reboot_error, self.exec_returns = reboot_error, exec_returns
        self.dup2_sets_inheritable = dup2_sets_inheritable
        self.attrs = INITIAL_ATTRS if attrs is None else attrs
        self.fds, self.cloexec = ({0: CONSOLE, 1: CONSOLE, 2: CONSOLE} if console else {}), set()
        self.opened_fds, self.at_exec, self.stop, self.output = [], None, None, None
        self.off = False

    def _alive(self):
        if self.off:
            raise PoweredOff()

    def _record(self, *call):
        self._alive()
        index = len(self.calls)
        self.calls.append(call)
        if index == self.fail_at:
            raise self.error('injected failure at call %d' % index)

    def _allocate(self, what):
        fd = min(set(range(len(self.fds) + 1)) - set(self.fds))
        self.fds[fd] = what
        return fd

    def _path(self, fd):
        if fd not in self.fds:
            raise OSError(errno.EBADF, 'EBADF')
        return self.fds[fd]

    def open(self, path, flags):
        self._record('open', path, flags)
        fd = self._allocate(path)
        if flags & cov('O_CLOEXEC'):
            self.cloexec.add(fd)
        self.opened_fds.append((path, fd))
        return fd

    def dup2(self, fd, target):
        self._record('dup2', fd, target)
        self.fds[target] = self._path(fd)
        if fd != target or self.dup2_sets_inheritable:
            self.cloexec.discard(target)

    def close(self, fd):
        self._record('close', self._path(fd))
        del self.fds[fd]
        self.cloexec.discard(fd)

    def mount(self, source, target, fstype, flags, data):
        self._record('mount', source, target, fstype, flags, data)

    def mkdir(self, path, mode):
        self._record('mkdir', path, mode)

    def tcgetattr(self, fd):
        self._record('tcgetattr', self._path(fd))
        return copy.deepcopy(self.attrs)

    def tcsetattr(self, fd, when, attributes):
        self._record('tcsetattr', self._path(fd), when, copy.deepcopy(attributes))

    def socket(self, family, kind, protocol):
        self._record('socket', family, kind, protocol)
        fd = self._allocate(SOCKET)
        if kind & cov('SOCK_CLOEXEC'):
            self.cloexec.add(fd)
        return fd

    def ioctl(self, fd, request, argument):
        self._record('ioctl', self._path(fd), request, argument)

    def execv(self, path, argv):
        self._record('execv', path, list(argv))
        self.at_exec = {fd: what for fd, what in self.fds.items() if fd not in self.cloexec}
        if not self.exec_returns:
            raise Execed()

    def reboot(self, command):
        self._alive()
        self.calls.append(('reboot', command))
        if self.reboot_error is not None:
            raise self.reboot_error
        self.off = True
        raise PoweredOff()

    def park(self):
        self._alive()
        self.calls.append(('park',))
        raise Parked()

    def write(self, fd, data):
        self.calls.append(('write', self._path(fd), data))

    # --- views -----------------------------------------------------------------------------------------------------
    @property
    def mounts(self):
        return [c[1:] for c in self.calls if c[0] == 'mount']

    @property
    def opened(self):
        return [c[1] for c in self.calls if c[0] == 'open']

    @property
    def sockets(self):
        return [c[1:] for c in self.calls if c[0] == 'socket']

    @property
    def tcsetattr_call(self):
        found = [c[1:] for c in self.calls if c[0] == 'tcsetattr']
        return found[0] if len(found) == 1 else found

    @property
    def execv_call(self):
        found = [c[1:] for c in self.calls if c[0] == 'execv']
        return found[0] if len(found) == 1 else found

    @property
    def last_call(self):
        return self.calls[-1] if self.calls else None

    @property
    def hvc0_writes(self):
        return [c for c in self.calls if c[0] == 'write' and c[1] == HVC0]

    def count(self, name):
        """Calls of the port method NAME, or ioctl calls whose request is the coverage symbol NAME."""
        if name.startswith('SIOC'):
            return sum(1 for c in self.calls if c[0] == 'ioctl' and c[2] == cov(name))
        return sum(1 for c in self.calls if c[0] == name)


def run(**options):
    """init.main over a fresh Recorder; stdout and stderr (the console before step 1) are captured."""
    rec = Recorder(**options)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            init.main(rec)
        except Stop as stop:
            rec.stop = type(stop)
        except KeyboardInterrupt:  # escaped main: recorded, so a test fails on its own assertion, not the runner
            rec.stop = KeyboardInterrupt
    rec.output = out.getvalue() + err.getvalue()
    return rec


def run_failing_at(step, **options):
    """init.main with the first effect call of STEP (1..10) failing."""
    index = next(i for i, (s, _) in enumerate(expected_calls()) if s == step)
    return run(fail_at=index, **options)


def mount_options(data):
    return dict(item.split(b'=', 1) for item in data.split(b','))


def schema_policy():
    return json.loads(SCHEMA.read_bytes())['definitions']['policy']['fields']


class InitTests(unittest.TestCase):
    def setUp(self):
        self.rec = run()

    # --- the brief's cases (adapted: X14, X29) ------------------------------------------------------------------
    def test_stdio_redirected_before_any_other_step(self):
        self.assertEqual(self.rec.calls[:4], [('open', DEV_NULL, null_flags()), ('dup2', 3, 0), ('dup2', 3, 1),
                                              ('dup2', 3, 2)])

    def test_exact_ordered_mounts_flags_and_data(self):
        expected = [call[1:] for _, call in expected_calls() if call[0] == 'mount']
        self.assertEqual(self.rec.mounts, expected)
        self.assertEqual([m[1] for m in self.rec.mounts], [b'/proc', b'/sys', b'/run', b'/run/acceptance/crash'])

    def test_no_mount_on_root_no_loginuid_no_audit_socket_no_seccomp(self):
        rec = self.rec
        self.assertNotIn(b'/', [m[1] for m in rec.mounts])
        self.assertNotIn('/proc/self/loginuid', rec.opened)
        self.assertEqual(rec.opened, [DEV_NULL, HVC0])
        # X14: no AF_NETLINK socket; exactly one AF_INET SOCK_DGRAM socket, opened and closed for SIOCSIFFLAGS.
        self.assertNotIn(cov('AF_NETLINK'), [s[0] for s in rec.sockets])
        self.assertEqual(rec.sockets, [(cov('AF_INET'), ored('SOCK_DGRAM', 'SOCK_CLOEXEC'), 0)])
        socket_calls = [c for c in rec.calls if SOCKET in c or c[0] == 'socket']
        self.assertEqual([c[0] for c in socket_calls], ['socket', 'ioctl', 'close'])
        self.assertEqual(rec.count('seccomp'), 0)
        self.assertEqual(rec.count('write'), 0)

    def test_hvc0_raw_flags_exact_and_tcsaflush(self):
        self.assertEqual(self.rec.tcsetattr_call, (HVC0, cov('TCSAFLUSH'), cfmakeraw(INITIAL_ATTRS)))
        clear = run(attrs=CLEAR_ATTRS)
        self.assertEqual(clear.tcsetattr_call, (HVC0, cov('TCSAFLUSH'), cfmakeraw(CLEAR_ATTRS)))
        iflag, oflag, cflag, lflag, ispeed, ospeed, cc = clear.tcsetattr_call[2]
        self.assertEqual((iflag, oflag, cflag, lflag, ispeed, ospeed), (0, 0, cov('CS8'), 0, 0, 0))
        self.assertEqual((cc[cov('VMIN')], cc[cov('VTIME')]), (1, 0))
        # C10-71: no echo and no ISIG, from a console that had both.
        raw_lflag = self.rec.tcsetattr_call[2][3]
        self.assertEqual(raw_lflag & ored('ECHO', 'ISIG', 'ICANON'), 0)

    def test_lo_raised_exactly_once(self):
        self.assertEqual(self.rec.count('SIOCSIFFLAGS'), 1)
        self.assertEqual([c for c in self.rec.calls if c[0] == 'ioctl'],
                         [('ioctl', SOCKET, cov('SIOCSIFFLAGS'), ifreq_lo_up())])

    def test_exec_argv_exact(self):
        self.assertEqual(self.rec.execv_call, (PYTHON, [PYTHON, '-I', '-B', BOOTSTRAP, 'bootstrap']))
        self.assertIs(self.rec.stop, Execed)
        # X29: argv[0] is the absolute interpreter, the confinement module's PYTHON and the manifest's pythonPath;
        # the bootstrap path is the manifest's fixed layout.bootstrap.
        policy = schema_policy()
        self.assertEqual(confinement.PYTHON, PYTHON)
        self.assertEqual(policy['runtime']['fields']['pythonPath']['values'], [PYTHON])
        self.assertEqual(policy['layout']['fields']['bootstrap']['values'], [BOOTSTRAP])

    def test_any_step_failure_powers_off_without_writing_hvc0(self):
        for step in range(1, 11):
            with self.subTest(step=step):
                r = run_failing_at(step)
                self.assertEqual((r.last_call, r.hvc0_writes), (('reboot', cov('LINUX_REBOOT_CMD_POWER_OFF')), []))
                self.assertEqual((r.stop, r.output), (PoweredOff, ''))

    # --- every call, the whole sequence and the descriptors ---------------------------------------------------------
    def test_exact_ordered_effect_calls(self):
        self.assertEqual(self.rec.calls, [call for _, call in expected_calls()])
        self.assertEqual((self.rec.stop, self.rec.output), (Execed, ''))

    def test_every_effect_call_failure_powers_off_at_once(self):
        """X14: each of the ten steps, and every call inside a step, fails in turn, as an OSError and as another
        Exception: the failing call is the last effect, then only reboot(POWER_OFF); nothing is written or printed."""
        expected = [call for _, call in expected_calls()]
        steps = set()
        for index, (step, _) in enumerate(expected_calls()):
            for error in (Injected, InjectedError):
                with self.subTest(index=index, error=error.__name__):
                    r = run(fail_at=index, error=error)
                    self.assertEqual(r.calls, expected[:index + 1] + [('reboot', cov('LINUX_REBOOT_CMD_POWER_OFF'))])
                    self.assertEqual((r.stop, r.output, r.at_exec), (PoweredOff, '', None))
                    steps.add(step)
        self.assertEqual(steps, set(range(1, 11)))

    def test_exec_return_powers_off(self):
        r = run(exec_returns=True)
        self.assertEqual(r.calls, [call for _, call in expected_calls()]
                         + [('reboot', cov('LINUX_REBOOT_CMD_POWER_OFF'))])
        self.assertEqual((r.stop, r.output), (PoweredOff, ''))

    def test_power_off_failure_parks_and_never_returns(self):
        for reboot_error in (OSError(errno.EPERM, 'EPERM'), InjectedError('reboot'), KeyboardInterrupt()):
            with self.subTest(error=type(reboot_error).__name__):
                r = run(fail_at=5, reboot_error=reboot_error)
                self.assertEqual(r.calls[-2:], [('reboot', cov('LINUX_REBOOT_CMD_POWER_OFF')), ('park',)])
                self.assertEqual((r.stop, r.output), (Parked, ''))

    def test_hvc0_stays_open_across_exec_and_never_becomes_a_controlling_terminal(self):
        """hvc registers TTY_DRIVER_RESET_TERMIOS (drivers/tty/hvc/hvc_console.c:1021-1022): when its last descriptor
        closes the raw termios is not saved (drivers/tty/tty_io.c:1483-1484) and the next open starts from
        tty_std_termios (:1261-1262). So /dev/hvc0 is opened without O_CLOEXEC and never closed: the bootstrap starts
        with it as descriptor 3, stdio on /dev/null and nothing else. O_NOCTTY: never a controlling terminal.
        Ruling S2-R34 (contract S6): FD3 = /dev/hvc0, raw, inherited by the bootstrap."""
        self.assertEqual(self.rec.at_exec, {0: DEV_NULL, 1: DEV_NULL, 2: DEV_NULL, 3: HVC0})
        self.assertEqual(self.rec.opened_fds, [(DEV_NULL, 3), (HVC0, 3)])
        opened = [c for c in self.rec.calls if c[:2] == ('open', HVC0)]
        self.assertEqual(opened, [('open', HVC0, hvc0_flags())])
        self.assertEqual(opened[0][2] & cov('O_CLOEXEC'), 0)
        self.assertNotEqual(opened[0][2] & cov('O_NOCTTY'), 0)
        self.assertNotIn(('close', HVC0), self.rec.calls)
        # The raw setting is applied to that same descriptor, before the exec.
        self.assertEqual(self.rec.tcsetattr_call[0], HVC0)
        self.assertLess(self.rec.calls.index(('tcsetattr',) + self.rec.tcsetattr_call), self.rec.calls.index(
            ('execv',) + self.rec.execv_call))

    def test_entry_powers_off_after_a_base_exception_and_parks_without_a_port(self):
        """The __main__ path never returns: a BaseException that escapes main (a KeyboardInterrupt at any call)
        still ends in reboot(POWER_OFF), and a port that cannot be built parks; nothing is printed."""
        expected = [call for _, call in expected_calls()]
        for index in range(len(expected)):
            with self.subTest(index=index):
                rec = Recorder(fail_at=index, error=KeyboardInterrupt)
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    with self.assertRaises(PoweredOff):
                        init._entry(lambda: rec)
                self.assertEqual(rec.calls, expected[:index + 1] + [('reboot', cov('LINUX_REBOOT_CMD_POWER_OFF'))])
                self.assertEqual(out.getvalue(), '')
        parked = []

        def park():
            parked.append('park')
            raise Parked()

        def broken():
            raise ImportError('no port')
        out = io.StringIO()
        with mock.patch.object(init, '_park_without_port', park), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            with self.assertRaises(Parked):
                init._entry(broken)
        self.assertEqual((parked, out.getvalue()), (['park'], ''))

    def test_no_console_keeps_dev_null_as_stdio_and_hvc0_as_fd3(self):
        """M1 (ruling S2-R35): when the kernel could not open the console, /dev/null opens as 0 with O_CLOEXEC and
        dup2(0, 0) changes nothing in dup2(2); the port's set_inheritable keeps it across the exec. It is not closed,
        and hvc0 is still descriptor 3."""
        rec = run(console=False)
        expected = [call for _, call in expected_calls()]
        expected[1:5] = [('dup2', 0, 0), ('dup2', 0, 1), ('dup2', 0, 2)]
        self.assertEqual((rec.calls, rec.stop, rec.output), (expected, Execed, ''))
        self.assertEqual(rec.opened_fds, [(DEV_NULL, 0), (HVC0, 3)])
        self.assertEqual(rec.at_exec, {0: DEV_NULL, 1: DEV_NULL, 2: DEV_NULL, 3: HVC0})

    def test_entry_survives_a_keyboard_interrupt_from_reboot(self):
        """M2 (ruling S2-R35): a KeyboardInterrupt raised by reboot itself, after one that escaped a step, never
        leaves _entry: the power-off parks instead, and nothing is printed."""
        expected = [call for _, call in expected_calls()]
        for index in range(len(expected)):
            with self.subTest(index=index):
                rec = Recorder(fail_at=index, error=KeyboardInterrupt, reboot_error=KeyboardInterrupt())
                out, escaped = io.StringIO(), None
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    try:
                        init._entry(lambda: rec)
                    except BaseException as error:  # a KeyboardInterrupt here would end PID 1
                        escaped = type(error)
                self.assertIs(escaped, Parked)
                self.assertEqual(rec.calls, expected[:index + 1]
                                 + [('reboot', cov('LINUX_REBOOT_CMD_POWER_OFF')), ('park',)])
                self.assertEqual(out.getvalue(), '')

    # --- crash root mode, inode limits and sizes (C10-64, S2-R21, M3) ----------------------------------------------
    def test_crash_tmpfs_mode_is_the_mode_storage_admits_for_each_role_crash_root(self):
        """C10-64: the crash tmpfs root gets the same mode storage's scope-root admission accepts for each role's
        crash root (_validate_node: 0700), the directory establish_views makes on it and binds into the view. Storage
        never admits the tmpfs root itself and no code checks its mode; only uid 0 traverses it (establish_views,
        check_appliance, the view cleanup), and only M03 records it."""
        uid = storage.UIDS['CONTROLLER']
        admitted = []
        for mode in range(0o10000):
            node = storage.NodeMetadata('DIRECTORY', mode, uid, uid, 8, 2, 2, 40, 0)
            try:
                storage._validate_node(node, uid, 'DIRECTORY')
            except storage.StorageFailure:
                continue
            admitted.append(mode)
        self.assertEqual(admitted, [0o700])
        self.assertEqual(len(self.rec.mounts), 4)
        crash = self.rec.mounts[3]
        self.assertEqual(crash[1], storage._CRASH_SCOPE.encode('ascii'))
        options = mount_options(crash[4])
        self.assertIn(b'mode', options)
        self.assertEqual(int(options[b'mode'], 8), admitted[0])

    def test_tmpfs_inodes_and_sizes_are_the_native_policy_and_the_manifest_values(self):
        self.assertEqual([m[1] for m in self.rec.mounts], [b'/proc', b'/sys', b'/run', b'/run/acceptance/crash'])
        run_tmpfs, crash_tmpfs = mount_options(self.rec.mounts[2][4]), mount_options(self.rec.mounts[3][4])
        inodes = storage.NATIVE_TMPFS_INODES
        self.assertEqual(inodes, 4096)
        self.assertEqual(storage.NATIVE_POLICY.tmpfs_inodes, inodes)
        self.assertEqual(storage.CRASH_BYTES, 1024 * 1024)
        # S2-R21: both mounts carry exactly nr_inodes=4096; the sizes are the storage policy's run and crash bytes.
        self.assertEqual(run_tmpfs, {b'mode': b'0755', b'size': b'%d' % storage.RUN_BYTES,
                                     b'nr_inodes': b'%d' % inodes})
        self.assertEqual(crash_tmpfs, {b'size': b'%dk' % (storage.CRASH_BYTES // 1024), b'mode': b'0700',
                                       b'nr_inodes': b'%d' % inodes})
        # Task 5 carry M3: the manifest admits exactly these values.
        resources = schema_policy()['resources']['fields']
        for key, value in (('tmpfsInodes', inodes), ('runTmpfsBytes', storage.RUN_BYTES),
                           ('crashTmpfsBytes', storage.CRASH_BYTES)):
            with self.subTest(resource=key):
                self.assertEqual((resources[key]['min'], resources[key]['max']), (value, value))

    # --- the file itself and the boot line --------------------------------------------------------------------------
    def test_shebang_and_inert_import(self):
        text = INIT_PATH.read_text(encoding='ascii')
        self.assertEqual(text.split('\n', 1)[0], SHEBANG)
        tree = ast.parse(text)
        body = tree.body
        self.assertIsInstance(body[0], ast.Expr)  # the docstring
        kinds = {type(node).__name__ for node in body[1:-1]}
        self.assertLessEqual(kinds, {'Import', 'Assign', 'FunctionDef', 'ClassDef'})
        self.assertEqual(ast.unparse(body[-1]), "if __name__ == '__main__':\n    _entry(LinuxInitCalls)")
        self.assertTrue(callable(init.main))

    def test_boot_line_in_the_host_names_this_init(self):
        found = re.findall(r'static let bootCommandLine = "([^"]*)"', SWIFT_CONFIGURATION.read_text())
        self.assertEqual(found, [BOOT_LINE])
        words = dict(word.split('=', 1) for word in BOOT_LINE.split() if '=' in word)
        guest = schema_policy()['layout']['fields']['guest']['values']
        self.assertEqual(words['init'], guest[0] + '/init.py')
        self.assertEqual(INIT_PATH.relative_to(ROOT).as_posix(), 'guest/init.py')
        self.assertEqual((words['audit'], words['loglevel'], words['console']), ('1', '4', 'hvc0'))
        self.assertNotIn('audit_backlog_limit', BOOT_LINE)



class ProductionPortTests(unittest.TestCase):
    """I1 and M1 (ruling S2-R35): the real LinuxInitCalls, built here (its constructor opens nothing), honours the
    descriptor contract the Recorder assumes. CPython's os.open always returns a non-inheritable descriptor (PEP 446)
    and os.dup2(fd, fd) leaves the close-on-exec flag as it was, so without the port's set_inheritable calls hvc0
    would close at the exec. The opens use init's own flag sets on /dev/null; on Darwin the Linux bits that are
    unused there are ignored by open(2), and the port decides inheritability from init's _O_CLOEXEC only."""

    def setUp(self):
        self.port, self.fds = init.LinuxInitCalls(), []

    def tearDown(self):
        for fd in self.fds:
            os.close(fd)

    def opened(self, flags):
        fd = self.port.open(DEV_NULL, flags)
        self.fds.append(fd)
        return fd

    def test_production_port_open_honours_o_cloexec_exactly(self):
        self.assertTrue(os.get_inheritable(self.opened(init._O_RDWR)))
        self.assertTrue(os.get_inheritable(self.opened(init._HVC0_FLAGS)))  # S2-R34: hvc0 survives the exec
        self.assertFalse(os.get_inheritable(self.opened(init._O_RDWR | init._O_CLOEXEC)))
        self.assertFalse(os.get_inheritable(self.opened(init._NULL_FLAGS)))

    def test_production_port_dup2_leaves_the_target_inheritable_even_onto_itself(self):
        same = self.opened(init._NULL_FLAGS)
        self.assertFalse(os.get_inheritable(same))
        self.port.dup2(same, same)
        self.assertTrue(os.get_inheritable(same))
        source, target = self.opened(init._NULL_FLAGS), self.opened(init._NULL_FLAGS)
        self.port.dup2(source, target)
        self.assertTrue(os.get_inheritable(target))
        self.assertFalse(os.get_inheritable(source))


if __name__ == '__main__':
    unittest.main()
