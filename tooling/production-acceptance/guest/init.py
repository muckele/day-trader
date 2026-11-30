#!/opt/acceptance/runtime/python/bin/python3 -IB
"""The appliance init: PID 1 of the networkless acceptance guest (Stage 2 Task 11; contract S6; decision S2-D7 A).

The host boots the kernel with VMConfigurationPlan.bootCommandLine,
'console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/acceptance/guest/init.py audit=1 loglevel=4'. The kernel
mounts the read-only ext4 root, automounts devtmpfs on /dev, installs the console as descriptors 0, 1 and 2
(init/main.c:1507-1520) and runs this file as PID 1 under the pinned Python (-I isolated, -B no bytecode).
main(syscalls) runs ten steps in this fixed order, each through the port it is given:

   1. open /dev/null and dup2 it onto 0, 1 and 2 before anything else, then close the spare descriptor;
   2. mount proc on /proc: nosuid, nodev, noexec;
   3. mount sysfs on /sys: nosuid, nodev, noexec, read-only;
   4. mount the /run tmpfs: nosuid, nodev, mode=0755,size=268435456,nr_inodes=4096;
   5. mkdir /run/acceptance 0755;
   6. mkdir /run/acceptance/crash 0755, the crash tmpfs mount point (S2-R1, scan X14);
   7. mount the 1 MiB crash tmpfs there: nosuid, nodev, noexec, size=1024k,mode=0700,nr_inodes=4096;
   8. open /dev/hvc0 and set it cfmakeraw-equivalent with TCSAFLUSH (C10-71);
   9. raise lo once with SIOCSIFFLAGS, through one AF_INET SOCK_DGRAM socket opened and closed for it (C10-61);
  10. execv the bootstrap with the absolute interpreter as argv[0], so its sys.executable is PYTHON without a PATH
      (S2-R1, scan X29).

Choices the steps carry:
- nr_inodes=4096 on both tmpfs mounts is storage.NATIVE_TMPFS_INODES (ruling S2-R21): the kernel default depends on
  RAM (mm/shmem.c:140-146), and the native storage policy requires the run and crash limits to equal it.
- The crash tmpfs root is 0700, the same mode storage admits for each role's crash root, the directory
  establish_views makes on it and binds into the role's view. Storage never admits the tmpfs root itself and no code
  checks its mode: only uid 0 touches it (establish_views, check_appliance and the view cleanup), no role's view
  reaches it, and only M03 records it (C10-64).
- /dev/hvc0 stays open across the exec. hvc registers TTY_DRIVER_RESET_TERMIOS (drivers/tty/hvc/hvc_console.c:
  1021-1022): once its last descriptor closes the raw termios is not saved (drivers/tty/tty_io.c:1483-1484) and the
  next open starts from tty_std_termios again (:1261-1262), echo and ISIG included. So it is opened without O_CLOEXEC
  and never closed: the bootstrap starts with it as descriptor 3. O_NOCTTY: it never becomes a controlling terminal.
  The production port honours O_CLOEXEC exactly (os.open always returns a non-inheritable descriptor, PEP 446, so
  it sets the inheritable flag from the flags passed) and leaves every dup2 target inheritable (ruling S2-R35).
- IFF_UP alone is lo's read-modify-write value: loopback_setup gives lo only IFF_LOOPBACK (drivers/net/loopback.c:175),
  a volatile flag __dev_change_flags keeps (net/core/dev.c:8622-8626; include/uapi/linux/if.h:136-137).

The init never mounts on /, writes a loginuid, opens an audit socket or makes an audit request, or installs a seccomp
filter. Any failure powers off with reboot(LINUX_REBOOT_CMD_POWER_OFF), and nothing is ever written: before step 1
stdout and stderr are the console. PID 1 never returns or exits, which would panic the kernel; if the power-off
itself fails it parks.

Every Linux value is a named module constant here, bound to coverage v2 or to a cited R13 or policy entry by
abi_coverage_test (INIT_*); each syscall site is a SITE_ARGS row there. Import is inert: the production port imports
its modules when it is built.
"""
import struct

# Linux 6.8 ABI values (coverage v2).
_O_RDWR = 0o2  # include/uapi/asm-generic/fcntl.h:22
_O_NOCTTY = 0o400  # include/uapi/asm-generic/fcntl.h:30
_O_NOFOLLOW = 0o100000  # arch/arm64/include/uapi/asm/fcntl.h:24
_O_CLOEXEC = 0o2000000  # include/uapi/asm-generic/fcntl.h:63
_MS_RDONLY = 1  # include/uapi/linux/mount.h:13
_MS_NOSUID = 2  # include/uapi/linux/mount.h:14
_MS_NODEV = 4  # include/uapi/linux/mount.h:15
_MS_NOEXEC = 8  # include/uapi/linux/mount.h:16
_TCSAFLUSH = 2  # include/uapi/asm-generic/termbits.h:147
# termios(3) cfmakeraw, in the asm-generic termbits (include/uapi/asm-generic/termbits.h and termbits-common.h).
_RAW_IFLAG_CLEARED = 0x001 | 0x002 | 0x008 | 0x020 | 0x040 | 0x080 | 0x100 | 0x400  # IGNBRK BRKINT PARMRK ISTRIP
#                                                                                     INLCR IGNCR ICRNL IXON
_RAW_OFLAG_CLEARED = 0x01  # OPOST
_RAW_CFLAG_CLEARED = 0x30 | 0x100  # CSIZE PARENB
_RAW_CFLAG_SET = 0x30  # CS8
_RAW_LFLAG_CLEARED = 0x08 | 0x40 | 0x02 | 0x01 | 0x8000  # ECHO ECHONL ICANON ISIG IEXTEN
_VMIN = 6  # include/uapi/asm-generic/termbits.h:48
_VTIME = 5  # include/uapi/asm-generic/termbits.h:47
_AF_INET = 2  # include/linux/socket.h:192
_SOCKET_TYPE = 2 | 524288  # SOCK_DGRAM | SOCK_CLOEXEC, include/linux/net.h:66, :80
_SIOCSIFFLAGS = 0x8914  # include/uapi/linux/sockios.h:61
_IFF_UP = 1  # include/uapi/linux/if.h:85, 1<<0
_LINUX_REBOOT_MAGIC1 = 0xfee1dead  # include/uapi/linux/reboot.h:9
_LINUX_REBOOT_MAGIC2 = 672274793  # include/uapi/linux/reboot.h:10
_LINUX_REBOOT_CMD_POWER_OFF = 0x4321FEDC  # include/uapi/linux/reboot.h:33

# R13 layout (LP64 AArch64): struct ifreq, include/uapi/linux/if.h:234-256: ifr_name[IFNAMSIZ], then the 24-byte
# ifr_ifru union with ifr_flags (a short) at its start.
_IFREQ = '<16sh22x'

# Kernel behaviour (R13) and init policy.
_STDIO_DESCRIPTORS = (0, 1, 2)  # the console's descriptors (init/main.c:1507-1520)
_DIRECTORY_MODE = 0o755  # contract S6 steps 5 and 6
_PROTOCOL_DEFAULT = 0
_RAW_VMIN = 1  # cfmakeraw: a read returns after one byte
_RAW_VTIME = 0  # cfmakeraw: no inter-byte timer

# The fixed boot.
_DEV_NULL = '/dev/null'
_NULL_FLAGS = _O_RDWR | _O_CLOEXEC | _O_NOFOLLOW
_HVC0 = '/dev/hvc0'
_HVC0_FLAGS = _O_RDWR | _O_NOCTTY | _O_NOFOLLOW  # no O_CLOEXEC: the bootstrap keeps the raw tty open
_PROC_MOUNT = (b'proc', b'/proc', b'proc', _MS_NOSUID | _MS_NODEV | _MS_NOEXEC, None)
_SYSFS_MOUNT = (b'sysfs', b'/sys', b'sysfs', _MS_NOSUID | _MS_NODEV | _MS_NOEXEC | _MS_RDONLY, None)
_RUN_MOUNT = (b'tmpfs', b'/run', b'tmpfs', _MS_NOSUID | _MS_NODEV, b'mode=0755,size=268435456,nr_inodes=4096')
_ACCEPTANCE = '/run/acceptance'
_CRASH = '/run/acceptance/crash'
_CRASH_MOUNT = (b'tmpfs', b'/run/acceptance/crash', b'tmpfs', _MS_NOSUID | _MS_NODEV | _MS_NOEXEC,
                b'size=1024k,mode=0700,nr_inodes=4096')
_LOOPBACK_UP = struct.pack(_IFREQ, b'lo', _IFF_UP)
_PYTHON = '/opt/acceptance/runtime/python/bin/python3'
_BOOTSTRAP_ARGV = (_PYTHON, '-I', '-B', '/opt/acceptance/guest/confinement.py', 'bootstrap')


def main(syscalls):
    """Run the ten steps through SYSCALLS, then exec the bootstrap; never returns. Any Exception from a step powers
    off at once, with no further effect."""
    try:
        _boot(syscalls)
    except Exception:
        pass
    _power_off(syscalls)


def _boot(syscalls):
    null = syscalls.open(_DEV_NULL, _NULL_FLAGS)
    for target in _STDIO_DESCRIPTORS:
        syscalls.dup2(null, target)
    if null not in _STDIO_DESCRIPTORS:
        syscalls.close(null)
    syscalls.mount(*_PROC_MOUNT)
    syscalls.mount(*_SYSFS_MOUNT)
    syscalls.mount(*_RUN_MOUNT)
    syscalls.mkdir(_ACCEPTANCE, _DIRECTORY_MODE)
    syscalls.mkdir(_CRASH, _DIRECTORY_MODE)
    syscalls.mount(*_CRASH_MOUNT)
    tty = syscalls.open(_HVC0, _HVC0_FLAGS)
    syscalls.tcsetattr(tty, _TCSAFLUSH, _raw(syscalls.tcgetattr(tty)))
    sock = syscalls.socket(_AF_INET, _SOCKET_TYPE, _PROTOCOL_DEFAULT)
    syscalls.ioctl(sock, _SIOCSIFFLAGS, _LOOPBACK_UP)
    syscalls.close(sock)
    syscalls.execv(_PYTHON, list(_BOOTSTRAP_ARGV))


def _raw(attributes):
    """termios(3) cfmakeraw on a tcgetattr list [iflag, oflag, cflag, lflag, ispeed, ospeed, cc]: no input mapping,
    break or parity marking, no output processing, 8-bit characters without parity, no echo, canonical mode, signals
    or extended input, and a read returns after one byte. The speeds and the other control characters are kept."""
    iflag, oflag, cflag, lflag, ispeed, ospeed, cc = attributes
    cc = list(cc)
    cc[_VMIN], cc[_VTIME] = _RAW_VMIN, _RAW_VTIME
    return [iflag & ~_RAW_IFLAG_CLEARED, oflag & ~_RAW_OFLAG_CLEARED, (cflag & ~_RAW_CFLAG_CLEARED) | _RAW_CFLAG_SET,
            lflag & ~_RAW_LFLAG_CLEARED, ispeed, ospeed, cc]


def _power_off(syscalls):
    """reboot(LINUX_REBOOT_CMD_POWER_OFF), which does not return (kernel/reboot.c:769-771); if it fails or anything
    interrupts it, park: PID 1 never exits (kernel/exit.c:839-841)."""
    try:
        syscalls.reboot(_LINUX_REBOOT_CMD_POWER_OFF)
    except BaseException:
        pass
    syscalls.park()


def _park_without_port():
    """Block forever when no port could be built: PID 1 must not exit."""
    import select
    while True:
        try:
            select.select([], [], [])
        except BaseException:
            pass


def _entry(make_calls):
    """The __main__ path. A BaseException that escapes main (one main does not catch) still powers off; a port that
    cannot be built parks. Nothing is printed."""
    try:
        syscalls = make_calls()
    except BaseException:
        return _park_without_port()
    try:
        main(syscalls)
    except BaseException:
        _power_off(syscalls)


class LinuxInitCalls:
    """The production port: the pinned Python's os, termios, fcntl and select, and libc's syscall(2) through ctypes for
    mount(2), socket(2) and reboot(2), which Python does not wrap (socket(2) raw, so no Python socket object exists).
    Building it opens nothing; each method raises on failure. Descriptor contract (ruling S2-R35): open honours
    O_CLOEXEC exactly, although os.open always makes the descriptor non-inheritable (PEP 446); a dup2 target is
    inheritable, dup2(fd, fd) included, which os.dup2 leaves unchanged."""

    def __init__(self):
        import ctypes, fcntl, os, select, termios
        self._ctypes, self._fcntl, self._os, self._select, self._termios = ctypes, fcntl, os, select, termios
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._libc.syscall.restype = ctypes.c_long

    def syscall(self, number, *args):
        ct = self._ctypes
        values = [ct.c_char_p(value) if type(value) is bytes else ct.c_void_p(value) if value is None
                  else ct.c_ulong(value) for value in args]
        result = self._libc.syscall(ct.c_long(number), *values)
        if result < 0:
            code = ct.get_errno()
            raise OSError(code, self._os.strerror(code))
        return result

    def open(self, path, flags):
        fd = self._os.open(path, flags)
        self._os.set_inheritable(fd, not flags & _O_CLOEXEC)
        return fd

    def dup2(self, fd, target):
        self._os.dup2(fd, target)
        self._os.set_inheritable(target, True)

    def close(self, fd):
        self._os.close(fd)

    def mount(self, source, target, fstype, flags, data):
        self.syscall(40, source, target, fstype, flags, data)

    def mkdir(self, path, mode):
        self._os.mkdir(path, mode)

    def tcgetattr(self, fd):
        return self._termios.tcgetattr(fd)

    def tcsetattr(self, fd, when, attributes):
        self._termios.tcsetattr(fd, when, attributes)

    def socket(self, family, kind, protocol):
        return self.syscall(198, family, kind, protocol)

    def ioctl(self, fd, request, argument):
        self._fcntl.ioctl(fd, request, argument)

    def execv(self, path, argv):
        self._os.execv(path, argv)

    def reboot(self, command):
        self.syscall(142, _LINUX_REBOOT_MAGIC1, _LINUX_REBOOT_MAGIC2, command, None)

    def park(self):
        while True:
            try:
                self._select.select([], [], [])
            except BaseException:
                pass


if __name__ == '__main__':
    _entry(LinuxInitCalls)
