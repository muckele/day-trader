"""The fixed measurement mode (Stage 2 Tasks 16a, 16b-1; contract S11; decision S2-D12 A; rulings S2-R3, S2-R59, S2-R60,
S2-R66, S2-R67).

bootstrap_entry.py dispatches here when INIT's mode is MEASURE, once the guest clock is set and the native ports are
selected. The mode never builds the gate composition: it holds no capability, no admission key and no path to a HANDOFF
or a verdict, and a measurement record is never gate evidence. main(transport, ports) runs the fixed items M01..M28 in order (contract
Appendix A) and sends one MEASUREMENT record per item on the bootstrap's RecordTransport:

    {version:1, id, status, value}      status: OBSERVED, FAILED or UNAVAILABLE

- A value is sanitized (contract S11, the record v1 rule): integers, booleans, null, literals of [A-Za-z0-9_.:/+-] (at
  most 256 bytes, never a /proc/<digit> path), and lists (256) or objects (64 keys [A-Za-z][A-Za-z0-9_]*, never pid,
  ppid or tid) of them, nested at most 4 deep. Each item reports integers, booleans, fixed literals and kinds derived
  from what it read, never the text itself, so no raw audit text, pid or non-literal path reaches a record.
- An item that raises, or whose value breaks the rule, is FAILED with the value {kind[, errno]} (the failure's fixed
  kind), and the next item runs. An item not measured here is UNAVAILABLE with a null value: M06-M11 and M25 until Task
  16b-2's event-owner hook, and the host's own items M24, M27 and M28, which the host replaces with its observations
  (ruling S2-R60 Q6).
- Task 16b-1 (rulings S2-R60 Q1, Q2, S2-R66, S2-R67): between M05's record and M06's, main builds topology's sealed
  measurement composition through the bootstrap's COMPOSITION port, under the seal it minted (topology.measure_seal),
  runs it once and holds what it recorded; the composition has stopped before M06 is sent (R8). M12-M15, M18, M21 and
  M22 report from that record; M20 asks the native device source (DEVICES) under the seal, after the stop. An item whose
  acquisition never ran is FAILED with the kind that ended the run (after an early probe-epoch end, the epoch's: R3).
- Task 16a's items read /proc through the bootstrap port (LinuxBootstrapCalls.read_file: O_RDONLY, O_CLOEXEC,
  O_NOFOLLOW, bounded) and take two short native steps through the measurement port (LinuxMeasureCalls). Each procfs
  text format is an R13 format, cited where it is parsed to the linux-6.8 archive lines the independent transcription
  gave (ruling S2-R62; contract S11). M03, M16 and M19 carry charset-filtered kernel tokens, never paths.

No process is forked here and no Linux value is spelled: the native steps use Python's own os and select names. The
serial records module is the bootstrap's own, handed in through the ports.
"""
from dataclasses import dataclass
import hashlib
import re

_PROTOCOL_VERSION = 1
_SAFE_INTEGER = 9007199254740991
_SMALL_FILE_LIMIT = 65536
_CONFIG_LIMIT = 1048576
_CONFIG_TEXT_LIMIT = 4194304
_GZIP_WBITS = 31
_LITERAL_LIMIT = 256
_LIST_LIMIT = 256
_OBJECT_LIMIT = 64
_DEPTH_LIMIT = 4

_ITEM_IDS = ('M01', 'M02', 'M03', 'M04', 'M05', 'M06', 'M07', 'M08', 'M09', 'M10', 'M11', 'M12', 'M13', 'M14',
             'M15', 'M16', 'M17', 'M18', 'M19', 'M20', 'M21', 'M22', 'M23', 'M24', 'M25', 'M26', 'M27', 'M28')
_STATUS = '/proc/self/status'
_MOUNTINFO = '/proc/self/mountinfo'
_PID_MAX = '/proc/sys/kernel/pid_max'
_LOGINUID = '/proc/self/loginuid'
_SESSIONID = '/proc/self/sessionid'
_ROUTES = (('ipv4', '/proc/net/route', '_routes4'), ('ipv6', '/proc/net/ipv6_route', '_routes6'))
_CONFIG_GZ = '/proc/config.gz'
_FD_DIRECTORY = '/proc/self/fd'
_FD_LINK = '/proc/self/fd/'
_FDINFO = '/proc/self/fdinfo/'
_MOUNT_POINTS = (('root', '/'), ('dev', '/dev'), ('run', '/run'), ('crash', '/run/acceptance/crash'))
_SECCOMP_FIELDS = (('seccomp', 'Seccomp'), ('seccompFilters', 'Seccomp_filters'))
_CAPABILITY_FIELDS = (('capInh', 'CapInh'), ('capPrm', 'CapPrm'), ('capEff', 'CapEff'), ('capBnd', 'CapBnd'),
                      ('capAmb', 'CapAmb'))
_UNREPRESENTABLE = 'UNREPRESENTABLE'
_FORBIDDEN_KEYS = frozenset(('pid', 'ppid', 'tid'))
_LITERAL = re.compile('[A-Za-z0-9_.:/+-]*')
_PROC_PID = re.compile('/proc/[0-9]')
_KEY = re.compile('[A-Za-z][A-Za-z0-9_]{0,63}')
# A FAILED item's kind: a measurement code or the exception's class name (confinement.FAILURE_NAME's rule; fix round 1,
# review m9 gave the two rules distinct names).
_FAILURE_NAME = re.compile('[A-Za-z_][A-Za-z0-9_]{0,63}')
_TOKEN = re.compile('[A-Za-z0-9_.:+-]{1,256}')
_DECIMAL = re.compile('0|[1-9][0-9]{0,19}')
_CAPABILITY_HEX = re.compile('[0-9a-f]{16,}')
_DEVICE = re.compile('(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9})')
_FIELD_NAME = re.compile('([a-z_]+):')
_COMPOSED_FROM = 'M06'


class MeasureError(Exception):
    """A finite measurement code; it never carries what was read."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class MeasurePorts:
    """What the bootstrap hands the measurement (contract S11): FRAMES, its own serial records module (the transport's);
    its own port CALLS (read_file); the measurement port PROBE (LinuxMeasureCalls natively); TOPOLOGY, topology's own
    module instance (its confinement module and its /proc parsers); the guest wall clock before INIT set it (scan X16);
    the build epoch; and (Task 16b-1) COMPOSITION, the bootstrap's builder of topology's measurement composition from a
    MeasureSeal, and DEVICES, its native device source. Without COMPOSITION or DEVICES those items are FAILED.

    The guard here is a type check only: it refuses a bytes-like value in place of a port and a clock value that is not
    a plain integer. It does not prove that no port object carries a key. That the mode holds no capability or admission
    key rests on the bootstrap dropping INIT's capability before anything else, on the measurement composition holding
    none (it mints its own measurement-only PROXY key), and on this module naming no key derivation, gate composition or
    admission call (abi_coverage_test MEASURE_FORBIDDEN_CALLS)."""
    frames: object
    calls: object
    probe: object
    topology: object
    preset_wall_ms: int
    build_epoch_ms: int
    composition: object = None
    devices: object = None

    def __post_init__(self):
        if (any(isinstance(value, (bytes, bytearray, memoryview))
                for value in (self.frames, self.calls, self.probe, self.topology, self.composition, self.devices))
                or any(type(value) is not int or not -_SAFE_INTEGER <= value <= _SAFE_INTEGER
                       for value in (self.preset_wall_ms, self.build_epoch_ms))):
            raise MeasureError('MEASURE_DENIED')


class LinuxMeasureCalls:
    """The measurement port natively: two short steps over Python's os and select (no Linux value is spelled, nothing is
    forked). Each closes every descriptor it opened before it returns. CALLS is the bootstrap port, for its bounded
    read_file; OS_MODULE and SELECT_MODULE replace os and select (tests)."""
    def __init__(self, calls, os_module=None, select_module=None):
        if os_module is None:
            import os as os_module
        if select_module is None:
            import select as select_module
        self._calls, self._os, self._select = calls, os_module, select_module

    def epoll_fdinfo(self):
        """M16: an epoll instance watching one pipe's read end: (its descriptor, the watched descriptor, its own
        /proc/self/fdinfo text, its /proc/self/fd link)."""
        os_api, select_api = self._os, self._select
        read_end, write_end = os_api.pipe()
        try:
            poller = select_api.epoll()
            try:
                poller.register(read_end, select_api.EPOLLIN)
                descriptor = poller.fileno()
                info = self._calls.read_file(_FDINFO + str(descriptor), _SMALL_FILE_LIMIT)
                link = os_api.readlink(_FD_LINK + str(descriptor))
                return descriptor, read_end, info, link
            finally:
                poller.close()
        finally:
            os_api.close(read_end)
            os_api.close(write_end)

    def listdir_dup(self):
        """M17: the proxy's listing steps (proxy.py _RuntimeDescriptors._listing, P43) in this process: /proc/self/fd
        opened as a directory, one number reserved by a dup that is closed at once, then os.listdir(fd). Returns (the
        directory's number, the reserved number, the names listed, whether the reserved number is open afterwards)."""
        os_api = self._os
        directory = os_api.open(_FD_DIRECTORY, os_api.O_RDONLY | os_api.O_DIRECTORY | os_api.O_CLOEXEC)
        try:
            reserved = os_api.dup(directory)
            os_api.close(reserved)
            listed = list(os_api.listdir(directory))
        finally:
            os_api.close(directory)
        try:
            os_api.fstat(reserved)
        except OSError:
            return directory, reserved, listed, False
        return directory, reserved, listed, True


# --- the record v1 value rule (contract S11) -------------------------------------------------------------------------
def sanitized(value, depth=0):
    """True when VALUE satisfies the measurement record v1 value rule (contract S11; the host's MeasurementItem twin)."""
    if value is None or type(value) is bool:
        return True
    if type(value) is int:
        return -_SAFE_INTEGER <= value <= _SAFE_INTEGER
    if type(value) is str:
        return (len(value) <= _LITERAL_LIMIT and _LITERAL.fullmatch(value) is not None
                and _PROC_PID.search(value) is None)
    if type(value) is list:
        return depth < _DEPTH_LIMIT and len(value) <= _LIST_LIMIT and all(sanitized(item, depth + 1) for item in value)
    if type(value) is dict:
        return (depth < _DEPTH_LIMIT and len(value) <= _OBJECT_LIMIT
                and all(type(key) is str and _KEY.fullmatch(key) is not None and key not in _FORBIDDEN_KEYS
                        and sanitized(item, depth + 1) for key, item in value.items()))
    return False


def _token(text):
    """Kernel-derived TEXT (a mount option, a filesystem type, a route row) as a literal without '/', so never a path, or
    UNREPRESENTABLE when it is not one."""
    return text if _TOKEN.fullmatch(text) is not None else _UNREPRESENTABLE


def _decimal(text):
    if _DECIMAL.fullmatch(text) is None or int(text) > _SAFE_INTEGER:
        raise MeasureError('DECIMAL_DENIED')
    return int(text)


def _number_file(data, newline):
    """One unsigned decimal, exactly as its producer prints it: with no newline, the "%u" of /proc/self/loginuid and
    sessionid (linux-6.8 fs/proc/base.c:1259, :1325, scnprintf with no newline); with one trailing newline, the "%s%lu"
    then '\\n' of /proc/sys/kernel/pid_max (kernel/sysctl.c:405 proc_put_long, :532-533 proc_put_char; a negative
    value's '-' is refused here)."""
    text = data.decode('ascii')
    if text.endswith('\n') is not newline:
        raise MeasureError('DECIMAL_DENIED')
    return _decimal(text[:-1] if newline else text)


def _status_fields(data, names):
    """Each of NAMES from /proc/self/status, exactly once: "Key:\\tvalue" lines (linux-6.8 fs/proc/array.c: the Cap*
    lines render_cap_t :303-309 via task_cap :326-330; Seccomp and Seccomp_filters seq_put_decimal_ull :337, :339-340)."""
    found = {}
    for line in data.decode('ascii').splitlines():
        key, separator, value = line.partition(':')
        if separator and key in names:
            if key in found:
                raise MeasureError('STATUS_DENIED')
            found[key] = value.strip()
    if set(found) != set(names):
        raise MeasureError('STATUS_DENIED')
    return found


def _mount_rows(data):
    """/proc/self/mountinfo in mount order (linux-6.8 fs/proc_namespace.c:135-191 show_mountinfo; :143-155 the first
    fields, :158-169 the optional fields, :172 the separator " - ", :173-187 type, source and superblock options). The
    whitespace-split fields before the separator are mount id 0, parent id 1, major:minor 2, root 3, mount point 4,
    per-mount options 5 (one token: " ro|rw" with each option comma-joined, :155-156) and the optional fields from 6;
    after it, the type, the source and the superblock options (one token: " ro|rw", then comma-joined options, :182-187).
    The root comes from the filesystem's show_path (:145; its escaping is not transcribed) and the mount point from
    seq_path_root, which escapes " \\t\\n\\\\" (:151); with no raw space in either, the first " - " is the separator."""
    rows = []
    for line in data.decode('ascii').splitlines():
        left, separator, right = line.partition(' - ')
        fields, tail = left.split(), right.split()
        device = _DEVICE.fullmatch(fields[2]) if len(fields) >= 6 else None
        if not separator or device is None or len(tail) != 3:
            raise MeasureError('MOUNTINFO_DENIED')
        rows.append({'id': _decimal(fields[0]), 'parent': _decimal(fields[1]), 'major': int(device.group(1)),
                     'minor': int(device.group(2)), 'root': fields[3], 'point': fields[4],
                     'options': fields[5].split(','), 'optional': fields[6:], 'fstype': tail[0],
                     'super': tail[2].split(',')})
    return rows


def _option(text):
    """One superblock option as a kernel token: KEY=VALUE is written KEY:VALUE (the record has no '='), except that an
    option whose key is pid, ppid or tid is refused (UNREPRESENTABLE), so no pid ever leaves in an option."""
    key, separator, _ = text.partition('=')
    return _UNREPRESENTABLE if separator and key in _FORBIDDEN_KEYS else _token(text.replace('=', ':'))


def _mount_value(row, stacked):
    """One mount row as charset-filtered kernel tokens and integers: never its paths (only whether its root is '/')."""
    return {'mountId': row['id'], 'parentId': row['parent'], 'major': row['major'], 'minor': row['minor'],
            'rootIsSlash': row['root'] == '/', 'fstype': _token(row['fstype']),
            'mountOptions': [_token(option) for option in row['options']],
            'propagation': [_token(field) for field in row['optional']],
            'superOptions': [_option(option) for option in row['super']], 'stacked': stacked}


def _failure(error):
    """A FAILED item's value: its fixed kind (a measurement code or the exception class), and errno for an OSError."""
    kind = error.code if type(error) is MeasureError else type(error).__name__
    value = {'kind': kind if type(kind) is str and _FAILURE_NAME.fullmatch(kind) is not None else 'Exception'}
    if isinstance(error, OSError) and type(error.errno) is int and 0 <= error.errno <= _SAFE_INTEGER:
        value['errno'] = error.errno
    return value


# --- the items Task 16a measures ------------------------------------------------------------------------------------
def _m01(ports, seal):
    """M01 (Review Focus 2): the guest wall clock read before INIT's hostWallMs set it, against the build epoch."""
    wall, epoch = ports.preset_wall_ms, ports.build_epoch_ms
    return {'presetWallMs': wall, 'buildEpochMs': epoch, 'deltaMs': wall - epoch, 'belowBuildEpoch': wall < epoch}


def _m02(ports, seal):
    """M02: the bootstrap's own Seccomp mode and Seccomp_filters count (plain decimal, linux-6.8 fs/proc/array.c:337,
    :339-340)."""
    fields = _status_fields(ports.calls.read_file(_STATUS, _SMALL_FILE_LIMIT), [name for _, name in _SECCOMP_FIELDS])
    return {key: _decimal(fields[name]) for key, name in _SECCOMP_FIELDS}


def _m03(ports, seal):
    """M03: mountinfo for '/', its parent, /dev, /run and the crash tmpfs: each mount point's top (last) row with the
    count of rows stacked at its mount point, or null; the root's parent row (with the count stacked at the parent's
    own mount point) when this namespace lists it, else null."""
    rows = _mount_rows(ports.calls.read_file(_MOUNTINFO, _SMALL_FILE_LIMIT))
    value = {'rows': len(rows)}
    for key, point in _MOUNT_POINTS:
        at = [row for row in rows if row['point'] == point]
        value[key] = _mount_value(at[-1], len(at)) if at else None
    root = [row for row in rows if row['point'] == '/']
    parents = [row for row in rows if root and row['id'] == root[-1]['parent']]
    value['rootParent'] = (_mount_value(parents[-1], len([row for row in rows if row['point'] == parents[-1]['point']]))
                           if parents else None)
    return value


def _m04(ports, seal):
    """M04: /proc/sys/kernel/pid_max, one decimal and a newline."""
    return {'pidMax': _number_file(ports.calls.read_file(_PID_MAX, _SMALL_FILE_LIMIT), True)}


def _m05(ports, seal):
    """M05: the bootstrap's loginuid and sessionid, each reported as read (one "%u", no newline). The value an unset
    loginuid prints is not part of this item's format and is not assumed here."""
    return {'loginuid': _number_file(ports.calls.read_file(_LOGINUID, _SMALL_FILE_LIMIT), False),
            'sessionid': _number_file(ports.calls.read_file(_SESSIONID, _SMALL_FILE_LIMIT), False)}


def _m16(ports, seal):
    """M16: the epoll fdinfo tfd: format the PROXY bracket relies on (linux-6.8 fs/eventpoll.c:913-918 "tfd: %8d events:
    %8x data: %16llx  pos:%lli ino:%lx sdev:%x\\n", one line per watched descriptor): the tfd: line count, the first
    line's field names, whether confinement's own fdinfo parser accepts the text and finds exactly the watched
    descriptor, and whether the link is topology's epoll link."""
    descriptor, target, info, link = ports.probe.epoll_fdinfo()
    lines = [line for line in info.decode('ascii').splitlines() if line.startswith('tfd:')]
    try:
        targets = ports.topology._CONFINEMENT.fdinfo_facts(info)[1]
        parsed = True
    except Exception:
        targets, parsed = (), False
    return {'tfdLines': len(lines), 'fields': [_token(name) for name in _FIELD_NAME.findall(lines[0])] if lines else [],
            'parsed': parsed, 'targetsMatch': parsed and targets == (target,),
            'linkIsEventpoll': link == ports.topology._EPOLL_LINK}


def _m17(ports, seal):
    """M17: CPython's os.listdir(fd) private dup (proxy.py _listing, P43): the directory listed once, the reserved
    number listed once (the dup took it), and the reserved number closed afterwards."""
    directory, reserved, listed, reserved_open = ports.probe.listdir_dup()
    directory_listed, reserved_listed = listed.count(str(directory)), listed.count(str(reserved))
    return {'listed': len(listed), 'directoryListed': directory_listed, 'reservedListed': reserved_listed,
            'reservedClosed': not reserved_open,
            'predicted': directory_listed == 1 and reserved_listed == 1 and not reserved_open}


def _m19(ports, seal):
    """M19: the route rows topology's own /proc parsers return (the rows admission sees): every IPv4 row, and each IPv6
    row that is not a kernel-default shape; parsed false when the parser refuses the text."""
    value = {}
    for key, path, parser in _ROUTES:
        raw = ports.calls.read_file(path, _SMALL_FILE_LIMIT)
        try:
            rows, parsed = [_token(row)
                            for row in getattr(ports.topology, parser)(raw)], True
        except ports.topology.TopologyError:
            rows, parsed = [], False
        value[key] = {'parsed': parsed, 'rows': rows}
    return value


def _m23(ports, seal):
    """M23: the bootstrap's capability sets. Each is seq_put_hex_ll(m, NULL, val, 16) (linux-6.8 fs/proc/array.c:307):
    at least 16 lowercase hex digits, zero-padded, no 0x prefix (fs/seq_file.c:749-781). This parser takes 16 or more
    such digits and refuses a value above 2**53 - 1 (the record's integer bound)."""
    fields = _status_fields(ports.calls.read_file(_STATUS, _SMALL_FILE_LIMIT),
                            [name for _, name in _CAPABILITY_FIELDS])
    value = {}
    for key, name in _CAPABILITY_FIELDS:
        if _CAPABILITY_HEX.fullmatch(fields[name]) is None or int(fields[name], 16) > _SAFE_INTEGER:
            raise MeasureError('CAPABILITY_DENIED')
        value[key] = int(fields[name], 16)
    return value


def _m26(ports, seal):
    """M26 (ruling S2-R60 Q7): /proc/config.gz's SHA-256 and byte count, and the same of the config text it holds; Task
    23 compares them with Task 18's pinned config. The gzip member must end the file and inflate within its bound."""
    import zlib
    data = ports.calls.read_file(_CONFIG_GZ, _CONFIG_LIMIT)
    inflater = zlib.decompressobj(_GZIP_WBITS)
    text = inflater.decompress(data, _CONFIG_TEXT_LIMIT)
    if not inflater.eof or inflater.unconsumed_tail or inflater.unused_data:
        raise MeasureError('CONFIG_DENIED')
    return {'gzipBytes': len(data), 'gzipSHA256': hashlib.sha256(data).hexdigest(),
            'configBytes': len(text), 'configSHA256': hashlib.sha256(text).hexdigest()}


def _m20(ports, seal):
    """M20 (T10-14; S2-R24; Task 6 `ro`): the guest device set as the native device source reads it under the seal,
    after the composition stopped: the network device names, each virtio device with its driver and its transport's
    driver ('bus:driver'), the virtio_blk disk count and its 'ro' value, and the HOST_DEVICES labels the source's own
    check gives (null when the set is not the pinned one). Names are kernel tokens, never paths."""
    if ports.devices is None:
        raise MeasureError('DEVICES_UNAVAILABLE')
    observed = ports.devices.measure(seal)
    def driver(link):
        return None if link is None else _token(':'.join(link))
    return {'netdevs': [_token(name) for name in observed['netdevs']],
            'devices': [{'device': _token(row['device']), 'driver': driver(row['driver']),
                         'transport': driver(row['transport'])} for row in observed['devices']],
            'disks': observed['disks'], 'ro': observed['ro'],
            'labels': None if observed['labels'] is None else [_token(label) for label in observed['labels']]}


# --- the composition's items (Task 16b-1; S2-R67 R3, R7, R8) ------------------------------------------------------
def _compose(ports, seal):
    """The sealed measurement composition, built through the bootstrap's port and run once: (its record, None), or
    (None, the failure's kind, confinement.failure_kind through topology's confinement: the one code rule, fix round 1,
    review m9) when it could not be built or run. Never raises."""
    if ports.composition is None:
        return None, 'COMPOSITION_UNAVAILABLE'
    try:
        return ports.composition(seal).run(), None
    except Exception as error:
        try:
            return None, ports.topology._CONFINEMENT.failure_kind(error)
        except Exception:
            return None, 'COMPOSITION_UNAVAILABLE'


def _composed(composed, step):
    """The composition's record when its STEP acquisition was taken (any STEP for None); else MeasureError with the kind
    that ended the run first (S2-R67 R3: after an early probe-epoch end, the epoch's)."""
    record, kind = composed
    if record is None:
        raise MeasureError(kind)
    if step is not None and step not in [row[0] for row in record['acquisitions']]:
        raise MeasureError(record['ended'] or 'COMPOSITION_UNAVAILABLE')
    return record


def _optional_token(text):
    return None if text is None else _token(text)


def _m12(composed):
    """M12 (C10-03; S2-D11): each role's descriptors above FD4 at WAITING, as the role hook recorded them without
    enforcing the Node profile: [fd, link class, flags, errno] rows (errno: readlink's, for an UNREADABLE link; else
    null), compared across boots. Task 23b (S2-R111 m1), measure only: unboundVerdicts, each role's verdicts of the
    gate's own unbound WAITING check (exactly FD0..4 plus its S10 Node profile) at each of its unbound inspections, in
    order: the start, the recheck and its runtime bind's (CONTROLLER's after BOOTSTRAP_INIT), the composition record's
    unboundVerdicts. Booleans only (anything but True is false); a verdict never latches."""
    record = _composed(composed, 'roles')
    waiting = record['waiting'] or {}
    return {'roles': {role: [[row[0], _token(row[1]), row[2], row[3]] for row in rows]
                      for role, rows in waiting.items()},
            'unboundVerdicts': {role: [verdict is True for verdict in verdicts]
                                for role, verdicts in (record['unboundVerdicts'] or {}).items()}}


def _spawn_row(row):
    """One spawn of M13: its role, ready-frame and WAITING times from the fork, outcome (WAITING or the failure's kind),
    the child's own exit code when it ended by itself (negative for a signal), and (Task 22, S2-R95) the failure frame
    it sent before exec ({kind, errno, step, site}; Task 22b's site) or the parent's refusal of a malformed one
    (frameRefusal), and (Task 22c, S2-R97) how a failed start's read was refused (readRefusal: EOF, TIMEOUT, WRONG_BYTES
    or NONE) and when (failMs, fork to failure)."""
    failure = row['failure']
    return {'role': _token(row['role']), 'readyMs': row['readyMs'], 'waitingMs': row['waitingMs'],
            'outcome': _optional_token(row['outcome']), 'exitCode': row['exitCode'],
            'failure': None if failure is None else _frame_failure(failure),
            'frameRefusal': _optional_token(row['frameRefusal']),
            'readRefusal': _optional_token(row['readRefusal']), 'failMs': row['failMs']}


def _frame_failure(failure):
    """A failure frame's {kind, errno, step, site}: Task 22b (S2-R96) flattens its site into it, so the record stays
    within its depth: `site` is the site's check (null without one), and the site's own counts, fixed classes and
    booleans sit beside it under their own names (none of which is kind, errno, step or site)."""
    site = failure['site']
    value = {'kind': _token(failure['kind']), 'errno': failure['errno'], 'step': _token(failure['step']),
             'site': None if site is None else _token(site['check'])}
    if site is not None:
        value.update((key, _token(item) if type(item) is str else item) for key, item in site.items() if key != 'check')
    return value


# Task 23 (ruling S2-R107 D12 B; classification v2 anomaly A1), Task 23b (S2-R111 m6): the two cleanup outcomes M13
# reports, each a stop receipt's status (STOPPED, TIMEOUT) or else the failure's fixed kind, in the full closed
# failure-kind vocabulary: confinement.failure_kind's, a code by the one code rule or else the exception's class name,
# both within _FAILURE_NAME's rule (the rule of every FAILED item's kind). A stop that fails in an unforeseen way keeps
# its kind. Anything outside that vocabulary is _STOP_UNCLASSIFIED.
_STOP_UNCLASSIFIED = 'STOP_UNCLASSIFIED'


def _stop_outcome(value):
    """One cleanup outcome as M13 exports it: None when that stop was not reached; else the status or failure kind
    itself when it is in the failure-kind vocabulary (_FAILURE_NAME: a code or a class name, at most 64 characters);
    else _STOP_UNCLASSIFIED (never a path, a number, other text or anything but a string)."""
    if value is None:
        return None
    return value if type(value) is str and _FAILURE_NAME.fullmatch(value) is not None else _STOP_UNCLASSIFIED


def _m13(composed):
    """M13 (C10-45; Task 12b C1): each role spawn (spawns) and, Task 22 (S2-R95), each probe family's spawn
    (probeSpawns), in order (_spawn_row). Task 23 (S2-R107 D12 B), measure only: the composition's event-owner stop
    (eventStop, its stop receipt's status) and the roles' stop (rolesStop, their stop status), each _stop_outcome."""
    record = _composed(composed, 'roles')
    return {'spawns': [_spawn_row(row) for row in record['spawns'] if row['phase'] == 'ROLES'],
            'probeSpawns': [_spawn_row(row) for row in record['spawns'] if row['phase'] == 'PROBE'],
            'eventStop': _stop_outcome(record['eventStop']), 'rolesStop': _stop_outcome(record['stop'])}


def _epoch_of(composed):
    record = _composed(composed, 'probe')
    if record['epoch'] is None:
        raise MeasureError(record['ended'] or 'PROBE_EPOCH_DENIED')
    return record['epoch']


def _m14(composed):
    """M14 (C10-08, C10-49..53; S2-D17; X36; Task 9 M4): the 94 operations in order, each its status (OBSERVED, FAILED
    or NOT_RUN after an early end), fixed kind, denial and basis, errno, the sample or fork path's exit, the TSYNC case's
    branch and step, the receiver delta and whether the gate's row checks accept it; and the early end's kind."""
    epoch = _epoch_of(composed)
    rows = [{key: (_optional_token(value) if type(value) is str else value) for key, value in row.items()}
            for row in epoch.rows]
    return {'ended': _optional_token(epoch.ended), 'rows': rows}


def _m15(composed):
    """M15 (Review Focus 3; Task 3 m6; S2-R67 R7): the measurement composition's own acquisition durations ([name,
    status, ms, kind]), the epoch's and each operation's duration, and each spawn's re-hash of the seven programs. These
    are measurement-composition times, never a gate begin() receipt."""
    record = _composed(composed, None)
    epoch = record['epoch']
    return {'acquisitions': [[row[0], row[1], row[2], _optional_token(row[3])] for row in record['acquisitions']],
            'epochMs': None if epoch is None else epoch.epoch_ms,
            'operationMs': [] if epoch is None else [row['ms'] for row in epoch.rows],
            'rehashMs': [row['rehashMs'] for row in record['spawns']]}


def _m18(composed):
    """M18 (C10-59; S2-R60 Q2): the PROXY child's READY latency (or the READY failure's kind), its authenticated stop and
    TERMINAL latency, and its own exit code when it ended by itself and was reaped. Measured under the measurement-only
    key: never evidence of the gate's key path. Task 22e (S2-R101): stopPath (the stop branch that decided), terminalCode
    and cleanupStatus (the accepted TERMINAL's), fixed literals from the authority's sealed accessor, or null."""
    record = _composed(composed, 'proxy')
    proxy = record['proxy']
    codes = [row['exitCode'] for row in record['spawns'] if row['phase'] == 'ROLES' and row['role'] == 'PROXY']
    return {'ready': proxy['ready'], 'readyMs': proxy['readyMs'], 'readyKind': _optional_token(proxy['readyKind']),
            'stop': _optional_token(proxy['stop']), 'terminalMs': proxy['terminalMs'],
            'exitCode': codes[-1] if codes else None, 'stopPath': _optional_token(proxy['stopPath']),
            'terminalCode': _optional_token(proxy['terminalCode']),
            'cleanupStatus': _optional_token(proxy['cleanupStatus'])}


# --- the event owner's items (Task 16b-2; S2-R67 R5, R6) ------------------------------------------------------------
def _events_of(composed):
    """The measuring event owner's record, when the event acquisition was taken (installed, or failed with the owner it
    carried); else MeasureError with the kind that ended the run first."""
    record = _composed(composed, 'event')
    if record['events'] is None:
        raise MeasureError(record['ended'] or 'EVENTS_UNAVAILABLE')
    return record['events']


def _path(text):
    """A literal absolute path (the kill records' exe), or None: never a /proc/<pid> path."""
    return (text if type(text) is str and text.startswith('/') and len(text) <= _LITERAL_LIMIT
            and _LITERAL.fullmatch(text) is not None and _PROC_PID.search(text) is None else None)


def _status(status):
    """One M06 status: the struct audit_status words by name (the pid word as a boolean), or a failed or refused
    exchange's {kind, errno}: its fixed kind, and the errno that caused it, else null (Task 17 checkpoint review m1)."""
    if status is None:
        return None
    if 'kind' in status:
        errno = status.get('errno')
        return {'kind': _token(status['kind']),
                'errno': errno if type(errno) is int and 0 <= errno <= _SAFE_INTEGER else None}
    return dict(status)


def _latched_at(value):
    """latchedAt (Task 22f, S2-R102), beside each `latched`: where the event owner first latched, {method, kind,
    order}: the latching method as a fixed token, and the kind and stream order of the audit record it was handling
    (integers, or null outside record handling); null when the owner never latched through its terminal path."""
    if value is None:
        return None
    return {'method': _token(value['method']),
            'kind': value['kind'] if type(value['kind']) is int else None,
            'order': value['order'] if type(value['order']) is int else None}


def _m06(composed):
    """M06 (C10-22, C10-23): the AUDIT_GET reply before the event owner's AUDIT_SET registers it (the status as found:
    any earlier receiver or configuration), that measure-only exchange's own ms (beforeSetMs; M08 excludes it), the
    status at install (the owner's first health check), and the owner's latched code and (Task 22f) latchedAt."""
    events = _events_of(composed)
    return {'beforeSet': _status(events['statusBefore']), 'beforeSetMs': events['statusBeforeMs'],
            'atInstall': _status(events['statusInstall']), 'latched': _optional_token(events['latched']),
            'latchedAt': _latched_at(events['latchedAt'])}


def _m07(composed):
    """M07 (X1; C10-18, C10-24): the held records in arrival order: kind, stream position, whether the install drain
    had closed, field names, the fixed-literal values of uid gid auid ses sig arch syscall compat code res, the comm
    digit count, exe as a literal path (or its kind: PATH, NULL, HEX, OTHER; null with no exe), a record the
    measurement could not read (`parse`: SUBJ_UNTRANSCRIBED, DUPLICATE_FIELD; then field names only), whether the
    gate's handling admitted it (else its code), and on an AUDIT_SECCOMP row whose pair the gate's pair check dropped,
    that check's code (pairDropped); and for each adjacent AUDIT_SECCOMP/AUDIT_ANOM_ABEND pair whether it shares a pid
    (null when either has none), never the pids."""
    events = _events_of(composed)
    rows = [{'kind': row['kind'], 'order': row['order'], 'installed': row['installed'],
             'fields': [_token(name) for name in row['fields']],
             'values': {name: _token(value) for name, value in row['values'].items()},
             'commDigits': row['commDigits'], 'exe': _path(row['exe']), 'exeKind': _optional_token(row['exeKind']),
             'parse': _optional_token(row['parse']), 'pairDropped': _optional_token(row['pairDropped']),
             'admitted': row['admitted'], 'refusal': _optional_token(row['refusal'])} for row in events['held']]
    return {'records': rows, 'pairSamePid': [None if value is None else value is True
                                             for value in events['pairSamePid']],
            'latched': _optional_token(events['latched']), 'latchedAt': _latched_at(events['latchedAt'])}


def _m08(composed):
    """M08 (C10-26): install's steps and the install drain's close, each in ms from _install's start (the P87 bound
    counts from there), on the event clock, less M06's measure-only AUDIT_GET (timed on its own: beforeSetMs)."""
    events = _events_of(composed)
    return {'installMs': events['installMs'], 'drainCloseMs': events['drainCloseMs'],
            'latched': _optional_token(events['latched']), 'latchedAt': _latched_at(events['latchedAt'])}


def _m09(composed):
    """M09 (C10-28): each install group from the record that claimed its install request (Task 22f) to its close:
    which request (0 AUDIT_SET, 1 AUDIT_ADD_RULE), whether it closed, its CONFIG_CHANGE count, its SYSCALL's fixed
    prefix (a0-a3 as %lx text, items, per, success, exit; `parse` when it did not parse), its PROCTITLE's length, and
    (Task 22f, S2-R102) its records' counts by kind (`kinds` ascending, `counts` beside them) and, for its first
    AUDIT_EXECVE, the argc, the field names and whether a0-a2 matched the owner's own argv (never the text)."""
    groups = _events_of(composed)['installGroups']
    return {'groups': [dict({name: _optional_token(row[name]) for name in ('a0', 'a1', 'a2', 'a3', 'per', 'success',
                                                                           'parse')},
                            install=row['install'], configs=row['configs'], items=row['items'], exit=row['exit'],
                            proctitleBytes=row['proctitleBytes'], proctitleHex=row['proctitleHex'],
                            closed=row['closed'] is True, kinds=list(row['kinds']), counts=list(row['counts']),
                            execveArgc=row['execveArgc'],
                            execveFields=(None if row['execveFields'] is None
                                          else [_token(name) for name in row['execveFields']]),
                            argvMatch=None if row['argvMatch'] is None else row['argvMatch'] is True)
                       for row in groups]}


def _m10(composed):
    """M10 (C10-34, F3): each owner marker's round trip, where it ran (INSTALL, BARRIER and its index, FINAL), and
    each R5 barrier's own duration and outcome."""
    record = _composed(composed, 'event')
    events = _events_of(composed)
    return {'markers': [dict(row, during=_token(row['during'])) for row in events['markers']],
            'barriers': [[_token(row[0]), row[1], _optional_token(row[2])] for row in record['barriers']]}


def _m11(composed):
    """M11 (C10-33; Task 4 M5): each health check's caller and interval since the previous one, the largest interval,
    the hold's length, and the owner lock's holds per method: [holds, the longest, their sum] in ms."""
    record = _composed(composed, 'event')
    events = _events_of(composed)
    intervals = [row[1] for row in events['health'] if row[1] is not None]
    return {'health': [[_token(row[0]), row[1]] for row in events['health']],
            'maxIntervalMs': max(intervals, default=None), 'holdMs': record['holdMs'],
            'lockHolds': [[_token(row[0])] + row[1:] for row in events['lockHolds']]}


def _m25(composed):
    """M25 (C10-29; R-KILL-IN-SYSCALL-UNPARSEABLE): each SYSCALL record whose fixed prefix has neither success= nor
    exit= (logged on the task-exit path) the owner saw: its syscall number, per= and items, and whether the gate's
    handling of the rest of it admitted it (else its code: an unknown pid, the syscall list, arch, a bound)."""
    return {'records': [{'syscall': row['syscall'], 'per': _optional_token(row['per']), 'items': row['items'],
                         'admitted': row['admitted'], 'refusal': _optional_token(row['refusal'])}
                        for row in _events_of(composed)['killedInSyscall']]}


def _m21(composed):
    """M21 (C10-04): the forks the bootstrap made while its own threads were alive: each spawn's live thread count at
    its fork, how many forks had another thread alive, and the most."""
    threads = [row['threads'] for row in _composed(composed, None)['spawns'] if row['threads'] is not None]
    return {'forks': len(threads), 'threaded': len([count for count in threads if count > 1]),
            'maxThreads': max(threads, default=None), 'threads': threads}


def _m22(composed):
    """M22 (C10-46): each clean routine family stop on both clocks, [family monotonic ms, budget clock ms], and the
    largest difference between them."""
    clocks = [list(pair) for pair in _epoch_of(composed).clocks]
    return {'steps': len(clocks), 'clocks': clocks,
            'maxDeltaMs': max((abs(family - budget) for family, budget in clocks), default=None)}


# Task 16a's items, and M20 (Task 16b-1); every other id is UNAVAILABLE here (Task 16b-2's and the host's M24, M27, M28).
_ITEMS = {'M01': _m01, 'M02': _m02, 'M03': _m03, 'M04': _m04, 'M05': _m05, 'M16': _m16, 'M17': _m17, 'M19': _m19,
          'M20': _m20, 'M23': _m23, 'M26': _m26}
# Task 16b-1's and 16b-2's items from the measurement composition's record.
_COMPOSED_ITEMS = {'M06': _m06, 'M07': _m07, 'M08': _m08, 'M09': _m09, 'M10': _m10, 'M11': _m11, 'M12': _m12,
                   'M13': _m13, 'M14': _m14, 'M15': _m15, 'M18': _m18, 'M21': _m21, 'M22': _m22, 'M25': _m25}


def _observe(item, ports, seal):
    """(status, value) of one item: FAILED with its failure's kind when it raises or its value breaks the rule."""
    try:
        value = item(ports, seal)
    except Exception as error:
        return 'FAILED', _failure(error)
    if not sanitized(value):
        return 'FAILED', _failure(MeasureError('VALUE_DENIED'))
    return 'OBSERVED', value


def main(transport, ports):
    """The measurement run: M01..M28 in order, one MEASUREMENT record each; returns 0 once all 28 are sent. A transport
    failure ends it (its code becomes the bootstrap's TERMINAL code). The seal is topology's (measure_seal), minted here
    once per run; the measurement composition runs, and has stopped, between M05's record and M06's (S2-R67 R8)."""
    frames = ports.frames if type(ports) is MeasurePorts else None
    if frames is None or type(transport) is not frames.RecordTransport:
        raise MeasureError('MEASURE_DENIED')
    seal = ports.topology.measure_seal()
    composed = None
    for item_id in _ITEM_IDS:
        if item_id == _COMPOSED_FROM:
            composed = _compose(ports, seal)
        item = _ITEMS.get(item_id)
        if item_id in _COMPOSED_ITEMS:
            status, value = _observe(lambda ports, seal, item=_COMPOSED_ITEMS[item_id]: item(composed), ports, seal)
        else:
            status, value = ('UNAVAILABLE', None) if item is None else _observe(item, ports, seal)
        body = frames.canonical({'id': item_id, 'status': status, 'value': value, 'version': _PROTOCOL_VERSION})
        if len(body) > frames.RECORD_LIMIT:
            body = frames.canonical({'id': item_id, 'status': 'FAILED', 'value': {'kind': 'RECORD_LIMIT'},
                                     'version': _PROTOCOL_VERSION})
        transport.send(frames.MEASUREMENT, body)
    return 0
