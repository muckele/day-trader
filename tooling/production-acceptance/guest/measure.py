"""The fixed measurement mode (Stage 2 Task 16a; contract S11; decision S2-D12 A; rulings S2-R3, S2-R59, S2-R60).

bootstrap_entry.py dispatches here when INIT's mode is MEASURE, once the guest clock is set and the native ports are
selected. The mode never composes: it holds no capability, no admission key and no path to a HANDOFF or a verdict, and
a measurement record is never gate evidence. main(transport, ports) runs the fixed items M01..M28 in order (contract
Appendix A) and sends one MEASUREMENT record per item on the bootstrap's RecordTransport:

    {version:1, id, status, value}      status: OBSERVED, FAILED or UNAVAILABLE

- A value is sanitized (contract S11, the record v1 rule): integers, booleans, null, literals of [A-Za-z0-9_.:/+-] (at
  most 256 bytes, never a /proc/<digit> path), and lists (256) or objects (64 keys [A-Za-z][A-Za-z0-9_]*, never pid,
  ppid or tid) of them, nested at most 4 deep. Each item reports integers, booleans, fixed literals and kinds derived
  from what it read, never the text itself, so no raw audit text, pid or non-literal path reaches a record.
- An item that raises, or whose value breaks the rule, is FAILED with the value {kind[, errno]} (the failure's fixed
  kind), and the next item runs. An item not measured here is UNAVAILABLE with a null value: M06-M15, M18, M20-M22 and
  M25 until Task 16b's observation hooks, and the host's own items M24, M27 and M28, which the host replaces with its
  observations (ruling S2-R60 Q6).
- Task 16a's items read /proc through the bootstrap port (LinuxBootstrapCalls.read_file: O_RDONLY, O_CLOEXEC,
  O_NOFOLLOW, bounded) and take two short native steps through the measurement port (LinuxMeasureCalls). Each procfs
  text format is cited where it is parsed (ABI ruling R13).

No process is forked here and no Linux value is spelled: the native steps use Python's own os and select names.
"""
from dataclasses import dataclass
import hashlib
import importlib.util
import pathlib
import re
import sys

_HERE = pathlib.Path(__file__).resolve()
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
_KIND = re.compile('[A-Za-z_][A-Za-z0-9_]{0,63}')
_TOKEN = re.compile('[A-Za-z0-9_.:+-]{1,256}')
_DECIMAL = re.compile('0|[1-9][0-9]{0,19}')
_HEX16 = re.compile('[0-9a-f]{16}')
_DEVICE = re.compile('(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9})')
_FIELD_NAME = re.compile('([a-z_]+):')
_SEAL_TOKEN = object()


def _load(name, target):
    """The module at TARGET under NAME, loaded once; a module already registered under NAME must be that file (the
    bootstrap entry's own rule, so both hold the same serial records module)."""
    target = pathlib.Path(target).resolve()
    module = sys.modules.get(name)
    if module is not None:
        if pathlib.Path(module.__file__).resolve() != target:
            raise ImportError('fixed dependency identity mismatch')
        return module
    spec = importlib.util.spec_from_file_location(name, target)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


frames = _load('_acceptance_bootstrap_serial_frames', _HERE.with_name('serial_frames.py'))


class MeasureError(Exception):
    """A finite measurement code; it never carries what was read."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class MeasureSeal:
    """The measurement mode's seal (ruling S2-R3): it holds nothing, so no admission key, capability or HANDOFF path can
    ride on it. Only main mints one, for its run, and hands it to each item; Task 16b's observation hooks in the owning
    modules (the measurement composition, the event owner, the role set, the probe epoch) require it (ruling S2-R60 Q1)."""
    __slots__ = ()

    def __init__(self, token):
        if token is not _SEAL_TOKEN:
            raise MeasureError('MEASURE_DENIED')


@dataclass(frozen=True)
class MeasurePorts:
    """What the bootstrap hands the measurement (contract S11): its own port CALLS (read_file), the measurement port
    PROBE (LinuxMeasureCalls natively), TOPOLOGY, topology's own module instance (its confinement module and its /proc
    parsers), the guest wall clock before INIT set it (scan X16) and the build epoch. No field may hold bytes, so no
    capability or key can be handed in; the two clock values are plain integers."""
    calls: object
    probe: object
    topology: object
    preset_wall_ms: int
    build_epoch_ms: int

    def __post_init__(self):
        if (any(isinstance(value, (bytes, bytearray, memoryview))
                for value in (self.calls, self.probe, self.topology))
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


def _number_file(data):
    """One unsigned decimal, optionally newline-terminated: the "%u" of /proc/self/loginuid and sessionid
    (fs/proc/base.c proc_loginuid_read, proc_sessionid_read) and the "%d\\n" of /proc/sys/kernel/pid_max
    (kernel/sysctl.c proc_dointvec)."""
    text = data.decode('ascii')
    return _decimal(text[:-1] if text.endswith('\n') else text)


def _status_fields(data, names):
    """Each of NAMES from /proc/self/status, exactly once ("Key:\\tvalue" lines, fs/proc/array.c proc_pid_status)."""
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
    """/proc/self/mountinfo in mount order (fs/proc_namespace.c:135-188 show_mountinfo): mount id, parent id,
    major:minor, root, mount point, mount options, optional fields, '-', filesystem type, source, superblock options."""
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


def _mount_value(row, stacked):
    """One mount row as literals and integers: never its paths (only whether its root is '/'); a superblock option's '='
    is written ':' (the record has no '=')."""
    return {'mountId': row['id'], 'parentId': row['parent'], 'major': row['major'], 'minor': row['minor'],
            'rootIsSlash': row['root'] == '/', 'fstype': _token(row['fstype']),
            'mountOptions': [_token(option) for option in row['options']],
            'propagation': [_token(field) for field in row['optional']],
            'superOptions': [_token(option.replace('=', ':')) for option in row['super']], 'stacked': stacked}


def _failure(error):
    """A FAILED item's value: its fixed kind (a measurement code or the exception class), and errno for an OSError."""
    kind = error.code if type(error) is MeasureError else type(error).__name__
    value = {'kind': kind if type(kind) is str and _KIND.fullmatch(kind) is not None else 'Exception'}
    if isinstance(error, OSError) and type(error.errno) is int and 0 <= error.errno <= _SAFE_INTEGER:
        value['errno'] = error.errno
    return value


# --- the items Task 16a measures ------------------------------------------------------------------------------------
def _m01(ports, seal):
    """M01 (Review Focus 2): the guest wall clock read before INIT's hostWallMs set it, against the build epoch."""
    wall, epoch = ports.preset_wall_ms, ports.build_epoch_ms
    return {'presetWallMs': wall, 'buildEpochMs': epoch, 'deltaMs': wall - epoch, 'belowBuildEpoch': wall < epoch}


def _m02(ports, seal):
    """M02: the bootstrap's own Seccomp mode and Seccomp_filters count (decimal, fs/proc/array.c:335-340)."""
    fields = _status_fields(ports.calls.read_file(_STATUS, _SMALL_FILE_LIMIT), [name for _, name in _SECCOMP_FIELDS])
    return {key: _decimal(fields[name]) for key, name in _SECCOMP_FIELDS}


def _m03(ports, seal):
    """M03: mountinfo for '/', its parent, /dev, /run and the crash tmpfs: each mount point's top (last) row with the
    count of rows stacked there, or null; the root's parent row when this namespace lists it, else null."""
    rows = _mount_rows(ports.calls.read_file(_MOUNTINFO, _SMALL_FILE_LIMIT))
    value = {'rows': len(rows)}
    for key, point in _MOUNT_POINTS:
        at = [row for row in rows if row['point'] == point]
        value[key] = _mount_value(at[-1], len(at)) if at else None
    root = [row for row in rows if row['point'] == '/']
    parents = [row for row in rows if root and row['id'] == root[-1]['parent']]
    value['rootParent'] = _mount_value(parents[-1], len(parents)) if parents else None
    return value


def _m04(ports, seal):
    """M04: /proc/sys/kernel/pid_max."""
    return {'pidMax': _number_file(ports.calls.read_file(_PID_MAX, _SMALL_FILE_LIMIT))}


def _m05(ports, seal):
    """M05: the bootstrap's loginuid and sessionid (4294967295 when unset)."""
    return {'loginuid': _number_file(ports.calls.read_file(_LOGINUID, _SMALL_FILE_LIMIT)),
            'sessionid': _number_file(ports.calls.read_file(_SESSIONID, _SMALL_FILE_LIMIT))}


def _m16(ports, seal):
    """M16: the epoll fdinfo tfd: format (fs/eventpoll.c ep_show_fdinfo) the PROXY bracket relies on: the tfd: line
    count, the first line's field names, whether confinement's own fdinfo parser accepts the text and finds exactly the
    watched descriptor, and whether the link is topology's epoll link."""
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
    """M23: the bootstrap's capability sets ("%016llx" each, fs/proc/array.c render_cap_t)."""
    fields = _status_fields(ports.calls.read_file(_STATUS, _SMALL_FILE_LIMIT),
                            [name for _, name in _CAPABILITY_FIELDS])
    value = {}
    for key, name in _CAPABILITY_FIELDS:
        if _HEX16.fullmatch(fields[name]) is None or int(fields[name], 16) > _SAFE_INTEGER:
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


# Task 16a's items; every other id is UNAVAILABLE here (Task 16b's items and the host's M24, M27, M28).
_ITEMS = {'M01': _m01, 'M02': _m02, 'M03': _m03, 'M04': _m04, 'M05': _m05, 'M16': _m16, 'M17': _m17, 'M19': _m19,
          'M23': _m23, 'M26': _m26}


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
    failure ends it (its code becomes the bootstrap's TERMINAL code)."""
    if type(ports) is not MeasurePorts or type(transport) is not frames.RecordTransport:
        raise MeasureError('MEASURE_DENIED')
    seal = MeasureSeal(_SEAL_TOKEN)
    for item_id in _ITEM_IDS:
        item = _ITEMS.get(item_id)
        status, value = ('UNAVAILABLE', None) if item is None else _observe(item, ports, seal)
        body = frames.canonical({'id': item_id, 'status': status, 'value': value, 'version': _PROTOCOL_VERSION})
        if len(body) > frames.RECORD_LIMIT:
            body = frames.canonical({'id': item_id, 'status': 'FAILED', 'value': {'kind': 'RECORD_LIMIT'},
                                     'version': _PROTOCOL_VERSION})
        transport.send(frames.MEASUREMENT, body)
    return 0
