"""Stage 2 Task 16a: the fixed measurement mode (contract S11; decision S2-D12 A; rulings S2-R3, S2-R59, S2-R60).
Offline only: a measurement record is never gate evidence, and nothing here is a receipt.

measure.main runs over a real RecordTransport whose serial IO keeps every byte written (Wire), the bootstrap port's
read_file over synthetic kernel-format /proc texts (ProcCalls), a measurement port double (Probe) and the bootstrap's own
topology module instance. The bootstrap-level tests drive guest/bootstrap_entry.py in MEASURE mode over
bootstrap_entry_test's recording port and scripted host, with the native selection's unsealed kernel. Every value here
is test data in the kernel's text formats, never a measured value.

Also the MEASUREMENT_EXCHANGE producer: with that variable set to an absent directory, test_measurement_vectors_export
writes measurement.json there, the 28 MEASUREMENT bodies Swift's MeasurePhaseTests reads (MEASUREMENT_INPUT).
"""
import ast
import gzip
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import re
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


bt = load('bootstrap_entry_test', ROOT / 'tests/unit/bootstrap_entry_test.py')
tt = load('topology_test', ROOT / 'tests/unit/topology_test.py')
e, frames, t, c = bt.e, bt.frames, bt.t, bt.c
m = e._load('_acceptance_bootstrap_measure', ROOT / 'guest/measure.py')

ITEM_IDS = ['M%02d' % n for n in range(1, 29)]
# The items Task 16a measures; the others wait for Task 16b's hooks or are the host's own (S2-R59, S2-R60 Q6).
OBSERVED_HERE = ('M01', 'M02', 'M03', 'M04', 'M05', 'M16', 'M17', 'M19', 'M23', 'M26')
HOST_ITEMS = ('M24', 'M27', 'M28')
# Task 16b-1 (S2-R66) and 16b-2: the measurement composition's items (16b-2 adds the event owner's).
EVENT_ITEMS = ('M06', 'M07', 'M08', 'M09', 'M10', 'M11', 'M25')
COMPOSED_ITEMS = ('M06', 'M07', 'M08', 'M09', 'M10', 'M11', 'M12', 'M13', 'M14', 'M15', 'M18', 'M21', 'M22', 'M25')
PRESET_WALL_MS, BUILD_EPOCH_MS = 1700000000123, bt.BUILD_EPOCH_MS
CONFIG_TEXT = b'#\n# Automatically generated file; DO NOT EDIT.\n#\nCONFIG_AUDIT=y\nCONFIG_COMPAT=n\n'
CONFIG_GZ = gzip.compress(CONFIG_TEXT, mtime=0)
# fs/proc/array.c task_seccomp (:335-340) and render_cap_t (:300-307, "%016llx" per set); test values only.
STATUS = (b'Name:\tpython3\nUmask:\t0022\nState:\tR (running)\nTgid:\t1\nPid:\t1\nPPid:\t0\n'
          b'CapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\n'
          b'CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\n'
          b'Seccomp_filters:\t0\nSpeculation_Store_Bypass:\tthread vulnerable\n')


def mount_row(mount_id, parent, device, root, point, options, optional, fstype, source, superblock):
    """fs/proc_namespace.c:135-188 show_mountinfo: id, parent, major:minor, root, point, options, optional, '-', type,
    source, superblock options."""
    fields = [str(mount_id), str(parent), device, root, point, options] + list(optional)
    return (' '.join(fields) + ' - ' + ' '.join((fstype, source, superblock)) + '\n').encode('ascii')


MOUNTINFO = (mount_row(20, 1, '254:0', '/', '/', 'ro,relatime', (), 'ext4', '/dev/vda', 'ro')
             + mount_row(21, 20, '0:5', '/', '/dev', 'rw,nosuid,relatime', ('shared:2',), 'devtmpfs', 'devtmpfs',
                         'rw,size=4096k,nr_inodes=1024,mode=755')
             + mount_row(22, 20, '0:20', '/', '/proc', 'rw,nosuid,nodev,noexec,relatime', (), 'proc', 'proc', 'rw')
             + mount_row(23, 20, '0:21', '/', '/run', 'rw,nosuid,nodev,relatime', (), 'tmpfs', 'tmpfs',
                         'rw,nr_inodes=4096,mode=755')
             + mount_row(24, 23, '0:22', '/', '/run/acceptance/crash', 'rw,nosuid,nodev,noexec,relatime', (), 'tmpfs',
                         'tmpfs', 'rw,size=1024k,nr_inodes=4096'))
# fs/eventpoll.c:1003-1013 ep_show_fdinfo after fs/proc/fd.c:56-60 (pos, flags, mnt_id, ino); test values only.
EPOLL_INFO = (b'pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1057\n'
              b'tfd:        5 events:       19 data:                5  pos:0 ino:2a1 sdev:d\n')
EPOLL = (7, 5, EPOLL_INFO, 'anon_inode:[eventpoll]')
LISTING = (6, 7, ['0', '1', '2', '3', '4', '6', '7'], False)
# ::1/128 metric 256 on lo: the prefix route a lo bounce adds (C10 item of M19), RTF_UP only; test values only.
BOUNCE_ROW = tt.ipv6_route_row(tt.LOOPBACK6, 128, tt.ANY6, 256, 1, 0x00000001, 'lo')


def proc_files(**changes):
    files = {'/proc/self/status': STATUS, '/proc/self/mountinfo': MOUNTINFO, '/proc/sys/kernel/pid_max': b'4194304\n',
             '/proc/self/loginuid': b'4294967295', '/proc/self/sessionid': b'4294967295',
             '/proc/net/route': tt.ROUTE4_HEADER, '/proc/net/ipv6_route': tt.KERNEL_IPV6_ROUTE,
             '/proc/config.gz': CONFIG_GZ}
    for key, value in changes.items():
        files['/proc/' + key.replace('__', '/')] = value
    return files


class ProcCalls:
    """The bootstrap port's read_file over FILES (path -> bytes, or an exception to raise)."""
    def __init__(self, files):
        self.files, self.reads = files, []

    def read_file(self, path, limit):
        self.reads.append(path)
        value = self.files.get(path)
        if value is None:
            raise FileNotFoundError(2, 'No such file or directory')
        if isinstance(value, BaseException):
            raise value
        if len(value) > limit:
            raise OSError('file limit')
        return value


class Probe:
    """The measurement port double: EPOLL and LISTING are returned, or raised when they are exceptions."""
    def __init__(self, epoll=EPOLL, listing=LISTING):
        self.epoll, self.listing, self.calls = epoll, listing, []

    def _answer(self, name, value):
        self.calls.append(name)
        if isinstance(value, BaseException):
            raise value
        return value

    def epoll_fdinfo(self):
        return self._answer('epoll_fdinfo', self.epoll)

    def listdir_dup(self):
        return self._answer('listdir_dup', self.listing)


class Wire:
    """A SerialIO that keeps every byte written to FD and never has a byte to read."""
    def __init__(self):
        self.data = bytearray()

    def wait(self, fd, writable, timeout_ms):
        return writable

    def read(self, fd, size):
        raise BlockingIOError()

    def write(self, fd, data):
        self.data.extend(data)
        return len(data)

    def records(self):
        records, data = [], bytes(self.data)
        while data:
            length = int.from_bytes(data[5:9], 'big')
            kind, body = frames.decode(data[:9 + length])
            records.append((kind, json.loads(body)))
            data = data[9 + length:]
        return records


class MonotonicClock:
    def sample(self):
        return None, 5000


def transport(wire):
    return frames.RecordTransport(frames.RecordReader(3, MonotonicClock(), wire), 3)


class Run:
    def __init__(self, code, records, calls, probe):
        self.code, self.records, self.calls, self.probe = code, records, calls, probe
        self.sent = [body for kind, body in records if kind == frames.MEASUREMENT]
        self.by_id = {item['id']: item for item in self.sent}

    def status_of(self, item_id):
        return self.by_id.get(item_id, {}).get('status')

    def value_of(self, item_id):
        return self.by_id.get(item_id, {}).get('value')


def measure(files=None, probe=None, preset=PRESET_WALL_MS, epoch=BUILD_EPOCH_MS, composition=None, devices=None):
    """One measure.main run over the doubles; returns its code and the records it sent. COMPOSITION and DEVICES are the
    Task 16b-1 ports (none by default, so those items are FAILED)."""
    calls, probe, wire = ProcCalls(proc_files() if files is None else files), probe or Probe(), Wire()
    code = m.main(transport(wire), m.MeasurePorts(frames, calls, probe, t, preset, epoch, composition, devices))
    return Run(code, wire.records(), calls, probe)


# --- Task 16b-1: a canned measurement-composition record (test values only, never a measured value) ---------------
CATALOGUE = [operation for case in bt.p.PROBES.values() for operation in case.operations]


class CannedEpoch:
    """Stands in for a MeasuredProbeEpoch: the attributes measure.py reads."""
    def __init__(self, rows, ended=None, epoch_ms=900, clocks=((5, 4), (7, 7))):
        self.rows, self.ended, self.epoch_ms, self.clocks = tuple(rows), ended, epoch_ms, tuple(clocks)


def canned_rows(failed_at=1):
    """94 rows in catalogue order: OBSERVED KERNEL_ERRNO denials with errno 1, row FAILED_AT FAILED with its kind and
    errno, and the TSYNC row with its branch and step."""
    rows = []
    for index, operation in enumerate(CATALOGUE):
        row = dict(operation=operation, status='OBSERVED', kind=None, denied=True, basis='KERNEL_ERRNO', errno=1,
                   exit=None, branch=None, step=None, receiverDelta=0, accepted=True, refusal=None, ms=index + 1)
        if index == failed_at:
            row.update(status='FAILED', kind='UNEXPECTED_KERNEL_ERROR', denied=None, basis=None, errno=38,
                       receiverDelta=None, accepted=None)
        if operation.endswith('TSYNC-unsynchronized-tid'):
            row.update(basis='LIBRARY_RECHECK', branch='TSYNC_FAILED', step='install_seccomp')
        rows.append(row)
    return rows


# Task 22b (S2-R96): a failure frame's site, as boot 2's stdio would have shown it (test values).
CANNED_SITE = {'check': 'STDIO_LINK', 'fd0Link': False, 'fd0Device': True, 'fd1Link': False, 'fd1Device': True,
               'fd2Link': False, 'fd2Device': True}


def canned_spawn(phase, role, threads=1, exit_code=None, outcome='WAITING', **changes):
    spawn = dict(phase=phase, role=role, threads=threads, rehashMs=40, readyMs=150, waitingMs=180, outcome=outcome,
                 exitCode=exit_code, failure=None, frameRefusal=None, readRefusal='NONE', failMs=None)
    spawn.update(changes)
    return spawn


CANNED_STATUS = dict(mask=0, enabled=1, failure=1, rateLimit=0, backlogLimit=64, lost=0, backlog=0, featureBitmap=127,
                     backlogWaitTime=60000, backlogWaitTimeActual=0)


def canned_held(kind, order, **changes):
    row = {'kind': kind, 'order': order, 'installed': False,
           'fields': ['auid', 'uid', 'gid', 'ses', 'pid', 'comm', 'exe', 'sig', 'res'],
           'values': {'auid': '4294967295', 'uid': '10002', 'gid': '10002', 'ses': '4294967295', 'sig': '31',
                      'res': '1'},
           'commDigits': 1, 'exe': '/opt/acceptance/tests/fixtures/alternate-entry', 'exeKind': 'PATH',
           'parse': None, 'pairDropped': None, 'admitted': True, 'refusal': None}
    row.update(changes)
    return row


def canned_events(**changes):
    """A measuring event owner's exported record (topology._EventMeasure.export): test values only."""
    record = {
        'statusBefore': dict(CANNED_STATUS, pidSet=False), 'statusBeforeMs': 2,
        'statusInstall': dict(CANNED_STATUS, failure=0, backlogLimit=256, pidIsReceiver=True),
        'held': [canned_held(2000, 1, fields=['state', 'audit_enabled', 'res'], values={'res': '1'}, commDigits=None,
                             exe=None, exeKind=None),
                 canned_held(1326, 2, fields=['auid', 'uid', 'gid', 'ses', 'pid', 'comm', 'exe', 'sig', 'arch',
                                              'syscall', 'compat', 'ip', 'code'],
                             values={'auid': '4294967295', 'uid': '10002', 'gid': '10002', 'ses': '4294967295',
                                     'sig': '31', 'arch': 'c00000b7', 'syscall': '1073741996', 'compat': '0',
                                     'code': '0x80000000'}),
                 canned_held(1701, 3)],
        'pairSamePid': [True], 'installMs': 12, 'drainCloseMs': 15,
        # Task 23b (S2-R111 m4): a2, a3 and exit as derivations (topology_test's SET/RULE_REQUEST_BYTES, A3_NO_FLAGS).
        'installGroups': [{'install': 0, 'configs': 5, 'a0': '3', 'a1': 'ffffd8a0', 'a2': '%x' % tt.SET_REQUEST_BYTES,
                           'a3': tt.A3_NO_FLAGS, 'items': 0, 'per': None, 'success': 'yes',
                           'exit': tt.SET_REQUEST_BYTES, 'parse': None,
                           'proctitleBytes': 9, 'proctitleHex': True, 'closed': True,
                           'kinds': [1300, 1305, 1309, 1320, 1327], 'counts': [1, 5, 1, 1, 1], 'execveArgc': 3,
                           'execveFields': ['argc', 'a0', 'a1', 'a2'], 'argvMatch': True},
                          {'install': 1, 'configs': 1, 'a0': '3', 'a1': 'ffffd8a0', 'a2': '%x' % tt.RULE_REQUEST_BYTES,
                           'a3': tt.A3_NO_FLAGS, 'items': 0, 'per': None, 'success': 'yes',
                           'exit': tt.RULE_REQUEST_BYTES, 'parse': None,
                           'proctitleBytes': 9, 'proctitleHex': True, 'closed': True,
                           'kinds': [1300, 1305, 1320, 1327], 'counts': [1, 1, 1, 1], 'execveArgc': None,
                           'execveFields': None, 'argvMatch': None}],
        'markers': [{'marker': 1, 'during': 'INSTALL', 'barrier': None, 'ms': 2},
                    {'marker': 2, 'during': 'BARRIER', 'barrier': 1, 'ms': 3},
                    {'marker': 7, 'during': 'FINAL', 'barrier': None, 'ms': 4}],
        'barriers': 3,
        'health': [['INSTALL', None], ['BARRIER', 30], ['CADENCE', 50], ['CADENCE', 51], ['FINAL', 20]],
        'lockHolds': [['_cadence_tick', 40, 1, 6], ['barrier', 3, 9, 20], ['stop_owned', 1, 12, 12]],
        'killedInSyscall': [{'syscall': 221, 'per': None, 'items': 2, 'admitted': True, 'refusal': None}],
        'latched': 'STOPPED', 'latchedAt': None}
    record.update(changes)
    return record


def canned_record(**changes):
    record = {
        'acquisitions': [['probe', 'OBSERVED', 900, None], ['roles', 'OBSERVED', 120, None],
                         ['proxy', 'OBSERVED', 30, None], ['runtime', 'OBSERVED', 8, None],
                         ['event', 'OBSERVED', 25, None], ['current-source', 'OBSERVED', 1, None]],
        'epoch': CannedEpoch(canned_rows()),
        # Task 22 (S2-R95): the second probe spawn failed before its ready frame and reported it (test values).
        'spawns': [canned_spawn('PROBE', 'BROWSER'),
                   canned_spawn('PROBE', 'CONTROLLER', threads=3, exit_code=78, outcome='ROLE_START_FAILED',
                                readyMs=None, waitingMs=None, readRefusal='EOF', failMs=4,
                                failure={'errno': None, 'kind': 'FD_DENIED', 'step': 'ATTESTATION',
                                         'site': dict(CANNED_SITE)})]
                  + [canned_spawn('ROLES', role, threads=2) for role in ('CONTROLLER', 'BROWSER', 'VERIFIER')]
                  + [canned_spawn('ROLES', 'PROXY', threads=2, exit_code=0)],
        'waiting': {'CONTROLLER': [(5, 'NODE_EPOLL', 524290, None)], 'BROWSER': [], 'VERIFIER': [], 'PROXY': []},
        # Task 23b (S2-R111 m1): the gate's unbound check's verdict at each unbound inspection, in order (test values).
        'unboundVerdicts': {'CONTROLLER': [True, True, False], 'BROWSER': [True, True, True],
                            'VERIFIER': [True, True, True], 'PROXY': [True, True, True]},
        # Task 22e (S2-R101): a clean stop as the faithful child makes it. Its TERMINAL is accepted with COMPLETE and
        # PROVEN, so STOPPED, and the PROXY spawn's exit 0 above is the code that child exits with when it ended by itself
        # and was reaped (exit 0 only if cleaned, sent and COMPLETE); stopped first while alive, it would be null.
        'proxy': {'ready': True, 'readyMs': 12, 'readyKind': None, 'stop': 'STOPPED', 'terminalMs': 20,
                  'stopPath': 'TERMINAL_ACCEPTED', 'terminalCode': 'COMPLETE', 'cleanupStatus': 'PROVEN'},
        'events': canned_events(), 'barriers': [['OBSERVED', 6, None], ['OBSERVED', 5, None], ['OBSERVED', 7, None]],
        'holdMs': 2000, 'eventStop': 'STOPPED', 'stop': 'STOPPED', 'ended': None}
    record.update(changes)
    return record


class CannedComposition:
    """The bootstrap's composition port over a canned record: it keeps the seal it was built with."""
    def __init__(self, record):
        self.record, self.seals, self.runs = record, [], 0

    def __call__(self, seal):
        self.seals.append(seal)
        return self

    def run(self):
        self.runs += 1
        return self.record


class CannedDevices:
    """The native device source's measurement accessor over a canned answer."""
    def __init__(self, answer=None):
        self.seals = []
        self.answer = answer or {'netdevs': ['lo'],
                                 'devices': [{'device': 'virtio0', 'driver': ('virtio', 'virtio_blk'),
                                              'transport': ('pci', 'virtio-pci')},
                                             {'device': 'virtio1', 'driver': None, 'transport': None}],
                                 'disks': 1, 'ro': 1, 'labels': None}

    def measure(self, seal):
        self.seals.append(seal)
        return self.answer


class MeasureCalls(bt.Calls):
    """bootstrap_entry_test's recording bootstrap port, which also serves the synthetic /proc texts."""
    files = None

    def read_file(self, path, limit):
        if path in self.files:
            self.log.append(('read_file', path))
            return self.files[path]
        return super().read_file(path, limit)


class MeasureTests(unittest.TestCase):
    def bootstrap_measure(self):
        """A whole bootstrap run in MEASURE mode (READY, INIT, the clock, the native ports, the items, TERMINAL), with
        every key derivation recorded: (entry, host, the labels derived)."""
        # A MEASURE host sends no CHALLENGE, and its INIT no capability (S2-R74).
        host = bt.Host(bt.measure_init(), first=[])
        calls = MeasureCalls(host)
        calls.files = proc_files()
        labels, original = [], c.derive_channel_key
        def derive(capability, label):
            labels.append(label)
            return original(capability, label)
        with bt.native_kernel(), mock.patch.object(c, 'derive_channel_key', derive), \
                mock.patch.object(m, 'LinuxMeasureCalls', lambda port: Probe()):
            entry = e.Bootstrap(calls)
            entry.run()
        return entry, host, labels

    # --- the brief's tests -----------------------------------------------------------------------------------------
    def test_items_exactly_m01_to_m28_in_order(self):
        run = measure()
        sent = run.sent
        self.assertEqual([i['id'] for i in sent], [f'M{n:02d}' for n in range(1, 29)])
        self.assertEqual([kind for kind, _ in run.records], [frames.MEASUREMENT] * 28)
        self.assertTrue(all(set(i) == {'id', 'status', 'value', 'version'} and i['version'] == 1 for i in sent))
        self.assertEqual(run.code, 0)

    def test_measure_mode_holds_no_admission_key_and_cannot_send_handoff(self):
        entry, host, derived_labels = self.bootstrap_measure()
        sent_kinds = host.kinds()
        self.assertNotIn('topology-admission', derived_labels)
        self.assertNotIn(0x82, sent_kinds)
        self.assertEqual(derived_labels, [])
        # Task 16b-1 (S2-R67 R4, R8): the measurement composition's probe epoch exchanges its receiver records between M05
        # and M06, and still no key is derived (no topology-admission or vsock-stream label).
        requests = len(host.requests)
        self.assertTrue(requests > 0 and requests % 2 == 0)
        self.assertEqual(sent_kinds, [frames.READY] + [frames.MEASUREMENT] * 5 + [frames.RECEIVER_REQUEST] * requests
                         + [frames.MEASUREMENT] * 23 + [frames.TERMINAL])
        self.assertEqual(host.terminal()['code'], 'MEASURED')
        self.assertIsNone(entry.composition)
        # A MEASURE INIT carries no capability (S2-R74), and none is in any record the guest wrote.
        self.assertNotIn('capabilityHex', host.init)
        self.assertNotIn(bt.CAPABILITY_HEX.encode('ascii'), bytes(entry.calls.written))

    def test_failed_independent_item_recorded_and_next_runs(self):   # M16 made to fail
        run = measure(probe=Probe(epoll=OSError(24, 'Too many open files')))
        status_of = run.status_of
        self.assertEqual((status_of('M16'), status_of('M17')), ('FAILED', 'OBSERVED'))
        self.assertEqual(run.value_of('M16'), {'errno': 24, 'kind': 'OSError'})
        self.assertEqual(run.probe.calls, ['epoll_fdinfo', 'listdir_dup'])
        self.assertEqual(len(run.sent), 28)

    def test_m07_reports_pair_pid_equality_not_pids(self):
        """Brief test 5 (Task 16b-2; X1, S2-R67 R6): a measuring event owner over topology_test's literal kernel (the
        AUDIT_KERNEL record, then the alternate-entry kill pair of pid 812), and measure.main's M07 from its record:
        whether the pair shares a pid, never a pid, nor any record text."""
        topology, fixture = tt.topology, tt.event_port_fixture
        self.assertIn('measure', inspect.signature(topology.LinuxBootstrapEventSource.install).parameters,
                      'the event owner measurement hook is absent')
        kernel = tt.NativeKernel()
        port = fixture.native_kernel(kernel)
        native = topology.select_native_bootstrap_event_source(fixture.composition(2), 'linux', 'aarch64',
                                                               kernel=port).bind(fixture.role_set(port))
        with mock.patch.object(topology._EVENT_PORT, 'selectors', tt.selector_module(kernel)):
            owner = topology.LinuxBootstrapEventSource.install(
                tt.event_binding(), native, topology.CleanupBudget(clock=tt.Clock((100, 10))),
                expected_kills=(tt.alt_entry(),), measure=topology.measure_seal())
        owner.stop_owned(2000)
        run = measure(composition=CannedComposition(canned_record(events=owner.observe_measurement())))
        m07 = {'status': run.status_of('M07'), 'value': run.value_of('M07')}
        self.assertEqual(m07['status'], 'OBSERVED')
        self.assertNotIn('pid', m07['value'])
        self.assertIn('pairSamePid', m07['value'])
        self.assertEqual(m07['value']['pairSamePid'], [True])
        self.assertEqual([row['kind'] for row in m07['value']['records']], [2000, 1326, 1701])
        self.assertIsNone(re.search(r'audit\(|pid=\d|/proc/\d|812', json.dumps(m07['value'])))

    def test_m13_exports_the_two_stop_outcomes_measure_only(self):
        """Task 23 (S2-R107 D12 B; anomaly A1): M13 also reports the composition's event-owner stop (record
        'eventStop') and the roles' stop status (record 'stop') as eventStop and rolesStop. Task 23b (S2-R111 m6): each
        is the stop receipt's status (STOPPED, TIMEOUT) or the failure's fixed kind in the full closed failure-kind
        vocabulary, confinement.failure_kind's (a code by the one code rule, else the exception's class name), so a
        stop that fails in an unforeseen way keeps its kind; STOP_UNCLASSIFIED for anything outside it (not a string,
        or text no failure kind can be); null when that stop was not reached. No new item: still exactly M01..M28.
        Measure only: the gate's composition path never reads either field (the gate-path AST strip-compares show
        it)."""
        self.assertEqual([item['id'] for item in measure(composition=CannedComposition(canned_record())).sent],
                         list(ITEM_IDS))
        value = measure(composition=CannedComposition(canned_record())).value_of('M13')
        self.assertEqual(set(value), {'spawns', 'probeSpawns', 'eventStop', 'rolesStop'})
        self.assertEqual((value['eventStop'], value['rolesStop']), ('STOPPED', 'STOPPED'))
        for event_stop, roles_stop, expected in (
                ('TIMEOUT', 'CLEANUP_UNCERTAIN', ('TIMEOUT', 'CLEANUP_UNCERTAIN')),
                ('CLEANUP_UNCERTAIN', 'TIMEOUT', ('CLEANUP_UNCERTAIN', 'TIMEOUT')),
                ('FRAME_DENIED', 'FRAME_DENIED', ('FRAME_DENIED', 'FRAME_DENIED')),
                (None, None, (None, None)), ('STOPPED', None, ('STOPPED', None)),
                # Task 23b (S2-R111 m6): every other failure kind keeps its kind, a code or a class name.
                ('EVENT_SOURCE_TERMINAL', 'AUTHORITY_LOST', ('EVENT_SOURCE_TERMINAL', 'AUTHORITY_LOST')),
                ('CLEANUP_NOT_STARTED', 'EVENT_DRIFT', ('CLEANUP_NOT_STARTED', 'EVENT_DRIFT')),
                ('Exception', 'RuntimeError', ('Exception', 'RuntimeError')),
                ('_HeldRecordRefused', 'X' * 64, ('_HeldRecordRefused', 'X' * 64)),
                # Outside it: never a path, a number, text with a space or a newline, an over-long or empty string,
                # or anything but a string.
                ('/run/acceptance/x', '812', ('STOP_UNCLASSIFIED', 'STOP_UNCLASSIFIED')),
                ('not a kind', 'X' * 65, ('STOP_UNCLASSIFIED', 'STOP_UNCLASSIFIED')),
                ('TIMEOUT\n', '', ('STOP_UNCLASSIFIED', 'STOP_UNCLASSIFIED')),
                ('STOP-PED', 'kind.code', ('STOP_UNCLASSIFIED', 'STOP_UNCLASSIFIED')),
                (7, True, ('STOP_UNCLASSIFIED', 'STOP_UNCLASSIFIED')),
                (b'STOPPED', ['STOPPED'], ('STOP_UNCLASSIFIED', 'STOP_UNCLASSIFIED'))):
            with self.subTest(eventStop=event_stop, stop=roles_stop):
                run = measure(composition=CannedComposition(canned_record(eventStop=event_stop, stop=roles_stop)))
                self.assertEqual(run.status_of('M13'), 'OBSERVED')
                self.assertEqual((run.value_of('M13')['eventStop'], run.value_of('M13')['rolesStop']), expected)

    def test_m12_exports_the_gate_unbound_verdicts_measure_only(self):
        """Task 23b (S2-R111 m1): M12 also reports, for each role, the gate's own unbound WAITING check's verdict at each
        of its unbound inspections, in order (the composition record's unboundVerdicts: at the start, the recheck and
        the runtime bind's, after BOOTSTRAP_INIT for CONTROLLER), as booleans only: anything but True is false. Never
        latched and no new item: still exactly M01..M28, and the rows are as before."""
        run = measure(composition=CannedComposition(canned_record()))
        self.assertEqual([item['id'] for item in run.sent], list(ITEM_IDS))
        self.assertEqual(run.status_of('M12'), 'OBSERVED')
        self.assertEqual(run.value_of('M12'), {
            'roles': {'CONTROLLER': [[5, 'NODE_EPOLL', 524290, None]], 'BROWSER': [], 'VERIFIER': [], 'PROXY': []},
            'unboundVerdicts': {'CONTROLLER': [True, True, False], 'BROWSER': [True, True, True],
                                'VERIFIER': [True, True, True], 'PROXY': [True, True, True]}})
        for verdicts, expected in (({}, {}), (None, {}),
                                   ({'VERIFIER': [True, 1, 'True', None, False]},
                                    {'VERIFIER': [True, False, False, False, False]})):
            with self.subTest(verdicts=verdicts):
                run = measure(composition=CannedComposition(canned_record(unboundVerdicts=verdicts)))
                self.assertEqual((run.status_of('M12'), run.value_of('M12')['unboundVerdicts']), ('OBSERVED', expected))

    def test_m06_reports_a_failed_early_audit_get_by_kind_and_errno(self):
        """Task 17 checkpoint review m1: M06's beforeSet for a failed or refused measure-only AUDIT_GET is its fixed
        kind and the errno that caused it, null without one; an errno that is not a non-negative integer is null, and
        a kind outside the token rule is UNREPRESENTABLE. Test values only."""
        for before, expected in (
                ({'kind': 'AUDIT_GET_RECEIVE_DENIED', 'errno': 105}, {'kind': 'AUDIT_GET_RECEIVE_DENIED', 'errno': 105}),
                ({'kind': 'AUDIT_GET_DENIED', 'errno': None}, {'kind': 'AUDIT_GET_DENIED', 'errno': None}),
                ({'kind': 'AUDIT_GET_NO_REPLY', 'errno': -1}, {'kind': 'AUDIT_GET_NO_REPLY', 'errno': None}),
                ({'kind': 'AUDIT_GET_NO_REPLY', 'errno': True}, {'kind': 'AUDIT_GET_NO_REPLY', 'errno': None}),
                ({'kind': 'not a token', 'errno': None}, {'kind': 'UNREPRESENTABLE', 'errno': None})):
            with self.subTest(before=before):
                run = measure(composition=CannedComposition(canned_record(events=canned_events(statusBefore=before))))
                self.assertEqual((run.status_of('M06'), run.value_of('M06')['beforeSet']), ('OBSERVED', expected))

    def test_values_sanitized_no_raw_audit_text_pid_or_nonliteral_path(self):
        run = measure()
        sent = run.sent
        self.assertEqual([i['id'] for i in sent if i['status'] == 'OBSERVED'], list(OBSERVED_HERE))
        self.assertIsNone(re.search(r'audit\(|pid=\d|/proc/\d', json.dumps([i['value'] for i in sent])))
        # The guest's own rule is the record v1 rule (contract S11): no raw text, path or pid key survives it.
        for value in ('audit(1700000000.123:42): pid=7', '/proc/7/status', 'a b', 'x=1', "quote'", 'x' * 257):
            with self.subTest(value=value):
                self.assertFalse(m.sanitized(value))
        self.assertFalse(m.sanitized({'pid': 1}))
        self.assertFalse(m.sanitized({'ppid': 1}))
        self.assertFalse(m.sanitized([[[[[1]]]]]))
        self.assertTrue(m.sanitized([[[[1]]]]))
        self.assertTrue(m.sanitized({'pidMax': 4194304, 'path': '/proc/self/status', 'kind': 'tmpfs'}))
        # Kernel-derived text is reported only as a short literal without '/', else as the fixed UNREPRESENTABLE.
        odd = MOUNTINFO.replace(b' ext4 ', b' ext4" ').replace(b'ro,relatime', b'ro,lowerdir=/x/y')
        root = measure(files=proc_files(self__mountinfo=odd)).value_of('M03')['root']
        self.assertEqual((root['fstype'], root['mountOptions']), ('UNREPRESENTABLE', ['ro', 'UNREPRESENTABLE']))
        # A superblock option keyed pid, ppid or tid is refused, never rewritten to pid:N (S2-R63 m8).
        keyed = MOUNTINFO.replace(b'rw,size=1024k,nr_inodes=4096', b'rw,pid=7,ppid=1,tid=9,size=1024k')
        crash = measure(files=proc_files(self__mountinfo=keyed)).value_of('M03')['crash']
        self.assertEqual(crash['superOptions'], ['rw', 'UNREPRESENTABLE', 'UNREPRESENTABLE', 'UNREPRESENTABLE', 'size:1024k'])
        # A value an item reports that breaks the rule is FAILED, never sent.
        raw = {'M03': lambda ports, seal: {'text': 'audit(1700000000.123:42): pid=7'}}
        with mock.patch.dict(m._ITEMS, raw):
            run = measure()
        self.assertEqual((run.status_of('M03'), run.value_of('M03')), ('FAILED', {'kind': 'VALUE_DENIED'}))
        self.assertEqual(run.status_of('M04'), 'OBSERVED')

    def test_measurement_vectors_export(self):   # the MEASUREMENT_EXCHANGE producer
        """The 28 MEASUREMENT bodies of one run over the doubles (M16 made to fail), exactly as measure.py sends them.
        With MEASUREMENT_EXCHANGE set to an absent directory they are written to measurement.json there, and Swift's
        MeasurePhaseTests reads them (MEASUREMENT_INPUT) through the host's own measurement phase, so the guest's body
        and the host's parser are bound byte for byte."""
        # Task 16b-1 and 16b-2: the composition's items and M20 from the canned ports, so the host parses their real
        # bodies too.
        run = measure(probe=Probe(epoll=OSError(24, 'Too many open files')),
                      composition=CannedComposition(canned_record()), devices=CannedDevices())
        records = [frames.canonical(item).decode('ascii') for item in run.sent]
        self.assertEqual(len(records), 28)
        self.assertEqual([item['status'] for item in run.sent].count('OBSERVED'), 24)
        self.assertEqual(run.status_of('M16'), 'FAILED')
        target = os.environ.get('MEASUREMENT_EXCHANGE')
        if target is None:
            return
        self.assertFalse(Path(target).exists(), 'exchange must start absent')
        Path(target).mkdir(parents=False)
        with (Path(target) / 'measurement.json').open('xb') as handle:
            handle.write(json.dumps({'records': records, 'version': 1}, sort_keys=True, separators=(',', ':'))
                         .encode('ascii'))

    # --- the framework ---------------------------------------------------------------------------------------------
    def test_a_value_too_large_for_one_record_is_failed_and_the_next_runs(self):
        """A sanitized value whose record would exceed the 131072-byte body limit (contract S7) is sent FAILED with the
        kind RECORD_LIMIT instead, and the next item runs: the measurement never breaks its own transport."""
        wide = {'a': ['x' * 256] * 256, 'b': ['y' * 256] * 256}
        self.assertTrue(m.sanitized(wide))
        self.assertGreater(len(frames.canonical(wide)), frames.RECORD_LIMIT)
        try:
            with mock.patch.dict(m._ITEMS, {'M03': lambda ports, seal: wide}):
                run = measure()
        except frames.TransportError as error:
            self.fail('the transport refused the record: %s' % error.code)
        self.assertEqual((run.status_of('M03'), run.value_of('M03')), ('FAILED', {'kind': 'RECORD_LIMIT'}))
        self.assertEqual((run.status_of('M04'), len(run.sent)), ('OBSERVED', 28))

    def test_host_items_and_task_16b_items_are_unavailable_with_null(self):
        """Task 16b-2 narrowed this to the host's own items: only M24, M27 and M28 are UNAVAILABLE (null). Without the
        composition and device ports, the composition's items (the event owner's included) and M20 are FAILED with
        their fixed kinds."""
        run = measure()
        unavailable = [i['id'] for i in run.sent if i['status'] == 'UNAVAILABLE']
        self.assertEqual(unavailable, [i for i in ITEM_IDS if i in HOST_ITEMS])
        self.assertTrue(set(HOST_ITEMS) <= set(unavailable))
        self.assertTrue(all(i['value'] is None for i in run.sent if i['status'] == 'UNAVAILABLE'))
        self.assertEqual({item: run.value_of(item) for item in COMPOSED_ITEMS},
                         dict.fromkeys(COMPOSED_ITEMS, {'kind': 'COMPOSITION_UNAVAILABLE'}))
        self.assertEqual((run.status_of('M20'), run.value_of('M20')), ('FAILED', {'kind': 'DEVICES_UNAVAILABLE'}))

    def test_measure_ports_and_seal_hold_no_key(self):
        """S2-R3: the seal holds nothing and only measure mints it (Task 16b-1: confinement's MeasureSeal, which every
        owner module checks; topology.measure_seal is measure.py's one way to one). The ports' guard is a type check: it
        refuses a bytes-like port and a clock value that is not a plain integer (S2-R63 m7); the no-key guarantee is the
        capability-free MEASURE INIT (S2-R74) and the forbidden-call table, which other tests bind."""
        self.assertEqual(c.MeasureSeal.__slots__, ())
        self.assertFalse(hasattr(m, 'MeasureSeal'))
        for token in (None, object()):
            with self.subTest(token=token), self.assertRaisesRegex(c.ConfinementError, '^MEASURE_DENIED$'):
                c.MeasureSeal(token)
        self.assertIs(type(t.measure_seal()), c.MeasureSeal)
        for preset, epoch, probe in ((bt.CAPABILITY, BUILD_EPOCH_MS, Probe()), (PRESET_WALL_MS, BUILD_EPOCH_MS, b'k'),
                                     (True, BUILD_EPOCH_MS, Probe()), (PRESET_WALL_MS, None, Probe())):
            with self.subTest(preset=preset, epoch=epoch), self.assertRaises(m.MeasureError):
                m.MeasurePorts(frames, ProcCalls({}), probe, t, preset, epoch)
        with self.assertRaises(m.MeasureError):
            m.main(object(), m.MeasurePorts(frames, ProcCalls({}), Probe(), t, PRESET_WALL_MS, BUILD_EPOCH_MS))

    def test_bootstrap_dispatches_measure_after_the_clock_and_sends_terminal_measured(self):
        entry, host, _ = self.bootstrap_measure()
        self.assertEqual(host.terminal(), {'version': 1, 'code': 'MEASURED', 'generation': None, 'lostCount': None,
                                           'cleanupStatus': 'UNCERTAIN', 'currentChecks': 0})
        names = entry.calls.names()
        self.assertLess(names.index('wall_ms'), names.index('clock_settime'))
        sent = [json.loads(body) for kind, body in host.records if kind == frames.MEASUREMENT]
        self.assertEqual(sent[0]['value'], {'presetWallMs': 0, 'buildEpochMs': bt.BUILD_EPOCH_MS,
                                            'deltaMs': -bt.BUILD_EPOCH_MS, 'belowBuildEpoch': True})

    # --- the items Task 16a measures ----------------------------------------------------------------------------
    def test_m01_preset_wall_clock_against_the_build_epoch(self):
        self.assertEqual(measure().value_of('M01'), {'presetWallMs': PRESET_WALL_MS, 'buildEpochMs': BUILD_EPOCH_MS,
                                                     'deltaMs': PRESET_WALL_MS - BUILD_EPOCH_MS, 'belowBuildEpoch': True})
        late = measure(preset=BUILD_EPOCH_MS + 5)
        self.assertEqual((late.value_of('M01')['deltaMs'], late.value_of('M01')['belowBuildEpoch']), (5, False))

    def test_m02_bootstrap_seccomp_and_seccomp_filters(self):
        self.assertEqual(measure().value_of('M02'), {'seccomp': 0, 'seccompFilters': 0})
        filtered = STATUS.replace(b'Seccomp:\t0', b'Seccomp:\t2').replace(b'Seccomp_filters:\t0', b'Seccomp_filters:\t1')
        self.assertEqual(measure(files=proc_files(self__status=filtered)).value_of('M02'),
                         {'seccomp': 2, 'seccompFilters': 1})
        twice = STATUS + b'Seccomp:\t0\n'
        self.assertEqual(measure(files=proc_files(self__status=twice)).status_of('M02'), 'FAILED')

    def test_m03_mountinfo_of_root_its_parent_dev_run_and_the_crash_tmpfs(self):
        run = measure()
        self.assertEqual(run.status_of('M03'), 'OBSERVED')
        value = run.value_of('M03')
        self.assertEqual(value['rows'], 5)
        self.assertEqual(value['root'], {'mountId': 20, 'parentId': 1, 'major': 254, 'minor': 0, 'rootIsSlash': True,
                                         'fstype': 'ext4', 'mountOptions': ['ro', 'relatime'], 'propagation': [],
                                         'superOptions': ['ro'], 'stacked': 1})
        self.assertIsNone(value['rootParent'])   # mount 1 is not listed: outside this namespace's view
        self.assertEqual(value['dev']['propagation'], ['shared:2'])
        self.assertEqual(value['run']['superOptions'], ['rw', 'nr_inodes:4096', 'mode:755'])
        self.assertEqual((value['crash']['fstype'], value['crash']['parentId'], value['crash']['superOptions']),
                         ('tmpfs', 23, ['rw', 'size:1024k', 'nr_inodes:4096']))
        # A stacked mount: the top (last) row is reported with the count; the root's parent when it is listed.
        stacked = (mount_row(1, 1, '0:2', '/', '/', 'rw', ('shared:1',), 'rootfs', 'rootfs', 'rw') + MOUNTINFO
                   + mount_row(25, 23, '0:23', '/', '/run', 'ro', (), 'tmpfs', 'tmpfs', 'ro'))
        value = measure(files=proc_files(self__mountinfo=stacked)).value_of('M03')
        self.assertEqual((value['root']['stacked'], value['root']['mountId']), (2, 20))
        self.assertEqual((value['rootParent']['fstype'], value['rootParent']['propagation'], value['rootParent']['stacked']),
                         ('rootfs', ['shared:1'], 2))   # rows stacked at the parent's own mount point, '/'
        self.assertEqual((value['run']['stacked'], value['run']['mountOptions']), (2, ['ro']))
        missing = measure(files=proc_files(self__mountinfo=MOUNTINFO.split(b'\n', 1)[1])).value_of('M03')
        self.assertEqual((missing['root'], missing['rootParent'], missing['dev']['parentId']), (None, None, 20))

    def test_m04_pid_max(self):
        self.assertEqual(measure().value_of('M04'), {'pidMax': 4194304})
        self.assertEqual(measure(files=proc_files(sys__kernel__pid_max=b'32768\n')).value_of('M04'), {'pidMax': 32768})
        self.assertEqual(measure(files=proc_files(sys__kernel__pid_max=b'0x8000\n')).status_of('M04'), 'FAILED')
        # S2-R62: "%s%lu" then one '\n' (kernel/sysctl.c:405, :532-533); no newline, or a sign, is not that format.
        for refused in (b'32768', b'32768\n\n', b'-1\n'):
            with self.subTest(pid_max=refused):
                self.assertEqual(measure(files=proc_files(sys__kernel__pid_max=refused)).status_of('M04'), 'FAILED')

    def test_m05_loginuid_and_sessionid(self):
        self.assertEqual(measure().value_of('M05'), {'loginuid': 4294967295, 'sessionid': 4294967295})
        self.assertEqual(measure(files=proc_files(self__loginuid=b'0')).value_of('M05'),
                         {'loginuid': 0, 'sessionid': 4294967295})
        # S2-R62: "%u" with no newline (fs/proc/base.c:1259, :1325); a newline is not that format.
        self.assertEqual(measure(files=proc_files(self__sessionid=b'7\n')).status_of('M05'), 'FAILED')

    def test_m16_epoll_tfd_format(self):
        self.assertEqual(measure().value_of('M16'), {'tfdLines': 1, 'fields': ['tfd', 'events', 'data', 'pos', 'ino',
                                                                               'sdev'],
                                                     'parsed': True, 'targetsMatch': True, 'linkIsEventpoll': True})
        other = (7, 6, EPOLL_INFO, 'anon_inode:[eventfd]')
        self.assertEqual(measure(probe=Probe(epoll=other)).value_of('M16')['targetsMatch'], False)
        self.assertEqual(measure(probe=Probe(epoll=other)).value_of('M16')['linkIsEventpoll'], False)
        changed = (7, 5, EPOLL_INFO.replace(b'tfd:        5', b'tfd:     0x5'), 'anon_inode:[eventpoll]')
        value = measure(probe=Probe(epoll=changed)).value_of('M16')
        self.assertEqual((value['parsed'], value['targetsMatch'], value['tfdLines']), (False, False, 1))

    def test_m17_cpython_listdir_dup(self):
        self.assertEqual(measure().value_of('M17'), {'listed': 7, 'directoryListed': 1, 'reservedListed': 1,
                                                     'reservedClosed': True, 'predicted': True})
        open_after = (6, 7, ['0', '1', '2', '3', '4', '6', '7'], True)
        self.assertEqual(measure(probe=Probe(listing=open_after)).value_of('M17')['predicted'], False)
        no_dup = (6, 7, ['0', '1', '2', '3', '4', '6'], False)
        value = measure(probe=Probe(listing=no_dup)).value_of('M17')
        self.assertEqual((value['reservedListed'], value['predicted']), (0, False))

    def test_m19_lo_routes(self):
        self.assertEqual(measure().value_of('M19'), {'ipv4': {'parsed': True, 'rows': []},
                                                     'ipv6': {'parsed': True, 'rows': []}})
        bounced = measure(files=proc_files(net__ipv6_route=BOUNCE_ROW + tt.KERNEL_IPV6_ROUTE)).value_of('M19')
        self.assertEqual(bounced['ipv6']['parsed'], True)
        self.assertEqual(len(bounced['ipv6']['rows']), 1)
        self.assertTrue(bounced['ipv6']['rows'][0].startswith('v6:00000000000000000000000000000001:80:'))
        self.assertTrue(bounced['ipv6']['rows'][0].endswith(':00000100:00000001:00000000:00000001:lo'))
        broken = measure(files=proc_files(net__route=b'not a route table\n')).value_of('M19')
        self.assertEqual(broken['ipv4'], {'parsed': False, 'rows': []})

    def test_m23_capability_sets(self):
        self.assertEqual(measure().value_of('M23'), {'capInh': 0, 'capPrm': 0x1ffffffffff, 'capEff': 0x1ffffffffff,
                                                     'capBnd': 0x1ffffffffff, 'capAmb': 0})
        wide = STATUS.replace(b'CapBnd:\t000001ffffffffff', b'CapBnd:\tffffffffffffffff')
        self.assertEqual(measure(files=proc_files(self__status=wide)).status_of('M23'), 'FAILED')
        # seq_put_hex_ll(.., 16) (S2-R62): at least 16 lowercase hex digits, no 0x; more than 16 is still that format.
        longer = STATUS.replace(b'CapInh:\t0000000000000000', b'CapInh:\t00000000000000000f')
        run = measure(files=proc_files(self__status=longer))
        self.assertEqual((run.status_of('M23'), (run.value_of('M23') or {}).get('capInh')), ('OBSERVED', 15))
        for refused in (b'CapEff:\t000001FFFFFFFFFF', b'CapEff:\t0x0001ffffffffff', b'CapEff:\t1ffffffffff'):
            with self.subTest(capEff=refused):
                status = STATUS.replace(b'CapEff:\t000001ffffffffff', refused)
                self.assertEqual(measure(files=proc_files(self__status=status)).status_of('M23'), 'FAILED')

    def test_m26_config_gz_sha256_and_byte_count(self):
        self.assertEqual(measure().value_of('M26'), {
            'gzipBytes': len(CONFIG_GZ), 'gzipSHA256': hashlib.sha256(CONFIG_GZ).hexdigest(),
            'configBytes': len(CONFIG_TEXT), 'configSHA256': hashlib.sha256(CONFIG_TEXT).hexdigest()})
        for broken in (CONFIG_GZ[:-4], CONFIG_GZ + b'x', CONFIG_TEXT):   # truncated, trailing bytes, not gzip
            files = proc_files()
            files['/proc/config.gz'] = broken
            self.assertEqual(measure(files=files).status_of('M26'), 'FAILED')

    def test_m17_listing_steps_are_the_proxys_p43_steps(self):
        """S2-R63 m6: M17 measures the proxy's own listing (proxy.py _RuntimeDescriptors._listing, P43), so its os calls
        are exactly the proxy's, in order and with the same arguments, the descriptor module's name aside."""
        def steps(path, qualname, os_name, constants):
            tree = ast.parse(path.read_text())
            owner, method = qualname.split('.')
            node = next(n for c in tree.body if isinstance(c, ast.ClassDef) and c.name == owner
                        for n in c.body if isinstance(n, ast.FunctionDef) and n.name == method)
            calls = sorted((n for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                            and isinstance(n.func.value, ast.Name) and n.func.value.id == os_name),
                           key=lambda n: (n.lineno, n.col_offset))
            def argument(arg):
                text = ast.unparse(arg).replace(os_name + '.', 'os.')
                return constants.get(text, text)
            return [(n.func.attr, [argument(a) for a in n.args]) for n in calls]
        proxy = steps(ROOT / 'guest/proxy.py', '_RuntimeDescriptors._listing', 'os_module', {})
        measured = steps(ROOT / 'guest/measure.py', 'LinuxMeasureCalls.listdir_dup', 'os_api',
                         {'_FD_DIRECTORY': repr(m._FD_DIRECTORY)})
        self.assertEqual([name for name, _ in proxy], ['open', 'dup', 'close', 'listdir', 'close', 'fstat'])
        self.assertEqual(measured, proxy)

    # --- the native measurement port -------------------------------------------------------------------------------
    def test_linux_measure_calls_close_everything_they_open(self):
        """LinuxMeasureCalls over recording os and select doubles: the epoll step registers one pipe end and reads its
        own fdinfo and link; the listdir step dups and closes the reserved number before listing, as the proxy does
        (P43). Each closes every descriptor it opened, and neither forks."""
        log = []
        class Poller:
            def register(self, fd, events): log.append(('register', fd, events))
            def fileno(self): return 9
            def close(self): log.append(('close-epoll', 9))
        os_api = types.SimpleNamespace(
            O_RDONLY=1, O_DIRECTORY=2, O_CLOEXEC=4,   # arbitrary test bits, never Linux values
            pipe=lambda: log.append(('pipe',)) or (5, 6),
            close=lambda fd: log.append(('close', fd)),
            readlink=lambda path: log.append(('readlink', path)) or 'anon_inode:[eventpoll]',
            open=lambda path, flags: log.append(('open', path, flags)) or 7,
            dup=lambda fd: log.append(('dup', fd)) or 8,
            listdir=lambda fd: log.append(('listdir', fd)) or ['0', '7', '8'],
            fstat=lambda fd: log.append(('fstat', fd)) or (_ for _ in ()).throw(OSError(9, 'EBADF')))
        select_api = types.SimpleNamespace(EPOLLIN=1, epoll=lambda: log.append(('epoll',)) or Poller())
        calls = ProcCalls({'/proc/self/fdinfo/9': EPOLL_INFO})
        port = m.LinuxMeasureCalls(calls, os_api, select_api)
        self.assertEqual(port.epoll_fdinfo(), (9, 5, EPOLL_INFO, 'anon_inode:[eventpoll]'))
        self.assertEqual(log, [('pipe',), ('epoll',), ('register', 5, 1), ('readlink', '/proc/self/fd/9'),
                               ('close-epoll', 9), ('close', 5), ('close', 6)])
        self.assertEqual(calls.reads, ['/proc/self/fdinfo/9'])
        log.clear()
        self.assertEqual(port.listdir_dup(), (7, 8, ['0', '7', '8'], False))
        self.assertEqual(log, [('open', '/proc/self/fd', 7), ('dup', 7), ('close', 8),
                               ('listdir', 7), ('close', 7), ('fstat', 8)])


if __name__ == '__main__':
    unittest.main()
