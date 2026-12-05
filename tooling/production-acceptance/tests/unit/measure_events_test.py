"""Stage 2 Task 16b-2: the event owner's measurement hook, BootstrapEventOwner(measure=seal) (contract S11; rulings
S2-R3, S2-R67 R5, R6), over topology_test's NativeKernel: the real NativeEventPort, bound by the real factory over Task
3's injected syscall recorder, behind it a literal Linux 6.8 audit kernel. Records are literal kernel-format byte
strings and every value is a test value; nothing here is native evidence or a receipt.

R6: a measuring owner changes only its held-record handling (the drain's AUDIT_SECCOMP / AUDIT_ANOM_ABEND kill records,
a standalone AUDIT_ANOM_ABEND, the AUDIT_KERNEL record, a SYSCALL record with neither success= nor exit=), which is
recorded instead of terminating; every other site stays terminal, and a latch is measured as its code. Each held-record
test runs the gate owner on the same records as its control.
"""
import ast
import importlib.util
import inspect
import json
from pathlib import Path
import struct
import sys
import textwrap
import time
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


mt = load('measure_test', ROOT / 'tests/unit/measure_test.py')
tf = mt.tt                       # topology_test: NativeKernel, native_owner and the record builders
T = tf.topology                  # topology_test's own topology instance (its TopologyError, its MeasureSeal)
ef = tf.event_port_fixture       # event_port_test: the syscall recorder and netlink builders
DENIED = '^MEASURE_DENIED$'
# The pre-registration AUDIT_GET reply these tests make the kernel give: test values only, never a claim about Linux's
# values (the transcription gives the layout, and pid 0 with no receiver; it does not give the initial failure, backlog
# limit, feature bitmap or backlog wait time).
BEFORE = (0, 1, 1, 0, 0, 64, 0, 0, 127, 60000, 0)
# Task 22f (S2-R102): M09's new keys for the default native install groups (topology_test.native_install_records): the
# AUDIT_SET group's records by kind (SYSCALL, five CONFIG_CHANGE, the AUDIT_EXECVE, EOE, PROCTITLE) and that
# AUDIT_EXECVE's facts; the AUDIT_ADD_RULE group's, with no AUDIT_EXECVE.
M09_EXECVE = {'kinds': [1300, 1305, 1309, 1320, 1327], 'counts': [1, 5, 1, 1, 1], 'execveArgc': 3,
              'execveFields': ['argc', 'a0', 'a1', 'a2'], 'argvMatch': True}
M09_CLEAN = {'kinds': [1300, 1305, 1320, 1327], 'counts': [1, 1, 1, 1], 'execveArgc': None, 'execveFields': None,
             'argvMatch': None}


def measured_owner(kernel=None, *, expected=None, measure=True, before=BEFORE, before_ms=0):
    """(owner, kernel), as topology_test.native_owner builds it, with MEASURE the owner's seal (True: a fresh one) and
    the first AUDIT_GET (the one before the owner's AUDIT_SET) answered with BEFORE's status words, BEFORE_MS later on
    the kernel's clock."""
    if 'measure' not in inspect.signature(T.LinuxBootstrapEventSource.install).parameters:
        raise AssertionError('the event owner measurement hook is absent')
    kernel = kernel or tf.NativeKernel()
    if before is not None:
        answer = kernel.on_send
        def on_send(rec, sent):
            if sent.type == ef.cov('AUDIT_GET') and not any(kind == 'setup' for kind, _ in kernel.sequences):
                kernel.sequences.append(('owner', sent.seq))
                kernel.order.append('health-before')
                kernel.advance(before_ms)
                kernel.queue(sent.fd, ef.nlmsg(ef.cov('AUDIT_GET'), sent.seq, struct.pack('<11I', *before)))
                return
            return answer(rec, sent)
        kernel.on_send = on_send
    port = ef.native_kernel(kernel)
    factory = T.select_native_bootstrap_event_source(ef.composition(2), 'linux', 'aarch64', kernel=port)
    native = factory.bind(ef.role_set(port))
    budget = T.CleanupBudget(clock=tf.Clock((100, 10)))
    seal = T.measure_seal() if measure is True else measure
    with mock.patch.object(T._EVENT_PORT, 'selectors', tf.selector_module(kernel)):
        owner = T.LinuxBootstrapEventSource.install(
            tf.event_binding(), native, budget,
            expected_kills=(tf.alt_entry(),) if expected is None else tuple(expected), measure=seal)
    return owner, kernel


def install_failure(kernel, *, measure=True, expected=None):
    """The owner a failed install carries (its cleanup), and the code."""
    try:
        measured_owner(kernel, measure=measure, expected=expected)
    except T.TopologyError as error:
        return error.cleanup, str(error)
    raise AssertionError('install did not fail')


def held_row(kind, order, **changes):
    """One M07 row of the default records: the kill records' audit_log_task fields (tf.kill_task_text)."""
    task = ['auid', 'uid', 'gid', 'ses', 'pid', 'comm', 'exe', 'sig']
    values = {'auid': '4294967295', 'uid': '10002', 'gid': '10002', 'ses': '4294967295', 'sig': '31'}
    if kind == 1326:
        fields, values = task + ['arch', 'syscall', 'compat', 'ip', 'code'], dict(
            values, arch='c00000b7', syscall=str(tf.KILL_SYSCALL), compat='0', code='0x80000000')
    elif kind == 1701:
        fields, values = task + ['res'], dict(values, res='1')
    else:
        fields, values = ['state', 'audit_enabled', 'res'], {'res': '1'}
    row = {'kind': kind, 'order': order, 'installed': False, 'fields': fields, 'values': values,
           'commDigits': None if kind == 2000 else 1,
           'exe': None if kind == 2000 else '/opt/acceptance/tests/fixtures/alternate-entry',
           'exeKind': None if kind == 2000 else 'PATH', 'parse': None, 'pairDropped': None, 'admitted': True,
           'refusal': None}
    row.update(changes)
    return row


class EventHookTests(unittest.TestCase):
    def test_event_owner_hook_is_sealed_and_mints_nothing(self):
        """S2-R3 (no-mint): anything but a MeasureSeal is MEASURE_DENIED before any audit request; a gate owner never
        answers the hook; a measuring owner's barriers return EventCheckpoints, nothing calls a proof, HANDOFF or key
        builder, and its record holds no bytes, pid, nonce or record text."""
        self.assertTrue(callable(getattr(T.BootstrapEventOwner, 'observe_measurement', None)),
                        'the event owner measurement hook is absent')
        for seal in (object(), type('MeasureSeal', (), {'__slots__': ()})()):   # a look-alike is not the seal
            with self.subTest(seal=type(seal).__name__):
                kernel = tf.NativeKernel()
                with self.assertRaisesRegex(T.TopologyError, DENIED):
                    measured_owner(kernel, measure=seal)
                self.assertEqual(kernel.sequences, [])
        gate, _ = tf.native_owner()
        with self.assertRaisesRegex(T.TopologyError, DENIED):
            gate.observe_measurement()
        made = []
        def refuse(name):
            def call(*args, **kwargs):
                made.append(name)
                raise AssertionError(name)
            return call
        with mock.patch.object(T, 'AdmissionProof', refuse('AdmissionProof')), \
                mock.patch.object(T, 'BootstrapHandoffV1', refuse('BootstrapHandoffV1')), \
                mock.patch.object(T, '_admission_key', refuse('_admission_key')), \
                mock.patch.object(T._CONFINEMENT, 'derive_channel_key', refuse('derive_channel_key')):
            owner, kernel = measured_owner()
            checkpoints = [owner.barrier(), owner.barrier()]
            receipt = owner.stop_owned(2000)
        self.assertEqual(made, [])
        self.assertEqual([type(point) for point in checkpoints], [T.EventCheckpoint] * 2)
        self.assertEqual(receipt['status'], 'STOPPED')
        exported = json.dumps(owner.observe_measurement())
        for leak in ('audit(', 'pid=', 'nonce', 'acceptance-marker', '812', 'proctitle='):
            self.assertNotIn(leak, exported)
        first = owner.observe_measurement()
        first['held'].append('changed')
        self.assertNotEqual(owner.observe_measurement()['held'], first['held'])

    def test_m06_audit_get_before_the_owners_audit_set_and_at_install(self):
        """M06 (C10-22, C10-23): one AUDIT_GET after the audit socket opens and before the owner's AUDIT_SET (the
        status as found), and the install's first health check; the pid word only as a boolean. A refused early
        exchange is recorded as its kind and latches nothing."""
        owner, kernel = measured_owner()
        self.assertEqual(kernel.sequences[:3], [('owner', 3), ('setup', 1), ('setup', 2)])
        words = ('mask', 'enabled', 'failure', 'rateLimit', 'backlogLimit', 'lost', 'backlog', 'featureBitmap',
                 'backlogWaitTime', 'backlogWaitTimeActual')
        value = owner.observe_measurement()
        self.assertEqual(value['statusBefore'], dict(zip(words, BEFORE[:3] + BEFORE[4:]), pidSet=False))
        self.assertEqual(value['statusInstall'], dict(zip(words, (0, 1, 0, 0, 256, 0, 0, 0, 0, 0)),
                                                      pidIsReceiver=True))
        error = ef.nlmsg(ef.cov('NLMSG_ERROR'), 3, struct.pack('<i16s', -1, b'\0' * 16))
        kernel = tf.NativeKernel()
        answer = kernel.on_send
        def refusing(rec, sent):
            if sent.type == ef.cov('AUDIT_GET') and not kernel.sequences:
                kernel.sequences.append(('owner', sent.seq))
                kernel.queue(sent.fd, error)
                return
            return answer(rec, sent)
        kernel.on_send = refusing
        owner, kernel = measured_owner(kernel, before=None)
        value = owner.observe_measurement()
        # Task 17 checkpoint review m1: a refused exchange records its kind and errno (null: the owner refused it).
        self.assertEqual((value['statusBefore'], value['latched']),
                         ({'kind': 'AUDIT_GET_DENIED', 'errno': None}, None))
        self.assertTrue(owner._installed)

    def test_m06_a_failed_early_audit_get_latches_nothing_and_the_install_goes_on_as_the_gates(self):
        """Task 17 checkpoint review m1 (ruling S2-R74): M06's AUDIT_GET is the measurement's, not the gate's. However
        it fails at the port (the sendto refused, no reply inside the R4 window, a receive the port refuses: ENOBUFS,
        a sender other than the kernel), it latches neither the port nor the owner and the install does not fail:
        M06 records its kind and errno (null without one), and the install, a barrier and the stop then run exactly
        as a gate owner's do: the same kernel order and, apart from the exchange's own calls, the same port calls."""
        gate, gate_kernel = tf.native_owner()
        gate.barrier()
        self.assertEqual(gate.stop_owned(2000)['status'], 'STOPPED')
        gate_names = [call.name for call in gate_kernel.calls]
        first = gate_names.index('sendto')            # the gate's first send is its AUDIT_SET
        enobufs = ef.cov('ENOBUFS')
        def refuse(kernel, sent): raise OSError(enobufs, 'injected sendto failure')
        def drop(kernel, sent): return None
        def overrun(kernel, sent): kernel.queue(sent.fd, enobufs)
        def foreign(kernel, sent):
            kernel.queue(sent.fd, (777, 0, ef.nlmsg(ef.cov('AUDIT_GET'), sent.seq, struct.pack('<11I', *BEFORE))))
        for name, action, expected in (
                ('the sendto refused', refuse, {'kind': 'AUDIT_GET_SEND_DENIED', 'errno': None}),
                ('no reply inside the window', drop, {'kind': 'AUDIT_GET_NO_REPLY', 'errno': None}),
                ('ENOBUFS on the receive', overrun, {'kind': 'AUDIT_GET_RECEIVE_DENIED', 'errno': enobufs}),
                ('a sender other than the kernel', foreign, {'kind': 'AUDIT_GET_RECEIVE_DENIED', 'errno': None})):
            with self.subTest(case=name):
                kernel = tf.NativeKernel()
                answer = kernel.on_send
                def on_send(rec, sent, kernel=kernel, answer=answer, action=action):
                    if sent.type == ef.cov('AUDIT_GET') and not kernel.sequences:
                        kernel.sequences.append(('owner', sent.seq))
                        return action(kernel, sent)
                    return answer(rec, sent)
                kernel.on_send = on_send
                try:
                    owner, kernel = measured_owner(kernel, before=None)
                except T.TopologyError as error:
                    self.fail('the install failed %s: the measure-only AUDIT_GET latched' % error)
                value = owner.observe_measurement()
                self.assertEqual((value['statusBefore'], value['latched'], owner.latched_code()), (expected, None, None))
                self.assertTrue(owner._installed)
                self.assertIs(type(value['installMs']), int)
                owner.barrier()
                self.assertEqual(owner.stop_owned(2000)['status'], 'STOPPED')
                self.assertEqual(kernel.order, gate_kernel.order)
                names = [call.name for call in kernel.calls]
                own = names[first:first + len(names) - len(gate_names)]
                self.assertEqual(names[:first] + names[first + len(own):], gate_names)
                self.assertEqual((own[:1], own[1:].count('sendto')), (['sendto'], 0))
        # The cost left (contract S11): a reply later than the window stays queued, and the gate path's next read (the
        # AUDIT_SET acknowledgement drain) refuses it as any unexpected record, so the install fails closed.
        kernel, late = tf.NativeKernel(), []
        answer = kernel.on_send
        def on_send(rec, sent):
            if sent.type == ef.cov('AUDIT_GET') and not kernel.sequences:
                kernel.sequences.append(('owner', sent.seq))
                late.append(ef.nlmsg(ef.cov('AUDIT_GET'), sent.seq, struct.pack('<11I', *BEFORE)))
                return None
            if late and sent.type == ef.cov('AUDIT_SET'):
                kernel.queue(sent.fd, late.pop())
            return answer(rec, sent)
        kernel.on_send = on_send
        with self.assertRaisesRegex(T.TopologyError, '^EVENT_SETUP_DENIED$') as caught:
            measured_owner(kernel, before=None)
        owner = caught.exception.cleanup
        self.assertEqual(owner.observe_measurement()['statusBefore'], {'kind': 'AUDIT_GET_NO_REPLY', 'errno': None})
        owner.stop_owned(2000)

    def test_m06_records_read_before_its_reply_are_held_for_the_gate_path(self):
        """Task 17 checkpoint review m1: a record the measure-only exchange reads before its reply is not the
        measurement's. It is held, in arrival order, for the gate path's next read, so the owner handles it as it
        would without the exchange: the AUDIT_KERNEL record arriving with the AUDIT_GET instead of after AUDIT_SET
        gives the same held rows as the default run, and the status is still read."""
        default, _ = measured_owner()
        kernel = tf.NativeKernel(held=tf.kill_pair(812))
        answer = kernel.on_send
        def on_send(rec, sent):
            if sent.type == ef.cov('AUDIT_GET') and not kernel.sequences:
                kernel.sequences.append(('owner', sent.seq))
                kernel.queue(sent.fd, tf.audit_kernel_record(1),
                             ef.nlmsg(ef.cov('AUDIT_GET'), sent.seq, struct.pack('<11I', *BEFORE)))
                return
            return answer(rec, sent)
        kernel.on_send = on_send
        owner, kernel = measured_owner(kernel, before=None)
        value, expected = owner.observe_measurement(), default.observe_measurement()
        self.assertEqual(value['held'], expected['held'])
        self.assertEqual((value['statusBefore'], value['latched']), (expected['statusBefore'], None))

    def test_the_ports_measure_exchange_runs_only_before_the_setup_requests(self):
        """Task 17 checkpoint review m1: NativeEventPort.measure_audit_status answers only on a live port whose AUDIT
        source is open and that has sent no setup request (so before AUDIT_SET registers the receiver), at a valid
        sequence. Any other call is MEASURE_DENIED before any syscall and latches nothing; the gate's own requests
        then run as before."""
        error = ef.topology.TopologyError
        port, rec, owners, _ = ef.opened()
        self.assertTrue(callable(getattr(port, 'measure_audit_status', None)), 'the measure-only exchange is absent')
        rec.on_send = ef.answering
        audit = owners['AUDIT']
        for name, source, sequence in (('another source', owners['ROUTE'], 1), ('no source', None, 1),
                                       ('sequence 0', audit, 0), ('a sequence past u32', audit, 2 ** 32),
                                       ('a text sequence', audit, '1')):
            with self.subTest(refused=name):
                with self.assertRaisesRegex(error, '^MEASURE_DENIED$'):
                    port.measure_audit_status(source, sequence)
                self.assertEqual(rec.calls, [])
        raw, kind, errno = port.measure_audit_status(audit, 1)
        self.assertEqual((struct.unpack_from('<IHHII', raw)[1:4:2], kind, errno), ((ef.cov('AUDIT_GET'), 1), None, None))
        port.install_audit_rule(audit, b'rule')
        rec.calls.clear()
        with self.assertRaisesRegex(error, '^MEASURE_DENIED$'):
            port.measure_audit_status(audit, 2)
        self.assertEqual(rec.calls, [])
        self.assertEqual(len(port.audit_request(audit, 'HEALTH', 3)), 1)
        # A port the gate's own failure latched answers nothing either.
        port, rec, owners, _ = ef.opened()
        self.assertRaisesRegex(error, '^EVENT_SOURCE_TERMINAL$', port.audit_request, owners['AUDIT'], 'HEALTH', 1)
        rec.calls.clear()
        with self.assertRaisesRegex(error, '^MEASURE_DENIED$'):
            port.measure_audit_status(owners['AUDIT'], 2)
        self.assertEqual(rec.calls, [])

    def test_m07_held_records_recorded_sanitized_with_pair_pid_equality(self):
        """M07 (X1; S2-R67 R6): the AUDIT_KERNEL record and the kill pair, in arrival order, as sanitized rows: field
        names, the fixed-literal values, the comm digit count, exe as a literal path, whether the gate's handling
        admitted it; and whether the adjacent pair shares a pid. Never the pid, the record text or ip=."""
        owner, kernel = measured_owner()
        value = owner.observe_measurement()
        self.assertEqual(value['held'], [held_row(2000, 1), held_row(1326, 2), held_row(1701, 3)])
        self.assertEqual(value['pairSamePid'], [True])
        self.assertNotIn('0x400080', json.dumps(value))   # ip= is never kept

    def test_m07_a_pair_the_gate_refuses_is_recorded_and_the_run_measures_on(self):
        """R6: a kill pair with two pids is ROLE_ABNORMAL_END for the gate (control). Measuring, both records are
        kept, the second refused with that code, the pair recorded as not sharing a pid; the unmatched expectation then
        fails the drain's close (EVENT_INSTALL_INCOMPLETE: not a held-record site), and that latch is measured."""
        held = [tf.audit_kernel_record(1), tf.seccomp_record(700, pid=812), tf.abend_record(701, pid=813)]
        self.assertEqual(tf.native_install_code(held=held), 'ROLE_ABNORMAL_END')
        owner, code = install_failure(tf.NativeKernel(held=held))
        value = owner.observe_measurement()
        self.assertEqual(code, 'EVENT_INSTALL_INCOMPLETE')
        # The 1701 is refused; the open pair stays until the next record, whose pair check drops it (recorded, I1).
        self.assertEqual(value['held'], [held_row(2000, 1), held_row(1326, 2, pairDropped='ROLE_ABNORMAL_END'),
                                         held_row(1701, 3, admitted=False, refusal='ROLE_ABNORMAL_END')])
        self.assertEqual((value['pairSamePid'], value['latched']), ([False], 'EVENT_INSTALL_INCOMPLETE'))

    def test_m07_a_standalone_abend_after_the_drain_is_recorded_not_terminal(self):
        """R6: after the drain closed, an AUDIT_ANOM_ABEND (a crash anywhere, P86(c)) ends the gate's run (control);
        a measuring owner records it, refused ROLE_ABNORMAL_END, and its barrier completes. So does an AUDIT_KERNEL
        record that is not the first."""
        gate, kernel = tf.native_owner()
        kernel.queue(kernel.audit_fd(), tf.audit_anom_abend(950, pid=501))
        with self.assertRaisesRegex(T.TopologyError, '^ROLE_ABNORMAL_END$'):
            gate.barrier()
        owner, kernel = measured_owner()
        kernel.queue(kernel.audit_fd(), tf.audit_anom_abend(950, pid=501), tf.audit_kernel_record(951))
        self.assertIs(type(owner.barrier()), T.EventCheckpoint)
        value = owner.observe_measurement()
        late = value['held'][3:]
        self.assertEqual([(row['kind'], row['installed'], row['admitted'], row['refusal']) for row in late],
                         [(1701, True, False, 'ROLE_ABNORMAL_END'), (2000, True, False, 'EVENT_SOURCE_TERMINAL')])
        self.assertEqual((late[0]['values']['sig'], late[0]['commDigits'], late[0]['exeKind']), ('11', None, 'PATH'))
        self.assertEqual(value['latched'], None)

    def test_m08_install_and_drain_close_durations(self):
        """M08 (C10-26): the install steps' and the drain close's times from _install's start on the event clock; the
        drain closes at marker 1's record, here 7 ms after the steps."""
        kernel = tf.NativeKernel()
        kernel.marker_delay[1] = 7
        owner, kernel = measured_owner(kernel)
        value = owner.observe_measurement()
        self.assertEqual(value['drainCloseMs'] - value['installMs'], 7)
        self.assertGreaterEqual(value['installMs'], 0)

    def test_m09_install_group_syscall_arguments_items_proctitle_and_exit(self):
        """M09 (C10-28): each install group as it closes: its request (0 AUDIT_SET, 1 AUDIT_ADD_RULE), its
        CONFIG_CHANGE count, its SYSCALL's a0-a3 text, items and exit, and its PROCTITLE's length; and (Task 22f)
        closed, its records' counts by kind (EOE included) and the AUDIT_SET group's one admitted AUDIT_EXECVE: argc 3,
        its field names, and a0-a2 matching the owner's argv. Task 23 (S2-R107 D5): the admitted groups carry the
        owner's own sendto (a0 its audit descriptor, a2 = exit, a3 its flags) and its own command line as PROCTITLE (here this
        process's, measured by length only)."""
        owner, _ = measured_owner()
        body = tf.audit_proctitle_body(sys.orig_argv)[len('proctitle='):]
        hexed = not body.startswith('"')
        common = {'a0': '%x' % tf.NATIVE_AUDIT_FD, 'a1': '0', 'a3': tf.A3_NO_FLAGS, 'items': 0, 'per': None,
                  'success': 'yes',
                  'parse': None, 'proctitleBytes': len(bytes.fromhex(body)) if hexed else len(body) - 2,
                  'proctitleHex': hexed, 'closed': True}
        self.assertEqual(owner.observe_measurement()['installGroups'],
                         [dict(common, install=0, configs=5, exit=tf.SET_REQUEST_BYTES,
                               a2='%x' % tf.SET_REQUEST_BYTES, **M09_EXECVE),
                          dict(common, install=1, configs=1, exit=tf.RULE_REQUEST_BYTES,
                               a2='%x' % tf.RULE_REQUEST_BYTES, **M09_CLEAN)])

    def test_m10_marker_round_trip_per_barrier(self):
        """M10 (C10-34, F3): each marker's send-to-record time and where it ran: marker 1 closes the drain, each
        barrier sends two, the stop's final fence one more."""
        kernel = tf.NativeKernel()
        kernel.marker_delay.update({1: 3, 2: 4, 3: 5, 4: 6})
        owner, kernel = measured_owner(kernel)
        owner.barrier()
        owner.stop_owned(2000)
        self.assertEqual(owner.observe_measurement()['markers'],
                         [{'marker': 1, 'during': 'INSTALL', 'barrier': None, 'ms': 3},
                          {'marker': 2, 'during': 'BARRIER', 'barrier': 1, 'ms': 4},
                          {'marker': 3, 'during': 'BARRIER', 'barrier': 1, 'ms': 5},
                          {'marker': 4, 'during': 'FINAL', 'barrier': None, 'ms': 6}])

    def wait_for(self, predicate):
        deadline = time.monotonic() + 5
        while not predicate() and time.monotonic() < deadline:
            time.sleep(0.002)
        return predicate()

    def test_m11_cadence_intervals_and_lock_holds(self):
        """M11 (C10-33; Task 4 M5): each health check's caller and its interval since the previous one, the cadence's
        own checks included, and the owner lock's holds per method ([holds, longest, sum] in ms)."""
        owner, kernel = measured_owner()
        owner.start_cadence()
        for step in range(1, 3):
            kernel.advance(60)
            self.assertTrue(self.wait_for(lambda: owner._last_health == kernel.ms), step)
        owner.barrier()
        owner.stop_owned(2000)
        value = owner.observe_measurement()
        self.assertEqual([row for row in value['health'] if row[0] == 'CADENCE'], [['CADENCE', 60], ['CADENCE', 60]])
        self.assertEqual(value['health'][0], ['INSTALL', None])
        self.assertEqual([row[0] for row in value['health']][-2:], ['FINAL', 'FINAL'])
        self.assertIn('BARRIER', [row[0] for row in value['health']])
        holds = {row[0]: row[1:] for row in value['lockHolds']}
        self.assertEqual((holds['barrier'][0], holds['stop_owned'][0], holds['start_cadence'][0]), (1, 1, 1))
        self.assertGreaterEqual(holds['_cadence_tick'][0], 2)
        self.assertTrue(all(len(row) == 4 and row[2] <= row[3] for row in value['lockHolds']))

    def test_m25_a_syscall_record_with_neither_success_nor_exit_is_recorded_not_terminal(self):
        """M25 (C10-29): a role's SYSCALL record with neither success= nor exit= (logged on the task-exit path) ends the
        gate's run (control); measuring, it is recorded (its syscall number, per= and items, and the gate's verdict on
        the rest of its handling: admitted) and kept as a failed syscall, so its group closes and the barrier
        completes."""
        def records(kernel):
            native = types.SimpleNamespace(message=lambda source, raw: raw)
            return tf.audit_group(native, 960, 201, pid=500, ppid=1, success=None)
        gate, kernel = tf.native_owner()
        kernel.queue(kernel.audit_fd(), *records(kernel))
        with self.assertRaisesRegex(T.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            gate.barrier()
        owner, kernel = measured_owner()
        kernel.queue(kernel.audit_fd(), *records(kernel))
        self.assertIs(type(owner.barrier()), T.EventCheckpoint)
        self.assertEqual(owner.observe_measurement()['killedInSyscall'],
                         [{'syscall': 201, 'per': None, 'items': 0, 'admitted': True, 'refusal': None}])

    # --- the 16b-2 audit-format transcription (R13 rows in contract S11; ruling S2-R70) ----------------------------
    def test_m07_reads_a_held_record_as_transcribed(self):
        """audit_log_task (auditsc.c:2955-2963): a raw " subj=%s" (LSM context; its characters not transcribed) may
        follow ses=, so a held record carrying it keeps its field names only, refused SUBJ_UNTRANSCRIBED, with no value
        and no pid comparison; exe is a quoted path, UPPERCASE hex when the path holds a space, a quote or a
        non-printable byte (audit.c:2098, :2052), or the unquoted (null) (audit.c:2225)."""
        # A context with a space and a field-like word: the splitter would read a second uid= from it.
        text = tf.seccomp_record(700, pid=812)[16:].replace(b' ses=4294967295 ',
                                                            b' ses=4294967295 subj=unconfined uid=0 ', 1)
        subj = tf.audit_nlmsg(1326, text)
        held = [tf.audit_kernel_record(1), subj, tf.abend_record(701, pid=812)]
        owner, code = install_failure(tf.NativeKernel(held=held))
        rows = owner.observe_measurement()['held']
        self.assertEqual((rows[1].get('parse'), rows[1]['values'], rows[1]['exe'], rows[1]['admitted']),
                         ('SUBJ_UNTRANSCRIBED', {}, None, False))
        self.assertEqual(rows[1]['fields'], ['auid', 'uid', 'gid', 'ses'])   # only the names before subj (m1)
        self.assertEqual(owner.observe_measurement()['pairSamePid'], [])
        hexed = '"/opt/acceptance/tests/fixtures/alternate entry"'.encode('ascii').hex().upper()
        for exe, kind in ((hexed, 'HEX'), ('(null)', 'NULL'), ('"<too_long>"', 'OTHER')):
            with self.subTest(exe=kind):
                held = [tf.audit_kernel_record(1), tf.seccomp_record(700, pid=812, exe=exe),
                        tf.abend_record(701, pid=812, exe=exe)]
                # Task 23 (S2-R107 D4): the kill pair's exe is the expectation's sample path, so any other is
                # ROLE_ABNORMAL_END for the gate (control). Measuring, M07 still reads both records as transcribed, the
                # gate's refusal of each record is recorded (both must carry the path), and the unmatched expectation
                # fails the drain's close (as R6's pair).
                self.assertEqual(tf.native_install_code(held=held), 'ROLE_ABNORMAL_END')
                owner, code = install_failure(tf.NativeKernel(held=held))
                self.assertEqual(code, 'EVENT_INSTALL_INCOMPLETE')
                rows = owner.observe_measurement()['held'][1:3]
                self.assertEqual([(row['exeKind'], row['exe']) for row in rows], [(kind, None)] * 2)
                self.assertEqual([(row['admitted'], row['refusal']) for row in rows],
                                 [(False, 'ROLE_ABNORMAL_END')] * 2)

    def test_m09_reads_the_syscall_prefix_with_per_and_the_proctitle_cap(self):
        """audit_log_exit's prefix (auditsc.c:1693-1708) with its optional " per=%lx" between syscall= and success=; only
        the prefix is read, never audit_log_task_info's ppid=/pid=, raw tty= or key= after items=. PROCTITLE is at most
        128 cmdline bytes (auditsc.c:81): longer hex is not a PROCTITLE, and the quoted fallback "(null)" (:1603) is 6
        bytes of text. Task 23 (S2-R107 D5): the gate refuses each of these in an install group (per= at its SYSCALL, a
        PROCTITLE that is not the owner's command line at its PROCTITLE), so each is read from the AUDIT_SET group's row
        as it stood at that latch."""
        def syscall(serial, exit_code, per):
            return tf.audit_nlmsg(1300, ('audit(1.000:%d): arch=c00000b7 syscall=206%s success=yes exit=%d a0=%x '
                                         'a1=ffffd8a0 a2=%x a3=%s items=0 ppid=1 pid=1 auid=4294967295 uid=0 gid=0 '
                                         'euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 '
                                         'comm="bootstrap" exe="/opt/acceptance/runtime/python/bin/python3" key=(null)'
                                         % (serial, '' if per is None else ' per=' + per, exit_code,
                                            tf.NATIVE_AUDIT_FD, exit_code, tf.A3_NO_FLAGS)).encode('ascii'))
        def set_group(title, per=None):
            serial = tf.INSTALL_SET_SERIAL
            return ([tf.audit_config_change(serial, body) for body in tf.install_set_bodies(tf.RECEIVER_PID)]
                    + [syscall(serial, tf.SET_REQUEST_BYTES, per), tf.stale_execve(serial),   # Task 22f: PID 1's AUDIT_EXECVE
                       tf.audit_nlmsg(1327, ('audit(1.000:%d): %s' % (serial, title)).encode('ascii')),
                       tf.audit_eoe(serial)])
        common = {'install': 0, 'configs': 5, 'a0': '%x' % tf.NATIVE_AUDIT_FD, 'a1': 'ffffd8a0',
                  'a2': '%x' % tf.SET_REQUEST_BYTES, 'a3': tf.A3_NO_FLAGS, 'items': 0, 'success': 'yes',
                  'exit': tf.SET_REQUEST_BYTES, 'parse': None, 'closed': False}
        for name, title, per, facts, at in (
                ('per', tf.audit_proctitle_body(sys.orig_argv), '8',
                 dict(per='8', proctitleBytes=None, proctitleHex=None), ('_install_send_fields', 1300)),
                ('hex over the cap', 'proctitle=' + '41' * 129, None,
                 dict(per=None, proctitleBytes=None, proctitleHex=False), ('_install_proctitle', 1327)),
                ('quoted (null)', 'proctitle="(null)"', None,
                 dict(per=None, proctitleBytes=6, proctitleHex=False), ('_install_proctitle', 1327))):
            with self.subTest(case=name):
                owner, code = install_failure(tf.NativeKernel(groups=set_group(title, per)))
                value = owner.observe_measurement()
                self.assertEqual(code, 'AUDIT_CONFIG_CHANGED')
                row = value['installGroups'][0]
                self.assertEqual({key: row[key] for key in list(common) + list(facts)}, dict(common, **facts))
                self.assertEqual((value['latchedAt']['method'], value['latchedAt']['kind']), at)

    def test_m25_reads_only_the_fixed_prefix(self):
        """A task-exit SYSCALL record (return_valid AUDITSC_INVALID, auditsc.c:1697, :1843-1850) has no success=/exit=
        in its prefix; text after items= (here a raw tty=%s holding "exit=0", its characters not transcribed) is never
        read, so it is still M25's, with its per= and items. The gate refuses it (control)."""
        record = tf.audit_nlmsg(1300, ('audit(1.000:970): arch=c00000b7 syscall=201 per=8 a0=3 a1=0 a2=0 a3=0 '
                                       'items=0 ppid=1 pid=500 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 '
                                       'egid=0 sgid=0 fsgid=0 tty=pts0 exit=0 ses=4294967295 comm="node" '
                                       'exe="/opt/acceptance/runtime/node/bin/node" key=(null)').encode('ascii'))
        records = [record, tf.audit_nlmsg(1327, b'audit(1.000:970): proctitle="node"'), tf.audit_eoe(970)]
        gate, kernel = tf.native_owner()
        kernel.queue(kernel.audit_fd(), *records)
        with self.assertRaisesRegex(T.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            gate.barrier()
        owner, kernel = measured_owner()
        kernel.queue(kernel.audit_fd(), *records)
        try:
            owner.barrier()
        except T.TopologyError as error:
            self.fail('the measuring barrier failed: %s' % error)
        self.assertEqual(owner.observe_measurement()['killedInSyscall'],
                         [{'syscall': 201, 'per': '8', 'items': 0, 'admitted': True, 'refusal': None}])

    # --- fix round 1 (ruling S2-R71) -------------------------------------------------------------------------------
    def test_m07_a_record_between_a_kill_pairs_halves_is_the_gates_refusal(self):
        """I1: while a kill pair is open the gate's own pair check runs first, so `admitted` is the gate's verdict. The
        reviewer's probe (AUDIT_KERNEL, AUDIT_SECCOMP pid 812, AUDIT_SECCOMP pid 813, AUDIT_ANOM_ABEND pid 813) is
        ROLE_ABNORMAL_END for the gate (control); measuring, the second AUDIT_SECCOMP is refused with that code, the
        open pair's row records the drop (pairDropped), and the AUDIT_ANOM_ABEND, finding no pair open, is refused too.
        A non-held record between the halves (the install groups) is ROLE_ABNORMAL_END for the gate (control);
        measuring, the drop is recorded and the groups are handled as with no pair open. The unmet expectation then
        fails the drain's close (measured as its code)."""
        held = [tf.audit_kernel_record(1), tf.seccomp_record(700, pid=812), tf.seccomp_record(702, pid=813),
                tf.abend_record(703, pid=813)]
        self.assertEqual(tf.native_install_code(held=held), 'ROLE_ABNORMAL_END')
        owner, code = install_failure(tf.NativeKernel(held=held))
        value = owner.observe_measurement()
        self.assertEqual([(row['kind'], row['order'], row['admitted'], row['refusal'], row.get('pairDropped'))
                          for row in value['held']],
                         [(2000, 1, True, None, None), (1326, 2, True, None, 'ROLE_ABNORMAL_END'),
                          (1326, 3, False, 'ROLE_ABNORMAL_END', None), (1701, 4, False, 'ROLE_ABNORMAL_END', None)])
        self.assertEqual((code, value['latched']), ('EVENT_INSTALL_INCOMPLETE', 'EVENT_INSTALL_INCOMPLETE'))
        groups = list(tf.native_install_records()) + [tf.abend_record(701, pid=812)]
        held = [tf.audit_kernel_record(1), tf.seccomp_record(700, pid=812)]
        self.assertEqual(tf.native_install_code(held=held, groups=groups), 'ROLE_ABNORMAL_END')
        owner, code = install_failure(tf.NativeKernel(held=held, groups=groups))
        value = owner.observe_measurement()
        self.assertEqual([(row['kind'], row['admitted'], row['refusal'], row.get('pairDropped'))
                          for row in value['held']],
                         [(2000, True, None, None), (1326, True, None, 'ROLE_ABNORMAL_END'),
                          (1701, False, 'ROLE_ABNORMAL_END', None)])
        self.assertEqual([group['install'] for group in value['installGroups']], [0, 1])
        self.assertEqual(value['latched'], 'EVENT_INSTALL_INCOMPLETE')

    def test_m25_record_refused_with_the_gates_code_when_its_handling_would_latch(self):
        """I2 (S2-R70, S2-R71): every check in an M25 record's handling is non-latching and recorded with the gate's
        code. The reviewer's case, a task-exit SYSCALL record from pid 999 (no role), is EVENT_SOURCE_TERMINAL for the
        gate (control); measuring, its M25 row is refused with that code. Its group then closes with no syscall, which
        is not a held-record site, so the EOE latches (measured as its code)."""
        native = types.SimpleNamespace(message=lambda source, raw: raw)
        records = tf.audit_group(native, 963, 201, pid=999, ppid=1, success=None)
        gate, kernel = tf.native_owner()
        kernel.queue(kernel.audit_fd(), *records)
        with self.assertRaisesRegex(T.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            gate.barrier()
        owner, kernel = measured_owner()
        kernel.queue(kernel.audit_fd(), *records)
        with self.assertRaisesRegex(T.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()
        value = owner.observe_measurement()
        self.assertEqual([(row['syscall'], row.get('admitted'), row.get('refusal'))
                          for row in value['killedInSyscall']], [(201, False, 'EVENT_SOURCE_TERMINAL')])
        self.assertEqual(value['latched'], 'EVENT_SOURCE_TERMINAL')

    def test_m08_excludes_the_measure_only_audit_get(self):
        """m2: M06's extra AUDIT_GET is timed on its own (statusBeforeMs) and left out of M08's install and drain-close
        times, which are the gate's. Here the early exchange takes 5 ms more on the event clock (test values)."""
        def run(delay):
            owner, _ = measured_owner(before_ms=delay)
            return owner.observe_measurement()
        quick, slow = run(0), run(5)
        self.assertEqual((slow.get('statusBeforeMs'), quick.get('statusBeforeMs')), (5, 0))
        self.assertEqual((slow['installMs'], slow['drainCloseMs']), (quick['installMs'], quick['drainCloseMs']))

    def test_an_absent_field_reports_null(self):
        """m3: an adjacent kill pair whose records carry no pid= reports null in pairSamePid, never True; a held record
        with no exe= (AUDIT_KERNEL) reports exeKind null, apart from an unrecognised exe (OTHER)."""
        def without_pid(record):
            return tf.audit_nlmsg(int.from_bytes(record[4:6], 'little'), record[16:].replace(b' pid=812', b''))
        held = [tf.audit_kernel_record(1), without_pid(tf.seccomp_record(700, pid=812)),
                without_pid(tf.abend_record(701, pid=812))]
        owner, _ = install_failure(tf.NativeKernel(held=held))
        value = owner.observe_measurement()
        self.assertEqual(value['pairSamePid'], [None])
        self.assertEqual([row['exeKind'] for row in value['held']], [None, 'PATH', 'PATH'])

    def test_the_retry_after_a_dropped_pair_repeats_no_state_change(self):
        """I1's retry (fix round 1 concern 1): after the gate's pair check refuses a non-held record, _measure_audit
        handles it once more with only _audit_records restored. That is sound only while nothing before the pair check
        changes state but that count. So _audit_record's statements before the check store only self._audit_records
        and call only the parse, its terminal exits, the serial's reading and the measuring hook. _measure_held's
        non-held path before its pair-check return stores only measure.last_kill (reset, so idempotent) and (Task 22f)
        measure.handling, latchedAt's (kind, stream order), which the retry sets to the same pair because _audit_records is
        restored, and calls only the field split. An edit there fails this test, so its effect on the retry is reviewed."""
        def before(method, check, held_test=None):
            body = ast.parse(textwrap.dedent(inspect.getsource(method))).body[0].body
            index = [i for i, stmt in enumerate(body) if isinstance(stmt, ast.If) and ast.unparse(stmt.test) == check]
            self.assertEqual(len(index), 1, check)
            kept = []
            for stmt in body[:index[0]]:
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                    continue                                          # the docstring
                kept.extend(stmt.orelse if held_test and isinstance(stmt, ast.If)
                            and ast.unparse(stmt.test) == held_test else [stmt])
            nodes = [node for stmt in kept for node in ast.walk(stmt)]
            stores = [ast.unparse(node) for node in nodes
                      if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, ast.Store)]
            calls = sorted({ast.unparse(node.func) for node in nodes if isinstance(node, ast.Call)})
            return stores, calls
        self.assertEqual(before(T.BootstrapEventOwner._audit_record, 'self._kill_open is not None and kind != 1701'),
                         (['self._audit_records'], ['_parse_event_nlmsg', 'int', 'match.end', 'match.group',
                                                    'payload.decode', 're.search', 'self._measure_held',
                                                    'self._terminate']))
        self.assertEqual(before(T.BootstrapEventOwner._measure_held, 'kind != 1701 and self._kill_open is not None',
                                'kind in (1326, 1701, 2000)'),
                         (['measure.handling', 'measure.last_kill'], ['_AUDIT_FIELD.findall', 'dict']))

    def test_other_sites_stay_terminal_in_measure_mode_and_the_latch_is_measured(self):
        """R6: drift, loss, the rule list, a missing marker, a configuration change after install and a record from an
        unknown pid stay terminal for a measuring owner, each with the gate's code, which its record then shows."""
        native = types.SimpleNamespace(message=lambda source, raw: raw)
        def route(owner, kernel):
            fd = next(fd for fd, protocol in kernel.kinds.items() if protocol == ef.cov('NETLINK_ROUTE'))
            kernel.queue(fd, T._event_nlmsg(16, 0, b'\0' * 16))
        def lost(owner, kernel): kernel.lost = 1
        def rules(owner, kernel):
            original, answer = tf.coverage_audit_rule, kernel.on_send
            def changed(rec, sent):
                if sent.type == ef.cov('AUDIT_LIST_RULES'):
                    rule = bytearray(original()); rule[4] ^= 1
                    kernel.queue(sent.fd, ef.nlmsg(ef.cov('AUDIT_LIST_RULES'), sent.seq, bytes(rule),
                                                   flags=ef.cov('NLM_F_MULTI')),
                                 ef.nlmsg(ef.cov('NLMSG_DONE'), sent.seq, flags=ef.cov('NLM_F_MULTI')))
                    return
                return answer(rec, sent)
            kernel.on_send = changed
        def marker(owner, kernel): kernel.marker_mode[2] = 'drop'
        def config(owner, kernel):
            kernel.queue(kernel.audit_fd(), tf.audit_config_change(961, tf.INSTALL_RULE_BODIES[0]))
        def stranger(owner, kernel):
            kernel.queue(kernel.audit_fd(), *tf.audit_group(native, 962, 201, pid=999, ppid=1))
        for name, inject, code in (('drift', route, 'EVENT_DRIFT'), ('loss', lost, 'EVENT_SOURCE_TERMINAL'),
                                   ('rules', rules, 'AUDIT_RULES_DENIED'), ('marker', marker, 'EVENT_SOURCE_TERMINAL'),
                                   ('config change', config, 'AUDIT_CONFIG_CHANGED'),
                                   ('unknown pid', stranger, 'EVENT_SOURCE_TERMINAL')):
            with self.subTest(site=name):
                owner, kernel = measured_owner()
                inject(owner, kernel)
                with self.assertRaisesRegex(T.TopologyError, '^' + code + '$'):
                    owner.barrier()
                self.assertEqual(owner.observe_measurement()['latched'], code)


# Task 22f: a test value for the owner's argv, distinctive so that its absence from every record can be checked.
MARKED_ARGV = ['/opt/zz-argv-marker/python3', '-I', '-B', '/opt/acceptance/guest/confinement.py', 'bootstrap']


class InstallExecveMeasureTests(unittest.TestCase):
    """Task 22f (ruling S2-R102; contract S11): the measure-only detail for the AUDIT_SET group's AUDIT_EXECVE. M09
    rows from an install group's claim, with counts by kind and the first AUDIT_EXECVE's argc, field names and argv
    match; latchedAt beside each latched. Integers, booleans and fixed tokens only, under the MeasureSeal; the gate
    never runs these hooks. Test values only."""

    def measured(self, groups, *, argv=MARKED_ARGV):
        """(owner, code) for a measuring owner over GROUPS, with ARGV the owner's argv: code None when it installed."""
        with mock.patch.object(T.sys, 'orig_argv', list(argv)):
            try:
                owner, _ = measured_owner(tf.NativeKernel(groups=groups))
            except T.TopologyError as error:
                return error.cleanup, str(error)
        return owner, None

    def test_latched_at_names_the_site_the_record_kind_and_its_order(self):
        """Orders count audit records: the held AUDIT_KERNEL record and kill pair are 1-3, then the AUDIT_SET group's
        five CONFIG_CHANGE (4-8), SYSCALL (9), AUDIT_EXECVE (10), PROCTITLE (11) and EOE (12), then the AUDIT_ADD_RULE
        group's."""
        argv = MARKED_ARGV[:3]
        rule_execve = tf.install_group(tf.INSTALL_RULE_SERIAL, tf.INSTALL_RULE_BODIES, pid=tf.RECEIVER_PID,
                                       exit_code=tf.RULE_REQUEST_BYTES, extra=[tf.stale_execve(tf.INSTALL_RULE_SERIAL, argv)],
                                       argv=MARKED_ARGV)
        owner, code = self.measured(list(tf.native_install_records(argv=argv, proctitle_argv=MARKED_ARGV))[:9]
                                    + rule_execve)
        value = owner.observe_measurement()
        self.assertEqual((code, value['latched'], value['latchedAt']),
                         ('AUDIT_CONFIG_CHANGED', 'AUDIT_CONFIG_CHANGED',
                          {'method': '_install_execve', 'kind': 1309, 'order': 15}))
        self.assertEqual([(row['install'], row['closed'], row['kinds'], row['counts'], row['execveArgc'],
                           row['execveFields'], row['argvMatch']) for row in value['installGroups']],
                         [(0, True, [1300, 1305, 1309, 1320, 1327], [1, 5, 1, 1, 1], 3, ['argc', 'a0', 'a1', 'a2'], True),
                          (1, False, [1300, 1305, 1309], [1, 1, 1], 3, ['argc', 'a0', 'a1', 'a2'], True)])
        # Required natively and absent: the AUDIT_SET group's close latches, at its EOE.
        owner, code = self.measured(tf.kernel_install_records(tf.RECEIVER_PID, proctitle_argv=MARKED_ARGV))
        value = owner.observe_measurement()
        self.assertEqual((code, value['latchedAt']),
                         ('AUDIT_CONFIG_CHANGED', {'method': '_close_install_group', 'kind': 1320, 'order': 11}))
        self.assertEqual([(row['install'], row['closed'], row['kinds'], row['counts'], row['execveArgc'],
                           row['execveFields'], row['argvMatch']) for row in value['installGroups']],
                         [(0, True, [1300, 1305, 1320, 1327], [1, 5, 1, 1], None, None, None)])
        # A latch outside record handling has no record kind or order.
        owner, kernel = measured_owner()
        kernel.lost = 1
        with self.assertRaisesRegex(T.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()
        self.assertEqual(owner.observe_measurement()['latchedAt'],
                         {'method': '_verify_health_and_rules', 'kind': None, 'order': None})

    def test_latched_at_is_null_while_healthy_and_after_a_clean_stop(self):
        owner, _ = measured_owner()
        self.assertIsNone(owner.observe_measurement()['latchedAt'])
        owner.stop_owned(2000)
        value = owner.observe_measurement()
        self.assertEqual((value['latched'], value['latchedAt']), ('STOPPED', None))

    def test_a_claimed_install_group_that_never_closes_is_seen(self):
        """The AUDIT_SET group's EOE never arrives: marker 1 closes the drain with it open. Its row, made when it
        claimed index 0, shows it as it stood at the latch: not closed, its records by kind and its AUDIT_EXECVE."""
        groups = list(tf.native_install_records(argv=MARKED_ARGV[:3], proctitle_argv=MARKED_ARGV))
        owner, code = self.measured(groups[:8] + groups[9:])
        value = owner.observe_measurement()
        self.assertEqual(code, 'EVENT_INSTALL_INCOMPLETE')
        self.assertEqual([(row['install'], row['closed'], row['configs'], row['kinds'], row['counts'],
                           row['argvMatch']) for row in value['installGroups']],
                         [(0, False, 5, [1300, 1305, 1309, 1327], [1, 5, 1, 1], True),
                          (1, True, 1, [1300, 1305, 1320, 1327], [1, 1, 1, 1], None)])
        # The latch came while marker 1's own record (AUDIT_FIRST_USER_MSG, order 16) closed the drain.
        self.assertEqual(value['latchedAt'], {'method': '_close_install_drain', 'kind': 1100, 'order': 16})

    def test_a_pending_install_group_is_read_as_it_stands(self):
        """Offline, an install group may still be open when install returns (P87: it completes later in the drain), and
        nothing has latched. Reading the measurement then shows its claimed row as it stands at the read, not as it was
        when it claimed index 0."""
        good = tf.stale_execve(tf.INSTALL_SET_SERIAL, MARKED_ARGV[:3])
        groups = (tf.install_group(tf.INSTALL_SET_SERIAL, tf.install_set_bodies(4242), exit_code=tf.SET_REQUEST_BYTES, extra=[good],
                                   argv=MARKED_ARGV)[:-1]
                  + tf.install_group(tf.INSTALL_RULE_SERIAL, tf.INSTALL_RULE_BODIES, exit_code=tf.RULE_REQUEST_BYTES, argv=MARKED_ARGV))
        budget = T.CleanupBudget(clock=tf.Clock((100, 10), (100, 10), (100, 10)))
        with mock.patch.object(T.sys, 'orig_argv', list(MARKED_ARGV)):
            owner = T.LinuxBootstrapEventSource.install(
                tf.event_binding(), T.qualify_offline_event_native(tf.InstallRecords(groups=groups)), budget,
                expected_kills=(), measure=T.measure_seal())
        value = owner.observe_measurement()
        self.assertEqual((value['latched'], value['latchedAt']), (None, None))
        self.assertEqual(sorted((row['install'], row['closed'], row['configs'], row['kinds'], row['counts'],
                                 row['execveArgc'], row['argvMatch']) for row in value['installGroups']),
                         [(0, False, 5, [1300, 1305, 1309, 1327], [1, 5, 1, 1], 3, True),
                          (1, True, 1, [1300, 1305, 1320, 1327], [1, 1, 1, 1], None, None)])

    def test_argv_match_is_computed_in_memory_and_no_argv_text_is_kept(self):
        """A mismatching AUDIT_EXECVE is refused, and M09 says only argvMatch false; neither argv's text, the record
        text nor a pid reaches the owner's record or the measurement items."""
        other = tf.install_group(tf.INSTALL_SET_SERIAL, tf.install_set_bodies(tf.RECEIVER_PID), pid=tf.RECEIVER_PID,
                                 exit_code=tf.SET_REQUEST_BYTES, extra=[tf.stale_execve(tf.INSTALL_SET_SERIAL,
                                                                      ['/opt/yy-other-argv/python3', '-I', '-B'])],
                                 argv=MARKED_ARGV)
        marked = tf.native_install_records(argv=MARKED_ARGV[:3], proctitle_argv=MARKED_ARGV)
        for name, groups, code, match in (
                ('match', marked, None, True),
                ('mismatch', other + list(marked)[9:],
                 'AUDIT_CONFIG_CHANGED', False)):
            with self.subTest(case=name):
                owner, got = self.measured(list(groups))
                record = owner.observe_measurement()
                self.assertEqual((got, record['installGroups'][0]['argvMatch']), (code, match))
                run = mt.measure(composition=mt.CannedComposition(mt.canned_record(events=record)))
                text = json.dumps([record, run.value_of('M09'), run.value_of('M06')])
                for forbidden in ('zz-argv-marker', 'yy-other-argv', 'python3', 'audit(', 'argc=', 'pid='):
                    self.assertNotIn(forbidden, text)

    def test_the_gate_never_runs_the_measure_hooks(self):
        """The latch, claim and refresh hooks run only for a measuring owner: a gate owner installs, refuses a missing
        AUDIT_EXECVE with its code, and latches without them."""
        with mock.patch.object(T.BootstrapEventOwner, '_measure_latch', side_effect=AssertionError('latch hook')), \
                mock.patch.object(T.BootstrapEventOwner, '_measure_install_claim', side_effect=AssertionError('claim')), \
                mock.patch.object(T.BootstrapEventOwner, '_measure_open_rows', side_effect=AssertionError('rows')):
            owner, kernel = tf.native_owner()
            self.assertEqual(owner.barrier().generation, 1)
            kernel.lost = 1
            with self.assertRaisesRegex(T.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
                owner.barrier()
            self.assertEqual(tf.native_install_code(groups=tf.kernel_install_records(tf.RECEIVER_PID)),
                             'AUDIT_CONFIG_CHANGED')
            with self.assertRaisesRegex(T.TopologyError, DENIED):
                owner.observe_measurement()

    def test_latch_sites_are_the_owners_terminate_callers(self):
        """_EVENT_LATCH_SITES is exactly the owner's methods and nested functions that call self._terminate, so a
        latch's method is always a fixed token; any other caller is OTHER, and the hook never raises."""
        tree = ast.parse(Path(T.__file__).read_text())
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'BootstrapEventOwner')
        callers = set()
        def visit(function):
            stack = list(ast.iter_child_nodes(function))
            while stack:
                node = stack.pop()
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    visit(node)
                    continue
                if isinstance(node, ast.Lambda):
                    self.assertNotIn('self._terminate', ast.unparse(node))
                    continue
                if isinstance(node, ast.Call) and ast.unparse(node.func) == 'self._terminate':
                    callers.add(function.name)
                stack.extend(ast.iter_child_nodes(node))
        for node in cls.body:
            if isinstance(node, ast.FunctionDef):
                visit(node)
        self.assertEqual(sorted(T._EVENT_LATCH_SITES), sorted(callers))
        self.assertEqual(len(T._EVENT_LATCH_SITES), len(set(T._EVENT_LATCH_SITES)))
        owner, _ = measured_owner()
        owner._measure_latch('elsewhere')
        self.assertEqual(owner._measure.latched_at, {'method': 'OTHER', 'kind': None, 'order': None})
        owner, kernel = measured_owner()
        owner._measure.install_rows = None   # the refresh now raises inside the hook
        kernel.lost = 1
        with self.assertRaisesRegex(T.TopologyError, '^EVENT_SOURCE_TERMINAL$'):
            owner.barrier()
        self.assertEqual(owner.latched_code(), 'EVENT_SOURCE_TERMINAL')

    def test_measure_items_carry_latched_at_and_the_m09_detail_sanitized(self):
        """measure.py: latchedAt beside each latched (M06, M07, M08), its method a token and its kind and order integers
        or null; M09's execveFields tokens, closed and argvMatch booleans."""
        at = {'method': '_install_execve', 'kind': 1309, 'order': 15}
        run = mt.measure(composition=mt.CannedComposition(mt.canned_record(
            events=mt.canned_events(latched='AUDIT_CONFIG_CHANGED', latchedAt=at))))
        self.assertEqual([run.value_of(item)['latchedAt'] for item in ('M06', 'M07', 'M08')], [at] * 3)
        bad = {'method': 'not a token', 'kind': '1309', 'order': True}
        groups = [dict(mt.canned_events()['installGroups'][0], execveFields=['argc', 'a b'], closed=1, argvMatch='yes')]
        run = mt.measure(composition=mt.CannedComposition(mt.canned_record(
            events=mt.canned_events(latchedAt=bad, installGroups=groups))))
        # Each item is still OBSERVED: the values are sanitized, never refused as a whole.
        self.assertEqual([run.status_of(item) for item in ('M06', 'M07', 'M08', 'M09')], ['OBSERVED'] * 4)
        self.assertEqual([run.value_of(item).get('latchedAt') for item in ('M06', 'M07', 'M08')],
                         [{'method': 'UNREPRESENTABLE', 'kind': None, 'order': None}] * 3)
        row = run.value_of('M09')['groups'][0]
        self.assertEqual((row['execveFields'], row['closed'], row['argvMatch'], row['kinds'], row['counts'],
                          row['execveArgc']),
                         (['argc', 'UNREPRESENTABLE'], False, False, [1300, 1305, 1309, 1320, 1327], [1, 5, 1, 1, 1], 3))


if __name__ == '__main__':
    unittest.main()
