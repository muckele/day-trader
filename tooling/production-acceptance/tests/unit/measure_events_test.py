"""Stage 2 Task 16b-2: the event owner's measurement hook, BootstrapEventOwner(measure=seal) (contract S11; rulings
S2-R3, S2-R67 R5, R6), over topology_test's NativeKernel: the real NativeEventPort, bound by the real factory over Task
3's injected syscall recorder, behind it a literal Linux 6.8 audit kernel. Records are literal kernel-format byte
strings and every value is a test value; nothing here is native evidence or a receipt.

R6: a measuring owner changes only its held-record handling (the drain's AUDIT_SECCOMP / AUDIT_ANOM_ABEND kill records,
a standalone AUDIT_ANOM_ABEND, the AUDIT_KERNEL record, a SYSCALL record with neither success= nor exit=), which is
recorded instead of terminating; every other site stays terminal, and a latch is measured as its code. Each held-record
test runs the gate owner on the same records as its control.
"""
import importlib.util
import inspect
import json
from pathlib import Path
import struct
import sys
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
# The pre-registration AUDIT_GET reply these tests make the kernel give (test values): Linux 6.8's values before any
# AUDIT_SET with boot audit=1 (enabled 1, failure AUDIT_FAIL_PRINTK 1, no receiver, rate 0, backlog limit 64).
BEFORE = (0, 1, 1, 0, 0, 64, 0, 0, 127, 60000, 0)


def measured_owner(kernel=None, *, expected=None, measure=True, before=BEFORE):
    """(owner, kernel), as topology_test.native_owner builds it, with MEASURE the owner's seal (True: a fresh one) and
    the first AUDIT_GET (the one before the owner's AUDIT_SET) answered with BEFORE's status words."""
    if 'measure' not in inspect.signature(T.LinuxBootstrapEventSource.install).parameters:
        raise AssertionError('the event owner measurement hook is absent')
    kernel = kernel or tf.NativeKernel()
    if before is not None:
        answer = kernel.on_send
        def on_send(rec, sent):
            if sent.type == ef.cov('AUDIT_GET') and not any(kind == 'setup' for kind, _ in kernel.sequences):
                kernel.sequences.append(('owner', sent.seq))
                kernel.order.append('health-before')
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
           'exeKind': 'OTHER' if kind == 2000 else 'PATH', 'parse': None, 'admitted': True, 'refusal': None}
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
        self.assertEqual((value['statusBefore'], value['latched']), ({'kind': 'AUDIT_GET_DENIED'}, None))
        self.assertTrue(owner._installed)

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
        self.assertEqual(value['held'], [held_row(2000, 1), held_row(1326, 2),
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
        CONFIG_CHANGE count, its SYSCALL's a0-a3 text, items and exit, and its PROCTITLE's length (hex: 9 bytes)."""
        owner, _ = measured_owner()
        common = {'a0': 'a', 'a1': '0', 'a2': '0', 'a3': '0', 'items': 0, 'per': None, 'success': 'yes', 'parse': None,
                  'proctitleBytes': 9, 'proctitleHex': True}
        self.assertEqual(owner.observe_measurement()['installGroups'],
                         [dict(common, install=0, configs=5, exit=60), dict(common, install=1, configs=1, exit=1056)])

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
        """M25 (C10-29): a role's SYSCALL record with neither success= nor exit= (a task killed inside an audited
        syscall) ends the gate's run (control); measuring, it is recorded (its number and field names) and kept as a
        failed syscall, so its group closes and the barrier completes."""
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
        self.assertEqual(owner.observe_measurement()['killedInSyscall'], [{'syscall': 201, 'per': None, 'items': 0}])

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
        self.assertIn('subj', rows[1]['fields'])
        self.assertEqual(owner.observe_measurement()['pairSamePid'], [])
        hexed = '"/opt/acceptance/tests/fixtures/alternate entry"'.encode('ascii').hex().upper()
        for exe, kind in ((hexed, 'HEX'), ('(null)', 'NULL'), ('"<too_long>"', 'OTHER')):
            with self.subTest(exe=kind):
                held = [tf.audit_kernel_record(1), tf.seccomp_record(700, pid=812, exe=exe),
                        tf.abend_record(701, pid=812, exe=exe)]
                owner, _ = measured_owner(tf.NativeKernel(held=held))
                self.assertEqual([(row['exeKind'], row['exe']) for row in owner.observe_measurement()['held'][1:3]],
                                 [(kind, None)] * 2)

    def test_m09_reads_the_syscall_prefix_with_per_and_the_proctitle_cap(self):
        """audit_log_exit's prefix (auditsc.c:1693-1708) with its optional " per=%lx" between syscall= and success=; only
        the prefix is read, never audit_log_task_info's ppid=/pid=, raw tty= or key= after items=. PROCTITLE is at most
        128 cmdline bytes (auditsc.c:81): longer hex is not a PROCTITLE, and the quoted fallback "(null)" (:1603) is 6
        bytes of text."""
        def syscall(serial, exit_code):
            return tf.audit_nlmsg(1300, ('audit(1.000:%d): arch=c00000b7 syscall=206 per=8 success=yes exit=%d a0=a '
                                         'a1=ffffd8a0 a2=3c a3=0 items=0 ppid=1 pid=1 auid=4294967295 uid=0 gid=0 '
                                         'euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 '
                                         'comm="bootstrap" exe="/opt/acceptance/runtime/python/bin/python3" key=(null)'
                                         % (serial, exit_code)).encode('ascii'))
        def group(serial, bodies, exit_code, title):
            return ([tf.audit_config_change(serial, body) for body in bodies] + [syscall(serial, exit_code)]
                    + [tf.audit_nlmsg(1327, ('audit(1.000:%d): proctitle=%s' % (serial, title)).encode('ascii')),
                       tf.audit_eoe(serial)])
        groups = (group(tf.INSTALL_SET_SERIAL, tf.install_set_bodies(tf.RECEIVER_PID), 60, '41' * 129)
                  + group(tf.INSTALL_RULE_SERIAL, tf.INSTALL_RULE_BODIES, 1056, '"(null)"'))
        owner, _ = measured_owner(tf.NativeKernel(groups=groups))
        common = {'a0': 'a', 'a1': 'ffffd8a0', 'a2': '3c', 'a3': '0', 'items': 0, 'per': '8', 'success': 'yes',
                  'parse': None}
        self.assertEqual(owner.observe_measurement()['installGroups'],
                         [dict(common, install=0, configs=5, exit=60, proctitleBytes=None, proctitleHex=False),
                          dict(common, install=1, configs=1, exit=1056, proctitleBytes=6, proctitleHex=False)])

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
        self.assertEqual(owner.observe_measurement()['killedInSyscall'], [{'syscall': 201, 'per': '8', 'items': 0}])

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


if __name__ == '__main__':
    unittest.main()
