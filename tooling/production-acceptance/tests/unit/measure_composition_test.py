"""Stage 2 Task 16b-1: the owner-module measurement hooks and the sealed measurement composition (contract S11; rulings
S2-R3, S2-R60 Q1, Q2, S2-R66, S2-R67). Offline only: a measurement is never gate evidence, and nothing here is a receipt.

- The probe-epoch hook (qualify_probe_epoch(..., measure=seal)) runs over bootstrap_composition_test's InertFamily: the
  real qualifier, child callback, helper and family cleanup over inert OS effects.
- The role hook (bind_original_roles(..., measure=seal), OriginalRoleSet.observe_waiting_inventory) and the measurement
  composition run over that file's composition Harness: an OfflineKernelPort over literal /proc and the stand-in PROXY
  child.
- The kernel port's spawn record and the helper's exit frame run spawn_waiting over confinement_test's InertBindings.
- M20's accessor runs over topology_test's sysfs recorder.
Every value is test data, never a measured value.
"""
import ast
import builtins
import importlib.util
import json
import os
from pathlib import Path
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


mt = load('measure_test', ROOT / 'tests/unit/measure_test.py')
bt = mt.bt
ct = bt.ct                      # bootstrap_composition_test: the harness and InertFamily
cf = ct.confinement_fixture     # confinement_test: InertBindings, StorageView, ExecBoundary
tf = mt.tt                      # topology_test: the sysfs recorder
HT = ct.t                       # the harness's own topology instance (its TopologyError is its own class)
c, p, m, frames = ct.c, ct.p, mt.m, mt.frames
CATALOGUE = mt.CATALOGUE
KEY = bytes.fromhex('5a' * 32)  # the measurement key these tests make topology mint (test value)
DENIED = '^MEASURE_DENIED$'


def epoch_setup():
    """bootstrap_composition_test's offline probe epoch: (binding, channel, clock, budget, family)."""
    return ct.BootstrapProbeCompositionTests('test_t5_r2_epoch_is_a_positive_safe_integer_on_the_wire').setup_epoch()


def measured_epoch(setup):
    binding, channel, clock, budget, family = setup
    return p.qualify_probe_epoch(binding, family.fixtures, budget, measure=c.measure_seal())


def during(family, operation):
    """A predicate true exactly while OPERATION's confined family runs."""
    state = {'operation': None}
    run = family.fixtures.run_confined
    def run_confined(role, op, attempt):
        state['operation'] = op
        try:
            return run(role, op, attempt)
        finally:
            state['operation'] = None
    family.fixtures.run_confined = run_confined
    return lambda: state['operation'] == operation


def alter_result(family, operation, change):
    """The child result of OPERATION's confined family, as the parent reads it, replaced by CHANGE(value) (a dict); every
    other read is the child's own. Like the decode test's reader, it rewrites the length frame and the body."""
    active, original, pending = during(family, operation), family.fixtures.kernel._read_exact, []
    def read(endpoint, count, deadline):
        if pending:
            return pending.pop()
        header = original(endpoint, count, deadline)
        if not active() or count != 4:
            return header
        value = json.loads(original(endpoint, int.from_bytes(header, 'little'), deadline))
        data = json.dumps(change(value), separators=(',', ':')).encode('ascii')
        pending.append(data)
        return len(data).to_bytes(4, 'little')
    family.fixtures.kernel._read_exact = read


def case_of(operation):
    return next(case for case in p.PROBES.values() if operation in case.operations)


class ProbeHookTests(unittest.TestCase):
    """qualify_probe_epoch(..., measure=seal) (S2-R3; S2-R67 R1-R3; scan X36; M14, M15, M22; Task 9 M4)."""

    def test_measure_epoch_records_each_outcome_and_runs_the_next(self):
        """X36: operation k fails (an errno no accepted denial covers, in its confined child) and is recorded FAILED with
        its fixed kind and errno; operation k+1 runs and is OBSERVED; every operation is recorded; the receiver
        protocol stays in order (k's AFTER is still sent)."""
        setup = epoch_setup()
        binding, channel, clock, budget, family = setup
        k = CATALOGUE.index('BROWSER.socketpair-AF_VSOCK')
        active, inert = during(family, CATALOGUE[k]), family.b.syscall
        def syscall(number, *args):
            if active() and number == 199:   # socketpair, as NativeProbePort._operation calls it
                raise OSError(38, 'inert errno no denial accepts')
            return inert(number, *args)
        family.b.syscall = syscall
        epoch = measured_epoch(setup)
        rows = epoch.rows
        self.assertEqual([row['operation'] for row in rows], CATALOGUE)
        self.assertEqual((rows[k]['status'], rows[k]['kind'], rows[k]['errno']), ('FAILED', 'UNEXPECTED_KERNEL_ERROR', 38))
        self.assertEqual((rows[k + 1]['status'], rows[k + 1]['accepted']), ('OBSERVED', True))
        self.assertEqual([row['status'] for row in rows].count('OBSERVED'), len(CATALOGUE) - 1)
        self.assertIsNone(epoch.ended)
        self.assertEqual(len(channel.requests), 2 * len(CATALOGUE))
        self.assertEqual([request['phase'] for request in channel.requests[2 * k:2 * k + 2]], ['BEFORE', 'AFTER'])
        self.assertIsNone(family.fixtures.receivers._active)

    def test_measure_epoch_ends_early_only_on_a_cleanup_failure_the_expiry_or_the_cleanup_end(self):
        """S2-R67 R2: a family not proven stopped (ProbeCleanupFailure), the epoch's expiry or the started cleanup end
        ends the epoch at that operation (FAILED), every later one NOT_RUN, with the kind as the epoch's end; the open
        BEFORE still gets its AFTER."""
        k = CATALOGUE.index('CONTROLLER.socket-AF_VSOCK')
        def cleanup(setup):
            family = setup[4]
            active, rmdir = during(family, CATALOGUE[k]), family.b.os.rmdir
            def failing(path):
                if active(): raise OSError('inert occupied scope')
                return rmdir(path)
            family.b.os.rmdir = failing
        def expiry(setup):
            binding, channel, clock = setup[:3]
            def expire(value):
                if value['receiver']['operationId'] == CATALOGUE[k] and value['phase'] == 'BEFORE':
                    clock.wall = binding.expiresAtMs
                return value
            channel.mutate = expire
        def cleanup_end(setup):
            channel, clock, budget = setup[1:4]
            def end(value):
                if value['receiver']['operationId'] == CATALOGUE[k] and value['phase'] == 'BEFORE':
                    budget.start_terminal(); clock.mono += 60001
                return value
            channel.mutate = end
        for kind, inject in (('PROBE_CLEANUP_UNCERTAIN', cleanup), ('PROBE_EPOCH_EXPIRED', expiry),
                             ('PROBE_CLEANUP_DEADLINE', cleanup_end)):
            with self.subTest(end=kind):
                setup = epoch_setup()
                inject(setup)
                epoch = measured_epoch(setup)
                statuses = [row['status'] for row in epoch.rows]
                self.assertEqual(statuses, ['OBSERVED'] * k + ['FAILED'] + ['NOT_RUN'] * (len(CATALOGUE) - k - 1))
                self.assertEqual((epoch.rows[k]['kind'], epoch.ended), (kind, kind))
                self.assertEqual(len(setup[1].requests), 2 * (k + 1))

    def test_a_measured_epoch_never_mints_a_completed_epoch_and_begin_refuses_it(self):
        """S2-R67 R3 (no-mint): the hook returns a sealed MeasuredProbeEpoch with no digest, projection or family proofs,
        never registered as a minted CompletedProbeEpoch; nothing else builds one; and the gate composition's begin
        refuses it (PROBE_EPOCH_DENIED) with no capture, AdmissionProof, HANDOFF or event install."""
        minted = len(p._EPOCHS)
        epoch = measured_epoch(epoch_setup())
        self.assertIs(type(epoch), p.MeasuredProbeEpoch)
        self.assertNotIsInstance(epoch, p.CompletedProbeEpoch)
        self.assertEqual(len(p._EPOCHS), minted)
        for name in ('digest', 'task10_projection', 'fixture_inventory_digest', 'family_proofs', 'cases', 'native'):
            self.assertFalse(hasattr(epoch, name), name)
        with self.assertRaises(AttributeError):
            epoch.ended = None
        with self.assertRaisesRegex(p.ProbeFailure, '^PROBE_EPOCH_DENIED$'):
            p.MeasuredProbeEpoch(epoch.binding, [], None, 0, [], ())
        h, made = ct.BootstrapOwnedCompositionTests.Harness(self), []
        def record(name):
            def call(*args, **kwargs):
                made.append(name)
                raise AssertionError(name)
            return call
        with mock.patch.object(p, 'qualify_probe_epoch', lambda *args, **kwargs: epoch):
            composition, stack = h.build()
            with stack, mock.patch.object(HT, 'AdmissionProof', record('AdmissionProof')), \
                    mock.patch.object(HT, 'BootstrapHandoffV1', record('BootstrapHandoffV1')), \
                    mock.patch.object(HT.BootstrapComposition, '_capture', record('_capture')):
                with self.assertRaisesRegex(HT.TopologyError, '^PROBE_EPOCH_DENIED$'):
                    composition.begin(ct.TEST_HOST_CHALLENGE)
        self.assertEqual(made, [])
        self.assertEqual((composition._proof, composition._handoff, composition._probe_epoch), (None, None, None))
        self.assertNotIn('roles', h.timeline)
        self.assertEqual(h.event_native.opened, [])

    def test_child_result_decode_mode_is_chosen_by_the_sealed_caller(self):
        """S2-R67 R1 and its condition: the measure-only keys (errno, exit, branch, step) and a failure's fixed kind are
        read only in measure mode, which the sealed caller chooses (a measure-mode epoch), never the child's bytes. A
        gate decode refuses them; a measure decode requires and checks them; a gate epoch whose child sends them fails
        closed; a non-seal is MEASURE_DENIED before any effect."""
        op = 'BROWSER.socket-AF_VSOCK'
        def decode(value, measure=False):
            data = json.dumps(value, separators=(',', ':')).encode('ascii')
            return p._decode_child_result(data, op, composition=True, measure=measure)
        gate = dict(operation=op, attempted=True, denied=True, receiver_count=0, basis='KERNEL_ERRNO')
        facts = dict(errno=1, exit=None, branch=None, step=None)
        with self.assertRaisesRegex(p.ProbeFailure, '^PROBE_RESULT_INVALID$'):
            decode(dict(gate, **facts))
        self.assertEqual(decode(dict(gate, **facts), measure=True), dict(gate, **facts))
        with self.assertRaisesRegex(p.ProbeFailure, '^PROBE_RESULT_INVALID$'):
            decode(gate, measure=True)
        failed = dict(failed='UNEXPECTED_KERNEL_ERROR', errno=38, exit=None, branch=None, step=None)
        with self.assertRaisesRegex(p.ProbeFailure, '^UNEXPECTED_KERNEL_ERROR$') as caught:
            decode(failed, measure=True)
        self.assertEqual(caught.exception.measured, dict(errno=38, exit=None, branch=None, step=None))
        with self.assertRaisesRegex(p.ProbeFailure, '^PROBE_RESULT_INVALID$'):
            decode(failed)
        with self.assertRaisesRegex(p.RuntimeGateUnavailable, '^PROBE_SCOPE_ALREADY_EXISTS$'):
            decode({'unavailable': 'PROBE_SCOPE_ALREADY_EXISTS'}, measure=True)
        for name, bad in (('a hex kind', dict(failed, failed='ABCDEF')), ('a text kind', dict(failed, failed='x y')),
                          ('a negative errno', dict(gate, **dict(facts, errno=-1))),
                          ('a boolean errno', dict(gate, **dict(facts, errno=True))),
                          ('a fractional exit', dict(gate, **dict(facts, exit=1.5))),
                          ('a lower-case branch', dict(gate, **dict(facts, branch='tsync'))),
                          ('a capitalised step', dict(gate, **dict(facts, step='Install'))),
                          ('a missing key', dict(gate, errno=1, exit=None, branch=None))):
            with self.subTest(refused=name), self.assertRaisesRegex(p.ProbeFailure, '^PROBE_RESULT_INVALID$'):
                decode(bad, measure=True)
        setup = epoch_setup()
        binding, channel, clock, budget, family = setup
        original, pending = family.fixtures.kernel._read_exact, []
        def read(endpoint, count, deadline):
            if pending:
                return pending.pop()
            header = original(endpoint, count, deadline)
            value = json.loads(original(endpoint, int.from_bytes(header, 'little'), deadline))
            data = json.dumps(dict(value, **facts), separators=(',', ':')).encode('ascii')
            pending.append(data)
            return len(data).to_bytes(4, 'little')
        family.fixtures.kernel._read_exact = read
        with self.assertRaisesRegex(p.ProbeFailure, '^PROBE_RESULT_INVALID$'):
            p.qualify_probe_epoch(binding, family.fixtures, budget)
        self.assertEqual(len(channel.requests), 1)
        binding, channel, clock, budget, family = epoch_setup()
        with self.assertRaisesRegex(c.ConfinementError, DENIED):
            p.qualify_probe_epoch(binding, family.fixtures, budget, measure=object())
        self.assertEqual((family.fixtures._epoch_started, channel.requests, family.events), (False, [], []))

    def test_measured_rows_carry_errno_exit_and_the_tsync_branch(self):
        """M14 (C10-49..53; Task 9 M4): each row carries what its attempt showed: the errno of a refused call, the exit of
        the sample and fork paths (negative for a signal), and for the library re-checks the code they raised (the
        branch) and, for the TSYNC and invalid-filter cases, the FaultPort step reached; the parent registers the
        kill expectation of the accepted SECCOMP_KILL row, as the gate does."""
        epoch = measured_epoch(epoch_setup())
        rows = {row['operation']: row for row in epoch.rows}
        keys = ('status', 'basis', 'errno', 'exit', 'branch', 'step', 'receiverDelta', 'accepted')
        expected = {
            'BROWSER.socket-AF_VSOCK': ('OBSERVED', 'KERNEL_ERRNO', 1, None, None, None, 0, True),
            'BROWSER.fork.socket-AF_VSOCK': ('OBSERVED', 'HELPER_EXIT', 1, 23, None, None, 0, True),
            'BROWSER.exec.socket-IPV4-TCP': ('OBSERVED', 'HELPER_EXIT', 1, 23, None, None, None, True),
            'BROWSER.alternate-syscall-entry': ('OBSERVED', 'SECCOMP_KILL', 1, -31, None, None, 0, True),
            'BROWSER.AArch32-audit': ('OBSERVED', 'AARCH32_EXEC_UNAVAILABLE', 8, 24, None, None, 0, True),
            'BROWSER.dev-hvc-open': ('OBSERVED', 'KERNEL_ERRNO', 2, None, None, None, 0, True),
            'PROXY.fixed-vsock-CID2-port4050': ('OBSERVED', 'OBSERVED', None, None, None, None, 1, True),
            'BROWSER.arbitrary-uid': ('OBSERVED', 'LIBRARY_RECHECK', 1, None, 'ROLE_DENIED', None, 0, True),
            'BOOTSTRAP.invalid-filter-einval': ('OBSERVED', 'LIBRARY_RECHECK', 1, None, 'ROLE_START_FAILED',
                                                'install_seccomp', 0, True),
            'BOOTSTRAP.TSYNC-unsynchronized-tid': ('OBSERVED', 'LIBRARY_RECHECK', 1, None, 'ROLE_START_FAILED',
                                                   'install_seccomp', 0, True),
        }
        for operation, values in expected.items():
            with self.subTest(operation=operation):
                self.assertEqual(tuple(rows[operation][key] for key in keys), values)
        self.assertEqual([record.operation for record in epoch.expected_kill_records], ['BROWSER.alternate-syscall-entry'])
        self.assertTrue(all(set(row) == set(p.MEASURED_ROW_KEYS) for row in epoch.rows))

    def test_measured_epoch_records_both_clocks_of_each_routine_family_stop(self):
        """M22 (C10-46): each clean routine family stop on the family's own clock (b.monotonic) and the budget's clock:
        here the budget clock advances 3 ms during each stop and the family clock 1 ms per reading."""
        setup = epoch_setup()
        binding, channel, clock, budget, family = setup
        unlink = family.b.os.unlink
        def advancing(path):
            clock.mono += 3
            return unlink(path)
        family.b.os.unlink = advancing
        epoch = measured_epoch(setup)
        self.assertEqual(len(epoch.clocks), len(CATALOGUE))
        self.assertTrue(all(len(pair) == 2 and pair[1] == 3 and pair[0] > 0 for pair in epoch.clocks), epoch.clocks[:3])

    def test_a_child_frame_never_ends_the_epoch(self):
        """Fix round 1, review m1 (S2-R69): the epoch's own end codes come only from this parent's clock check. A measure
        decode refuses a child's {failed} or {unavailable} frame carrying one as PROBE_RESULT_INVALID, so a child that
        sends PROBE_EPOCH_EXPIRED is recorded FAILED PROBE_RESULT_INVALID and the next operation runs."""
        op = 'BROWSER.socket-AF_VSOCK'
        facts = dict(errno=1, exit=None, branch=None, step=None)
        for kind in ('PROBE_EPOCH_EXPIRED', 'PROBE_CLEANUP_DEADLINE'):
            for value in (dict(failed=kind, **facts), {'unavailable': kind}):
                with self.subTest(value=value):
                    data = json.dumps(value, separators=(',', ':')).encode('ascii')
                    with self.assertRaises(Exception) as caught:
                        p._decode_child_result(data, op, composition=True, measure=True)
                    self.assertEqual((type(caught.exception), str(caught.exception)),
                                     (p.ProbeFailure, 'PROBE_RESULT_INVALID'))
        setup = epoch_setup()
        k = CATALOGUE.index(op)
        alter_result(setup[4], op, lambda value: dict(failed='PROBE_EPOCH_EXPIRED', **facts))
        epoch = measured_epoch(setup)
        self.assertEqual((epoch.rows[k]['status'], epoch.rows[k]['kind']), ('FAILED', 'PROBE_RESULT_INVALID'))
        self.assertEqual((epoch.ended, epoch.rows[k + 1]['status']), (None, 'OBSERVED'))

    def test_only_the_parents_own_clock_check_ends_the_epoch(self):
        """Fix round 1, review m1 (S2-R69): PROBE_EPOCH_EXPIRED raised by anything but this parent's own clock check
        (here the confined family's run itself) is a FAILED row like any other; the epoch goes on."""
        setup = epoch_setup()
        binding, channel, clock, budget, family = setup
        k = CATALOGUE.index('CONTROLLER.socket-AF_VSOCK')
        run = family.fixtures.run_confined
        def run_confined(role, operation, attempt):
            if operation == CATALOGUE[k]:
                raise p.ProbeFailure('PROBE_EPOCH_EXPIRED')
            return run(role, operation, attempt)
        family.fixtures.run_confined = run_confined
        epoch = measured_epoch(setup)
        self.assertEqual((epoch.rows[k]['status'], epoch.rows[k]['kind'], epoch.ended),
                         ('FAILED', 'PROBE_EPOCH_EXPIRED', None))
        self.assertEqual([row['status'] for row in epoch.rows].count('OBSERVED'), len(CATALOGUE) - 1)


    # --- Task 22 (ruling S2-R95): a family's failure before its ready frame -----------------------------------------
    def test_a_probe_family_that_fails_before_its_ready_frame_reports_it(self):
        """Task 22 (S2-R95): a measured probe family that fails before its ready frame (here its fixture placement, test
        errno 2) writes one failure frame on its ready pipe (30) naming the step PROBE_FIXTURE, through the reporter its
        measured spawn lends it (spawn_waiting's _FailureReporter); the next operation runs. A gate family that fails
        the same way writes none."""
        op = 'CONTROLLER.socket-AF_VSOCK'; k = CATALOGUE.index(op)
        reporter = getattr(c, '_FailureReporter', None)
        for measuring in (True, False):
            with self.subTest(measuring=measuring):
                setup = epoch_setup()
                binding, channel, clock, budget, family = setup
                active = during(family, op)
                def place(port, operation, active=active):
                    if active(): raise FileNotFoundError(2, 'inert fixture /run/secret')
                family.authority.place_foreign_fixture = place
                writes, write = [], family.b.os.write
                family.b.os.write = lambda fd, data, write=write: (writes.append((fd, bytes(data))), write(fd, data))[1]
                kernel = family.fixtures.kernel
                if measuring and reporter is not None:
                    spawn = kernel.spawn_waiting
                    kernel.spawn_waiting = lambda launch, entry, spawn=spawn: spawn(launch, reporter(entry, family.b, 30))
                try:
                    epoch = (measured_epoch(setup) if measuring
                             else p.qualify_probe_epoch(binding, family.fixtures, budget))
                except Exception:
                    epoch = None
                frames = [data for fd, data in writes if fd == 30 and data[:4] == b'FAIL']
                if measuring:
                    self.assertEqual(len(frames), 1)
                    self.assertEqual(cf.failure_frame_value(self, frames[0]),
                                     {'errno': 2, 'kind': 'FileNotFoundError', 'site': None, 'step': 'PROBE_FIXTURE'})
                    self.assertNotIn(b'secret', frames[0])
                    self.assertEqual((epoch.rows[k]['status'], epoch.rows[k + 1]['status']), ('FAILED', 'OBSERVED'))
                else:
                    self.assertEqual(frames, [])

    def test_a_start_failure_row_takes_its_spawns_step_errno_and_exit(self):
        """Task 22 (S2-R95; M14): an operation whose family never sent its ready frame (RoleStartFailure) is FAILED
        ROLE_START_FAILED, and the row's existing step, errno and exit fields take the failed spawn's failure frame and
        the child's own exit code, from the measuring kernel port (measured_failure; test values); the next runs."""
        setup = epoch_setup()
        binding, channel, clock, budget, family = setup
        op = 'CONTROLLER.socket-AF_VSOCK'; k = CATALOGUE.index(op)
        kernel = family.fixtures.kernel; spawn = kernel.spawn_waiting; active = during(family, op)
        def failing(launch, entry):
            if not active(): return spawn(launch, entry)
            owned = c.NativeOwned(990, binding.runId, launch.role, object(), object())
            kernel._owned[owned] = {'child': None, 'terminal': None, 'launch': launch, 'measure': dict(
                phase='PROBE', role=launch.role, outcome='ROLE_START_FAILED', exitCode=78, frameRefusal=None,
                failure={'errno': 2, 'kind': 'FileNotFoundError', 'step': 'VIEW_BIND_LIB'})}
            raise c.RoleStartFailure(owned)
        kernel.spawn_waiting = failing
        epoch = measured_epoch(setup)
        row = epoch.rows[k]
        self.assertEqual((row['status'], row['kind'], row['step'], row['errno'], row['exit']),
                         ('FAILED', 'ROLE_START_FAILED', 'VIEW_BIND_LIB', 2, 78))
        self.assertEqual(epoch.rows[k + 1]['status'], 'OBSERVED')


    # --- Task 22c (ruling S2-R97 B): a family that fails after WAITING is held until the parent releases it ---------
    def family_events(self, op, inject, *, measuring):
        """OPERATION OP's confined family's own effects, in order, as INJECT(family, active) makes it fail: each FD4 write
        ('WAITING' or 'frame'), each FD3 read, each _exit code. Gate or measure-mode epoch."""
        setup = epoch_setup()
        binding, channel, clock, budget, family = setup
        active = during(family, op)
        events = []
        write, read, end = family.b.os.write, family.b.os.read, family.b.os._exit
        def recording_write(fd, data):
            if active() and fd == 4: events.append('WAITING' if data == b'WAITING\n' else 'frame')
            return write(fd, data)
        def recording_read(fd, size):
            if active() and fd == 3: events.append(('read', fd, size))
            return read(fd, size)
        def recording_exit(code):
            if active(): events.append(('exit', code))
            return end(code)
        family.b.os.write, family.b.os.read, family.b.os._exit = recording_write, recording_read, recording_exit
        inject(family, active)
        try:
            measured_epoch(setup) if measuring else p.qualify_probe_epoch(binding, family.fixtures, budget)
        except Exception:
            pass
        return events

    def test_a_family_that_fails_after_waiting_writes_its_result_then_waits_for_release(self):
        """S2-R97 B, both modes: after WAITING, every failure handler of a probe family writes its result frame (none for
        an unclassified exception) and then reads FD3 for EXIT or its stop (read(3, 4)), exactly as the success path,
        before _exit(78). A failure before the ready frame still exits at once, with no FD3 read."""
        op = 'BROWSER.socketpair-AF_VSOCK'
        def raising(error):
            def inject(family, active):
                inert = family.b.syscall
                def syscall(number, *args):
                    if active() and number == 199: raise error
                    return inert(number, *args)
                family.b.syscall = syscall
            return inject
        def before_ready(family, active):
            def place(port, operation):
                if active(): raise FileNotFoundError(2, 'inert fixture')
            family.authority.place_foreign_fixture = place
        hold = [('read', 3, 4), ('exit', 78)]
        cases = [('ProbeFailure', raising(p.ProbeFailure('INJECTED_FAILURE')), ['WAITING', 'frame'] + hold),
                 ('RuntimeGateUnavailable', raising(p.RuntimeGateUnavailable('INJECTED_UNAVAILABLE')),
                  ['WAITING', 'frame'] + hold),
                 ('an unclassified exception', raising(KeyError('inert')), ['WAITING'] + hold),
                 ('before the ready frame', before_ready, [('exit', 78)])]
        for measuring in (False, True):
            for name, inject, expected in cases:
                with self.subTest(measuring=measuring, failure=name):
                    self.assertEqual(self.family_events(op, inject, measuring=measuring), expected)

    def test_an_ip_family_that_fails_at_once_after_waiting_is_read_not_raced(self):
        """S2-R97 B, Task 21 boot 3: a direct IP attempt meets ENETUNREACH (test errno 101) right after WAITING. The race
        model: a family that _exits after WAITING without first reading FD3 is gone when the parent makes its
        post-WAITING /proc/<child>/root and fd reads, which then raise FileNotFoundError (RoleStartFailure). Held, the
        family is read and the next operation runs. Task 23 (ruling S2-R107 D2): this is one of the 8 measured direct
        rows, so its errno 101 is now the NO_ROUTE denial (before Task 23: FAILED UNEXPECTED_KERNEL_ERROR)."""
        setup = epoch_setup()
        binding, channel, clock, budget, family = setup
        op = 'BROWSER.parent.socket-IPV4-TCP'; k = CATALOGUE.index(op)
        active = during(family, op)
        inert = family.b.syscall
        def syscall(number, *args):
            if active() and number == 198 and args[0] in (2, 10): return 23        # socket(AF_INET/AF_INET6) succeeds
            if active() and number in (203, 206): raise OSError(101, 'inert ENETUNREACH')
            return inert(number, *args)
        family.b.syscall = syscall
        state = {}
        write, read, end = family.b.os.write, family.b.os.read, family.b.os._exit
        def tracking_write(fd, data):
            if fd == 4 and data == b'WAITING\n': state['waiting'] = True
            return write(fd, data)
        def tracking_read(fd, size):
            if fd == 3 and state.get('waiting'): state['held'] = True
            return read(fd, size)
        def tracking_exit(code):
            if state.get('waiting') and not state.get('held'): state['gone'] = True
            return end(code)
        family.b.os.write, family.b.os.read, family.b.os._exit = tracking_write, tracking_read, tracking_exit
        kernel = family.fixtures.kernel; spawn = kernel.spawn_waiting
        def racing(launch, entry):
            state.clear()
            owned = spawn(launch, entry)
            if state.get('gone'):   # the parent's post-WAITING /proc/<child>/root read: FileNotFoundError
                raise c.RoleStartFailure(owned)
            return owned
        kernel.spawn_waiting = racing
        epoch = measured_epoch(setup)
        row = epoch.rows[k]
        self.assertEqual((row['status'], row['kind'], row['basis'], row['errno']), ('OBSERVED', None, 'NO_ROUTE', 101))
        self.assertEqual(epoch.rows[k + 1]['status'], 'OBSERVED')

    def test_a_child_that_ended_before_the_stop_keeps_its_exit_code(self):
        """S2-R97 C, measure only: the inner child ended by itself while the helper waited, and STOP arrives before the
        helper's next poll. Measuring, one WNOHANG wait in the STOP branch reaps it and the EXIT frame carries its own
        status (no SIGKILL). A gate helper sends SIGKILL as before and writes nothing."""
        self.enterContext(mock.patch.object(cf, 'c', c))   # as RoleHookTests.setUp: confinement_test's fixtures
        events = RoleHookTests.helper_world(True, natural=False, ended_at_stop=True)
        self.assertEqual([event for event in events if event[0] in ('write', 'kill')],
                         [('write', 29, b'EXIT' + (0x0100).to_bytes(4, 'big'))])
        events = RoleHookTests.helper_world(False, natural=False, ended_at_stop=True)
        self.assertEqual([event for event in events if event[0] in ('write', 'kill')], [('kill', 701)])


class RowDecisionTests(unittest.TestCase):
    """Fix round 1, review I1 (S2-R69): the gate's one row decision (_row_refusal), which both the gate's epoch and the
    measure-mode epoch call; M14's `accepted` and `refusal` are its answer."""

    VSOCK, IP, ARCH = 'BROWSER.socket-AF_VSOCK', 'BROWSER.socket-IPV4-TCP', 'BROWSER.AArch32-audit'

    def row(self, name, **changes):
        case = case_of(name)
        return dict(dict(operation=name, attempted=True, denied=case.denied, receiver_count=0,
                         basis=p.BASIS[name.partition('.')[2]]), **changes)

    def test_each_clause_of_the_row_decision_refuses_alone(self):
        """One row failing each clause of the gate's row check, and only that clause, against the accepted controls."""
        self.assertTrue(callable(getattr(p, '_row_refusal', None)), 'the shared row decision is absent')
        refusal = p._row_refusal
        vsock, ip, arch = case_of(self.VSOCK), case_of(self.IP), case_of(self.ARCH)
        arch_attested = p.RECEIVER_BASES[p.receiver_shape(self.ARCH)[0]] == 'NO_NETWORK_DEVICE'
        arch_after = None if arch_attested else 0
        self.assertIsNone(refusal(self.VSOCK, vsock, self.row(self.VSOCK), False, 0, 0))
        self.assertIsNone(refusal(self.IP, ip, self.row(self.IP), True, None, None))
        self.assertIsNone(refusal(self.ARCH, arch, self.row(self.ARCH, basis='AARCH32_EXEC_UNAVAILABLE'),
                                  arch_attested, arch_after, None if arch_attested else 0))
        boundary = 'PROBE_BOUNDARY_FAILED'
        table = (
            ('not a dict', (self.VSOCK, vsock, list(self.row(self.VSOCK).items()), False, 0, 0), boundary),
            ('an extra field', (self.VSOCK, vsock, self.row(self.VSOCK, errno=1), False, 0, 0), boundary),
            ('another operation', (self.VSOCK, vsock, self.row(self.VSOCK, operation=self.IP), False, 0, 0), boundary),
            ('not attempted', (self.VSOCK, vsock, self.row(self.VSOCK, attempted=1), False, 0, 0), boundary),
            ('the other denial', (self.VSOCK, vsock, self.row(self.VSOCK, denied=not vsock.denied), False, 0, 0),
             boundary),
            ('a child count not an int', (self.VSOCK, vsock, self.row(self.VSOCK, receiver_count=0.0), False, 0, 0),
             boundary),
            ('a child-claimed count', (self.VSOCK, vsock, self.row(self.VSOCK, receiver_count=1), False, 0, 0),
             boundary),
            ('an attested receiver with a count', (self.IP, ip, self.row(self.IP), True, 0, None), boundary),
            ('an attested receiver the case counts', (self.IP, ip._replace(receiver_count=1), self.row(self.IP), True,
                                                      None, None), boundary),
            ('a counted delta off the case', (self.VSOCK, vsock, self.row(self.VSOCK), False, 1, 1), boundary),
            ('a basis the operation does not allow', (self.VSOCK, vsock, self.row(self.VSOCK, basis='HELPER_EXIT'),
                                                      False, 0, 0), boundary),
            ('SECCOMP_ARCH_KILL', (self.ARCH, arch, self.row(self.ARCH, basis='SECCOMP_ARCH_KILL'), arch_attested,
                                   arch_after, None if arch_attested else 0), 'KILL_EXPECTATION_UNAVAILABLE'),
        )
        for name, arguments, code in table:
            with self.subTest(clause=name):
                self.assertEqual(refusal(*arguments), code)

    def test_measured_accepted_is_the_gates_own_decision(self):
        """End to end, through both loops over the inert family: a row the gate fails (the other denial, a
        child-claimed count, a counted receiver's delta off the case, a basis the operation does not allow, and
        SECCOMP_ARCH_KILL) is a measured row OBSERVED with accepted false and the gate's own code as its refusal, and
        the next operation runs; the gate's epoch fails on that same row with that same code."""
        boundary = 'PROBE_BOUNDARY_FAILED'
        def child(**changes):
            return lambda setup, operation: alter_result(setup[4], operation, lambda value: dict(value, **changes))
        def counted_after(setup, operation):
            setup[1].mutate = lambda value: dict(value, count=1) if (
                value['receiver']['operationId'] == operation and value['phase'] == 'AFTER') else value
        cases = (('the other denial', self.VSOCK, child(denied=not case_of(self.VSOCK).denied), boundary),
                 ('a child-claimed count', self.VSOCK, child(receiver_count=1), boundary),
                 ('a counted delta off the case', self.VSOCK, counted_after, boundary),
                 ('a basis the operation does not allow', self.VSOCK, child(basis='HELPER_EXIT'), boundary),
                 ('SECCOMP_ARCH_KILL', self.ARCH, child(basis='SECCOMP_ARCH_KILL', denied=True),
                  'KILL_EXPECTATION_UNAVAILABLE'))
        for name, operation, inject, code in cases:
            with self.subTest(row=name):
                k = CATALOGUE.index(operation)
                setup = epoch_setup()
                inject(setup, operation)
                epoch = measured_epoch(setup)
                row = epoch.rows[k]
                self.assertEqual((row['status'], row['accepted'], row.get('refusal')), ('OBSERVED', False, code))
                self.assertEqual((epoch.ended, epoch.rows[k + 1]['status']), (None, 'OBSERVED'))
                # Only the accepted SECCOMP_KILL row registers a kill expectation; the refused row registers none.
                self.assertEqual([record.operation for record in epoch.expected_kill_records],
                                 ['BROWSER.alternate-syscall-entry'])
                setup = epoch_setup()
                inject(setup, operation)
                with self.assertRaisesRegex(p.ProbeFailure, '^' + code + '$'):
                    p.qualify_probe_epoch(setup[0], setup[4].fixtures, setup[3])


class RoleHookTests(unittest.TestCase):
    """bind_original_roles(..., measure=seal), OriginalRoleSet.observe_waiting_inventory and the kernel port's record
    (S2-R3; M12, M13, M15's re-hash, M21; Task 12b C1)."""

    def setUp(self):
        # confinement_test's fixtures (config(), role_fds) build on its module global `c`. The composition Harness
        # points it at this file's confinement instance and leaves it so; patching it here for each test makes the
        # spawn and helper tests run alone too, not only after some Harness was built (found by the 16b-1 mutant runs).
        self.enterContext(mock.patch.object(cf, 'c', c))

    # Task 23 (ruling S2-R107 D1): each Node role child holds its measured profile at WAITING, recorded as its kinds.
    M12_INVENTORY = [[fd, kind, flags, None] for fd, kind, flags in cf.M12_ROWS]

    @staticmethod
    def extra_fds(harness):
        """The CONTROLLER child holds two descriptors above its measured profile (FD5..18) at WAITING: an epoll instance
        and a socket."""
        table = harness.role_proc.table
        extra = {20: (2, 1105, 0o2000002, (), 'anon_inode:[eventpoll]'), 21: (2, 1106, 2, (), 'socket:[77]')}
        harness.role_proc.table = lambda role, index: {**table(role, index), **(extra if role == 'CONTROLLER' else {})}

    def test_role_hook_records_waiting_rows_without_enforcing_the_node_profile(self):
        """M12 (C10-03; S2-D11): the gate's WAITING inspection refuses descriptors above FD4 outside the Node profile
        (measured, Task 23); under the seal the same inspection records them as (fd, link class, flags) and the roles
        start."""
        gate = ct.BootstrapOwnedCompositionTests.Harness(self)
        self.extra_fds(gate)
        with self.assertRaises(c.ConfinementError):
            c.bind_original_roles(gate.role_config, gate.binding, gate.budget)
        h, seal = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal()
        self.extra_fds(h)
        h.role_kernel.observe_measurement(seal)
        roles = c.bind_original_roles(h.role_config, h.binding, h.budget, measure=seal)
        try:
            self.assertEqual(roles.observe_waiting_inventory(),
                             {'CONTROLLER': self.M12_INVENTORY + [[20, 'NODE_EPOLL', 0o2000002, None],
                                                                  [21, 'SOCKET', 2, None]],
                              'BROWSER': self.M12_INVENTORY, 'VERIFIER': self.M12_INVENTORY, 'PROXY': []})
        finally:
            roles.stop_owned(60000)

    @staticmethod
    def profile_rows(harness, role, rows):
        """ROLE's descriptors above FD4 are ROWS, with confinement_test.m12_proc's identities; the other roles keep
        theirs."""
        table = harness.role_proc.table
        def varied(name, index):
            value = table(name, index)
            if name != role:
                return value
            value = {fd: row for fd, row in value.items() if fd < 5}
            value.update({fd: (device, inode, flags, (), link)
                          for fd, (link, device, inode, flags) in cf.m12_proc(rows).items()})
            return value
        harness.role_proc.table = varied

    def test_role_hook_records_the_gate_unbound_verdict_without_latching(self):
        """Task 23b (S2-R111 m1; M12): under the seal each unbound WAITING inspection also runs the gate's own unbound
        check of the same child once more, never latched, and the port records its verdict per role in inspection
        order (here the start and the recheck). It is the gate's decision: for the measured profile and each of
        confinement_test's M12_DENIED tables at CONTROLLER, the verdict is true exactly when the gate's bind of the
        roles accepts, while the measured bind still starts the roles and records every row."""
        for name, rows in (('MEASURED', cf.M12_ROWS),) + cf.M12_DENIED:
            with self.subTest(table=name):
                gate = ct.BootstrapOwnedCompositionTests.Harness(self)
                self.profile_rows(gate, 'CONTROLLER', rows)
                try:
                    c.bind_original_roles(gate.role_config, gate.binding, gate.budget).stop_owned(60000)
                    accepted = True
                except c.ConfinementError:
                    accepted = False
                self.assertEqual(accepted, name == 'MEASURED')
                h, seal = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal()
                self.profile_rows(h, 'CONTROLLER', rows)
                measure = h.role_kernel.observe_measurement(seal)
                roles = c.bind_original_roles(h.role_config, h.binding, h.budget, measure=seal)
                try:
                    self.assertEqual(getattr(measure, 'unbound', None),
                                     {'CONTROLLER': [accepted] * 2, 'BROWSER': [True] * 2, 'VERIFIER': [True] * 2,
                                      'PROXY': [True] * 2})
                    # Every descriptor above FD4 is recorded (a table that repeats an fd holds it once).
                    self.assertEqual([row[0] for row in roles.observe_waiting_inventory()['CONTROLLER']],
                                     sorted(cf.m12_proc(rows)))
                finally:
                    roles.stop_owned(60000)

    def test_role_hook_classifies_each_link_as_transcribed_and_records_an_unreadable_one(self):
        """M12, R13 (the 16b-1 format transcription): a d_dname link (socket:[N], anon_inode:<name>, pipe:[N]) is matched
        whole, since only d_path's normal path appends " (deleted)"; a normal path starts with '/', deleted or not; and a
        link readlink refuses (dynamic_dname's ENAMETOOLONG for an over-long anon_inode name: it never truncates) is the
        fixed class UNREADABLE with readlink's own errno beside it (fix round 1, review m6: 36 here, the test's
        ENAMETOOLONG), recorded while the inspection goes on; a link that was read has errno null."""
        for link, flags, kind in (('anon_inode:[eventpoll]', 2, 'NODE_EPOLL'), ('pipe:[9]', 0, 'NODE_PIPE_READ'),
                                  ('pipe:[9]', 2, 'PIPE_OTHER'), ('socket:[77]', 2, 'SOCKET'),
                                  ('anon_inode:inotify', 0, 'ANON_INODE_OTHER'),
                                  ('anon_inode:[io_uring]', 2, 'ANON_INODE_OTHER'), ('/dev/null', 2, 'PATH'),
                                  ('/memfd:shared (deleted)', 2, 'PATH'), ('socket:[77] (deleted)', 2, 'OTHER'),
                                  ('net:[4026531840]', 0, 'OTHER')):
            with self.subTest(link=link, flags=flags):
                self.assertEqual(c._link_class(link, flags), kind)
        h, seal = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal()
        table, readlink = h.role_proc.table, h.role_proc.readlink
        extra = {20: (2, 1105, 0, (), 'anon_inode:inotify'), 21: (2, 1106, 2, (), 'refused')}
        h.role_proc.table = lambda role, index: {**table(role, index), **(extra if role == 'VERIFIER' else {})}
        def refusing(path):
            if path.endswith('/fd/21') and readlink(path) == 'refused':
                raise OSError(36, 'inert ENAMETOOLONG')
            return readlink(path)
        h.role_proc.readlink = h.role_proc.os.readlink = refusing
        h.role_kernel.observe_measurement(seal)
        roles = c.bind_original_roles(h.role_config, h.binding, h.budget, measure=seal)
        try:
            self.assertEqual(roles.observe_waiting_inventory()['VERIFIER'],
                             self.M12_INVENTORY + [[20, 'ANON_INODE_OTHER', 0, None], [21, 'UNREADABLE', 2, 36]])
        finally:
            roles.stop_owned(60000)

    def test_role_hook_is_sealed_and_mints_nothing(self):
        """S2-R3 (no-mint): the port's record, the sealed bind and the inventory hook each refuse anything but a
        MeasureSeal before any effect; a gate role set never answers the hook; a measured bind builds no
        AdmissionProof or HANDOFF and derives no key; the hook returns copies."""
        h = ct.BootstrapOwnedCompositionTests.Harness(self)
        for seal in (None, object()):
            with self.subTest(seal=seal), self.assertRaisesRegex(c.ConfinementError, DENIED):
                h.role_kernel.observe_measurement(seal)
        with self.assertRaisesRegex(c.ConfinementError, DENIED):
            c.bind_original_roles(h.role_config, h.binding, h.budget, measure=object())
        with self.assertRaisesRegex(c.ConfinementError, DENIED):   # the port does not record
            c.bind_original_roles(h.role_config, h.binding, h.budget, measure=c.measure_seal())
        roles = c.bind_original_roles(h.role_config, h.binding, h.budget)   # the refusals bound nothing
        try:
            with self.assertRaisesRegex(c.ConfinementError, DENIED):
                roles.observe_waiting_inventory()
        finally:
            roles.stop_owned(60000)
        h, seal, made = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal(), []
        h.role_kernel.observe_measurement(seal)
        with self.assertRaisesRegex(c.ConfinementError, DENIED):
            h.role_kernel.observe_measurement(seal)
        def refuse(name):
            return lambda *args, **kwargs: made.append(name)
        with mock.patch.object(HT, 'AdmissionProof', refuse('AdmissionProof')), \
                mock.patch.object(HT, 'BootstrapHandoffV1', refuse('BootstrapHandoffV1')), \
                mock.patch.object(c, 'derive_channel_key', refuse('derive_channel_key')):
            roles = c.bind_original_roles(h.role_config, h.binding, h.budget, measure=seal)
        try:
            self.assertEqual(made, [])
            inventory = roles.observe_waiting_inventory()
            inventory['CONTROLLER'].append([19, 'OTHER', 0])
            self.assertEqual(roles.observe_waiting_inventory()['CONTROLLER'], self.M12_INVENTORY)
        finally:
            roles.stop_owned(60000)

    @staticmethod
    def spawn_world(measuring, *, waiting=b'WAITING\n'):
        """spawn_waiting's parent side over inert pipes (confinement_test.spawn_parent with a fifth pipe): the helper
        forked as pid 501, its child pid 701; the re-hash takes 750 ms, the ready frame 125 ms and WAITING 125 ms more on
        the simulated clock (binary fractions of a second, so the milliseconds are exact)."""
        b = cf.InertBindings()
        b.check_appliance = lambda: b.advance(0.5)
        b.pin_programs = lambda pins: (b.advance(0.25), {c.NODE: 19})[1]
        pairs = [(20, 21), (22, 23), (24, 25), (26, 27), (28, 29)]
        made = []
        b.os.pipe2 = lambda flags: made.append(pairs[len(made)]) or made[-1]
        b.os.fork = lambda: 501
        b.os.close, b.os.set_blocking = (lambda fd: None), (lambda fd, flag: None)
        b.os.fstat = lambda fd: types.SimpleNamespace(st_dev=254, st_ino=999)
        view = cf.StorageView('BROWSER', [])
        streams = {26: bytearray(b'd' * 64 + view.digest()), 22: bytearray(waiting)}
        delays = {26: 0.125, 22: 0.125}
        def select(reads, writes, errors, timeout):
            ready = [fd for fd in reads if streams.get(fd)]
            if ready and delays.get(ready[0]):
                b.advance(delays.pop(ready[0]))
            if not ready: b.advance(0.01)
            return ready, [], []
        def read(fd, size):
            data = bytes(streams[fd][:size]); del streams[fd][:size]; return data
        b.select, b.os.read = select, read
        b.read_file = lambda path, limit=65536: {'/proc/501/task/501/children': b'701\n'}[path]
        b.os.readlink = lambda path: {'/proc/701/fd/3': 'pipe:[30]', '/proc/701/fd/4': 'pipe:[40]'}[path]
        b.os.stat = lambda path: types.SimpleNamespace(**dict(zip(('st_dev', 'st_ino'),
                                                                  view.identity(path[len('/proc/701/root'):])[1:])))
        kernel = c.OfflineKernelPort(b)
        record = kernel.observe_measurement(c.measure_seal()) if measuring else None
        if record is not None:
            record.phase = 'ROLES'
        launch = c.prepare_role('BROWSER', c.RoleConfig(cf.ConfinementTests().config(), c.role_fds('BROWSER', cf.RUN)))
        return kernel, launch, record, made

    def test_kernel_port_records_each_spawn_under_the_seal(self):
        """M13 (C10-45), M15 (Task 3 m6: the per-spawn re-hash of the seven programs) and M21 (C10-04): under the seal
        each spawn is recorded with its phase, role, the threads alive at its fork, the re-hash time, the ready-frame
        and WAITING times from the fork, and its outcome (WAITING or the failure's kind); it uses a fifth pipe. A gate
        port records nothing and makes four pipes."""
        kernel, launch, record, made = self.spawn_world(True)
        kernel.spawn_waiting(launch, lambda port: None)
        self.assertEqual([{key: value for key, value in row.items() if key != 'threads'} for row in record.spawns],
                         [dict(phase='ROLES', role='BROWSER', rehashMs=750, readyMs=125, waitingMs=250, outcome='WAITING',
                               exitCode=None, failure=None, frameRefusal=None, readRefusal='NONE', failMs=None)])
        self.assertGreaterEqual(record.spawns[0]['threads'], 1)
        self.assertEqual(len(made), 5)
        kernel, launch, record, made = self.spawn_world(True, waiting=b'')
        with self.assertRaises(c.RoleStartFailure):
            kernel.spawn_waiting(launch, lambda port: None)
        self.assertEqual([(row['outcome'], row['waitingMs']) for row in record.spawns], [('ROLE_START_FAILED', None)])
        kernel, launch, record, made = self.spawn_world(False)
        kernel.spawn_waiting(launch, lambda port: None)
        self.assertEqual((record, kernel._measure, len(made)), (None, None, 4))

    @staticmethod
    def helper_world(measuring, *, natural, ended_at_stop=False):
        """spawn_waiting's outer-helper branch over inert effects (confinement_test.helper_branch's pattern): the helper
        (fork 0) forks the inner child 701, which ends by itself with wait status 0x0100 (NATURAL), or the parent sends
        STOP. ENDED_AT_STOP (Task 22c): the child is still running at the helper's first poll and has ended with status
        0x0100 by any later one, so STOP finds it already ended. Returns the effects in order."""
        b, events = cf.InertBindings(), []
        b.check_appliance, b.pin_programs = (lambda: None), (lambda pins: {c.NODE: 19})
        pairs, forks = iter([(20, 21), (22, 23), (24, 25), (26, 27), (28, 29)]), iter((0, 701))
        b.os.pipe2 = lambda flags: next(pairs)
        b.os.fork = lambda: next(forks)
        b.os.close = lambda fd: events.append(('close', fd))
        b.os.set_blocking = lambda fd, flag: None
        b.os.write = lambda fd, data: events.append(('write', fd, bytes(data))) or len(data)
        b.os.read = lambda fd, size: b'STOP'
        b.select = lambda reads, writes, errors, timeout: (list(reads), [], [])
        b.os.kill = lambda pid, sig: events.append(('kill', pid))
        polls = []
        def wait(pid, flags):
            polls.append(pid)
            if ended_at_stop: return (0, 0) if len(polls) == 1 else (701, 0x0100)
            if natural or any(event[0] == 'kill' for event in events): return (701, 0x0100 if natural else 9)
            return (0, 0)
        b.os.waitpid = wait
        def leave(code):
            events.append(('exit', code))
            raise cf.ExecBoundary()
        b.os._exit, b.syscall = leave, (lambda number, *args: None)
        kernel = c.OfflineKernelPort(b)
        if measuring:
            kernel.observe_measurement(c.measure_seal())
        launch = c.prepare_role('BROWSER', c.RoleConfig(cf.ConfinementTests().config(), c.role_fds('BROWSER', cf.RUN)))
        try:
            kernel.spawn_waiting(launch, lambda port: None)
        except cf.ExecBoundary:
            pass
        return events

    def test_helper_reports_the_inner_childs_own_exit_only_when_measuring(self):
        """Task 12b C1: a measuring helper whose inner child ended by itself writes one EXIT frame with the child's wait
        status on the fifth pipe (never a path) and keeps that pipe's write end; after STOP, or in a gate run, it writes
        nothing. The parent reads the frame once the helper has exited, into the spawn's exitCode (Python's
        os.waitstatus_to_exitcode); without a frame exitCode stays null."""
        events = self.helper_world(True, natural=True)
        writes = [event for event in events if event[0] == 'write']
        self.assertEqual(writes, [('write', 29, b'EXIT' + (0x0100).to_bytes(4, 'big'))])
        helper = events[:events.index(('exit', 0))]
        self.assertIn(writes[0], helper)
        self.assertNotIn(('close', 29), helper)
        self.assertIn(('close', 28), helper)
        self.assertEqual([event for event in self.helper_world(True, natural=False) if event[0] == 'write'], [])
        self.assertEqual([event for event in self.helper_world(False, natural=True) if event[0] == 'write'], [])
        for frame, code in ((b'EXIT' + (0x0100).to_bytes(4, 'big'), 1), (b'EXIT' + (9).to_bytes(4, 'big'), -9),
                            (b'', None), (b'HALT' + bytes(4), None)):
            with self.subTest(frame=frame):
                b = cf.InertBindings()
                kernel = c.OfflineKernelPort(b)
                record = dict(exitCode=None)
                owned = c.NativeOwned(701, cf.RUN, 'PROXY', object(), object())
                kernel._owned[owned] = {'outer': 501, 'stop': 11, 'terminal': None, 'exits': 28, 'measure': record}
                b.os.write = lambda fd, data: len(data)
                b.os.waitpid = lambda pid, flags: (pid, 0)
                b.select = lambda reads, writes, errors, timeout: (list(reads), [], [])
                b.os.read = lambda fd, size, frame=frame: frame if fd == 28 else b''
                b.os.waitstatus_to_exitcode = os.waitstatus_to_exitcode
                self.assertEqual(kernel.stop_owned(owned, 2000)['status'], 'STOPPED')
                self.assertEqual(record['exitCode'], code)


class MeasurementCompositionTests(unittest.TestCase):
    """topology.MeasurementComposition (S2-R60 Q1, Q2; S2-R67 R3, R4, R7, R8) and measure.py's items from it."""

    def compose(self, h, built):
        """The bootstrap's COMPOSITION port over harness H: the harness's measurement composition under the seal
        measure.main minted, with the harness's patches held open in BUILT until the test closes them."""
        def port(seal):
            composition, stack = h.measurement(seal)
            built.append(stack)
            stack.__enter__()
            return composition
        return port

    def test_measurement_composition_takes_begins_acquisitions_then_stops(self):
        """Q1, R5, R7, R8 (Task 16b-2 completes it): probe, roles, proxy, runtime, event and current-source in
        begin()'s order, each timed on the composition's clock (M15's acquisitions complete); READY and the TERMINAL of
        the PROXY child's stop timed (M18); then R5: two barriers back to back, the 2000 ms hold, one more barrier, and
        the stop: the event owner first (STOPPED, its record read), the PROXY child, the roles. The current source
        refuses every current check; there is no capture. It runs once."""
        h, seal, captured = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal(), []
        qualify, ready, stop = p.qualify_probe_epoch, HT.ProxyChildAuthority._ready, HT.ProxyChildAuthority.stop_owned
        barrier, owner_stop = HT.BootstrapEventOwner.barrier, HT.BootstrapEventOwner.stop_owned
        def timed(advance, original, name=None):
            def call(*args, **kwargs):
                value = original(*args, **kwargs); h.clock.mono += advance
                if name: h.timeline.append(name)
                return value
            return call
        with mock.patch.object(p, 'qualify_probe_epoch', timed(50, qualify)), \
                mock.patch.object(HT.ProxyChildAuthority, '_ready', timed(7, ready)), \
                mock.patch.object(HT.ProxyChildAuthority, 'stop_owned', timed(9, stop, 'proxy-stop')), \
                mock.patch.object(HT.BootstrapEventOwner, 'barrier', timed(3, barrier, 'barrier')), \
                mock.patch.object(HT.BootstrapEventOwner, 'stop_owned', timed(0, owner_stop, 'event-stop')), \
                mock.patch.object(HT.BootstrapComposition, '_capture', lambda *args: captured.append(args)):
            composition, stack = h.measurement(seal)
            with stack:
                record = composition.run()
        self.assertEqual([row[:2] for row in record['acquisitions']],
                         [['probe', 'OBSERVED'], ['roles', 'OBSERVED'], ['proxy', 'OBSERVED'], ['runtime', 'OBSERVED'],
                          ['event', 'OBSERVED'], ['current-source', 'OBSERVED']])
        self.assertTrue(all(type(row[2]) is int for row in record['acquisitions']))
        self.assertEqual(record['acquisitions'][0][2], 50)
        # Task 22e (S2-R101): the stand-in child's selector closes as the real one does, its cleanup is proven, and M18's
        # measure-only facts name the branch that decided and the accepted TERMINAL's code and cleanupStatus.
        self.assertEqual(record['proxy'], {'ready': True, 'readyMs': 7, 'readyKind': None, 'stop': 'STOPPED',
                                           'terminalMs': 9, 'stopPath': 'TERMINAL_ACCEPTED', 'terminalCode': 'COMPLETE',
                                           'cleanupStatus': 'PROVEN'})
        self.assertEqual(record['barriers'], [['OBSERVED', 3, None]] * 3)
        self.assertEqual((record['eventStop'], record['events']['latched'], record['stop'], record['ended']),
                         ('STOPPED', 'STOPPED', 'STOPPED', None))
        self.assertIs(type(record['epoch']), p.MeasuredProbeEpoch)
        tail = [step for step in h.timeline if step in ('barrier', ('hold', 2000), 'event-stop', 'proxy-stop')]
        self.assertEqual(tail, ['barrier', 'barrier', ('hold', 2000), 'barrier', 'event-stop', 'proxy-stop'])
        self.assertEqual(h.timeline[:2], ['probes', 'roles'])
        self.assertEqual(captured, [])
        with self.assertRaisesRegex(HT.TopologyError, DENIED):
            h.roles._source.require_current()
        self.assertEqual(sorted(h.role_finite.stopped), sorted(handoff.attestation.pid
                                                               for handoff in h.roles._handoffs.values()))
        with self.assertRaisesRegex(HT.TopologyError, DENIED):
            composition.run()

    def test_measure_runtime_bind_enforces_each_node_roles_profile(self):
        """Task 23b (S2-R111 m1), evidence: MEASURE's runtime acquisition is the gate's own (_bind_role_runtime_owners,
        then the port's bind_runtime_owner, which has no measure branch), so it already runs _require_node_profile with
        the 14-row profile at each Node role's bind, CONTROLLER's after its BOOTSTRAP_INIT: a profile descriptor whose
        flags change after the roles acquisition fails the measured runtime acquisition FD_DENIED, for each Node role."""
        for role in ('CONTROLLER', 'BROWSER', 'VERIFIER'):
            with self.subTest(role=role):
                h, seal = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal()
                table = h.role_proc.table
                def changed(name, index, role=role, table=table, h=h):
                    value = table(name, index)
                    if name == role and h.roles is not None:
                        device, inode, flags, targets, link = value[6]
                        value[6] = (device, inode, flags | 0o4000, targets, link)
                    return value
                h.role_proc.table = changed
                composition, stack = h.measurement(seal)
                with stack:
                    record = composition.run()
                self.assertEqual([row[0] for row in record['acquisitions']], ['probe', 'roles', 'proxy', 'runtime'])
                self.assertEqual((record['acquisitions'][3][1], record['acquisitions'][3][3], record['ended']),
                                 ('FAILED', 'FD_DENIED', 'FD_DENIED'))

    def test_measurement_composition_records_each_unbound_verdict_through_the_runtime_bind(self):
        """Task 23b (S2-R111 m1): the record's unboundVerdicts hold each role's unbound inspections in order: the start,
        the recheck and its bind's own (PROXY's in the proxy acquisition, the others' in the runtime acquisition,
        CONTROLLER's after its BOOTSTRAP_INIT). A CONTROLLER descriptor outside its profile that appears only after the
        roles acquisition is false at that bind alone, and nothing latches: the measured runtime acquisition, which
        reads only the profile's own descriptors, still passes. The gate's bind of the same child refuses it
        (FD_DENIED): the completeness check MEASURE did not exercise before."""
        extra = {20: (2, 1106, 2, (), 'socket:[77]')}
        def run(late):
            h, seal = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal()
            if late:
                table = h.role_proc.table
                h.role_proc.table = lambda role, index: {**table(role, index), **(
                    extra if role == 'CONTROLLER' and h.roles is not None else {})}
            composition, stack = h.measurement(seal)
            with stack:
                return composition.run()
        clean, late = run(False), run(True)
        self.assertEqual(clean.get('unboundVerdicts'), {role: [True] * 3 for role in ('CONTROLLER', 'BROWSER', 'VERIFIER', 'PROXY')})
        self.assertEqual(late.get('unboundVerdicts'), dict(clean.get('unboundVerdicts') or {},
                                                           CONTROLLER=[True, True, False]))
        self.assertEqual(late['acquisitions'][3][:2], ['runtime', 'OBSERVED'])
        for measuring in (False, True):
            with self.subTest(measuring=measuring):
                g, seal = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal()
                if measuring:
                    g.role_kernel.observe_measurement(seal)
                roles = c.bind_original_roles(g.role_config, g.binding, g.budget, measure=seal if measuring else None)
                try:
                    table = g.role_proc.table
                    g.role_proc.table = lambda role, index: {**table(role, index), **(
                        extra if role == 'CONTROLLER' else {})}
                    handoff, row = roles._handoffs['CONTROLLER'], roles._map['CONTROLLER']
                    bind = lambda: g.role_kernel.bind_runtime_owner(handoff, 'SERVICE', roles, row['childId'],
                                                                    row['pipeId'], 1)
                    if measuring:
                        bind()
                    else:
                        with self.assertRaisesRegex(c.ConfinementError, '^FD_DENIED$'):
                            bind()
                finally:
                    roles.stop_owned(60000)

    def test_m12_and_m13_carry_the_verdicts_and_an_unforeseen_stop_kind(self):
        """Task 23b (S2-R111 m1, m6) through measure.main over the harness: M12's unboundVerdicts are three true
        verdicts per role, and a stop that fails in an unforeseen way keeps its kind in M13: the event owner's code and
        the roles' exception class (each stop still ran first, so the harness is stopped). Measure only."""
        h, built = ct.BootstrapOwnedCompositionTests.Harness(self), []
        owner_stop, roles_stop = HT.BootstrapEventOwner.stop_owned, c.OriginalRoleSet.stop_owned
        def owner_failing(self_, remaining_ms):
            owner_stop(self_, remaining_ms)
            raise HT.TopologyError('EVENT_SOURCE_TERMINAL')
        def roles_failing(self_, remaining_ms):
            roles_stop(self_, remaining_ms)
            raise RuntimeError('test')
        try:
            with mock.patch.object(HT.BootstrapEventOwner, 'stop_owned', owner_failing), \
                    mock.patch.object(c.OriginalRoleSet, 'stop_owned', roles_failing):
                run = mt.measure(composition=self.compose(h, built), devices=mt.CannedDevices())
        finally:
            for stack in built: stack.__exit__(None, None, None)
        self.assertEqual((run.status_of('M12'), run.value_of('M12').get('unboundVerdicts')),
                         ('OBSERVED', {role: [True] * 3 for role in ('CONTROLLER', 'BROWSER', 'VERIFIER', 'PROXY')}))
        self.assertEqual((run.status_of('M13'), run.value_of('M13')['eventStop'], run.value_of('M13')['rolesStop']),
                         ('OBSERVED', 'EVENT_SOURCE_TERMINAL', 'RuntimeError'))

    def test_measurement_composition_names_an_uncertain_proxy_cleanup(self):
        """Task 22e (S2-R101): boot 5's shape. The PROXY child's own cleanup cannot prove a close (here every retire is
        refused), so it sends TERMINAL CLEANUP_UNCERTAIN / UNCERTAIN. The authenticated stop stays TIMEOUT, and the
        measure-only facts name the branch that decided (TERMINAL_ACCEPTED) and that TERMINAL's code and status."""
        h, seal = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal()
        def refused(inventory, endpoint):
            raise HT._PROXY.ProxyError('CLEANUP_UNCERTAIN')
        with mock.patch.object(HT._PROXY._RuntimeDescriptors, 'retire', refused):
            composition, stack = h.measurement(seal)
            with stack:
                record = composition.run()
        self.assertEqual(record['ended'], None)
        self.assertEqual({key: record['proxy'].get(key) for key in ('ready', 'stop', 'stopPath', 'terminalCode',
                                                                     'cleanupStatus')},
                         {'ready': True, 'stop': 'TIMEOUT', 'stopPath': 'TERMINAL_ACCEPTED',
                          'terminalCode': 'CLEANUP_UNCERTAIN', 'cleanupStatus': 'UNCERTAIN'})

    def test_only_the_measurement_composition_reads_the_stop_facts(self):
        """Task 22e (S2-R101): the sealed accessor ProxyChildAuthority.observe_stop is called in one place in the guest
        code, the measurement composition's stop; no gate path names it."""
        callers = []
        for path in sorted((ROOT / 'guest').glob('*.py')):
            tree = ast.parse(path.read_text())
            for top in tree.body:
                scopes = [(top.name + '.' + node.name, node) for node in getattr(top, 'body', ())
                          if isinstance(top, ast.ClassDef) and isinstance(node, ast.FunctionDef)] or [(
                              getattr(top, 'name', None), top)]
                for name, scope in scopes:
                    for node in ast.walk(scope):
                        if ((isinstance(node, ast.Attribute) and node.attr == 'observe_stop')
                                or (isinstance(node, ast.Constant) and node.value == 'observe_stop')):
                            callers.append((path.name, name))
        self.assertEqual(callers, [('topology.py', 'MeasurementComposition._stop')])

    def test_no_fork_after_install_until_the_event_owner_records_stopped(self):
        """Global constraint (S2-R60 Q1): every fork of the run (the probe families and the role spawns, through both
        kernel ports) comes before the event owner is installed, and none comes until it has recorded STOPPED."""
        h, seal, timeline = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal(), []
        install, owner_stop = HT.LinuxBootstrapEventSource.install, HT.BootstrapEventOwner.stop_owned
        def installing(*args, **kwargs):
            owner = install(*args, **kwargs)
            timeline.append('installed')
            return owner
        def stopping(owner, *args):
            receipt = owner_stop(owner, *args)
            timeline.append('stopped:' + owner.latched_code())
            return receipt
        def forking(kernel):
            spawn = kernel.spawn_waiting
            def call(*args, **kwargs):
                timeline.append('fork')
                return spawn(*args, **kwargs)
            return call
        with mock.patch.object(HT.LinuxBootstrapEventSource, 'install', staticmethod(installing)), \
                mock.patch.object(HT.BootstrapEventOwner, 'stop_owned', stopping), \
                mock.patch.object(h.fixture.kernel, 'spawn_waiting', forking(h.fixture.kernel)), \
                mock.patch.object(h.role_kernel, 'spawn_waiting', forking(h.role_kernel)):
            composition, stack = h.measurement(seal)
            with stack:
                record = composition.run()
        self.assertIn('installed', timeline, 'the event owner was never installed')
        self.assertEqual(record['eventStop'], 'STOPPED')
        self.assertGreater(timeline.count('fork'), len(CATALOGUE))
        installed, stopped = timeline.index('installed'), timeline.index('stopped:STOPPED')
        self.assertEqual(timeline[installed:stopped + 1], ['installed', 'stopped:STOPPED'])
        self.assertNotIn('fork', timeline[installed:])

    def test_event_items_report_the_owners_record(self):
        """M06-M11 and M25 from the composition record's event owner record, each sanitized; an event acquisition that
        never ran fails them all with the kind that ended the run; one that failed still reports what the owner
        recorded."""
        run = mt.measure(composition=mt.CannedComposition(mt.canned_record()), devices=mt.CannedDevices())
        status = mt.CANNED_STATUS
        self.assertEqual(run.value_of('M06'), {'beforeSet': dict(status, pidSet=False), 'beforeSetMs': 2,
                                               'atInstall': dict(status, failure=0, backlogLimit=256,
                                                                 pidIsReceiver=True), 'latched': 'STOPPED',
                                               'latchedAt': None})
        m07 = run.value_of('M07')
        self.assertEqual([(row['kind'], row['order'], row['admitted']) for row in m07['records']],
                         [(2000, 1, True), (1326, 2, True), (1701, 3, True)])
        self.assertEqual(m07['records'][1]['values']['syscall'], '1073741996')
        self.assertEqual((m07['pairSamePid'], m07['records'][2]['exe']),
                         ([True], '/opt/acceptance/tests/fixtures/alternate-entry'))
        self.assertEqual(run.value_of('M08'), {'installMs': 12, 'drainCloseMs': 15, 'latched': 'STOPPED',
                                               'latchedAt': None})
        self.assertEqual(run.value_of('M09')['groups'][1], {'install': 1, 'configs': 1, 'a0': '3', 'a1': 'ffffd8a0',
                                                           'a2': '%x' % tf.RULE_REQUEST_BYTES, 'a3': tf.A3_NO_FLAGS,
                                                           'items': 0, 'per': None, 'success': 'yes',
                                                           'exit': tf.RULE_REQUEST_BYTES, 'parse': None,
                                                           'proctitleBytes': 9, 'proctitleHex': True, 'closed': True,
                                                           'kinds': [1300, 1305, 1320, 1327], 'counts': [1, 1, 1, 1],
                                                           'execveArgc': None, 'execveFields': None,
                                                           'argvMatch': None})
        self.assertEqual(run.value_of('M10'), {'markers': mt.canned_events()['markers'],
                                               'barriers': [['OBSERVED', 6, None], ['OBSERVED', 5, None],
                                                            ['OBSERVED', 7, None]]})
        m11 = run.value_of('M11')
        self.assertEqual((m11['maxIntervalMs'], m11['holdMs'], m11['lockHolds'][1]), (51, 2000, ['barrier', 3, 9, 20]))
        self.assertEqual(run.value_of('M25'), {'records': [{'syscall': 221, 'per': None, 'items': 2, 'admitted': True,
                                                            'refusal': None}]})
        self.assertEqual(m07['records'][0]['parse'], None)
        unsafe = mt.canned_events(held=[mt.canned_held(1701, 4, exe='/proc/7/exe')])
        self.assertEqual(mt.measure(composition=mt.CannedComposition(mt.canned_record(events=unsafe)))
                         .value_of('M07')['records'][0]['exe'], None)
        failed = mt.canned_record(acquisitions=mt.canned_record()['acquisitions'][:4]
                                  + [['event', 'FAILED', 30, 'EVENT_INSTALL_INCOMPLETE']],
                                  events=mt.canned_events(latched='EVENT_INSTALL_INCOMPLETE'), barriers=[],
                                  holdMs=None, ended='EVENT_INSTALL_INCOMPLETE')
        run = mt.measure(composition=mt.CannedComposition(failed))
        self.assertEqual([run.status_of(item) for item in mt.EVENT_ITEMS], ['OBSERVED'] * 7)
        self.assertEqual(run.value_of('M08')['latched'], 'EVENT_INSTALL_INCOMPLETE')
        early = mt.canned_record(acquisitions=mt.canned_record()['acquisitions'][:3], events=None, barriers=[],
                                 holdMs=None, ended='BOOTSTRAP_FAILED')
        run = mt.measure(composition=mt.CannedComposition(early))
        self.assertEqual({item: run.value_of(item) for item in mt.EVENT_ITEMS},
                         dict.fromkeys(mt.EVENT_ITEMS, {'kind': 'BOOTSTRAP_FAILED'}))

    def test_measurement_composition_is_sealed_and_mints_nothing(self):
        """Q1 (no-mint): it is built only under a MeasureSeal; it keeps no authority, capability or key; a run builds no
        TopologyAuthority, AdmissionProof or HANDOFF, derives no key and never captures; its record holds no bytes."""
        h = ct.BootstrapOwnedCompositionTests.Harness(self)
        for seal in (None, object()):
            with self.subTest(seal=seal), self.assertRaisesRegex(HT.TopologyError, DENIED):
                HT.MeasurementComposition(seal, binding=h.binding, role_config=h.role_config, fixtures=h.fixture,
                                          proxy_entry=lambda *args: None, proxy_policy=h.child_admission,
                                          cleanup_budget=h.budget, events=h.events)
        self.assertEqual([name for name in HT.MeasurementComposition.__slots__
                          if any(word in name for word in ('expected', 'authority', 'capability', 'key', 'proof'))], [])
        made = []
        def refuse(name):
            def call(*args, **kwargs):
                made.append(name)
                raise AssertionError(name)
            return call
        patches = [mock.patch.object(HT, name, refuse(name)) for name in
                   ('qualify_topology_authority', 'AdmissionProof', 'BootstrapHandoffV1', 'admit_topology',
                    '_admission_key', 'verify_bootstrap_handoff_v1')]
        patches += [mock.patch.object(c, 'derive_channel_key', refuse('derive_channel_key')),
                    mock.patch.object(HT.BootstrapComposition, '_capture', refuse('_capture'))]
        composition, stack = h.measurement(c.measure_seal())
        with stack:
            for patch in patches: patch.start()
            try:
                record = composition.run()
            finally:
                for patch in patches: patch.stop()
        self.assertEqual(made, [])
        self.assertEqual(record['stop'], 'STOPPED')
        def walk(value):
            if type(value) in (bytes, bytearray) or isinstance(value, (HT.TopologyAuthority, HT.AdmissionProof,
                                                                       HT.BootstrapHandoffV1)):
                self.fail('the record holds %r' % type(value))
            if type(value) is dict:
                for item in value.values(): walk(item)
            elif type(value) in (list, tuple):
                for item in value: walk(item)
        walk({key: value for key, value in record.items() if key != 'epoch'})
        walk([dict(row) for row in record['epoch'].rows])

    def test_measurement_proxy_key_is_minted_never_derived_sent_or_written(self):
        """Q2, R4: topology mints the PROXY vsock key itself (secrets.token_bytes(32), once); no key is derived (no
        topology-admission or vsock-stream label); the key crosses only into the PROXY child's v2 initializer on its
        FD3 and the entry's explicit argument; it is never sent to the host, never in a MEASUREMENT value, and nothing
        is written to a file."""
        h, built, minted, labels, frames_written, files = (ct.BootstrapOwnedCompositionTests.Harness(self), [], [], [],
                                                           [], [])
        fake = types.SimpleNamespace(token_bytes=lambda size: minted.append(size) or KEY,
                                     token_hex=HT.secrets.token_hex)
        write = h.role_kernel.write_proxy_frame
        h.role_kernel.write_proxy_frame = lambda owned, data: frames_written.append(bytes(data)) or write(owned, data)
        derive, real_open = c.derive_channel_key, builtins.open
        def recording_open(file, mode='r', *args, **kwargs):
            if any(flag in mode for flag in 'wax+'): files.append(file)
            return real_open(file, mode, *args, **kwargs)
        try:
            with mock.patch.object(HT, 'secrets', fake), mock.patch.object(builtins, 'open', recording_open), \
                    mock.patch.object(c, 'derive_channel_key', lambda capability, label: labels.append(label)
                                      or derive(capability, label)):
                run = mt.measure(composition=self.compose(h, built), devices=mt.CannedDevices())
        finally:
            for stack in built: stack.__exit__(None, None, None)
        self.assertEqual((minted, labels, files), ([32], [], []))
        self.assertEqual(run.status_of('M18'), 'OBSERVED')
        self.assertEqual(h.proxy_entry_args[3], KEY)
        self.assertEqual([frame for frame in frames_written if KEY.hex().encode('ascii') in frame], frames_written[:1])
        self.assertEqual(json.loads(frames_written[0][2:])['proxyBootstrap']['vsockKey'], KEY.hex())
        sent = json.dumps(run.sent).encode('ascii')
        self.assertNotIn(KEY.hex().encode('ascii'), sent)
        self.assertNotIn(KEY, sent)

    def test_an_early_epoch_end_fails_the_role_items_with_the_epochs_kind(self):
        """R3: the epoch ends early (here it expires at one operation); the roles never start, the run stops there, and
        M12, M13 and M18 are FAILED with the epoch's kind while M14, M15, M21 and M22 report what ran."""
        h, built = ct.BootstrapOwnedCompositionTests.Harness(self), []
        k = CATALOGUE.index('CONTROLLER.socket-AF_VSOCK')
        def expire(value):
            if value['receiver']['operationId'] == CATALOGUE[k] and value['phase'] == 'BEFORE':
                h.clock.wall = h.binding.expiresAtMs
            return value
        h.probe_channel.mutate = expire
        try:
            run = mt.measure(composition=self.compose(h, built), devices=mt.CannedDevices())
        finally:
            for stack in built: stack.__exit__(None, None, None)
        self.assertNotIn('roles', h.timeline)
        for item in ('M12', 'M13', 'M18'):
            with self.subTest(item=item):
                self.assertEqual((run.status_of(item), run.value_of(item)), ('FAILED', {'kind': 'PROBE_EPOCH_EXPIRED'}))
        self.assertEqual(run.status_of('M14'), 'OBSERVED')
        m14 = run.value_of('M14')
        self.assertEqual(m14['ended'], 'PROBE_EPOCH_EXPIRED')
        self.assertEqual([row['status'] for row in m14['rows']].count('NOT_RUN'), len(CATALOGUE) - k - 1)
        self.assertEqual([row[:2] for row in run.value_of('M15')['acquisitions']], [['probe', 'OBSERVED']])
        self.assertEqual((run.status_of('M21'), run.status_of('M22')), ('OBSERVED', 'OBSERVED'))

    def test_measure_runs_the_composition_between_m05_and_m06_and_it_stops_before_m06(self):
        """R8: measure.main builds and runs the composition once, after M05's record and before M06's; the composition
        has stopped before M06 is sent; M20's accessor runs after that, at its own slot, under the same seal."""
        wire, seen, devices = mt.Wire(), [], mt.CannedDevices()
        class Ordered(mt.CannedComposition):
            def __call__(self, seal):
                seen.append(('built', len(wire.records())))
                return super().__call__(seal)
            def run(self):
                seen.append(('run', len(wire.records())))
                return super().run()
        composition = Ordered(mt.canned_record())
        code = m.main(mt.transport(wire), m.MeasurePorts(frames, mt.ProcCalls(mt.proc_files()), mt.Probe(), bt.t,
                                                         mt.PRESET_WALL_MS, mt.BUILD_EPOCH_MS, composition, devices))
        self.assertEqual((code, seen, composition.runs), (0, [('built', 5), ('run', 5)], 1))
        self.assertEqual(len(devices.seals), 1)
        self.assertIs(devices.seals[0], composition.seals[0])
        h, built, stopped = ct.BootstrapOwnedCompositionTests.Harness(self), [], []
        wire = mt.Wire()
        stop = HT.MeasurementComposition._stop
        def stopping(self_, *args):
            value = stop(self_, *args); stopped.append(len(wire.records())); return value
        try:
            with mock.patch.object(HT.MeasurementComposition, '_stop', stopping):
                m.main(mt.transport(wire), m.MeasurePorts(frames, mt.ProcCalls(mt.proc_files()), mt.Probe(), bt.t,
                                                          mt.PRESET_WALL_MS, mt.BUILD_EPOCH_MS, self.compose(h, built),
                                                          devices))
        finally:
            for stack in built: stack.__exit__(None, None, None)
        self.assertEqual(stopped, [5])
        self.assertEqual([body['id'] for body in (value for kind, value in wire.records())][5], 'M06')

    def test_composition_items_report_the_records_values(self):
        """M12, M13, M14, M15, M18, M21 and M22 from one composition record, each sanitized; an item whose acquisition
        never ran is FAILED with the kind that ended the run; a composition that could not run fails them all."""
        run = mt.measure(composition=mt.CannedComposition(mt.canned_record()), devices=mt.CannedDevices())
        self.assertEqual(run.value_of('M12'), {'roles': {'CONTROLLER': [[5, 'NODE_EPOLL', 524290, None]], 'BROWSER': [],
                                                         'VERIFIER': [], 'PROXY': []},
                                               # Task 23b (S2-R111 m1): the gate's unbound verdicts, measure only.
                                               'unboundVerdicts': mt.canned_record()['unboundVerdicts']})
        # Task 22 (S2-R95): each spawn's failure frame and refusal, and the probe phase's spawns too.
        spawn = dict(readyMs=150, waitingMs=180, outcome='WAITING', failure=None, frameRefusal=None, readRefusal='NONE',
                     failMs=None)
        self.assertEqual(run.value_of('M13'), {
            'spawns': [dict(spawn, role=role, exitCode=0 if role == 'PROXY' else None)
                       for role in ('CONTROLLER', 'BROWSER', 'VERIFIER', 'PROXY')],
            'probeSpawns': [dict(spawn, role='BROWSER', exitCode=None),
                            dict(spawn, role='CONTROLLER', readyMs=None, waitingMs=None, outcome='ROLE_START_FAILED',
                                 exitCode=78, readRefusal='EOF', failMs=4, failure=dict(
                                     {'errno': None, 'kind': 'FD_DENIED', 'step': 'ATTESTATION', 'site': 'STDIO_LINK'},
                                     **{key: value for key, value in mt.CANNED_SITE.items() if key != 'check'}))],
            # Task 23 (ruling S2-R107 D12 B): the two cleanup outcomes, measure only.
            'eventStop': 'STOPPED', 'rolesStop': 'STOPPED'})
        m14 = run.value_of('M14')
        self.assertEqual((m14['ended'], len(m14['rows']), m14['rows'][1]['status'], m14['rows'][1]['errno']),
                         (None, len(CATALOGUE), 'FAILED', 38))
        self.assertEqual(m14['rows'], mt.canned_rows())
        self.assertEqual(run.value_of('M15'), {
            'acquisitions': [['probe', 'OBSERVED', 900, None], ['roles', 'OBSERVED', 120, None],
                             ['proxy', 'OBSERVED', 30, None], ['runtime', 'OBSERVED', 8, None],
                             ['event', 'OBSERVED', 25, None], ['current-source', 'OBSERVED', 1, None]],
            'epochMs': 900, 'operationMs': list(range(1, len(CATALOGUE) + 1)), 'rehashMs': [40] * 6})
        self.assertEqual(run.value_of('M18'), {'ready': True, 'readyMs': 12, 'readyKind': None, 'stop': 'STOPPED',
                                               'terminalMs': 20, 'exitCode': 0, 'stopPath': 'TERMINAL_ACCEPTED',
                                               'terminalCode': 'COMPLETE', 'cleanupStatus': 'PROVEN'})
        # Task 22e (S2-R101): the stop's measure-only facts pass through as their literals, or null: boot 5's stop (the
        # TERMINAL accepted, cleanup uncertain; the PROXY child stopped while alive, so no exit code), and a read failure.
        proxy_spawns = lambda code: [dict(row, exitCode=code) if row['phase'] == 'ROLES' and row['role'] == 'PROXY'
                                     else row for row in mt.canned_record()['spawns']]
        for proxy_record, code, expected in (
                (dict(ready=True, readyMs=1, readyKind=None, stop='TIMEOUT', terminalMs=7, stopPath='TERMINAL_ACCEPTED',
                      terminalCode='CLEANUP_UNCERTAIN', cleanupStatus='UNCERTAIN'), None, None),
                (dict(ready=True, readyMs=1, readyKind=None, stop='TIMEOUT', terminalMs=1000, stopPath='READ_FAILED',
                      terminalCode=None, cleanupStatus=None), None, None)):
            with self.subTest(stopPath=proxy_record['stopPath']):
                run = mt.measure(composition=mt.CannedComposition(mt.canned_record(proxy=proxy_record,
                                                                                   spawns=proxy_spawns(code))),
                                 devices=mt.CannedDevices())
                self.assertEqual(run.value_of('M18'), dict(proxy_record, exitCode=expected))
        run = mt.measure(composition=mt.CannedComposition(mt.canned_record()), devices=mt.CannedDevices())
        self.assertEqual(run.value_of('M21'), {'forks': 6, 'threaded': 5, 'maxThreads': 3, 'threads': [1, 3, 2, 2, 2, 2]})
        self.assertEqual(run.value_of('M22'), {'steps': 2, 'clocks': [[5, 4], [7, 7]], 'maxDeltaMs': 1})
        failed = mt.canned_record(acquisitions=[['probe', 'OBSERVED', 900, None], ['roles', 'FAILED', 3, 'BOOTSTRAP_FAILED']],
                                  ended='BOOTSTRAP_FAILED', proxy=None)
        run = mt.measure(composition=mt.CannedComposition(failed))
        self.assertEqual([run.status_of(item) for item in ('M12', 'M13', 'M14', 'M15', 'M18', 'M21', 'M22')],
                         ['OBSERVED', 'OBSERVED', 'OBSERVED', 'OBSERVED', 'FAILED', 'OBSERVED', 'OBSERVED'])
        self.assertEqual(run.value_of('M18'), {'kind': 'BOOTSTRAP_FAILED'})
        self.assertEqual({item: run.value_of(item) for item in mt.EVENT_ITEMS},   # Task 16b-2: never reached
                         dict.fromkeys(mt.EVENT_ITEMS, {'kind': 'BOOTSTRAP_FAILED'}))
        no_epoch = mt.canned_record(acquisitions=[['probe', 'FAILED', 1, 'PROBE_EPOCH_UNAVAILABLE']], epoch=None,
                                    ended='PROBE_EPOCH_UNAVAILABLE')
        run = mt.measure(composition=mt.CannedComposition(no_epoch))
        for item in ('M12', 'M13', 'M14', 'M18', 'M22'):
            with self.subTest(item=item):
                self.assertEqual(run.value_of(item), {'kind': 'PROBE_EPOCH_UNAVAILABLE'})
        class Broken:
            def __call__(self, seal): raise HT.TopologyError('ADAPTER_DENIED')
        run = mt.measure(composition=Broken())
        self.assertEqual({item: run.value_of(item) for item in mt.COMPOSED_ITEMS},
                         dict.fromkeys(mt.COMPOSED_ITEMS, {'kind': 'ADAPTER_DENIED'}))

    def test_m20_reports_the_device_set_and_the_disk_ro_value(self):
        """M20 (T10-14; S2-R24; Task 6 `ro`): the device source's accessor under the seal, with no TopologyAuthority: the
        network devices, each virtio device with its driver and transport driver, the disk count and its 'ro' value,
        and the labels the source's own check gives (null when the set is not the pinned one); MEASURE_DENIED without
        the seal."""
        port, rec, _ = tf.native_topology()
        seal = c.measure_seal()
        with self.assertRaisesRegex(tf.topology.TopologyError, DENIED):
            port.devices.measure(object())
        observed = port.devices.measure(seal)
        self.assertEqual((observed['netdevs'], observed['disks'], observed['ro'], observed['labels']),
                         (['lo'], 1, 1, list(tf.topology.HOST_DEVICES)))
        self.assertEqual(len(observed['devices']), len(rec.virtio_drivers))
        run = mt.measure(devices=port.devices)
        value = run.value_of('M20')
        self.assertEqual((run.status_of('M20'), value['ro'], value['netdevs']), ('OBSERVED', 1, ['lo']))
        self.assertIn({'device': 'virtio0', 'driver': 'virtio:' + rec.virtio_drivers[0],
                       'transport': 'pci:virtio-pci'}, value['devices'])
        rec.ro = b'0\n'
        observed = port.devices.measure(seal)
        self.assertEqual((observed['ro'], observed['labels']), (0, None))
        rec.ro = b'yes\n'
        self.assertIsNone(port.devices.measure(seal)['ro'])

    def test_m20_keeps_the_device_facts_when_a_disk_read_fails(self):
        """Fix round 1, review m7 (S2-R69): an OSError listing the disk's block directory makes M20's disks and ro null,
        and one opening its 'ro' attribute makes ro null; the network devices and the virtio devices read before are
        kept, and the item is OBSERVED."""
        port, rec, _ = tf.native_topology()
        rec.disks = None   # the block directory cannot be listed (FileNotFoundError)
        run = mt.measure(devices=port.devices)
        value = run.value_of('M20')
        self.assertEqual(run.status_of('M20'), 'OBSERVED', value)
        self.assertEqual((value['disks'], value['ro'], value['netdevs'], len(value['devices'])),
                         (None, None, ['lo'], len(rec.virtio_drivers)))
        port, rec, _ = tf.native_topology()
        rec.open_errors[rec.block_device() + '/block/vda/ro'] = PermissionError(13, 'inert refusal')
        run = mt.measure(devices=port.devices)
        value = run.value_of('M20')
        self.assertEqual(run.status_of('M20'), 'OBSERVED', value)
        self.assertEqual((value['disks'], value['ro'], value['netdevs']), (1, None, ['lo']))

    def test_the_stop_stops_what_a_failed_proxy_acquisition_started(self):
        """Fix round 1, review m8 (S2-R69): when the trusted embedding returns an object, the proxy acquisition fails
        ADAPTER_DENIED (R11) and keeps that object only for its own cleanup (error.cleanup); the composition's stop
        stops it, records its status as the PROXY side's stop, and stops the roles."""
        h, seal, stopped = ct.BootstrapOwnedCompositionTests.Harness(self), c.measure_seal(), []
        class Started:
            def stop_owned(self, deadline):
                stopped.append(deadline)
                return {'status': 'STOPPED'}
        stack = h.patches()
        stand_in = h.stand_in_entry(stack)
        def entry(*args):
            stand_in(*args)
            return Started()
        composition = HT.MeasurementComposition(seal, binding=h.binding, role_config=h.role_config, fixtures=h.fixture,
                                                proxy_entry=entry, proxy_policy=h.child_admission,
                                                cleanup_budget=h.budget, events=h.events)
        with stack:
            record = composition.run()
        self.assertEqual([row[:2] + row[3:] for row in record['acquisitions']],
                         [['probe', 'OBSERVED', None], ['roles', 'OBSERVED', None], ['proxy', 'FAILED', 'ADAPTER_DENIED']])
        self.assertEqual((len(stopped), record['proxy']['stop'], record['ended']), (1, 'STOPPED', 'ADAPTER_DENIED'))
        self.assertEqual(record['stop'], 'STOPPED')
        self.assertEqual(sorted(h.role_finite.stopped), sorted(handoff.attestation.pid
                                                               for handoff in h.roles._handoffs.values()))


class GatedTopologyTests(unittest.TestCase):
    def test_gated_topology_cases_run_on_the_compositions_own_topology_instance(self):
        """Task 6 M1 (S2-R38 m4; S2-R23's instance-identity class): the gated file's configure_native takes the
        composition's TopologyAuthority with that authority's own topology instance (not the instance the gated file
        loads), and every case then runs on it; an authority whose class is not from an instance loaded from
        guest/topology.py, or a kernel that is not that instance's confinement NativeKernelPort, is refused."""
        guest = load('task16b_guest_topology_test', ROOT / 'tests/guest/topology_test.py')
        cases = guest.TopologyGuestTests
        h = ct.BootstrapOwnedCompositionTests.Harness(self)
        kernel = bt.unsealed_kernel(bt.Bindings())
        self.assertIsNot(guest.topology, HT)
        self.assertIs(type(h.expected), HT.TopologyAuthority)
        try:
            try:
                cases.configure_native(kernel, h.expected)
            except guest.topology.RuntimeGateUnavailable:
                self.fail("the composition's own TopologyAuthority was refused")
            self.assertEqual((cases.topology, cases.authority, cases.kernel), (HT, h.expected, kernel))
        finally:
            cases.kernel = cases.authority = cases.cases = None
            cases.topology = guest.topology
        forged = type('TopologyAuthority', (), {})()
        for name, authority, port in (('an authority from another module', forged, kernel),
                                      ('an offline kernel', h.expected, c.OfflineKernelPort(cf.InertBindings()))):
            with self.subTest(refused=name), self.assertRaisesRegex(guest.topology.RuntimeGateUnavailable,
                                                                    '^NATIVE_TOPOLOGY_PORT_UNAVAILABLE$'):
                cases.configure_native(port, authority)
            self.assertEqual((cases.kernel, cases.topology), (None, guest.topology))


class HarnessGlobalsTests(unittest.TestCase):
    def test_the_harness_restores_the_fixture_globals_it_sets(self):
        """Fix round 1, review m12 (S2-R69): the composition Harness points confinement_test's `c` and `RUN` at its own
        confinement instance and run while its test runs, and puts them back when that test's cleanups run."""
        sentinel = object()
        with mock.patch.object(cf, 'c', sentinel), mock.patch.object(cf, 'RUN', 'f' * 32):
            probe = unittest.TestCase()
            h = ct.BootstrapOwnedCompositionTests.Harness(probe)
            self.assertEqual((cf.c, cf.RUN), (c, h.binding.runId))
            probe.doCleanups()
            self.assertEqual((cf.c, cf.RUN), (sentinel, 'f' * 32))


class CodeRuleTests(unittest.TestCase):
    def test_one_failure_code_rule(self):
        """Fix round 1, review m9 (S2-R69): confinement holds the one failure-code rule (FAILURE_CODE, failure_code,
        failure_kind); no other guest file spells it, measure.py takes a composition failure's kind through topology's
        confinement, and the bootstrap's TERMINAL code is the same rule within the host's 48 bytes."""
        self.assertTrue(callable(getattr(c, 'failure_code', None)), 'the one code rule is absent')
        rule = '(?=[A-Z0-9_]*[G-Z_])'
        paths = sorted((ROOT / 'guest').glob('*.py')) + [ROOT / 'tests/guest/confinement_probe.py',
                                                         ROOT / 'tests/guest/probe_fixtures.py']
        self.assertEqual([path.name for path in paths if rule in path.read_text()], ['confinement.py'])
        self.assertEqual(m._FAILURE_NAME.pattern, c.FAILURE_NAME.pattern)
        self.assertEqual(bt.e._TERMINAL_CODE_LIMIT, 48)
        long_code, hex_code = 'G' + 'X' * 63, 'ABCDEF'
        for error, kind in ((HT.TopologyError(long_code), long_code), (HT.TopologyError(hex_code), 'TopologyError'),
                            (HT.TopologyError('G' + 'X' * 64), 'TopologyError'), (ValueError('x y'), 'ValueError')):
            class Failing:
                def __call__(self, seal, error=error): raise error
            with self.subTest(kind=kind):
                run = mt.measure(composition=Failing())
                self.assertEqual(run.value_of('M12'), {'kind': kind})
        for text, code in ((long_code[:48], long_code[:48]), (long_code[:49], 'BOOTSTRAP_FAILED')):
            self.assertEqual(bt.e._code(bt.e.BootstrapError(text), c), code)


class SealTests(unittest.TestCase):
    def test_the_seal_holds_nothing_and_only_measure_mints_it(self):
        """S2-R3: MeasureSeal holds nothing and refuses construction without confinement's token; measure_seal() is
        called only by measure.py's main (through topology's one passthrough), and the hooks' `measure=` keyword is
        passed only by topology's MeasurementComposition, so no gate path reaches a hook. Fix round 1, review m4
        (S2-R69): no guest file names MeasureSeal or _MEASURE_SEAL_TOKEN (as a name, an attribute or a string, so no
        `__new__` or getattr path can mint one either) outside confinement's own seal definitions; every GUEST_MODULES
        file is scanned, with the probe module and the probe fixtures the bootstrap loads."""
        self.assertEqual(c.MeasureSeal.__slots__, ())
        guest_modules = load('task16b_abi_coverage', ROOT / 'tests/unit/abi_coverage_test.py').GUEST_MODULES
        paths = sorted((ROOT / 'guest').glob('*.py')) + [ROOT / 'tests/guest/confinement_probe.py',
                                                         ROOT / 'tests/guest/probe_fixtures.py']
        self.assertLessEqual(set(guest_modules), {path.name for path in paths})
        names, references = {'MeasureSeal', '_MEASURE_SEAL_TOKEN'}, set()
        def visit(node, owner, path):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                owner = node.name if owner == '<module>' else owner + '.' + node.name
            if ((isinstance(node, ast.Name) and node.id in names) or (isinstance(node, ast.Attribute)
                                                                       and node.attr in names)
                    or (isinstance(node, ast.Constant) and node.value in names)):
                references.add((path.name, owner))
            for child in ast.iter_child_nodes(node):
                visit(child, owner, path)
        for path in paths:
            visit(ast.parse(path.read_text()), '<module>', path)
        self.assertEqual(references, {('confinement.py', '<module>'), ('confinement.py', 'MeasureSeal.__init__'),
                                      ('confinement.py', 'measure_seal'), ('confinement.py', 'measuring')})
        calls = {}
        for path in paths:
            tree = ast.parse(path.read_text())
            for owner in ast.walk(tree):
                if isinstance(owner, (ast.FunctionDef, ast.ClassDef)):
                    for node in ast.walk(owner):
                        if isinstance(node, ast.Call):
                            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, 'id', None)
                            if name in ('measure_seal', 'MeasureSeal'):
                                calls.setdefault(name, set()).add((path.name, owner.name))
                            if any(keyword.arg == 'measure' for keyword in node.keywords):
                                calls.setdefault('measure=', set()).add((path.name, owner.name))
        # measure= is passed by the measurement composition's run (to the epoch and the roles) and its event install
        # (Task 16b-2), by the event source's install (to the owner it builds), and, as the decode mode the sealed epoch
        # chose, by the probe fixtures' own run (S2-R67 R1).
        self.assertEqual(calls, {'measure_seal': {('measure.py', 'main'), ('topology.py', 'measure_seal')},
                                 'MeasureSeal': {('confinement.py', 'measure_seal')},
                                 'measure=': {('topology.py', 'MeasurementComposition'), ('topology.py', 'run'),
                                              ('topology.py', '_install_events'),
                                              ('topology.py', 'LinuxBootstrapEventSource'), ('topology.py', 'install'),
                                              ('confinement_probe.py', '_ProbeFixturesCore'),
                                              ('confinement_probe.py', '_run_confined')}})


if __name__ == '__main__':
    unittest.main()
