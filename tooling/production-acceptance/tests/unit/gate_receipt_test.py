"""Stage 2 Task 15: the gate receipt v1, the measurement record v1 and the independent verifier (contract S12, S11;
decisions S2-D1, S2-D12, S2-D18 A, S2-D21). Offline only: every receipt here is a vector or a fixture, never gate
evidence.

Also the GATE_RECEIPT_EXCHANGE producer: with that variable set to an absent directory,
test_receipt_vectors_verify_and_export writes gate-receipt.json there, the vectors Swift's GateReceiptTests consume
(GATE_RECEIPT_INPUT): each receipt's writer input with its exact canonical bytes, the measurement record, the residual
list, the identities the writer refuses and the build.json forms.

The receipt builder below (build_receipt) is this test's reference for the Swift writer, so the vectors bind the writer
byte for byte. It is test code; the verifier (appliance/verify_gate_receipt.py) is the independent check and shares
none of it."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT.parents[1]
CONTRACT = REPO / 'docs/STAGE2_CONTRACT.md'


def load(name, path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


load('gate_receipt_reference', ROOT / 'tests/unit/gate_receipt_reference.py')
from gate_receipt_reference import *  # noqa: E402,F401,F403 - the reference builder and fixtures (Task 15 review M10)


class GateReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = Artifacts()

    @classmethod
    def tearDownClass(cls):
        cls.fixture.close()

    def verify(self, receipt, artifacts=None, manifest=None):
        raw = receipt if type(receipt) is bytes else canonical(receipt)
        return v.verify(raw, artifacts=artifacts or self.fixture.artifacts, manifest=manifest or self.fixture.manifest)

    def refusal(self, receipt):
        """What verify does with RECEIPT, as text: a refusal's code, ACCEPTED:<verdict>, or UNCAUGHT:<exception> for
        anything that is not a ReceiptError (the verifier's only exception; contract S12)."""
        try:
            return 'ACCEPTED:' + self.verify(receipt)
        except ReceiptError as error:
            return error.code
        except Exception as error:   # noqa: BLE001 - the point is to see any other exception as a value
            return 'UNCAUGHT:' + type(error).__name__

    def with_flipped_byte(self, name):
        def change(artifacts, manifest):
            path = manifest if name == 'manifest' else artifacts / name
            data = bytearray(path.read_bytes())
            data[len(data) // 2] ^= 0x01
            path.write_bytes(bytes(data))
        return self.fixture.copy(change)

    # MARK: brief tests

    def test_receipt_schema_exact_and_canonical(self):
        self.assertEqual(set(R), RECEIPT_KEYS)
        self.assertEqual(canonical_bytes(R), RAW)
        self.assertEqual(v.RECEIPT_KEYS, RECEIPT_KEYS)
        self.assertEqual(PROJECTION_IDS, topology.FIXED_PROBE_IDS)
        self.assertEqual(v.PROJECTION_IDS, PROJECTION_IDS)
        for block, keys in BLOCK_KEYS.items():
            with self.subTest(block=block):
                self.assertEqual(set(R[block]), keys)
        self.assertEqual(len(R['probes']['projection']), 12)
        self.assertEqual(len(R['probes']['operations']), 94)
        self.assertTrue(all(set(row) == OPERATION_KEYS for row in R['probes']['operations']))
        # Every attested row carries a null delta (contract S12).
        self.assertTrue(all(row['receiverDelta'] is None for row in R['probes']['operations']
                            if row['receiverBasis'] == 'NO_NETWORK_DEVICE'))
        self.assertEqual(self.verify(RAW), QUALIFIED)
        # Non-canonical bytes of the same receipt are refused.
        self.assertRaisesRegex(ReceiptError, 'SCHEMA', self.verify, json.dumps(R, sort_keys=True).encode('ascii'))

    def test_qualified_requires_every_condition(self):
        self.assertEqual(v.verdict(R), QUALIFIED)
        for cond in CONDITIONS:
            with self.subTest(condition=cond):
                self.assertEqual(v.verdict(flip(cond)), FAILED)

    def test_qualified_rejected_with_one_failed_current_check(self):
        self.assertEqual(v.verdict(with_supervision(R, verified=14)), FAILED)
        self.assertRaisesRegex(ReceiptError, 'VERDICT', self.verify, with_supervision(R, verified=14))

    def test_qualified_rejected_with_drift_terminal_code(self):
        self.assertEqual(v.verdict(with_supervision(R, terminalCode='EVENT_DRIFT')), FAILED)
        self.assertRaisesRegex(ReceiptError, 'VERDICT', self.verify, with_supervision(R, terminalCode='EVENT_DRIFT'))

    def test_attested_row_with_numeric_delta_rejected(self):
        self.assertRaisesRegex(ReceiptError, 'ATTESTED_COUNT', self.verify,
                               with_operation(R, 'BROWSER.socket-IPV4-TCP', receiverDelta=0))
        # Also on a FAILED receipt, with the basis also flipped to COUNTED, and on an attested projection row.
        failed = receipt_of('verified_14')
        self.assertEqual(self.verify(failed), FAILED)
        self.assertRaisesRegex(ReceiptError, 'ATTESTED_COUNT', self.verify,
                               with_operation(failed, 'CONTROLLER.DNS-UDP', receiverDelta=0))
        self.assertRaisesRegex(ReceiptError, 'ATTESTED_COUNT', self.verify,
                               with_operation(R, 'BROWSER.socket-IPV6-TCP', receiverDelta=0, receiverBasis='COUNTED'))
        attested_projection = copy.deepcopy(R)
        attested_projection['probes']['projection'][1]['ownedReceiverCount'] = 0
        self.assertRaisesRegex(ReceiptError, 'ATTESTED_COUNT', self.verify, attested_projection)

    def test_measurement_record_rejected_as_verdict(self):
        self.assertRaisesRegex(ReceiptError, 'NOT_A_RECEIPT', self.verify, MEASUREMENT_RECORD)
        # Whatever its content: each status, a verdict field, a receipt's keys, a non-canonical or malformed body.
        variants = [dict(MEASUREMENT_RECORD, items=[dict(MEASUREMENT_RECORD['items'][0], status=status)])
                    for status in MEASUREMENT_STATUSES + ('PASSED',)]
        variants += [dict(MEASUREMENT_RECORD, verdict=QUALIFIED), {**R, 'kind': 'MEASUREMENT_RECORD'},
                     {**R, 'mode': 'MEASURE'}, dict(MEASUREMENT_RECORD, extra={'pid': 812})]
        for variant in variants:
            with self.subTest(keys=sorted(variant)):
                self.assertRaisesRegex(ReceiptError, 'NOT_A_RECEIPT', self.verify, variant)
        self.assertRaisesRegex(ReceiptError, 'NOT_A_RECEIPT', self.verify,
                               json.dumps(MEASUREMENT_RECORD, indent=2).encode('ascii'))
        self.assertRaisesRegex(ReceiptError, 'NOT_A_RECEIPT', self.verify,
                               b'{"kind":"MEASUREMENT_RECORD","value":1.5,"verdict":"%s"}' % QUALIFIED.encode())

    def test_receipt_with_pid_path_or_raw_audit_text_rejected(self):
        for extra in ({'pid': 812}, {'path': '/proc/812/fd'}, {'raw': 'audit(1.000:5): pid=812'}):
            with self.subTest(extra=extra):
                self.assertRaisesRegex(ReceiptError, 'SCHEMA', self.verify, dict(R, **extra))
                for block in ('host', 'run', 'admission', 'supervision', 'vsock'):
                    nested = copy.deepcopy(R)
                    nested[block].update(extra)
                    self.assertRaisesRegex(ReceiptError, 'SCHEMA', self.verify, nested)
                row = copy.deepcopy(R)
                row['probes']['operations'][0].update(extra)
                self.assertRaisesRegex(ReceiptError, 'SCHEMA', self.verify, row)
        # Free text in a code field is refused too.
        self.assertRaisesRegex(ReceiptError, 'SCHEMA', self.verify,
                               with_supervision(receipt_of('terminal_event_drift'), terminalCode='audit(1.000:5)'))

    def test_artifact_digest_mismatch_rejected(self):
        artifacts, manifest = self.with_flipped_byte('kernel')
        self.assertRaisesRegex(ReceiptError, 'ARTIFACT_MISMATCH', self.verify, R, artifacts=artifacts, manifest=manifest)
        for name in ('initramfs', 'base', 'build-record-a.json', 'build-record-b.json', 'build.json', 'manifest'):
            with self.subTest(artifact=name):
                artifacts, manifest = self.with_flipped_byte(name)
                self.assertRaisesRegex(ReceiptError, 'ARTIFACT_MISMATCH', self.verify, R,
                                       artifacts=artifacts, manifest=manifest)
        # The receipt's own digests are bound too: each one changed is a mismatch.
        for block, key in (('appliance', 'kernelSHA256'), ('appliance', 'manifestDigest'),
                           ('appliance', 'eventReferenceDigest'), ('appliance', 'coverageDigest'),
                           ('repository', 'commit')):
            with self.subTest(field=key):
                other = copy.deepcopy(R)
                other[block][key] = 'a' * len(other[block][key])
                self.assertRaisesRegex(ReceiptError, 'ARTIFACT_MISMATCH', self.verify, other)
        # A symlinked artifact and a manifest the receipt is not about are refused.
        def link(artifacts, manifest):
            (artifacts / 'kernel').rename(artifacts / 'kernel.real')
            (artifacts / 'kernel').symlink_to(artifacts / 'kernel.real')
        artifacts, manifest = self.fixture.copy(link)
        self.assertRaisesRegex(ReceiptError, 'ARTIFACT_MISMATCH', self.verify, R, artifacts=artifacts, manifest=manifest)
        # The manifest's provenance.sourceRevision is the receipt's repository.commit (S2-R47; Task 18 writes both).
        for change in ({'provenance': {'assemblyMode': 'SYNTHETIC', 'sourceRevision': COMMIT}},
                       {'provenance': {'assemblyMode': 'NATIVE_ARM64_LINUX', 'sourceRevision': 'f' * 40}},
                       {'payloadState': 'INCOMPLETE'},
                       {'policy': {'bootstrapComposition': {**composition_v2(), 'version': 1}}}):
            with self.subTest(manifest=json.dumps(change, sort_keys=True)[:90]):
                value = {**manifest_value(), **change}
                other = copy.deepcopy(R)
                other['appliance']['manifestDigest'] = sha(manifest_bytes(value))
                def write(artifacts, manifest, value=value):
                    manifest.write_bytes(manifest_bytes(value))
                artifacts, manifest = self.fixture.copy(write)
                self.assertRaisesRegex(ReceiptError, 'ARTIFACT_MISMATCH', self.verify, other,
                                       artifacts=artifacts, manifest=manifest)

    def test_receipt_launcher_must_be_the_manifests_host_launcher(self):
        """Task 17 checkpoint review I1 (ruling S2-R74; contract S9, S12): the receipt's host.launcherSHA256 must be the
        sha256 of the manifest's one hostLauncher component (finalize --host-launcher fills it). A receipt from any
        other launcher, or a manifest that binds none, another or two, is ARTIFACT_MISMATCH."""
        self.assertEqual(self.verify(R), QUALIFIED)
        self.assertEqual(R['host']['launcherSHA256'], LAUNCHER)
        # A receipt written by another launcher (a stale or unsigned build) against the same manifest.
        for name, digest in (('flipped', LAUNCHER[:-1] + ('0' if LAUNCHER[-1] != '0' else '1')),
                             ('other', sha(b'another launcher'))):
            with self.subTest(receipt=name):
                other = copy.deepcopy(R)
                other['host']['launcherSHA256'] = digest
                self.assertEqual(self.refusal(other), 'ARTIFACT_MISMATCH')
        # A manifest that binds no launcher, another launcher, or two, against the receipt (its digest updated to it).
        others = {'none': [], 'missing': [dict(host_launcher_component(), id='hostBroker')],
                  'other': [host_launcher_component(sha(b'another launcher'))],
                  'two': [host_launcher_component(), host_launcher_component()],
                  'not a list': {'hostLauncher': host_launcher_component()}, 'absent': None}
        for name, components in others.items():
            with self.subTest(manifest=name):
                value = manifest_value()
                if components is None:
                    del value['components']
                else:
                    value['components'] = components
                other = copy.deepcopy(R)
                other['appliance']['manifestDigest'] = sha(manifest_bytes(value))
                def write(artifacts, manifest, value=value):
                    manifest.write_bytes(manifest_bytes(value))
                artifacts, manifest = self.fixture.copy(write)
                self.assertRaisesRegex(ReceiptError, 'ARTIFACT_MISMATCH', self.verify, other,
                                       artifacts=artifacts, manifest=manifest)

    # MARK: carried items

    def test_residuals_are_exactly_appendix_b_on_every_receipt(self):  # scan X33
        self.assertEqual(R['residuals'], RESIDUALS)
        for name in ('qualified', 'verified_14', 'missed_initial_deadline'):
            receipt = receipt_of(name)
            for label, residuals in (('omitted', RESIDUALS[:5] + RESIDUALS[6:]),
                                     ('extra', RESIDUALS + ['R-EXTRA']),
                                     ('reordered', [RESIDUALS[1], RESIDUALS[0]] + RESIDUALS[2:]),
                                     ('empty', [])):
                with self.subTest(receipt=name, residuals=label):
                    self.assertRaisesRegex(ReceiptError, 'RESIDUALS', self.verify, dict(receipt, residuals=residuals))

    def test_verifier_residuals_match_the_contract_appendix_b(self):  # scan X33
        self.assertEqual(len(RESIDUALS), 12)
        self.assertIn('R-FILTER-DIGEST-INTENDED', RESIDUALS)  # S2-D18 A: no read-back field
        self.assertEqual(list(v.RESIDUALS), RESIDUALS)

    def test_a_qualified_claim_the_rule_refutes_is_refused(self):
        # Task 4 M3: a failed final fence ends STOPPED with generation 2, which is never QUALIFIED.
        self.assertEqual(v.verdict(with_supervision(R, generation=2)), FAILED)
        claims = {'catalogue_mismatch': receipt_of('catalogue_mismatch'),
                  'stopped_generation_2': with_supervision(R, generation=2),
                  'accepts_total_2': dict(R, vsock=dict(R['vsock'], acceptsTotal=2)),  # S2-R42
                  'positive_accepts_2': dict(R, vsock=dict(R['vsock'], acceptsTotal=2, positiveAccepts=2))}
        self.assertEqual(claims['catalogue_mismatch']['verdict'], QUALIFIED)
        for name, claim in claims.items():
            with self.subTest(claim=name):
                self.assertRaisesRegex(ReceiptError, 'VERDICT', self.verify, claim)

    def test_no_route_basis_accepted_only_for_the_measured_operations(self):
        # Task 23 (S2-R107 D2): a receipt reports NO_ROUTE as its own basis, apart from the kernel-filter bases. The
        # verifier accepts it on exactly the 22 IP-family operations M14 measured, and on no other operation.
        operations = [row['operation'] for row in R['probes']['operations']]
        measured = [operations[index] for index in NO_ROUTE_INDEXES]
        self.assertEqual(len(measured), 22)
        self.assertEqual(sorted(measured), sorted(op for op in operations if re.search('IPV[46]|DNS-', op)))
        qualified = receipt_of('no_route_measured')
        self.assertEqual(qualified['verdict'], QUALIFIED)
        self.assertEqual([row['operation'] for row in qualified['probes']['operations'] if row['basis'] == 'NO_ROUTE'],
                         measured)
        self.assertEqual(self.verify(qualified), QUALIFIED)
        self.assertEqual(receipt_of('no_route_unmeasured')['verdict'], QUALIFIED)
        self.assertRaisesRegex(ReceiptError, 'VERDICT', self.verify, receipt_of('no_route_unmeasured'))
        base = qualified_input()
        for index, operation in enumerate(operations):
            inp = changed(base)
            inp['outcome']['probeResults'][index]['basis'] = 'NO_ROUTE'
            claim = build_receipt(inp)
            self.assertEqual(claim['verdict'], QUALIFIED)
            with self.subTest(operation=operation):
                if index in NO_ROUTE_INDEXES:
                    self.assertEqual(self.verify(claim), QUALIFIED)
                else:
                    self.assertRaisesRegex(ReceiptError, 'VERDICT', self.verify, claim)

    def test_schema_refusals(self):
        def edit(path, value, base=None):
            result = copy.deepcopy(base or R)
            target, keys = result, path.split('.')
            for key in keys[:-1]:
                target = target[int(key)] if type(target) is list else target[key]
            if value is KeyError:
                del target[keys[-1]]
            else:
                target[keys[-1]] = value
            return result
        failed = receipt_of('missed_initial_deadline')
        cases = {
            'version_bool': edit('version', True), 'version_2': edit('version', 2),
            'kind_other': None, 'profile_other': edit('profile', 'NETWORKED'),
            'verdict_other': edit('verdict', 'QUALIFIED'), 'failure_code_on_qualified': edit('failureCode', 'CLOCK'),
            'failed_without_code': edit('failureCode', None, failed), 'missing_block': edit('vsock', KeyError),
            'missing_key': edit('run.challengeToHandoffMs', KeyError),
            'os_build_text': edit('host.osBuild', 'macOS 27'), 'cdhash_short': edit('host.launcherCDHash', 'a' * 39),
            'entitlements_extra': edit('host.entitlements', ['com.apple.security.virtualization', 'x.y']),
            'one_build_record': edit('appliance.buildRecordSHA256s', [sha(b'a')]),
            'run_id_upper': edit('run.runId', R['run']['runId'].upper()),
            'ended_float': edit('run.hostEndedAtMs', 1.5), 'timing_negative': edit('run.challengeToHandoffMs', -1),
            'admission_half_null': edit('admission.lostCount', None),
            'projection_without_admission': edit('probes.projection', expected_projection(), failed),
            'projection_11_rows': edit('probes.projection', expected_projection()[:11]),
            'projection_reordered': edit('probes.projection', expected_projection()[::-1]),
            'operations_93': edit('probes.operations', R['probes']['operations'][:93]),
            'operation_duplicate': edit('probes.operations.1.operation', R['probes']['operations'][0]['operation']),
            'operation_basis_unknown': edit('probes.operations.0.basis', 'NOT_A_BASIS'),
            'operation_denied_int': edit('probes.operations.0.denied', 1),
            'counted_null_delta': edit('probes.operations.0.receiverDelta', None),
            'counted_delta_256': edit('probes.operations.0.receiverDelta', 256),
            'vsock_negative': edit('vsock.acceptsOutsideWindows', -1),
            'vsock_over_total': edit('vsock.positiveAccepts', 2),
            'checks_bool': edit('supervision.verified', True),
            'generation_without_terminal': edit('supervision.terminalCode', None),
            'generation_zero': edit('supervision.generation', 0),
            'proven_without_terminal': edit('supervision.terminalCode', None,
                                            edit('supervision.lostCount', None, edit('supervision.generation', None))),
            'cleanup_other': edit('cleanup', 'DONE'), 'residuals_text': edit('residuals', 'R-IP-RECEIVERS-ATTESTED'),
            'not_ascii': None,
        }
        cases['kind_other'] = {**R, 'kind': 'BOOTSTRAP_GATE_RECEIPT_V2'}
        for name, receipt in cases.items():
            with self.subTest(case=name):
                if name == 'kind_other':
                    self.assertRaisesRegex(ReceiptError, 'NOT_A_RECEIPT', self.verify, receipt)
                elif name == 'not_ascii':
                    raw = RAW.replace(b'"osBuild":"26B131"', '"osBuild":"26B13é"'.encode('utf-8'))
                    self.assertRaisesRegex(ReceiptError, 'SCHEMA', self.verify, raw)
                else:
                    self.assertRaisesRegex(ReceiptError, 'SCHEMA', self.verify, receipt)
        for raw in (b'', b'not json', b'[]', b'{"kind":"BOOTSTRAP_GATE_RECEIPT","kind":"BOOTSTRAP_GATE_RECEIPT"}',
                    RAW.replace(b'"version":1', b'"version":1.0'), RAW + b'\n'):
            with self.subTest(raw=raw[:40]):
                self.assertRaises(ReceiptError, self.verify, raw)
        # Review I1: an array or object where a string, number or flag belongs (unhashable, so a set membership test
        # would raise) is refused SCHEMA, never an uncaught exception. Every field, top level, block and row.
        paths = ['version', 'verdict', 'failureCode', 'profile', 'mode', 'residuals', 'cleanup', *BLOCK_KEYS]
        paths += ['%s.%s' % (block, key) for block, keys in BLOCK_KEYS.items() if block != 'probes' for key in keys]
        paths += ['probes.operations.0.' + key for key in sorted(OPERATION_KEYS)]
        paths += ['probes.projection.0.' + key for key in ('identifier', 'attempted', 'outcome', 'ownedReceiverCount',
                                                          'receiverBasis')]
        for path in sorted(paths):
            for value in ([], {}):
                with self.subTest(unhashable=path, value=value):
                    # An empty residual list is a well-formed list of strings, refused by the pin, not the schema.
                    expected = 'RESIDUALS' if (path, value) == ('residuals', []) else 'SCHEMA'
                    self.assertEqual(self.refusal(edit(path, value)), expected)
        self.assertEqual(self.refusal(edit('kind', [])), 'NOT_A_RECEIPT')

    def test_receipt_vectors_verify_and_export(self):  # the GATE_RECEIPT_EXCHANGE producer (scan X33)
        # The vectors are this test's reference builder's output; the export is written first, then every vector
        # is checked with the independent verifier (a refusal fails this test, and BROAD with it).
        built = [(name, build_receipt(inp), inp, expected) for name, inp, expected in vector_inputs()]
        vectors = [{'name': name, 'input': inp, 'receipt': canonical(receipt).decode('ascii'),
                    'sha256': sha(canonical(receipt)), 'verdict': receipt['verdict'],
                    'failureCode': receipt['failureCode']} for name, receipt, inp, _ in built]
        refused = [{'name': name, 'identity': ident} for name, ident in invalid_identities()]
        measurement = canonical(MEASUREMENT_RECORD)
        valid, invalid = build_json_forms()
        export = {'version': 1, 'residuals': RESIDUALS, 'receipts': vectors, 'invalidIdentities': refused,
                  'measurement': {'input': measurement_input(), 'record': measurement.decode('ascii')},
                  'measurementStatuses': list(MEASUREMENT_STATUSES),
                  'invalidMeasurementItems': [{'name': n, 'item': item} for n, item in invalid_measurement_items()],
                  'buildJson': {'valid': valid, 'commit': COMMIT, 'buildRecordSHA256s': BUILD['buildRecordSHA256s'],
                                'invalid': [{'name': n, 'text': t} for n, t in invalid]}}
        target = os.environ.get('GATE_RECEIPT_EXCHANGE')
        if target is not None:
            self.assertFalse(Path(target).exists(), 'exchange must start absent')
            Path(target).mkdir(parents=False)
            with (Path(target) / 'gate-receipt.json').open('xb') as handle:
                handle.write(canonical(export))
        for name, receipt, _, expected in built:
            with self.subTest(vector=name):
                if expected in (QUALIFIED, FAILED):
                    self.assertEqual(self.verify(receipt), expected)
                else:
                    self.assertRaisesRegex(ReceiptError, expected, self.verify, receipt)
        codes = {vector['name']: vector['failureCode'] for vector in vectors}
        self.assertEqual(codes['positive_accepts_2'], 'VSOCK_POSITIVE_ACCEPTS')
        self.assertEqual(codes['accepts_total_2'], 'VSOCK_ACCEPTS_TOTAL')
        self.assertEqual(codes['stopped_generation_2'], 'SUPERVISION_GENERATION')
        self.assertEqual(codes['missed_initial_deadline'], 'CHALLENGE_EXPIRED')
        self.assertEqual(codes['run_failure_malformed'], 'RUN_FAILED')
        self.assertEqual((codes['admission_other_run'], codes['admission_other_manifest']),
                         ('ADMISSION_MISMATCH', 'ADMISSION_MISMATCH'))
        # Every identity the writer refuses is refused by the verifier as well.
        for name, ident in invalid_identities():
            with self.subTest(identity=name):
                self.assertRaisesRegex(ReceiptError, 'SCHEMA', self.verify,
                                       build_receipt({'identity': ident, 'outcome': qualified_input()['outcome']}))
        self.assertRaisesRegex(ReceiptError, 'NOT_A_RECEIPT', self.verify, measurement)
        self.assertEqual(v.read_build_json(valid.encode('ascii')), (COMMIT, tuple(BUILD['buildRecordSHA256s'])))
        for name, text in invalid:
            with self.subTest(build_json=name):
                self.assertRaisesRegex(ReceiptError, 'ARTIFACT_MISMATCH', v.read_build_json, text.encode('ascii'))

    def test_verifier_imports_nothing_from_guest_or_host(self):
        raw = Path(self.fixture.root) / 'receipt.json'
        raw.write_bytes(RAW)
        mismatch = Path(self.fixture.root) / 'mismatch.json'
        mismatch.write_bytes(canonical(receipt_of('catalogue_mismatch')))
        # A fresh interpreter: an audit hook records every file it opens (a load registered in sys.modules or not),
        # then the verifier is loaded and run on a QUALIFIED receipt and on a catalogue mismatch.
        script = '\n'.join([
            'import importlib.util, json, os, sys',
            'from pathlib import Path',
            'opened = []',
            "sys.addaudithook(lambda event, args: opened.append(args[0]) if event == 'open' and args"
            " and isinstance(args[0], (str, bytes, os.PathLike)) else None)",
            'root = Path(sys.argv[1])',
            "spec = importlib.util.spec_from_file_location('vgr', root / 'appliance/verify_gate_receipt.py')",
            "m = importlib.util.module_from_spec(spec); sys.modules['vgr'] = m; spec.loader.exec_module(m)",
            'kw = dict(artifacts=Path(sys.argv[4]), manifest=Path(sys.argv[5]))',
            'qualified = m.verify(Path(sys.argv[2]).read_bytes(), **kw)',
            'try:',
            '    m.verify(Path(sys.argv[3]).read_bytes(), **kw); refused = None',
            'except m.ReceiptError as error:',
            '    refused = error.code',
            "paths = list(opened) + [getattr(module, '__file__', None) for module in list(sys.modules.values())]",
            'loaded = sorted({str(Path(os.fsdecode(path)).resolve()) for path in paths if path',
            "                 and any(Path(os.fsdecode(path)).resolve().is_relative_to(root / part) for part in ('guest', 'host'))})",
            "print(json.dumps({'qualified': qualified, 'refused': refused, 'loaded': loaded, 'catalogue': len(m.catalogue()),"
            " 'catalogueOpened': any(Path(os.fsdecode(p)).name == 'confinement_probe.py' for p in opened)}))",
        ])
        result = subprocess.run([sys.executable, '-B', '-I', '-c', script, str(ROOT), str(raw), str(mismatch),
                                 str(self.fixture.artifacts), str(self.fixture.manifest)],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        # The hook sees files: the catalogue it does load is seen, and nothing under guest/ or host/ is.
        self.assertEqual(report, {'qualified': QUALIFIED, 'refused': 'VERDICT', 'loaded': [], 'catalogue': 94,
                                  'catalogueOpened': True})

    def test_receipt_canonicalisation_is_the_handoff_and_manifest_rule(self):
        for name in ('qualified', 'missed_initial_deadline', 'terminal_missing'):
            receipt = receipt_of(name)
            with self.subTest(receipt=name):
                raw = v.canonical_bytes(receipt)
                # The handoff digest's rule (guest/topology.py _canonical) and the serial body rule (serial_frames).
                self.assertEqual(raw, topology._canonical(receipt))
                self.assertEqual(raw, frames.canonical(receipt))
                # The manifest rule (guest/protocol.py canonical_document) gives the same bytes: a receipt is ASCII.
                self.assertEqual(raw, manifest_bytes(receipt))
                self.assertTrue(raw.isascii())

    def test_cli_prints_the_verdict_only_for_a_qualified_receipt(self):
        def run(receipt, *extra):
            path = Path(tempfile.mkdtemp(dir=self.fixture.root)) / 'receipt.json'
            path.write_bytes(receipt if type(receipt) is bytes else canonical(receipt))
            argv = ['--receipt', str(path), '--artifacts', str(self.fixture.artifacts),
                    '--manifest', str(self.fixture.manifest), *extra]
            out, err = io.StringIO(), io.StringIO()
            try:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = v.main(argv)
            except Exception as error:   # noqa: BLE001 - an escaping exception is an exit-1 crash, shown as a value
                return 'UNCAUGHT:' + type(error).__name__, out.getvalue(), err.getvalue()
            return code, out.getvalue(), err.getvalue()
        self.assertEqual(run(RAW), (0, '%s %s\n' % (QUALIFIED, sha(RAW)), ''))
        self.assertEqual(run(receipt_of('verified_14')), (78, '', '%s SUPERVISION_INCOMPLETE\n' % FAILED))
        self.assertEqual(run(MEASUREMENT_RECORD), (78, '', 'NOT_A_RECEIPT\n'))
        self.assertEqual(run(RAW, '--verbose'), (78, '', 'USAGE\n'))
        # Review I1: a refusal is always its code and 78, never a crash (an unhashable basis).
        self.assertEqual(run(with_operation(R, 'BROWSER.socket-AF_VSOCK', basis=[])), (78, '', 'SCHEMA\n'))

    def test_a_missing_or_unloadable_catalogue_refuses_catalogue_unavailable(self):  # review M9
        # A copy of the verifier beside no catalogue, an unloadable one and one without 94 operations, run as the CLI.
        receipt = Path(self.fixture.root) / 'catalogue-receipt.json'
        receipt.write_bytes(RAW)
        for name, catalogue in (('missing', None), ('unloadable', b'raise RuntimeError("catalogue")\n'),
                                ('empty', b'PROBES = {}\n')):
            with self.subTest(catalogue=name):
                root = Path(tempfile.mkdtemp(prefix='catalogue-', dir=self.fixture.root))
                (root / 'appliance').mkdir()
                shutil.copyfile(ROOT / 'appliance/verify_gate_receipt.py', root / 'appliance/verify_gate_receipt.py')
                if catalogue is not None:
                    (root / 'tests/guest').mkdir(parents=True)
                    (root / 'tests/guest/confinement_probe.py').write_bytes(catalogue)
                result = subprocess.run([sys.executable, '-B', '-I', str(root / 'appliance/verify_gate_receipt.py'),
                                         '--receipt', str(receipt), '--artifacts', str(self.fixture.artifacts),
                                         '--manifest', str(self.fixture.manifest)],
                                        capture_output=True, text=True, timeout=60)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (78, '', 'CATALOGUE_UNAVAILABLE\n'))


def canonical_bytes(value):
    return v.canonical_bytes(value)


if __name__ == '__main__':
    unittest.main()
