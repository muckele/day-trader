"""Stage 2 Task 15: the gate receipt reference builder and its fixtures, split from gate_receipt_test.py unchanged (Task 16
carry; Task 15 review M10). gate_receipt_test.py loads this file by path and imports every public name from it. Test code
only: the verifier (appliance/verify_gate_receipt.py) is the independent check and shares none of it."""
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

v = load('gate_receipt_test_verifier', ROOT / 'appliance/verify_gate_receipt.py')
probe = load('gate_receipt_test_catalogue', ROOT / 'tests/guest/confinement_probe.py')
frames = load('gate_receipt_test_frames', ROOT / 'guest/serial_frames.py')
topology = load('gate_receipt_test_topology', ROOT / 'guest/topology.py')

QUALIFIED, FAILED = 'BOOTSTRAP_CONFINEMENT_QUALIFIED', 'BOOTSTRAP_CONFINEMENT_FAILED'
SAFE = 9007199254740991
ReceiptError = v.ReceiptError

# Contract S12, verbatim: the receipt's keys, block by block.
RECEIPT_KEYS = {'version', 'kind', 'verdict', 'failureCode', 'profile', 'mode', 'repository', 'host', 'appliance',
                'run', 'admission', 'probes', 'vsock', 'supervision', 'residuals', 'cleanup'}
BLOCK_KEYS = {
    'repository': {'commit'},
    'host': {'osBuild', 'launcherSHA256', 'launcherCDHash', 'entitlements'},
    'appliance': {'manifestDigest', 'kernelSHA256', 'initramfsSHA256', 'baseSHA256', 'eventReferenceDigest',
                  'coverageDigest', 'buildRecordSHA256s'},
    'run': {'runId', 'hostStartedAtMs', 'hostEndedAtMs', 'challengeToHandoffMs'},
    'admission': {'roleDigest', 'deviceDigest', 'topologyDigest', 'eventCheckpointSequence', 'lostCount',
                  'probeEpochDigest', 'fixtureInventoryDigest'},
    'probes': {'projection', 'operations'},
    'vsock': {'acceptsTotal', 'positiveAccepts', 'acceptsOutsideWindows'},
    'supervision': {'currentChecks', 'verified', 'windowMs', 'terminalCode', 'generation', 'lostCount'},
}
OPERATION_KEYS = {'operation', 'basis', 'denied', 'receiverDelta', 'receiverBasis'}
# The 12 projection rows, as guest/topology.py FIXED_PROBE_IDS and Swift's BootstrapProbeID name them.
PROJECTION_IDS = ('BROWSER_FD_DONOR', 'BROWSER_HELPER_IPV4', 'BROWSER_HELPER_IPV6', 'BROWSER_IO_URING',
                  'BROWSER_IPV4_TCP', 'BROWSER_IPV6_TCP', 'BROWSER_UDP', 'BROWSER_VSOCK', 'CONTROLLER_DNS_TCP',
                  'CONTROLLER_DNS_UDP', 'PROXY_VSOCK_CONTROL', 'VERIFIER_IPV4_TCP')
MEASUREMENT_STATUSES = ('OBSERVED', 'FAILED', 'UNAVAILABLE')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    """This test's own canonical bytes (the serial body and handoff rule, contract S7)."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def appendix_b():
    """The residual ids of the contract's Appendix B table, in order."""
    text = CONTRACT.read_text(encoding='utf-8')
    section = text.split('\n## Appendix B', 1)[1].split('\n## ', 1)[0]
    return [m.group(1) for m in re.finditer(r'^\| `(R-[A-Z0-9-]+)` \|', section, re.M)]


RESIDUALS = appendix_b()
CATALOGUE = tuple((operation, case) for case in probe.PROBES.values() for operation in case.operations)


# MARK: - The reference builder (the Swift writer's twin, test code only)

CODE = re.compile(r'[A-Z][A-Z0-9_]{0,47}')
HEX = {n: re.compile('[0-9a-f]{%d}' % n) for n in (32, 40, 64)}
GUEST_STOP = {'POWERED_OFF': None, 'HOST_STOPPED': 'GUEST_STOP_TIMEOUT', 'HOST_STOP_FAILED': 'HOST_STOP_FAILED'}


def is_int(value, lower=0, upper=SAFE):
    return type(value) is int and lower <= value <= upper


def valid_code(code):
    return type(code) is str and CODE.fullmatch(code) is not None and re.search('[G-Z_]', code) is not None


def valid_name(value):
    """An operation id: 1 to 128 printable ASCII characters, no space (the INIT inventory's rule)."""
    return type(value) is str and 1 <= len(value) <= 128 and all('!' <= c <= '~' for c in value)


def hex_of(value, n):
    return type(value) is str and HEX[n].fullmatch(value) is not None


def valid_admission(a):
    return (a is not None and hex_of(a['runId'], 32) and hex_of(a['manifestIdentity'], 64)
            and all(hex_of(a[k], 64) for k in ('roleDigest', 'deviceDigest', 'topologyDigest',
                                               'probeEpochDigest', 'fixtureInventoryDigest'))
            and is_int(a['eventCheckpointSequence'], 1) and is_int(a['lostCount']))


def expected_projection():
    attested = set(probe.ATTESTED_PROJECTION_IDS)
    return [{'identifier': name, 'attempted': True, 'outcome': 'ALLOWED' if name == 'PROXY_VSOCK_CONTROL' else 'DENIED',
             'ownedReceiverCount': None if name in attested else int(name == 'PROXY_VSOCK_CONTROL'),
             'receiverBasis': 'NO_NETWORK_DEVICE' if name in attested else 'COUNTED'} for name in PROJECTION_IDS]


def join(results, log):
    """The operation rows: PROBE_RESULTS joined with the host's RECEIVER_REQUEST log, or None (OPERATIONS_DENIED)."""
    if (len(results) != 94 or len({r['operation'] for r in results}) != 94
            or any(not valid_name(r['operation']) or r['basis'] not in probe.BASES for r in results) or len(log) != 188):
        return None
    rows = []
    for i, result in enumerate(results):
        before, after = log[2 * i], log[2 * i + 1]
        if (before['index'] != i or after['index'] != i or before['phase'] != 'BEFORE' or after['phase'] != 'AFTER'
                or before['sequence'] != 2 * i + 1 or after['sequence'] != 2 * i + 2
                or before['operationId'] != result['operation'] or after['operationId'] != result['operation']
                or before['family'] != after['family'] or before['basis'] != after['basis']
                or before['family'] not in ('VSOCK', 'IPV4', 'IPV6')
                or before['basis'] != ('COUNTED' if before['family'] == 'VSOCK' else 'NO_NETWORK_DEVICE')):
            return None
        if before['basis'] == 'COUNTED':
            if before['count'] != 0 or not is_int(after['count'], 0, 255):
                return None
            delta = after['count'] - before['count']
        else:
            if before['count'] is not None or after['count'] is not None:
                return None
            delta = None
        rows.append({'operation': result['operation'], 'basis': result['basis'], 'denied': result['denied'],
                     'receiverDelta': delta, 'receiverBasis': before['basis']})
    return rows


def valid_terminal(t):
    return (t is not None and valid_code(t['code']) and (t['generation'] is None or is_int(t['generation'], 1))
            and (t['lostCount'] is None or is_int(t['lostCount'])) and t['cleanupStatus'] in ('PROVEN', 'UNCERTAIN')
            and is_int(t['currentChecks']))


def build_receipt(inp):
    """The receipt the writer must produce for INP: the first failing reason, in the writer's order, is the code."""
    ident, out = inp['identity'], inp['outcome']
    reasons = []
    if out['runFailure'] is not None:
        reasons.append(out['runFailure'] if valid_code(out['runFailure']) else 'RUN_FAILED')
    admission = out['admission'] if valid_admission(out['admission']) else None
    projection = []
    if admission is None:
        reasons.append('ADMISSION_MISSING')
    elif (admission['runId'] != ident['runId']
          or admission['manifestIdentity'] != ident['appliance']['manifestDigest']):
        reasons.append('ADMISSION_MISMATCH')   # another run's admission proof is never this run's
        admission = None
    elif out['projection'] is not None and out['projection'] == expected_projection():
        projection = out['projection']
    else:
        reasons.append('PROJECTION_DENIED')
    operations = []
    if out['probeResults'] is None:
        reasons.append('PROBE_RESULTS_MISSING')
    else:
        joined = join(out['probeResults'], out['receiverLog'])
        if joined is None:
            reasons.append('OPERATIONS_DENIED')
        else:
            operations = joined
    vsock = out['vsock']
    if not (all(is_int(vsock[k]) for k in BLOCK_KEYS['vsock'])
            and vsock['positiveAccepts'] + vsock['acceptsOutsideWindows'] <= vsock['acceptsTotal']):
        reasons.append('VSOCK_INVALID')
        vsock = dict.fromkeys(BLOCK_KEYS['vsock'], 0)
    if vsock['positiveAccepts'] != 1:
        reasons.append('VSOCK_POSITIVE_ACCEPTS')
    if vsock['acceptsOutsideWindows'] != 0:
        reasons.append('VSOCK_OUTSIDE_WINDOWS')
    if vsock['acceptsTotal'] != 1:
        reasons.append('VSOCK_ACCEPTS_TOTAL')
    if admission is not None and admission['lostCount'] != 0:
        reasons.append('ADMISSION_LOST')
    s = out['supervision']
    checks = (s['currentChecks'], s['verified'], s['windowMs'])
    if not all(is_int(value) for value in checks):
        reasons.append('SUPERVISION_INVALID')
        checks = (0, 0, 0)
    if not checks[0] == checks[1] == 15:
        reasons.append('SUPERVISION_INCOMPLETE')
    t = s['terminal'] if valid_terminal(s['terminal']) else None
    if t is None or t['code'] != 'STOPPED':
        reasons.append('TERMINAL_NOT_STOPPED')
    if t is None or t['generation'] != 1:
        reasons.append('SUPERVISION_GENERATION')
    if t is None or t['lostCount'] != 0:
        reasons.append('SUPERVISION_LOST')
    cleanup = 'PROVEN' if t is not None and t['cleanupStatus'] == 'PROVEN' and s['cleanupProven'] else 'UNCERTAIN'
    if cleanup != 'PROVEN':
        reasons.append('CLEANUP_UNCERTAIN')
    if GUEST_STOP[s['guestStop']] is not None:
        reasons.append(GUEST_STOP[s['guestStop']])
    timing = {key: out[key] if is_int(out[key]) else None for key in ('hostEndedAtMs', 'challengeToHandoffMs')}
    return {
        'version': 1, 'kind': 'BOOTSTRAP_GATE_RECEIPT', 'verdict': FAILED if reasons else QUALIFIED,
        'failureCode': reasons[0] if reasons else None, 'profile': 'NETWORKLESS_V1', 'mode': 'GATE',
        'repository': {'commit': ident['build']['commit']},
        'host': dict(ident['host']),
        'appliance': {**ident['appliance'], 'buildRecordSHA256s': list(ident['build']['buildRecordSHA256s'])},
        'run': {'runId': ident['runId'], 'hostStartedAtMs': ident['hostStartedAtMs'], **timing},
        'admission': ({key: admission[key] for key in BLOCK_KEYS['admission']} if admission is not None
                      else dict.fromkeys(BLOCK_KEYS['admission'])),
        'probes': {'projection': projection, 'operations': operations},
        'vsock': dict(vsock),
        'supervision': {'currentChecks': checks[0], 'verified': checks[1], 'windowMs': checks[2],
                        'terminalCode': t['code'] if t else None, 'generation': t['generation'] if t else None,
                        'lostCount': t['lostCount'] if t else None},
        'residuals': list(RESIDUALS), 'cleanup': cleanup}


def build_measurement(inp):
    return {'version': 1, 'kind': 'MEASUREMENT_RECORD', 'mode': 'MEASURE', 'host': dict(inp['host']),
            'appliance': {**inp['appliance'], 'buildRecordSHA256s': list(inp['build']['buildRecordSHA256s'])},
            'items': [dict(item) for item in inp['items']]}


# MARK: - Fixtures (test values only)

COMMIT = '3c1f0a5e9b7d2c4e6a8f0b1d3e5a7c9f1b2d4e6a'
FILES = {'kernel': b'SYNTHETIC NONBOOTABLE kernel Image\n', 'initramfs': b'070701SYNTHETIC TRAILER!!!\n',
         'base': b'SYNTHETIC NONBOOTABLE ext4 base\n',
         'build-record-a.json': b'{"replica":"a","synthetic":true}', 'build-record-b.json': b'{"replica":"b","synthetic":true}'}
BUILD = {'buildRecordSHA256s': [sha(FILES['build-record-a.json']), sha(FILES['build-record-b.json'])],
         'commit': COMMIT, 'version': 1}
REFERENCE_V2 = sha((ROOT / 'appliance/bootstrap-event-reference-v2.json').read_bytes())
COVERAGE_V2 = sha((ROOT / 'appliance/abi-coverage-v2.json').read_bytes())
# The launcher the manifest binds (its hostLauncher component) and the receipt's host block names (Task 17 checkpoint
# review I1, S2-R74).
LAUNCHER = sha(b'acceptance-host launcher')


def host_launcher_component(digest=LAUNCHER):
    return {'id': 'hostLauncher', 'sha256': digest, 'sizeBytes': 1048576, 'version': 'synthetic-v1',
            'sourceId': 'synthetic-hostLauncher'}


def composition_v2():
    """The manifest's v2 bootstrapComposition record, from the schema's enums (position of version 2)."""
    fields = json.loads((ROOT / 'appliance/manifest.schema.json').read_bytes())['definitions']['policy']['fields'][
        'bootstrapComposition']['fields']
    index = fields['version']['values'].index(2)
    return {name: rule['values'][min(index, len(rule['values']) - 1)] for name, rule in fields.items()}


def manifest_value():
    outputs = [{'id': id, 'sha256': sha(FILES[id]), 'sizeBytes': len(FILES[id]), 'version': 'synthetic-v1',
                'sourceId': 'synthetic-' + id} for id in ('base', 'initramfs', 'kernel')]
    return {'kind': 'APPLIANCE_MANIFEST', 'manifestVersion': 2, 'payloadState': 'COMPLETE', 'outputs': outputs,
            'components': [host_launcher_component()],
            'policy': {'bootstrapComposition': composition_v2()},
            'provenance': {'assemblyMode': 'NATIVE_ARM64_LINUX', 'sourceRevision': COMMIT}}


def manifest_bytes(value=None):
    # The manifest rule (guest/protocol.py canonical_document): sorted keys, compact, UTF-8.
    return json.dumps(value or manifest_value(), sort_keys=True, ensure_ascii=False, separators=(',', ':'),
                      allow_nan=False).encode('utf-8')


def identity():
    return {'build': {'commit': COMMIT, 'buildRecordSHA256s': list(BUILD['buildRecordSHA256s'])},
            'host': {'osBuild': '26B131', 'launcherSHA256': LAUNCHER,
                     'launcherCDHash': sha(b'acceptance-host cdhash')[:40],
                     'entitlements': ['com.apple.security.virtualization']},
            'appliance': {'manifestDigest': sha(manifest_bytes()), 'kernelSHA256': sha(FILES['kernel']),
                          'initramfsSHA256': sha(FILES['initramfs']), 'baseSHA256': sha(FILES['base']),
                          'eventReferenceDigest': REFERENCE_V2, 'coverageDigest': COVERAGE_V2},
            'runId': sha(b'run')[:32], 'hostStartedAtMs': 1764086400000}


def receiver_log(deltas=None):
    log = []
    for i, (operation, case) in enumerate(CATALOGUE):
        family = probe.receiver_shape(operation)[0]
        basis = probe.RECEIVER_BASES[family]
        counted = basis == 'COUNTED'
        after = (deltas or {}).get(operation, case.receiver_count)
        for phase, sequence, count in (('BEFORE', 2 * i + 1, 0 if counted else None),
                                       ('AFTER', 2 * i + 2, after if counted else None)):
            log.append({'index': i, 'operationId': operation, 'family': family, 'basis': basis, 'phase': phase,
                        'sequence': sequence, 'count': count})
    return log


def qualified_input():
    ident = identity()
    return {'identity': ident, 'outcome': {
        'hostEndedAtMs': 1764086495000, 'challengeToHandoffMs': 41250,
        # The admission proof's run and manifest (bound to the identity, S2-R47 M5), then the receipt's seven fields.
        'admission': {'runId': ident['runId'], 'manifestIdentity': ident['appliance']['manifestDigest'],
                      'roleDigest': sha(b'roles'), 'deviceDigest': sha(b'devices'), 'topologyDigest': sha(b'topology'),
                      'eventCheckpointSequence': 3, 'lostCount': 0, 'probeEpochDigest': sha(b'probe epoch'),
                      'fixtureInventoryDigest': sha(b'fixture inventory')},
        'projection': expected_projection(),
        'probeResults': [{'operation': operation, 'basis': probe.allowed_bases(operation.partition('.')[2])[0],
                          'denied': case.denied} for operation, case in CATALOGUE],
        'receiverLog': receiver_log(),
        'vsock': {'acceptsTotal': 1, 'positiveAccepts': 1, 'acceptsOutsideWindows': 0},
        'supervision': {'currentChecks': 15, 'verified': 15, 'windowMs': 30000, 'cleanupProven': True,
                        'guestStop': 'POWERED_OFF',
                        'terminal': {'code': 'STOPPED', 'generation': 1, 'lostCount': 0, 'cleanupStatus': 'PROVEN',
                                     'currentChecks': 15}},
        'runFailure': None}}


def changed(inp, **changes):
    """A copy of INP with outcome paths changed: key 'a__b' sets outcome[a][b]."""
    result = copy.deepcopy(inp)
    for path, value in changes.items():
        target, keys = result['outcome'], path.split('__')
        for key in keys[:-1]:
            target = target[key]
        target[keys[-1]] = value
    return result


def failed_log_prefix(rows):
    return receiver_log()[:2 * rows]


def operation_index(operation):
    return [op for op, _ in CATALOGUE].index(operation)


# Task 23 (S2-R107 D2): the catalogue indexes of the 22 IP-family operations M14 measured (every IPV4, IPV6 and DNS
# operation of the catalogue), whose result may carry NO_ROUTE.
NO_ROUTE_INDEXES = [index for index, (operation, _) in enumerate(CATALOGUE) if re.search('IPV[46]|DNS-', operation)]


def vector_inputs():
    """(name, writer input, expected verifier result: a verdict or a ReceiptError code)."""
    q = qualified_input()
    drift = changed(q, supervision__terminal__code='EVENT_DRIFT')
    flipped = changed(q)
    flipped['outcome']['probeResults'][operation_index('BROWSER.socket-AF_VSOCK')]['denied'] = False
    bad_log = changed(q)
    bad_log['outcome']['receiverLog'][7]['sequence'] = 99
    off_vocabulary = changed(q)
    off_vocabulary['outcome']['probeResults'][0]['basis'] = 'NOT_A_BASIS'
    # Task 23 (S2-R107 D2): NO_ROUTE in the vocabulary, on exactly the 22 measured IP-family operations (qualified),
    # and on one other operation: the writer has no catalogue (scan X15), so it writes QUALIFIED and the verifier
    # refuses the claim.
    no_route = changed(q)
    for index in NO_ROUTE_INDEXES:
        no_route['outcome']['probeResults'][index]['basis'] = 'NO_ROUTE'
    no_route_unmeasured = changed(q)
    no_route_unmeasured['outcome']['probeResults'][operation_index('BROWSER.socket-AF_VSOCK')]['basis'] = 'NO_ROUTE'
    bad_projection = changed(q)
    bad_projection['outcome']['projection'][7]['outcome'] = 'ALLOWED'
    return [
        ('qualified', q, QUALIFIED),
        ('positive_accepts_2', changed(q, vsock__acceptsTotal=2, vsock__positiveAccepts=2), FAILED),
        ('accept_outside_window', changed(q, vsock__acceptsTotal=2, vsock__acceptsOutsideWindows=1), FAILED),
        ('accepts_total_2', changed(q, vsock__acceptsTotal=2), FAILED),
        ('admission_lost', changed(q, admission__lostCount=1), FAILED),
        ('verified_14', changed(q, supervision__verified=14), FAILED),
        ('current_checks_14', changed(q, supervision__currentChecks=14, supervision__verified=14), FAILED),
        ('terminal_event_drift', drift, FAILED),
        ('stopped_generation_2', changed(q, supervision__terminal__generation=2), FAILED),
        ('supervision_lost', changed(q, supervision__terminal__lostCount=1), FAILED),
        ('terminal_cleanup_uncertain', changed(q, supervision__terminal__cleanupStatus='UNCERTAIN'), FAILED),
        ('owned_cleanup_uncertain', changed(q, supervision__cleanupProven=False), FAILED),
        ('terminal_missing', changed(q, supervision__terminal=None), FAILED),
        ('terminal_before_event_owner', changed(q, supervision__terminal__generation=None,
                                                supervision__terminal__lostCount=None), FAILED),
        ('host_stopped', changed(q, supervision__guestStop='HOST_STOPPED'), FAILED),
        ('host_stop_failed', changed(q, supervision__guestStop='HOST_STOP_FAILED'), FAILED),
        ('run_failure_clock', changed(q, runFailure='CLOCK'), FAILED),
        ('run_failure_malformed', changed(q, runFailure='not a code'), FAILED),
        ('supervision_invalid', changed(q, supervision__verified=-1), FAILED),
        ('vsock_invalid', changed(q, vsock__positiveAccepts=2), FAILED),
        ('missed_initial_deadline', changed(q, runFailure='CHALLENGE_EXPIRED', admission=None, projection=None,
                                            probeResults=None, receiverLog=failed_log_prefix(10),
                                            challengeToHandoffMs=None,
                                            vsock={'acceptsTotal': 0, 'positiveAccepts': 0, 'acceptsOutsideWindows': 0},
                                            supervision__currentChecks=0, supervision__verified=0,
                                            supervision__terminal__currentChecks=0), FAILED),
        ('admission_missing', changed(q, admission=None), FAILED),
        ('admission_malformed', changed(q, admission__roleDigest='R' * 64), FAILED),
        ('admission_other_run', changed(q, admission__runId='0' * 32), FAILED),
        ('admission_other_manifest', changed(q, admission__manifestIdentity='9' * 64), FAILED),
        ('projection_denied', bad_projection, FAILED),
        ('probe_results_missing', changed(q, probeResults=None), FAILED),
        ('operations_denied', bad_log, FAILED),
        ('basis_outside_vocabulary', off_vocabulary, FAILED),
        ('timing_unknown', changed(q, hostEndedAtMs=None, challengeToHandoffMs=None), QUALIFIED),
        # The writer has no catalogue (scan X15): it writes QUALIFIED, and the verifier refuses the claim.
        ('catalogue_mismatch', flipped, 'VERDICT'),
        ('no_route_measured', no_route, QUALIFIED),
        ('no_route_unmeasured', no_route_unmeasured, 'VERDICT'),
    ]


def measurement_input():
    ident = identity()
    values = [3, 'STOPPED', True, None, ['KERNEL_ERRNO', 23], {'pairSamePid': True, 'commDigits': 3},
              '/opt/acceptance/runtime/node/bin/node', -1]
    items = [{'id': 'M%02d' % n, 'c10': ['C10-%02d' % (n + 1)] if n % 3 else [],
              'status': MEASUREMENT_STATUSES[n % 3], 'value': values[n % len(values)]} for n in range(1, 29)]
    return {'host': ident['host'], 'appliance': ident['appliance'], 'build': ident['build'], 'items': items}


def invalid_identities():
    base = identity()
    def with_(path, value):
        result = copy.deepcopy(base)
        target, keys = result, path.split('__')
        for key in keys[:-1]:
            target = target[key]
        target[keys[-1]] = value
        return result
    return [
        ('commit_short', with_('build__commit', COMMIT[:39])),
        ('commit_upper', with_('build__commit', COMMIT.upper())),
        ('one_build_record', with_('build__buildRecordSHA256s', BUILD['buildRecordSHA256s'][:1])),
        ('three_build_records', with_('build__buildRecordSHA256s', BUILD['buildRecordSHA256s'] + [sha(b'x')])),
        ('os_build_free_text', with_('host__osBuild', 'macOS 27.2.1')),
        ('launcher_hash_short', with_('host__launcherSHA256', sha(b'x')[:63])),
        ('cdhash_long', with_('host__launcherCDHash', sha(b'x')[:41])),
        ('extra_entitlement', with_('host__entitlements', ['com.apple.security.network.client',
                                                           'com.apple.security.virtualization'])),
        ('no_entitlement', with_('host__entitlements', [])),
        ('manifest_digest_upper', with_('appliance__manifestDigest', sha(b'x').upper())),
        ('coverage_short', with_('appliance__coverageDigest', '0' * 63)),
        ('run_id_long', with_('runId', sha(b'x')[:33])),
        ('started_negative', with_('hostStartedAtMs', -1)),
        ('started_unsafe', with_('hostStartedAtMs', SAFE + 1)),
    ]


def invalid_measurement_items():
    item = {'id': 'M07', 'c10': ['C10-18', 'C10-24'], 'status': 'OBSERVED', 'value': {'pairSamePid': True}}
    def with_(**changes):
        return {**item, **changes}
    return [
        ('status_passed', with_(status='PASSED')), ('status_lower', with_(status='observed')),
        ('id_m29', with_(id='M29')), ('id_m00', with_(id='M00')), ('id_free', with_(id='M7')),
        ('c10_malformed', with_(c10=['C10-5'])), ('c10_unsorted', with_(c10=['C10-24', 'C10-18'])),
        ('c10_duplicate', with_(c10=['C10-18', 'C10-18'])),
        ('raw_audit_text', with_(value='audit(1.000:5): pid=812')), ('pid_assignment', with_(value='pid=812')),
        ('proc_pid_path', with_(value='/proc/812/fd')), ('pid_key', with_(value={'pid': 812})),
        ('space', with_(value='two words')),
    ]


def build_json_forms():
    valid = canonical(BUILD).decode('ascii')
    good = dict(BUILD)
    def text(value):
        return canonical(value).decode('ascii')
    invalid = [
        ('extra_key', text({**good, 'runner': 'a'})), ('missing_key', text({'commit': COMMIT, 'version': 1})),
        ('version_2', text({**good, 'version': 2})), ('version_bool', text({**good, 'version': True})),
        ('commit_short', text({**good, 'commit': COMMIT[:39]})), ('commit_upper', text({**good, 'commit': COMMIT.upper()})),
        ('one_record', text({**good, 'buildRecordSHA256s': good['buildRecordSHA256s'][:1]})),
        ('three_records', text({**good, 'buildRecordSHA256s': good['buildRecordSHA256s'] + [sha(b'c')]})),
        ('record_upper', text({**good, 'buildRecordSHA256s': [good['buildRecordSHA256s'][0].upper(),
                                                               good['buildRecordSHA256s'][1]]})),
        ('not_canonical', json.dumps(good, sort_keys=True, indent=1)), ('trailing_newline', valid + '\n'),
        ('duplicate_key', valid[:-1] + ',"version":1}'), ('not_an_object', '[1]'),
    ]
    return valid, invalid


def receipt_of(name):
    for vector_name, inp, _ in vector_inputs():
        if vector_name == name:
            return build_receipt(inp)
    raise KeyError(name)


R = receipt_of('qualified')
RAW = canonical(R)
MEASUREMENT_RECORD = build_measurement(measurement_input())


def with_supervision(receipt, **changes):
    result = copy.deepcopy(receipt)
    result['supervision'].update(changes)
    return result


def with_operation(receipt, operation, **changes):
    result = copy.deepcopy(receipt)
    for row in result['probes']['operations']:
        if row['operation'] == operation:
            row.update(changes)
    return result


def flip(cond):
    """R with one verdict condition broken."""
    result = copy.deepcopy(R)
    path, value = cond
    if path == 'operations':
        result['probes']['operations'][operation_index(value[0])][value[1]] = value[2]
        return result
    target, keys = result, path.split('.')
    for key in keys[:-1]:
        target = target[key]
    target[keys[-1]] = value
    return result


CONDITIONS = [
    ('failureCode', 'CLOCK'),
    ('operations', ('BROWSER.socket-AF_VSOCK', 'denied', False)),
    ('operations', ('BROWSER.socket-AF_VSOCK', 'basis', 'OBSERVED')),
    ('operations', ('PROXY.fixed-vsock-CID2-port4050', 'receiverDelta', 0)),
    ('operations', ('BROWSER.socket-AF_VSOCK', 'receiverDelta', 1)),
    ('probes.operations', []),
    ('probes.projection', []),
    ('vsock.positiveAccepts', 2),
    ('vsock.positiveAccepts', 0),
    ('vsock.acceptsOutsideWindows', 1),
    ('vsock.acceptsTotal', 2),
    ('admission.lostCount', 1),
    ('admission', dict.fromkeys(BLOCK_KEYS['admission'])),
    ('supervision.verified', 14),
    ('supervision.currentChecks', 16),
    ('supervision.terminalCode', 'EVENT_DRIFT'),
    ('supervision.terminalCode', None),
    ('supervision.generation', 2),
    ('supervision.lostCount', 1),
    ('cleanup', 'UNCERTAIN'),
]


class Artifacts:
    """The verifier's --artifacts directory and --manifest file, in this test run's TMPDIR."""
    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix='gate-receipt-'))
        self.artifacts = self.root / 'artifacts'
        self.artifacts.mkdir()
        for name, data in {**FILES, 'build.json': canonical(BUILD)}.items():
            (self.artifacts / name).write_bytes(data)
        self.manifest = self.root / 'manifest.json'
        self.manifest.write_bytes(manifest_bytes())

    def copy(self, change=None):
        """(artifacts, manifest) copies, with CHANGE(artifacts_dir, manifest_path) applied."""
        target = Path(tempfile.mkdtemp(prefix='gate-receipt-copy-', dir=self.root))
        shutil.copytree(self.artifacts, target / 'artifacts')
        shutil.copyfile(self.manifest, target / 'manifest.json')
        if change:
            change(target / 'artifacts', target / 'manifest.json')
        return target / 'artifacts', target / 'manifest.json'

    def close(self):
        shutil.rmtree(self.root)
