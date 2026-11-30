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
            'policy': {'bootstrapComposition': composition_v2()},
            'provenance': {'assemblyMode': 'NATIVE_ARM64_LINUX', 'sourceRevision': COMMIT}}


def manifest_bytes(value=None):
    # The manifest rule (guest/protocol.py canonical_document): sorted keys, compact, UTF-8.
    return json.dumps(value or manifest_value(), sort_keys=True, ensure_ascii=False, separators=(',', ':'),
                      allow_nan=False).encode('utf-8')


def identity():
    return {'build': {'commit': COMMIT, 'buildRecordSHA256s': list(BUILD['buildRecordSHA256s'])},
            'host': {'osBuild': '26B131', 'launcherSHA256': sha(b'acceptance-host launcher'),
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


def vector_inputs():
    """(name, writer input, expected verifier result: a verdict or a ReceiptError code)."""
    q = qualified_input()
    drift = changed(q, supervision__terminal__code='EVENT_DRIFT')
    flipped = changed(q)
    flipped['outcome']['probeResults'][operation_index('BROWSER.socket-AF_VSOCK')]['denied'] = False
    bad_log = changed(q)
    bad_log['outcome']['receiverLog'][7]['sequence'] = 99
    off_vocabulary = changed(q)
    off_vocabulary['outcome']['probeResults'][0]['basis'] = 'NO_ROUTE'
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
            'operation_basis_unknown': edit('probes.operations.0.basis', 'NO_ROUTE'),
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
