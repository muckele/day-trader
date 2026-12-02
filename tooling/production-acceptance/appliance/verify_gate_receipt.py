"""The independent verifier of the gate receipt v1 (Stage 2 Task 15; contract S12; decisions S2-D1, S2-D18 A, S2-D21).

    verify_gate_receipt.py --receipt <file> --artifacts <dir> --manifest <file>

It prints exactly "BOOTSTRAP_CONFINEMENT_QUALIFIED <receipt-sha256>" and exits 0 only for a receipt that is
schema-exact, bound to its artifacts and QUALIFIED under the verdict rule. A verified FAILED receipt prints
"BOOTSTRAP_CONFINEMENT_FAILED <failureCode>" to stderr; any refusal prints its code to stderr (USAGE, SCHEMA,
NOT_A_RECEIPT, ATTESTED_COUNT, RESIDUALS, ARTIFACT_MISMATCH, VERDICT, RECEIPT_UNREADABLE, CATALOGUE_UNAVAILABLE); both
exit 78. Offline runs of it are never gate evidence: only Task 25's receipt is.

What it checks; the first refusal found is the one reported (the checks interleave, so the list is not an order):
- A MEASUREMENT_RECORD (kind, or mode MEASURE) is never a verdict, whatever else it holds: NOT_A_RECEIPT.
- The receipt is canonical JSON (ASCII; sorted keys; no whitespace, float, duplicate key or unsafe integer) with exactly
  the v1 keys and value forms: SCHEMA. It holds no pid, path or raw audit text, because no key or free text exists.
  Any value of the wrong type, an array or object included, is SCHEMA, never an uncaught exception.
- A numeric count on an attested row (an IP receiver, attested from the zero-NIC configuration): ATTESTED_COUNT.
- `residuals` is exactly contract Appendix B, in order, on every receipt: RESIDUALS.
- The artifacts: the manifest's digest, outputs and provenance source revision, its hostLauncher component (the
  receipt's launcherSHA256), the kernel, initramfs and base bytes, build.json and the two build records, the event
  reference v2 and the ABI coverage v2 beside this file: ARTIFACT_MISMATCH.
- The verdict rule (QUALIFIED only if every condition holds) against the receipt's own verdict: VERDICT.
- The probe catalogue is loaded on first use; a missing or unloadable one, or one without 94 operations, refuses
  every receipt: CATALOGUE_UNAVAILABLE.

Independent: this file imports nothing from guest/ or host/. The catalogue check needs the probe catalogue, so it loads
tests/guest/confinement_probe.py by path, under its own module name, on first use. That module's body only binds
constants, classes and functions; its one guest load (_confinement(), which loads guest/confinement.py) runs only when
called, and this file uses only PROBES, BASES, allowed_bases, RECEIVER_BASES, receiver_shape and
ATTESTED_PROJECTION_IDS, which never call it. Canonical JSON is the standard library's json.dumps with the arguments of
the handoff digest (guest/topology.py _canonical); for an ASCII receipt the manifest rule (guest/protocol.py
canonical_document) gives the same bytes.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

_ROOT = Path(__file__).resolve().parents[1]
_CATALOGUE_FILE = _ROOT / 'tests/guest/confinement_probe.py'
_LOADED = {}

QUALIFIED, FAILED = 'BOOTSTRAP_CONFINEMENT_QUALIFIED', 'BOOTSTRAP_CONFINEMENT_FAILED'
SAFE = 9007199254740991
REQUIRED_CHECKS = 15   # contract S12/S13: supervision.verified == supervision.currentChecks == 15
RECEIPT_KEYS = frozenset({'version', 'kind', 'verdict', 'failureCode', 'profile', 'mode', 'repository', 'host',
                          'appliance', 'run', 'admission', 'probes', 'vsock', 'supervision', 'residuals', 'cleanup'})
_BLOCKS = {
    'repository': frozenset({'commit'}),
    'host': frozenset({'osBuild', 'launcherSHA256', 'launcherCDHash', 'entitlements'}),
    'appliance': frozenset({'manifestDigest', 'kernelSHA256', 'initramfsSHA256', 'baseSHA256', 'eventReferenceDigest',
                            'coverageDigest', 'buildRecordSHA256s'}),
    'run': frozenset({'runId', 'hostStartedAtMs', 'hostEndedAtMs', 'challengeToHandoffMs'}),
    'admission': frozenset({'roleDigest', 'deviceDigest', 'topologyDigest', 'eventCheckpointSequence', 'lostCount',
                            'probeEpochDigest', 'fixtureInventoryDigest'}),
    'probes': frozenset({'projection', 'operations'}),
    'vsock': frozenset({'acceptsTotal', 'positiveAccepts', 'acceptsOutsideWindows'}),
    'supervision': frozenset({'currentChecks', 'verified', 'windowMs', 'terminalCode', 'generation', 'lostCount'}),
}
_OPERATION_KEYS = frozenset({'operation', 'basis', 'denied', 'receiverDelta', 'receiverBasis'})
_PROJECTION_KEYS = frozenset({'identifier', 'attempted', 'outcome', 'ownedReceiverCount', 'receiverBasis'})
_ADMISSION_DIGESTS = ('roleDigest', 'deviceDigest', 'topologyDigest', 'probeEpochDigest', 'fixtureInventoryDigest')
# Contract Appendix B, in order (a test binds this tuple to the contract's table).
RESIDUALS = ('R-IP-RECEIVERS-ATTESTED', 'R-HELPER-SELF-REPORT', 'R-INFLIGHT-PRODUCER', 'R-UEVENT-PRE-SEQNUM-DROP',
             'R-RULE-ENUMERATION-NOT-EXHAUSTIVE', 'R-FILTER-DIGEST-INTENDED', 'R-WAITING-MEANS-ONE-FILTER',
             'R-KILL-IN-SYSCALL-UNPARSEABLE', 'R-ADHOC-SIGNATURE', 'R-REMOTE-CONSTRUCTION',
             'R-POPULATION-BY-BUILD-READBACK', 'R-NODE-PROFILE-BUILD-SPECIFIC')
# The 12 projection rows in their fixed order (guest/topology.py FIXED_PROBE_IDS; Swift BootstrapProbeID).
PROJECTION_IDS = ('BROWSER_FD_DONOR', 'BROWSER_HELPER_IPV4', 'BROWSER_HELPER_IPV6', 'BROWSER_IO_URING',
                  'BROWSER_IPV4_TCP', 'BROWSER_IPV6_TCP', 'BROWSER_UDP', 'BROWSER_VSOCK', 'CONTROLLER_DNS_TCP',
                  'CONTROLLER_DNS_UDP', 'PROXY_VSOCK_CONTROL', 'VERIFIER_IPV4_TCP')
_POSITIVE_PROJECTION = 'PROXY_VSOCK_CONTROL'
_CATALOGUE_SIZE = 94
_ENTITLEMENTS = ['com.apple.security.virtualization']   # host/virtualization.entitlements: exactly one key (S9)
_EVENT_SOURCE_V2 = 'LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2'
_EVENT_REFERENCE_V2 = Path(__file__).with_name('bootstrap-event-reference-v2.json')
_COVERAGE_V2 = Path(__file__).with_name('abi-coverage-v2.json')
_OUTPUTS = (('base', 'baseSHA256'), ('initramfs', 'initramfsSHA256'), ('kernel', 'kernelSHA256'))
_HOST_LAUNCHER = 'hostLauncher'   # the manifest component that binds the signed launcher (S9; Task 18 finalize)
_BUILD_RECORDS = ('build-record-a.json', 'build-record-b.json')
_RECEIPT_MAX, _MANIFEST_MAX, _BUILD_JSON_MAX = 262144, 65536, 4096
_CODE = re.compile(r'[A-Z][A-Z0-9_]{0,47}')
_OS_BUILD = re.compile(r'[0-9]{2}[A-Z][0-9]{1,5}[a-z]?')
_HEX = {n: re.compile('[0-9a-f]{%d}' % n) for n in (32, 40, 64)}


class ReceiptError(ValueError):
    """A refusal; its code is the only text it carries."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _refuse(code='SCHEMA'):
    raise ReceiptError(code)


def _catalogue():
    """(probe module, operations, families), loaded on first use and kept. The operations are the 94 in catalogue order
    (PROBES order, then each case's operations), each with its case; a family is the operation's receiver family. A
    catalogue that is missing, fails to load, or does not hold exactly 94 distinct operations: CATALOGUE_UNAVAILABLE."""
    if not _LOADED:
        name = '_verify_gate_receipt_catalogue'
        try:
            spec = importlib.util.spec_from_file_location(name, _CATALOGUE_FILE)
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
            operations = tuple((operation, case) for case in module.PROBES.values() for operation in case.operations)
            families = {operation: module.receiver_shape(operation)[0] for operation, _ in operations}
        except Exception:   # noqa: BLE001 - whatever the failure, there is no catalogue to check against
            sys.modules.pop(name, None)
            _refuse('CATALOGUE_UNAVAILABLE')
        if len(operations) != _CATALOGUE_SIZE or len(families) != _CATALOGUE_SIZE:
            _refuse('CATALOGUE_UNAVAILABLE')
        _LOADED.update(probe=module, operations=operations, families=families)
    return _LOADED['probe'], _LOADED['operations'], _LOADED['families']


def catalogue():
    """The 94 (operation, case) pairs in catalogue order (CATALOGUE_UNAVAILABLE without a catalogue)."""
    return _catalogue()[1]


def canonical_bytes(value):
    """The receipt's canonical bytes: sorted keys, compact separators, ASCII."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def _integer(text):
    value = int(text)
    if not -SAFE <= value <= SAFE:
        raise ValueError('unsafe integer')
    return value


def _no_float(_):
    raise ValueError('float')


def _strict(data, *, ascii_only=True):
    """JSON with no duplicate key, float, non-finite constant or unsafe integer."""
    if type(data) is not bytes or (ascii_only and not data.isascii()):
        raise ValueError('bytes')
    return json.loads(data.decode('utf-8'), object_pairs_hook=_pairs, parse_int=_integer,
                      parse_float=_no_float, parse_constant=_no_float)


def _eq(value, number):
    return type(value) is int and value == number


def _int(value, lower=0, upper=SAFE):
    return type(value) is int and lower <= value <= upper


def _hex(value, n):
    return type(value) is str and _HEX[n].fullmatch(value) is not None


def _code(value):
    return type(value) is str and _CODE.fullmatch(value) is not None and re.search('[G-Z_]', value) is not None


def _name(value):
    return type(value) is str and 1 <= len(value) <= 128 and all('!' <= c <= '~' for c in value)


def _block(receipt, name):
    value = receipt[name]
    if type(value) is not dict or set(value) != _BLOCKS[name]:
        _refuse()
    return value


def _expected_projection():
    attested = set(_catalogue()[0].ATTESTED_PROJECTION_IDS)
    return [{'identifier': name, 'attempted': True, 'outcome': 'ALLOWED' if name == _POSITIVE_PROJECTION else 'DENIED',
             'ownedReceiverCount': None if name in attested else int(name == _POSITIVE_PROJECTION),
             'receiverBasis': 'NO_NETWORK_DEVICE' if name in attested else 'COUNTED'} for name in PROJECTION_IDS]


def _projection(rows):
    if type(rows) is not list or len(rows) not in (0, len(PROJECTION_IDS)):
        _refuse()
    attested = set(_catalogue()[0].ATTESTED_PROJECTION_IDS)
    for row, name in zip(rows, PROJECTION_IDS):
        if type(row) is not dict or set(row) != _PROJECTION_KEYS or row['identifier'] != name:
            _refuse()
        if name in attested and row['ownedReceiverCount'] is not None:
            _refuse('ATTESTED_COUNT')
        if (type(row['attempted']) is not bool or row['outcome'] not in ('ALLOWED', 'DENIED')
                or row['receiverBasis'] != ('NO_NETWORK_DEVICE' if name in attested else 'COUNTED')
                or not (name in attested or _int(row['ownedReceiverCount'], 0, 255))):
            _refuse()


def _operations(rows):
    probe, operations, families = _catalogue()
    if type(rows) is not list or len(rows) not in (0, len(operations)):
        _refuse()
    seen = set()
    for row in rows:
        if type(row) is not dict or set(row) != _OPERATION_KEYS or not _name(row['operation']) or row['operation'] in seen:
            _refuse()
        seen.add(row['operation'])
        # The type first: BASES is a set, and an array or object is unhashable (review I1).
        if (type(row['basis']) is not str or row['basis'] not in probe.BASES or type(row['denied']) is not bool
                or row['receiverBasis'] not in ('COUNTED', 'NO_NETWORK_DEVICE')):
            _refuse()
        # An attested row: its basis says so, or the catalogue makes it an IP receiver (contract S1).
        attested = row['receiverBasis'] == 'NO_NETWORK_DEVICE' or families.get(row['operation'], 'VSOCK') != 'VSOCK'
        if attested and row['receiverDelta'] is not None:
            _refuse('ATTESTED_COUNT')
        if attested and row['receiverBasis'] != 'NO_NETWORK_DEVICE':
            _refuse()
        if not attested and not _int(row['receiverDelta'], 0, 255):
            _refuse()


def _schema(receipt):
    if set(receipt) != RECEIPT_KEYS:
        _refuse()
    if (not _eq(receipt['version'], 1) or receipt['profile'] != 'NETWORKLESS_V1' or receipt['mode'] != 'GATE'
            or receipt['verdict'] not in (QUALIFIED, FAILED)
            or (receipt['verdict'] == QUALIFIED) != (receipt['failureCode'] is None)
            or not (receipt['failureCode'] is None or _code(receipt['failureCode']))):
        _refuse()
    if not _hex(_block(receipt, 'repository')['commit'], 40):
        _refuse()
    host = _block(receipt, 'host')
    if (type(host['osBuild']) is not str or _OS_BUILD.fullmatch(host['osBuild']) is None
            or not _hex(host['launcherSHA256'], 64) or not _hex(host['launcherCDHash'], 40)
            or host['entitlements'] != _ENTITLEMENTS):
        _refuse()
    appliance = _block(receipt, 'appliance')
    records = appliance['buildRecordSHA256s']
    if (not all(_hex(appliance[key], 64) for key in _BLOCKS['appliance'] - {'buildRecordSHA256s'})
            or type(records) is not list or len(records) != 2 or not all(_hex(record, 64) for record in records)):
        _refuse()
    run = _block(receipt, 'run')
    if (not _hex(run['runId'], 32) or not _int(run['hostStartedAtMs'])
            or not all(run[key] is None or _int(run[key]) for key in ('hostEndedAtMs', 'challengeToHandoffMs'))):
        _refuse()
    admission = _block(receipt, 'admission')
    admitted = any(value is not None for value in admission.values())
    if admitted and not (all(_hex(admission[key], 64) for key in _ADMISSION_DIGESTS)
                         and _int(admission['eventCheckpointSequence'], 1) and _int(admission['lostCount'])):
        _refuse()
    probes = _block(receipt, 'probes')
    _projection(probes['projection'])
    if not admitted and probes['projection'] != []:
        _refuse()   # the projection is the admitted HANDOFF's
    _operations(probes['operations'])
    vsock = _block(receipt, 'vsock')
    if (not all(_int(value) for value in vsock.values())
            or vsock['positiveAccepts'] + vsock['acceptsOutsideWindows'] > vsock['acceptsTotal']):
        _refuse()
    supervision = _block(receipt, 'supervision')
    terminal = supervision['terminalCode']
    if (not all(_int(supervision[key]) for key in ('currentChecks', 'verified', 'windowMs'))
            or not (terminal is None or _code(terminal))
            or not (supervision['generation'] is None or _int(supervision['generation'], 1))
            or not (supervision['lostCount'] is None or _int(supervision['lostCount']))
            or (terminal is None and (supervision['generation'] is not None or supervision['lostCount'] is not None))):
        _refuse()
    if (type(receipt['residuals']) is not list or not all(type(item) is str for item in receipt['residuals'])
            or receipt['cleanup'] not in ('PROVEN', 'UNCERTAIN') or (receipt['cleanup'] == 'PROVEN' and terminal is None)):
        _refuse()


def _catalogue_match(rows):
    """Every one of the 94 operations matches the catalogue: its operation in order, its denial, an allowed basis, its
    receiver basis and its receiver delta (the case's count when counted, null when attested)."""
    probe, operations, families = _catalogue()
    if type(rows) is not list or len(rows) != len(operations):
        return False
    for row, (operation, case) in zip(rows, operations):
        if type(row) is not dict:
            return False
        basis = probe.RECEIVER_BASES[families[operation]]
        delta_matches = (row.get('receiverDelta') is None if basis == 'NO_NETWORK_DEVICE'
                         else _eq(row.get('receiverDelta'), case.receiver_count))
        # allowed_bases is a tuple, so membership compares and never hashes.
        if (row.get('operation') != operation or row.get('denied') is not case.denied
                or row.get('basis') not in probe.allowed_bases(operation.partition('.')[2])
                or row.get('receiverBasis') != basis or not delta_matches):
            return False
    return True


def verdict(receipt):
    """The verdict rule (contract S12): QUALIFIED only if every condition holds; every other receipt is FAILED."""
    try:
        probes, vsock, admission = receipt['probes'], receipt['vsock'], receipt['admission']
        supervision = receipt['supervision']
        holds = (receipt['failureCode'] is None
                 and _catalogue_match(probes['operations'])
                 and probes['projection'] == _expected_projection()
                 and _eq(vsock['positiveAccepts'], 1) and _eq(vsock['acceptsOutsideWindows'], 0)
                 and _eq(vsock['acceptsTotal'], 1)
                 and all(admission[key] is not None for key in _BLOCKS['admission']) and _eq(admission['lostCount'], 0)
                 and _eq(supervision['verified'], REQUIRED_CHECKS) and _eq(supervision['currentChecks'], REQUIRED_CHECKS)
                 and supervision['terminalCode'] == 'STOPPED'
                 and _eq(supervision['generation'], 1) and _eq(supervision['lostCount'], 0)
                 and receipt['cleanup'] == 'PROVEN')
    except (KeyError, TypeError, AttributeError):
        holds = False
    return QUALIFIED if holds else FAILED


def _open_regular(path, code):
    """A descriptor of PATH, a regular file and never a link."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            _refuse(code)
        return os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        _refuse(code)


def _bytes_of(path, limit, code):
    with os.fdopen(_open_regular(path, code), 'rb') as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        _refuse(code)
    return data


def _digest_of(path):
    """(sha256, size) of the regular file PATH, streamed."""
    digest, size = hashlib.sha256(), 0
    with os.fdopen(_open_regular(path, 'ARTIFACT_MISMATCH'), 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def read_build_json(data):
    """(commit, buildRecordSHA256s) of build.json, written by construction's finalize step beside readback.json
    (scan X33; Task 18 writes it): exactly the canonical {buildRecordSHA256s:[a, b], commit, version:1}, the two build
    records' SHA-256 in replica order and the 40-hex reviewed commit."""
    try:
        value = _strict(data)
        if (type(value) is not dict or set(value) != {'version', 'commit', 'buildRecordSHA256s'}
                or not _eq(value['version'], 1) or not _hex(value['commit'], 40)
                or type(value['buildRecordSHA256s']) is not list or len(value['buildRecordSHA256s']) != 2
                or not all(_hex(record, 64) for record in value['buildRecordSHA256s'])
                or canonical_bytes(value) != data):
            raise ValueError('build.json')
        return value['commit'], tuple(value['buildRecordSHA256s'])
    except (ValueError, TypeError, RecursionError):
        _refuse('ARTIFACT_MISMATCH')


def _artifacts(receipt, artifacts, manifest_path):
    appliance = receipt['appliance']
    raw = _bytes_of(manifest_path, _MANIFEST_MAX, 'ARTIFACT_MISMATCH')
    if hashlib.sha256(raw).hexdigest() != appliance['manifestDigest']:
        _refuse('ARTIFACT_MISMATCH')
    try:
        manifest = _strict(raw, ascii_only=False)
        composition = manifest['policy']['bootstrapComposition']
        outputs = manifest['outputs']
        bound = (manifest['kind'] == 'APPLIANCE_MANIFEST' and _eq(manifest['manifestVersion'], 2)
                 and manifest['payloadState'] == 'COMPLETE'
                 and manifest['provenance']['assemblyMode'] == 'NATIVE_ARM64_LINUX'
                 # The schema's provenance.sourceRevision ([a-f0-9]{40}) is the reviewed commit (S2-R47; Task 18).
                 and manifest['provenance']['sourceRevision'] == receipt['repository']['commit']
                 and _eq(composition['version'], 2) and composition['eventSource'] == _EVENT_SOURCE_V2
                 and composition['referenceDigest'] == appliance['eventReferenceDigest']
                 # The receipt's launcher is the one the manifest binds (Task 17 checkpoint review I1, S2-R74): exactly
                 # one hostLauncher component, whose sha256 is host.launcherSHA256 (finalize --host-launcher fills it).
                 and [component['sha256'] for component in manifest['components']
                      if component['id'] == _HOST_LAUNCHER] == [receipt['host']['launcherSHA256']]
                 and [output['id'] for output in outputs] == [id for id, _ in _OUTPUTS])
        for output, (id, key) in zip(outputs, _OUTPUTS):
            bound = bound and output['sha256'] == appliance[key] and _digest_of(artifacts / id) == (
                output['sha256'], output['sizeBytes'])
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        bound = False
    if not bound:
        _refuse('ARTIFACT_MISMATCH')
    if (_digest_of(_EVENT_REFERENCE_V2)[0] != appliance['eventReferenceDigest']
            or _digest_of(_COVERAGE_V2)[0] != appliance['coverageDigest']):
        _refuse('ARTIFACT_MISMATCH')
    commit, records = read_build_json(_bytes_of(artifacts / 'build.json', _BUILD_JSON_MAX, 'ARTIFACT_MISMATCH'))
    if (commit != receipt['repository']['commit'] or list(records) != appliance['buildRecordSHA256s']
            or [_digest_of(artifacts / name)[0] for name in _BUILD_RECORDS] != appliance['buildRecordSHA256s']):
        _refuse('ARTIFACT_MISMATCH')


def verify(raw, *, artifacts, manifest):
    """The verified verdict of the receipt RAW (bytes), or a ReceiptError naming the first refusal found."""
    _catalogue()
    if type(raw) is not bytes or len(raw) > _RECEIPT_MAX:
        _refuse()
    try:
        loose = json.loads(raw)
    except (ValueError, RecursionError):
        loose = None
    if type(loose) is dict and (loose.get('kind') == 'MEASUREMENT_RECORD' or loose.get('mode') == 'MEASURE'):
        _refuse('NOT_A_RECEIPT')   # a measurement record is never gate evidence (contract S11)
    try:
        receipt = _strict(raw)
    except (ValueError, RecursionError):
        _refuse()
    if type(receipt) is not dict or receipt.get('kind') != 'BOOTSTRAP_GATE_RECEIPT':
        _refuse('NOT_A_RECEIPT')
    if canonical_bytes(receipt) != raw:
        _refuse()
    try:
        _schema(receipt)
    except (TypeError, AttributeError, KeyError):
        _refuse()   # backstop (review I1): a malformed value never escapes as anything but SCHEMA
    if receipt['residuals'] != list(RESIDUALS):
        _refuse('RESIDUALS')
    _artifacts(receipt, Path(artifacts), Path(manifest))
    if verdict(receipt) != receipt['verdict']:
        _refuse('VERDICT')
    return receipt['verdict']


def main(argv):
    flags = argv[0::2]
    if len(argv) != 6 or sorted(flags) != ['--artifacts', '--manifest', '--receipt'] or any(
            not value or value.startswith('--') for value in argv[1::2]):
        print('USAGE', file=sys.stderr)
        return 78
    args = dict(zip(flags, argv[1::2]))
    try:
        raw = _bytes_of(args['--receipt'], _RECEIPT_MAX, 'RECEIPT_UNREADABLE')
        result = verify(raw, artifacts=args['--artifacts'], manifest=args['--manifest'])
    except ReceiptError as error:
        print(error.code, file=sys.stderr)
        return 78
    if result != QUALIFIED:
        print('%s %s' % (FAILED, json.loads(raw)['failureCode']), file=sys.stderr)
        return 78
    print('%s %s' % (QUALIFIED, hashlib.sha256(raw).hexdigest()))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
