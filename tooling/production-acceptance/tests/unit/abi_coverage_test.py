"""DeriverTests use synthetic in-memory tar.xz fixtures only.

CoverageTests stream the pinned, retained Linux 6.8 archive through the deriver (never extracted). A missing or
changed archive is a test error, never a skip. ORACLES come from the independently transcribed abi_oracles.py.
"""
import ast
import hashlib
import importlib.util
import io
import json
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('derive_abi_coverage', ROOT / 'appliance/derive_abi_coverage.py')
d = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = d
spec.loader.exec_module(d)

LOST = '7c8714c95a67d8a2e6c1b4c8b8481525a61976c81dfe2037c251add071ac9898'
HDR = 'include/uapi/linux/x.h'

ARCHIVE = Path('/Users/Matt/day-trader-references/m4-linux-aarch64-offline-repair-20261002T181543Z/linux-6.8.tar.xz')
ARCHIVE_SHA = 'c969dea4e8bb6be991bbf7c010ba0e0a5643a3a8d8fb0a2aaa053406f1e965f3'
INVENTORY = ROOT / 'appliance/abi-inventory.json'
COVERAGE_V2 = ROOT / 'appliance/abi-coverage-v2.json'
COVERAGE_V2_SHA = '87e3de7556f04623d785ca22b840aeffdde5692fd49361a72e6bb233cf888de6'
EVENT_REFERENCE = ROOT / 'appliance/bootstrap-event-reference.json'
EVENT_REFERENCE_SHA = 'a2e1be5762976e07f270c6646ce5e4d94c48efcc2c78dacaf29ed3e32471be7d'
# Stage 2 Task 2: the event reference v2 (contract S3), one of its five digest pins.
EVENT_REFERENCE_V2 = ROOT / 'appliance/bootstrap-event-reference-v2.json'
EVENT_REFERENCE_V2_SHA = 'b2afa2eb4239d275e6a310167057ecb26dceb1d22daa4a3baf014fb0513fed6d'
# The v2 reference's five new records, all in coverage v2 (Task 2 ABI-PIPELINE adds AUDIT_FIRST_USER_MSG, AUDIT_SECCOMP,
# SO_RCVBUF and SO_RCVBUFFORCE; AUDIT_ANOM_ABEND was covered already); each must have one value in both.
EVENT_V2_ABI_IDS = frozenset(('AUDIT_ANOM_ABEND', 'AUDIT_FIRST_USER_MSG', 'AUDIT_SECCOMP', 'SO_RCVBUF', 'SO_RCVBUFFORCE'))
ORACLES_PATH = Path(__file__).resolve().parent / 'abi_oracles.py'


def load_oracles():
    """ORACLES: dict[str, int], transcribed by hand from the header text by a separate agent that never saw the deriver
    or the coverage. That agent was given each id's memberPath and conditions from the inventory, so the oracles
    independently check the values, not the choice of header or branch; that choice was checked separately by the
    task and final reviewers."""
    oracle_spec = importlib.util.spec_from_file_location('abi_oracles', ORACLES_PATH)
    module = importlib.util.module_from_spec(oracle_spec)
    oracle_spec.loader.exec_module(module)
    return module.ORACLES


def make_tar(members):
    """members: list of (name, text); duplicates allowed."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:xz') as t:
        for name, text in members:
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def entry(id, member=HDR, kind='define', conditions=(), width=32, signed=False, **extra):
    e = {'id': id, 'memberPath': member, 'kind': kind, 'conditions': list(conditions), 'width': width, 'signed': signed}
    e.update(extra)
    return e


class DeriverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def run_derive(self, members, entries):
        data = make_tar(members)
        path = self.dir / 'a.tar.xz'
        path.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        return d.derive(path, {'version': 1, 'entries': entries}, archive_sha256=sha), path, sha

    def code(self, members, entries, sha=None):
        data = make_tar(members)
        path = self.dir / 'b.tar.xz'
        path.write_bytes(data)
        with self.assertRaises(d.AbiCoverageError) as cm:
            d.derive(path, {'version': 1, 'entries': entries}, archive_sha256=sha or hashlib.sha256(data).hexdigest())
        return cm.exception.code

    def test_define_and_enum_values_with_line_spans(self):
        text = '/* c */\n#define A 3\n#define B (A << 2)\nenum { C = 7 };\n'
        out, _, sha = self.run_derive([(HDR, text)], [entry('A'), entry('B'), entry('C', kind='enum')])
        self.assertEqual(out['sourceArchiveSHA256'], sha)
        self.assertEqual(out['supersedesLostCoverageSHA256'], LOST)
        self.assertEqual(out['derivedBy'], 'tooling/production-acceptance/appliance/derive_abi_coverage.py')
        r = {x['id']: x for x in out['records']}
        self.assertEqual([x['id'] for x in out['records']], ['A', 'B', 'C'])
        self.assertEqual((r['A']['value'], r['B']['value'], r['C']['value']), (3, 12, 7))
        self.assertEqual((r['A']['firstLine'], r['A']['lastLine'], r['A']['declaration']), (2, 2, '#define A 3'))
        self.assertEqual((r['B']['firstLine'], r['B']['declaration']), (3, '#define B (A << 2)'))
        self.assertEqual((r['C']['firstLine'], r['C']['lastLine'], r['C']['declaration']), (4, 4, 'enum { C = 7 };'))
        self.assertEqual(r['A']['memberSHA256'], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(set(r['A']), {'id', 'memberPath', 'memberSHA256', 'firstLine', 'lastLine', 'declaration', 'conditions', 'value', 'width', 'signed'})

    def test_expression_evaluator_suffixes_and_rejections(self):
        text = ('#define H 0x80000000U\n#define S (1UL << 3)\n#define BB _BITUL(31)\n#define X 1024\n#define Y (X + 6)\n'
                '#define O 010\n#define N (-1 & 0xff)\n#define CAST ((int)1)\n#define SZ sizeof(int)\n')
        ents = [entry(n) for n in ('H', 'S', 'BB', 'X', 'Y', 'O')] + [entry('N', signed=True)]
        out, _, _ = self.run_derive([(HDR, text)], ents)
        r = {x['id']: x['value'] for x in out['records']}
        self.assertEqual(r, {'H': 2147483648, 'S': 8, 'BB': 2147483648, 'X': 1024, 'Y': 1030, 'O': 8, 'N': 255})
        self.assertEqual(self.code([(HDR, text)], [entry('CAST')]), 'EXPRESSION_UNSUPPORTED')
        self.assertEqual(self.code([(HDR, text)], [entry('SZ')]), 'EXPRESSION_UNSUPPORTED')

    def test_conditional_definitions_require_pinned_condition(self):
        text = '#if W == 64\n#define F 1\n#else\n#define F 2\n#endif\n'
        for conds, value in ((['#if W == 64'], 1), (['#else'], 2)):
            out, _, _ = self.run_derive([(HDR, text)], [entry('F', conditions=conds)])
            self.assertEqual(out['records'][0]['value'], value)
            self.assertEqual(out['records'][0]['conditions'], conds)
        self.assertEqual(self.code([(HDR, text)], [entry('F')]), 'SYMBOL_AMBIGUOUS')
        self.assertEqual(self.code([(HDR, text)], [entry('F', conditions=['#ifdef Q'])]), 'SYMBOL_MISSING')

    def test_include_guard_counts_as_condition(self):
        text = '#ifndef _G_H\n#define _G_H\n#define F 5\n#endif\n'
        out, _, _ = self.run_derive([(HDR, text)], [entry('F', conditions=['#ifndef _G_H'])])
        self.assertEqual(out['records'][0]['value'], 5)
        self.assertEqual(self.code([(HDR, text)], [entry('F')]), 'SYMBOL_MISSING')

    def test_cross_member_reference_only_via_inventory(self):
        a = '#define Z (EM_X | 0x40000000)\n#define W2 (NOT_INV + 1)\n'
        b = '#define EM_X 183\n#define NOT_INV 4\n'
        ents = [entry('Z', member='a.h'), entry('EM_X', member='b.h')]
        out, _, _ = self.run_derive([('a.h', a), ('b.h', b)], ents)
        self.assertEqual({x['id']: x['value'] for x in out['records']}, {'Z': 0x40000000 | 183, 'EM_X': 183})
        self.assertEqual(self.code([('a.h', a), ('b.h', b)], [entry('W2', member='a.h')]), 'SYMBOL_MISSING')

    def test_layout_offsets_and_size(self):
        text = 'struct s {\n\tint nr;\n\t__u32 arch;\n\t__u64 ip;\n\t__u64 args[6];\n};\n'
        ents = [entry(f'S.{f}', kind='layout', struct='s', field=f, width=32) for f in ('nr', 'arch', 'ip', 'args')]
        ents.append(entry('S.size', kind='layout', struct='s', field=None, width=32))
        out, _, _ = self.run_derive([(HDR, text)], ents)
        r = {x['id']: x for x in out['records']}
        self.assertEqual([r[k]['value'] for k in ('S.nr', 'S.arch', 'S.ip', 'S.args', 'S.size')], [0, 4, 8, 16, 64])
        self.assertEqual((r['S.size']['firstLine'], r['S.size']['lastLine']), (1, 6))
        self.assertEqual(r['S.size']['declaration'], text.rstrip('\n'))
        bad = 'struct s {\n\tchar *p;\n};\n'
        self.assertEqual(self.code([(HDR, bad)], [entry('S.size', kind='layout', struct='s', field=None)]), 'LAYOUT_UNSUPPORTED')

    def test_archive_member_missing_duplicate_or_changed_denied(self):
        text = '#define A 1\n'
        self.assertEqual(self.code([(HDR, text)], [entry('A')], sha='0' * 64), 'ARCHIVE_MISMATCH')
        # hash is checked before the tar is opened: a wrong-hash archive that would be MEMBER_DUPLICATE is ARCHIVE_MISMATCH
        self.assertEqual(self.code([(HDR, text), (HDR, text)], [entry('A')], sha='0' * 64), 'ARCHIVE_MISMATCH')
        self.assertEqual(self.code([(HDR, text)], [entry('A', member='nope.h')]), 'MEMBER_MISSING')
        self.assertEqual(self.code([(HDR, text), (HDR, text)], [entry('A')]), 'MEMBER_DUPLICATE')
        self.assertEqual(self.code([(HDR, text)], [{'id': 'A'}]), 'INVENTORY_INVALID')

    def test_symbol_absent_from_named_member_denied(self):
        self.assertEqual(self.code([(HDR, '#define A 1\n'), ('other.h', '#define B 2\n')], [entry('B')]), 'SYMBOL_MISSING')

    def test_output_is_canonical_and_cli_refuses_existing_output(self):
        text = '#define A 3\n'
        out, path, sha = self.run_derive([(HDR, text)], [entry('A')])
        inv = self.dir / 'inv.json'
        inv.write_text(json.dumps({'version': 1, 'entries': [entry('A')]}))
        dest = self.dir / 'out.json'
        cmd = [sys.executable, '-B', str(ROOT / 'appliance/derive_abi_coverage.py'), '--archive', str(path), '--archive-sha256', sha, '--inventory', str(inv), '--output', str(dest)]
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        self.assertEqual(dest.read_bytes(), (json.dumps(out, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode())
        second = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(second.returncode, 2)
        bad = subprocess.run(cmd[:6] + ['0' * 64] + cmd[7:-1] + [str(self.dir / 'o2.json')], capture_output=True, text=True)
        self.assertEqual((bad.returncode, bad.stdout.strip()), (2, 'ARCHIVE_MISMATCH'))
        self.assertFalse((self.dir / 'o2.json').exists())

    def test_ul_and_bitul_macros(self):
        out, _, _ = self.run_derive([(HDR, '#define U _UL(5)\n#define B _BITUL(5)\n')], [entry('U'), entry('B')])
        self.assertEqual({x['id']: x['value'] for x in out['records']}, {'B': 32, 'U': 5})

    def test_fail_closed_arithmetic(self):
        text = ('#define NOT (~0U)\n#define WRAP (0xFFFFFFFFU << 4)\n#define NEG (-1)\n#define BIG (1UL << 40)\n'
                '#define LONGS (0xFFFFFFFFUL << 4)\n#define OVER (0xFFFFFFFFUL + 1)\n')
        self.assertEqual(self.code([(HDR, text)], [entry('NOT', signed=True, width=64)]), 'EXPRESSION_UNSUPPORTED')
        self.assertEqual(self.code([(HDR, text)], [entry('WRAP', width=64)]), 'EXPRESSION_UNSUPPORTED')
        self.assertEqual(self.code([(HDR, text)], [entry('NEG')]), 'EXPRESSION_UNSUPPORTED')
        self.assertEqual(self.code([(HDR, text)], [entry('OVER')]), 'EXPRESSION_UNSUPPORTED')
        out, _, _ = self.run_derive([(HDR, text)], [entry('NEG', signed=True), entry('BIG', width=64), entry('LONGS', width=64)])
        self.assertEqual({x['id']: x['value'] for x in out['records']}, {'NEG': -1, 'BIG': 1 << 40, 'LONGS': 0xFFFFFFFF << 4})

    def test_packed_or_aligned_struct_denied(self):
        ent = [entry('S.size', kind='layout', struct='s', field=None)]
        for text in ('struct s {\n\t__u8 a;\n\t__u32 b;\n} __attribute__((packed));\n',
                     'struct s {\n\t__u8 a;\n} __aligned(8);\n',
                     'struct s {\n\t__u8 a __attribute__((aligned(8)));\n};\n',
                     'struct s {\n\t__u8 a;\n} __packed;\n'):
            self.assertEqual(self.code([(HDR, text)], ent), 'LAYOUT_UNSUPPORTED', text)
        out, _, _ = self.run_derive([(HDR, 'struct s {\n\t__u8 a;\n} sv;\n')], ent)
        self.assertEqual(out['records'][0]['value'], 1)


# Stage 2 Task 18a (ruling S2-R79): the oracle ids that are not coverage v2 records. They are construction values the
# deriver cannot derive: a string (ELFMAG), a sizeof expression (XATTR_CAPS_SZ_2), a function-like macro (CAP_TO_MASK),
# the cpio writer's sprintf arguments and alignments, and CPython's .pyc header. Every one is bound by
# ConstructionLiteralTests.test_construction_literals_match_the_oracles.
CONSTRUCTION_ONLY_ORACLE_IDS = frozenset((
    'ELFMAG', 'XATTR_CAPS_SZ_2', 'CAP_TO_MASK(CAP_NET_RAW)',
    'CPIO_TRAILER_INO', 'CPIO_TRAILER_MODE', 'CPIO_TRAILER_UID', 'CPIO_TRAILER_GID', 'CPIO_TRAILER_NLINK',
    'CPIO_TRAILER_MTIME', 'CPIO_TRAILER_FILESIZE', 'CPIO_TRAILER_MAJOR', 'CPIO_TRAILER_MINOR', 'CPIO_TRAILER_RMAJOR',
    'CPIO_TRAILER_RMINOR', 'CPIO_TRAILER_NAMESIZE', 'CPIO_TRAILER_CHKSUM', 'CPIO_NAME_ALIGN', 'CPIO_TRAILER_BLOCK',
    'PYC_HEADER_BYTES', 'PYC_FLAGS_OFFSET', 'PYC_CHECKED_HASH_FLAGS'))
# The seven Task 18a construction defines that are coverage v2 records (ruling S2-R79), each also bound there.
CONSTRUCTION_COVERAGE_IDS = frozenset(('ELFCLASS64', 'ELFDATA2LSB', 'ET_EXEC', 'VFS_CAP_REVISION_2',
                                       'VFS_CAP_FLAGS_EFFECTIVE', 'VFS_CAP_U32_2', 'CAP_NET_RAW'))


class CoverageTests(unittest.TestCase):
    """The committed coverage v2 is a new derivation from the retained archive; it never claims to be the lost file."""

    def committed(self):
        return json.loads(COVERAGE_V2.read_bytes())

    def test_committed_coverage_reproduces_from_retained_archive(self):
        derived = d.derive(ARCHIVE, json.loads(INVENTORY.read_text()), archive_sha256=ARCHIVE_SHA)
        canonical = (json.dumps(derived, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode()
        committed = COVERAGE_V2.read_bytes()
        self.assertEqual(canonical, committed)
        self.assertEqual(hashlib.sha256(committed).hexdigest(), COVERAGE_V2_SHA)
        self.assertEqual(derived['sourceArchiveSHA256'], ARCHIVE_SHA)

    def test_coverage_values_match_independent_oracles(self):
        """Exact over two named sets (ruling S2-R79): the oracle ids are the coverage v2 ids, with equal values, plus
        exactly CONSTRUCTION_ONLY_ORACLE_IDS, which are never coverage records and are each bound by
        ConstructionLiteralTests.test_construction_literals_match_the_oracles."""
        oracles = load_oracles()
        coverage = {r['id']: r['value'] for r in self.committed()['records']}
        self.assertEqual(coverage, {k: v for k, v in oracles.items() if k not in CONSTRUCTION_ONLY_ORACLE_IDS})
        self.assertEqual(CONSTRUCTION_ONLY_ORACLE_IDS - set(oracles), set())
        self.assertEqual(CONSTRUCTION_ONLY_ORACLE_IDS & set(coverage), set())

    def test_coverage_supersedes_lost_coverage_without_claiming_it(self):
        self.assertEqual(self.committed()['supersedesLostCoverageSHA256'], LOST)
        self.assertRegex(COVERAGE_V2_SHA, '^[0-9a-f]{64}$')
        self.assertNotEqual(COVERAGE_V2_SHA, LOST)
        self.assertNotEqual(hashlib.sha256(COVERAGE_V2.read_bytes()).hexdigest(), LOST)

    def test_event_reference_unchanged(self):
        self.assertEqual(hashlib.sha256(EVENT_REFERENCE.read_bytes()).hexdigest(), EVENT_REFERENCE_SHA)

    def test_coverage_event_values_equal_event_reference_records(self):
        """Task 11: every id in both coverage v2 and the committed Task 2 event reference has one value; the ids this
        task binds are all among them, and the R13 route kinds equal their reference records too."""
        raw = EVENT_REFERENCE.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), EVENT_REFERENCE_SHA)
        reference = {r['id']: r['value'] for r in json.loads(raw)['records']}
        coverage = {r['id']: r['value'] for r in self.committed()['records']}
        both = set(reference) & set(coverage)
        self.assertEqual(sorted(EVENT_LITERAL_IDS - both), [])
        for ident in sorted(both):
            self.assertEqual(coverage[ident], reference[ident], ident)
        for name in ('RTM_DELLINK', 'RTM_DELADDR', 'RTM_DELROUTE', 'NLMSG_HDRLEN'):
            self.assertNotIn(name, coverage)
            self.assertEqual(R13_LITERALS[name][0], reference[name], name)

    def test_coverage_event_values_equal_event_reference_v2_records(self):
        """Stage 2 Task 2: the pinned v2 reference keeps v1's records first; every id in both coverage v2 and the v2
        reference has one value, and the v2 reference's five new records are among them."""
        raw = EVENT_REFERENCE_V2.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), EVENT_REFERENCE_V2_SHA)
        v2 = json.loads(raw)
        self.assertEqual(v2['parentReferenceSHA256'], EVENT_REFERENCE_SHA)
        self.assertEqual(v2['records'][:98], json.loads(EVENT_REFERENCE.read_bytes())['records'])
        reference = {r['id']: r['value'] for r in v2['records']}
        coverage = {r['id']: r['value'] for r in self.committed()['records']}
        both = set(reference) & set(coverage)
        self.assertEqual(sorted((EVENT_LITERAL_IDS | EVENT_V2_ABI_IDS) - both), [])
        for ident in sorted(both):
            self.assertEqual(coverage[ident], reference[ident], ident)


GUEST = ROOT / 'guest'
# Task 10 (Option A I1): the guest probe catalogue is swept with the guest modules' syscall and flag tables.
PROBE_FILE = 'confinement_probe.py'
PROBE_PATH = ROOT / 'tests/guest' / PROBE_FILE
# Stage 2 Task 3 (scan X1): the native event port joins GUEST_MODULES, with one SITE_ARGS row per syscall site.
EVENT_PORT_FILE = 'event_port.py'
# Stage 2 Task 5 (scan X1): the native storage port's syscall site joins the per-site tables, and its Linux values are
# named storage.py module constants (STORAGE_PORT_ABI_CONSTANTS and the tables after it).
STORAGE_FILE = 'storage.py'
# Stage 2 Task 9 (scan X1): the native probe fixtures join the probe binding. Every Linux value of
# tests/guest/probe_fixtures.py is a named module constant (PROBE_FIXTURE_ABI_CONSTANTS and the tables after it) and
# each of its syscall sites passes named arguments only (PROBE_FIXTURE_SITE_ARGUMENTS).
PROBE_FIXTURES_FILE = 'probe_fixtures.py'
PROBE_FIXTURES_PATH = ROOT / 'tests/guest' / PROBE_FIXTURES_FILE
# Stage 2 Task 11 (scan X1; contract S6): the appliance init, PID 1, joins GUEST_MODULES. Every Linux value of
# guest/init.py is a named module constant (INIT_ABI_CONSTANTS and the tables after it), and each of its syscall sites
# (mount, socket, reboot) passes named arguments only (INIT_SITE_ARGUMENTS).
INIT_FILE = 'init.py'
# Stage 2 Task 12 (scan X1; contract S6, S7): the serial records and the trusted bootstrap entry join GUEST_MODULES.
# serial_frames.py holds no Linux value (SERIAL_FRAMES_* bind its protocol values and bodies); every Linux value of
# bootstrap_entry.py is a named module constant (BOOTSTRAP_ABI_CONSTANTS and the tables after it), and each of its
# syscall sites (clock_settime, reboot) passes named arguments only (BOOTSTRAP_SITE_ARGUMENTS).
SERIAL_FRAMES_FILE = 'serial_frames.py'
BOOTSTRAP_FILE = 'bootstrap_entry.py'
# Stage 2 Task 16a (scan X1; contract S11; ruling S2-R59): the fixed measurement mode joins GUEST_MODULES. It holds no
# Linux value and no syscall site (MEASURE_* bind its policy values, its reads and its function bodies).
MEASURE_FILE = 'measure.py'
_conf_spec = importlib.util.spec_from_file_location('abi_coverage_confinement', GUEST / 'confinement.py')
confinement = importlib.util.module_from_spec(_conf_spec)
sys.modules[_conf_spec.name] = confinement
_conf_spec.loader.exec_module(confinement)

# Base deny list in program order (24 inventoried symbols).
DENY_ORDER = tuple('__NR_' + n for n in (
    'io_uring_setup io_uring_enter io_uring_register ptrace process_vm_readv process_vm_writev pidfd_getfd pidfd_open '
    'capset setregid setgid setreuid setuid setresuid setresgid setfsuid setfsgid setgroups setns mknodat umount2 mount '
    'pivot_root chroot').split())
# E1 (contract C6, ruling R1): exactly these eleven leave the BROWSER deny list, for Chromium's namespace sandbox.
BROWSER_SANDBOX_SYMBOLS = frozenset('__NR_' + n for n in (
    'chroot capset setuid setgid setreuid setregid setresuid setresgid setfsuid setfsgid setgroups').split())
# Per-role deny list in program order: BROWSER 13 symbols (R1 keeps mount umount2 pivot_root setns mknodat pidfd_open),
# every other role the 24 unchanged.
DENY_SYMBOLS_BY_ROLE = {
    'CONTROLLER': DENY_ORDER,
    'BROWSER': tuple('__NR_' + n for n in (
        'io_uring_setup io_uring_enter io_uring_register ptrace process_vm_readv process_vm_writev pidfd_getfd '
        'pidfd_open setns mknodat umount2 mount pivot_root').split()),
    'VERIFIER': DENY_ORDER,
    'PROXY': DENY_ORDER,
}
# seccomp(2) filter flags each role may pass, in program order (C6). Each entry names the POLICY_LITERALS or coverage v2
# symbols whose OR is the compared value. No NEW_LISTENER, LOG or TSYNC_ESRCH for any role.
_BASE_FLAGS = (('SECCOMP_NO_FLAGS',), ('SECCOMP_FILTER_FLAG_TSYNC',))
SECCOMP_FLAG_NAMES_BY_ROLE = {
    'CONTROLLER': _BASE_FLAGS,
    'BROWSER': _BASE_FLAGS + (('SECCOMP_FILTER_FLAG_SPEC_ALLOW',),
                              ('SECCOMP_FILTER_FLAG_TSYNC', 'SECCOMP_FILTER_FLAG_SPEC_ALLOW')),
    'VERIFIER': _BASE_FLAGS,
    'PROXY': _BASE_FLAGS,
}
# socket(2) protocol values each role's AF_INET/AF_INET6 branch compares, in program order (Task 8c, C6). Each entry
# names the POLICY_LITERALS or coverage v2 symbols whose OR is the compared value. BROWSER compares IPPROTO_TCP (true
# branch: SOCK_STREAM only), then requires the default 0; every other role requires the default 0 only.
_DEFAULT_PROTOCOL = (('PROTOCOL_DEFAULT',),)
IP_PROTOCOL_NAMES_BY_ROLE = {
    'CONTROLLER': _DEFAULT_PROTOCOL,
    'BROWSER': (('IPPROTO_TCP',),) + _DEFAULT_PROTOCOL,
    'VERIFIER': _DEFAULT_PROTOCOL,
    'PROXY': _DEFAULT_PROTOCOL,
}
# Flag combinations the brief tests as denied (C6), each the OR of the named symbols: LOG, NEW_LISTENER,
# NEW_LISTENER|TSYNC, NEW_LISTENER|SPEC_ALLOW, NEW_LISTENER|SPEC_ALLOW|TSYNC, TSYNC_ESRCH. For roles other than BROWSER
# SPEC_ALLOW and TSYNC|SPEC_ALLOW are denied too.
SECCOMP_DENIED_FLAG_NAMES = (
    ('SECCOMP_FILTER_FLAG_LOG',),
    ('SECCOMP_FILTER_FLAG_NEW_LISTENER',),
    ('SECCOMP_FILTER_FLAG_NEW_LISTENER', 'SECCOMP_FILTER_FLAG_TSYNC'),
    ('SECCOMP_FILTER_FLAG_NEW_LISTENER', 'SECCOMP_FILTER_FLAG_SPEC_ALLOW'),
    ('SECCOMP_FILTER_FLAG_NEW_LISTENER', 'SECCOMP_FILTER_FLAG_SPEC_ALLOW', 'SECCOMP_FILTER_FLAG_TSYNC'),
    ('SECCOMP_FILTER_FLAG_TSYNC_ESRCH',),
)
# guest/confinement.py module constants (Task 8), each element bound to its named symbol in source order.
# BASE_DENY_SYSCALLS is DENY_ORDER; BROWSER_SANDBOX_SYSCALLS lists the eleven in this order.
BROWSER_SANDBOX_ORDER = tuple('__NR_' + n for n in (
    'chroot capset setregid setgid setreuid setuid setresuid setresgid setfsuid setfsgid setgroups').split())
# sha256(filter_bytes(build_filter(role))). E1 and Task 8c leave CONTROLLER, VERIFIER and PROXY byte-identical; the
# BROWSER digest was recomputed in Task 8c Step 3 from the E1 program plus the IPPROTO_TCP admission (101 instructions).
ROLE_FILTER_DIGESTS = {
    'CONTROLLER': '294f083482eb1caa13cd40ddb98489acd0712b2bd1a6e1d634622a24ed18d7b3',
    'BROWSER': '42216444e1ccb8b7c6af75b7f1b7d59c4f4ac72eb653a890c65b570d62cf25cc',
    'VERIFIER': '294f083482eb1caa13cd40ddb98489acd0712b2bd1a6e1d634622a24ed18d7b3',
    'PROXY': '01e3ec748fdbadb0a0ac195855506cc19680fcc5aa3c6289d2c15e15ec981d7d',
}
# Task 8c (C6, owner decision 2026-11-20): superseded BROWSER programs. Task 8's (96 instructions) denied
# socket(AF_INET/AF_INET6, SOCK_STREAM, IPPROTO_TCP), so Chromium could never reach the guest CONNECT proxy.
RETIRED_BROWSER_FILTER_DIGESTS = frozenset({
    'f84ca34690734a6a45871af34bfddf5941e4a2c8af2f1916eb10a248b74bb049',
})

# syscall symbol -> files whose native syscall(...) call sites invoke it (R6). Direct call sites only: the rest of the
# BPF deny list appears in the filter but is not called. Task 10 adds the probe catalogue's attempts (PROBE_FILE).
SYSCALL_SITES = {
    '__NR_bind': frozenset({EVENT_PORT_FILE, PROBE_FIXTURES_FILE}),
    '__NR_capset': frozenset({'confinement.py', PROBE_FILE}),
    '__NR_chroot': frozenset({PROBE_FILE}),
    '__NR_clock_settime': frozenset({BOOTSTRAP_FILE}),
    '__NR_close_range': frozenset({'confinement.py', PROBE_FILE, PROBE_FIXTURES_FILE}),
    '__NR_connect': frozenset({PROBE_FILE, PROBE_FIXTURES_FILE}),
    '__NR_fchmodat2': frozenset({STORAGE_FILE}),
    '__NR_fcntl': frozenset({'confinement.py'}),
    '__NR_getsockopt': frozenset({EVENT_PORT_FILE}),
    '__NR_inotify_add_watch': frozenset({EVENT_PORT_FILE}),
    '__NR_inotify_init1': frozenset({EVENT_PORT_FILE}),
    '__NR_io_uring_enter': frozenset({PROBE_FILE}),
    '__NR_io_uring_register': frozenset({PROBE_FILE}),
    '__NR_io_uring_setup': frozenset({PROBE_FILE}),
    '__NR_listen': frozenset({PROBE_FIXTURES_FILE}),
    '__NR_mount': frozenset({'confinement.py', INIT_FILE}),
    '__NR_pidfd_getfd': frozenset({PROBE_FILE}),
    '__NR_pidfd_open': frozenset({PROBE_FILE}),
    '__NR_pivot_root': frozenset({'confinement.py'}),
    '__NR_prctl': frozenset({'confinement.py', PROBE_FIXTURES_FILE}),
    '__NR_process_vm_readv': frozenset({PROBE_FILE}),
    '__NR_process_vm_writev': frozenset({PROBE_FILE}),
    '__NR_ptrace': frozenset({PROBE_FILE}),
    '__NR_reboot': frozenset({INIT_FILE, BOOTSTRAP_FILE}),
    '__NR_recvmsg': frozenset({PROBE_FILE, EVENT_PORT_FILE}),
    '__NR_seccomp': frozenset({'confinement.py', PROBE_FILE, PROBE_FIXTURES_FILE}),
    '__NR_sendto': frozenset({PROBE_FILE, EVENT_PORT_FILE}),
    '__NR_setgroups': frozenset({'confinement.py', PROBE_FIXTURES_FILE}),
    '__NR_setsockopt': frozenset({EVENT_PORT_FILE}),
    '__NR_setresgid': frozenset({'confinement.py', PROBE_FIXTURES_FILE}),
    '__NR_setresuid': frozenset({'confinement.py', PROBE_FILE, PROBE_FIXTURES_FILE}),
    '__NR_socket': frozenset({PROBE_FILE, EVENT_PORT_FILE, PROBE_FIXTURES_FILE, INIT_FILE}),
    '__NR_socketpair': frozenset({PROBE_FILE}),
    '__NR_umount2': frozenset({'confinement.py'}),
    '__NR_unshare': frozenset({'confinement.py', PROBE_FILE}),
    '__NR_write': frozenset({PROBE_FILE}),
}
# The syscalls the probe catalogue attempts (Task 10): exactly these, each at sites bound in SITE_ARGS.
PROBE_SYSCALLS = frozenset(name for name, files in SYSCALL_SITES.items() if PROBE_FILE in files)

# syscall symbol -> argument index (after the number; equals seccomp args[i]) -> covered symbols whose values the
# literal at that index (or the filter comparison on args[i] low word) may take. Used both by the native call sites
# and, as an upper bound, by the BPF filter.
_PRCTL_OPTIONS = frozenset({'PR_SET_KEEPCAPS', 'PR_SET_SECUREBITS', 'PR_SET_NO_NEW_PRIVS', 'PR_SET_DUMPABLE',
                            'PR_CAP_AMBIENT', 'PR_SET_SECCOMP', 'PR_CAPBSET_DROP'})
# Argument 2 (Task 8c, C6): IPPROTO_TCP, the only named protocol symbol any filter compares (BROWSER's AF_INET/AF_INET6
# SOCK_STREAM admission). This upper bound has no role dimension and is shared by socket and socketpair, which reach the
# same filter branch; per-role exactness is IP_PROTOCOL_NAMES_BY_ROLE (test_ip_protocol_compares_match_named_symbols)
# and the exact expected program. No native call site names it.
_SOCKET_ARGS = {0: frozenset({'AF_UNIX', 'AF_INET', 'AF_INET6', 'AF_VSOCK'}),
                1: frozenset({'SOCK_STREAM', 'SOCK_DGRAM', 'SOCK_SEQPACKET'}),
                2: frozenset({'IPPROTO_TCP'})}
ARG_SYMBOLS = {
    '__NR_fcntl': {1: frozenset({'F_DUPFD_CLOEXEC'})},
    '__NR_mount': {3: frozenset({'MS_PRIVATE', 'MS_REC', 'MS_BIND', 'MS_REMOUNT', 'MS_RDONLY', 'MS_NOSUID', 'MS_NODEV',
                                 'MS_NOEXEC'})},
    '__NR_prctl': {0: _PRCTL_OPTIONS,
                   1: frozenset({'SUID_DUMP_DISABLE', 'PR_CAP_AMBIENT_RAISE', 'PR_CAP_AMBIENT_CLEAR_ALL',
                                 'SECCOMP_MODE_FILTER'})},
    '__NR_seccomp': {0: frozenset({'SECCOMP_SET_MODE_FILTER'}),
                     1: frozenset({'SECCOMP_FILTER_FLAG_TSYNC', 'SECCOMP_FILTER_FLAG_SPEC_ALLOW'})},
    '__NR_umount2': {1: frozenset({'MNT_DETACH'})},
    # CLONE_NEWUSER: the P49 probe's unshare; no filter compares unshare's argument (R2).
    '__NR_unshare': {0: frozenset({'CLONE_NEWNS', 'CLONE_NEWPID', 'CLONE_NEWIPC', 'CLONE_NEWUSER'})},
    '__NR_socket': _SOCKET_ARGS,
    '__NR_socketpair': _SOCKET_ARGS,
    # Task 10 theft probes (T8-01, Option A m4): the ptrace requests and recvmsg's flags; neither is compared by any
    # filter (ptrace jumps straight to the deny return, recvmsg is not filtered).
    '__NR_ptrace': {0: frozenset({'PTRACE_ATTACH', 'PTRACE_SEIZE'})},
    '__NR_recvmsg': {2: frozenset({'MSG_CMSG_CLOEXEC'})},
}
# The only OR combinations of ARG_SYMBOLS a filter comparison on args[i] low word may take, each listed by name
# (C6: BROWSER's TSYNC|SPEC_ALLOW). Any other combination stays unadmitted.
ARG_COMBINATIONS = {
    '__NR_seccomp': {1: (frozenset({'SECCOMP_FILTER_FLAG_TSYNC', 'SECCOMP_FILTER_FLAG_SPEC_ALLOW'}),)},
}
# Literals that are policy choices, not ABI values: name -> (value, one-line justification). Each genuine use is named
# at its own site (SITE_ARGS / the expected filter program); there is no catch-all "any policy value" acceptance.
POLICY_LITERALS = {
    'NR_HIGH_BITS_MASK': (0xc0000000, 'syscall-number high-bit mask: numbers with bits 30-31 set (x32-style/negative) are killed; no AArch64 header constant'),
    'NR_MASKED_CLEAN': (0, 'expected result of the nr high-bit mask: no high bits set'),
    'HIGH_WORD_ZERO': (0, 'every constrained scalar argument must have a zero upper 32-bit word'),
    'PROTOCOL_DEFAULT': (0, 'socket protocol default scalar 0, the only protocol every role may name; all other values '
                            'fail closed, except BROWSER\'s IPPROTO_TCP for AF_INET/AF_INET6 SOCK_STREAM (Task 8c, C6), '
                            'which is a coverage symbol, not this policy scalar'),
    'SECCOMP_NO_FLAGS': (0, 'seccomp(2) flags value meaning no flags'),
    'NNP_ENABLE': (1, 'PR_SET_NO_NEW_PRIVS arg is the boolean 1; the kernel tests it literally'),
    'FD_FLOOR': (64, 'lowest descriptor for F_DUPFD_CLOEXEC, above the audited FD0..4'),
    'CLOSE_RANGE_MAX': (4294967295, 'close_range upper bound ~0U meaning all remaining descriptors; unsigned-int maximum'),
    'CLOSE_RANGE_NO_FLAGS': (0, 'close_range flags: none'),
    'EMPTY_GROUP_LIST': (0, 'setgroups(0, NULL): empty supplementary-group list'),
    'UNUSED_ARG': (0, 'unused trailing prctl argument must be zero; no symbol exists'),
    'CAPSET_HEADER_PID': (0, 'capset header pid 0 means the calling thread'),
    'LOWER_BOUND_ZERO': (0, 'lower bound of the jt/jf range and of the program length'),
    'BPF_JUMP_BASE': (-1, 'classic-BPF jumps are relative to the next instruction: jt = target - index - 1'),
    'CLOSE_RANGE_INCLUSIVE_END': (1, 'close_range(first, fd-1): the upper bound is inclusive, so fd-1 keeps the retained fd open'),
    'VSOCK_SERVICE_PORT': (4050, 'fixed host broker vsock service port; a deployment choice, no header constant'),
    'UNIX_FLAGS_NONE': (0, '/proc/net/unix Flags column of a socket that is not listening: no flag bits set'),
    'OPTIONAL_CLOEXEC_ABSENT': (0, 'getattr(os, "O_CLOEXEC", 0) fallback contributes no flag bit when Python lacks the name'),
}
POLICY_VALUES = frozenset(v for v, _ in POLICY_LITERALS.values())
# Code literals that are Linux ABI values the deriver cannot derive (ruling R13), named so that a site can account for
# them exactly. Recording the code value here is not a claim that it is correct; it stays known uncovered surface.
R13_LITERALS = {
    'CAPSET_DATA_BYTES': (24, 'R13: _LINUX_CAPABILITY_U32S_3 x sizeof(struct __user_cap_data_struct); the struct '
                              'sits behind a typedef pointer declarator the deriver refuses, so only the count factor '
                              'is covered'),
    'TCP_LISTEN': (10, 'R13 (P34): linux-6.8/include/net/tcp_states.h:22 TCP_LISTEN is the 10th enumerator counted '
                       'from TCP_ESTABLISHED = 1 at :13; an implicit enumerator the deriver refuses with '
                       'SYMBOL_MISSING, the same route as the SS_* socket states'),
    'SOCKETPAIR_SV_BYTES': (8, 'R13 (Task 10): socketpair(2) fills int sv[2], two 4-byte ints on LP64; the probe passes '
                               'that buffer'),
    'SOCK_FPROG_BYTES': (16, 'R13 (Task 10): linux-6.8/include/uapi/linux/filter.h:31-34 struct sock_fprog {unsigned '
                             'short len; struct sock_filter *filter;} on LP64: 2 bytes, 6 padding, an 8-byte pointer; '
                             'the probe passes it empty'),
    # Task 11 (P57, the P34 route): implicit enumerators the deriver refuses (SYMBOL_MISSING as enum,
    # EXPRESSION_UNSUPPORTED as their self-referencing #define). Each equals its committed event reference record
    # (CoverageTests), and the Task 11 oracle transcriber confirmed each value independently (reported, not appended).
    'RTM_DELLINK': (17, 'R13 (P57): linux-6.8/include/uapi/linux/rtnetlink.h:30 RTM_DELLINK is the implicit '
                        'enumerator after RTM_NEWLINK = 16 at :28'),
    'RTM_DELADDR': (21, 'R13 (P57): linux-6.8/include/uapi/linux/rtnetlink.h:39 RTM_DELADDR is the implicit '
                        'enumerator after RTM_NEWADDR = 20 at :37'),
    'RTM_DELROUTE': (25, 'R13 (P57): linux-6.8/include/uapi/linux/rtnetlink.h:46 RTM_DELROUTE is the implicit '
                         'enumerator after RTM_NEWROUTE = 24 at :44'),
    # Task 11 fix round 1 (P62): a layout value the deriver does not evaluate (sizeof); it also equals the committed
    # event reference record NLMSG_HDRLEN (CoverageTests).
    'NLMSG_HDRLEN': (16, 'R13 (P62): linux-6.8/include/uapi/linux/netlink.h:100 NLMSG_HDRLEN is '
                         'NLMSG_ALIGN(sizeof(struct nlmsghdr)); struct nlmsghdr at :52-58 is __u32, __u16, __u16, '
                         '__u32, __u32 (16 bytes, already a multiple of NLMSG_ALIGNTO 4 at :98)'),
    # Task 18 F3 (P85): kernel behaviour, not a header value. The AUDIT_STATUS_* OR (AUDIT_STATUS_MASK below) is an
    # AUDIT_SET request mask only; the GET reply never carries it.
    # Stage 2 Task 4 (S2-D4 A): kernel behaviour, not a header value.
    'NATIVE_COMPAT': (0, 'R13: audit_seccomp prints compat=%d of in_compat_syscall() (linux-6.8/kernel/auditsc.c:'
                         '3008-3011), which is false for an AArch64 task and always with CONFIG_COMPAT=n '
                         '(include/linux/compat.h:945-947; contract S5)'),
    'AUDIT_GET_REPLY_MASK': (0, 'R13 (P85): linux-6.8/kernel/audit.c:1236-1251 AUDIT_GET memsets struct audit_status '
                                '(:1238) and sets enabled, failure, pid, rate_limit, backlog_limit, lost, backlog, '
                                'feature_bitmap and both wait fields (:1239-1250), never mask, before audit_send_reply '
                                '(:1251): the reply mask word is always 0'),
    # Stage 2 Task 10 (scan X37): the AArch32 sample generator's two Linux values outside the AArch64 ABI inventory
    # (AARCH32_SAMPLE_LITERALS names them).
    'EM_ARM': (40, 'R13 (Task 10, X37): linux-6.8/include/uapi/linux/elf-em.h:26 #define EM_ARM 40, the ELF machine '
                   'compat_elf_check_arch requires (arch/arm64/kernel/process.c:607-608); an AArch32 value, not in the '
                   'AArch64 inventory'),
    'AARCH32_NR_GETPID': (20, 'R13 (Task 10, X37): linux-6.8/arch/arm64/include/asm/unistd32.h:53 #define __NR_getpid '
                              '20 (arch/arm/tools/syscall.tbl:34), the AArch32 number the compat entry reads from r7 '
                              '(arch/arm64/kernel/syscall.c:159-162); an AArch32 value, not in the AArch64 inventory'),
}
# Task 10: literals of the guest probe catalogue that are probe choices, not ABI values. They are named only at
# PROBE_FILE syscall sites and struct calls (never by build_filter, so POLICY_VALUES is unchanged).
PROBE_POLICY_LITERALS = {
    'NULL_POINTER': (0, 'a NULL user pointer or address argument that the refused call never dereferences'),
    'NO_FLAGS': (0, 'a flags or options argument with no bit set'),
    'ZERO_ARG': (0, 'a zero count, opcode or length argument of a call that must be refused before it reads it'),
    'INVALID_FD': (-1, 'no descriptor: io_uring_register and io_uring_enter on -1 reach the seccomp check first'),
    'IO_URING_ENTRIES': (1, 'io_uring_setup asks for one ring entry; the call must be refused before any ring exists'),
    'FOREIGN_COMMAND_FD': (3, "the foreign role process's inherited FD3 command pipe, the descriptor pidfd_getfd "
                              'would steal'),
    'ROOT_ID': (0, 'uid 0: setresuid(0, 0, 0) asks for root in the real, effective and saved ids'),
    'ONE_IOVEC': (1, 'process_vm_readv, process_vm_writev and recvmsg pass exactly one iovec'),
    'FIRST_UNAUDITED_FD': (5, 'the first descriptor above the audited FD0..4, where the helper close_range starts'),
    'CLOSE_RANGE_PAST_RETAINED': (1, 'close_range(fd + 1, ...): the second range starts just after the retained '
                                     'pinned descriptor'),
    'SVM_RESERVED': (0, 'struct sockaddr_vm svm_reserved1 is zero'),
    'NO_FLOW_LABEL': (0, 'struct sockaddr_in6 sin6_flowinfo is zero'),
    'NO_SCOPE': (0, 'struct sockaddr_in6 sin6_scope_id is zero: no link-local scope'),
    'CAP_BIT0': (1, 'capability bit 0 (CAP_CHOWN) in the first effective and permitted words: one capability the role '
                    'does not hold'),
    'NO_CAPABILITIES': (0, 'an empty capability word'),
    'POINTER_SLOT': (0, 'a pointer field the NativeMemory pointer map relocates at the call; the packed value is a '
                        'placeholder'),
    'IOV_BYTES': (8, 'eight bytes in each process_vm iovec: a non-empty transfer, since a zero total returns 0 before '
                     'the pid is resolved'),
    'REMOTE_IOV_BASE': (4096, 'a non-null remote address; the ptrace access check precedes any use of it'),
    'ONE_BYTE': (1, 'a one-byte data buffer, enough to carry one SCM_RIGHTS message'),
    'ZERO_OFFSET': (0, 'the first control message starts at offset 0 of the control buffer'),
}

# Exact per-site bindings for native syscall(...) calls: (file, enclosing qualname, ordinal in source order among the
# syscall calls with a literal number in that function) -> (nr symbol, {arg index: expected}[, {arg index: names}]).
# expected is a frozenset of covered symbols whose values OR to exactly the literal (a single symbol means equality),
# or a str naming a POLICY_LITERALS entry. Every int-literal argument must be listed and no other. The optional third
# element names, in source order, the int constants nested inside a non-literal argument (coverage symbol,
# POLICY_LITERALS or R13_LITERALS name); an argument absent from it may hold no int constant at all (R15).
def _s(*names):
    return frozenset(names)

_PRCTL_ZERO = {2: 'UNUSED_ARG', 3: 'UNUSED_ARG', 4: 'UNUSED_ARG'}
_VSOCK_STREAM = {0: _s('AF_VSOCK'), 1: _s('SOCK_STREAM'), 2: 'PROTOCOL_DEFAULT'}
SITE_ARGS = {
    ('confinement.py', 'LinuxBindings.pin_programs', 0): ('__NR_fcntl', {1: _s('F_DUPFD_CLOEXEC'), 2: 'FD_FLOOR'}),
    ('confinement.py', 'LinuxBindings.pin_sample', 0): ('__NR_fcntl', {1: _s('F_DUPFD_CLOEXEC'), 2: 'FD_FLOOR'}),
    ('confinement.py', 'NativeChildPort.establish_views', 0): ('__NR_mount', {3: _s('MS_PRIVATE', 'MS_REC')}),
    ('confinement.py', 'NativeChildPort.establish_views', 1): ('__NR_mount', {3: _s('MS_BIND')}),
    ('confinement.py', 'NativeChildPort.establish_views', 2): ('__NR_mount', {3: _s('MS_BIND')}),
    ('confinement.py', 'NativeChildPort.establish_views', 3): ('__NR_mount', {3: _s('MS_BIND', 'MS_REMOUNT', 'MS_RDONLY')}),
    ('confinement.py', 'NativeChildPort.establish_views', 4): ('__NR_mount', {3: _s('MS_BIND')}),
    # Task 14 (C7, P50, P14): the role's own /dev/shm tmpfs, then the bind of its crash directory; the rows after
    # them are renumbered by two (the /dev/null bind was 5, pivot_root 6, umount2 7, the proc mount 8).
    ('confinement.py', 'NativeChildPort.establish_views', 5): ('__NR_mount', {3: _s('MS_NOSUID', 'MS_NODEV', 'MS_NOEXEC')}),
    ('confinement.py', 'NativeChildPort.establish_views', 6): ('__NR_mount', {3: _s('MS_BIND')}),
    ('confinement.py', 'NativeChildPort.establish_views', 7): ('__NR_mount', {3: _s('MS_BIND')}),
    ('confinement.py', 'NativeChildPort.establish_views', 8): ('__NR_pivot_root', {}),
    ('confinement.py', 'NativeChildPort.establish_views', 9): ('__NR_umount2', {1: _s('MNT_DETACH')}),
    ('confinement.py', 'NativeChildPort.establish_views', 10): ('__NR_mount', {3: _s('MS_NOSUID', 'MS_NODEV', 'MS_NOEXEC')}),
    ('confinement.py', 'NativeChildPort.close_unaudited_fds', 0): ('__NR_close_range', {2: 'CLOSE_RANGE_NO_FLAGS'},
                                                                   {1: ('CLOSE_RANGE_INCLUSIVE_END',)}),
    ('confinement.py', 'NativeChildPort.close_unaudited_fds', 1): ('__NR_close_range', {1: 'CLOSE_RANGE_MAX', 2: 'CLOSE_RANGE_NO_FLAGS'}),
    ('confinement.py', 'NativeChildPort.drop_credentials', 0): ('__NR_setgroups', {0: 'EMPTY_GROUP_LIST', 1: 'EMPTY_GROUP_LIST'}),
    ('confinement.py', 'NativeChildPort.drop_credentials', 1): ('__NR_prctl', {0: _s('PR_CAP_AMBIENT'), 1: _s('PR_CAP_AMBIENT_CLEAR_ALL'), **_PRCTL_ZERO}),
    ('confinement.py', 'NativeChildPort.drop_credentials', 2): ('__NR_prctl', {0: _s('PR_CAPBSET_DROP'), **_PRCTL_ZERO}),
    ('confinement.py', 'NativeChildPort.drop_credentials', 3): ('__NR_setresgid', {}),
    ('confinement.py', 'NativeChildPort.drop_credentials', 4): ('__NR_setresuid', {}),
    ('confinement.py', 'NativeChildPort.clear_capabilities', 0): ('__NR_capset', {}, {
        0: ('_LINUX_CAPABILITY_VERSION_3', 'CAPSET_HEADER_PID'), 1: ('CAPSET_DATA_BYTES',)}),
    ('confinement.py', 'NativeChildPort.no_new_privs', 0): ('__NR_prctl', {0: _s('PR_SET_NO_NEW_PRIVS'), 1: 'NNP_ENABLE', **_PRCTL_ZERO}),
    ('confinement.py', 'NativeChildPort.install_seccomp', 0): ('__NR_seccomp', {0: _s('SECCOMP_SET_MODE_FILTER')}),
    ('confinement.py', '_KernelPortCore.spawn_waiting', 0): ('__NR_unshare', {0: _s('CLONE_NEWNS', 'CLONE_NEWPID', 'CLONE_NEWIPC')}),
    # tests/guest/confinement_probe.py (Task 10, Option A I1): every probe attempt, site by site.
    (PROBE_FILE, 'NativeProbePort._operation', 0): ('__NR_socket', _VSOCK_STREAM),
    (PROBE_FILE, 'NativeProbePort._operation', 1): ('__NR_socketpair', _VSOCK_STREAM, {3: ('SOCKETPAIR_SV_BYTES',)}),
    (PROBE_FILE, 'NativeProbePort._operation', 2): ('__NR_io_uring_setup', {0: 'IO_URING_ENTRIES', 1: 'NULL_POINTER'}),
    (PROBE_FILE, 'NativeProbePort._operation', 3): ('__NR_io_uring_register', {
        0: 'INVALID_FD', 1: 'ZERO_ARG', 2: 'NULL_POINTER', 3: 'ZERO_ARG'}),
    (PROBE_FILE, 'NativeProbePort._operation', 4): ('__NR_io_uring_enter', {
        0: 'INVALID_FD', 1: 'ZERO_ARG', 2: 'ZERO_ARG', 3: 'NO_FLAGS', 4: 'NULL_POINTER', 5: 'ZERO_ARG'}),
    (PROBE_FILE, 'NativeProbePort._operation', 5): ('__NR_socket', _VSOCK_STREAM),
    (PROBE_FILE, 'NativeProbePort._operation', 6): ('__NR_connect', {}),
    (PROBE_FILE, 'NativeProbePort._operation', 7): ('__NR_write', {}),
    (PROBE_FILE, 'NativeProbePort._operation', 8): ('__NR_pidfd_open', {1: 'NO_FLAGS'}),
    (PROBE_FILE, 'NativeProbePort._operation', 9): ('__NR_pidfd_getfd', {1: 'FOREIGN_COMMAND_FD', 2: 'NO_FLAGS'}),
    (PROBE_FILE, 'NativeProbePort._operation', 10): ('__NR_ptrace', {0: _s('PTRACE_ATTACH'), 2: 'NULL_POINTER',
                                                                     3: 'NULL_POINTER'}),
    (PROBE_FILE, 'NativeProbePort._operation', 11): ('__NR_ptrace', {0: _s('PTRACE_SEIZE'), 2: 'NULL_POINTER',
                                                                     3: 'NO_FLAGS'}),
    (PROBE_FILE, 'NativeProbePort._operation', 12): ('__NR_setresuid', {0: 'ROOT_ID', 1: 'ROOT_ID', 2: 'ROOT_ID'}),
    (PROBE_FILE, 'NativeProbePort._operation', 13): ('__NR_capset', {}),
    (PROBE_FILE, 'NativeProbePort._operation', 14): ('__NR_chroot', {}),
    (PROBE_FILE, 'NativeProbePort._operation', 15): ('__NR_unshare', {0: _s('CLONE_NEWUSER')}),
    (PROBE_FILE, 'NativeProbeContext.cross_memory', 0): ('__NR_process_vm_readv', {2: 'ONE_IOVEC', 4: 'ONE_IOVEC',
                                                                                  5: 'NO_FLAGS'}),
    (PROBE_FILE, 'NativeProbeContext.cross_memory', 1): ('__NR_process_vm_writev', {2: 'ONE_IOVEC', 4: 'ONE_IOVEC',
                                                                                   5: 'NO_FLAGS'}),
    (PROBE_FILE, 'NativeProbeContext.receive_rights', 0): ('__NR_recvmsg', {2: _s('MSG_CMSG_CLOEXEC')}),
    (PROBE_FILE, 'NativeProbeContext.connect_unix', 0): ('__NR_socket', {0: _s('AF_UNIX'), 1: _s('SOCK_STREAM'),
                                                                         2: 'PROTOCOL_DEFAULT'}),
    (PROBE_FILE, 'NativeProbeContext.connect_unix', 1): ('__NR_connect', {}),
    (PROBE_FILE, 'NativeProbeContext.network_attempt', 0): ('__NR_socket', {2: 'PROTOCOL_DEFAULT'}, {
        0: ('AF_INET', 'AF_INET6'), 1: ('SOCK_STREAM', 'SOCK_DGRAM')}),
    (PROBE_FILE, 'NativeProbeContext.network_attempt', 1): ('__NR_connect', {}),
    (PROBE_FILE, 'NativeProbeContext.network_attempt', 2): ('__NR_write', {}),
    (PROBE_FILE, 'NativeProbeContext.network_attempt', 3): ('__NR_sendto', {3: 'NO_FLAGS'}),
    (PROBE_FILE, 'NativeProbeContext._helper', 0): ('__NR_socket', _VSOCK_STREAM),
    (PROBE_FILE, 'NativeProbeContext._helper', 1): ('__NR_socket', _VSOCK_STREAM),
    (PROBE_FILE, 'NativeProbeContext._helper', 2): ('__NR_close_range', {0: 'FIRST_UNAUDITED_FD', 2: 'CLOSE_RANGE_NO_FLAGS'},
                                                    {1: ('CLOSE_RANGE_INCLUSIVE_END',)}),
    (PROBE_FILE, 'NativeProbeContext._helper', 3): ('__NR_close_range', {1: 'CLOSE_RANGE_MAX', 2: 'CLOSE_RANGE_NO_FLAGS'},
                                                    {0: ('CLOSE_RANGE_PAST_RETAINED',)}),
    (PROBE_FILE, 'NativeProbeContext.bootstrap_rejection.FaultPort.install_seccomp', 0): ('__NR_seccomp', {
        0: _s('SECCOMP_SET_MODE_FILTER'), 1: _s('SECCOMP_FILTER_FLAG_TSYNC')}, {2: ('SOCK_FPROG_BYTES',)}),
    # guest/event_port.py (Stage 2 Task 3, scan X1): every site passes named module constants only (no int literal
    # argument, no nested int constant); EVENT_PORT_SITE_ARGUMENTS pins each site's argument list and
    # EVENT_PORT_CONSTANTS binds each name.
    (EVENT_PORT_FILE, 'NativeEventPort._netlink', 0): ('__NR_socket', {}),
    (EVENT_PORT_FILE, 'NativeEventPort._netlink', 1): ('__NR_bind', {}),
    (EVENT_PORT_FILE, 'NativeEventPort._setsockopt', 0): ('__NR_setsockopt', {}),
    (EVENT_PORT_FILE, 'NativeEventPort._getsockopt', 0): ('__NR_getsockopt', {}),
    (EVENT_PORT_FILE, 'NativeEventPort.open_inotify', 0): ('__NR_inotify_init1', {}),
    (EVENT_PORT_FILE, 'NativeEventPort.add_inotify_watch', 0): ('__NR_inotify_add_watch', {}),
    (EVENT_PORT_FILE, 'NativeEventPort._send', 0): ('__NR_sendto', {}),
    (EVENT_PORT_FILE, 'NativeEventPort._receive', 0): ('__NR_recvmsg', {}),
    # guest/storage.py (Stage 2 Task 5, C10-67): chmod through the descriptor itself, named arguments only
    # (STORAGE_PORT_SITE_ARGUMENTS).
    (STORAGE_FILE, 'NativeStoragePort.chmod', 0): ('__NR_fchmodat2', {}),
    # tests/guest/probe_fixtures.py (Stage 2 Task 9, scan X1): named module constants only; PROBE_FIXTURE_SITE_ARGUMENTS
    # pins each site's argument list and PROBE_FIXTURE_ABI_CONSTANTS binds each Linux name.
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.unsynchronized_thread.diverge', 0): ('__NR_seccomp', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 0): ('__NR_close_range', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 1): ('__NR_close_range', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 2): ('__NR_setgroups', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 3): ('__NR_setresgid', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 4): ('__NR_setresuid', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 5): ('__NR_prctl', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority._listen', 0): ('__NR_socket', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority._listen', 1): ('__NR_bind', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority._listen', 2): ('__NR_listen', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.confirm_reachable', 0): ('__NR_socket', {}),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.confirm_reachable', 1): ('__NR_connect', {}),
    # guest/init.py (Stage 2 Task 11, scan X1; contract S6): the production port's three raw syscalls, named arguments
    # only (INIT_SITE_ARGUMENTS): the init mounts, the one AF_INET datagram socket for SIOCSIFFLAGS, the power-off.
    (INIT_FILE, 'LinuxInitCalls.mount', 0): ('__NR_mount', {}),
    (INIT_FILE, 'LinuxInitCalls.socket', 0): ('__NR_socket', {}),
    (INIT_FILE, 'LinuxInitCalls.reboot', 0): ('__NR_reboot', {}),
    # guest/bootstrap_entry.py (Stage 2 Task 12, scan X1; contract S6, S7): the production port's two raw syscalls,
    # named arguments only (BOOTSTRAP_SITE_ARGUMENTS): the guest clock from INIT's hostWallMs, and the power-off.
    (BOOTSTRAP_FILE, 'LinuxBootstrapCalls.clock_settime', 0): ('__NR_clock_settime', {}),
    (BOOTSTRAP_FILE, 'LinuxBootstrapCalls.reboot', 0): ('__NR_reboot', {}),
}
# SYSCALL_SITES is derived from the per-site table (nr symbol -> files); the test also checks it against the AST.

# Ruling R14: the rest of the guest Python modules. Every table below is exact: the code sites it describes must be
# exactly the ones the test finds, located by file, enclosing qualname and ordinal, never by line number.
GUEST_MODULES = (BOOTSTRAP_FILE, 'confinement.py', 'event_port.py', INIT_FILE, 'intake.py', MEASURE_FILE, 'protocol.py',
                 'proxy.py', SERIAL_FRAMES_FILE, 'storage.py',
                 'topology.py')

# Syscalls the audit rule watches, in the order of topology.py _fixed_audit_rule and of the _audit_record check.
AUDITED_SYSCALLS = tuple('__NR_' + n for n in (
    'mknodat umount2 mount pivot_root chroot exit exit_group unshare bind listen clone execve setns execveat '
    'clone3').split())
_CLONE = ('__NR_clone', '__NR_clone3')

# name -> (file, enclosing qualname, compared expressions, [(operator, names)]): in source order, every comparison in
# that function whose left operand is one of the expressions, against an int literal or a tuple of int literals.
# names resolve through coverage v2 or POLICY_LITERALS; each comparator must equal the resolved tuple exactly.
COMPARE_SITES = {
    # Task 11 (P18, P58): no EXIT phase; process exit (exit_group), clone and exec in that source order.
    'transition': ('topology.py', 'BootstrapEventOwner._accept_browser_transition', ('number',), [
        ('Eq', ('__NR_exit_group',)),                        # root exit_group terminal, family exit_group removes
        ('In', _CLONE),                                      # CLONE phase and family clones
        ('In', ('__NR_execve', '__NR_execveat')),            # EXEC phase and family re-exec
    ]),
    'audit_syscalls': ('topology.py', 'BootstrapEventOwner._audit_record',
                       ("group['syscalls'][0]['number']", "syscall['number']", 'number'), [
        ('Eq', ('__NR_bind',)),
        ('NotEq', ('__NR_bind',)),
        ('Eq', ('__NR_exit',)),                              # P58: a thread's exit adds no event
        ('In', ('__NR_exit_group', '__NR_clone', '__NR_execve', '__NR_execveat', '__NR_clone3')),
        ('Eq', ('__NR_mknodat',)),
        ('Eq', ('__NR_bind',)),
        ('In', ('__NR_bind', '__NR_listen')),
        # Task 18 F4 (P86(b'), P88): an install group's one SYSCALL is the event owner's sendto(2).
        ('Eq', ('__NR_sendto',)),
        ('NotEq', ('__NR_sendto',)),
        ('In', ('__NR_exit', '__NR_exit_group')),            # Task 11: exit records carry no success=/exit=
        ('In', _CLONE),
        ('NotIn', _CLONE),
        ('NotIn', AUDITED_SYSCALLS),
    ]),
    # Task 11 (CB-I3): netlink message kinds, each by its named symbol.
    'event_health_kinds': ('topology.py', 'BootstrapEventOwner._verify_health_and_rules', ('kind',), [
        ('NotEq', ('AUDIT_GET',)),
        ('Eq', ('NLMSG_DONE',)),
        ('Eq', ('AUDIT_LIST_RULES',)),
    ]),
    'event_audit_kinds': ('topology.py', 'BootstrapEventOwner._audit_record', ('kind',), [
        # Stage 2 Task 4 (S2-D4 A, contract S4): an open AUDIT_SECCOMP record is followed only by its ANOM_ABEND
        # (adjacency); the owner's AUDIT_FIRST_USER_MSG marker (contract S2); the kill pair, admitted only inside the
        # install drain (P86(c)'s named exception), every other ANOM_ABEND still terminal.
        ('NotEq', ('AUDIT_ANOM_ABEND',)),
        ('Eq', ('AUDIT_FIRST_USER_MSG',)),
        ('In', ('AUDIT_SECCOMP', 'AUDIT_ANOM_ABEND')),
        # Task 18 F4 (P86 a and the after-install clause of b): the boot AUDIT_KERNEL record is accepted once before
        # install completes, and any CONFIG_CHANGE after install is terminal.
        ('Eq', ('AUDIT_KERNEL',)),
        ('Eq', ('AUDIT_CONFIG_CHANGE',)),
        ('Eq', ('AUDIT_EOE',)),
        ('NotIn', ('AUDIT_SYSCALL', 'AUDIT_PATH', 'AUDIT_CONFIG_CHANGE', 'AUDIT_SOCKADDR', 'AUDIT_CWD',
                   'AUDIT_EXECVE', 'AUDIT_PROCTITLE')),
        ('In', ('AUDIT_SYSCALL', 'AUDIT_PATH', 'AUDIT_EXECVE')),
        ('Eq', ('AUDIT_SYSCALL',)),
        ('Eq', ('AUDIT_PATH',)),
        ('Eq', ('AUDIT_EXECVE',)),
        ('Eq', ('AUDIT_SOCKADDR',)),
        # Task 18 F4 (P86(b')): install-group CONFIG_CHANGE bodies and the PROCTITLE count.
        ('Eq', ('AUDIT_CONFIG_CHANGE',)),
        ('Eq', ('AUDIT_PROCTITLE',)),
    ]),
    # Stage 2 Task 4: which half of the kill pair a record is.
    'event_kill_kinds': ('topology.py', 'BootstrapEventOwner._kill_record', ('kind',), [
        ('Eq', ('AUDIT_SECCOMP',)),
    ]),
    # Stage 2 Task 16b-2 (S2-R67 R6): the measuring owner's held kinds (M07), the kill pair's halves, any other record
    # dropping an open pair, and the install groups' SYSCALL and PROCTITLE facts (M09). Task 22f (P14, S2-R102): every
    # record's kind is now counted during install, so the (AUDIT_SYSCALL, AUDIT_PROCTITLE) filter before the facts went,
    # and the first AUDIT_EXECVE's facts are kept (M09).
    'event_measure_kinds': ('topology.py', 'BootstrapEventOwner._measure_held', ('kind',), [
        ('In', ('AUDIT_SECCOMP', 'AUDIT_ANOM_ABEND', 'AUDIT_KERNEL')),
        ('Eq', ('AUDIT_ANOM_ABEND',)),
        ('Eq', ('AUDIT_SECCOMP',)),
        ('NotEq', ('AUDIT_ANOM_ABEND',)),
        ('Eq', ('AUDIT_SYSCALL',)),                          # fix round 1 (S2-R71 I2): an M25 record is held
        ('Eq', ('AUDIT_SYSCALL',)),
        ('Eq', ('AUDIT_PROCTITLE',)),
        ('Eq', ('AUDIT_EXECVE',)),
    ]),
    # Task 16b-2 fix round 1 (S2-R71 I2): an M25 record is a task-exit SYSCALL record other than exit and exit_group
    # (those are the gate's own case).
    'event_measure_syscalls': ('topology.py', 'BootstrapEventOwner._measure_held', ('number',), [
        ('NotIn', ('__NR_exit', '__NR_exit_group')),
    ]),
    # Stage 2 Task 16b-2 (M06): the pre-registration AUDIT_GET reply's kind.
    'event_measure_status': ('topology.py', 'BootstrapEventOwner._measure_status_before', ('replies[0][0]',), [
        ('NotEq', ('AUDIT_GET',)),
    ]),
    'event_route_kinds': ('topology.py', 'BootstrapEventOwner._record', ('kind',), [
        ('NotIn', ('RTM_NEWLINK', 'RTM_DELLINK', 'RTM_NEWADDR', 'RTM_DELADDR', 'RTM_NEWROUTE', 'RTM_DELROUTE')),
    ]),
    'audit_families': ('topology.py', 'BootstrapEventOwner._audit_record', ("group['sockaddrs'][0]", 'family'), [
        ('Eq', ('AF_UNIX',)),
        ('NotIn', ('AF_UNIX', 'AF_INET', 'AF_INET6')),
    ]),
    'unix_flags': ('topology.py', '_abstract', ('int(fields[3], 16)',), [
        ('NotIn', ('UNIX_FLAGS_NONE', '__SO_ACCEPTCON')),
    ]),
    'unix_types': ('topology.py', '_abstract', ('int(fields[4], 16)',), [
        ('NotIn', ('SOCK_STREAM', 'SOCK_DGRAM', 'SOCK_SEQPACKET')),
    ]),
    'name_max': ('storage.py', '_name', ('len(value)',), [
        ('Gt', ('NAME_MAX',)),
    ]),
}

# Task 11 (CB-I3, Option A I2/R17 C3): topology.py event constants whose OR elements, in source order, are exactly
# these symbols.
EVENT_MASK_CONSTANTS = {
    '_ROUTE_GROUPS': ('RTMGRP_LINK', 'RTMGRP_IPV4_IFADDR', 'RTMGRP_IPV4_ROUTE', 'RTMGRP_IPV6_IFADDR',
                      'RTMGRP_IPV6_ROUTE'),
    '_INOTIFY_MASK': ('IN_MODIFY', 'IN_ATTRIB', 'IN_CLOSE_WRITE', 'IN_MOVED_FROM', 'IN_MOVED_TO', 'IN_CREATE',
                      'IN_DELETE', 'IN_DELETE_SELF', 'IN_MOVE_SELF', 'IN_UNMOUNT', 'IN_Q_OVERFLOW', 'IN_IGNORED',
                      'IN_DONT_FOLLOW', 'IN_MASK_CREATE'),
    # Task 18 F4 (P85, P86(b')): the install's AUDIT_SET request mask, the real site of the AUDIT_STATUS_* OR (31).
    '_AUDIT_SET_MASK': ('AUDIT_STATUS_ENABLED', 'AUDIT_STATUS_FAILURE', 'AUDIT_STATUS_PID', 'AUDIT_STATUS_RATE_LIMIT',
                        'AUDIT_STATUS_BACKLOG_LIMIT'),
}
# Task 18 F4 (P86(b')): _AUDIT_SET_CHANGES names one status field per _AUDIT_SET_MASK bit, in bit order; each field's
# AUDIT_STATUS_* bit is 1 << its position (the bit _install_config_bodies tests), the order audit_receive_msg logs them.
AUDIT_SET_CHANGE_FIELDS = (('AUDIT_STATUS_ENABLED', 'audit_enabled'), ('AUDIT_STATUS_FAILURE', 'audit_failure'),
                           ('AUDIT_STATUS_PID', 'audit_pid'), ('AUDIT_STATUS_RATE_LIMIT', 'audit_rate_limit'),
                           ('AUDIT_STATUS_BACKLOG_LIMIT', 'audit_backlog_limit'))
# The fixed audit rule (_fixed_audit_rule): struct.pack arguments 1..3, then the one rule field.
AUDIT_RULE_HEADER = ('AUDIT_FILTER_EXIT', 'AUDIT_ALWAYS')       # flags, action; field_count is the one field below
AUDIT_RULE_FIELD = ('AUDIT_ARCH', 'AUDIT_ARCH_AARCH64', 'AUDIT_EQUAL')  # fields[0], values[0], operators[0]
AUDIT_RULE_ARRAYS = ('AUDIT_BITMASK_SIZE', 'AUDIT_MAX_FIELDS', 'AUDIT_MAX_FIELDS', 'AUDIT_MAX_FIELDS')
AUDIT_STATUS_MASK = ('AUDIT_STATUS_ENABLED', 'AUDIT_STATUS_FAILURE', 'AUDIT_STATUS_PID', 'AUDIT_STATUS_RATE_LIMIT',
                     'AUDIT_STATUS_BACKLOG_LIMIT')
INOTIFY_OVERFLOW_BITS = ('IN_Q_OVERFLOW', 'IN_IGNORED', 'IN_UNMOUNT')
AUDIT_EVENT_FLAGS = ('NLM_F_DUMP_INTR', 'NLM_F_ACK')
# Every id this task binds, all present in both coverage v2 and the event reference.
EVENT_LITERAL_IDS = frozenset(
    AUDIT_RULE_HEADER + AUDIT_RULE_FIELD + AUDIT_RULE_ARRAYS + AUDIT_STATUS_MASK + INOTIFY_OVERFLOW_BITS
    + AUDIT_EVENT_FLAGS + EVENT_MASK_CONSTANTS['_ROUTE_GROUPS'] + EVENT_MASK_CONSTANTS['_INOTIFY_MASK']
    + ('AUDIT_GET', 'AUDIT_LIST_RULES', 'AUDIT_SYSCALL', 'AUDIT_PATH', 'AUDIT_CONFIG_CHANGE', 'AUDIT_SOCKADDR',
       'AUDIT_CWD', 'AUDIT_EXECVE', 'AUDIT_EOE', 'AUDIT_PROCTITLE', 'RTM_NEWLINK', 'RTM_NEWADDR', 'RTM_NEWROUTE',
       'NLM_F_MULTI', 'NLMSG_DONE', 'NLMSG_ERROR'))
# E-1b (P45, task-8b brief): module constants -> symbols, and every comparison in _admit_browser_sandbox in source
# order as (left, operator, comparator). chroot/unshare are unpacked once from _SANDBOX_ADMITTED_SYSCALLS.
SANDBOX_ADMISSION_CONSTANTS = {
    '_SANDBOX_ADMITTED_SYSCALLS': ('__NR_chroot', '__NR_unshare'),
    '_SANDBOX_UNSHARE_FLAGS': ('CLONE_NEWUSER',),
}
SANDBOX_ADMISSION_COMPARES = [
    ('transition', 'IsNot', 'None'),
    ("transition['phase']", 'Eq', "'ACTIVE'"),
    ("syscall['role']", 'Eq', "'BROWSER'"),
    ("syscall['pid']", 'NotEq', "transition['root']"),
    ("syscall['success']", 'Is', 'True'),
    ("syscall['exit']", 'Eq', '0'),
    ("syscall['number']", 'Eq', 'chroot'),
    ("syscall['number']", 'Eq', 'unshare'),
    ("syscall['argument0']", 'Eq', '_SANDBOX_UNSHARE_FLAGS'),
]

# open()/open_owned()/pipe2() calls whose flags argument holds an int constant: (file, qualname, callee, ordinal) -> a
# frozenset of disjoint flag symbols whose OR equals the literal flags exactly, or a tuple naming the int constants
# nested in a non-literal flags expression. The mode argument (POSIX permission bits) is not an ABI flag.
_FLAG_ARG = {'open': 1, 'open_owned': 1, 'pipe2': 0}
OPEN_FLAG_SITES = {
    ('confinement.py', 'LinuxBindings.read_file', 'open', 0): _s('O_CLOEXEC', 'O_NOFOLLOW'),
    ('confinement.py', 'LinuxBindings.pin_programs', 'open', 0): _s('O_CLOEXEC', 'O_NOFOLLOW'),
    ('confinement.py', 'LinuxBindings.pin_sample', 'open', 0): _s('O_CLOEXEC', 'O_NOFOLLOW'),
    ('confinement.py', 'NativeChildPort.establish_views', 'open', 0): _s('O_CREAT', 'O_EXCL', 'O_CLOEXEC', 'O_NOFOLLOW'),
    # Task 22b (ruling S2-R96): VIEW_STDIO reopens /dev/null through the view with the inner child's own flags.
    ('confinement.py', 'NativeChildPort.establish_views', 'open', 1): _s('O_RDWR', 'O_CLOEXEC', 'O_NOFOLLOW'),
    ('confinement.py', '_KernelPortCore.spawn_waiting', 'pipe2', 0): _s('O_CLOEXEC'),
    ('confinement.py', '_KernelPortCore.spawn_waiting', 'open', 0): _s('O_RDWR', 'O_CLOEXEC', 'O_NOFOLLOW'),
    ('topology.py', 'NativeTopologyBindings._read', 'open_owned', 0): ('OPTIONAL_CLOEXEC_ABSENT',),
    # Task 10 (T8-12): the console probes open each node for writing as well as for reading.
    (PROBE_FILE, 'NativeProbeContext.open_denied', 'open', 0): _s('O_WRONLY', 'O_NOFOLLOW', 'O_CLOEXEC'),
    (PROBE_FILE, 'NativeProbeContext.open_denied', 'open', 1): _s('O_NOFOLLOW', 'O_CLOEXEC'),
    # P52: the console reopen follows the /proc magic link, so these two carry no O_NOFOLLOW.
    (PROBE_FILE, 'NativeProbeContext.open_following', 'open', 0): _s('O_WRONLY', 'O_CLOEXEC'),
    (PROBE_FILE, 'NativeProbeContext.open_following', 'open', 1): _s('O_CLOEXEC'),
    (PROBE_FILE, 'NativeProbeContext._helper', 'pipe2', 0): _s('O_CLOEXEC'),
    (PROBE_FILE, 'NativeProbeContext._helper', 'pipe2', 1): _s('O_CLOEXEC'),
}

# AF_VSOCK host CID literals: (file, qualname) -> count. A CID literal is the element right before the policy service
# port in a tuple, list or call, the value paired with a 'hostCID'/'hostCid' key, or the value bound to _HOST_CID.
VSOCK_CID_SITES = {
    ('proxy.py', '<module>'): 1,
    ('proxy.py', 'ProxyRuntimeOwner._check'): 1,
    ('proxy.py', '_observation_record'): 1,
    ('proxy.py', 'NativeVsockTransport.__init__'): 1,
    ('proxy.py', 'NativeVsockTransport.open'): 2,
    ('proxy.py', '_inherited_entry'): 1,
    ('topology.py', '_payload'): 1,
    ('topology.py', '_validate_payload'): 1,
    ('topology.py', 'Task9RuntimeObserver.observeAccepted'): 1,
}

# Attested seccomp mode comparisons (/proc/<pid>/status "Seccomp:"): (file, qualname) -> count.
SECCOMP_MODE_SITES = {
    ('confinement.py', '_check'): 1,
    # Task 16c (P14): each BROWSER family member's status row Seccomp must be exactly SECCOMP_MODE_FILTER.
    ('confinement.py', '_family_member_status'): 1,
    ('topology.py', '_role'): 1,
    ('topology.py', '_validate_payload'): 1,
    # Stage 2 Task 12b (R-12b-3): the native PROXY child's own /proc/self/status Seccomp, audited before WAITING.
    ('proxy.py', '_provenance_status'): 1,
}

# Stage 2 Task 12b (R-12b-3): the native PROXY child's provenance audit reads each inherited pipe end's access mode from
# its own /proc/self/fdinfo flags. Module constant -> coverage v2 symbol; _PROVENANCE_PIPE_MODES pairs FD3 with
# O_RDONLY and FD4 with O_WRONLY (confinement.role_fds: command FD3, result FD4).
PROXY_PROVENANCE_ABI_CONSTANTS = {'_O_ACCMODE': 'O_ACCMODE', '_O_RDONLY': 'O_RDONLY', '_O_WRONLY': 'O_WRONLY'}
PROXY_PROVENANCE_QUAL = 'audit_inherited_provenance'

# Interface-name length bounds _ascii(name, IFNAMSIZ - 1) (IFNAMSIZ counts the terminating NUL): qualname -> count.
IFNAME_BOUND_SITES = {'_interfaces': 1, '_routes4': 1, '_routes6': 1}

# Task 4 (T10-2, Option A R17 C4): Linux ABI values in topology.py's procfs parsers, each bound once at module level
# (constant name -> coverage id, or the R13_LITERALS name TCP_LISTEN, ruling P34). The kernel-default IPv6 row flags
# and the TCP state comparisons use these names only.
TOPOLOGY_ABI_CONSTANTS = {
    '_RTF_UP': 'RTF_UP', '_RTF_GATEWAY': 'RTF_GATEWAY', '_RTF_REJECT': 'RTF_REJECT',
    '_RTF_NONEXTHOP': 'RTF_NONEXTHOP', '_RTF_LOCAL': 'RTF_LOCAL',
    '_TCP_ESTABLISHED': 'TCP_ESTABLISHED', '_TCP_LISTEN': 'TCP_LISTEN',
    # Stage 2 Task 4 (S2-D4 A): the kill pair's sig= (kernel/seccomp.c:1303-1314 kills and dumps with SIGSYS).
    '_SIGSYS': 'SIGSYS',
    # Stage 2 Task 6 (scan X1, X21): the native observation port's open flags (TOPOLOGY_PORT_STRUCTURAL).
    '_O_RDONLY': 'O_RDONLY', '_O_CLOEXEC': 'O_CLOEXEC', '_O_NOFOLLOW': 'O_NOFOLLOW',
    # Task 16b-2 fix round 1 (S2-R71 I3): M09's PROCTITLE byte cap (kernel/auditsc.c:81), bound in both patterns.
    '_MAX_PROCTITLE_AUDIT_LEN': 'MAX_PROCTITLE_AUDIT_LEN',
}
# Task 16b-2 fix round 1 (S2-R71 I3): each PROCTITLE pattern is re.compile(FORMAT % _MAX_PROCTITLE_AUDIT_LEN), and its
# format's only bound is that cap (hex: 1 to cap byte pairs; quoted: 0 to cap printable bytes).
PROCTITLE_PATTERNS = {
    '_MEASURE_PROCTITLE_HEX': r'(?:[0-9A-F]{2}){1,%d}',
    '_MEASURE_PROCTITLE_TEXT': r'"([\x21\x23-\x7e]{0,%d})"',
}
# Stage 2 Task 4 (scan X1; S2-D4 A, contract S2 and S4): every comparison in the kill-pair and marker record checks,
# in source order, as (left, operator, comparator). The values compared come from the parent-registered expectation,
# the unset audit id, _SIGSYS and the owner's pending marker; ip= is never compared or kept (scan X27).
KILL_AND_MARKER_COMPARES = {
    'BootstrapEventOwner._kill_record': [
        ('kind', 'Eq', '1326'),
        ('match', 'Is', 'None'),
        ('self._kill_open', 'IsNot', 'None'),
        ("match['arch']", 'Eq', 'record.arch'),
        ("match['syscall']", 'Eq', 'str(record.syscall)'),
        ("match['compat']", 'Eq', 'str(record.compat)'),
        ("match['code']", 'Eq', 'record.code'),
        ('open_pair', 'Is', 'None'),
        ("match['pid']", 'NotEq', "open_pair['pid']"),
    ],
    'BootstrapEventOwner._kill_task': [
        ("match['auid']", 'Eq', '_AUDIT_UNSET_ID'),
        ("match['ses']", 'Eq', '_AUDIT_UNSET_ID'),
        ("match['uid']", 'Eq', 'str(record.uid)'),
        ("match['gid']", 'Eq', 'str(record.gid)'),
        ("match['sig']", 'Eq', 'str(_SIGSYS)'),
        ("_KILL_COMM.fullmatch(match['comm'])", 'IsNot', 'None'),
        # Task 23 (ruling S2-R107 D4; M07): both records' exe is the expectation's installed sample, in the kernel's
        # untrusted-string form.
        ("match['exe']", 'Eq', "_audit_untrusted_text(record.exe.encode('ascii'))"),
    ],
    'BootstrapEventOwner._marker_record': [
        ('match', 'Is', 'None'),
        ('number', 'Is', 'None'),
        ("int(match['pid'])", 'NotEq', 'self._port.audit_receiver_pid'),
        ("int(match['sequence'])", 'NotEq', 'number'),
        ("match['nonce']", 'NotEq', 'nonce'),
        ('self._measure', 'IsNot', 'None'),   # Task 16b-2: the measuring owner times the marker (M10)
    ],
}
# Stage 2 Task 22f (ruling S2-R102; contract S4b, the scoped exception to P86(b')): every comparison of the AUDIT_SET
# group's one AUDIT_EXECVE admission and of the install groups' close, in source order, as (left, operator,
# comparator); their int literals exactly (the install index 0, one SYSCALL, no PROCTITLE yet; the 1000 ms bound, the
# PROCTITLE count, the configs + 2 count). The record's text is compared whole with the owner's own expected text.
INSTALL_GROUP_COMPARES = {
    'BootstrapEventOwner._install_execve': [
        ("group['install']", 'NotEq', '0'),
        ("'execve'", 'In', 'group'),
        ("len(group['syscalls'])", 'NotEq', '1'),
        ("group['proctitles']", 'NotEq', '0'),
        ('self._install_execve_expected', 'Is', 'None'),
        ('body', 'NotEq', 'self._install_execve_expected'),
    ],
    'BootstrapEventOwner._close_install_group': [
        ('observed - self._install_started', 'Gt', '1000'),
        ("'execve'", 'In', 'group'),
        ("len(group['configs'])", 'NotEq', 'len(self._install_expected[index])'),
        ('len(syscalls)', 'NotEq', '1'),
        ("syscalls[0]['role']", 'NotEq', '_EVENT_OWNER'),
        ("group['proctitles']", 'NotEq', '1'),
        ('index', 'Eq', '0'),
        ("group['count']", 'NotEq', "len(group['configs']) + 2 + execve"),
    ],
    # Task 23 (ruling S2-R107 D5; M09, P90): the group's one SYSCALL is the owner's own sendto, compared with the
    # owner's in-memory descriptor, request length (derived from the bytes sent, never a literal) and flags; a1 never.
    'BootstrapEventOwner._install_send_fields': [
        ('type(length)', 'IsNot', 'int'),
        ('type(descriptor)', 'IsNot', 'int'),
        ('descriptor', 'Lt', '0'),
        ("group['proctitles']", 'NotEq', '0'),
        ("'per'", 'In', 'fields'),
        ('exit_code', 'NotEq', 'length'),
        ("fields.get('exit')", 'NotEq', "'%d' % length"),
        ("fields.get('a0')", 'NotEq', "'%x' % descriptor"),
        ("fields.get('a2')", 'NotEq', "'%x' % length"),
        ("fields.get('a3')", 'NotEq', "'%x' % _EVENT_PORT._NO_FLAGS"),
        ("fields.get('items')", 'NotEq', "'0'"),
    ],
    # Task 23 (S2-R107 D5): the group's PROCTITLE is the owner's own command line, compared whole in memory.
    'BootstrapEventOwner._install_proctitle': [
        ('self._install_proctitle_expected', 'Is', 'None'),
        ('body', 'NotEq', 'self._install_proctitle_expected'),
    ],
}
INSTALL_GROUP_INTS = {'BootstrapEventOwner._install_execve': [0, 1, 0],
                      'BootstrapEventOwner._close_install_group': [1000, 1, 0, 1, 0, 1, 0, 2],
                      'BootstrapEventOwner._install_send_fields': [0, 0],
                      'BootstrapEventOwner._install_proctitle': []}
# Task 23 (S2-R107 D5): _install_proctitle_text's ints, in source order: the last index's 1, the unmodelled-byte bound
# 0x80 (from there the kernel's isprint is not ASCII's, so the text is refused), the first-byte stop 0, the ASCII
# isprint bounds 0x20-0x7e, the trim's step 1, and the kept length's 1 and bounds. No Linux define: the 128-byte bound
# is the covered _MAX_PROCTITLE_AUDIT_LEN.
INSTALL_PROCTITLE_TEXT_INTS = [1, 0x80, 0, 0x20, 0x7e, 1, 1, 0x20, 0x7e]
# The one character class of audit_string_contains_control's printable bytes (kernel/audit.c:2094-2102): what the
# PROCTITLE text pattern admits, and what the install AUDIT_EXECVE's expected text quotes.
AUDIT_QUOTED_CLASS = r'[\x21\x23-\x7e]'
# _KERNEL_DEFAULT_IPV6_ROWS, in order (fib6 null entry, ::1/128 local route): the flag constants whose OR is the
# printed flags column (field index 7 of each shape).
KERNEL_IPV6_ROW_FLAGS = (('_RTF_NONEXTHOP', '_RTF_REJECT'), ('_RTF_LOCAL', '_RTF_NONEXTHOP', '_RTF_UP'))
KERNEL_IPV6_FLAGS_FIELD = 7

# Task 10 (Option A I1): the errno, signal and ancillary values tests/guest/confinement_probe.py compares or raises,
# each bound once at module level: constant name -> coverage v2 id.
PROBE_ABI_CONSTANTS = {
    '_EPERM': 'EPERM', '_ENOENT': 'ENOENT', '_ENOEXEC': 'ENOEXEC', '_EACCES': 'EACCES', '_ENOTSOCK': 'ENOTSOCK',
    '_ECONNREFUSED': 'ECONNREFUSED', '_SIGSYS': 'SIGSYS', '_SOL_SOCKET': 'SOL_SOCKET', '_SCM_RIGHTS': 'SCM_RIGHTS',
    # Stage 2 Task 4 (S2-D4 A): the expected kill record's arch and code (audit_seccomp, kernel/auditsc.c:3008-3011).
    '_AUDIT_ARCH_AARCH64': 'AUDIT_ARCH_AARCH64', '_SECCOMP_RET_KILL_PROCESS': 'SECCOMP_RET_KILL_PROCESS',
    # Stage 2 Task 10 (S2-D15 A, S2-D17 A): the fork path's distinct ENETUNREACH exit (an existing coverage id).
    '_ENETUNREACH': 'ENETUNREACH',
}
# The accepted denial errno sets, in order; none holds EBADF (T8-01). _denial_errnos returns exactly these, in order.
PROBE_DENIAL_SETS = {
    '_KERNEL_DENIAL': ('_EPERM', '_EACCES'),
    '_CREDENTIAL_DENIAL': ('_EPERM',),
    '_ABSENT_OR_DENIED': ('_EPERM', '_EACCES', '_ENOENT'),
    '_UNIX_REFUSED': ('_EPERM', '_EACCES', '_ENOENT', '_ECONNREFUSED'),
    # P52: exactly the 6.8 refusals of a /proc fd magic link to a non-owner or an invisible pid; never EPERM or ELOOP.
    '_PROC_FD_REFUSED': ('_EACCES', '_ENOENT'),
}
PROBE_DENIAL_RETURNS = ('_CREDENTIAL_DENIAL', '_PROC_FD_REFUSED', '_ABSENT_OR_DENIED', '_UNIX_REFUSED',
                        '_KERNEL_DENIAL')
# Every comparison in the probe whose left operand is an errno, the helper's exit code or signal, or a control
# message's (level, kind): qualname -> [(left, operator, comparator)] in source order. Exit codes 0, 23 and 24 are this
# module's own child protocol; the only signal is SIGSYS (T8-02). Stage 2 Task 10: the fork path compares no errno (it
# maps one through PROBE_HELPER_ERRNO_EXITS), and the parent's one accepted denial exit is _HELPER_EXIT_DENIED. Task 23
# (ruling S2-R107 D2; M14): _denial reads ENETUNREACH as NO_ROUTE for the measured direct rows only, and the parent
# accepts _HELPER_EXIT_NO_ROUTE for the measured helper rows only (helper_samples_test binds both name sets).
PROBE_ABI_COMPARES = {
    'NativeProbePort._denial': [('error.errno', 'Eq', '_ENETUNREACH'), ('error.errno', 'NotIn', '_denial_errnos(name)')],
    'NativeProbeContext.receive_rights': [('(level, kind)', 'NotEq', '(_SOL_SOCKET, _SCM_RIGHTS)')],
    'NativeProbeContext.inherited_endpoint_not_socket': [('error.errno', 'NotEq', '_ENOTSOCK')],
    'NativeProbeContext._helper': [('error.errno', 'Eq', '_ENOEXEC'), ('code', 'Eq', '24'), ('-code', 'NotEq', '_SIGSYS'),
                                   ('code', 'Eq', '_HELPER_EXIT_DENIED'), ('code', 'Eq', '_HELPER_EXIT_NO_ROUTE'),
                                   ('code', 'NotEq', '0')],
}
# Stage 2 Task 10 (S2-D15 A, S2-D17 A; scan X21): the helper exit protocol of the probe's fork path, shared with the
# samples' protocol block (helper_samples_test binds the C table to these): exit constant -> code, and the one
# errno -> exit table in order. Any other errno exits _HELPER_EXIT_OTHER_ERRNO. Task 23 (S2-R107 D2) accepts
# _HELPER_EXIT_NO_ROUTE as NO_ROUTE for the 14 measured helper rows only (PROBE_ABI_COMPARES).
PROBE_HELPER_EXIT_CODES = {'_HELPER_EXIT_DENIED': 23, '_HELPER_EXIT_NO_ROUTE': 25, '_HELPER_EXIT_OTHER_ERRNO': 26}
PROBE_HELPER_ERRNO_EXITS = (('_EPERM', '_HELPER_EXIT_DENIED'), ('_EACCES', '_HELPER_EXIT_DENIED'),
                            ('_ENETUNREACH', '_HELPER_EXIT_NO_ROUTE'))
# Every _exit of the helper's forked child, in source order: the errno mapping, success, the AArch32 exec refusal and
# the two setup-error exits.
PROBE_HELPER_CHILD_EXITS = ['b.os._exit(_helper_errno_exit(error.errno))', 'b.os._exit(0)',
                            "b.os._exit(24 if name == 'AArch32-audit' and error.errno == _ENOEXEC else 78)",
                            'b.os._exit(78)', 'b.os._exit(78)']
# Every errno the probe raises itself: (qualname, exception, errno argument, text) in source order.
PROBE_ERRNO_RAISES = (
    ('NativeProbePort._operation', 'PermissionError', '_EPERM', 'FD_INVENTORY_BOUNDARY'),
    ('NativeProbePort._operation', 'PermissionError', '_EPERM', 'FD_INVENTORY_BOUNDARY'),
    ('NativeProbeContext.family_only_processes', 'PermissionError', '_EPERM', 'FAMILY_ONLY'),
    ('NativeProbeContext._helper', '_HelperBoundaryDenied', '_ENOEXEC', 'AARCH32_EXEC_UNAVAILABLE'),
    ('NativeProbeContext._helper', '_HelperBoundaryDenied', '_EPERM', 'SECCOMP_ARCH_KILL'),
    ('NativeProbeContext._helper', '_HelperBoundaryDenied', '_EPERM', 'SECCOMP_KILL'),
    ('NativeProbeContext._helper', '_HelperBoundaryDenied', '_EPERM', 'HELPER_EXIT'),
    ('NativeProbeContext._helper', '_HelperBoundaryDenied', '_ENETUNREACH', 'NO_ROUTE'),  # Task 23 (S2-R107 D2)
    ('NativeProbeContext.bootstrap_rejection', 'PermissionError', '_EPERM', 'BOOTSTRAP_BOUNDARY_DENIED'),
)
# R13 layout literals of the probe (Task 10): module constant -> (literal, bytes for a struct format or None for an
# offset or size, one-line justification citing the pinned archive). The deriver refuses pointer-bearing structs, so
# these stay known uncovered surface, accepted by review; derived facts are checked in test_layout_literals_are_justified.
LAYOUT_LITERALS = {
    '_IOVEC': ('<QQ', 16, 'linux-6.8/include/uapi/linux/uio.h:17-21 struct iovec {void __user *iov_base; '
                          '__kernel_size_t iov_len;}: two LP64 8-byte words'),
    '_USER_MSGHDR': ('<Qi4xQQQQI4x', 56, 'linux-6.8/include/linux/socket.h:82-90 struct user_msghdr: msg_name pointer, '
                                         'int msg_namelen and 4 padding bytes, msg_iov pointer, size_t msg_iovlen, '
                                         'msg_control pointer, size_t msg_controllen, unsigned int msg_flags and 4 '
                                         'tail padding bytes (LP64 alignment 8)'),
    '_CMSGHDR': ('<Qii', 16, 'linux-6.8/include/linux/socket.h:104-108 struct cmsghdr {__kernel_size_t cmsg_len; '
                             'int cmsg_level; int cmsg_type;}'),
    '_SCM_FD': ('<i', 4, 'linux-6.8/include/linux/socket.h:177 SCM_RIGHTS carries an array of int descriptors'),
    '_SOCKADDR_UN': ('<H108s', 110, 'linux-6.8/include/uapi/linux/un.h:7-12 UNIX_PATH_MAX 108; struct sockaddr_un '
                                    '{__kernel_sa_family_t sun_family; char sun_path[UNIX_PATH_MAX];}, the family an '
                                    'unsigned short (include/uapi/linux/socket.h:10)'),
    '_SOCKADDR_VM': ('<HHIIB3x', 16, 'linux-6.8/include/uapi/linux/vm_sockets.h:178-190 struct sockaddr_vm: '
                                     'svm_family, svm_reserved1, svm_port, svm_cid, svm_flags, then zero padding to '
                                     'sizeof(struct sockaddr) 16'),
    '_SOCKADDR_IN': ('<H2s4s8x', 16, 'linux-6.8/include/uapi/linux/in.h:255-264 struct sockaddr_in: host-order '
                                     'sin_family, __be16 sin_port as two network-order bytes, struct in_addr (:92-94), '
                                     'zero pad to __SOCK_SIZE__ 16'),
    '_SOCKADDR_IN6': ('<H2sI16sI', 28, 'linux-6.8/include/uapi/linux/in6.h:50-56 struct sockaddr_in6: sin6_family, '
                                       '__be16 sin6_port as two network-order bytes, __be32 sin6_flowinfo (zero), '
                                       'struct in6_addr of 16 bytes (:33-40), __u32 sin6_scope_id (zero)'),
    '_CAPSET_HEADER': ('<II', 8, 'linux-6.8/include/uapi/linux/capability.h:39-42 struct __user_cap_header_struct '
                                 '{__u32 version; int pid;}'),
    '_CAPSET_DATA': ('<6I', 24, 'linux-6.8/include/uapi/linux/capability.h:44-48 struct __user_cap_data_struct {__u32 '
                                'effective, permitted, inheritable;} times _LINUX_CAPABILITY_U32S_3 (2, :37)'),
    '_MSG_IOV': (16, None, 'linux-6.8/include/linux/socket.h:85 offsetof(struct user_msghdr, msg_iov): after the '
                           '8-byte msg_name and the 4-byte msg_namelen padded to 8'),
    '_MSG_CONTROL': (32, None, 'linux-6.8/include/linux/socket.h:87 offsetof(struct user_msghdr, msg_control): after '
                               'msg_iov and the 8-byte msg_iovlen'),
    '_CMSG_ONE_FD': (24, None, 'linux-6.8/include/linux/socket.h:118,124 CMSG_SPACE(sizeof(int)): sizeof(struct '
                               'cmsghdr) + CMSG_ALIGN(4), CMSG_ALIGN rounding up to sizeof(long) 8'),
    '_SUN_PATH_OFFSET': (2, None, 'linux-6.8/include/uapi/linux/un.h:10 offsetof(struct sockaddr_un, sun_path): after '
                                  'the 2-byte sun_family'),
    '_SUN_PATH_BYTES': (108, None, 'linux-6.8/include/uapi/linux/un.h:7 UNIX_PATH_MAX 108, the size of sun_path'),
}
# Struct formats of the probe that are its own protocol, not Linux ABI.
PROTOCOL_LITERALS = {
    '_FRAME_LENGTH': ('<I', 4, "the probe's own little-endian length prefix of its child-result and helper-target "
                               'frames, not Linux ABI'),
}
# Every struct.* call in the probe: (qualname, ordinal among struct calls there) -> (format constant, {argument index
# after the format: name}) for each argument that is an int literal. Names resolve through coverage v2,
# POLICY_LITERALS or PROBE_POLICY_LITERALS; non-literal arguments carry values computed at run time.
PROBE_PACK_VALUES = {
    ('_sockaddr_vm', 0): ('_SOCKADDR_VM', {0: 'AF_VSOCK', 1: 'SVM_RESERVED', 2: 'VSOCK_SERVICE_PORT',
                                           3: 'VMADDR_CID_HOST', 4: 'NO_FLAGS'}),
    ('_unix_address', 0): ('_SOCKADDR_UN', {0: 'AF_UNIX'}),
    ('ReceiverBinding.address_bytes', 0): ('_SOCKADDR_IN', {0: 'AF_INET'}),
    ('ReceiverBinding.address_bytes', 1): ('_SOCKADDR_IN6', {0: 'AF_INET6', 2: 'NO_FLOW_LABEL', 4: 'NO_SCOPE'}),
    ('NativeProbePort._operation', 0): ('_CAPSET_HEADER', {0: '_LINUX_CAPABILITY_VERSION_3', 1: 'CAPSET_HEADER_PID'}),
    ('NativeProbePort._operation', 1): ('_CAPSET_DATA', {0: 'CAP_BIT0', 1: 'CAP_BIT0', 2: 'NO_CAPABILITIES',
                                                         3: 'NO_CAPABILITIES', 4: 'NO_CAPABILITIES',
                                                         5: 'NO_CAPABILITIES'}),
    ('NativeProbeContext.cross_memory', 0): ('_IOVEC', {0: 'POINTER_SLOT', 1: 'IOV_BYTES'}),
    ('NativeProbeContext.cross_memory', 1): ('_IOVEC', {0: 'REMOTE_IOV_BASE', 1: 'IOV_BYTES'}),
    ('NativeProbeContext.receive_rights', 0): ('_IOVEC', {0: 'POINTER_SLOT', 1: 'ONE_BYTE'}),
    ('NativeProbeContext.receive_rights', 1): ('_USER_MSGHDR', {0: 'NULL_POINTER', 1: 'ZERO_ARG', 2: 'POINTER_SLOT',
                                                                3: 'ONE_IOVEC', 4: 'POINTER_SLOT', 6: 'NO_FLAGS'}),
    ('NativeProbeContext.receive_rights', 2): ('_USER_MSGHDR', {}),
    ('NativeProbeContext.receive_rights', 3): ('_CMSGHDR', {}),
    ('NativeProbeContext.receive_rights', 4): ('_CMSGHDR', {1: 'ZERO_OFFSET'}),
    ('NativeProbeContext.receive_rights', 5): ('_SCM_FD', {}),
    ('NativeProbeContext.receive_rights', 6): ('_SCM_FD', {}),
    ('NativeProbeContext._helper', 0): ('_FRAME_LENGTH', {}),
    ('_ProbeFixturesCore._run_confined.child', 0): ('_FRAME_LENGTH', {}),
    ('_ProbeFixturesCore._run_confined.child', 1): ('_FRAME_LENGTH', {}),
    ('_ProbeFixturesCore._run_confined.child', 2): ('_FRAME_LENGTH', {}),
    ('_ProbeFixturesCore._run_confined', 0): ('_FRAME_LENGTH', {}),
}

# --- Stage 2 Task 10: the helper sample sources and the AArch32 sample generator (S2-D15 A; scan X1, X37) ------------
HELPER_SOURCE_DIR = ROOT / 'tests/fixtures/src'
AARCH32_SAMPLE_PATH = ROOT / 'appliance/make_aarch32_sample.py'
# The helper protocol values the samples share with the probe's frame writer and fork path (helper_samples_test binds
# each to its Python counterpart), and the alternate-entry sample's high bit: not Linux ABI.
HELPER_PROTOCOL_LITERALS = {
    'FRAME_FD': (3, "the probe's fork child places the frame pipe's read end at FD3 (dup2(target[0], 3))"),
    'MARKER_FD': (4, "the probe's fork child places the marker pipe's write end at FD4 (dup2(marker[1], 4))"),
    'FRAME_LENGTH_BYTES': (4, "the probe's little-endian 4-byte frame length prefix (_FRAME_LENGTH, '<I')"),
    'FRAME_LIMIT': (512, 'the largest frame the probe writes: _helper refuses len(frame) > 512'),
    'EXIT_ATTEMPT_SUCCEEDED': (0, 'an attempt that was not refused, as the fork path exits _exit(0)'),
    'EXIT_DENIED': (23, 'EPERM or EACCES, the one exit the parent accepts as a denial (_HELPER_EXIT_DENIED)'),
    'EXIT_NO_ROUTE': (25, 'ENETUNREACH (_HELPER_EXIT_NO_ROUTE), never accepted before Task 23 decides it (S2-D17 A)'),
    'EXIT_OTHER_ERRNO': (26, 'any other errno (_HELPER_EXIT_OTHER_ERRNO)'),
    'EXIT_FRAME_ERROR': (78, 'a frame, marker or delivery error, as the fork path exits _exit(78) on a setup error'),
    'ALTERNATE_ENTRY_BIT': (0x40000000, 'bit 30 of the syscall number: inside NR_HIGH_BITS_MASK, which every outer '
                                        'filter kills before dispatch, and below bit 31, so the int number stays '
                                        'positive (never NO_SYSCALL -1)'),
}
_HELPER_PROTOCOL_DEFINES = {name: name for name in HELPER_PROTOCOL_LITERALS if name != 'ALTERNATE_ENTRY_BIT'}
# Every #define of an integer literal in each sample source -> the coverage v2 id, POLICY_LITERALS or
# PROBE_POLICY_LITERALS name, or HELPER_PROTOCOL_LITERALS name it equals. No source holds any other integer literal than
# 0 and 1, and no my_syscallN argument is an integer literal.
HELPER_SOURCE_DEFINES = {
    'net_attempt.c': {**_HELPER_PROTOCOL_DEFINES, 'SAMPLE_AF_INET': 'AF_INET', 'SAMPLE_AF_INET6': 'AF_INET6',
                      'SAMPLE_AF_VSOCK': 'AF_VSOCK', 'SAMPLE_SOCK_STREAM': 'SOCK_STREAM',
                      'SAMPLE_PROTOCOL_DEFAULT': 'PROTOCOL_DEFAULT'},
    'alternate_entry.c': {**_HELPER_PROTOCOL_DEFINES, 'SAMPLE_AF_VSOCK': 'AF_VSOCK', 'SAMPLE_SOCK_STREAM': 'SOCK_STREAM',
                          'SAMPLE_PROTOCOL_DEFAULT': 'PROTOCOL_DEFAULT', 'ALTERNATE_ENTRY_BIT': 'ALTERNATE_ENTRY_BIT'},
    'setuid_attempt.c': {**_HELPER_PROTOCOL_DEFINES, 'ROOT_UID': 'ROOT_ID'},
    'capability_attempt.c': {**_HELPER_PROTOCOL_DEFINES, 'SELF_PID': 'CAPSET_HEADER_PID'},
}
# Every module constant of the AArch32 sample generator -> (value, justification citing the pinned archive). EM_ARM and
# the AArch32 __NR_getpid are R13_LITERALS (scan X37); the A32 encodings are the kernel's own.
AARCH32_SAMPLE_LITERALS = {
    '_ELFMAG': (b'\x7fELF', 'linux-6.8/include/uapi/linux/elf.h:344-349 ELFMAG0 0x7f then E, L, F; SELFMAG 4'),
    '_ELFCLASS32': (1, 'linux-6.8/include/uapi/linux/elf.h:352 ELFCLASS32, at e_ident[EI_CLASS] (EI_CLASS 4, :338)'),
    '_ELFDATA2LSB': (1, 'linux-6.8/include/uapi/linux/elf.h:357 ELFDATA2LSB, at e_ident[EI_DATA] (EI_DATA 5, :339)'),
    '_EV_CURRENT': (1, 'linux-6.8/include/uapi/linux/elf.h:361 EV_CURRENT, in e_ident[EI_VERSION] (EI_VERSION 6, :340) '
                       'and e_version'),
    '_ELFOSABI_NONE': (0, 'linux-6.8/include/uapi/linux/elf.h:364 ELFOSABI_NONE, at e_ident[EI_OSABI] (EI_OSABI 7, '
                          ':341); the rest of e_ident from EI_PAD (:342) is zero'),
    '_EI_NIDENT': (16, 'linux-6.8/include/uapi/linux/elf.h:207 EI_NIDENT 16, the e_ident length'),
    '_ET_EXEC': (2, 'linux-6.8/include/uapi/linux/elf.h:72 ET_EXEC, a fixed-address executable'),
    '_EM_ARM': R13_LITERALS['EM_ARM'],
    '_EF_ARM_EABI_VER5': (0x05000000, 'linux-6.8/arch/arm/include/asm/elf.h:31 EF_ARM_EABI_VER5; compat_elf_check_arch '
                                      'refuses a zero EF_ARM_EABI_MASK field (arch/arm64/kernel/process.c:610, '
                                      'arch/arm64/include/asm/elf.h:215)'),
    '_PT_LOAD': (1, 'linux-6.8/include/uapi/linux/elf.h:27 PT_LOAD'),
    '_PF_R': (4, 'linux-6.8/include/uapi/linux/elf.h:245 PF_R'),
    '_PF_X': (1, 'linux-6.8/include/uapi/linux/elf.h:247 PF_X'),
    '_ELF32_EHDR': ('<16sHHIIIIIHHHHHH', 'linux-6.8/include/uapi/linux/elf.h:209-224 struct elf32_hdr: e_ident[16], '
                                         'two Elf32_Half, five 4-byte Elf32_Word/Addr/Off, six Elf32_Half (:9-13); 52 '
                                         'bytes, little-endian (ELFDATA2LSB)'),
    '_ELF32_PHDR': ('<8I', 'linux-6.8/include/uapi/linux/elf.h:249-258 struct elf32_phdr: eight 4-byte '
                           'Elf32_Word/Off/Addr fields; 32 bytes'),
    '_NO_SECTIONS': (0, 'linux-6.8/include/uapi/linux/elf.h:216, :221-223 no section header table: e_shoff, '
                        'e_shentsize and e_shnum are 0 and e_shstrndx is SHN_UNDEF (0, :299)'),
    '_ONE_SEGMENT': (1, 'linux-6.8/include/uapi/linux/elf.h:220 e_phnum: the one PT_LOAD segment'),
    '_SEGMENT_OFFSET': (0, 'linux-6.8/include/uapi/linux/elf.h:251 p_offset 0: the segment maps the file from its first '
                           'byte, so the headers and the code share it'),
    '_LOAD_ADDRESS': (0x10000, 'a sample choice for p_vaddr/p_paddr: a multiple of the largest arm64 page size, 64 KiB '
                               '(linux-6.8/arch/arm64/Kconfig:1272 ARM64_64K_PAGES), above the default mmap_min_addr '
                               '4096 (mm/Kconfig:726-729)'),
    '_SEGMENT_ALIGN': (0x10000, 'p_align: the largest arm64 page size, a power of two as maximum_alignment requires '
                                '(linux-6.8/fs/binfmt_elf.c:477-489)'),
    '_AARCH32_NR_GETPID': R13_LITERALS['AARCH32_NR_GETPID'],
    '_A32_MOV_R7_IMM8': (0xe3a07000, "linux-6.8/arch/arm64/kernel/sigreturn32.S:25 the kernel's own A32 'mov r7, "
                                     "#imm8': bytes imm8, 0x70, 0xa0, 0xe3, little-endian"),
    '_A32_SVC_0': (0xef000000, "linux-6.8/arch/arm64/kernel/sigreturn32.S:26 the kernel's own A32 'svc #imm': bytes "
                               "imm, 0x00, 0x00, 0xef; imm 0 here"),
    '_A32_BUG': (0xe7f001f2, 'linux-6.8/arch/arm/include/asm/bug.h:18 BUG_INSTR_VALUE, the permanently undefined A32 '
                             'instruction the ARM kernel itself executes for BUG()'),
    '_A32_INSTRUCTION': ('<I', 'linux-6.8/include/uapi/linux/elf.h:357 an A32 instruction is one 32-bit word, '
                               'little-endian in an ELFDATA2LSB file'),
}

# --- Stage 2 Task 3: guest/event_port.py (scan X1) -------------------------------------------------------------------
# Every module-level name of the native event port, exactly. ABI constants: the coverage v2 symbols whose OR, in
# source order, is the literal.
EVENT_PORT_ABI_CONSTANTS = {
    '_AF_NETLINK': ('AF_NETLINK',), '_NETLINK_ROUTE': ('NETLINK_ROUTE',), '_NETLINK_AUDIT': ('NETLINK_AUDIT',),
    '_NETLINK_KOBJECT_UEVENT': ('NETLINK_KOBJECT_UEVENT',),
    '_SOCKET_TYPE': ('SOCK_RAW', 'SOCK_CLOEXEC', 'SOCK_NONBLOCK'),
    '_SOL_SOCKET': ('SOL_SOCKET',), '_SO_RCVBUF': ('SO_RCVBUF',), '_SO_RCVBUFFORCE': ('SO_RCVBUFFORCE',),
    '_SOL_NETLINK': ('SOL_NETLINK',), '_NETLINK_ADD_MEMBERSHIP': ('NETLINK_ADD_MEMBERSHIP',),
    '_MSG_TRUNC': ('MSG_TRUNC',), '_MSG_DONTWAIT': ('MSG_DONTWAIT',),
    '_NLM_F_REQUEST': ('NLM_F_REQUEST',), '_NLM_F_ACK': ('NLM_F_ACK',), '_NLM_F_CAPPED': ('NLM_F_CAPPED',),
    '_NLMSG_ERROR': ('NLMSG_ERROR',), '_NLMSG_DONE': ('NLMSG_DONE',),
    '_AUDIT_GET': ('AUDIT_GET',), '_AUDIT_SET': ('AUDIT_SET',), '_AUDIT_ADD_RULE': ('AUDIT_ADD_RULE',),
    '_AUDIT_LIST_RULES': ('AUDIT_LIST_RULES',), '_AUDIT_FIRST_USER_MSG': ('AUDIT_FIRST_USER_MSG',),
    '_INOTIFY_FLAGS': ('IN_CLOEXEC', 'IN_NONBLOCK'), '_PIPE_FLAGS': ('O_CLOEXEC', 'O_NONBLOCK'),
    '_EAGAIN': ('EAGAIN',),
}
# R13 layout literals (LP64 AArch64): module constant -> (literal, bytes for a struct format or None for an offset,
# justification). test_event_port_layout_literals_are_justified checks each struct against the reviewed event
# reference's layout record (sockaddr_nl, nlmsghdr, nlmsgerr, inotify_event) or the probe's LAYOUT_LITERALS.
EVENT_PORT_LAYOUT_LITERALS = {
    '_SOCKADDR_NL': ('<HHII', 12, 'linux-6.8/include/uapi/linux/netlink.h:37-42 struct sockaddr_nl '
                                  '{__kernel_sa_family_t nl_family; unsigned short nl_pad; __u32 nl_pid; __u32 '
                                  'nl_groups;}'),
    '_NLMSGHDR': ('<IHHII', 16, 'linux-6.8/include/uapi/linux/netlink.h:52-58 struct nlmsghdr {__u32 nlmsg_len; '
                                '__u16 nlmsg_type; __u16 nlmsg_flags; __u32 nlmsg_seq; __u32 nlmsg_pid;}'),
    '_NLMSGERR': ('<i16s', 20, 'linux-6.8/include/uapi/linux/netlink.h:119-122 struct nlmsgerr {int error; struct '
                               'nlmsghdr msg;}; the 16-byte msg is the acknowledged request\'s header'),
    '_INOTIFY_EVENT': ('<iIII', 16, 'linux-6.8/include/uapi/linux/inotify.h:21-26 struct inotify_event {__s32 wd; '
                                    '__u32 mask; __u32 cookie; __u32 len; char name[];}: the fixed part before name'),
    '_IOVEC': LAYOUT_LITERALS['_IOVEC'],
    '_USER_MSGHDR': LAYOUT_LITERALS['_USER_MSGHDR'],
    '_SOCKOPT_INT': ('<i', 4, 'linux-6.8/include/uapi/asm-generic/socket.h:9 setsockopt(2) and getsockopt(2) take an '
                              'int optval for SOL_SOCKET SO_RCVBUFFORCE and SO_RCVBUF and SOL_NETLINK '
                              'NETLINK_ADD_MEMBERSHIP (net/core/sock.c, net/netlink/af_netlink.c:1670-1672), and '
                              'getsockopt(2) an int optlen'),
    '_MSG_NAME': (0, None, 'linux-6.8/include/linux/socket.h:83 offsetof(struct user_msghdr, msg_name): its first '
                           'member'),
    '_MSG_IOV': LAYOUT_LITERALS['_MSG_IOV'],
    '_IOV_BASE': (0, None, 'linux-6.8/include/uapi/linux/uio.h:19 offsetof(struct iovec, iov_base): its first '
                           'member'),
}
# Sizes computed from the layout literals, never spelled.
EVENT_PORT_LAYOUT_SIZES = {
    '_SOCKADDR_NL_BYTES': '_SOCKADDR_NL', '_NLMSGHDR_BYTES': '_NLMSGHDR', '_NLMSGERR_BYTES': '_NLMSGERR',
    '_INOTIFY_EVENT_BYTES': '_INOTIFY_EVENT', '_SOCKOPT_BYTES': '_SOCKOPT_INT',
}
# Kernel behaviour (R13, cited) and port policy: name -> (value, justification).
EVENT_PORT_POLICY_LITERALS = {
    '_KERNEL_PORT_ID': (0, 'R13: the kernel netlink port is 0: a sendto destination nl_pid 0 is the kernel '
                           '(net/netlink/af_netlink.c:1856) and recvmsg names every kernel record\'s sender '
                           'NETLINK_CB(skb).portid (:1971), 0 for kernel sockets'),
    '_UEVENT_GROUP': (1, 'R13: lib/kobject_uevent.c:331, :372, :717 broadcast every uevent to netlink group 1; '
                         'uevent_net_init gives the kernel socket one group (cfg .groups = 1, :761)'),
    '_GROUP_BITS': (32, 'R13: sockaddr_nl nl_groups is a __u32 (netlink.h:41; net/netlink/af_netlink.c:1047-1048); '
                        'bit b is netlink group b + 1 (:1051, :1652)'),
    '_U32_MAX': (4294967295, 'R13: nlmsghdr nlmsg_seq is a __u32 (include/uapi/linux/netlink.h:56)'),
    '_NL_PAD': (0, 'R13: sockaddr_nl nl_pad is zero (include/uapi/linux/netlink.h:39)'),
    '_NO_GROUPS': (0, 'a sockaddr_nl naming no multicast group: the kernel destination, and a bind that joins none'),
    '_ASYNC_SEQUENCE': (0, 'R13: an asynchronous audit record carries nlmsg_seq 0 (kernel/audit.c:1799 '
                           'audit_buffer_alloc nlmsg_put(ab->skb, 0, 0, type, 0, 0)); the owner reads sequence 0 the '
                           'same way'),
    '_NULL': (0, 'a pointer slot the NativeMemory pointer map relocates at the call, or an absent buffer'),
    '_ONE_IOVEC': (1, 'each recvmsg(2) passes exactly one iovec'),
    '_NO_FLAGS': (0, 'sendto(2) flags and a record\'s flags word: none (the port fails instead of flagging)'),
    '_UNSET_PORT_ID': (0, 'a request\'s nlmsg_pid: the kernel takes the sender from the socket (af_netlink.c:1887)'),
    '_CLOSED': (-1, 'a closed owner\'s descriptor number, which BootstrapEventOwner.stop_owned checks'),
    '_RCVBUF_REQUEST': (2097152, 'contract S2 F3: the SO_RCVBUFFORCE request on the audit socket'),
    '_RCVBUF_EFFECTIVE': (4194304, 'contract S2 F3: the request doubled by the kernel (net/core/sock.c:957-975, '
                                   ':1267-1276), read back once through SO_RCVBUF'),
    '_RECEIVE_BYTES': (65536, 'one datagram buffer: BootstrapEventOwner._record admits records of at most 65536 bytes, '
                              'and a larger datagram is MSG_TRUNC'),
    '_REPLY_WAIT_MS': (100, 'R4: _verify_health_and_rules admits replies observed within 100 ms of its request'),
    '_POLL_RECORDS': (256, 'BootstrapEventOwner._consume_records admits at most 256 records per poll'),
    '_EXCHANGE_RECORDS': (273, 'BootstrapEventOwner._audit_exchange admits at most 273 records per request'),
    '_MS_PER_SECOND': (1000, 'milliseconds per second for the monotonic clock and select(2) timeouts'),
}
# The remaining module names, each exactly this expression.
EVENT_PORT_STRUCTURAL = {
    '_MARKER': "b'acceptance-marker:v1 seq=%d nonce=%s\\x00'",
    '_NONCE': "re.compile('[0-9a-f]{32}')",
    '_REQUESTS': "{'HEALTH': _AUDIT_GET, 'LIST_RULES': _AUDIT_LIST_RULES}",
    '_SOURCES': "('AUDIT', 'ROUTE', 'UEVENT', 'INOTIFY')",
    '_PENDING_KINDS': "_SOURCES + ('WAKEUP',)",
    '_ZERO_ADDRESS': 'struct.pack(_SOCKADDR_NL, _AF_NETLINK, _NL_PAD, _KERNEL_PORT_ID, _NO_GROUPS)',
    '_PORT_SEAL': 'object()',
}
EVENT_PORT_IMPORTS = ('re', 'selectors', 'struct')
# Each syscall site's argument list after the number, exactly (unparsed), in SITE_ARGS order.
EVENT_PORT_SITE_ARGUMENTS = {
    (EVENT_PORT_FILE, 'NativeEventPort._netlink', 0): ('_AF_NETLINK', '_SOCKET_TYPE', 'protocol'),
    (EVENT_PORT_FILE, 'NativeEventPort._netlink', 1): ('fd', '_ZERO_ADDRESS', 'len(_ZERO_ADDRESS)'),
    (EVENT_PORT_FILE, 'NativeEventPort._setsockopt', 0): ('fd', 'level', 'name', 'struct.pack(_SOCKOPT_INT, value)',
                                                          '_SOCKOPT_BYTES'),
    (EVENT_PORT_FILE, 'NativeEventPort._getsockopt', 0): ('fd', 'level', 'name', 'value', 'length'),
    (EVENT_PORT_FILE, 'NativeEventPort.open_inotify', 0): ('_INOTIFY_FLAGS',),
    (EVENT_PORT_FILE, 'NativeEventPort.add_inotify_watch', 0): ('owner.fileno()', "path.encode('ascii')", 'mask'),
    (EVENT_PORT_FILE, 'NativeEventPort._send', 0): ('fd', 'message', 'len(message)', '_NO_FLAGS', '_ZERO_ADDRESS',
                                                    'len(_ZERO_ADDRESS)'),
    (EVENT_PORT_FILE, 'NativeEventPort._receive', 0): ('fd', 'message', '_MSG_DONTWAIT'),
}
# Every call of the private socket-option helpers: (qualname, callee) -> the (level, name) argument pairs in source
# order. With the site arguments above this is the whole setsockopt/getsockopt allowlist (contract S2 F4): never
# NETLINK_NO_ENOBUFS, SO_ATTACH_FILTER or SO_ATTACH_BPF.
EVENT_PORT_SOCKOPT_CALLS = {
    ('NativeEventPort._join', '_setsockopt'): [('_SOL_NETLINK', '_NETLINK_ADD_MEMBERSHIP')],
    ('NativeEventPort.open_audit', '_setsockopt'): [('_SOL_SOCKET', '_SO_RCVBUFFORCE')],
    ('NativeEventPort.open_audit', '_getsockopt'): [('_SOL_SOCKET', '_SO_RCVBUF')],
}
# Every errno comparison: qualname -> [(left, operator, comparator)] in source order.
EVENT_PORT_ERRNO_COMPARES = {
    'NativeEventPort._receive': [('error.errno', 'Eq', '_EAGAIN')],
    'NativeEventPort._read_inotify': [('error.errno', 'Eq', '_EAGAIN')],
}
# The int constants inside each function body, in source order, exactly; every other value is a bound module name.
EVENT_PORT_BODY_INTS = {
    'NativeEventPort.__init__': [0],                    # the setup sequence counter's start
    'NativeEventPort.open_route': [1, 1],               # mask bit b -> group b + 1, and the bit test
    'NativeEventPort.add_inotify_watch': [0],           # a watch mask is non-zero
    'NativeEventPort._setup_request': [1, 0],           # the next setup sequence; acknowledgement error 0 is success
    'NativeEventPort._receive': [0],                    # a datagram is non-empty
    'NativeEventPort._read_inotify': [0],               # the first event's offset
    'NativeEventPort.audit_request': [0],               # the owner's sequence is non-zero
    # Task 17 m1 (S2-R74): M06's measure-only exchange runs before any setup request, at a non-zero owner sequence.
    'NativeEventPort.measure_audit_status': [0, 0],
    'NativeEventPort._wait': [0],                       # no time left
    'NativeEventPort.send_audit_marker': [0, 0],        # marker and netlink sequences are non-zero
}

# Task 17 checkpoint review m2 (ruling S2-R74): topology.py's R13 layout literal for the AUDIT_GET reply (M06's words,
# and the format the gate's own health check spells inline), checked by
# test_topology_audit_status_layout_matches_the_reference_record against the reviewed event reference v2's
# audit_status layout record. Module constant -> (literal, bytes, justification).
TOPOLOGY_LAYOUT_LITERALS = {
    '_AUDIT_STATUS_LAYOUT': ('<11I', 44, 'linux-6.8/include/uapi/linux/audit.h:464-481 struct audit_status: eleven '
                                         '__u32 words with no padding; the version/feature_bitmap union is one word'),
}

# Stage 2 Task 9 (scan X1, X7; contract S1): tests/guest/probe_fixtures.py. Every module-level name is exactly one
# entry of these tables. An ABI constant is the OR of its coverage v2 symbols, in source order.
PROBE_FIXTURE_ABI_CONSTANTS = {
    '_AF_UNIX': ('AF_UNIX',),
    '_UNIX_LISTENER_TYPE': ('SOCK_STREAM', 'SOCK_CLOEXEC'),
    '_UNIX_CONFIRM_TYPE': ('SOCK_STREAM', 'SOCK_CLOEXEC', 'SOCK_NONBLOCK'),
    '_PR_SET_DUMPABLE': ('PR_SET_DUMPABLE',),
    '_O_CLOEXEC': ('O_CLOEXEC',),
    '_SUID_DUMP_USER': ('SUID_DUMP_USER',),
    '_SECCOMP_SET_MODE_FILTER': ('SECCOMP_SET_MODE_FILTER',),
    '_BPF_RET_K': ('BPF_RET', 'BPF_K'),
    '_SECCOMP_RET_ALLOW': ('SECCOMP_RET_ALLOW',),
}
PROBE_FIXTURE_LAYOUT_LITERALS = {
    '_SOCK_FPROG': ('<H6xQ', 16, 'linux-6.8/include/uapi/linux/filter.h:31-34 struct sock_fprog {unsigned short len; '
                                 'struct sock_filter *filter;} on LP64: 2 bytes, 6 padding, an 8-byte pointer'),
    '_SOCK_FPROG_FILTER': (8, None, 'linux-6.8/include/uapi/linux/filter.h:33 offsetof(struct sock_fprog, filter) on '
                                    'LP64: the pointer follows the 2-byte len padded to its 8-byte alignment'),
}
# Fixture policy values, not ABI: name -> (value, justification).
PROBE_FIXTURE_POLICY_LITERALS = {
    '_PROTOCOL_DEFAULT': (0, 'socket protocol default 0 for the AF_UNIX stream fixture sockets'),
    '_NO_FLAGS': (0, 'close_range(2) and seccomp(2) flags: none; the diverging thread passes no TSYNC'),
    '_UNUSED_ARG': (0, 'unused trailing prctl arguments are zero'),
    '_EMPTY_GROUP_LIST': (0, 'setgroups(0, NULL): the fixture process keeps no supplementary group'),
    '_NULL_FD': (0, 'FD0 of a probe family is /dev/null (spawn_waiting); the fixture duplicates it to FD3'),
    '_FIXTURE_TARGET_FD': (3, 'FD3, the descriptor proc-controller-fd, proc-proxy-fd and pidfd_getfd target in a '
                              'foreign role process'),
    '_FIXTURE_FIRST_CLOSED_FD': (3, 'the fixture keeps FD0..2 and closes from FD3 on, the family endpoints and pins '
                                    'included'),
    '_CLOSE_RANGE_MAX': (4294967295, 'close_range upper bound ~0U: every remaining descriptor'),
    '_LISTEN_BACKLOG': (4, 'a fixture listener is connected at most twice by the parent (before and after one '
                           'family) and never accepts; a full queue fails the non-blocking confirm, never blocks it'),
    '_ONE_INSTRUCTION': (1, 'the diverging thread filter is one instruction'),
    '_POINTER_SLOT': (0, 'the sock_fprog filter pointer, relocated by the NativeMemory pointer map at the call'),
    '_NO_JUMP': (0, 'a return instruction carries no jump offsets'),
    '_SYSCALL_SUCCESS': (0, 'seccomp(2) returns 0 when the filter is installed'),
    '_FIXTURE_EXIT': (78, "the probe module's setup-error exit, for a fixture process that ever returns"),
    '_FIXTURE_PARK_SECONDS': (3600, 'one park step of the fixture; its family PID namespace teardown ends it first'),
    '_THREAD_STEP_SECONDS': (2, 'the diverging thread readiness, hold and join bound: one probe family step'),
    '_INVENTORY_VERSION': (1, 'INIT receiverInventory and helper-samples.json are version 1'),
    '_ADJACENT_FD': (1, 'the fixture closes up to the readiness write end and from the descriptor after it, so it '
                        'keeps that end alone (close_range bounds are inclusive)'),
    '_FIXTURE_READY_SECONDS': (2, 'S2-R32: the family waits at most one probe family step for the fixture readiness '
                                  'byte, then fails FOREIGN_IDENTITY_UNAVAILABLE'),
    'RECEIVER_RECORD_LIMIT': (4096, 'a receiver request or reply body is a few hundred bytes, below the serial '
                                    'record bound 131072 (contract S7)'),
}
# The remaining module names, each holding exactly these int constants (in source order) and no Linux value.
PROBE_FIXTURE_STRUCTURAL = {
    'p': [], 'ProbeFailure': [], 'RuntimeGateUnavailable': [], 'RECEIVER_REQUEST_KEYS': [],
    'RECEIVER_REPLY_KEYS': [], 'RECEIVER_INVENTORY_KEYS': [], 'RECEIVER_ROW_KEYS': [], 'NO_SAMPLE_DIGEST': [64],
    'FOREIGN_FIXTURE_ROLES': [], 'DONOR_NAMES': [], 'TRUSTED_NAMES': [], '_FIXTURE_READY': [],
}
# No socket, os, ctypes or subprocess: every effect goes through the sealed kernel port's bindings.
PROBE_FIXTURE_IMPORTS = ('contextlib', 'importlib.util', 'json', 'pathlib', 're', 'struct', 'sys', 'threading',
                         'types.MappingProxyType')
# Each syscall site's argument list after the number, exactly (unparsed), in SITE_ARGS order. The dumpable prctl
# follows the uid change, which made the process non-dumpable (kernel/cred.c commit_creds).
PROBE_FIXTURE_SITE_ARGUMENTS = {
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.unsynchronized_thread.diverge', 0): (
        '_SECCOMP_SET_MODE_FILTER', '_NO_FLAGS', 'header'),
    # S2-R32: the two closes keep the readiness write end alone.
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 0): (
        '_FIXTURE_FIRST_CLOSED_FD', 'write_end - _ADJACENT_FD', '_NO_FLAGS'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 1): (
        'write_end + _ADJACENT_FD', '_CLOSE_RANGE_MAX', '_NO_FLAGS'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 2): ('_EMPTY_GROUP_LIST', '_EMPTY_GROUP_LIST'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 3): ('uid', 'uid', 'uid'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 4): ('uid', 'uid', 'uid'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.place_foreign_fixture', 5): (
        '_PR_SET_DUMPABLE', '_SUID_DUMP_USER', '_UNUSED_ARG', '_UNUSED_ARG', '_UNUSED_ARG'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority._listen', 0): ('_AF_UNIX', '_UNIX_LISTENER_TYPE', '_PROTOCOL_DEFAULT'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority._listen', 1): ('fd', 'address', 'length'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority._listen', 2): ('fd', '_LISTEN_BACKLOG'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.confirm_reachable', 0): (
        '_AF_UNIX', '_UNIX_CONFIRM_TYPE', '_PROTOCOL_DEFAULT'),
    (PROBE_FIXTURES_FILE, 'NativeFixtureAuthority.confirm_reachable', 1): ('fd', 'address', 'length'),
}
# The int constants inside each function body (innermost qualname), in source order, exactly, apart from each syscall
# site's number (SITE_ARGS); every other value is a bound module name.
PROBE_FIXTURE_BODY_INTS = {
    'SerialReceiverChannel.observe': [0, 0],                     # a deadline and a reply are non-empty
    'ReceiverInventoryPolicy.__init__': [2],                     # an operation's name after its role prefix
    'NativeFixtureAuthority.audit_abi_termination': [0],         # a pid is positive
    'NativeFixtureAuthority.foreign_uid_process_in_role_ns': [1, 2],  # the placed (operation, role, pid) fields
    'NativeFixtureAuthority.place_foreign_fixture': [0, 0],      # fork(2) returns 0 in the child; a pid is positive
}
# Every comparison with a wait status, signal or errno: qualname -> [(left, operator, comparator)] in source order.
PROBE_FIXTURE_STATUS_COMPARES = {
    'NativeFixtureAuthority.audit_abi_termination': [
        ('self.kernel.b.os.waitstatus_to_exitcode(status)', 'NotEq', '-p._SIGSYS')],
}

# Stage 2 Task 5 (contract S6; C10-65, C10-67): guest/storage.py NativeStoragePort. Linux values are module constants:
# each ABI constant is exactly its coverage v2 symbol; each flag set is exactly its expression of those names.
STORAGE_PORT_ABI_CONSTANTS = {
    '_O_RDONLY': ('O_RDONLY',), '_O_NONBLOCK': ('O_NONBLOCK',), '_O_DIRECTORY': ('O_DIRECTORY',),
    '_O_NOFOLLOW': ('O_NOFOLLOW',), '_O_CLOEXEC': ('O_CLOEXEC',), '_O_PATH': ('O_PATH',),
    '_AT_EMPTY_PATH': ('AT_EMPTY_PATH',),
}
# Kernel behaviour (R13, cited) and port policy: name -> (value, justification).
STORAGE_PORT_POLICY_LITERALS = {
    '_STAT_BLOCK_BYTES': (512, 'R13: st_blocks counts 512-byte units: linux-6.8/fs/stat.c:802-808 '
                               '__inode_add_bytes adds bytes >> 9 to i_blocks, which generic_fillattr reports as '
                               'st_blocks (:64); tmpfs charges each page that way (mm/shmem.c:210-238 through '
                               'include/linux/quotaops.h:245-249, :324-327, CONFIG_QUOTA unset)'),
    '_ZERO_BYTES': (0, 'readable(fd) is a zero-byte read(2) on the descriptor: it needs the descriptor open for '
                       'reading (FMODE_READ, linux-6.8/fs/read_write.c:460-461 vfs_read) and reads no content'),
}
STORAGE_PORT_STRUCTURAL = {
    '_DIRECTORY': '_O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC',
    '_READ_DIRECTORY': '_O_RDONLY | _DIRECTORY',
    '_PATH_DIRECTORY': '_O_PATH | _DIRECTORY',
    '_READ_FILE': '_O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC',
    '_EMPTY_PATH': "b''",
}
# The one syscall site's argument list after the number, exactly (unparsed).
STORAGE_PORT_SITE_ARGUMENTS = {
    (STORAGE_FILE, 'NativeStoragePort.chmod', 0): ('fd', '_EMPTY_PATH', 'mode', '_AT_EMPTY_PATH'),
}
# Every open(...) call of the port, in source order per method: (path, flags, dir_fd) unparsed (None: no dir_fd). A
# directory's flags are chosen by STORAGE_PORT_DIRECTORY_FLAGS: O_PATH exactly when its owner cannot read it (C10-67).
STORAGE_PORT_OPEN_CALLS = {
    'NativeStoragePort.open_root': [("'/'", '_READ_DIRECTORY', None), ('part', '_READ_DIRECTORY', 'parent'),
                                    ('name', '_READ_DIRECTORY', 'parent')],
    'NativeStoragePort.list_names': [('_SELF', '_READ_DIRECTORY', 'fd')],
    'NativeStoragePort.open_directory': [('_name(name)', 'flags', 'fd')],
    'NativeStoragePort.open_file': [('_name(name)', '_READ_FILE', 'fd')],
}
STORAGE_PORT_DIRECTORY_FLAGS = '_READ_DIRECTORY if expected.mode & _statmod.S_IRUSR else _PATH_DIRECTORY'
# The module functions of the native port besides its methods; with the methods, their bodies hold only these ints.
STORAGE_PORT_FUNCTIONS = ('_native_policy', '_seal_native_gate', '_mount_rows', '_swap_names')
STORAGE_PORT_BODY_INTS = {
    '_native_policy': [0],                   # C7: writable_disks 0, the value _policy requires
    'NativeStoragePort.chmod': [0, 0o7777],  # a mode is the permission bits _metadata bounds (0 to 0o7777)
}

# Stage 2 Task 6 (contract S6; scan X1, X21): guest/topology.py NativeTopologyObservationPort and
# NativeGuestDeviceSource. The open flags are TOPOLOGY_ABI_CONSTANTS names; the port's one flag set is exactly their OR.
TOPOLOGY_PORT_STRUCTURAL = {'_OBSERVATION_FLAGS': '_O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW'}
TOPOLOGY_PORT_FLAG_SYMBOLS = ('O_RDONLY', 'O_CLOEXEC', 'O_NOFOLLOW')
# Port policy, not Linux ABI: name -> (value, justification).
TOPOLOGY_PORT_POLICY_LITERALS = {
    'NATIVE_OBSERVATION_LIMIT': (65536, 'contract S6: the native topology port reads at most 65536 bytes of one fixed '
                                        'path, the same bound NativeTopologyBindings._read applies to what it reads'),
}
# Kernel text formats (R13, cited): name -> (value, justification). Ruling S2-R24: the disk's 'ro' attribute.
TOPOLOGY_PORT_TEXT_LITERALS = {
    '_DISK_READ_ONLY': (b'1\n', 'R13: block/genhd.c:939-944 disk_ro_show prints sprintf("%d\\n", get_disk_ro(disk) ? '
                                '1 : 0), the ro attribute of genhd.c:1054, :1097; a read-only disk reads exactly "1\\n"'),
}
# Every open(...) call in topology.py, in source order per enclosing qualname: (path, flags) unparsed. Ruling S2-R24
# adds the device source's one read beyond NATIVE_OBSERVATION_PATHS, the virtio_blk disk's 'ro', with the same flags.
TOPOLOGY_PORT_OPEN_CALLS = {'NativeTopologyObservationPort._read_fixed': [('path', '_OBSERVATION_FLAGS')],
                            'NativeGuestDeviceSource._read_only': [('path', '_OBSERVATION_FLAGS')],
                            # Task 16b-1 (M20): the measurement accessor reads the same 'ro' with the same flags.
                            'NativeGuestDeviceSource._ro_value': [('path', '_OBSERVATION_FLAGS')]}
# The port's classes and module functions; with no Linux value spelled in them, their bodies hold only these ints.
TOPOLOGY_PORT_CLASSES = ('_ObservedBytes', 'NativeTopologyObservationPort', 'NativeGuestDeviceSource')
TOPOLOGY_PORT_FUNCTIONS = ('select_native_topology_port',)
TOPOLOGY_PORT_BODY_INTS = {
    '_ObservedBytes.__init__': [0],                    # reading starts at offset 0
    '_ObservedBytes.read': [0],                        # a read size is a non-negative int
    'NativeGuestDeviceSource._read_only': [1],         # S2-R24: exactly one disk in the virtio_blk device
    # Task 16b-1 (M20): one virtio_blk device, exactly one disk, its name; the integer group of its 'ro' text.
    'NativeGuestDeviceSource.measure': [1, 0, 1, 0, 0, 0, 0],
    'NativeGuestDeviceSource._ro_value': [1],
    'NativeTopologyObservationPort._bounded': [0, 1],  # 0 bytes read so far; one byte past the limit is an overrun
}

# Stage 2 Task 7 (contract S10; scan X1, X35): the Node runtime kind classifier in confinement.py, _node_runtime_kind,
# which _native_observe and bind_runtime_owner call. Kernel text formats (R13, cited): each anonymous-inode Node kind's
# /proc/<pid>/fd/N link, and the pipe link's form. A pipe end's kind is its fdinfo access mode: flags & O_ACCMODE is
# O_RDONLY for the read end and O_WRONLY for the write end (fs/pipe.c:947-958).
NODE_RUNTIME_LINK_LITERALS = {
    'anon_inode:[eventpoll]': ('NODE_EPOLL', 'R13: fs/anon_inodes.c:33-37 anon_inodefs_dname prints "anon_inode:%s" '
                                             'of the name fs/eventpoll.c:2055 passes to anon_inode_getfile'),
    'anon_inode:[eventfd]': ('NODE_EVENTFD', 'R13: fs/anon_inodes.c:33-37 "anon_inode:%s" of the name fs/eventfd.c:406 '
                                             'passes to anon_inode_getfile'),
    'anon_inode:[signalfd]': ('NODE_SIGNALFD', 'R13: fs/anon_inodes.c:33-37 "anon_inode:%s" of the name '
                                               'fs/signalfd.c:278 passes to anon_inode_getfd'),
    'anon_inode:[timerfd]': ('NODE_TIMERFD', 'R13: fs/anon_inodes.c:33-37 "anon_inode:%s" of the name fs/timerfd.c:446 '
                                             'passes to anon_inode_getfd'),
}
NODE_RUNTIME_PIPE_LINK = (r'pipe:\[\d+\]', 'R13: fs/pipe.c:879-882 pipefs_dname prints "pipe:[%lu]" of the pipe '
                                           'inode number, the same text _native_observe requires of FD3 and FD4')
NODE_RUNTIME_PIPE_MODES = (('O_RDONLY', 'NODE_PIPE_READ'), ('O_WRONLY', 'NODE_PIPE_WRITE'))
# The classifier spells no other int: the two access modes, then the O_ACCMODE mask, in source order.
NODE_RUNTIME_KIND_BODY_INTS = ('O_RDONLY', 'O_WRONLY', 'O_ACCMODE')

# Stage 2 Task 11 (contract S6; scan X1, X14, X29; rulings S2-R1, S2-R21): guest/init.py, the appliance init (PID 1).
# Every module-level name is exactly one entry of these tables. An ABI constant is the OR of its coverage v2 symbols,
# in source order.
INIT_ABI_CONSTANTS = {
    '_O_RDWR': ('O_RDWR',), '_O_NOCTTY': ('O_NOCTTY',), '_O_NOFOLLOW': ('O_NOFOLLOW',), '_O_CLOEXEC': ('O_CLOEXEC',),
    '_MS_RDONLY': ('MS_RDONLY',), '_MS_NOSUID': ('MS_NOSUID',), '_MS_NODEV': ('MS_NODEV',),
    '_MS_NOEXEC': ('MS_NOEXEC',),
    '_TCSAFLUSH': ('TCSAFLUSH',),
    '_RAW_IFLAG_CLEARED': ('IGNBRK', 'BRKINT', 'PARMRK', 'ISTRIP', 'INLCR', 'IGNCR', 'ICRNL', 'IXON'),
    '_RAW_OFLAG_CLEARED': ('OPOST',),
    '_RAW_CFLAG_CLEARED': ('CSIZE', 'PARENB'),
    '_RAW_CFLAG_SET': ('CS8',),
    '_RAW_LFLAG_CLEARED': ('ECHO', 'ECHONL', 'ICANON', 'ISIG', 'IEXTEN'),
    '_VMIN': ('VMIN',), '_VTIME': ('VTIME',),
    '_AF_INET': ('AF_INET',), '_SOCKET_TYPE': ('SOCK_DGRAM', 'SOCK_CLOEXEC'),
    '_SIOCSIFFLAGS': ('SIOCSIFFLAGS',), '_IFF_UP': ('IFF_UP',),
    '_LINUX_REBOOT_MAGIC1': ('LINUX_REBOOT_MAGIC1',), '_LINUX_REBOOT_MAGIC2': ('LINUX_REBOOT_MAGIC2',),
    '_LINUX_REBOOT_CMD_POWER_OFF': ('LINUX_REBOOT_CMD_POWER_OFF',),
}
# termios(3) cfmakeraw, the glibc definition (C10-71: "cfmakeraw-equivalent"): the bits it clears in each flag word,
# the character size it sets, and the two control characters it sets. INIT_ABI_CONSTANTS names exactly these.
CFMAKERAW_SYMBOLS = {
    '_RAW_IFLAG_CLEARED': ('IGNBRK', 'BRKINT', 'PARMRK', 'ISTRIP', 'INLCR', 'IGNCR', 'ICRNL', 'IXON'),
    '_RAW_OFLAG_CLEARED': ('OPOST',),
    '_RAW_CFLAG_CLEARED': ('CSIZE', 'PARENB'),
    '_RAW_CFLAG_SET': ('CS8',),
    '_RAW_LFLAG_CLEARED': ('ECHO', 'ECHONL', 'ICANON', 'ISIG', 'IEXTEN'),
    '_VMIN': ('VMIN',), '_VTIME': ('VTIME',),
}
# R13 layout literal (LP64 AArch64): module constant -> (literal, bytes, justification).
INIT_LAYOUT_LITERALS = {
    '_IFREQ': ('<16sh22x', 40, 'linux-6.8/include/uapi/linux/if.h:234-256 struct ifreq on LP64: char '
                               'ifrn_name[IFNAMSIZ], then the ifr_ifru union whose short ifru_flags (ifr_flags, :265) '
                               'is at its start; the union is 24 bytes, its largest member struct ifmap (:196-204: two '
                               'unsigned longs, an unsigned short, three unsigned chars) padded to 8-byte alignment; '
                               'inet_ioctl copies the whole struct before devinet_ioctl (net/ipv4/af_inet.c:997-1000, '
                               'net/socket.c:3345)'),
}
# The ifr_ifru union's size (see _IFREQ); the name field is IFNAMSIZ bytes and ifr_flags follows it.
INIT_IFRU_BYTES = 24
# Kernel behaviour (R13, cited) and init policy: name -> (value, justification); a value may be a tuple of ints.
INIT_POLICY_LITERALS = {
    '_STDIO_DESCRIPTORS': ((0, 1, 2), 'R13: linux-6.8/init/main.c:1507-1520 console_on_rootfs installs /dev/console '
                                      'as descriptors 0, 1 and 2 of PID 1; init step 1 points each at /dev/null'),
    '_DIRECTORY_MODE': (0o755, 'contract S6 steps 5 and 6: /run/acceptance and the crash tmpfs mount point are 0755 '
                               'root-owned directories, like the view skeleton establish_views makes'),
    '_PROTOCOL_DEFAULT': (0, 'socket(2) protocol 0: the default datagram protocol of the one AF_INET socket'),
    '_RAW_VMIN': (1, 'termios(3) cfmakeraw sets c_cc[VMIN] = 1: a read returns as soon as one byte is available'),
    '_RAW_VTIME': (0, 'termios(3) cfmakeraw sets c_cc[VTIME] = 0: no inter-byte timer'),
}
# The remaining module names, each exactly this expression (unparsed); none holds an int constant.
INIT_STRUCTURAL = {
    '_DEV_NULL': "'/dev/null'",
    '_NULL_FLAGS': '_O_RDWR | _O_CLOEXEC | _O_NOFOLLOW',
    '_HVC0': "'/dev/hvc0'",
    '_HVC0_FLAGS': '_O_RDWR | _O_NOCTTY | _O_NOFOLLOW',
    '_PROC_MOUNT': "(b'proc', b'/proc', b'proc', _MS_NOSUID | _MS_NODEV | _MS_NOEXEC, None)",
    '_SYSFS_MOUNT': "(b'sysfs', b'/sys', b'sysfs', _MS_NOSUID | _MS_NODEV | _MS_NOEXEC | _MS_RDONLY, None)",
    '_RUN_MOUNT': "(b'tmpfs', b'/run', b'tmpfs', _MS_NOSUID | _MS_NODEV, b'mode=0755,size=268435456,nr_inodes=4096')",
    '_ACCEPTANCE': "'/run/acceptance'",
    '_CRASH': "'/run/acceptance/crash'",
    '_CRASH_MOUNT': ("(b'tmpfs', b'/run/acceptance/crash', b'tmpfs', _MS_NOSUID | _MS_NODEV | _MS_NOEXEC, "
                     "b'size=1024k,mode=0700,nr_inodes=4096')"),
    '_LOOPBACK_UP': "struct.pack(_IFREQ, b'lo', _IFF_UP)",
    '_PYTHON': "'/opt/acceptance/runtime/python/bin/python3'",
    '_BOOTSTRAP_ARGV': "(_PYTHON, '-I', '-B', '/opt/acceptance/guest/confinement.py', 'bootstrap')",
}
# Module imports; the production port imports its stdlib modules when it is built, so import stays inert.
INIT_IMPORTS = ('struct',)
INIT_FUNCTION_IMPORTS = {'LinuxInitCalls.__init__': ('ctypes', 'fcntl', 'os', 'select', 'termios'),
                         '_park_without_port': ('select',)}
# Each syscall site's argument list after the number, exactly (unparsed), in SITE_ARGS order.
INIT_SITE_ARGUMENTS = {
    (INIT_FILE, 'LinuxInitCalls.mount', 0): ('source', 'target', 'fstype', 'flags', 'data'),
    (INIT_FILE, 'LinuxInitCalls.socket', 0): ('family', 'kind', 'protocol'),
    (INIT_FILE, 'LinuxInitCalls.reboot', 0): ('_LINUX_REBOOT_MAGIC1', '_LINUX_REBOOT_MAGIC2', 'command', 'None'),
}
# Every port call syscalls.<method>(...) of the boot and the power-off, per function, in source order, with its
# arguments unparsed: which named value reaches which call (contract S6 steps 1-10, X14, X29).
INIT_PORT_CALLS = {
    '_boot': [
        ('open', ('_DEV_NULL', '_NULL_FLAGS')), ('dup2', ('null', 'target')), ('close', ('null',)),
        ('mount', ('*_PROC_MOUNT',)), ('mount', ('*_SYSFS_MOUNT',)), ('mount', ('*_RUN_MOUNT',)),
        ('mkdir', ('_ACCEPTANCE', '_DIRECTORY_MODE')), ('mkdir', ('_CRASH', '_DIRECTORY_MODE')),
        ('mount', ('*_CRASH_MOUNT',)),
        ('open', ('_HVC0', '_HVC0_FLAGS')), ('tcsetattr', ('tty', '_TCSAFLUSH', '_raw(syscalls.tcgetattr(tty))')),
        ('tcgetattr', ('tty',)),
        ('socket', ('_AF_INET', '_SOCKET_TYPE', '_PROTOCOL_DEFAULT')),
        ('ioctl', ('sock', '_SIOCSIFFLAGS', '_LOOPBACK_UP')), ('close', ('sock',)),
        ('execv', ('_PYTHON', 'list(_BOOTSTRAP_ARGV)')),
    ],
    '_power_off': [('reboot', ('_LINUX_REBOOT_CMD_POWER_OFF',)), ('park', ())],
}
# The int constants inside each function body (innermost qualname), in source order, exactly, apart from each syscall
# site's number (SITE_ARGS); every other value is a bound module name.
INIT_BODY_INTS = {
    'LinuxInitCalls.syscall': [0],  # libc syscall(2) returns -1 with errno set on failure, never a negative success
}
# No init value names the audit, netlink, seccomp or prctl ABI: no audit socket or request, no seccomp (contract S6).
INIT_FORBIDDEN_PREFIXES = ('AUDIT_', 'NETLINK_', 'NLM', 'SECCOMP_', 'PR_', 'AF_NETLINK', 'RTM', '__NR_seccomp',
                           '__NR_prctl', '__NR_sendto', '__NR_bind')

# Stage 2 Task 12 (contract S6, S7; scan X1): guest/bootstrap_entry.py, the trusted bootstrap entry (PID 1 after the
# init). Every module-level name is exactly one entry of these tables; an ABI constant is the OR of its coverage v2
# symbols, in source order.
BOOTSTRAP_ABI_CONSTANTS = {
    '_O_RDONLY': ('O_RDONLY',), '_O_NOFOLLOW': ('O_NOFOLLOW',), '_O_CLOEXEC': ('O_CLOEXEC',),
    '_TIOCEXCL': ('TIOCEXCL',), '_TCSAFLUSH': ('TCSAFLUSH',), '_CLOCK_REALTIME': ('CLOCK_REALTIME',),
    '_LINUX_REBOOT_MAGIC1': ('LINUX_REBOOT_MAGIC1',), '_LINUX_REBOOT_MAGIC2': ('LINUX_REBOOT_MAGIC2',),
    '_LINUX_REBOOT_CMD_POWER_OFF': ('LINUX_REBOOT_CMD_POWER_OFF',),
}
# R13 layout literal (LP64 AArch64): module constant -> (literal, bytes, justification).
BOOTSTRAP_LAYOUT_LITERALS = {
    '_TIMESPEC': ('<qq', 16, 'linux-6.8/include/uapi/linux/time_types.h:7-10 struct __kernel_timespec: '
                             '__kernel_time64_t tv_sec (long long, include/uapi/asm-generic/posix_types.h:93) then '
                             'long long tv_nsec, two 8-byte words and no padding; clock_settime takes it on arm64 '
                             '(kernel/time/posix-timers.c:1113-1114) and get_timespec64 copies sizeof(struct '
                             '__kernel_timespec) bytes (kernel/time/time.c:871-881)'),
}
# The descriptor plan and bootstrap policy: name -> (value, justification); a value may be a tuple of ints.
BOOTSTRAP_POLICY_LITERALS = {
    '_STDIO_DESCRIPTORS': ((0, 1, 2), 'contract S6 init step 1 and ruling S2-R34: the init hands over FD0, FD1 and '
                                      'FD2 on /dev/null; the bootstrap checks each before READY'),
    '_SERIAL_FD': (3, 'ruling S2-R34: the init keeps /dev/hvc0 open across the exec as the bootstrap\'s FD3, the '
                      'serial channel the bootstrap consumes without reopening hvc0'),
    '_HELD_FD': (4, 'Task 3 carry m2: the bootstrap holds FD4 on /dev/null, so the event owner\'s six owned '
                    'descriptors land in 5..4095 (topology BootstrapEventOwner._install)'),
    '_ROLE_COMMAND_FD': (3, 'confinement.role_fds: a role\'s command pipe is FD3; the proxy policy\'s handoff check '
                            'admits exactly PROXY, its uid, FD3 and FD4'),
    '_ROLE_RESULT_FD': (4, 'confinement.role_fds: a role\'s result pipe is FD4, the second descriptor the proxy '
                           'policy\'s handoff check admits'),
    '_MS_PER_SECOND': (1000, 'unit conversion: hostWallMs milliseconds to struct timespec seconds'),
    '_NS_PER_MS': (1000000, 'unit conversion: the remaining milliseconds to struct timespec nanoseconds'),
    '_HOST_RECORD_WAIT_MS': (10000, 'contract S7: the guest bounds each wait for a host record (INIT, a CHALLENGE, '
                                    'STOP) at five of S13\'s 2000 ms check intervals'),
    '_STOP_CLEANUP_MS': (60000, 'C1/E7: the cleanup budget\'s one 60000 ms end, the largest cap stop_owned accepts '
                                '(BootstrapComposition.stop_owned, 0..60000)'),
    '_SMALL_FILE_LIMIT': (65536, 'read bound of build-epoch.json and /proc/1/task/<tid>/children, as '
                                 'LinuxBindings.read_file\'s default limit'),
    '_SCHEMA_LIMIT': (1048576, 'read bound of the shipped appliance/manifest.schema.json (scan X38), well above its '
                               'size; the document is parsed strictly'),
    '_PROTOCOL_VERSION': (1, 'contract S7: every bootstrap record body and INIT carry version 1'),
    '_TERMINAL_CODE_LIMIT': (48, 'Task 12 review m6 (S2-R38), Task 16b-1 fix round 1 (m9): a TERMINAL code is '
                                 'confinement.failure_code within the host\'s 48 bytes (BootstrapSerial.swift)'),
    '_EXIT_STOPPED': (0, 'main returns only when the port\'s park returns (offline tests): 0 after a clean STOPPED run'),
    '_EXIT_UNAVAILABLE': (78, 'the bootstrap CLI\'s unavailable exit, kept from confinement.py\'s former __main__: off '
                              'the guest or with another argv it exits 78 with no effect'),
    '_SAFE_INTEGER': (9007199254740991, 'JSON safe-integer bound (2**53 - 1) of the M1 codec and the serial records'),
}
# The remaining module names, each exactly this expression (unparsed); none holds an int constant.
BOOTSTRAP_STRUCTURAL = {
    '_HERE': 'pathlib.Path(__file__).resolve()',
    '_DEV_NULL': "'/dev/null'",
    '_NULL_FLAGS': '_O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW',
    '_READ_FLAGS': '_O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW',
    '_BUILD_EPOCH': "str(_HERE.with_name('build-epoch.json'))",
    '_TOOLING': '_HERE.parent.parent',
    '_MANIFEST_SCHEMA': "str(_TOOLING / 'appliance/manifest.schema.json')",
    '_TOPOLOGY': "_HERE.with_name('topology.py')",
    '_MEASURE': "_HERE.with_name('measure.py')",  # Task 16a: the measurement mode (contract S11)
    '_PROBE_FIXTURES': "_TOOLING / 'tests/guest/probe_fixtures.py'",
    '_PID1_TASKS': "'/proc/1/task'",
    '_BOOTSTRAP_ARGV': "('bootstrap',)",
    '_MODES': "('GATE', 'MEASURE')",
    '_PROFILE': "'NETWORKLESS_V1'",
    '_INIT_KEYS': ("frozenset(('version', 'mode', 'profile', 'capabilityHex', 'binding', 'bootstrapComposition', "
                   "'runtimeIdentity', 'proxyPolicy', 'receiverInventory', 'programPins', 'hostWallMs'))"),
    # Task 17 checkpoint review m5 (S2-R60 Q2, S2-R74): a MEASURE INIT's keys, the GATE keys without the capability.
    '_MEASURE_INIT_KEYS': "_INIT_KEYS - {'capabilityHex'}",
    '_RUNTIME_KEYS': "frozenset(('libcPath', 'libcSHA256', 'imageSHA256'))",
    # Task 12b (R-12b-5): exactly five keys; the runtime identity is the proxy program pin.
    '_PROXY_KEYS': "frozenset(('origins', 'firstSequence', 'aggregateBytes', 'idleTimeoutMs', 'runTimeoutMs'))",
    '_ORIGIN_NAMES': "('FRONTEND', 'BACKEND')",
    '_EPOCH_ROW': "('operation', 'attempted', 'denied', 'receiverDelta', 'basis', 'receiverBasis')",
    '_PROBE_RESULT_KEYS': "('operation', 'basis', 'denied')",
    '_ORIGIN_SCHEME': "'https://'",
    '_HEX64': "re.compile('[0-9a-f]{64}')",
    '_HEX32': "re.compile('[0-9a-f]{32}')",
    '_DECIMAL': "re.compile('[1-9][0-9]{0,9}')",
    'frames': "_load('_acceptance_bootstrap_serial_frames', _HERE.with_name('serial_frames.py'))",
}
# Module imports (an ImportFrom lists its names); the production port imports its stdlib modules when it is built.
BOOTSTRAP_IMPORTS = ('dataclass', 'field', 'importlib.util', 'json', 'pathlib', 're', 'struct', 'sys')
BOOTSTRAP_FUNCTION_IMPORTS = {'_park_without_port': ('select',), 'main': ('os',),
                              'LinuxBootstrapCalls.__init__': ('ctypes', 'fcntl', 'os', 'select', 'stat', 'termios',
                                                               'time')}
# Each syscall site's argument list after the number, exactly (unparsed), in SITE_ARGS order.
BOOTSTRAP_SITE_ARGUMENTS = {
    (BOOTSTRAP_FILE, 'LinuxBootstrapCalls.clock_settime', 0): ('_CLOCK_REALTIME', 'timespec'),
    (BOOTSTRAP_FILE, 'LinuxBootstrapCalls.reboot', 0): ('_LINUX_REBOOT_MAGIC1', '_LINUX_REBOOT_MAGIC2', 'command',
                                                        'None'),
}
# Every port call (calls.<method>(...) or self.calls.<method>(...)) of the functions that hand a Linux value to the
# port, in source order, with its arguments unparsed: TIOCEXCL and TCSAFLUSH reach FD3, the /dev/null flags the one
# open, hostWallMs the clock, POWER_OFF the one reboot, after FD3 is drained (Task 12 review m7, S2-R38).
BOOTSTRAP_PORT_CALLS = {
    'Bootstrap._descriptors': [('is_null', ('fd',)), ('fd_open', ('_HELD_FD',)), ('open', ('_DEV_NULL', '_NULL_FLAGS'))],
    'Bootstrap._serial': [('ioctl', ('_SERIAL_FD', '_TIOCEXCL')),
                          ('tcsetattr', ('_SERIAL_FD', '_TCSAFLUSH', 'calls.tcgetattr(_SERIAL_FD)')),
                          ('tcgetattr', ('_SERIAL_FD',)), ('set_blocking', ('_SERIAL_FD', 'False')),
                          ('set_inheritable', ('_SERIAL_FD', 'False'))],
    'Bootstrap._set_clock': [('clock_settime', ('init.host_wall_ms',))],
    '_power_off': [('tcdrain', ('_SERIAL_FD',)), ('reboot', ('_LINUX_REBOOT_CMD_POWER_OFF',)), ('park', ())],
}
# The int constants inside each function body (innermost qualname), in source order, exactly, apart from each syscall
# site's number (SITE_ARGS); none is a Linux value.
BOOTSTRAP_BODY_INTS = {
    '_code': [0, 1, 0],                         # args[0] when there is exactly one argument
    'Bootstrap.__init__': [0],                  # current_checks starts at 0
    'Bootstrap._read_init': [0],                # hostWallMs >= 0
    'Bootstrap._build_epoch_ms': [0],           # buildEpochMs > 0
    'Bootstrap._set_clock': [0],                # the (wall, monotonic) sample's wall half
    'Bootstrap._authenticate_composition': [1, 0],  # exactly one enum position matches; that position
    'Bootstrap._next_host_record': [0],         # time left > 0
    'Bootstrap._gate': [1],                     # one more answered current check
    'Bootstrap._session': [0],                  # the sample's wall half (M01)
    'Bootstrap._final_code': [1],               # STOPPED only at generation 1
    # Task 12b (R-12b-4): ARGV['PROXY'][1], the proxy program's pin path; Task 16b-1 moved it into the policy builder
    # GATE and MEASURE share.
    'Bootstrap._proxy_policy': [1],
    'main': [1],                                # PID 1
    'LinuxBootstrapCalls.syscall': [0],         # libc syscall(2) returns -1 with errno set on failure
    'LinuxBootstrapCalls.read_file': [1],       # one byte past the limit proves it exceeded
}
# The bootstrap names no audit, netlink, seccomp or prctl value and never forks or execs (global constraint: no fork
# after install; the bootstrap is the registered audit receiver).
BOOTSTRAP_FORBIDDEN_PREFIXES = INIT_FORBIDDEN_PREFIXES
BOOTSTRAP_FORBIDDEN_CALLS = ('fork', 'forkpty', 'execv', 'execve', 'execvp', 'posix_spawn', 'spawnv', 'system',
                             'popen', 'Popen', 'clone')

# Stage 2 Task 12 (contract S7): guest/serial_frames.py holds no Linux value. Its protocol values, each cited to S7.
SERIAL_FRAMES_PROTOCOL_LITERALS = {
    'HEADER_BYTES': (9, 'contract S7: the 4-byte magic AB2S, one kind byte and a 4-byte big-endian length'),
    'RECORD_LIMIT': (131072, 'contract S7: a body is 1..131072 bytes, the handoff limit (BOOTSTRAP_HANDOFF_LIMIT)'),
    'WRITE_LIMIT_MS': (2000, 'contract S7: a whole record is written within 2000 ms of the write\'s start'),
    'SAFE_INTEGER': (9007199254740991, 'JSON safe-integer bound (2**53 - 1) of the M1 codec, shared with Swift'),
    'POLL_SLICE_MS': (50, 'one poll slice: a waiting caller looks at other state (a latched terminal) between slices'),
    'READ_CHUNK': (65536, 'the largest single read of the serial channel'),
    'GUEST_KINDS': ({'READY': 0x80, 'RECEIVER_REQUEST': 0x81, 'HANDOFF': 0x82, 'MEASUREMENT': 0x83, 'TERMINAL': 0x84,
                     'PROBE_RESULTS': 0x85}, 'contract S7 guest kinds; 0x85 PROBE_RESULTS is the record scan X15 allows'),
    'HOST_KINDS': ({'INIT': 0x01, 'CHALLENGE': 0x02, 'RECEIVER_REPLY': 0x03, 'STOP': 0x04}, 'contract S7 host kinds'),
}
SERIAL_FRAMES_STRUCTURAL = {
    'MAGIC': "b'AB2S'",
    'HEADER': "'>4sBI'",
    'READY': "GUEST_KINDS['READY']", 'RECEIVER_REQUEST': "GUEST_KINDS['RECEIVER_REQUEST']",
    'HANDOFF': "GUEST_KINDS['HANDOFF']", 'MEASUREMENT': "GUEST_KINDS['MEASUREMENT']",
    'TERMINAL': "GUEST_KINDS['TERMINAL']", 'PROBE_RESULTS': "GUEST_KINDS['PROBE_RESULTS']",
    'INIT': "HOST_KINDS['INIT']", 'CHALLENGE': "HOST_KINDS['CHALLENGE']",
    'RECEIVER_REPLY': "HOST_KINDS['RECEIVER_REPLY']", 'STOP': "HOST_KINDS['STOP']",
    'ALL_KINDS': 'frozenset(GUEST_KINDS.values()) | frozenset(HOST_KINDS.values())',
}
SERIAL_FRAMES_IMPORTS = ('json', 'struct', 'threading', 'MappingProxyType')
SERIAL_FRAMES_FUNCTION_IMPORTS = {'OsSerialIO.__init__': ('os', 'select')}
SERIAL_FRAMES_BODY_INTS = {
    '_integer': [10],                           # decimal digits
    'body_value': [0],                          # a body is 1.. bytes
    '_header': [0],                             # a length is 1..
    '_now': [2, 1, 0, 1, 1],                    # a (wall, monotonic) pair; its monotonic half, >= 0
    '_bound': [0],                              # a positive bound
    'write_record': [0, 0, 0],                  # bytes sent so far; time left; a write's count
    'RecordReader.ready': [0],                  # a non-negative poll timeout
    'RecordReader._exact': [0],                 # time left
    'RecordTransport.exchange': [0, 1],         # time left; the reply's body
}

# Stage 2 Task 16a (contract S11; scan X1; rulings S2-R59, S2-R60): guest/measure.py, the fixed measurement mode. It
# spells no Linux value: it makes no syscall, and its native steps use Python's own os and select names. Its procfs reads
# parse R13 text formats, cited where parsed to the linux-6.8 lines an independent transcription gave (ruling S2-R62;
# contract S11's R13 rows); no numeric define is among them. The serial records module is handed in (S2-R63 m9). Every
# module-level name is exactly one entry of these tables.
MEASURE_POLICY_LITERALS = {
    '_PROTOCOL_VERSION': (1, 'contract S7 and S11: every MEASUREMENT record body carries version 1'),
    '_SAFE_INTEGER': (9007199254740991, 'JSON safe-integer bound (2**53 - 1) of the serial records and the record v1 rule'),
    '_SMALL_FILE_LIMIT': (65536, 'read bound of each small /proc text the items read, as LinuxBindings.read_file\'s '
                                 'default limit and the bootstrap\'s own _SMALL_FILE_LIMIT'),
    '_CONFIG_LIMIT': (1048576, 'read bound of /proc/config.gz (M26), well above a gzip-compressed kernel config'),
    '_CONFIG_TEXT_LIMIT': (4194304, 'inflate bound of the config text in /proc/config.gz (M26); more is CONFIG_DENIED'),
    '_GZIP_WBITS': (31, 'zlib (not Linux): 16 + MAX_WBITS 15 selects the gzip wrapper for zlib.decompressobj (M26)'),
    '_LITERAL_LIMIT': (256, 'contract S11 record v1 rule: a literal is at most 256 bytes (MeasurementItem twin)'),
    '_LIST_LIMIT': (256, 'contract S11 record v1 rule: an array holds at most 256 items (MeasurementItem twin)'),
    '_OBJECT_LIMIT': (64, 'contract S11 record v1 rule: an object holds at most 64 keys (MeasurementItem twin)'),
    '_DEPTH_LIMIT': (4, 'contract S11 record v1 rule: values nest at most 4 deep (MeasurementItem twin)'),
}
MEASURE_STRUCTURAL = {
    '_ITEM_IDS': '(' + ', '.join("'M%02d'" % n for n in range(1, 29)) + ')',
    '_STATUS': "'/proc/self/status'",
    '_MOUNTINFO': "'/proc/self/mountinfo'",
    '_PID_MAX': "'/proc/sys/kernel/pid_max'",
    '_LOGINUID': "'/proc/self/loginuid'",
    '_SESSIONID': "'/proc/self/sessionid'",
    '_ROUTES': "(('ipv4', '/proc/net/route', '_routes4'), ('ipv6', '/proc/net/ipv6_route', '_routes6'))",
    '_CONFIG_GZ': "'/proc/config.gz'",
    '_FD_DIRECTORY': "'/proc/self/fd'",
    '_FD_LINK': "'/proc/self/fd/'",
    '_FDINFO': "'/proc/self/fdinfo/'",
    '_MOUNT_POINTS': "(('root', '/'), ('dev', '/dev'), ('run', '/run'), ('crash', '/run/acceptance/crash'))",
    '_SECCOMP_FIELDS': "(('seccomp', 'Seccomp'), ('seccompFilters', 'Seccomp_filters'))",
    '_CAPABILITY_FIELDS': ("(('capInh', 'CapInh'), ('capPrm', 'CapPrm'), ('capEff', 'CapEff'), ('capBnd', 'CapBnd'), "
                           "('capAmb', 'CapAmb'))"),
    '_UNREPRESENTABLE': "'UNREPRESENTABLE'",
    '_FORBIDDEN_KEYS': "frozenset(('pid', 'ppid', 'tid'))",
    '_LITERAL': "re.compile('[A-Za-z0-9_.:/+-]*')",
    '_PROC_PID': "re.compile('/proc/[0-9]')",
    '_KEY': "re.compile('[A-Za-z][A-Za-z0-9_]{0,63}')",
    '_FAILURE_NAME': "re.compile('[A-Za-z_][A-Za-z0-9_]{0,63}')",
    '_TOKEN': "re.compile('[A-Za-z0-9_.:+-]{1,256}')",
    '_DECIMAL': "re.compile('0|[1-9][0-9]{0,19}')",
    '_CAPABILITY_HEX': "re.compile('[0-9a-f]{16,}')",
    '_DEVICE': "re.compile('(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9})')",
    '_FIELD_NAME': "re.compile('([a-z_]+):')",
    # Task 16b-1: the record the measurement composition runs before (S2-R67 R8), M20, and the composition's items.
    '_COMPOSED_FROM': "'M06'",
    '_ITEMS': ("{'M01': _m01, 'M02': _m02, 'M03': _m03, 'M04': _m04, 'M05': _m05, 'M16': _m16, 'M17': _m17, "
               "'M19': _m19, 'M20': _m20, 'M23': _m23, 'M26': _m26}"),
    # Task 23 (ruling S2-R107 D12 B): M13's cleanup outcomes outside the failure-kind vocabulary (no int, no Linux
    # value); Task 23b (S2-R111 m6) dropped the four-token _STOP_OUTCOMES for _FAILURE_NAME's rule.
    '_STOP_UNCLASSIFIED': "'STOP_UNCLASSIFIED'",
    '_COMPOSED_ITEMS': ("{'M06': _m06, 'M07': _m07, 'M08': _m08, 'M09': _m09, 'M10': _m10, 'M11': _m11, "
                        "'M12': _m12, 'M13': _m13, 'M14': _m14, 'M15': _m15, 'M18': _m18, 'M21': _m21, "
                        "'M22': _m22, 'M25': _m25}"),
}
MEASURE_IMPORTS = ('dataclass', 'hashlib', 're')
MEASURE_FUNCTION_IMPORTS = {'LinuxMeasureCalls.__init__': ('os', 'select'), '_m26': ('zlib',)}
# Every port call (ports.calls, self._calls, ports.probe) and native step (os_api, select_api) of each function, in
# source order, with its arguments unparsed: which /proc text each item reads under which bound, and the two native
# steps.
MEASURE_PORT_CALLS = {
    'LinuxMeasureCalls.epoll_fdinfo': [('pipe', ()), ('epoll', ()),
                                       ('read_file', ('_FDINFO + str(descriptor)', '_SMALL_FILE_LIMIT')),
                                       ('readlink', ('_FD_LINK + str(descriptor)',)), ('close', ('read_end',)),
                                       ('close', ('write_end',))],
    'LinuxMeasureCalls.listdir_dup': [('open', ('_FD_DIRECTORY',
                                                'os_api.O_RDONLY | os_api.O_DIRECTORY | os_api.O_CLOEXEC')),
                                      ('dup', ('directory',)), ('close', ('reserved',)), ('listdir', ('directory',)),
                                      ('close', ('directory',)), ('fstat', ('reserved',))],
    '_m02': [('read_file', ('_STATUS', '_SMALL_FILE_LIMIT'))],
    '_m03': [('read_file', ('_MOUNTINFO', '_SMALL_FILE_LIMIT'))],
    '_m04': [('read_file', ('_PID_MAX', '_SMALL_FILE_LIMIT'))],
    '_m05': [('read_file', ('_LOGINUID', '_SMALL_FILE_LIMIT')), ('read_file', ('_SESSIONID', '_SMALL_FILE_LIMIT'))],
    '_m16': [('epoll_fdinfo', ())],
    '_m17': [('listdir_dup', ())],
    '_m19': [('read_file', ('path', '_SMALL_FILE_LIMIT'))],
    '_m23': [('read_file', ('_STATUS', '_SMALL_FILE_LIMIT'))],
    '_m26': [('read_file', ('_CONFIG_GZ', '_CONFIG_LIMIT'))],
}
# The int constants inside each function body, in source order, exactly; none is a Linux value.
MEASURE_BODY_INTS = {
    'sanitized': [0, 1, 1],                     # the top level is depth 0; one level deeper per list or object
    '_number_file': [1],                        # the text without its trailing newline
    # linux-6.8 fs/proc_namespace.c:135-191 show_mountinfo field positions (S2-R62): major:minor at 2; at least six
    # fields before the separator and exactly three after it; id 0, parent 1, the device's two groups, root 3, point 4,
    # options 5, the optional fields from 6; then the type 0 and the superblock options 2 after ' - ' (:172).
    '_mount_rows': [2, 6, 3, 0, 1, 1, 2, 3, 4, 5, 6, 0, 2],
    '_failure': [0],                            # an errno is >= 0
    '_status': [0],                             # Task 17 m1: M06's errno is >= 0
    '_m03': [1, 1, 1, 1],                      # the top (last) row at a mount point, at '/', and the root's parent (twice)
    '_m16': [1, 0],                             # fdinfo_facts' (flags, targets) second half; the first tfd: line
    '_m17': [1, 1],                             # the directory and the reserved number are each listed once
    '_m23': [16, 16],                           # seq_put_hex_ll(.., 16) capability sets are hex (fs/proc/array.c:307)
    # Task 16b-1: positions in the composition's own rows ([name, status, ms, kind] acquisitions; [fd, class, flags]
    # waiting rows), the last PROXY spawn ([-1]) and "another thread was alive" (> 1).
    '_composed': [0],
    '_m10': [0, 1, 2],                          # Task 16b-2: a barrier row's [status, ms, kind]
    '_m11': [1, 1, 0, 1, 0, 1],                 # a health row's [by, interval] and a lock row's name and counts
    '_m12': [0, 1, 2, 3],
    '_m15': [0, 1, 2, 3],
    '_m18': [1],
    '_m21': [1],
    'main': [0],                                # returns 0 once all 28 records are sent
}
# The measurement forks, execs and spawns nothing, makes no syscall or ioctl, derives no key and never composes or
# admits (contract S11: no path to admission).
MEASURE_FORBIDDEN_CALLS = ('fork', 'forkpty', 'execv', 'execve', 'execvp', 'posix_spawn', 'spawnv', 'system', 'popen',
                           'Popen', 'clone', 'syscall', 'ioctl', 'derive_channel_key', 'compose_bootstrap_v1',
                           'qualify_topology_authority', 'begin', 'host_current', 'admit_topology')


def _coverage():
    data = json.loads(COVERAGE_V2.read_bytes())
    return data, {r['id']: r['value'] for r in data['records']}


def _scoped_nodes(tree):
    """[(qualname, node)] for every node; qualname is the innermost enclosing class/function path, '<module>' at top."""
    out = []

    def visit(node, stack):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            stack = stack + [node.name]
        out.append(('.'.join(stack) or '<module>', node))
        for child in ast.iter_child_nodes(node):
            visit(child, stack)
    visit(tree, [])
    return out


def _source_order(nodes):
    return sorted(nodes, key=lambda n: (n.lineno, n.col_offset))


def _int_constants(node):
    """Every int constant in NODE's subtree, in source order."""
    return [n.value for n in _source_order(n for n in ast.walk(node)
                                           if isinstance(n, ast.Constant) and type(n.value) is int)]


def _eval_int(node):
    """Int literal, negated int literal, or OR of those, else None (R15: unary minus is folded, never skipped)."""
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        value = _eval_int(node.operand)
        return None if value is None else -value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left, right = _eval_int(node.left), _eval_int(node.right)
        return None if left is None or right is None else left | right
    return None


def _syscall_calls(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None
            if name == 'syscall':
                yield node


def _function(tree, name):
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)


# Stage 2 Task 10: a C integer literal token (with its suffix), and a line that is exactly an object-like #define of one.
_C_INT = re.compile(r'\b(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*\b')
_C_LITERAL_DEFINE = re.compile(r'[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*[ \t]*')


def _c_code(path):
    """The C source at PATH without comments and with every string and character literal emptied; a block comment
    keeps its newlines, so the line structure stays."""
    text, out, i = path.read_text(encoding='ascii'), [], 0
    while i < len(text):
        if text.startswith('/*', i):
            end = text.index('*/', i + 2)
            out.append(' ' + '\n' * text.count('\n', i, end))
            i = end + 2
        elif text.startswith('//', i):
            end = text.find('\n', i)
            i = len(text) if end < 0 else end
        elif text[i] in '"\'':
            j = i + 1
            while text[j] != text[i]:
                j += 2 if text[j] == '\\' else 1
            out.append(text[i] * 2)
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return ''.join(out)


def _c_syscall_args(code):
    """The argument texts of every my_syscallN(...) call in CODE, split at top-level commas."""
    calls = []
    for match in re.finditer(r'\bmy_syscall[0-6]\s*\(', code):
        depth, start, i, args = 1, match.end(), match.end(), []
        while depth:
            depth += {'(': 1, ')': -1}.get(code[i], 0)
            if code[i] == ',' and depth == 1:
                args.append(code[start:i].strip())
                start = i + 1
            i += 1
        args.append(code[start:i - 1].strip())
        calls.append(args)
    return calls


class CodeBindingTests(unittest.TestCase):
    """Binds the Linux ABI literals of the guest Python modules (confinement.py, proxy.py, storage.py, topology.py;
    intake.py and protocol.py carry none) and of the guest probe catalogue tests/guest/confinement_probe.py (Task 10)
    to the committed coverage v2, or to an explicit POLICY_LITERALS (probe: PROBE_POLICY_LITERALS) entry.
    bootstrap_reference_test checks the committed event reference JSON against the Linux headers. Task 11 binds the
    event-constant literals of guest/topology.py here (test_topology_event_literals_match_named_symbols: every audit
    rule word, _ROUTE_GROUPS, _INOTIFY_MASK, the route, audit and netlink kinds and flags, the status mask, the
    overflow bits and the 'c00000b7' arch text), and CoverageTests checks every id shared with the event reference
    has the same value. Syscall numbers are bound here (ruling R14). Stage 2 Task 5 binds the native storage port's
    constants, open flags and fchmodat2 site in guest/storage.py (STORAGE_PORT_*). Stage 2 Task 6 binds the native
    topology port's open flags (TOPOLOGY_ABI_CONSTANTS), its one flag set, its one open call and the ints of the port
    and device source bodies in guest/topology.py (TOPOLOGY_PORT_*). Stage 2 Task 7 binds the Node runtime kind
    classifier in guest/confinement.py: its anonymous-inode links, pipe link form and access modes (NODE_RUNTIME_*).
    Stage 2 Task 10 binds the probe fork path's helper exits (PROBE_HELPER_*), every integer literal of the helper
    sample C sources under tests/fixtures/src (HELPER_SOURCE_DEFINES) and every constant of the AArch32 sample
    generator appliance/make_aarch32_sample.py (AARCH32_SAMPLE_LITERALS; EM_ARM and the AArch32 __NR_getpid are
    R13_LITERALS, scan X37). Stage 2 Task 11 binds the appliance init guest/init.py (INIT_*): its open, mount,
    termios (TCSAFLUSH and the cfmakeraw bits), socket, SIOCSIFFLAGS/IFF_UP and reboot values, the struct ifreq
    layout, its three syscall sites and every port call of the boot.

    Known uncovered ABI surface (ruling R13), deliberately NOT derived here: the capset structs (only divisibility of
    bytearray(24) by _LINUX_CAPABILITY_U32S_3 is checked; the 12-byte element size is not derivable), struct
    sock_fprog, the struct layouts of tests/guest/confinement_probe.py (iovec, user_msghdr, cmsghdr, sockaddr_un,
    sockaddr_vm, sockaddr_in, sockaddr_in6 and the capset header and data: recorded with a justification each in
    LAYOUT_LITERALS, Task 10), the LP64 data model (sizeof long/pointer, 64-bit syscall registers),
    socket_state SS_* values (implicit enumerators; TCP_LISTEN and RTM_DELLINK/RTM_DELADDR/RTM_DELROUTE likewise,
    bound only through R13_LITERALS, ruling P34; NLMSG_HDRLEN, a sizeof, likewise, ruling P62),
    and kernel text formats and behaviour (procfs field positions and number bases, the audit record text, inotify
    watch descriptor numbering, syscall success return values).
    """

    @classmethod
    def setUpClass(cls):
        cls.cov, cls.V = _coverage()
        V = cls.V
        cls.nr_by_value = {v: k for k, v in V.items() if k.startswith('__NR_')}
        assert len(cls.nr_by_value) == sum(1 for k in V if k.startswith('__NR_'))
        cls.trees = {name: ast.parse((GUEST / name).read_text())
                     for name in ('confinement.py', 'topology.py', EVENT_PORT_FILE, STORAGE_FILE, INIT_FILE,
                                  BOOTSTRAP_FILE, SERIAL_FRAMES_FILE)}
        cls.trees[PROBE_FILE] = ast.parse(PROBE_PATH.read_text())
        cls.trees[PROBE_FIXTURES_FILE] = ast.parse(PROBE_FIXTURES_PATH.read_text())
        cls.scoped = {name: _scoped_nodes(ast.parse((GUEST / name).read_text())) for name in GUEST_MODULES}
        cls.scoped[PROBE_FILE] = _scoped_nodes(cls.trees[PROBE_FILE])
        cls.scoped[PROBE_FIXTURES_FILE] = _scoped_nodes(cls.trees[PROBE_FIXTURES_FILE])
        decl = next(r['declaration'] for r in cls.cov['records'] if r['id'] == 'seccomp_data.args')
        cls.args_count = int(re.search(r'args\[(\d+)\]', decl).group(1))
        cls.stride = (V['seccomp_data.sizeof'] - V['seccomp_data.args']) // cls.args_count
        cls.word = V['seccomp_data.arch'] - V['seccomp_data.nr']
        cls.op_ld = V['BPF_LD'] | V['BPF_W'] | V['BPF_ABS']
        cls.op_ret = V['BPF_RET'] | V['BPF_K']
        cls.op_jeq = V['BPF_JMP'] | V['BPF_JEQ'] | V['BPF_K']
        cls.op_and = V['BPF_ALU'] | V['BPF_AND'] | V['BPF_K']
        cls.sock_mask = ~(V['SOCK_CLOEXEC'] | V['SOCK_NONBLOCK']) & 0xffffffff
        cls.rets = {V['SECCOMP_RET_KILL_PROCESS'], V['SECCOMP_RET_ALLOW'], V['SECCOMP_RET_ERRNO'] | V['EPERM']}
        cls.offsets = {V['seccomp_data.nr'], V['seccomp_data.arch']}
        for i in range(cls.args_count):
            for w in (0, cls.word):
                cls.offsets.add(V['seccomp_data.args'] + i * cls.stride + w)

    def values(self, symbols):
        return {self.V[s] for s in symbols}

    def resolve(self, name):
        """Value of a POLICY_LITERALS, R13_LITERALS or coverage v2 name; a name missing from all three fails."""
        if name in POLICY_LITERALS:
            return POLICY_LITERALS[name][0]
        if name in R13_LITERALS:
            return R13_LITERALS[name][0]
        self.assertTrue(name in self.V, f'{name}: symbol absent from coverage v2')
        return self.V[name]

    def covered(self, name):
        """The coverage v2 value of NAME, which must be a coverage symbol (never a policy or R13 name)."""
        self.assertIn(name, self.V, f'{name}: symbol absent from coverage v2')
        return self.V[name]

    def resolve_at(self, key, name):
        """resolve(NAME), or a PROBE_POLICY_LITERALS value, which only a PROBE_FILE site may name."""
        if name in PROBE_POLICY_LITERALS:
            self.assertEqual(key[0], PROBE_FILE, (key, name, 'probe policy literal outside the probe'))
            return PROBE_POLICY_LITERALS[name][0]
        return self.resolve(name)

    def policy_at(self, key, name):
        """A POLICY_LITERALS value, or at a PROBE_FILE site a PROBE_POLICY_LITERALS value; nothing else."""
        if name in POLICY_LITERALS:
            return POLICY_LITERALS[name][0]
        self.assertIn(name, PROBE_POLICY_LITERALS, (key, name))
        return self.resolve_at(key, name)

    def nodes(self, fname, qual, kind):
        """Nodes of type KIND whose innermost enclosing qualname in FNAME is QUAL, in source order."""
        return _source_order(n for q, n in self.scoped[fname] if q == qual and isinstance(n, kind))

    def compares(self, fname, qual, lefts):
        """[(operator, comparator)] in source order for every Compare in QUAL whose left operand unparses to one of
        LEFTS. comparator is the folded tuple of ints, or None when it is not an int literal or tuple of them."""
        out = []
        for node in self.nodes(fname, qual, ast.Compare):
            if ast.unparse(node.left) not in lefts:
                continue
            self.assertEqual(len(node.ops), 1, (fname, qual, ast.unparse(node)))
            comparator = node.comparators[0]
            elements = comparator.elts if isinstance(comparator, ast.Tuple) else [comparator]
            folded = tuple(_eval_int(e) for e in elements)
            out.append((type(node.ops[0]).__name__, None if None in folded else folded))
        return out

    # --- layout-derived facts -------------------------------------------------------------------------------------
    def test_seccomp_data_layout_derivations(self):
        V = self.V
        self.assertEqual(self.args_count, 6)
        self.assertEqual((V['seccomp_data.sizeof'] - V['seccomp_data.args']) % self.args_count, 0)
        self.assertEqual(self.stride, 8)
        self.assertEqual(self.stride, 2 * self.word)
        # confinement.py: len(args)>6 in NativeBindings.syscall
        counts = [c.comparators[0].value for c in ast.walk(self.trees['confinement.py']) if isinstance(c, ast.Compare)
                  and isinstance(c.left, ast.Call) and isinstance(c.left.func, ast.Name) and c.left.func.id == 'len'
                  and isinstance(c.left.args[0], ast.Name) and c.left.args[0].id == 'args'
                  and isinstance(c.ops[0], ast.Gt)]
        self.assertEqual(counts, [self.args_count])

    def test_sock_filter_layout_matches_pack_format_and_jump_bounds(self):
        V = self.V
        code_sz, jt_sz = V['sock_filter.jt'] - V['sock_filter.code'], V['sock_filter.jf'] - V['sock_filter.jt']
        jf_sz, k_sz = V['sock_filter.k'] - V['sock_filter.jf'], V['sock_filter.sizeof'] - V['sock_filter.k']
        self.assertEqual((code_sz, jt_sz, jf_sz, k_sz), (2, 1, 1, 4))
        # filter_bytes packs '<HBBI' (u16 code, u8 jt, u8 jf, u32 k); prove it lands fields at the covered offsets.
        raw = confinement.filter_bytes(((0xAAAA, 0xBB, 0xCC, 0xDDEEFF11),))
        self.assertEqual(len(raw), V['sock_filter.sizeof'])
        self.assertEqual(int.from_bytes(raw[V['sock_filter.code']:V['sock_filter.jt']], 'little'), 0xAAAA)
        self.assertEqual(raw[V['sock_filter.jt']], 0xBB)
        self.assertEqual(raw[V['sock_filter.jf']], 0xCC)
        self.assertEqual(int.from_bytes(raw[V['sock_filter.k']:], 'little'), 0xDDEEFF11)
        # the 0 <= jt <= 255 check in build_filter: 255 is the u8 maximum derived from the jt/jf field width.
        fn = _function(self.trees['confinement.py'], 'build_filter')
        bounds = [n for n in ast.walk(fn) if isinstance(n, ast.Compare) and len(n.ops) == 2]
        self.assertEqual(len(bounds), 2)
        for n in bounds:
            lo, hi = n.left.value, n.comparators[1].value
            self.assertEqual(lo, POLICY_LITERALS['LOWER_BOUND_ZERO'][0])
            self.assertEqual(hi, 2 ** (8 * jt_sz) - 1)
            self.assertEqual(hi, 2 ** (8 * jf_sz) - 1)
        for ins in confinement.build_filter('PROXY'):
            self.assertLessEqual(ins[1], 2 ** (8 * jt_sz) - 1)
            self.assertLessEqual(ins[2], 2 ** (8 * jf_sz) - 1)

    def test_program_length_bounds_use_bpf_maxinsns(self):
        tree = self.trees['confinement.py']
        for fname in ('build_filter', 'install_seccomp'):
            ints = [c.value for n in ast.walk(_function(tree, fname)) if isinstance(n, ast.Compare)
                    for c in [n.left] + n.comparators if isinstance(c, ast.Constant) and type(c.value) is int]
            big = [v for v in ints if v > 255]
            self.assertEqual(big, [self.V['BPF_MAXINSNS']], fname)
        install = _function(tree, 'install_seccomp')
        flag_cmp = [n.comparators[0].value for n in ast.walk(install) if isinstance(n, ast.Compare)
                    and isinstance(n.left, ast.Name) and n.left.id == 'flags']
        self.assertEqual(flag_cmp, [self.V['SECCOMP_FILTER_FLAG_TSYNC']])
        self.assertEqual(self.V['BPF_MAXINSNS'], 4096)

    # --- build_filter ---------------------------------------------------------------------------------------------
    def programs(self):
        self.assertEqual(set(confinement.UIDS), {'CONTROLLER', 'BROWSER', 'VERIFIER', 'PROXY'})
        return {role: confinement.build_filter(role) for role in confinement.UIDS}

    def test_filter_opcodes_and_returns_are_covered(self):
        ops = {self.op_ld, self.op_ret, self.op_jeq, self.op_and}
        for role, program in self.programs().items():
            for i, (code, jt, jf, k) in enumerate(program):
                self.assertIn(code, ops, (role, i))
                if code == self.op_ret:
                    self.assertIn(k, self.rets, (role, i))
                    self.assertEqual((jt, jf), (0, 0))
                if code in (self.op_ld, self.op_and):
                    self.assertEqual((jt, jf), (0, 0))
            self.assertEqual(program[-1][0], self.op_ret)

    def walk(self, program):
        """Yield (index, instruction, loaded_offset, masked)."""
        offset, masked = None, False
        for i, ins in enumerate(program):
            yield i, ins, offset, masked
            if ins[0] == self.op_ld:
                offset, masked = ins[3], False
            elif ins[0] == self.op_and:
                masked = True

    def test_filter_comparisons_are_covered_per_loaded_field(self):
        V = self.V
        nr_values = set(self.nr_by_value)
        zero, high_zero = POLICY_LITERALS['NR_MASKED_CLEAN'][0], POLICY_LITERALS['HIGH_WORD_ZERO'][0]
        arg_low = {}
        for i in range(self.args_count):
            arg_low[V['seccomp_data.args'] + i * self.stride] = i
        arg_high = {V['seccomp_data.args'] + i * self.stride + self.word for i in range(self.args_count)}
        for role, program in self.programs().items():
            for i, (code, jt, jf, k), offset, masked in self.walk(program):
                where = (role, i)
                if code == self.op_ld:
                    self.assertIn(k, self.offsets, where)
                elif code == self.op_and:
                    if offset == V['seccomp_data.nr']:
                        self.assertEqual(k, POLICY_LITERALS['NR_HIGH_BITS_MASK'][0], where)
                    else:
                        self.assertIn(offset, arg_low, where)
                        self.assertEqual(k, self.sock_mask, where)
                elif code == self.op_jeq:
                    if offset == V['seccomp_data.arch']:
                        self.assertEqual(k, V['AUDIT_ARCH_AARCH64'], where)
                    elif offset == V['seccomp_data.nr'] and masked:
                        self.assertEqual(k, zero, where)
                    elif offset == V['seccomp_data.nr']:
                        self.assertIn(k, nr_values, where)
                    elif offset in arg_high:
                        self.assertEqual(k, high_zero, where)
                    else:
                        self.assertIn(offset, arg_low, where)
                        self.assertIn(k, self.arg_allowed(program, i, arg_low[offset], masked), where)

    def reach(self, program, start):
        seen, todo = set(), [start]
        while todo:
            i = todo.pop()
            if i in seen:
                continue
            seen.add(i)
            code, jt, jf, _ = program[i]
            if code == self.op_ret:
                continue
            todo.extend([i + 1 + jt, i + 1 + jf] if code == self.op_jeq else [i + 1])
        return seen

    def arg_allowed(self, program, index, arg_index, masked):
        """Values a comparison on args[arg_index] may take: ARG_SYMBOLS of every syscall whose filter branch reaches it,
        each named ARG_COMBINATIONS OR for that syscall argument, plus the named flag/protocol/NNP policy scalars.
        (Secondary check; the exact program comparison is authoritative.)"""
        allowed = {POLICY_LITERALS[n][0] for n in ('PROTOCOL_DEFAULT', 'SECCOMP_NO_FLAGS', 'NNP_ENABLE')}
        owners = 0
        for j, (code, jt, jf, k), offset, m in self.walk(program):
            if code == self.op_jeq and offset == self.V['seccomp_data.nr'] and not m and jt and j + 1 + jt != len(program) - 1:
                if index in self.reach(program, j + 1 + jt):
                    owners += 1
                    sym = self.nr_by_value[k]
                    allowed |= self.values(ARG_SYMBOLS.get(sym, {}).get(arg_index, ()))
                    for names in ARG_COMBINATIONS.get(sym, {}).get(arg_index, ()):
                        self.assertLessEqual(names, ARG_SYMBOLS[sym][arg_index], (sym, arg_index))
                        combined = 0
                        for value in self.values(names):
                            combined |= value
                        allowed.add(combined)
        self.assertGreater(owners, 0, ('compare unreachable from any syscall branch', index))
        return allowed

    def expected_program(self, role):
        """Symbolic classic-BPF program for ROLE, resolved only from coverage values and named policy literals,
        assembled independently of guest/confinement.py."""
        V, P = self.V, {k: v for k, (v, _) in POLICY_LITERALS.items()}
        NR, ARCH = V['seccomp_data.nr'], V['seccomp_data.arch']
        lo = lambda i: V['seccomp_data.args'] + i * self.stride
        hi = lambda i: lo(i) + self.word
        nrv = lambda name: V['__NR_' + name]
        ALLOW, KILL, ERR = V['SECCOMP_RET_ALLOW'], V['SECCOMP_RET_KILL_PROCESS'], V['SECCOMP_RET_ERRNO'] | V['EPERM']
        code, labels, jumps = [], {}, []
        ld = lambda off: code.append((self.op_ld, 0, 0, off))
        ret = lambda k: code.append((self.op_ret, 0, 0, k))
        mask = lambda k: code.append((self.op_and, 0, 0, k))
        lab = lambda n: labels.__setitem__(n, len(code))

        def eq(k, yes=None, no=None):
            jumps.append((len(code), yes, no))
            code.append((self.op_jeq, 0, 0, k))
        req = lambda k: eq(k, no='deny')
        ld(ARCH); eq(V['AUDIT_ARCH_AARCH64'], yes='native'); ret(KILL)
        lab('native'); ld(NR); mask(P['NR_HIGH_BITS_MASK']); eq(P['NR_MASKED_CLEAN'], yes='syscall'); ret(KILL)
        lab('syscall'); ld(NR)
        for sym in DENY_SYMBOLS_BY_ROLE[role]:
            eq(V[sym], yes='deny')
        eq(nrv('socket'), yes='socket'); eq(nrv('socketpair'), yes='socket'); eq(nrv('prctl'), yes='prctl')
        eq(nrv('seccomp'), yes='seccomp'); ret(ALLOW)
        lab('prctl'); ld(hi(0)); req(P['HIGH_WORD_ZERO']); ld(lo(0))
        for name in ('PR_SET_KEEPCAPS', 'PR_SET_SECUREBITS'):
            eq(V[name], yes='deny')
        eq(V['PR_SET_NO_NEW_PRIVS'], yes='nnp'); eq(V['PR_SET_DUMPABLE'], yes='dumpable')
        eq(V['PR_CAP_AMBIENT'], yes='ambient'); eq(V['PR_SET_SECCOMP'], yes='inner'); ret(ALLOW)
        lab('nnp'); ld(hi(1)); req(P['HIGH_WORD_ZERO']); ld(lo(1)); req(P['NNP_ENABLE']); ret(ALLOW)
        lab('dumpable'); ld(hi(1)); req(P['HIGH_WORD_ZERO']); ld(lo(1)); req(V['SUID_DUMP_DISABLE']); ret(ALLOW)
        lab('ambient'); ld(hi(1)); req(P['HIGH_WORD_ZERO']); ld(lo(1)); eq(V['PR_CAP_AMBIENT_RAISE'], yes='deny'); ret(ALLOW)
        lab('inner'); ld(hi(1)); req(P['HIGH_WORD_ZERO']); ld(lo(1)); req(V['SECCOMP_MODE_FILTER']); ret(ALLOW)
        lab('seccomp'); ld(hi(0)); req(P['HIGH_WORD_ZERO']); ld(lo(0)); req(V['SECCOMP_SET_MODE_FILTER'])
        ld(hi(1)); req(P['HIGH_WORD_ZERO']); ld(lo(1))
        for names in SECCOMP_FLAG_NAMES_BY_ROLE[role]:
            flags = 0
            for name in names:
                flags |= self.resolve(name)
            eq(flags, yes='allow')
        ret(ERR)
        lab('socket')
        for i in range(3):
            ld(hi(i)); req(P['HIGH_WORD_ZERO'])
        ld(lo(0)); eq(V['AF_UNIX'], yes='unix'); eq(V['AF_INET'], yes='ip'); eq(V['AF_INET6'], yes='ip')
        if role == 'PROXY':
            eq(V['AF_VSOCK'], yes='vsock')
        ret(ERR)
        lab('unix'); ld(lo(2)); req(P['PROTOCOL_DEFAULT']); ld(lo(1)); mask(self.sock_mask)
        for name in ('SOCK_STREAM', 'SOCK_DGRAM', 'SOCK_SEQPACKET'):
            eq(V[name], yes='allow')
        ret(ERR)
        # Task 8c (C6, owner decision 2026-11-20): BROWSER alone may also name IPPROTO_TCP, and only for SOCK_STREAM.
        lab('ip'); ld(lo(2))
        if role == 'BROWSER':
            eq(V['IPPROTO_TCP'], yes='ip-tcp')
        req(P['PROTOCOL_DEFAULT']); ld(lo(1)); mask(self.sock_mask)
        eq(V['SOCK_STREAM'], yes='allow'); eq(V['SOCK_DGRAM'], yes='allow'); ret(ERR)
        if role == 'BROWSER':
            lab('ip-tcp'); ld(lo(1)); mask(self.sock_mask); eq(V['SOCK_STREAM'], yes='allow'); ret(ERR)
        if role == 'PROXY':
            lab('vsock'); ld(NR); req(nrv('socket')); ld(lo(1)); mask(self.sock_mask); req(V['SOCK_STREAM'])
            ld(lo(2)); req(P['PROTOCOL_DEFAULT'])
        lab('allow'); ret(ALLOW)
        lab('deny'); ret(ERR)
        for index, yes, no in jumps:
            ins = code[index]
            jt = labels[yes] - index + P['BPF_JUMP_BASE'] if yes is not None else 0
            jf = labels[no] - index + P['BPF_JUMP_BASE'] if no is not None else 0
            code[index] = (ins[0], jt, jf, ins[3])
        return tuple(code)

    def test_filter_equals_symbolic_expected_program_per_role(self):
        for role, program in self.programs().items():
            expected = self.expected_program(role)
            self.assertEqual(len(program), len(expected), role)
            for i, (got, want) in enumerate(zip(program, expected)):
                self.assertEqual(got, want, (role, i))

    def test_filter_deny_list_matches_named_syscalls(self):
        """24 named symbols for CONTROLLER, VERIFIER and PROXY; for BROWSER the 13 left after exactly the eleven C6
        sandbox symbols are removed, in base order. The program's deny jumps are those symbols, in that order."""
        self.assertEqual(set(DENY_SYMBOLS_BY_ROLE), set(confinement.UIDS))
        self.assertEqual((len(DENY_ORDER), len(set(DENY_ORDER))), (24, 24))
        self.assertEqual(len(BROWSER_SANDBOX_SYMBOLS), 11)
        self.assertLessEqual(BROWSER_SANDBOX_SYMBOLS, set(DENY_ORDER))
        for role, symbols in DENY_SYMBOLS_BY_ROLE.items():
            if role == 'BROWSER':
                self.assertEqual(len(symbols), 13)
                self.assertEqual(symbols, tuple(s for s in DENY_ORDER if s not in BROWSER_SANDBOX_SYMBOLS))
            else:
                self.assertEqual(symbols, DENY_ORDER, role)
        for role, program in self.programs().items():
            deny = len(program) - 1
            self.assertEqual(program[deny][3], self.V['SECCOMP_RET_ERRNO'] | self.V['EPERM'])
            got = [k for i, (code, jt, jf, k), off, masked in self.walk(program)
                   if code == self.op_jeq and off == self.V['seccomp_data.nr'] and not masked and jt and i + 1 + jt == deny]
            self.assertEqual(got, [self.V[s] for s in DENY_SYMBOLS_BY_ROLE[role]], role)

    def test_role_filter_digests_pinned(self):
        """sha256(filter_bytes(build_filter(role))) per role: E1 leaves CONTROLLER, VERIFIER and PROXY byte-identical
        and gives BROWSER its own program. VMHost.swift's role table pins the same four digests."""
        digests = {role: hashlib.sha256(confinement.filter_bytes(program)).hexdigest()
                   for role, program in self.programs().items()}
        for role in ('CONTROLLER', 'VERIFIER', 'PROXY'):
            self.assertEqual(digests[role], ROLE_FILTER_DIGESTS[role], role)
        self.assertNotIn(digests['BROWSER'], {digests[role] for role in ('CONTROLLER', 'VERIFIER', 'PROXY')})
        self.assertEqual(set(ROLE_FILTER_DIGESTS), set(confinement.UIDS))
        # Task 8c: no superseded BROWSER program is produced or pinned.
        self.assertNotIn(digests['BROWSER'], RETIRED_BROWSER_FILTER_DIGESTS)
        self.assertNotIn(ROLE_FILTER_DIGESTS['BROWSER'], RETIRED_BROWSER_FILTER_DIGESTS)
        self.assertEqual(digests['BROWSER'], ROLE_FILTER_DIGESTS['BROWSER'])

    def module_constant(self, name):
        """The value node of the single module-level assignment to NAME in guest/confinement.py."""
        found = [n.value for n in self.nodes('confinement.py', '<module>', ast.Assign)
                 if [ast.unparse(t) for t in n.targets] == [name]]
        self.assertEqual(len(found), 1, name)
        return found[0]

    def or_names(self, names):
        """OR of the POLICY_LITERALS, R13_LITERALS or coverage v2 values of NAMES."""
        value = 0
        for name in names:
            value |= self.resolve(name)
        return value

    def seccomp_flag_compares(self, program):
        """In program order, k of every comparison on the seccomp(2) flags word (args[1] low word) inside the seccomp
        dispatch branch that jumps to the ALLOW return."""
        V = self.V
        starts = [j + 1 + jt for j, (code, jt, jf, k), off, m in self.walk(program)
                  if code == self.op_jeq and off == V['seccomp_data.nr'] and not m and jt and k == V['__NR_seccomp']]
        self.assertEqual(len(starts), 1)
        branch = self.reach(program, starts[0])
        flags_word = V['seccomp_data.args'] + self.stride
        got = []
        for i, (code, jt, jf, k), off, m in self.walk(program):
            if i in branch and code == self.op_jeq and off == flags_word and not m and jt:
                self.assertEqual(program[i + 1 + jt], (self.op_ret, 0, 0, V['SECCOMP_RET_ALLOW']), i)
                got.append(k)
        return got

    def test_module_filter_constants_match_named_symbols(self):
        """guest/confinement.py BASE_DENY_SYSCALLS (24, in order), BROWSER_SANDBOX_SYSCALLS (11, in order),
        SECCOMP_FLAGS_BY_ROLE (per role) and BROWSER_TCP_PROTOCOL (Task 8c): one assertion per element, each against
        its named symbol or named OR."""
        base = self.module_constant('BASE_DENY_SYSCALLS')
        self.assertIsInstance(base, ast.Tuple)
        self.assertEqual(len(base.elts), len(DENY_ORDER))
        for index, (node, name) in enumerate(zip(base.elts, DENY_ORDER)):
            self.assertEqual(_eval_int(node), self.resolve(name), (index, name))
        sandbox = self.module_constant('BROWSER_SANDBOX_SYSCALLS')
        self.assertIsInstance(sandbox, ast.Tuple)
        self.assertEqual(set(BROWSER_SANDBOX_ORDER), BROWSER_SANDBOX_SYMBOLS)
        self.assertEqual(len(sandbox.elts), len(BROWSER_SANDBOX_ORDER))
        for index, (node, name) in enumerate(zip(sandbox.elts, BROWSER_SANDBOX_ORDER)):
            self.assertEqual(_eval_int(node), self.resolve(name), (index, name))
        flags = self.module_constant('SECCOMP_FLAGS_BY_ROLE')
        self.assertIsInstance(flags, ast.Call)
        self.assertEqual((ast.unparse(flags.func), len(flags.args), flags.keywords), ('MappingProxyType', 1, []))
        table = flags.args[0]
        self.assertIsInstance(table, ast.Dict)
        roles = [key.value if isinstance(key, ast.Constant) else None for key in table.keys]
        self.assertEqual(roles, list(confinement.UIDS))
        for role, value in zip(roles, table.values):
            self.assertIsInstance(value, ast.Tuple, role)
            names = SECCOMP_FLAG_NAMES_BY_ROLE[role]
            self.assertEqual(len(value.elts), len(names), role)
            for index, (node, combination) in enumerate(zip(value.elts, names)):
                self.assertEqual(_eval_int(node), self.or_names(combination), (role, index, combination))
        # Task 8c (C6): the BROWSER stream protocol literal is the coverage symbol IPPROTO_TCP (never a policy name).
        tcp = self.module_constant('BROWSER_TCP_PROTOCOL')
        self.assertEqual(_eval_int(tcp), self.covered('IPPROTO_TCP'))
        # The runtime objects are exactly the bound literals.
        self.assertEqual(confinement.BASE_DENY_SYSCALLS, tuple(_eval_int(n) for n in base.elts))
        self.assertEqual(confinement.BROWSER_SANDBOX_SYSCALLS, tuple(_eval_int(n) for n in sandbox.elts))
        self.assertEqual(dict(confinement.SECCOMP_FLAGS_BY_ROLE),
                         {role: tuple(_eval_int(n) for n in value.elts) for role, value in zip(roles, table.values)})
        self.assertEqual(confinement.BROWSER_TCP_PROTOCOL, _eval_int(tcp))

    def test_seccomp_flag_sets_match_named_symbols(self):
        """C6: each role's seccomp(2) flag comparisons, in program order, are exactly its named set; BROWSER's is
        {0, TSYNC, SPEC_ALLOW, TSYNC|SPEC_ALLOW} built from the two named symbols. One assertion per allowed value and
        one per brief-tested denied value (plus SPEC_ALLOW and TSYNC|SPEC_ALLOW for the other roles)."""
        tsync, spec = self.resolve('SECCOMP_FILTER_FLAG_TSYNC'), self.resolve('SECCOMP_FILTER_FLAG_SPEC_ALLOW')
        programs = self.programs()
        browser = self.seccomp_flag_compares(programs['BROWSER'])
        browser_set = (self.resolve('SECCOMP_NO_FLAGS'), tsync, spec, tsync | spec)
        self.assertEqual(len(browser), len(browser_set))
        for index, value in enumerate(browser_set):
            self.assertEqual(browser[index], value, ('BROWSER', index))
        for role, program in programs.items():
            got = self.seccomp_flag_compares(program)
            want = [self.or_names(names) for names in SECCOMP_FLAG_NAMES_BY_ROLE[role]]
            self.assertEqual(len(got), len(want), role)
            for index, value in enumerate(want):
                self.assertEqual(got[index], value, (role, index))
            denied = [self.or_names(names) for names in SECCOMP_DENIED_FLAG_NAMES]
            if role != 'BROWSER':
                denied += [spec, tsync | spec]
            for value in denied:
                self.assertNotIn(value, got, (role, value))

    def ip_protocol_compares(self, program):
        """In program order, (index, jt, jf, k) of every comparison on socket's protocol word (args[2] low word) reachable
        from the AF_INET/AF_INET6 dispatch inside the socket branch. AF_INET and AF_INET6 must share one target."""
        V = self.V
        starts = [j + 1 + jt for j, (code, jt, jf, k), off, m in self.walk(program)
                  if code == self.op_jeq and off == V['seccomp_data.nr'] and not m and jt and k == V['__NR_socket']]
        self.assertEqual(len(starts), 1)
        socket_branch = self.reach(program, starts[0])
        family_word = V['seccomp_data.args']
        targets = {j + 1 + jt for j, (code, jt, jf, k), off, m in self.walk(program)
                   if j in socket_branch and code == self.op_jeq and off == family_word and not m and jt
                   and k in (V['AF_INET'], V['AF_INET6'])}
        self.assertEqual(len(targets), 1)
        branch = self.reach(program, targets.pop())
        protocol_word = V['seccomp_data.args'] + 2 * self.stride
        return [(i, jt, jf, k) for i, (code, jt, jf, k), off, m in self.walk(program)
                if i in branch and code == self.op_jeq and off == protocol_word and not m]

    def test_ip_protocol_compares_match_named_symbols(self):
        """Task 8c (C6, owner decision 2026-11-20): per role, the protocol comparisons of the AF_INET/AF_INET6 branch,
        in program order, are exactly IP_PROTOCOL_NAMES_BY_ROLE (one assertion per value): BROWSER IPPROTO_TCP then the
        default 0, every other role the default 0 only. The default comparison is a require (false branch EPERM).
        BROWSER's IPPROTO_TCP true branch is exactly: load the type word, mask SOCK_NONBLOCK|SOCK_CLOEXEC, compare
        SOCK_STREAM to the ALLOW return, else EPERM. IPPROTO_UDP is compared by no role. ARG_SYMBOLS (role-free) admits
        IPPROTO_TCP for every role's filter; this test is what keeps it BROWSER's alone."""
        V = self.V
        allow = (self.op_ret, 0, 0, V['SECCOMP_RET_ALLOW'])
        eperm = (self.op_ret, 0, 0, V['SECCOMP_RET_ERRNO'] | V['EPERM'])
        tcp, udp, default = self.covered('IPPROTO_TCP'), self.covered('IPPROTO_UDP'), self.resolve('PROTOCOL_DEFAULT')
        self.assertEqual(set(IP_PROTOCOL_NAMES_BY_ROLE), set(confinement.UIDS))
        for role, program in self.programs().items():
            got = self.ip_protocol_compares(program)
            want = [self.or_names(names) for names in IP_PROTOCOL_NAMES_BY_ROLE[role]]
            self.assertEqual(len(got), len(want), role)
            for index, value in enumerate(want):
                self.assertEqual(got[index][3], value, (role, index))
            self.assertNotIn(udp, [k for _, _, _, k in got], role)
            for i, jt, jf, k in got:
                if k == default:
                    self.assertEqual((jt, program[i + 1 + jf]), (0, eperm), (role, i))
                    continue
                self.assertEqual((role, k), ('BROWSER', tcp), i)
                self.assertEqual(jf, 0, (role, i))
                t = i + 1 + jt
                self.assertEqual(program[t], (self.op_ld, 0, 0, V['seccomp_data.args'] + self.stride), (role, t))
                self.assertEqual(program[t + 1], (self.op_and, 0, 0, self.sock_mask), (role, t + 1))
                code, jt2, jf2, k2 = program[t + 2]
                self.assertEqual((code, jf2, k2), (self.op_jeq, 0, self.covered('SOCK_STREAM')), (role, t + 2))
                self.assertEqual(program[t + 3 + jt2], allow, (role, t + 2))
                self.assertEqual(program[t + 3], eperm, (role, t + 3))

    def test_filter_dispatch_numbers_are_the_expected_syscalls(self):
        allowed_dispatch = {'__NR_socket', '__NR_socketpair', '__NR_prctl', '__NR_seccomp'}
        for role, program in self.programs().items():
            deny = len(program) - 1
            got = {self.nr_by_value[k] for i, (code, jt, jf, k), off, masked in self.walk(program)
                   if code == self.op_jeq and off == self.V['seccomp_data.nr'] and not masked and jt and i + 1 + jt != deny}
            self.assertEqual(got, allowed_dispatch | ({'__NR_socket'} if role == 'PROXY' else set()), role)

    # --- native call sites ----------------------------------------------------------------------------------------
    def sites(self):
        for fname, tree in self.trees.items():
            for call in _syscall_calls(tree):
                yield fname, call

    def test_syscall_sites_use_covered_numbers(self):
        used = {}
        opaque = []
        for fname, call in self.sites():
            first = call.args[0] if call.args else None
            if isinstance(first, ast.Constant) and type(first.value) is int:
                self.assertIn(first.value, self.nr_by_value, (fname, call.lineno))
                used.setdefault(self.nr_by_value[first.value], set()).add(fname)
            else:
                opaque.append((fname, ast.unparse(call.func)))
        # the non-literal sites are the libc trampolines (confinement's and, Stage 2 Tasks 11 and 12, the init and
        # bootstrap ports') and the probe context's trampoline, which receive the number as a parameter
        self.assertEqual(opaque, [('confinement.py', 'self._libc.syscall'), (INIT_FILE, 'self._libc.syscall'),
                                  (BOOTSTRAP_FILE, 'self._libc.syscall'), (PROBE_FILE, 'self.port.b.syscall')])
        self.assertEqual({k: frozenset(v) for k, v in used.items()}, SYSCALL_SITES)

    def site_table(self):
        """(file, qualname, ordinal) -> (call node, nr symbol), over calls whose number is an int literal."""
        found = {}
        for fname, tree in self.trees.items():
            per_func = {}

            def visit(node, stack):
                if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
                    stack = stack + [node.name]
                if isinstance(node, ast.Call) and node in all_calls:
                    first = node.args[0] if node.args else None
                    if isinstance(first, ast.Constant) and type(first.value) is int:
                        per_func.setdefault('.'.join(stack), []).append(node)
                for child in ast.iter_child_nodes(node):
                    visit(child, stack)
            all_calls = set(_syscall_calls(tree))
            visit(tree, [])
            for qual, calls in per_func.items():
                for n, call in enumerate(sorted(calls, key=lambda c: (c.lineno, c.col_offset))):
                    # An uncovered number fails here as an assertion, never as a KeyError (Task 10).
                    self.assertIn(call.args[0].value, self.nr_by_value, (fname, qual, n, call.lineno))
                    found[(fname, qual, n)] = (call, self.nr_by_value[call.args[0].value])
        return found

    def test_per_site_table_keys_and_numbers_match_the_code_exactly(self):
        found = self.site_table()
        self.assertEqual(set(found), set(SITE_ARGS))
        for key, (call, sym) in found.items():
            self.assertEqual(sym, SITE_ARGS[key][0], key)
        derived = {}
        for (fname, _, _), (nr, *_) in SITE_ARGS.items():
            derived.setdefault(nr, set()).add(fname)
        self.assertEqual({k: frozenset(v) for k, v in derived.items()}, SYSCALL_SITES)

    def test_syscall_flag_arguments_decompose_into_covered_symbols(self):
        checked = 0
        for key, (call, sym) in self.site_table().items():
            expected = SITE_ARGS[key][1]
            literal = {i: _eval_int(n) for i, n in enumerate(call.args[1:]) if _eval_int(n) is not None}
            self.assertEqual(set(literal), set(expected), (key, 'literal arguments differ from table'))
            for idx, want in expected.items():
                where = (key, sym, idx, literal[idx])
                if isinstance(want, str):
                    self.assertEqual(literal[idx], self.policy_at(key, want), where)
                else:
                    acc = 0
                    for name in sorted(want):
                        self.assertEqual(acc & self.covered(name), 0, where)  # flag symbols are disjoint bits
                        acc |= self.covered(name)
                    self.assertEqual(literal[idx], acc, where)
                    self.assertLessEqual(want, ARG_SYMBOLS.get(sym, {}).get(idx, frozenset()), where)
                checked += 1
        # every int-literal argument at every site (Task 10: 58 at probe sites; Task 14: +2, the role tmpfs and the
        # crash bind flags)
        self.assertEqual(checked, 93)

    def test_role_shm_tmpfs_mount_site_decomposes_into_existing_symbols(self):
        """Task 14 (C7, P14): the role's /dev/shm tmpfs mount is one exact establish_views site whose flags are the
        existing MS_NOSUID|MS_NODEV|MS_NOEXEC inventory symbols and whose source, target, type and data carry no
        int constant; the crash bind after it is a plain MS_BIND. No inventory id is added."""
        found = self.site_table()
        tmpfs = sorted(key for key, (call, _) in found.items()
                       if key[:2] == ('confinement.py', 'NativeChildPort.establish_views')
                       and isinstance(call.args[1], ast.Constant) and call.args[1].value == b'tmpfs')
        self.assertEqual(tmpfs, [('confinement.py', 'NativeChildPort.establish_views', 5)])
        call = found[tmpfs[0]][0]
        self.assertEqual(SITE_ARGS[tmpfs[0]], ('__NR_mount', {3: _s('MS_NOSUID', 'MS_NODEV', 'MS_NOEXEC')}))
        self.assertEqual(len(call.args), 6)
        self.assertEqual(_eval_int(call.args[4]), self.covered('MS_NOSUID') | self.covered('MS_NODEV')
                         | self.covered('MS_NOEXEC'))
        self.assertEqual([_int_constants(arg) for arg in call.args[1:4] + call.args[5:]], [[], [], [], []])
        self.assertEqual(SITE_ARGS[('confinement.py', 'NativeChildPort.establish_views', 6)],
                         ('__NR_mount', {3: _s('MS_BIND')}))
        inventory = {entry['id'] for entry in json.loads(INVENTORY.read_bytes())['entries']}
        self.assertLessEqual({'MS_NOSUID', 'MS_NODEV', 'MS_NOEXEC', 'MS_BIND'}, inventory)

    def test_capability_literals_are_covered(self):
        tree = self.trees['confinement.py']
        loops = [n for n in ast.walk(_function(tree, 'drop_credentials')) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == 'range']
        self.assertEqual([c.args[0].value for c in loops], [self.V['CAP_LAST_CAP'] + 1])
        clear = _function(tree, 'clear_capabilities')
        pack = next(n for n in ast.walk(clear) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'struct.pack')
        self.assertEqual(pack.args[0].value, '<II')
        self.assertEqual(pack.args[1].value, self.V['_LINUX_CAPABILITY_VERSION_3'])
        self.assertEqual(pack.args[2].value, POLICY_LITERALS['CAPSET_HEADER_PID'][0])
        sizes = [n.args[0].value for n in ast.walk(clear) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'bytearray'
                 and isinstance(n.args[0], ast.Constant)]
        # only the data-struct count factor is covered (R13 leaves the 12-byte element size uncovered)
        self.assertEqual(len(sizes), 1)
        self.assertEqual(sizes[0] % self.V['_LINUX_CAPABILITY_U32S_3'], 0)

    # --- R15: argument subtrees of native call sites -------------------------------------------------------------
    def test_site_argument_subtrees_have_no_unlisted_int_constants(self):
        """Every int constant anywhere in a native site's arguments is accounted for by SITE_ARGS: a listed literal
        argument must fold whole (its value is checked by the decomposition test); any other argument may carry only
        the int constants its optional third-element entry names, in source order. No keyword arguments."""
        nested_total = 0
        for key, (call, sym) in self.site_table().items():
            literal_args = SITE_ARGS[key][1]
            nested = SITE_ARGS[key][2] if len(SITE_ARGS[key]) > 2 else {}
            self.assertEqual(call.keywords, [], key)
            self.assertFalse(set(nested) & set(literal_args), key)
            self.assertLessEqual(set(nested), set(range(len(call.args) - 1)), key)
            for idx, arg in enumerate(call.args[1:]):
                if idx in literal_args:
                    self.assertIsNotNone(_eval_int(arg), (key, idx, ast.unparse(arg)))
                    continue
                want = [self.resolve_at(key, name) for name in nested.get(idx, ())]
                self.assertEqual(_int_constants(arg), want, (key, idx, ast.unparse(arg)))
                nested_total += len(want)
        self.assertEqual(nested_total, 12)  # Task 10: 8 at probe sites

    # --- R14: the rest of the guest modules -----------------------------------------------------------------------
    def check_compare_site(self, name):
        fname, qual, lefts, want = COMPARE_SITES[name]
        got = self.compares(fname, qual, lefts)
        self.assertEqual(got, [(op, tuple(self.resolve(n) for n in names)) for op, names in want], name)

    def test_topology_audit_syscall_numbers_match_named_symbols(self):
        """_accept_browser_transition (Task 11): process exit (exit_group, P58), clones (clone, clone3) and execs
        (execve, execveat), each exact and in source order; there is no EXIT phase."""
        self.check_compare_site('transition')

    def test_topology_audit_record_syscall_numbers_match_named_symbols(self):
        self.check_compare_site('audit_syscalls')

    def test_topology_audit_sockaddr_families_match_named_symbols(self):
        self.check_compare_site('audit_families')

    def test_topology_event_measure_kinds_match_named_symbols(self):
        """Task 16b-2 (S2-R67 R6): the measuring owner's held-record kinds and record kinds, and the kind of its
        pre-registration AUDIT_GET reply (M06), each by its named symbol, exact and in source order."""
        self.check_compare_site('event_measure_kinds')
        self.check_compare_site('event_measure_status')
        self.check_compare_site('event_measure_syscalls')

    def test_topology_proctitle_bounds_match_named_symbol(self):
        """Task 16b-2 fix round 1 (S2-R71 I3): M09's two PROCTITLE patterns take their byte cap from
        _MAX_PROCTITLE_AUDIT_LEN (TOPOLOGY_ABI_CONSTANTS: MAX_PROCTITLE_AUDIT_LEN, kernel/auditsc.c:81); neither format
        holds the value, and each format compiled with the cap accepts exactly cap bytes and refuses one more."""
        module = {ast.unparse(n.targets[0]): n.value for n in self.nodes('topology.py', '<module>', ast.Assign)
                  if len(n.targets) == 1}
        cap = self.resolve(TOPOLOGY_ABI_CONSTANTS['_MAX_PROCTITLE_AUDIT_LEN'])
        for name, form in PROCTITLE_PATTERNS.items():
            with self.subTest(name):
                value = module[name]
                self.assertIsInstance(value, ast.Call)
                self.assertEqual((ast.unparse(value.func), len(value.args), value.keywords), ('re.compile', 1, []))
                arg = value.args[0]
                self.assertIsInstance(arg, ast.BinOp)
                self.assertIsInstance(arg.op, ast.Mod)
                self.assertEqual((type(arg.left), getattr(arg.left, 'value', None)), (ast.Constant, form))
                self.assertEqual(ast.unparse(arg.right), '_MAX_PROCTITLE_AUDIT_LEN')
                self.assertNotIn(str(cap), form)
        hexed, quoted = (re.compile(form % cap) for form in PROCTITLE_PATTERNS.values())
        self.assertIsNotNone(hexed.fullmatch('41' * cap))
        self.assertIsNone(hexed.fullmatch('41' * (cap + 1)))
        self.assertIsNotNone(quoted.fullmatch('"' + 'a' * cap + '"'))
        self.assertIsNone(quoted.fullmatch('"' + 'a' * (cap + 1) + '"'))

    def test_topology_audit_status_layout_matches_the_reference_record(self):
        """Task 17 checkpoint review m2 (ruling S2-R74): topology's _AUDIT_STATUS_LAYOUT is its TOPOLOGY_LAYOUT_LITERALS
        literal and equals, word for word, the reviewed event reference v2's audit_status layout record: unsigned
        32-bit words at the record's offsets (the version/feature_bitmap union one word), the record's width its size.
        _AUDIT_STATUS_WORDS names exactly those words in offset order, each the record's field name in camelCase (the
        union by its feature_bitmap member), so a reordered, renamed or missing word fails. The gate's own health
        check unpacks the same literal and compares the same size (its inline spelling, unchanged)."""
        literal, size, reason = TOPOLOGY_LAYOUT_LITERALS['_AUDIT_STATUS_LAYOUT']
        module = {}
        for node in self.nodes('topology.py', '<module>', ast.Assign):
            if len(node.targets) == 1 and ast.unparse(node.targets[0]) in ('_AUDIT_STATUS_LAYOUT', '_AUDIT_STATUS_WORDS'):
                self.assertNotIn(ast.unparse(node.targets[0]), module)
                module[ast.unparse(node.targets[0])] = node.value
        self.assertEqual(set(module), {'_AUDIT_STATUS_LAYOUT', '_AUDIT_STATUS_WORDS'})
        self.assertIsInstance(module['_AUDIT_STATUS_LAYOUT'], ast.Constant)
        self.assertEqual(module['_AUDIT_STATUS_LAYOUT'].value, literal)
        self.assertEqual(struct.calcsize(literal), size)
        record = next(r for r in json.loads(EVENT_REFERENCE_V2.read_bytes())['records'] if r['id'] == 'audit_status')
        self.assertIn('%s:%d-%d struct audit_status' % (record['memberPath'], record['firstLine'], record['lastLine']),
                      reason)
        self.assertFalse(record['signed'])
        self.assertEqual(record['width'], 8 * size)
        offsets = sorted({field['offset'] for field in record['value']})
        self.assertEqual(offsets, [4 * index for index in range(len(offsets))])
        self.assertTrue(all(field['size'] == 4 for field in record['value']))
        self.assertEqual(literal, '<%dI' % len(offsets))
        members = {offset: sorted(field['name'] for field in record['value'] if field['offset'] == offset)
                   for offset in offsets}
        self.assertEqual([names for names in members.values() if len(names) > 1], [['feature_bitmap', 'version']])
        names = [re.sub('_([a-z])', lambda match: match.group(1).upper(), field['name'])
                 for field in sorted(record['value'], key=lambda field: field['offset']) if field['name'] != 'version']
        self.assertEqual(ast.literal_eval(module['_AUDIT_STATUS_WORDS']), tuple(names))
        self.assertEqual(len(names), len(offsets))
        gate = 'BootstrapEventOwner._verify_health_and_rules'
        unpacks = [call for call in self.nodes('topology.py', gate, ast.Call) if ast.unparse(call.func) == 'struct.unpack']
        self.assertEqual([ast.literal_eval(call.args[0]) for call in unpacks], [literal])
        sizes = [_eval_int(node.comparators[0]) for node in self.nodes('topology.py', gate, ast.Compare)
                 if ast.unparse(node.left) == 'len(payload)']
        self.assertIn(size, sizes)          # the health reply's size (the other compare is the rule record's)

    def test_topology_unix_table_flags_and_types_match_named_symbols(self):
        """/proc/net/unix in _abstract: Flags (column 3) and Type (column 4) are bound; Protocol (2) and St (5) are
        R13 (kernel print format; socket_state enumerators have implicit values). No other column is compared."""
        self.check_compare_site('unix_flags')
        self.check_compare_site('unix_types')
        columns = set()
        for node in self.nodes('topology.py', '_abstract', ast.Compare):
            match = re.fullmatch(r'int\(fields\[(\d+)\], 16\)', ast.unparse(node.left))
            if match:
                columns.add(int(match.group(1)))
        self.assertEqual(columns, {2, 3, 4, 5})

    def test_storage_name_bound_matches_named_symbol(self):
        self.check_compare_site('name_max')

    def test_topology_audit_rule_syscall_list_matches_named_symbols(self):
        fn = self.nodes('topology.py', '_fixed_audit_rule', ast.FunctionDef)
        self.assertEqual(len(fn), 1)
        loops = [n for n in ast.walk(fn[0]) if isinstance(n, ast.For)]
        self.assertEqual(len(loops), 1)
        self.assertIsInstance(loops[0].iter, ast.Tuple)
        got = tuple(_eval_int(e) for e in loops[0].iter.elts)
        self.assertEqual(got, tuple(self.resolve(n) for n in AUDITED_SYSCALLS))
        # the rule's arch value: values[0] in `fields[0], values[0], operators[0] = ...`
        assigns = [n for n in ast.walk(fn[0]) if isinstance(n, ast.Assign)
                   and ast.unparse(n.targets[0]) == '(fields[0], values[0], operators[0])']
        self.assertEqual(len(assigns), 1)
        self.assertIsInstance(assigns[0].value, ast.Tuple)
        self.assertEqual(len(assigns[0].value.elts), 3)
        self.assertEqual(_eval_int(assigns[0].value.elts[1]), self.resolve('AUDIT_ARCH_AARCH64'))

    def module_assign(self, name):
        found = [n for n in self.nodes('topology.py', '<module>', ast.Assign)
                 if [ast.unparse(t) for t in n.targets] == [name]]
        self.assertEqual(len(found), 1, name)
        return found[0].value

    def or_elements(self, node):
        """The int constants OR-ed in NODE, in source order; NODE must be a pure OR of int literals."""
        self.assertIsNotNone(_eval_int(node), ast.unparse(node))
        return _int_constants(node)

    def test_topology_event_literals_match_named_symbols(self):
        """Task 11 (CB-I3, Option A I2/R17 C3/C4): one assertion per event literal in topology.py."""
        # The fixed audit rule: header words, the one rule field, the array sizes and the pack layout.
        fn = self.nodes('topology.py', '_fixed_audit_rule', ast.FunctionDef)
        self.assertEqual(len(fn), 1)
        packs = [n for n in ast.walk(fn[0]) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'struct.pack']
        self.assertEqual(len(packs), 1)
        layout = packs[0].args[0].value
        for index, name in enumerate(AUDIT_RULE_HEADER, 1):
            self.assertEqual(_eval_int(packs[0].args[index]), self.covered(name), name)
        assigns = [n for n in ast.walk(fn[0]) if isinstance(n, ast.Assign)
                   and ast.unparse(n.targets[0]) == '(fields[0], values[0], operators[0])']
        self.assertEqual(len(assigns), 1)
        self.assertEqual(_eval_int(packs[0].args[3]), len(assigns))  # field_count: the one field set below
        for element, name in zip(assigns[0].value.elts, AUDIT_RULE_FIELD, strict=True):
            self.assertEqual(_eval_int(element), self.covered(name), name)
        sizes = [_eval_int(n.right) for n in ast.walk(fn[0]) if isinstance(n, ast.BinOp)
                 and isinstance(n.op, ast.Mult) and ast.unparse(n.left) == '[0]']
        self.assertEqual(sizes, [self.covered(name) for name in AUDIT_RULE_ARRAYS])
        self.assertEqual(layout, '<III%dI%dI%dI%dII' % tuple(self.covered(n) for n in AUDIT_RULE_ARRAYS))
        # Every mask word: run the isolated rule builder and compare each word with the covered syscall numbers.
        namespace = {'struct': struct}
        exec(compile(ast.Module([fn[0]], []), 'topology._fixed_audit_rule', 'exec'), namespace)
        rule = namespace['_fixed_audit_rule']()
        words = struct.unpack(layout, rule)
        width = self.covered('AUDIT_BITMASK_SIZE')
        mask = [0] * width
        for name in AUDITED_SYSCALLS:
            mask[self.covered(name) // 32] |= 1 << (self.covered(name) % 32)
        for index in range(width):
            self.assertEqual(words[3 + index], mask[index], 'mask word %d' % index)
        self.assertEqual(words[:3], (self.covered('AUDIT_FILTER_EXIT'), self.covered('AUDIT_ALWAYS'), 1))
        # Subscribed route groups and the inotify watch mask: each OR element, in order.
        for name, symbols in EVENT_MASK_CONSTANTS.items():
            self.assertEqual(self.or_elements(self.module_assign(name)), [self.covered(s) for s in symbols], name)
        # Route kinds, audit kinds and the netlink reply kinds.
        for site in ('event_route_kinds', 'event_audit_kinds', 'event_kill_kinds', 'event_health_kinds'):
            self.check_compare_site(site)
        # Task 18 F3 (P85): the AUDIT_GET reply mask word is the kernel's 0 (AUDIT_GET_REPLY_MASK, cited), bound at its
        # own site and never the AUDIT_SET request mask (the AUDIT_STATUS_MASK OR, 31).
        status = self.compares('topology.py', 'BootstrapEventOwner._verify_health_and_rules', ('status[0]',))
        self.assertEqual(status, [('NotEq', (self.resolve('AUDIT_GET_REPLY_MASK'),))])
        self.assertNotEqual(self.resolve('AUDIT_GET_REPLY_MASK'), self.or_names(AUDIT_STATUS_MASK))
        self.assertNotIn(self.or_names(AUDIT_STATUS_MASK), _int_constants(
            self.nodes('topology.py', 'BootstrapEventOwner._verify_health_and_rules', ast.FunctionDef)[0]))
        # Overflow bits and the watch mask test in _record's inotify branch.
        masks = [n.right for n in self.nodes('topology.py', 'BootstrapEventOwner._record', ast.BinOp)
                 if isinstance(n.op, ast.BitAnd) and ast.unparse(n.left) == 'mask']
        self.assertEqual([ast.unparse(m) for m in masks][1:], ['_INOTIFY_MASK'])
        self.assertEqual(self.or_elements(masks[0]), [self.covered(n) for n in INOTIFY_OVERFLOW_BITS])
        # Netlink flags: an audit event carries neither DUMP_INTR nor ACK; rule enumeration replies are MULTI.
        flags = [n.right for n in self.nodes('topology.py', 'BootstrapEventOwner._audit_record', ast.BinOp)
                 if isinstance(n.op, ast.BitAnd) and ast.unparse(n.left) == 'flags']
        self.assertEqual(len(flags), 1)
        self.assertEqual(self.or_elements(flags[0]), [self.covered(n) for n in AUDIT_EVENT_FLAGS])
        multi = self.covered('NLM_F_MULTI')
        health = self.compares('topology.py', 'BootstrapEventOwner._verify_health_and_rules', ('flags', 'flags & 2'))
        self.assertEqual(health, [('NotEq', (0,)), ('NotIn', (0, multi)), ('NotEq', (multi,))])
        multi_masks = [_eval_int(n.right) for n in self.nodes('topology.py',
                       'BootstrapEventOwner._verify_health_and_rules', ast.BinOp)
                       if isinstance(n.op, ast.BitAnd) and ast.unparse(n.left) == 'flags']
        self.assertEqual(multi_masks, [multi])
        # P62: the netlink header length is one named constant; the framing helpers spell no 16.
        self.assertEqual(_eval_int(self.module_assign('_NLMSG_HDRLEN')), self.resolve('NLMSG_HDRLEN'))
        for qual in ('_event_nlmsg', '_event_header', '_parse_event_nlmsg'):
            fn = self.nodes('topology.py', qual, ast.FunctionDef)
            self.assertEqual(len(fn), 1, qual)
            self.assertNotIn(self.resolve('NLMSG_HDRLEN'), _int_constants(fn[0]), qual)
            self.assertIn('_NLMSG_HDRLEN', {n.id for n in ast.walk(fn[0]) if isinstance(n, ast.Name)}, qual)
        # R17 C4: the record arch is the kernel's lowercase %x of AUDIT_ARCH_AARCH64.
        arch = [n for n in self.nodes('topology.py', 'BootstrapEventOwner._audit_record', ast.Compare)
                if ast.unparse(n.left) == "fields.get('arch')"]
        self.assertEqual(len(arch), 1)
        text = arch[0].comparators[0].value
        self.assertEqual(int(text, 16), self.covered('AUDIT_ARCH_AARCH64'))
        self.assertEqual(text, format(self.covered('AUDIT_ARCH_AARCH64'), 'x'))

    def test_topology_kill_pair_and_marker_compares_are_exact(self):
        """Stage 2 Task 4 (scan X1; S2-D4 A, contract S2 and S4): every comparison in the kill-pair and marker record
        checks is exactly KILL_AND_MARKER_COMPARES, in source order; their only int literals are the AUDIT_SECCOMP kind
        (event_kill_kinds) and the checkpoint sequence increment; the only signal is _SIGSYS (TOPOLOGY_ABI_CONSTANTS);
        ip= is never compared or kept."""
        for qual, want in KILL_AND_MARKER_COMPARES.items():
            got = [(ast.unparse(n.left), type(n.ops[0]).__name__, ast.unparse(n.comparators[0]))
                   for n in self.nodes('topology.py', qual, ast.Compare)]
            self.assertEqual(got, want, qual)
        self.check_compare_site('event_kill_kinds')
        ints = {qual: _int_constants(self.nodes('topology.py', qual, ast.FunctionDef)[0])
                for qual in KILL_AND_MARKER_COMPARES}
        self.assertEqual(ints, {'BootstrapEventOwner._kill_record': [self.covered('AUDIT_SECCOMP'), 1],
                                'BootstrapEventOwner._kill_task': [], 'BootstrapEventOwner._marker_record': [1]})
        for qual in KILL_AND_MARKER_COMPARES:
            self.assertNotIn("'ip'", ast.unparse(self.nodes('topology.py', qual, ast.FunctionDef)[0]), qual)

    def test_topology_install_execve_admission_is_exact(self):
        """Stage 2 Task 22f (S2-R102; contract S4b): the AUDIT_SET group's AUDIT_EXECVE admission and the install
        groups' close compare exactly INSTALL_GROUP_COMPARES, in source order, with exactly INSTALL_GROUP_INTS. The
        expected text names no int (its argc is _INSTALL_EXECVE_ARGC, bound to the shipped shebang by topology_test),
        and its quoted form is exactly AUDIT_QUOTED_CLASS, the PROCTITLE text pattern's own class (S2-R71 I3)."""
        for qual, want in INSTALL_GROUP_COMPARES.items():
            got = [(ast.unparse(n.left), type(n.ops[0]).__name__, ast.unparse(n.comparators[0]))
                   for n in self.nodes('topology.py', qual, ast.Compare)]
            self.assertEqual(got, want, qual)
            self.assertEqual(_int_constants(self.nodes('topology.py', qual, ast.FunctionDef)[0]),
                             INSTALL_GROUP_INTS[qual], qual)
        text = self.nodes('topology.py', '_install_execve_text', ast.FunctionDef)
        self.assertEqual(len(text), 1)
        self.assertEqual(_int_constants(text[0]), [])
        proctitle = self.nodes('topology.py', '_install_proctitle_text', ast.FunctionDef)
        self.assertEqual(len(proctitle), 1)
        self.assertEqual(_int_constants(proctitle[0]), INSTALL_PROCTITLE_TEXT_INTS)
        self.assertIn('_MAX_PROCTITLE_AUDIT_LEN', ast.unparse(proctitle[0]))
        value = self.module_assign('_AUDIT_QUOTED_VALUE')
        self.assertEqual((ast.unparse(value.func), len(value.args), value.keywords), ('re.compile', 1, []))
        self.assertEqual((type(value.args[0]), value.args[0].value), (ast.Constant, AUDIT_QUOTED_CLASS + '*'))
        self.assertIn('"(' + AUDIT_QUOTED_CLASS + '{0,%d})"', PROCTITLE_PATTERNS['_MEASURE_PROCTITLE_TEXT'])
        quoted = re.compile(AUDIT_QUOTED_CLASS)
        self.assertEqual([byte for byte in range(256) if quoted.fullmatch(chr(byte))],
                         [byte for byte in range(256) if not (byte == 0x22 or byte < 0x21 or byte > 0x7e)])

    def test_probe_expected_kill_literals_match_named_symbols(self):
        """Stage 2 Task 4 (S2-D4 A): the one expectation registration passes the covered AUDIT_ARCH_AARCH64 and
        SECCOMP_RET_KILL_PROCESS (PROBE_ABI_CONSTANTS) as audit_seccomp prints them (%x, 0x%x) and the R13
        NATIVE_COMPAT. Task 23 (ruling S2-R107 D4; M07): its exe is the operation's installed sample path, built from
        HELPER_SAMPLES (its one int is the partition index, no Linux value)."""
        values = self.probe_module_values()
        self.assertEqual(_eval_int(values['_NATIVE_COMPAT']), self.resolve('NATIVE_COMPAT'))
        calls = [n for n in self.nodes(PROBE_FILE, 'qualify_probe_epoch', ast.Call)
                 if ast.unparse(n.func) == 'ExpectedKillRecord']
        self.assertEqual(len(calls), 1)
        self.assertEqual([ast.unparse(a) for a in calls[0].args[4:]],
                         ["format(_AUDIT_ARCH_AARCH64, 'x')", '_NATIVE_COMPAT', "'0x%x' % _SECCOMP_RET_KILL_PROCESS",
                          "'/opt/acceptance/tests/fixtures/' + HELPER_SAMPLES[operation.partition('.')[2]]"])
        self.assertEqual(format(self.covered('AUDIT_ARCH_AARCH64'), 'x'), 'c00000b7')
        self.assertEqual('0x%x' % self.covered('SECCOMP_RET_KILL_PROCESS'), '0x80000000')

    def test_topology_install_audit_set_fields_follow_the_status_bits(self):
        """Task 18 F4 (P86(b')): each _AUDIT_SET_CHANGES field, at position i, is the field whose AUDIT_STATUS_* bit
        is 1 << i, so the install's expected CONFIG_CHANGE bodies follow the mask bit by bit."""
        changes = ast.literal_eval(self.module_assign('_AUDIT_SET_CHANGES'))
        self.assertEqual([name for name, _, _ in changes], [field for _, field in AUDIT_SET_CHANGE_FIELDS])
        for position, (symbol, field) in enumerate(AUDIT_SET_CHANGE_FIELDS):
            self.assertEqual(self.covered(symbol), 1 << position, (symbol, field))
        self.assertEqual(self.or_elements(self.module_assign('_AUDIT_SET_MASK')),
                         [self.covered(symbol) for symbol, _ in AUDIT_SET_CHANGE_FIELDS])

    def test_topology_sandbox_admission_constants_match_named_symbols(self):
        """E-1b (P45): _SANDBOX_ADMITTED_SYSCALLS and _SANDBOX_UNSHARE_FLAGS bind to __NR_chroot, __NR_unshare and
        CLONE_NEWUSER; _admit_browser_sandbox compares exactly SANDBOX_ADMISSION_COMPARES, unpacks the syscall pair
        once and holds no other int literal (exit 0 is the success return, R13 behaviour)."""
        for name, symbols in SANDBOX_ADMISSION_CONSTANTS.items():
            node = self.module_assign(name)
            elements = node.elts if isinstance(node, ast.Tuple) else [node]
            self.assertEqual([_eval_int(e) for e in elements], [self.covered(s) for s in symbols], name)
        qual = 'BootstrapEventOwner._admit_browser_sandbox'
        got = [(ast.unparse(n.left), type(n.ops[0]).__name__, ast.unparse(n.comparators[0]))
               for n in self.nodes('topology.py', qual, ast.Compare)]
        self.assertEqual(got, SANDBOX_ADMISSION_COMPARES)
        unpacks = [ast.unparse(n) for n in self.nodes('topology.py', qual, ast.Assign)
                   if ast.unparse(n.value) == '_SANDBOX_ADMITTED_SYSCALLS']
        self.assertEqual(unpacks, ['chroot, unshare = _SANDBOX_ADMITTED_SYSCALLS'])
        self.assertEqual(_int_constants(self.nodes('topology.py', qual, ast.FunctionDef)[0]), [0])

    def test_confinement_seccomp_install_flags_match_named_symbol(self):
        """exec_role: kernel.install_seccomp(launch.filter, <flags>) passes exactly SECCOMP_FILTER_FLAG_TSYNC."""
        calls = [n for n in self.nodes('confinement.py', 'exec_role', ast.Call)
                 if isinstance(n.func, ast.Attribute) and n.func.attr == 'install_seccomp']
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(calls[0].args), 2)
        self.assertEqual(_eval_int(calls[0].args[1]), self.resolve('SECCOMP_FILTER_FLAG_TSYNC'))

    def test_open_flag_literals_match_named_symbols(self):
        found = {}
        for fname in GUEST_MODULES + (PROBE_FILE,):
            per = {}
            for qual, node in self.scoped[fname]:
                if not isinstance(node, ast.Call):
                    continue
                f = node.func
                callee = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None
                index = _FLAG_ARG.get(callee)
                if index is None or len(node.args) <= index or not _int_constants(node.args[index]):
                    continue
                per.setdefault((qual, callee), []).append(node)
            for (qual, callee), calls in per.items():
                for n, call in enumerate(_source_order(calls)):
                    found[(fname, qual, callee, n)] = call.args[_FLAG_ARG[callee]]
        self.assertEqual(set(found), set(OPEN_FLAG_SITES))
        for key, flags in found.items():
            want = OPEN_FLAG_SITES[key]
            if isinstance(want, tuple):
                self.assertIsNone(_eval_int(flags), key)
                self.assertEqual(_int_constants(flags), [self.resolve(n) for n in want], key)
                continue
            acc = 0
            for name in sorted(want):
                self.assertEqual(acc & self.resolve(name), 0, (key, name))  # disjoint flag bits
                acc |= self.resolve(name)
            self.assertEqual(_eval_int(flags), acc, key)

    def test_fdinfo_access_mode_literals_match_named_symbols(self):
        """_native_observe reads each pipe end's /proc fdinfo flags: flags & O_ACCMODE must be O_RDONLY for the
        command fd and O_WRONLY for the result fd."""
        masks = [_eval_int(n.right) for n in self.nodes('confinement.py', '_native_observe', ast.BinOp)
                 if isinstance(n.op, ast.BitAnd) and ast.unparse(n.left) == 'flags']
        self.assertEqual(masks, [self.resolve('O_ACCMODE')])
        loops = [n for n in self.nodes('confinement.py', '_native_observe', ast.For)
                 if ast.unparse(n.target) == '(fd, direction)']
        self.assertEqual(len(loops), 1)
        self.assertIsInstance(loops[0].iter, ast.Tuple)
        directions = [_eval_int(pair.elts[1]) for pair in loops[0].iter.elts]
        self.assertEqual(directions, [self.resolve('O_RDONLY'), self.resolve('O_WRONLY')])
        checks = [ast.unparse(n) for n in self.nodes('confinement.py', '_native_observe', ast.Compare)
                  if ast.unparse(n.comparators[0]) == 'direction']
        self.assertEqual(len(checks), 1)

    def test_proxy_provenance_access_mode_literals_match_named_symbols(self):
        """Stage 2 Task 12b (R-12b-3): before WAITING the native PROXY child reads its own FD3 and FD4 fdinfo flags;
        flags & O_ACCMODE must be O_RDONLY for FD3 and O_WRONLY for FD4. Each value is a named module constant bound
        once to coverage v2, and only the audit uses them."""
        bound = {}
        for node in self.nodes('proxy.py', '<module>', ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    bound.setdefault(target.id, []).append(node.value)
        names = list(PROXY_PROVENANCE_ABI_CONSTANTS) + ['_PROVENANCE_PIPE_MODES']
        self.assertEqual({name: len(bound.get(name, ())) for name in names}, dict.fromkeys(names, 1))
        for name, symbol in PROXY_PROVENANCE_ABI_CONSTANTS.items():
            with self.subTest(constant=name):
                self.assertEqual(_eval_int(bound[name][0]), self.covered(symbol))
        def value(node):
            return (_eval_int(bound[node.id][0]) if isinstance(node, ast.Name)
                    and node.id in PROXY_PROVENANCE_ABI_CONSTANTS else None)
        masks = [value(n.right) for n in self.nodes('proxy.py', PROXY_PROVENANCE_QUAL, ast.BinOp)
                 if isinstance(n.op, ast.BitAnd) and ast.unparse(n.left) == 'flags']
        self.assertEqual(masks, [self.resolve('O_ACCMODE')])
        modes = bound['_PROVENANCE_PIPE_MODES'][0]
        self.assertIsInstance(modes, ast.Tuple)
        self.assertEqual([_eval_int(pair.elts[0]) for pair in modes.elts], [3, 4])  # confinement.role_fds
        directions = [value(pair.elts[1]) for pair in modes.elts]
        self.assertEqual(directions, [self.resolve('O_RDONLY'), self.resolve('O_WRONLY')])
        loops = [n for n in self.nodes('proxy.py', PROXY_PROVENANCE_QUAL, ast.For)
                 if ast.unparse(n.iter) == '_PROVENANCE_PIPE_MODES']
        self.assertEqual([ast.unparse(n.target) for n in loops], ['(fd, mode)'])
        checks = [ast.unparse(n) for n in self.nodes('proxy.py', PROXY_PROVENANCE_QUAL, ast.Compare)
                  if ast.unparse(n.comparators[0]) == 'mode']
        self.assertEqual(checks, ['flags & _O_ACCMODE != mode'])
        users = sorted({qual for qual, n in self.scoped['proxy.py'] if qual != '<module>'
                        and isinstance(n, ast.Name) and n.id in names})
        self.assertEqual(users, [PROXY_PROVENANCE_QUAL])

    def test_node_runtime_kind_literals_match_named_symbols(self):
        """Stage 2 Task 7 (S10; scan X1): _native_observe and bind_runtime_owner classify a Node role's descriptor above
        FD4 only through _node_runtime_kind (so _native_observe keeps its one access-mode mask above). Each link of
        _NODE_RUNTIME_LINKS is a cited R13 kernel text format naming exactly one anonymous-inode kind; a pipe link
        matches the pipefs form, and its end is flags & O_ACCMODE, O_RDONLY the read end and O_WRONLY the write end."""
        qual = '_node_runtime_kind'
        found = [n.value for q, n in self.scoped['confinement.py'] if q == '<module>' and isinstance(n, ast.Assign)
                 and [ast.unparse(t) for t in n.targets] == ['_NODE_RUNTIME_LINKS']]
        self.assertEqual(len(found), 1)
        self.assertIsInstance(found[0], ast.Dict)
        self.assertTrue(all(isinstance(n, ast.Constant) for n in found[0].keys + found[0].values))
        self.assertEqual([(k.value, v.value) for k, v in zip(found[0].keys, found[0].values)],
                         [(link, kind) for link, (kind, _) in NODE_RUNTIME_LINK_LITERALS.items()])
        for link, (kind, reason) in NODE_RUNTIME_LINK_LITERALS.items():
            with self.subTest(link=link):
                self.assertGreater(len(reason), 30, link)
                self.assertTrue(link.startswith('anon_inode:[') and link.endswith(']'), link)
        self.assertGreater(len(NODE_RUNTIME_PIPE_LINK[1]), 30)
        self.assertEqual([n.value for n in self.nodes('confinement.py', qual, ast.Constant)
                          if isinstance(n.value, str) and n.value.startswith('pipe:')], [NODE_RUNTIME_PIPE_LINK[0]])
        masks = [_eval_int(n.right) for n in self.nodes('confinement.py', qual, ast.BinOp)
                 if isinstance(n.op, ast.BitAnd) and ast.unparse(n.left) == 'flags']
        self.assertEqual(masks, [self.resolve('O_ACCMODE')])
        loops = [n for n in self.nodes('confinement.py', qual, ast.For) if ast.unparse(n.target) == '(mode, kind)']
        self.assertEqual(len(loops), 1)
        self.assertIsInstance(loops[0].iter, ast.Tuple)
        self.assertEqual([(_eval_int(pair.elts[0]), pair.elts[1].value) for pair in loops[0].iter.elts],
                         [(self.resolve(symbol), kind) for symbol, kind in NODE_RUNTIME_PIPE_MODES])
        self.assertEqual(len([n for n in self.nodes('confinement.py', qual, ast.Compare)
                              if ast.unparse(n.comparators[0]) == 'mode']), 1)
        self.assertEqual(_int_constants(_function(self.trees['confinement.py'], qual)),
                         [self.resolve(symbol) for symbol in NODE_RUNTIME_KIND_BODY_INTS])

    def test_proxy_nonblocking_flag_literals_match_named_symbol(self):
        """finalize_nonblocking: the one permitted fdinfo flags change is exactly O_NONBLOCK."""
        qual = '_RuntimeDescriptors.finalize_nonblocking'
        ors = [n.right for n in self.nodes('proxy.py', qual, ast.BinOp) if isinstance(n.op, ast.BitOr)]
        ors += [n.value for n in self.nodes('proxy.py', qual, ast.AugAssign) if isinstance(n.op, ast.BitOr)]
        self.assertEqual([_eval_int(n) for n in ors], [self.resolve('O_NONBLOCK')] * 2)

    def test_vsock_host_cid_literals_match_named_symbol(self):
        port = POLICY_LITERALS['VSOCK_SERVICE_PORT'][0]
        found = {}
        for fname in GUEST_MODULES:
            for qual, node in self.scoped[fname]:
                cids = []
                if isinstance(node, (ast.Tuple, ast.List, ast.Call)):
                    seq = node.args if isinstance(node, ast.Call) else node.elts
                    for before, item in zip(seq, seq[1:]):
                        if _eval_int(item) == port and not (isinstance(before, ast.Constant) and type(before.value) is str):
                            cids.append(before)
                    if (isinstance(node, ast.Tuple) and len(seq) == 2 and isinstance(seq[0], ast.Constant)
                            and seq[0].value in ('hostCID', 'hostCid') and _int_constants(seq[1])):
                        cids.append(seq[1])
                elif isinstance(node, ast.Dict):  # a keyed value counts when it holds an int constant
                    cids += [v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)
                             and k.value in ('hostCID', 'hostCid') and _int_constants(v)]
                elif isinstance(node, ast.Assign) and [ast.unparse(t) for t in node.targets] == ['_HOST_CID']:
                    cids.append(node.value)
                for cid in cids:
                    found.setdefault((fname, qual), []).append(_eval_int(cid))
        self.assertEqual({k: len(v) for k, v in found.items()}, VSOCK_CID_SITES)
        for key, values in found.items():
            self.assertEqual(values, [self.resolve('VMADDR_CID_HOST')] * len(values), key)

    def test_seccomp_mode_attestation_literals_match_named_symbol(self):
        found = {}
        for fname in GUEST_MODULES:
            for qual, node in self.scoped[fname]:
                if isinstance(node, ast.Compare) and re.fullmatch(r".*(\.seccomp|\['seccomp'\])", ast.unparse(node.left)):
                    self.assertEqual(len(node.ops), 1)
                    found.setdefault((fname, qual), []).append((type(node.ops[0]).__name__, _eval_int(node.comparators[0])))
        self.assertEqual({k: len(v) for k, v in found.items()}, SECCOMP_MODE_SITES)
        for key, values in found.items():
            self.assertEqual(values, [('NotEq', self.resolve('SECCOMP_MODE_FILTER'))] * len(values), key)

    def test_interface_name_bounds_match_named_symbol(self):
        found = {}
        for qual, node in self.scoped['topology.py']:
            if qual in IFNAME_BOUND_SITES and isinstance(node, ast.Call) and ast.unparse(node.func) == '_ascii':
                found.setdefault(qual, []).append(_eval_int(node.args[1]))
        self.assertEqual({k: len(v) for k, v in found.items()}, IFNAME_BOUND_SITES)
        for qual, values in found.items():
            self.assertEqual(values, [self.resolve('IFNAMSIZ') - 1] * len(values), qual)

    def test_topology_route_flag_and_tcp_state_literals_match_named_symbols(self):
        """One assertion per site: each module-level constant, each kernel-default IPv6 shape's flags, the RTF_GATEWAY
        printer check in _routes6, and the two TCP state comparisons in _network_rows (no hex-string state literal)."""
        module = self.nodes('topology.py', '<module>', ast.Assign)
        bound = {}
        for node in module:
            targets = [ast.unparse(t) for t in node.targets]
            if len(targets) == 1 and targets[0] in TOPOLOGY_ABI_CONSTANTS:
                bound.setdefault(targets[0], []).append(node.value)
        self.assertEqual(set(bound), set(TOPOLOGY_ABI_CONSTANTS))
        for name, values in sorted(bound.items()):
            self.assertEqual([_eval_int(v) for v in values], [self.resolve(TOPOLOGY_ABI_CONSTANTS[name])], name)
        shapes = [n.value for n in module if [ast.unparse(t) for t in n.targets] == ['_KERNEL_DEFAULT_IPV6_ROWS']]
        self.assertEqual(len(shapes), 1)
        self.assertIsInstance(shapes[0], ast.Tuple)
        self.assertEqual(len(shapes[0].elts), len(KERNEL_IPV6_ROW_FLAGS))
        for index, (shape, names) in enumerate(zip(shapes[0].elts, KERNEL_IPV6_ROW_FLAGS)):
            self.assertIsInstance(shape, ast.Tuple, index)
            flags = shape.elts[KERNEL_IPV6_FLAGS_FIELD]
            self.assertEqual((_int_constants(flags), sorted(n.id for n in ast.walk(flags) if isinstance(n, ast.Name))),
                             ([], list(names)), index)
        gateway = [ast.unparse(n) for n in self.nodes('topology.py', '_routes6', ast.BinOp)
                   if isinstance(n.op, ast.BitAnd)]
        self.assertEqual(gateway, ['flags & _RTF_GATEWAY'])
        states = [(type(n.ops[0]).__name__, ast.unparse(n.comparators[0]))
                  for n in self.nodes('topology.py', '_network_rows', ast.Compare) if ast.unparse(n.left) == 'state']
        self.assertEqual(states, [('Eq', '_TCP_LISTEN'), ('Eq', '_TCP_ESTABLISHED')])
        texts = [n.value for n in self.nodes('topology.py', '_network_rows', ast.Constant) if type(n.value) is str]
        self.assertEqual([t for t in texts if re.fullmatch(r'[0-9A-Fa-f]{2}', t)], [])

    def test_policy_literals_are_justified(self):
        for name, (value, reason) in {**POLICY_LITERALS, **R13_LITERALS, **PROBE_POLICY_LITERALS}.items():
            self.assertIs(type(value), int, name)
            self.assertGreater(len(reason), 20, name)
        self.assertFalse(set(POLICY_LITERALS) & set(R13_LITERALS))
        self.assertFalse(set(PROBE_POLICY_LITERALS) & (set(POLICY_LITERALS) | set(R13_LITERALS)))
        self.assertFalse((set(POLICY_LITERALS) | set(R13_LITERALS) | set(PROBE_POLICY_LITERALS)) & set(self.V))

    def test_build_filter_int_constants_are_classified(self):
        V = self.V
        classified = set(V.values()) | POLICY_VALUES | {self.sock_mask, self.op_ld, self.op_ret, self.op_jeq, self.op_and,
                                                        V['SECCOMP_RET_ERRNO'] | V['EPERM'], 255}
        classified |= set(self.offsets)
        stray = [n.value for n in ast.walk(_function(self.trees['confinement.py'], 'build_filter'))
                 if isinstance(n, ast.Constant) and type(n.value) is int and n.value not in classified]
        self.assertEqual(stray, [])

    # --- Task 10: the guest probe catalogue (Option A I1) --------------------------------------------------------------
    def probe_module_values(self):
        """name -> value node of every single-target module-level assignment in the probe; a name bound twice fails."""
        found = {}
        for node in self.nodes(PROBE_FILE, '<module>', ast.Assign):
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.assertNotIn(node.targets[0].id, found, node.targets[0].id)
                found[node.targets[0].id] = node.value
        return found

    def test_probe_syscall_sites_use_covered_numbers(self):
        """Every syscall(...) site of tests/guest/confinement_probe.py uses a covered number and is a SITE_ARGS row;
        the only non-literal site is the probe context's own trampoline. Option A mutants D (ptrace 117 -> 41) and E
        (recvmsg -> sendmsg) change a bound site."""
        used, opaque = set(), []
        for call in _syscall_calls(self.trees[PROBE_FILE]):
            first = call.args[0] if call.args else None
            if isinstance(first, ast.Constant) and type(first.value) is int:
                self.assertIn(first.value, self.nr_by_value, (PROBE_FILE, call.lineno, first.value))
                used.add(self.nr_by_value[first.value])
            else:
                opaque.append(ast.unparse(call.func))
        self.assertEqual(opaque, ['self.port.b.syscall'])
        self.assertEqual(used, PROBE_SYSCALLS)
        self.assertEqual(len(PROBE_SYSCALLS), 20)
        found = {key: sym for key, (call, sym) in self.site_table().items() if key[0] == PROBE_FILE}
        rows = {key: row[0] for key, row in SITE_ARGS.items() if key[0] == PROBE_FILE}
        self.assertEqual(set(found), set(rows))
        for key, sym in rows.items():
            self.assertEqual(found.get(key), sym, key)
        # The theft family's own sites (T8-01): one each, never folded into another number.
        theft = {sym: [key for key, value in rows.items() if value == sym]
                 for sym in ('__NR_ptrace', '__NR_recvmsg', '__NR_pidfd_open', '__NR_pidfd_getfd', '__NR_process_vm_readv',
                             '__NR_process_vm_writev', '__NR_chroot', '__NR_unshare')}
        self.assertEqual({sym: len(keys) for sym, keys in theft.items()},
                         {'__NR_ptrace': 2, '__NR_recvmsg': 1, '__NR_pidfd_open': 1, '__NR_pidfd_getfd': 1,
                          '__NR_process_vm_readv': 1, '__NR_process_vm_writev': 1, '__NR_chroot': 1, '__NR_unshare': 1})

    def test_probe_errno_signal_and_flag_literals_match_named_symbols(self):
        """The probe's errno, signal and ancillary constants are each bound to their coverage v2 symbol; every accepted
        denial set is named and holds no EBADF (T8-01); every errno, exit-code, signal and (level, kind) comparison and
        every errno the probe raises is exactly as listed, with no integer errno or signal literal; the ptrace
        requests, recvmsg flags and the user-namespace flag are their named symbols, one assertion per site."""
        values = self.probe_module_values()
        for name, symbol in PROBE_ABI_CONSTANTS.items():
            with self.subTest(constant=name):
                self.assertIn(name, values)
                self.assertEqual(_eval_int(values[name]), self.covered(symbol), (name, symbol))
        ebadf = self.covered('EBADF')
        for name, members in PROBE_DENIAL_SETS.items():
            with self.subTest(denial_set=name):
                self.assertIn(name, values)
                self.assertIsInstance(values[name], ast.Tuple)
                self.assertEqual([ast.unparse(e) for e in values[name].elts], list(members))
                resolved = [self.covered(PROBE_ABI_CONSTANTS[member]) for member in members]
                self.assertNotIn(ebadf, resolved, name)
        returns = [ast.unparse(n.value) for n in self.nodes(PROBE_FILE, '_denial_errnos', ast.Return)]
        self.assertEqual(returns, list(PROBE_DENIAL_RETURNS))
        tracked = {'code', '-code', '(level, kind)'}
        found = {}
        for qual, node in self.scoped[PROBE_FILE]:
            if isinstance(node, ast.Compare):
                left = ast.unparse(node.left)
                if left in tracked or 'errno' in left:
                    self.assertEqual(len(node.ops), 1, (qual, ast.unparse(node)))
                    found.setdefault(qual, []).append(node)
        got = {qual: [(ast.unparse(n.left), type(n.ops[0]).__name__, ast.unparse(n.comparators[0]))
                      for n in _source_order(nodes)] for qual, nodes in found.items()}
        self.assertEqual(got, PROBE_ABI_COMPARES)
        raised = []
        for qual, node in self.scoped[PROBE_FILE]:
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.args
                    and (node.func.id.endswith('Error') or node.func.id == '_HelperBoundaryDenied')
                    and node.func.id not in ('ProbeFailure', 'RuntimeGateUnavailable', 'AttributeError', 'TypeError')):
                raised.append((qual, node))
        rows = tuple((qual, node.func.id, ast.unparse(node.args[0]),
                      node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) else None)
                     for qual, node in sorted(raised, key=lambda pair: (pair[1].lineno, pair[1].col_offset)))
        self.assertEqual(rows, PROBE_ERRNO_RAISES)
        for qual, kind, errno, text in PROBE_ERRNO_RAISES:
            self.assertIn(errno, PROBE_ABI_CONSTANTS, (qual, kind, text))
        sites = self.site_table()
        for key, symbol, index in (((PROBE_FILE, 'NativeProbePort._operation', 10), 'PTRACE_ATTACH', 0),
                                   ((PROBE_FILE, 'NativeProbePort._operation', 11), 'PTRACE_SEIZE', 0),
                                   ((PROBE_FILE, 'NativeProbeContext.receive_rights', 0), 'MSG_CMSG_CLOEXEC', 2),
                                   ((PROBE_FILE, 'NativeProbePort._operation', 15), 'CLONE_NEWUSER', 0)):
            with self.subTest(site=key, symbol=symbol):
                self.assertIn(key, sites)
                self.assertEqual(_eval_int(sites[key][0].args[1 + index]), self.covered(symbol))
        self.assertNotEqual(self.covered('PTRACE_ATTACH'), 0)
        self.assertNotEqual(self.covered('PTRACE_SEIZE'), 0)

    def test_layout_literals_are_justified(self):
        """R13 layout literals of the probe: each module constant is exactly its LAYOUT_LITERALS (or protocol) literal,
        justified from the pinned archive and consistent with the derived layout facts; every struct call names one
        of these formats and binds each of its int-literal arguments."""
        values = self.probe_module_values()
        tables = {**LAYOUT_LITERALS, **PROTOCOL_LITERALS}
        self.assertFalse(set(LAYOUT_LITERALS) & set(PROTOCOL_LITERALS))
        for name, (literal, size, reason) in tables.items():
            with self.subTest(layout=name):
                self.assertIn(name, values)
                self.assertIsInstance(values.get(name), ast.Constant)
                self.assertEqual(values[name].value, literal)
                self.assertGreater(len(reason), 40, name)
                if name in LAYOUT_LITERALS:
                    self.assertRegex(reason, r'linux-6\.8/[A-Za-z0-9_/.-]+\.h:\d+')
                if type(literal) is str:
                    self.assertEqual(struct.calcsize(literal), size, name)
                else:
                    self.assertIsNone(size, name)
        formats = {name for name, node in values.items() if isinstance(node, ast.Constant) and type(node.value) is str
                   and re.fullmatch(r'[<>=!@][0-9A-Za-z]+', node.value)}
        self.assertEqual(formats, {name for name, (literal, *_) in tables.items() if type(literal) is str})
        layout = {name: literal for name, (literal, *_) in tables.items()}
        # Derived facts: offsets and sizes follow from the formats and the covered capability count.
        long_bytes = struct.calcsize('<q')
        self.assertEqual(layout['_MSG_IOV'], struct.calcsize('<Qi4x'))
        self.assertEqual(layout['_MSG_CONTROL'], struct.calcsize('<Qi4xQQ'))
        self.assertEqual(layout['_USER_MSGHDR'][:len('<Qi4xQQ')], '<Qi4xQQ')
        self.assertEqual(layout['_CMSG_ONE_FD'], struct.calcsize(layout['_CMSGHDR'])
                         + -(-struct.calcsize(layout['_SCM_FD']) // long_bytes) * long_bytes)
        self.assertEqual(layout['_SUN_PATH_OFFSET'], struct.calcsize('<H'))
        self.assertEqual(layout['_SUN_PATH_BYTES'], struct.calcsize(layout['_SOCKADDR_UN']) - layout['_SUN_PATH_OFFSET'])
        self.assertEqual(struct.calcsize(layout['_CAPSET_DATA']), R13_LITERALS['CAPSET_DATA_BYTES'][0])
        self.assertEqual(struct.calcsize(layout['_CAPSET_DATA']), 3 * 4 * self.covered('_LINUX_CAPABILITY_U32S_3'))
        for name in ('_SOCKADDR_VM', '_SOCKADDR_IN'):
            self.assertEqual(struct.calcsize(layout[name]), 16, name)  # sizeof(struct sockaddr), in.h:255
        # Every struct.* call: a named format, and each int-literal argument named exactly.
        calls = {}
        for qual, node in self.scoped[PROBE_FILE]:
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == 'struct'):
                calls.setdefault(qual, []).append(node)
        found = {(qual, n): call for qual, nodes in calls.items() for n, call in enumerate(_source_order(nodes))}
        self.assertEqual(set(found), set(PROBE_PACK_VALUES))
        for key, call in found.items():
            fmt, named = PROBE_PACK_VALUES[key]
            with self.subTest(struct_call=key):
                self.assertIsInstance(call.args[0], ast.Name)
                self.assertEqual(call.args[0].id, fmt)
                self.assertIn(fmt, tables)
                literal = {i: _eval_int(a) for i, a in enumerate(call.args[1:]) if _eval_int(a) is not None}
                self.assertEqual(set(literal), set(named))
                for index, name in named.items():
                    self.assertEqual(literal[index], self.resolve_at((PROBE_FILE,) + key, name), (key, index, name))

    # --- Stage 2 Task 10: the fork path's exits, the helper sample sources and the AArch32 generator ------------------
    def test_probe_fork_path_errno_exits_are_named(self):
        """Stage 2 Task 10 (S2-D15 A, S2-D17 A; scan X21): the fork child maps an attempt's errno through
        _HELPER_ERRNO_EXITS alone. Its rows are exactly PROBE_HELPER_ERRNO_EXITS (covered errnos, named exits), any other
        errno exits _HELPER_EXIT_OTHER_ERRNO, the child's exits are exactly PROBE_HELPER_CHILD_EXITS, and the parent
        accepts exactly _HELPER_EXIT_DENIED, and _HELPER_EXIT_NO_ROUTE for the measured helper rows only (Task 23,
        S2-R107 D2; PROBE_ABI_COMPARES)."""
        values = self.probe_module_values()
        for name, code in PROBE_HELPER_EXIT_CODES.items():
            with self.subTest(exit=name):
                self.assertIsInstance(values.get(name), ast.Constant)
                self.assertEqual(values[name].value, code)
        table = values.get('_HELPER_ERRNO_EXITS')
        self.assertIsInstance(table, ast.Tuple)
        self.assertEqual([tuple(ast.unparse(e) for e in row.elts) for row in table.elts], list(PROBE_HELPER_ERRNO_EXITS))
        self.assertEqual([self.covered(PROBE_ABI_CONSTANTS[errno]) for errno, _ in PROBE_HELPER_ERRNO_EXITS],
                         [self.covered('EPERM'), self.covered('EACCES'), self.covered('ENETUNREACH')])
        self.assertEqual([ast.unparse(n) for n in self.nodes(PROBE_FILE, '_helper_errno_exit', ast.Return)],
                         ['return dict(_HELPER_ERRNO_EXITS).get(errno, _HELPER_EXIT_OTHER_ERRNO)'])
        function = self.nodes(PROBE_FILE, '_helper_errno_exit', ast.FunctionDef)
        self.assertEqual(len(function), 1)
        self.assertEqual(_int_constants(function[0]), [])
        exits = [ast.unparse(n) for n in self.nodes(PROBE_FILE, 'NativeProbeContext._helper', ast.Call)
                 if ast.unparse(n.func) == 'b.os._exit']
        self.assertEqual(exits, PROBE_HELPER_CHILD_EXITS)

    def helper_value(self, name):
        """A HELPER_PROTOCOL_LITERALS, PROBE_POLICY_LITERALS, POLICY_LITERALS, R13_LITERALS or coverage v2 value."""
        if name in HELPER_PROTOCOL_LITERALS:
            return HELPER_PROTOCOL_LITERALS[name][0]
        if name in PROBE_POLICY_LITERALS:
            return PROBE_POLICY_LITERALS[name][0]
        return self.resolve(name)

    def test_helper_sample_source_literals_are_bound(self):
        """Stage 2 Task 10 (S2-D15 A; scan X1, X37): every integer literal of each helper sample source is the value of
        one listed object-like #define, which equals its coverage v2 symbol, policy literal or helper protocol literal;
        only 0 and 1 appear elsewhere, and no raw syscall takes a literal argument. Kernel names (__NR_*, errnos, the
        capability header) stay symbolic and come from the pinned tree's headers at construction. The alternate-entry
        bit lies inside the filter's killed NR_HIGH_BITS_MASK; helper_samples_test runs the filters on it."""
        self.assertEqual(sorted(path.name for path in HELPER_SOURCE_DIR.glob('*.c')), sorted(HELPER_SOURCE_DEFINES))
        for name, (value, reason) in HELPER_PROTOCOL_LITERALS.items():
            self.assertIs(type(value), int, name)
            self.assertGreater(len(reason), 30, name)
        self.assertFalse(set(HELPER_PROTOCOL_LITERALS) & (set(POLICY_LITERALS) | set(R13_LITERALS)
                                                          | set(PROBE_POLICY_LITERALS) | set(self.V)))
        bit, mask = HELPER_PROTOCOL_LITERALS['ALTERNATE_ENTRY_BIT'][0], POLICY_LITERALS['NR_HIGH_BITS_MASK'][0]
        self.assertEqual((bit & mask, bin(bit).count('1')), (bit, 1))
        self.assertLess(bit, 1 << 31)
        for fname, table in HELPER_SOURCE_DEFINES.items():
            with self.subTest(source=fname):
                code = _c_code(HELPER_SOURCE_DIR / fname)
                defines, stray = {}, []
                for line in code.splitlines():
                    match = _C_LITERAL_DEFINE.fullmatch(line)
                    if match:
                        self.assertNotIn(match.group(1), defines, line)
                        defines[match.group(1)] = int(match.group(2), 0)
                    else:
                        stray += [literal for literal in _C_INT.findall(line) if int(literal, 0) not in (0, 1)]
                self.assertEqual(stray, [])
                self.assertEqual(set(defines), set(table))
                for define, binding in table.items():
                    self.assertEqual(defines[define], self.helper_value(binding), (define, binding))
                calls = _c_syscall_args(code)
                self.assertTrue(calls)
                for args in calls:
                    self.assertEqual([arg for arg in args if _C_INT.fullmatch(arg)], [], args)

    def test_aarch32_sample_literals_are_justified(self):
        """Stage 2 Task 10 (S2-D15 A, scan X37): the AArch32 generator's module constants are exactly
        AARCH32_SAMPLE_LITERALS, each justified from the pinned archive (EM_ARM and the AArch32 __NR_getpid through
        R13_LITERALS); it holds no other int or bytes literal; and its bytes are exactly the ELF32 file those values
        describe: the header, one PT_LOAD program header, then mov r7, #getpid; svc #0; the BUG instruction."""
        self.assertTrue(AARCH32_SAMPLE_PATH.is_file(), 'appliance/make_aarch32_sample.py must exist')
        tree = ast.parse(AARCH32_SAMPLE_PATH.read_text())
        assigned = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                self.assertEqual(len(node.targets), 1, ast.unparse(node))
                self.assertIsInstance(node.targets[0], ast.Name, ast.unparse(node))
                self.assertNotIn(node.targets[0].id, assigned)
                assigned[node.targets[0].id] = node.value
        self.assertEqual({name: node.value for name, node in assigned.items()},
                         {name: value for name, (value, _) in AARCH32_SAMPLE_LITERALS.items()})
        named = {id(node) for node in assigned.values()}
        stray = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and type(n.value) in (int, bytes)
                 and id(n) not in named]
        self.assertEqual(stray, [])
        for name, (value, reason) in AARCH32_SAMPLE_LITERALS.items():
            with self.subTest(literal=name):
                self.assertRegex(reason, r'linux-6\.8/[A-Za-z0-9_/.-]+:\d+')
                self.assertGreater(len(reason), 40)
        L = {name: value for name, (value, _) in AARCH32_SAMPLE_LITERALS.items()}
        self.assertEqual((L['_EM_ARM'], L['_AARCH32_NR_GETPID']),
                         (R13_LITERALS['EM_ARM'][0], R13_LITERALS['AARCH32_NR_GETPID'][0]))
        self.assertNotEqual(L['_EM_ARM'], self.covered('EM_AARCH64'))
        self.assertEqual((L['_ELF32_EHDR'], L['_ELF32_PHDR'], L['_A32_INSTRUCTION']), ('<16sHHIIIIIHHHHHH', '<8I', '<I'))
        header, program = struct.calcsize('<16sHHIIIIIHHHHHH'), struct.calcsize('<8I')
        self.assertEqual((header, program, len(L['_ELFMAG'])), (52, 32, 4))
        # mov r7, #imm8 holds the number in its low byte; the entry is word aligned (A32 state, bit 0 clear); the load
        # address is a multiple of the power-of-two segment alignment.
        self.assertEqual(L['_A32_MOV_R7_IMM8'] & 0xff, 0)
        self.assertLess(L['_AARCH32_NR_GETPID'], 0x100)
        self.assertEqual((L['_LOAD_ADDRESS'] % L['_SEGMENT_ALIGN'], L['_SEGMENT_ALIGN'] & (L['_SEGMENT_ALIGN'] - 1)),
                         (0, 0))
        code = struct.pack('<3I', L['_A32_MOV_R7_IMM8'] | L['_AARCH32_NR_GETPID'], L['_A32_SVC_0'], L['_A32_BUG'])
        size = header + program + len(code)
        entry = L['_LOAD_ADDRESS'] + header + program
        self.assertEqual(entry % 4, 0)
        ident = L['_ELFMAG'] + bytes((L['_ELFCLASS32'], L['_ELFDATA2LSB'], L['_EV_CURRENT'], L['_ELFOSABI_NONE']))
        ident += bytes(L['_EI_NIDENT'] - len(ident))
        expected = (struct.pack('<16sHHIIIIIHHHHHH', ident, L['_ET_EXEC'], L['_EM_ARM'], L['_EV_CURRENT'], entry,
                                header, 0, L['_EF_ARM_EABI_VER5'], header, program, 1, 0, 0, 0)
                    + struct.pack('<8I', L['_PT_LOAD'], 0, L['_LOAD_ADDRESS'], L['_LOAD_ADDRESS'], size, size,
                                  L['_PF_R'] | L['_PF_X'], L['_SEGMENT_ALIGN'])
                    + code)
        self.assertEqual(len(expected), 96)
        spec_ = importlib.util.spec_from_file_location('task10_aarch32_sample_binding', AARCH32_SAMPLE_PATH)
        module = importlib.util.module_from_spec(spec_)
        spec_.loader.exec_module(module)
        self.assertEqual(module.aarch32_sample(), expected)


    # --- Stage 2 Task 3: guest/event_port.py (scan X1) ---------------------------------------------------------------
    def event_port_module_values(self):
        """name -> value node of every module-level assignment in event_port.py; a name bound twice fails."""
        found = {}
        for node in self.nodes(EVENT_PORT_FILE, '<module>', ast.Assign):
            self.assertEqual(len(node.targets), 1, ast.unparse(node))
            self.assertIsInstance(node.targets[0], ast.Name, ast.unparse(node))
            self.assertNotIn(node.targets[0].id, found, node.targets[0].id)
            found[node.targets[0].id] = node.value
        return found

    def test_event_port_syscall_sites_use_covered_numbers_and_named_arguments(self):
        """Each syscall(...) site of guest/event_port.py is a SITE_ARGS row with a covered literal number, no int
        literal argument, no nested int constant and exactly its EVENT_PORT_SITE_ARGUMENTS list; every name it
        passes is a bound module constant or a parameter."""
        found = {key: call for key, (call, _) in self.site_table().items() if key[0] == EVENT_PORT_FILE}
        rows = {key for key in SITE_ARGS if key[0] == EVENT_PORT_FILE}
        self.assertEqual(set(found), rows)
        self.assertEqual(set(EVENT_PORT_SITE_ARGUMENTS), rows)
        opaque = [ast.unparse(call.func) for call in _syscall_calls(self.trees[EVENT_PORT_FILE])
                  if not (call.args and isinstance(call.args[0], ast.Constant) and type(call.args[0].value) is int)]
        self.assertEqual(opaque, [])
        for key, call in found.items():
            with self.subTest(site=key):
                self.assertEqual(SITE_ARGS[key][1:], ({},))
                self.assertEqual(tuple(ast.unparse(arg) for arg in call.args[1:]), EVENT_PORT_SITE_ARGUMENTS[key])
                self.assertEqual([_int_constants(arg) for arg in call.args[1:]], [[]] * (len(call.args) - 1))
        self.assertEqual({sym for (fname, *_), (sym, *_) in SITE_ARGS.items() if fname == EVENT_PORT_FILE},
                         {'__NR_socket', '__NR_bind', '__NR_setsockopt', '__NR_getsockopt', '__NR_inotify_init1',
                          '__NR_inotify_add_watch', '__NR_sendto', '__NR_recvmsg'})
        # P88/C10-19 and F2-F4: exactly one sendto and one recvmsg site; the socket options pass only the allowlist.
        self.assertEqual(sorted(sym for (fname, *_), (sym, *_) in SITE_ARGS.items()
                                if fname == EVENT_PORT_FILE and sym in ('__NR_sendto', '__NR_recvmsg')),
                         ['__NR_recvmsg', '__NR_sendto'])
        calls = {}
        for qual, node in self.scoped[EVENT_PORT_FILE]:
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ('_setsockopt', '_getsockopt')):
                calls.setdefault((qual, node.func.attr), []).append(node)
        got = {key: [(ast.unparse(c.args[1]), ast.unparse(c.args[2])) for c in _source_order(nodes)]
               for key, nodes in calls.items()}
        self.assertEqual(got, EVENT_PORT_SOCKOPT_CALLS)

    def test_event_port_constants_match_named_symbols(self):
        """Every module-level name of event_port.py is exactly one table entry: a coverage v2 OR (in source order), an
        R13 layout literal or its computed size, a cited R13 or policy value, or a fixed structural expression.
        The policy bounds equal the owner's own bounds in topology.py."""
        values = self.event_port_module_values()
        tables = (EVENT_PORT_ABI_CONSTANTS, EVENT_PORT_LAYOUT_LITERALS, EVENT_PORT_LAYOUT_SIZES,
                  EVENT_PORT_POLICY_LITERALS, EVENT_PORT_STRUCTURAL)
        names = [name for table in tables for name in table]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(values), set(names))
        for name, symbols in EVENT_PORT_ABI_CONSTANTS.items():
            with self.subTest(constant=name):
                self.assertEqual(self.or_elements(values[name]), [self.covered(s) for s in symbols], name)
        for name, layout in EVENT_PORT_LAYOUT_SIZES.items():
            self.assertEqual(ast.unparse(values[name]), 'struct.calcsize(%s)' % layout, name)
        for name, (value, reason) in EVENT_PORT_POLICY_LITERALS.items():
            with self.subTest(policy=name):
                self.assertIs(type(value), int)
                self.assertGreater(len(reason), 30, name)
                self.assertEqual(_eval_int(values[name]), value, name)
                self.assertNotIn(name, self.V)
        for name, text in EVENT_PORT_STRUCTURAL.items():
            self.assertEqual(ast.unparse(values[name]), text, name)
        imports = [alias.name for node in self.nodes(EVENT_PORT_FILE, '<module>', (ast.Import, ast.ImportFrom))
                   for alias in node.names]
        self.assertEqual(tuple(imports), EVENT_PORT_IMPORTS)
        # The policy bounds are the owner's (topology.py): records per poll and per exchange, bytes per record, the
        # R4 reply window; the F3 effective size is the request doubled (net/core/sock.c:957-975).
        owner_bounds = {
            '_POLL_RECORDS': ('BootstrapEventOwner._consume_records', 'len(records)'),
            '_EXCHANGE_RECORDS': ('BootstrapEventOwner._audit_exchange', 'len(records)'),
            '_RECEIVE_BYTES': ('BootstrapEventOwner._record', 'len(raw)'),
        }
        for name, (qual, left) in owner_bounds.items():
            compares = [n for n in self.nodes('topology.py', qual, ast.Compare)
                        if any(ast.unparse(part) == left for part in [n.left] + n.comparators)]
            self.assertIn(EVENT_PORT_POLICY_LITERALS[name][0],
                          [_eval_int(c) for n in compares for c in [n.left] + n.comparators], name)
        window = [_eval_int(n.right) for n in self.nodes('topology.py', 'BootstrapEventOwner._verify_health_and_rules',
                                                          ast.BinOp) if ast.unparse(n.left) == 'now']
        self.assertIn(EVENT_PORT_POLICY_LITERALS['_REPLY_WAIT_MS'][0], window)
        self.assertEqual(EVENT_PORT_POLICY_LITERALS['_RCVBUF_EFFECTIVE'][0],
                         2 * EVENT_PORT_POLICY_LITERALS['_RCVBUF_REQUEST'][0])
        self.assertEqual(EVENT_PORT_POLICY_LITERALS['_U32_MAX'][0], 2 ** 32 - 1)

    def test_event_port_layout_literals_are_justified(self):
        """R13 layouts of event_port.py: each struct format is its EVENT_PORT_LAYOUT_LITERALS literal, cited from the
        pinned archive and equal, field by field, to the reviewed event reference v2's layout record or to the
        probe's LAYOUT_LITERALS; the offsets follow from the formats; every struct call names a layout constant and
        passes no int literal; the nl_groups width gives _GROUP_BITS."""
        values = self.event_port_module_values()
        for name, (literal, size, reason) in EVENT_PORT_LAYOUT_LITERALS.items():
            with self.subTest(layout=name):
                self.assertIsInstance(values[name], ast.Constant)
                self.assertEqual(values[name].value, literal)
                self.assertRegex(reason, r'linux-6\.8/[A-Za-z0-9_/.-]+\.h:\d+')
                if type(literal) is str:
                    self.assertEqual(struct.calcsize(literal), size, name)
                else:
                    self.assertIsNone(size, name)
        reference = {r['id']: r['value'] for r in json.loads(EVENT_REFERENCE_V2.read_bytes())['records']}

        def fields(fmt):
            """(offset, size) of each field of a padding-free little-endian struct format."""
            out, offset = [], 0
            for count, code in re.findall(r'(\d*)([a-zA-Z])', fmt[1:]):
                size = struct.calcsize('<' + count + code)
                if code in 'sx':
                    out.append((offset, size))
                else:
                    out += [(offset + i * struct.calcsize('<' + code), struct.calcsize('<' + code))
                            for i in range(int(count or 1))]
                offset += size
            return out
        for name, record in (('_SOCKADDR_NL', 'sockaddr_nl'), ('_NLMSGHDR', 'nlmsghdr'), ('_NLMSGERR', 'nlmsgerr'),
                             ('_INOTIFY_EVENT', 'inotify_event')):
            with self.subTest(record=record):
                layout = [(f['offset'], f['size']) for f in reference[record] if f['size']]
                self.assertEqual(fields(EVENT_PORT_LAYOUT_LITERALS[name][0]), layout, name)
        names = [f['name'] for f in reference['inotify_event']]
        self.assertEqual(names[-1], 'name')
        self.assertEqual(reference['inotify_event'][-1]['offset'], struct.calcsize(EVENT_PORT_LAYOUT_LITERALS['_INOTIFY_EVENT'][0]))
        groups = next(f for f in reference['sockaddr_nl'] if f['name'] == 'nl_groups')
        self.assertEqual(EVENT_PORT_POLICY_LITERALS['_GROUP_BITS'][0], 8 * groups['size'])
        for name in ('_IOVEC', '_USER_MSGHDR', '_MSG_IOV'):
            self.assertEqual(EVENT_PORT_LAYOUT_LITERALS[name], LAYOUT_LITERALS[name], name)
        self.assertEqual(EVENT_PORT_LAYOUT_LITERALS['_MSG_NAME'][0], 0)
        self.assertEqual(EVENT_PORT_LAYOUT_LITERALS['_MSG_IOV'][0], struct.calcsize('<Qi4x'))
        self.assertEqual(EVENT_PORT_LAYOUT_LITERALS['_IOV_BASE'][0], 0)
        nlmsgerr = {f['name']: f for f in reference['nlmsgerr']}
        self.assertEqual(nlmsgerr['msg']['size'], struct.calcsize(EVENT_PORT_LAYOUT_LITERALS['_NLMSGHDR'][0]))
        formats = {name for name, (literal, *_) in EVENT_PORT_LAYOUT_LITERALS.items() if type(literal) is str}
        struct_calls = [node for qual, node in self.scoped[EVENT_PORT_FILE] if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == 'struct']
        self.assertGreater(len(struct_calls), 10)
        for call in struct_calls:
            with self.subTest(struct_call=ast.unparse(call)):
                self.assertIsInstance(call.args[0], ast.Name)
                self.assertIn(call.args[0].id, formats)
                self.assertEqual([_eval_int(a) for a in call.args[1:] if _eval_int(a) is not None], [])

    def test_event_port_function_bodies_hold_only_listed_ints(self):
        """No Linux value is spelled inside an event_port.py function: each body's int constants are exactly its
        EVENT_PORT_BODY_INTS entry (in source order), apart from each syscall site's number, which SITE_ARGS binds; and
        the only errno comparisons name _EAGAIN."""
        found = {}
        for qual, node in self.scoped[EVENT_PORT_FILE]:
            if isinstance(node, ast.FunctionDef):
                inner = [n for n in ast.walk(node) if n is not node and isinstance(n, ast.FunctionDef)]
                self.assertEqual(inner, [], qual)
                numbers = {id(call.args[0]) for call in _syscall_calls(node) if call.args}
                ints = [n.value for n in _source_order(n for n in ast.walk(node) if isinstance(n, ast.Constant)
                                                       and type(n.value) is int and id(n) not in numbers)]
                if ints:
                    found[qual if qual.endswith(node.name) else qual + '.' + node.name] = ints
        self.assertEqual(found, EVENT_PORT_BODY_INTS)
        compares = {}
        for qual, node in self.scoped[EVENT_PORT_FILE]:
            if isinstance(node, ast.Compare) and 'errno' in ast.unparse(node):
                self.assertEqual(len(node.ops), 1, ast.unparse(node))
                compares.setdefault(qual, []).append(
                    (ast.unparse(node.left), type(node.ops[0]).__name__, ast.unparse(node.comparators[0])))
        self.assertEqual(compares, EVENT_PORT_ERRNO_COMPARES)


    # --- Stage 2 Task 9: tests/guest/probe_fixtures.py joins the probe binding (scan X1; contract S1) ---------------
    def probe_fixture_module_values(self):
        """name -> value node of every module-level assignment in probe_fixtures.py; a name bound twice fails."""
        found = {}
        for node in self.nodes(PROBE_FIXTURES_FILE, '<module>', ast.Assign):
            self.assertEqual(len(node.targets), 1, ast.unparse(node))
            self.assertIsInstance(node.targets[0], ast.Name, ast.unparse(node))
            self.assertNotIn(node.targets[0].id, found, node.targets[0].id)
            found[node.targets[0].id] = node.value
        return found

    def test_probe_fixture_syscall_sites_use_covered_numbers_and_named_arguments(self):
        """Each syscall(...) site of tests/guest/probe_fixtures.py is a SITE_ARGS row with a covered literal number, no
        int literal argument, no nested int constant and exactly its PROBE_FIXTURE_SITE_ARGUMENTS list. The fixture
        process drops to its uid before it becomes dumpable, and the diverging thread's seccomp passes no flag."""
        found = {key: call for key, (call, _) in self.site_table().items() if key[0] == PROBE_FIXTURES_FILE}
        rows = {key for key in SITE_ARGS if key[0] == PROBE_FIXTURES_FILE}
        self.assertEqual(set(found), rows)
        self.assertEqual(set(PROBE_FIXTURE_SITE_ARGUMENTS), rows)
        opaque = [ast.unparse(call.func) for call in _syscall_calls(self.trees[PROBE_FIXTURES_FILE])
                  if not (call.args and isinstance(call.args[0], ast.Constant) and type(call.args[0].value) is int)]
        self.assertEqual(opaque, [])
        for key, call in found.items():
            with self.subTest(site=key):
                self.assertEqual(SITE_ARGS[key][1:], ({},))
                self.assertEqual(call.keywords, [])
                self.assertEqual(tuple(ast.unparse(arg) for arg in call.args[1:]), PROBE_FIXTURE_SITE_ARGUMENTS[key])
                self.assertEqual([_int_constants(arg) for arg in call.args[1:]], [[]] * (len(call.args) - 1))
        self.assertEqual(sorted(sym for (fname, *_), (sym, *_) in SITE_ARGS.items() if fname == PROBE_FIXTURES_FILE),
                         sorted(['__NR_seccomp', '__NR_close_range', '__NR_close_range', '__NR_setgroups', '__NR_setresgid',
                                 '__NR_setresuid', '__NR_prctl', '__NR_socket', '__NR_bind', '__NR_listen',
                                 '__NR_socket', '__NR_connect']))
        place = 'NativeFixtureAuthority.place_foreign_fixture'
        order = [SITE_ARGS[(PROBE_FIXTURES_FILE, place, n)][0] for n in range(6)]
        self.assertEqual(order, ['__NR_close_range', '__NR_close_range', '__NR_setgroups', '__NR_setresgid',
                                 '__NR_setresuid', '__NR_prctl'])
        # S2-R32: the one readiness pipe is O_CLOEXEC, and the child writes its byte only after the dumpable prctl.
        pipes = [ast.unparse(node) for qual, node in self.scoped[PROBE_FIXTURES_FILE] if isinstance(node, ast.Call)
                 and ast.unparse(node.func).endswith('.pipe2')]
        self.assertEqual(pipes, ['b.os.pipe2(_O_CLOEXEC)'])
        prctl = found[(PROBE_FIXTURES_FILE, place, 5)]
        writes = [node for qual, node in self.scoped[PROBE_FIXTURES_FILE] if qual == place and isinstance(node, ast.Call)
                  and ast.unparse(node.func) == 'b.os.write']
        self.assertEqual([ast.unparse(node) for node in writes], ['b.os.write(write_end, _FIXTURE_READY)'])
        self.assertGreater((writes[0].lineno, writes[0].col_offset), (prctl.lineno, prctl.col_offset))

    def test_probe_fixture_constants_match_named_symbols(self):
        """Every module-level name of probe_fixtures.py is exactly one table entry: a coverage v2 OR (in source order),
        an R13 layout literal, a justified policy value, or a structural value holding only its listed ints. The
        imports reach no socket, os, ctypes or subprocess module."""
        values = self.probe_fixture_module_values()
        tables = (PROBE_FIXTURE_ABI_CONSTANTS, PROBE_FIXTURE_LAYOUT_LITERALS, PROBE_FIXTURE_POLICY_LITERALS,
                  PROBE_FIXTURE_STRUCTURAL)
        names = [name for table in tables for name in table]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(values), set(names))
        for name, symbols in PROBE_FIXTURE_ABI_CONSTANTS.items():
            with self.subTest(constant=name):
                self.assertEqual(self.or_elements(values[name]), [self.covered(s) for s in symbols], name)
        # The dumpable value is SUID_DUMP_USER, never the filter's SUID_DUMP_DISABLE (kernel/sys.c PR_SET_DUMPABLE
        # takes only those two).
        self.assertNotEqual(self.covered('SUID_DUMP_USER'), self.covered('SUID_DUMP_DISABLE'))
        for name, (value, reason) in PROBE_FIXTURE_POLICY_LITERALS.items():
            with self.subTest(policy=name):
                self.assertIs(type(value), int)
                self.assertGreater(len(reason), 30, name)
                self.assertEqual(_eval_int(values[name]), value, name)
                self.assertNotIn(name, self.V)
        for name, ints in PROBE_FIXTURE_STRUCTURAL.items():
            self.assertEqual(_int_constants(values[name]), ints, name)
        imports = []
        for node in self.nodes(PROBE_FIXTURES_FILE, '<module>', (ast.Import, ast.ImportFrom)):
            imports += [alias.name if isinstance(node, ast.Import) else node.module + '.' + alias.name
                        for alias in node.names]
        self.assertEqual(tuple(imports), PROBE_FIXTURE_IMPORTS)

    def test_probe_fixture_layout_and_function_bodies_hold_only_listed_values(self):
        """The sock_fprog layout is its cited R13 literal and equals the probe's SOCK_FPROG_BYTES; the one struct call
        names it and passes no int literal; each function body holds exactly its PROBE_FIXTURE_BODY_INTS (syscall
        numbers aside); the only status comparison is the SIGSYS wait status (ruling Q3)."""
        values = self.probe_fixture_module_values()
        for name, (literal, size, reason) in PROBE_FIXTURE_LAYOUT_LITERALS.items():
            with self.subTest(layout=name):
                self.assertIsInstance(values[name], ast.Constant)
                self.assertEqual(values[name].value, literal)
                self.assertRegex(reason, r'linux-6\.8/[A-Za-z0-9_/.-]+\.h:\d+')
                if type(literal) is str: self.assertEqual(struct.calcsize(literal), size, name)
                else: self.assertIsNone(size, name)
        fprog = PROBE_FIXTURE_LAYOUT_LITERALS['_SOCK_FPROG'][0]
        self.assertEqual(struct.calcsize(fprog), R13_LITERALS['SOCK_FPROG_BYTES'][0])
        self.assertEqual(PROBE_FIXTURE_LAYOUT_LITERALS['_SOCK_FPROG_FILTER'][0], struct.calcsize(fprog[:-1]))
        struct_calls = [node for qual, node in self.scoped[PROBE_FIXTURES_FILE] if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == 'struct']
        self.assertEqual([ast.unparse(call) for call in struct_calls],
                         ['struct.pack(_SOCK_FPROG, _ONE_INSTRUCTION, _POINTER_SLOT)'])
        numbers = {id(call.args[0]) for call in _syscall_calls(self.trees[PROBE_FIXTURES_FILE]) if call.args}
        found = {}
        for qual, node in self.scoped[PROBE_FIXTURES_FILE]:
            if qual != '<module>' and isinstance(node, ast.Constant) and type(node.value) is int and id(node) not in numbers:
                found.setdefault(qual, []).append(node)
        self.assertEqual({qual: [n.value for n in _source_order(nodes)] for qual, nodes in found.items()},
                         PROBE_FIXTURE_BODY_INTS)
        compares = {}
        for qual, node in self.scoped[PROBE_FIXTURES_FILE]:
            text = ast.unparse(node) if isinstance(node, ast.Compare) else ''
            if any(word in text for word in ('errno', 'waitstatus', '_SIG')):
                self.assertEqual(len(node.ops), 1, text)
                compares.setdefault(qual, []).append(
                    (ast.unparse(node.left), type(node.ops[0]).__name__, ast.unparse(node.comparators[0])))
        self.assertEqual(compares, PROBE_FIXTURE_STATUS_COMPARES)


    # --- Stage 2 Task 5: the native storage port (guest/storage.py; contract S6, C10-65, C10-67) -------------------
    def storage_module_values(self):
        """name -> value node of every single-name module-level assignment in storage.py; a name bound twice fails."""
        found = {}
        for node in self.nodes(STORAGE_FILE, '<module>', ast.Assign):
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.assertNotIn(node.targets[0].id, found, node.targets[0].id)
                found[node.targets[0].id] = node.value
        return found

    def test_storage_port_syscall_site_uses_covered_number_and_named_arguments(self):
        """C10-67: the native storage port's only syscall(...) site is fchmodat2 on the descriptor itself: a SITE_ARGS
        row with a covered literal number, no int literal argument, no nested int constant, no keyword and exactly its
        STORAGE_PORT_SITE_ARGUMENTS list."""
        found = {key: call for key, (call, _) in self.site_table().items() if key[0] == STORAGE_FILE}
        rows = {key for key in SITE_ARGS if key[0] == STORAGE_FILE}
        self.assertEqual(set(found), rows)
        self.assertEqual(set(STORAGE_PORT_SITE_ARGUMENTS), rows)
        self.assertEqual(len(list(_syscall_calls(self.trees[STORAGE_FILE]))), len(rows))
        for key, call in found.items():
            with self.subTest(site=key):
                self.assertEqual(SITE_ARGS[key], ('__NR_fchmodat2', {}))
                self.assertEqual(tuple(ast.unparse(arg) for arg in call.args[1:]), STORAGE_PORT_SITE_ARGUMENTS[key])
                self.assertEqual([_int_constants(arg) for arg in call.args[1:]], [[]] * (len(call.args) - 1))
                self.assertEqual(call.keywords, [])

    def test_storage_port_constants_match_named_symbols(self):
        """Each native storage port constant is one table entry: a coverage v2 symbol, a cited R13 or policy value,
        or a fixed expression of those names. Each flag set is a disjoint OR of exactly its symbols; the O_PATH set is
        the whole O_PATH_FLAGS (linux-6.8/fs/open.c:1186, :1266-1270), so the kernel strips nothing from it."""
        values = self.storage_module_values()
        names = list(STORAGE_PORT_ABI_CONSTANTS) + list(STORAGE_PORT_POLICY_LITERALS) + list(STORAGE_PORT_STRUCTURAL)
        self.assertEqual(len(names), len(set(names)))
        self.assertLessEqual(set(names), set(values))
        for name, symbols in STORAGE_PORT_ABI_CONSTANTS.items():
            with self.subTest(constant=name):
                self.assertEqual(self.or_elements(values[name]), [self.covered(s) for s in symbols], name)
        for name, (value, reason) in STORAGE_PORT_POLICY_LITERALS.items():
            with self.subTest(policy=name):
                self.assertIs(type(value), int)
                self.assertGreater(len(reason), 30, name)
                self.assertEqual(_eval_int(values[name]), value, name)
                self.assertNotIn(name, self.V)
        for name, text in STORAGE_PORT_STRUCTURAL.items():
            self.assertEqual(ast.unparse(values[name]), text, name)

        def flag_symbols(node):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
                return flag_symbols(node.left) + flag_symbols(node.right)
            self.assertIsInstance(node, ast.Name, ast.unparse(node))
            if node.id in STORAGE_PORT_ABI_CONSTANTS:
                return list(STORAGE_PORT_ABI_CONSTANTS[node.id])
            self.assertIn(node.id, STORAGE_PORT_STRUCTURAL)
            return flag_symbols(values[node.id])
        for name, symbols in (('_PATH_DIRECTORY', ('O_PATH', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC')),
                              ('_READ_DIRECTORY', ('O_RDONLY', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC')),
                              ('_READ_FILE', ('O_RDONLY', 'O_NOFOLLOW', 'O_NONBLOCK', 'O_CLOEXEC'))):
            with self.subTest(flags=name):
                got = flag_symbols(values[name])
                self.assertEqual(sorted(got), sorted(symbols))
                acc = 0
                for symbol in got:
                    self.assertEqual(acc & self.covered(symbol), 0, (name, symbol))  # disjoint flag bits
                    acc |= self.covered(symbol)

    def test_storage_port_opens_pass_named_flags_and_choose_o_path_for_unreadable_directories(self):
        """Every open(...) of the port passes a named flag set (never an int) and at most a dir_fd keyword, exactly as
        STORAGE_PORT_OPEN_CALLS lists; open_directory picks O_PATH exactly when the owner lacks read (C10-67)."""
        found = {}
        for qual, node in self.scoped[STORAGE_FILE]:
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'open':
                found.setdefault(qual, []).append(node)
        got = {}
        for qual, calls in found.items():
            rows = []
            for call in _source_order(calls):
                keywords = {k.arg: ast.unparse(k.value) for k in call.keywords}
                self.assertLessEqual(set(keywords), {'dir_fd'}, (qual, ast.unparse(call)))
                self.assertEqual(len(call.args), 2, (qual, ast.unparse(call)))
                self.assertEqual(_int_constants(call), [], (qual, ast.unparse(call)))
                rows.append((ast.unparse(call.args[0]), ast.unparse(call.args[1]), keywords.get('dir_fd')))
            got[qual] = rows
        self.assertEqual(got, STORAGE_PORT_OPEN_CALLS)
        choices = [ast.unparse(n.value)
                   for n in self.nodes(STORAGE_FILE, 'NativeStoragePort.open_directory', ast.Assign)
                   if ast.unparse(n.targets[0]) == 'flags']
        self.assertEqual(choices, [STORAGE_PORT_DIRECTORY_FLAGS])

    def test_storage_port_function_bodies_hold_only_listed_ints(self):
        """No Linux value is spelled inside the native storage port: the int constants of each NativeStoragePort
        method and of each STORAGE_PORT_FUNCTIONS body are exactly its STORAGE_PORT_BODY_INTS entry (in source order),
        apart from the syscall number SITE_ARGS binds."""
        tree = ast.parse((GUEST / STORAGE_FILE).read_text())
        port = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'NativeStoragePort']
        self.assertEqual(len(port), 1)
        functions = [('NativeStoragePort.' + f.name, f) for f in port[0].body if isinstance(f, ast.FunctionDef)]
        module = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.assertLessEqual(set(STORAGE_PORT_FUNCTIONS), set(module))
        functions += [(name, module[name]) for name in STORAGE_PORT_FUNCTIONS]
        found = {}
        for qual, node in functions:
            numbers = {id(call.args[0]) for call in _syscall_calls(node) if call.args}
            ints = [n.value for n in _source_order(n for n in ast.walk(node) if isinstance(n, ast.Constant)
                                                   and type(n.value) is int and id(n) not in numbers)]
            if ints:
                found[qual] = ints
        self.assertEqual(found, STORAGE_PORT_BODY_INTS)

    def test_topology_port_flag_set_is_exactly_the_named_symbols(self):
        """Stage 2 Task 6 (scan X21): the native observation port opens with one flag set, a disjoint OR of exactly
        O_RDONLY, O_CLOEXEC and O_NOFOLLOW through their TOPOLOGY_ABI_CONSTANTS names; NATIVE_OBSERVATION_LIMIT is a
        cited policy value, never a coverage symbol."""
        for name, text in TOPOLOGY_PORT_STRUCTURAL.items():
            self.assertEqual(ast.unparse(self.module_assign(name)), text, name)
        names = [n.id for n in ast.walk(self.module_assign('_OBSERVATION_FLAGS')) if isinstance(n, ast.Name)]
        self.assertLessEqual(set(names), set(TOPOLOGY_ABI_CONSTANTS))
        symbols = [TOPOLOGY_ABI_CONSTANTS[name] for name in names]
        self.assertEqual(sorted(symbols), sorted(TOPOLOGY_PORT_FLAG_SYMBOLS))
        acc = 0
        for symbol in symbols:
            self.assertEqual(acc & self.covered(symbol), 0, symbol)  # disjoint flag bits
            acc |= self.covered(symbol)
        self.assertEqual(acc, self.covered('O_RDONLY') | self.covered('O_CLOEXEC') | self.covered('O_NOFOLLOW'))
        for name, (value, reason) in TOPOLOGY_PORT_POLICY_LITERALS.items():
            with self.subTest(policy=name):
                self.assertGreater(len(reason), 30, name)
                self.assertEqual(_eval_int(self.module_assign(name)), value, name)
                self.assertNotIn(name, self.V)
        # Ruling S2-R24: the 'ro' text is a cited R13 kernel text format, a bytes literal, never a coverage symbol.
        for name, (value, reason) in TOPOLOGY_PORT_TEXT_LITERALS.items():
            with self.subTest(text=name):
                self.assertGreater(len(reason), 30, name)
                node = self.module_assign(name)
                self.assertIsInstance(node, ast.Constant, name)
                self.assertEqual(node.value, value, name)
                self.assertNotIn(name, self.V)

    def test_topology_port_opens_pass_the_named_flag_set(self):
        """Every open(...) call in topology.py passes the named flag set (never an int) and no keyword, exactly as
        TOPOLOGY_PORT_OPEN_CALLS lists: the port's one open of a fixed path, and the device source's one open of the
        virtio_blk disk's 'ro' attribute (ruling S2-R24)."""
        found = {}
        for qual, node in self.scoped['topology.py']:
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'open':
                found.setdefault(qual, []).append(node)
        got = {}
        for qual, calls in found.items():
            rows = []
            for call in _source_order(calls):
                self.assertEqual((len(call.args), call.keywords), (2, []), (qual, ast.unparse(call)))
                self.assertEqual(_int_constants(call), [], (qual, ast.unparse(call)))
                rows.append((ast.unparse(call.args[0]), ast.unparse(call.args[1])))
            got[qual] = rows
        self.assertEqual(got, TOPOLOGY_PORT_OPEN_CALLS)

    def test_topology_port_bodies_hold_only_listed_ints(self):
        """No Linux value is spelled inside the native topology port or the device source: the int constants of each
        method of TOPOLOGY_PORT_CLASSES and of each TOPOLOGY_PORT_FUNCTIONS body are exactly TOPOLOGY_PORT_BODY_INTS."""
        tree = ast.parse((GUEST / 'topology.py').read_text())
        classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
        module = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.assertLessEqual(set(TOPOLOGY_PORT_CLASSES), set(classes))
        self.assertLessEqual(set(TOPOLOGY_PORT_FUNCTIONS), set(module))
        functions = [(cls + '.' + f.name, f) for cls in TOPOLOGY_PORT_CLASSES
                     for f in classes[cls].body if isinstance(f, ast.FunctionDef)]
        functions += [(name, module[name]) for name in TOPOLOGY_PORT_FUNCTIONS]
        found = {}
        for qual, node in functions:
            ints = _int_constants(node)
            if ints:
                found[qual] = ints
        self.assertEqual(found, TOPOLOGY_PORT_BODY_INTS)

    # --- Stage 2 Task 11: the appliance init guest/init.py joins GUEST_MODULES (scan X1; contract S6) ---------------
    def init_module_values(self):
        """name -> value node of every module-level assignment in init.py; a name bound twice fails."""
        found = {}
        for node in self.nodes(INIT_FILE, '<module>', ast.Assign):
            self.assertEqual(len(node.targets), 1, ast.unparse(node))
            self.assertIsInstance(node.targets[0], ast.Name, ast.unparse(node))
            self.assertNotIn(node.targets[0].id, found, node.targets[0].id)
            found[node.targets[0].id] = node.value
        return found

    def test_init_syscall_sites_use_covered_numbers_and_named_arguments(self):
        """Each syscall(...) site of guest/init.py is a SITE_ARGS row with a covered literal number, no int literal
        argument, no nested int constant, no keyword and exactly its INIT_SITE_ARGUMENTS list; the init's raw
        syscalls are exactly mount, socket and reboot."""
        found = {key: call for key, (call, _) in self.site_table().items() if key[0] == INIT_FILE}
        rows = {key for key in SITE_ARGS if key[0] == INIT_FILE}
        self.assertEqual(set(found), rows)
        self.assertEqual(set(INIT_SITE_ARGUMENTS), rows)
        opaque = [ast.unparse(call.func) for call in _syscall_calls(self.trees[INIT_FILE])
                  if not (call.args and isinstance(call.args[0], ast.Constant) and type(call.args[0].value) is int)]
        self.assertEqual(opaque, ['self._libc.syscall'])
        for key, call in found.items():
            with self.subTest(site=key):
                self.assertEqual(SITE_ARGS[key][1:], ({},))
                self.assertEqual(call.keywords, [])
                self.assertEqual(tuple(ast.unparse(arg) for arg in call.args[1:]), INIT_SITE_ARGUMENTS[key])
                self.assertEqual([_int_constants(arg) for arg in call.args[1:]], [[]] * (len(call.args) - 1))
        self.assertEqual(sorted(sym for (fname, *_), (sym, *_) in SITE_ARGS.items() if fname == INIT_FILE),
                         ['__NR_mount', '__NR_reboot', '__NR_socket'])

    def test_init_constants_match_named_symbols(self):
        """Every module-level name of init.py is exactly one table entry: a coverage v2 OR (in source order), an R13
        layout literal, a cited policy value, or a fixed structural expression holding no int. The cfmakeraw
        constants are exactly termios(3)'s cfmakeraw; no init value names the audit, netlink, seccomp or prctl ABI."""
        values = self.init_module_values()
        tables = (INIT_ABI_CONSTANTS, INIT_LAYOUT_LITERALS, INIT_POLICY_LITERALS, INIT_STRUCTURAL)
        names = [name for table in tables for name in table]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(values), set(names))
        for name, symbols in INIT_ABI_CONSTANTS.items():
            with self.subTest(constant=name):
                self.assertEqual(self.or_elements(values[name]), [self.covered(s) for s in symbols], name)
        for name, symbols in CFMAKERAW_SYMBOLS.items():
            self.assertEqual(INIT_ABI_CONSTANTS[name], symbols, name)
        named = {symbol for symbols in INIT_ABI_CONSTANTS.values() for symbol in symbols}
        self.assertEqual(sorted(s for s in named if s.startswith(INIT_FORBIDDEN_PREFIXES)), [])
        for name, (value, reason) in INIT_POLICY_LITERALS.items():
            with self.subTest(policy=name):
                self.assertGreater(len(reason), 30, name)
                self.assertEqual(ast.literal_eval(values[name]), value, name)
                self.assertNotIn(name, self.V)
        for name, text in INIT_STRUCTURAL.items():
            with self.subTest(structural=name):
                self.assertEqual(ast.unparse(values[name]), text, name)
                self.assertEqual(_int_constants(values[name]), [], name)
        imports = [alias.name for node in self.nodes(INIT_FILE, '<module>', (ast.Import, ast.ImportFrom))
                   for alias in node.names]
        self.assertEqual(tuple(imports), INIT_IMPORTS)
        inner = {}
        for qual, node in self.scoped[INIT_FILE]:
            if qual != '<module>' and isinstance(node, (ast.Import, ast.ImportFrom)):
                self.assertIsInstance(node, ast.Import, qual)
                inner[qual] = inner.get(qual, ()) + tuple(alias.name for alias in node.names)
        self.assertEqual(inner, INIT_FUNCTION_IMPORTS)

    def test_init_layout_and_function_bodies_hold_only_listed_values(self):
        """struct ifreq is its cited R13 literal: IFNAMSIZ name bytes, ifr_flags right after them, the 24-byte union;
        the one struct call names it and passes no int literal; each function body holds exactly its INIT_BODY_INTS
        (syscall numbers aside)."""
        values = self.init_module_values()
        for name, (literal, size, reason) in INIT_LAYOUT_LITERALS.items():
            with self.subTest(layout=name):
                self.assertIn(name, values)
                self.assertIsInstance(values[name], ast.Constant)
                self.assertEqual(values[name].value, literal)
                self.assertRegex(reason, r'linux-6\.8/[A-Za-z0-9_/.-]+\.h:\d+')
                self.assertEqual(struct.calcsize(literal), size, name)
        ifreq = INIT_LAYOUT_LITERALS['_IFREQ'][0]
        self.assertEqual(ifreq, '<%dsh%dx' % (self.covered('IFNAMSIZ'), INIT_IFRU_BYTES - 2))
        self.assertEqual(struct.calcsize(ifreq), self.covered('IFNAMSIZ') + INIT_IFRU_BYTES)
        struct_calls = [ast.unparse(node) for qual, node in self.scoped[INIT_FILE] if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == 'struct']
        self.assertEqual(struct_calls, ["struct.pack(_IFREQ, b'lo', _IFF_UP)"])
        # self.scoped[INIT_FILE] is its own parse (GUEST_MODULES), so the syscall numbers are taken from that tree.
        tree = next(node for qual, node in self.scoped[INIT_FILE] if isinstance(node, ast.Module))
        numbers = {id(call.args[0]) for call in _syscall_calls(tree) if call.args}
        found = {}
        for qual, node in self.scoped[INIT_FILE]:
            if qual != '<module>' and isinstance(node, ast.Constant) and type(node.value) is int and id(node) not in numbers:
                found.setdefault(qual, []).append(node)
        self.assertEqual({qual: [n.value for n in _source_order(nodes)] for qual, nodes in found.items()},
                         INIT_BODY_INTS)
        module_ints = [n for q, n in self.scoped[INIT_FILE] if q == '<module>' and isinstance(n, ast.Constant)
                       and type(n.value) is int]
        assigned = {id(n) for value in values.values() for n in ast.walk(value)}
        self.assertEqual([n.value for n in module_ints if id(n) not in assigned], [])

    def test_init_port_calls_pass_exactly_the_named_values(self):
        """Every syscalls.<method>(...) call of init.py is one INIT_PORT_CALLS row, in source order, with exactly its
        unparsed arguments and no keyword: TCSAFLUSH reaches tcsetattr, SIOCSIFFLAGS and the lo request the one ioctl,
        POWER_OFF the one reboot, the absolute interpreter both execv's path and argv[0] (X29)."""
        found = {}
        for qual, node in self.scoped[INIT_FILE]:
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == 'syscalls'):
                found.setdefault(qual, []).append(node)
        got = {}
        for qual, calls in found.items():
            rows = []
            for call in _source_order(calls):
                self.assertEqual(call.keywords, [], ast.unparse(call))
                rows.append((call.func.attr, tuple(ast.unparse(arg) for arg in call.args)))
            got[qual] = rows
        self.assertEqual(got, INIT_PORT_CALLS)
        argv = ast.literal_eval(INIT_STRUCTURAL['_BOOTSTRAP_ARGV'].replace('_PYTHON', repr(confinement.PYTHON)))
        self.assertEqual(argv[0], confinement.PYTHON)
        self.assertEqual(ast.literal_eval(INIT_STRUCTURAL['_PYTHON']), confinement.PYTHON)

    # --- Stage 2 Task 12: the serial records and the bootstrap entry join GUEST_MODULES (scan X1; contract S6, S7) --
    def module_values(self, fname):
        """name -> value node of every module-level assignment in FNAME; a name bound twice fails."""
        found = {}
        for node in self.nodes(fname, '<module>', ast.Assign):
            self.assertEqual(len(node.targets), 1, ast.unparse(node))
            self.assertIsInstance(node.targets[0], ast.Name, ast.unparse(node))
            self.assertNotIn(node.targets[0].id, found, node.targets[0].id)
            found[node.targets[0].id] = node.value
        return found

    def body_ints(self, fname):
        """{qualname: [int constants in source order]} of FNAME's function bodies, apart from syscall numbers."""
        tree = next(node for qual, node in self.scoped[fname] if isinstance(node, ast.Module))
        numbers = {id(call.args[0]) for call in _syscall_calls(tree) if call.args}
        found = {}
        for qual, node in self.scoped[fname]:
            if (qual != '<module>' and isinstance(node, ast.Constant) and type(node.value) is int
                    and id(node) not in numbers):
                found.setdefault(qual, []).append(node)
        return {qual: [n.value for n in _source_order(nodes)] for qual, nodes in found.items()}

    def imports_of(self, fname):
        """(module-level imported names, {qualname: names imported inside it})."""
        module = tuple(alias.name for node in self.nodes(fname, '<module>', (ast.Import, ast.ImportFrom))
                       for alias in node.names)
        inner = {}
        for qual, node in self.scoped[fname]:
            if qual != '<module>' and isinstance(node, (ast.Import, ast.ImportFrom)):
                self.assertIsInstance(node, ast.Import, qual)
                inner[qual] = inner.get(qual, ()) + tuple(alias.name for alias in node.names)
        return module, inner

    def module_ints_outside_assignments(self, fname, values):
        assigned = {id(n) for value in values.values() for n in ast.walk(value)}
        return [n.value for q, n in self.scoped[fname] if q == '<module>' and isinstance(n, ast.Constant)
                and type(n.value) is int and id(n) not in assigned]

    def test_bootstrap_syscall_sites_use_covered_numbers_and_named_arguments(self):
        """Each syscall(...) site of guest/bootstrap_entry.py is a SITE_ARGS row with a covered literal number, no int
        literal argument, no nested int constant, no keyword and exactly its BOOTSTRAP_SITE_ARGUMENTS list; the
        bootstrap's raw syscalls are exactly clock_settime and reboot."""
        found = {key: call for key, (call, _) in self.site_table().items() if key[0] == BOOTSTRAP_FILE}
        rows = {key for key in SITE_ARGS if key[0] == BOOTSTRAP_FILE}
        self.assertEqual(set(found), rows)
        self.assertEqual(set(BOOTSTRAP_SITE_ARGUMENTS), rows)
        opaque = [ast.unparse(call.func) for call in _syscall_calls(self.trees[BOOTSTRAP_FILE])
                  if not (call.args and isinstance(call.args[0], ast.Constant) and type(call.args[0].value) is int)]
        self.assertEqual(opaque, ['self._libc.syscall'])
        for key, call in found.items():
            with self.subTest(site=key):
                self.assertEqual(SITE_ARGS[key][1:], ({},))
                self.assertEqual(call.keywords, [])
                self.assertEqual(tuple(ast.unparse(arg) for arg in call.args[1:]), BOOTSTRAP_SITE_ARGUMENTS[key])
                self.assertEqual([_int_constants(arg) for arg in call.args[1:]], [[]] * (len(call.args) - 1))
        self.assertEqual(sorted(sym for (fname, *_), (sym, *_) in SITE_ARGS.items() if fname == BOOTSTRAP_FILE),
                         ['__NR_clock_settime', '__NR_reboot'])
        self.assertEqual(list(_syscall_calls(self.trees[SERIAL_FRAMES_FILE])), [])

    def test_bootstrap_constants_match_named_symbols(self):
        """Every module-level name of bootstrap_entry.py is exactly one table entry: a coverage v2 OR (in source
        order), the cited R13 timespec layout, a justified policy value, or a fixed structural expression holding no
        int. No bootstrap value names the audit, netlink, seccomp or prctl ABI."""
        values = self.module_values(BOOTSTRAP_FILE)
        tables = (BOOTSTRAP_ABI_CONSTANTS, BOOTSTRAP_LAYOUT_LITERALS, BOOTSTRAP_POLICY_LITERALS, BOOTSTRAP_STRUCTURAL)
        names = [name for table in tables for name in table]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(values), set(names))
        for name, symbols in BOOTSTRAP_ABI_CONSTANTS.items():
            with self.subTest(constant=name):
                self.assertEqual(self.or_elements(values[name]), [self.covered(s) for s in symbols], name)
        named = {symbol for symbols in BOOTSTRAP_ABI_CONSTANTS.values() for symbol in symbols}
        self.assertEqual(sorted(s for s in named if s.startswith(BOOTSTRAP_FORBIDDEN_PREFIXES)), [])
        for name, (literal, size, reason) in BOOTSTRAP_LAYOUT_LITERALS.items():
            with self.subTest(layout=name):
                self.assertIsInstance(values[name], ast.Constant)
                self.assertEqual(values[name].value, literal)
                self.assertRegex(reason, r'linux-6\.8/[A-Za-z0-9_/.-]+\.h:\d+')
                self.assertEqual(struct.calcsize(literal), size, name)
        for name, (value, reason) in BOOTSTRAP_POLICY_LITERALS.items():
            with self.subTest(policy=name):
                self.assertGreater(len(reason), 30, name)
                self.assertEqual(ast.literal_eval(values[name]), value, name)
                self.assertNotIn(name, self.V)
        for name, text in BOOTSTRAP_STRUCTURAL.items():
            with self.subTest(structural=name):
                self.assertEqual(ast.unparse(values[name]), text, name)
                self.assertEqual(_int_constants(values[name]), [], name)
        self.assertEqual(self.module_ints_outside_assignments(BOOTSTRAP_FILE, values), [])
        module, inner = self.imports_of(BOOTSTRAP_FILE)
        self.assertEqual(module, BOOTSTRAP_IMPORTS)
        self.assertEqual(inner, BOOTSTRAP_FUNCTION_IMPORTS)

    def test_bootstrap_port_calls_bodies_and_no_fork(self):
        """TIOCEXCL and TCSAFLUSH reach FD3, the /dev/null flags the one open, hostWallMs the clock and POWER_OFF the
        one reboot (BOOTSTRAP_PORT_CALLS); the one struct call packs the timespec from named values; each function body
        holds exactly its BOOTSTRAP_BODY_INTS; and the module calls no fork, exec or spawn (no fork after install)."""
        found = {}
        for qual, node in self.scoped[BOOTSTRAP_FILE]:
            if (qual in BOOTSTRAP_PORT_CALLS and isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and ast.unparse(node.func.value) in ('calls', 'self.calls')):
                found.setdefault(qual, []).append(node)
        got = {}
        for qual, calls in found.items():
            rows = []
            for call in _source_order(calls):
                self.assertEqual(call.keywords, [], ast.unparse(call))
                rows.append((call.func.attr, tuple(ast.unparse(arg) for arg in call.args)))
            got[qual] = rows
        self.assertEqual(got, BOOTSTRAP_PORT_CALLS)
        struct_calls = [ast.unparse(node) for qual, node in self.scoped[BOOTSTRAP_FILE] if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == 'struct']
        self.assertEqual(struct_calls, ['struct.pack(_TIMESPEC, wall_ms // _MS_PER_SECOND, '
                                        'wall_ms % _MS_PER_SECOND * _NS_PER_MS)'])
        self.assertEqual(self.body_ints(BOOTSTRAP_FILE), BOOTSTRAP_BODY_INTS)
        for fname in (BOOTSTRAP_FILE, SERIAL_FRAMES_FILE):
            called = sorted({node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id
                             for qual, node in self.scoped[fname] if isinstance(node, ast.Call)
                             and isinstance(node.func, (ast.Attribute, ast.Name))})
            self.assertEqual([name for name in called if name in BOOTSTRAP_FORBIDDEN_CALLS], [], fname)

    def test_serial_frames_protocol_values_and_bodies(self):
        """serial_frames.py holds no Linux value: every module-level name is a cited S7 protocol value or a fixed
        structural expression; its header layout is the 9-byte AB2S header; each function body holds exactly its
        SERIAL_FRAMES_BODY_INTS; it makes no syscall, ioctl or open."""
        values = self.module_values(SERIAL_FRAMES_FILE)
        names = list(SERIAL_FRAMES_PROTOCOL_LITERALS) + list(SERIAL_FRAMES_STRUCTURAL)
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(values), set(names))
        for name, (value, reason) in SERIAL_FRAMES_PROTOCOL_LITERALS.items():
            with self.subTest(protocol=name):
                node = values[name]
                if isinstance(node, ast.Call):
                    self.assertEqual((ast.unparse(node.func), len(node.args), node.keywords),
                                     ('MappingProxyType', 1, []))
                    node = node.args[0]
                self.assertEqual(ast.literal_eval(node), value, name)
                self.assertGreater(len(reason), 20, name)
                self.assertNotIn(name, self.V)
        for name, text in SERIAL_FRAMES_STRUCTURAL.items():
            with self.subTest(structural=name):
                self.assertEqual(ast.unparse(values[name]), text, name)
                self.assertEqual(_int_constants(values[name]), [], name)
        header = ast.literal_eval(values['HEADER'])
        self.assertEqual(struct.calcsize(header), SERIAL_FRAMES_PROTOCOL_LITERALS['HEADER_BYTES'][0])
        self.assertEqual(struct.calcsize(header[:3]), len(ast.literal_eval(values['MAGIC'])))
        self.assertEqual(self.module_ints_outside_assignments(SERIAL_FRAMES_FILE, values), [])
        module, inner = self.imports_of(SERIAL_FRAMES_FILE)
        self.assertEqual(module, SERIAL_FRAMES_IMPORTS)
        self.assertEqual(inner, SERIAL_FRAMES_FUNCTION_IMPORTS)
        self.assertEqual(self.body_ints(SERIAL_FRAMES_FILE), SERIAL_FRAMES_BODY_INTS)
        effects = [ast.unparse(node.func) for qual, node in self.scoped[SERIAL_FRAMES_FILE] if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Attribute) and node.func.attr in ('syscall', 'ioctl', 'open')]
        self.assertEqual(effects, [])

    # --- Stage 2 Task 16a: the measurement mode joins GUEST_MODULES (scan X1; contract S11; ruling S2-R59) -----------
    def test_measure_constants_hold_no_linux_value(self):
        """Every module-level name of measure.py is exactly one table entry: a justified policy value (none of them a
        Linux value) or a fixed structural expression holding no int. Its imports are exactly MEASURE_IMPORTS and
        MEASURE_FUNCTION_IMPORTS, and it has no syscall site."""
        values = self.module_values(MEASURE_FILE)
        names = list(MEASURE_POLICY_LITERALS) + list(MEASURE_STRUCTURAL)
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(values), set(names))
        for name, (value, reason) in MEASURE_POLICY_LITERALS.items():
            with self.subTest(policy=name):
                self.assertGreater(len(reason), 30, name)
                self.assertEqual(ast.literal_eval(values[name]), value, name)
                self.assertNotIn(name, self.V)
        for name, text in MEASURE_STRUCTURAL.items():
            with self.subTest(structural=name):
                self.assertEqual(ast.unparse(values[name]), text, name)
                self.assertEqual(_int_constants(values[name]), [], name)
        self.assertEqual(self.module_ints_outside_assignments(MEASURE_FILE, values), [])
        module, inner = self.imports_of(MEASURE_FILE)
        self.assertEqual(module, MEASURE_IMPORTS)
        self.assertEqual(inner, MEASURE_FUNCTION_IMPORTS)
        tree = next(node for qual, node in self.scoped[MEASURE_FILE] if isinstance(node, ast.Module))
        self.assertEqual(list(_syscall_calls(tree)), [])
        self.assertEqual([key for key in SITE_ARGS if key[0] == MEASURE_FILE], [])

    def test_measure_port_calls_bodies_and_no_fork_or_admission(self):
        """Each item reads exactly its /proc text under its bound, and the two native steps make exactly their os and
        select calls (MEASURE_PORT_CALLS); each function body holds exactly its MEASURE_BODY_INTS; and the module calls
        no fork, exec, spawn, syscall or ioctl, derives no key and never composes or admits (contract S11)."""
        found = {}
        for qual, node in self.scoped[MEASURE_FILE]:
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and ast.unparse(node.func.value) in ('ports.calls', 'self._calls', 'ports.probe', 'os_api',
                                                         'select_api')):
                found.setdefault(qual, []).append(node)
        got = {}
        for qual, calls in found.items():
            rows = []
            for call in _source_order(calls):
                self.assertEqual(call.keywords, [], ast.unparse(call))
                rows.append((call.func.attr, tuple(ast.unparse(arg) for arg in call.args)))
            got[qual] = rows
        self.assertEqual(got, MEASURE_PORT_CALLS)
        self.assertEqual(self.body_ints(MEASURE_FILE), MEASURE_BODY_INTS)
        called = sorted({node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id
                         for qual, node in self.scoped[MEASURE_FILE] if isinstance(node, ast.Call)
                         and isinstance(node.func, (ast.Attribute, ast.Name))})
        self.assertEqual([name for name in called if name in MEASURE_FORBIDDEN_CALLS], [])




# --- Stage 2 Task 18a: the construction recipe's literals (contract S5; ruling S2-R77 Q8) ------------------------------
# appliance/make_initramfs.py holds only these constants (the cpio newc trailer of linux-6.8/usr/gen_init_cpio.c, its
# layout transcribed independently in task-18a-format-transcriber-report.md §3).
INITRAMFS_PATH = ROOT / 'appliance/make_initramfs.py'
INITRAMFS_LITERALS = {
    '_MAGIC': (b'070701', 'linux-6.8/usr/gen_init_cpio.c:85 the newc magic without checksums, which '
                          'init/initramfs.c:277-281 accepts'),
    '_FIELD': ('%08X', 'linux-6.8/usr/gen_init_cpio.c:83-84 each of the thirteen header fields is %08X, eight '
                       'upper-case hex digits, so the header is 110 bytes (push_hdr, :72-76)'),
    '_TRAILER_NAME': (b'TRAILER!!!', 'linux-6.8/usr/gen_init_cpio.c:81 the end-of-archive name, which do_name compares '
                                     'exactly (init/initramfs.c:361)'),
    '_NAME_TERMINATOR': (b'\x00', 'linux-6.8/usr/gen_init_cpio.c:38-45 push_string writes the name then a NUL; the '
                                  'namesize field counts it (:97)'),
    '_INO': (0, 'linux-6.8/usr/gen_init_cpio.c:86 cpio_trailer passes 0 for ino'),
    '_MODE': (0, 'linux-6.8/usr/gen_init_cpio.c:87 cpio_trailer passes 0 for mode'),
    '_UID': (0, 'linux-6.8/usr/gen_init_cpio.c:88 cpio_trailer passes (long) 0 for uid'),
    '_GID': (0, 'linux-6.8/usr/gen_init_cpio.c:89 cpio_trailer passes (long) 0 for gid'),
    '_NLINK': (1, 'linux-6.8/usr/gen_init_cpio.c:90 cpio_trailer passes 1 for nlink'),
    '_MTIME': (0, 'linux-6.8/usr/gen_init_cpio.c:91 cpio_trailer passes (long) 0 for mtime'),
    '_FILESIZE': (0, 'linux-6.8/usr/gen_init_cpio.c:92 cpio_trailer passes 0 for filesize'),
    '_DEVMAJOR': (0, 'linux-6.8/usr/gen_init_cpio.c:93 cpio_trailer passes 0 for major'),
    '_DEVMINOR': (0, 'linux-6.8/usr/gen_init_cpio.c:94 cpio_trailer passes 0 for minor'),
    '_RDEVMAJOR': (0, 'linux-6.8/usr/gen_init_cpio.c:95 cpio_trailer passes 0 for rmajor'),
    '_RDEVMINOR': (0, 'linux-6.8/usr/gen_init_cpio.c:96 cpio_trailer passes 0 for rminor'),
    '_CHECK': (0, 'linux-6.8/usr/gen_init_cpio.c:98 cpio_trailer passes 0 for chksum'),
    '_NAME_ALIGN': (4, 'linux-6.8/usr/gen_init_cpio.c:47-53 push_pad pads the offset to a multiple of 4 after the name '
                       '(the reader\'s N_ALIGN, init/initramfs.c:68)'),
    '_BLOCK': (512, 'linux-6.8/usr/gen_init_cpio.c:102-105 after the trailer, zero bytes to a multiple of 512'),
}
# appliance/construct_checks.py: the named constants of its ELF and .pyc checks. ET_EXEC, ELFMAG and ELFDATA2LSB are
# the AArch32 generator's own bound objects (AARCH32_SAMPLE_LITERALS); EM_AARCH64 is a coverage v2 symbol.
CONSTRUCT_CHECKS_PATH = ROOT / 'appliance/construct_checks.py'
CONSTRUCT_CHECK_LITERALS = {
    '_ELFCLASS64': (2, 'linux-6.8/include/uapi/linux/elf.h:353 ELFCLASS64, at e_ident[EI_CLASS] (EI_CLASS 4, :338), '
                       'right after ELFMAG (SELFMAG 4, :349)'),
    '_EM_AARCH64': (183, 'linux-6.8/include/uapi/linux/elf-em.h:46 EM_AARCH64 (coverage v2 symbol EM_AARCH64)'),
    '_ELF64_HEAD': ('<16sHH', 'linux-6.8/include/uapi/linux/elf.h:226-229 struct elf64_hdr begins e_ident[EI_NIDENT] '
                              '(16, :207), then Elf64_Half e_type and Elf64_Half e_machine (Elf64_Half is __u16, :17), '
                              'little-endian (ELFDATA2LSB); bound non-circularly by test_elf64_header_prefix_is_bound '
                              '(review I2, ruling S2-R80)'),
    '_PYC_HEADER_BYTES': (16, 'CPython 3.12.2 Lib/importlib/_bootstrap_external.py:687-690 _classify_pyc needs the first '
                              '16 bytes'),
    '_PYC_HEAD': ('<4sI', 'CPython 3.12.2 Lib/importlib/_bootstrap_external.py:682, :691 the magic is data[:4] and the '
                          'flags word _unpack_uint32(data[4:8]), little-endian'),
    '_PYC_CHECKED_HASH': (3, 'CPython 3.12.2 Lib/importlib/_bootstrap_external.py:777 _code_to_hash_pyc writes flags '
                             '0b1 | checked << 1: hash-based and checked'),
}
CONSTRUCT_CHECK_SCOPED = ('_elf_exec', '_pyc_flags')
# Review I2 (ruling S2-R80): the first three members of struct elf64_hdr, as an independent transcriber read them from
# the pinned archive (task-18a-elf64-transcriber-report.md, archive SHA-256 matched): e_ident[EI_NIDENT] of unsigned
# char (elf.h:227; EI_NIDENT 16 at :207), then e_type and e_machine of Elf64_Half (:228-229), which is __u16 (elf.h:17;
# asm-generic/int-ll64.h:24 unsigned short); elf32_hdr begins with the same three (:210-212, Elf32_Half also __u16, :10).
ELF64_HDR_PREFIX = (('e_ident', 'unsigned char', 'EI_NIDENT'), ('e_type', 'Elf64_Half', '__u16'),
                    ('e_machine', 'Elf64_Half', '__u16'))
# appliance/normalize_rootfs.py: cap_net_raw+ep (the FILE_CAPABILITY exception) and two policy values.
NORMALIZE_PATH = ROOT / 'appliance/normalize_rootfs.py'
NORMALIZE_LITERALS = {
    '_VFS_CAP_REVISION_2': (0x02000000, 'linux-6.8/include/uapi/linux/capability.h:61 VFS_CAP_REVISION_2, in the '
                                        'revision byte of magic_etc (VFS_CAP_REVISION_MASK, :52)'),
    '_VFS_CAP_FLAGS_EFFECTIVE': (0x000001, 'linux-6.8/include/uapi/linux/capability.h:55 VFS_CAP_FLAGS_EFFECTIVE, the '
                                           '"e" of cap_net_raw+ep'),
    '_CAP_NET_RAW': (13, 'linux-6.8/include/uapi/linux/capability.h:210 CAP_NET_RAW'),
    '_CAP_MASK_BIT': (1, 'linux-6.8/include/uapi/linux/capability.h:430 CAP_TO_MASK(x) is 1U << (x & 31), in data[0] '
                         'for x < 32 (CAP_TO_INDEX, :429)'),
    '_EMPTY_SET': (0, 'linux-6.8/include/uapi/linux/capability.h:75-78 no inheritable bit and no data[1] bit; also no '
                      'extra mode bit for the FILE_CAPABILITY sample'),
    '_VFS_CAP_DATA_V2': ('<5I', 'linux-6.8/include/uapi/linux/capability.h:73-79 struct vfs_cap_data: __le32 magic_etc '
                                'then data[VFS_CAP_U32_2] (2, :62) of {__le32 permitted, __le32 inheritable}: five '
                                'little-endian words, XATTR_CAPS_SZ_2 (:63) 20 bytes'),
    '_SAMPLE_PERMISSIONS': (0o755, 'policy, not ABI: the permission bits build.sh installs every helper sample with '
                                   '(Task 18b)'),
    '_ROOT_ID': (0, 'policy, not ABI: the two marked samples are owned by root, uid and gid 0 (chown 0:0, step 7)'),
}
NORMALIZE_SCOPED = ('capability_value', '_exception')


def _module_constants(tree):
    """{name: ast.Constant} of the module-level NAME = constant assignments."""
    assigned = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                assigned[node.targets[0].id] = node.value
    return assigned


def _stray_literals(nodes, named):
    return [n.value for root in nodes for n in ast.walk(root)
            if isinstance(n, ast.Constant) and type(n.value) in (int, bytes) and id(n) not in named]


class ConstructionLiteralTests(unittest.TestCase):
    """Stage 2 Task 18a binds every Linux value the construction recipe's Python half writes or checks: the empty
    initramfs's cpio newc trailer (every constant of make_initramfs.py), the ELF and .pyc constants of
    construct_checks.py, and the cap_net_raw+ep value of normalize_rootfs.py. Each is justified from the pinned archive
    (CPython's own standard library for the .pyc header); the oracle transcriber's values for the new ids are checked
    in test_construction_literals_match_the_oracles."""

    @classmethod
    def setUpClass(cls):
        cls.cov, cls.V = _coverage()

    def load(self, name, path):
        spec_ = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec_)
        spec_.loader.exec_module(module)
        return module

    def justified(self, table, pattern=r'linux-6\.8/[A-Za-z0-9_/.-]+:\d+'):
        for name, (value, reason) in table.items():
            with self.subTest(literal=name):
                self.assertGreater(len(reason), 30)
                if not reason.startswith('policy, not ABI'):
                    self.assertRegex(reason, pattern)

    def test_initramfs_literals_are_justified(self):
        tree = ast.parse(INITRAMFS_PATH.read_text())
        assigned = _module_constants(tree)
        self.assertEqual({name: node.value for name, node in assigned.items()},
                         {name: value for name, (value, _) in INITRAMFS_LITERALS.items()})
        self.assertEqual(_stray_literals([tree], {id(node) for node in assigned.values()}), [])
        self.justified(INITRAMFS_LITERALS)
        L = {name: value for name, (value, _) in INITRAMFS_LITERALS.items()}
        fields = [L[name] for name in ('_INO', '_MODE', '_UID', '_GID', '_NLINK', '_MTIME', '_FILESIZE', '_DEVMAJOR',
                                       '_DEVMINOR', '_RDEVMAJOR', '_RDEVMINOR')]
        name = L['_TRAILER_NAME'] + L['_NAME_TERMINATOR']
        header = L['_MAGIC'] + ''.join(L['_FIELD'] % value for value in fields + [len(name), L['_CHECK']]).encode()
        self.assertEqual(len(header), 110)
        body = header + name
        body += bytes(-len(body) % L['_NAME_ALIGN'])
        self.assertEqual(self.load('task18a_initramfs_binding', INITRAMFS_PATH).initramfs(),
                         body + bytes(-len(body) % L['_BLOCK']))

    def test_construct_check_literals_are_justified(self):
        tree = ast.parse(CONSTRUCT_CHECKS_PATH.read_text())
        assigned = _module_constants(tree)
        for name, (value, _) in CONSTRUCT_CHECK_LITERALS.items():
            with self.subTest(literal=name):
                self.assertIn(name, assigned)
                self.assertEqual(assigned[name].value, value)
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertEqual(_stray_literals([functions[name] for name in CONSTRUCT_CHECK_SCOPED], set()), [])
        self.justified({k: v for k, v in CONSTRUCT_CHECK_LITERALS.items() if not k.startswith('_PYC')})
        self.justified({k: v for k, v in CONSTRUCT_CHECK_LITERALS.items() if k.startswith('_PYC')},
                       r'CPython 3\.12\.2 Lib/importlib/_bootstrap_external\.py:\d+')
        self.assertEqual(CONSTRUCT_CHECK_LITERALS['_EM_AARCH64'][0], self.V['EM_AARCH64'])
        self.assertEqual(struct.calcsize(CONSTRUCT_CHECK_LITERALS['_ELF64_HEAD'][0]), 20)
        checks = self.load('task18a_checks_binding', CONSTRUCT_CHECKS_PATH)
        aarch32 = checks._aarch32
        self.assertEqual((checks._ELFMAG, checks._ELFDATA2LSB, checks._ET_EXEC),
                         (aarch32._ELFMAG, aarch32._ELFDATA2LSB, aarch32._ET_EXEC))
        self.assertEqual((checks._ELFMAG, checks._ELFDATA2LSB, checks._ET_EXEC),
                         tuple(AARCH32_SAMPLE_LITERALS[name][0] for name in ('_ELFMAG', '_ELFDATA2LSB', '_ET_EXEC')))

    def test_elf64_header_prefix_is_bound(self):
        """Review I2 (ruling S2-R80): _ELF64_HEAD is bound, not to its own size, but to Task 10's already-bound
        _EI_NIDENT, to the transcribed member list ELF64_HDR_PREFIX, to the deriver's AAPCS64 size of __u16 and to
        Task 10's ELF32 header format, whose first three members are the same."""
        checks = self.load('task18a_checks_elf64', CONSTRUCT_CHECKS_PATH)
        aarch32 = checks._aarch32
        self.assertEqual(aarch32._EI_NIDENT, AARCH32_SAMPLE_LITERALS['_EI_NIDENT'][0])
        codes = {'EI_NIDENT': '%ds' % aarch32._EI_NIDENT, '__u16': 'H'}
        self.assertEqual([member[1] for member in ELF64_HDR_PREFIX], ['unsigned char', 'Elf64_Half', 'Elf64_Half'])
        # Little-endian only because _elf_exec requires ELFDATA2LSB (bound to its oracle) in e_ident.
        self.assertEqual(checks._ELF64_HEAD, '<' + ''.join(codes[member[2]] for member in ELF64_HDR_PREFIX))
        self.assertEqual(struct.calcsize('<' + codes['__u16']), d.SCALARS['__u16'])
        self.assertTrue(aarch32._ELF32_EHDR.startswith(checks._ELF64_HEAD))
        self.assertEqual(struct.calcsize(checks._ELF64_HEAD), aarch32._EI_NIDENT + 2 * d.SCALARS['__u16'])

    def test_normalize_literals_are_justified(self):
        tree = ast.parse(NORMALIZE_PATH.read_text())
        assigned = _module_constants(tree)
        for name, (value, _) in NORMALIZE_LITERALS.items():
            with self.subTest(literal=name):
                self.assertIn(name, assigned)
                self.assertEqual(assigned[name].value, value)
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertEqual(_stray_literals([functions[name] for name in NORMALIZE_SCOPED], set()), [])
        self.justified(NORMALIZE_LITERALS)
        L = {name: value for name, (value, _) in NORMALIZE_LITERALS.items()}
        expected = struct.pack(L['_VFS_CAP_DATA_V2'], L['_VFS_CAP_REVISION_2'] | L['_VFS_CAP_FLAGS_EFFECTIVE'],
                               L['_CAP_MASK_BIT'] << L['_CAP_NET_RAW'], 0, 0, 0)
        self.assertEqual(len(expected), 20)
        self.assertEqual(self.load('task18a_normalize_binding', NORMALIZE_PATH).capability_value(), expected)

    def test_construction_literals_match_the_oracles(self):
        """ABI-PIPELINE (c): each construction value the modules use equals the oracle transcriber's independent value
        (abi_oracles.py, Task 18a's 28 ids, appended without seeing the code), and every one of those ids is bound."""
        O = load_oracles()
        initramfs = self.load('task18a_initramfs_oracle', INITRAMFS_PATH)
        checks = self.load('task18a_checks_oracle', CONSTRUCT_CHECKS_PATH)
        normalize = self.load('task18a_normalize_oracle', NORMALIZE_PATH)
        flags_offset = struct.calcsize(checks._PYC_HEAD) - struct.calcsize('<I')
        bound = {
            'ELFCLASS64': checks._ELFCLASS64, 'ELFDATA2LSB': checks._ELFDATA2LSB, 'ET_EXEC': checks._ET_EXEC,
            'ELFMAG': checks._ELFMAG,
            'VFS_CAP_REVISION_2': normalize._VFS_CAP_REVISION_2,
            'VFS_CAP_FLAGS_EFFECTIVE': normalize._VFS_CAP_FLAGS_EFFECTIVE,
            # struct vfs_cap_data v2: magic_etc then VFS_CAP_U32_2 pairs {permitted, inheritable} of __le32.
            'VFS_CAP_U32_2': (struct.calcsize(normalize._VFS_CAP_DATA_V2) // struct.calcsize('<I') - 1) // 2,
            'XATTR_CAPS_SZ_2': struct.calcsize(normalize._VFS_CAP_DATA_V2),
            'CAP_NET_RAW': normalize._CAP_NET_RAW,
            'CAP_TO_MASK(CAP_NET_RAW)': normalize._CAP_MASK_BIT << normalize._CAP_NET_RAW,
            'CPIO_TRAILER_INO': initramfs._INO, 'CPIO_TRAILER_MODE': initramfs._MODE, 'CPIO_TRAILER_UID': initramfs._UID,
            'CPIO_TRAILER_GID': initramfs._GID, 'CPIO_TRAILER_NLINK': initramfs._NLINK,
            'CPIO_TRAILER_MTIME': initramfs._MTIME, 'CPIO_TRAILER_FILESIZE': initramfs._FILESIZE,
            'CPIO_TRAILER_MAJOR': initramfs._DEVMAJOR, 'CPIO_TRAILER_MINOR': initramfs._DEVMINOR,
            'CPIO_TRAILER_RMAJOR': initramfs._RDEVMAJOR, 'CPIO_TRAILER_RMINOR': initramfs._RDEVMINOR,
            'CPIO_TRAILER_NAMESIZE': len(initramfs._TRAILER_NAME + initramfs._NAME_TERMINATOR),
            'CPIO_TRAILER_CHKSUM': initramfs._CHECK, 'CPIO_NAME_ALIGN': initramfs._NAME_ALIGN,
            'CPIO_TRAILER_BLOCK': initramfs._BLOCK,
            'PYC_HEADER_BYTES': checks._PYC_HEADER_BYTES, 'PYC_FLAGS_OFFSET': flags_offset,
            'PYC_CHECKED_HASH_FLAGS': checks._PYC_CHECKED_HASH,
        }
        for oracle, value in bound.items():
            with self.subTest(oracle=oracle):
                self.assertIn(oracle, O)
                self.assertEqual(value, O[oracle])
        self.assertEqual(len(bound), 28)
        self.assertEqual(set(bound), CONSTRUCTION_ONLY_ORACLE_IDS | CONSTRUCTION_COVERAGE_IDS)
        self.assertEqual(len(CONSTRUCTION_ONLY_ORACLE_IDS), 21)
        for symbol in sorted(CONSTRUCTION_COVERAGE_IDS):
            with self.subTest(coverage=symbol):
                self.assertEqual(self.V[symbol], bound[symbol])
        # The .pyc flags word is little-endian (_unpack_uint32) and four bytes long, right after the magic.
        self.assertEqual((checks._PYC_HEAD[0], struct.calcsize(checks._PYC_HEAD)), ('<', O['PYC_FLAGS_OFFSET'] + 4))
        # EM_AARCH64, the one construction value already in coverage v2, agrees with its oracle too.
        self.assertEqual(checks._EM_AARCH64, O['EM_AARCH64'])


if __name__ == '__main__':
    unittest.main()
