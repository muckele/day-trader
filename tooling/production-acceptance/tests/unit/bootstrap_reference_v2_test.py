"""Offline source checks for the versioned event reference v2 (Stage 2 Task 2).

Every span is checked against members streamed from the retained Linux 6.8 archive (never extracted). Literal values
here are transcribed independently from the cited declarations; nothing is read from a production module, the
derivation or the record under test. A missing or changed retained input is an error, never a skip.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = Path(__file__).resolve().parents[4]
V1_PATH = ROOT / 'appliance/bootstrap-event-reference.json'
V2_PATH = ROOT / 'appliance/bootstrap-event-reference-v2.json'
BUNDLE = Path.home() / 'day-trader-references/m4-linux-aarch64-offline-repair-20261002T181543Z'
ARCHIVE_SHA = 'c969dea4e8bb6be991bbf7c010ba0e0a5643a3a8d8fb0a2aaa053406f1e965f3'
MANIFEST_SHA = 'bb5fb8c47a329b8792f85a957d5674690b8aac59580a604fa405855e745e49d5'
ARM_SHA = '5862a326f202ed68e21e27b35716481ff610825484d2a088191759b76fddcc03'
# The v1 reference and its lost parent stay unchanged (contract S3; Q7; scan X11).
V1_SHA = 'a2e1be5762976e07f270c6646ce5e4d94c48efcc2c78dacaf29ed3e32471be7d'
LOST_PARENT_COVERAGE_SHA = '7c8714c95a67d8a2e6c1b4c8b8481525a61976c81dfe2037c251add071ac9898'
# The five files that pin a reference digest, for v1 and (with its own value) for v2 (contract S3; scan X38).
PIN_FILES = ('appliance/manifest.schema.json', 'appliance/README.md', 'tests/unit/appliance_test.py',
             'tests/unit/abi_coverage_test.py', 'host/Tests/AcceptanceCoreTests/VMConfigurationTests.swift')

# New numeric records after v1's 98, in v1's record shape: id -> (member, value, width, signed). Values transcribed
# by hand from include/uapi/linux/audit.h:75, :111, :150 and include/uapi/asm-generic/socket.h:18, :20.
NEW_RECORDS = {
    'AUDIT_ANOM_ABEND': ('include/uapi/linux/audit.h', 1701, 32, True),
    'AUDIT_FIRST_USER_MSG': ('include/uapi/linux/audit.h', 1100, 32, True),
    'AUDIT_SECCOMP': ('include/uapi/linux/audit.h', 1326, 32, True),
    'SO_RCVBUF': ('include/uapi/asm-generic/socket.h', 8, 32, True),
    'SO_RCVBUFFORCE': ('include/uapi/asm-generic/socket.h', 33, 32, True),
}
SEMANTIC_IDS = ('ADMISSION_FENCE', 'AUDIT_DELIVERY', 'AUDIT_HEALTH', 'AUDIT_RULE_ENUMERATION', 'COMBINED_EFFECT_FENCE',
                'INOTIFY_NOTIFICATION', 'ROUTE_DELIVERY', 'ROUTE_NOTIFICATION', 'UEVENT_NOTIFICATION')
# v1 semantics that v2 does not re-derive keep v1's status, claim and limits. UEVENT_NOTIFICATION keeps v1's status
# and extends v1's claim, limits and evidence with the owner-accepted pre-SEQNUM limit (owner decision 2026-11-28).
# COMBINED_EFFECT_FENCE keeps v1's status, limits and evidence; its claim drops v1's event-barrier instruction, which
# ADMISSION_FENCE supersedes (review C11).
UNCHANGED_SEMANTICS = ('AUDIT_HEALTH', 'INOTIFY_NOTIFICATION', 'ROUTE_NOTIFICATION')
EXTENDED_SEMANTICS = ('UEVENT_NOTIFICATION',)
REWORDED_SEMANTICS = ('COMBINED_EFFECT_FENCE',)
STATUSES = {'ADMISSION_FENCE': 'SUPPORTED', 'AUDIT_DELIVERY': 'SUPPORTED', 'AUDIT_HEALTH': 'SUPPORTED',
            'AUDIT_RULE_ENUMERATION': 'SUPPORTED', 'COMBINED_EFFECT_FENCE': 'UNAVAILABLE',
            'INOTIFY_NOTIFICATION': 'SUPPORTED', 'ROUTE_DELIVERY': 'SUPPORTED', 'ROUTE_NOTIFICATION': 'SUPPORTED',
            'UEVENT_NOTIFICATION': 'SUPPORTED'}
# F6 deferred producers, classified from source: route producers on ROUTE_DELIVERY, uevent producers on
# UEVENT_NOTIFICATION. A producer removed or added needs a new reference review.
PRODUCERS = {
    'ROUTE_DELIVERY': ('ROUTE', ('IPV4_CHECK_LIFETIME', 'IPV6_ADDR_VERIFY_WORK', 'IPV6_DAD_WORK', 'IPV6_FIB_GC',
                                 'IPV6_ROUTER_ADVERTISEMENT', 'LINK_WATCH')),
    'UEVENT_NOTIFICATION': ('UEVENT', ('ASYNC_PROBE', 'DEFERRED_PROBE', 'VIRTIO_BLK_CONFIG', 'VIRTIO_CONSOLE_CONTROL')),
}
PRODUCER_CLASSES = ('DELAYS', 'CAN_DROP_SILENTLY')
PRODUCER_SOURCES = ('ROUTE', 'UEVENT')
PRODUCER_CONTEXTS = ('WORKQUEUE', 'TIMER', 'SOFTIRQ')
# AMEND:166's finite implementation-member allowlist (docs/BOOTSTRAP_COMPOSITION_V1_AMENDMENT.md).
AMEND_ALLOWLIST = frozenset('linux-6.8/' + p for p in (
    'kernel/audit.c', 'kernel/auditsc.c', 'kernel/auditfilter.c', 'lib/kobject_uevent.c', 'net/netlink/af_netlink.c',
    'net/core/rtnetlink.c', 'net/core/dev.c', 'net/ipv4/fib_frontend.c', 'net/ipv4/fib_semantics.c',
    'net/ipv4/devinet.c', 'net/ipv6/route.c', 'net/ipv6/addrconf.c', 'fs/notify/inotify/inotify_user.c',
    'fs/notify/inotify/inotify_fsnotify.c', 'fs/notify/notification.c', 'fs/notify/group.c'))
# The owner's 2026-11-28 extension ("Allow the 9 files (Recommended)"; contract S3), for F6 producers only.
OWNER_EXTENSION = frozenset('linux-6.8/' + p for p in (
    'net/core/link_watch.c', 'net/ipv6/ip6_fib.c', 'net/ipv6/ndisc.c', 'drivers/base/dd.c', 'drivers/block/virtio_blk.c',
    'block/genhd.c', 'drivers/char/virtio_console.c', 'drivers/net/loopback.c', 'net/sched/sch_generic.c'))
OWNER_ALLOW_WORDS = '"Allow the 9 files (Recommended)"'
OWNER_RESIDUAL_WORDS = '"Residual + device checks (Recommended)"'
OWNER_EXTEND_WORDS = '"Extend the residual (Recommended)"'       # owner decision 2026-11-29 (review C6)
OWNER_RULES_WORDS = '"Supported, with limit (Recommended)"'      # owner decision 2026-11-29 (review C7)

# Required source ranges (task brief; contract S2 F3 and F7; scan X10). Every line of each range must be covered by
# the named semantics entry's evidence.
REQUIRED = {
    'ADMISSION_FENCE': [
        # Receiver exemption (F7).
        ('kernel/auditsc.c', 2011, 2047), ('kernel/auditsc.c', 867, 877), ('kernel/auditsc.c', 898, 903),
        ('kernel/audit.c', 216, 224), ('kernel/audit.c', 1269, 1316),
        # User-message path.
        ('kernel/audit.c', 1073, 1078), ('kernel/audit.c', 1086, 1109), ('kernel/audit.c', 1375, 1400),
        ('kernel/audit.c', 1554, 1595), ('kernel/audit.c', 1876, 1912), ('kernel/auditfilter.c', 1330, 1399),
        ('net/netlink/af_netlink.c', 1329, 1348),
        # Queue and send order.
        ('kernel/audit.c', 743, 795), ('kernel/audit.c', 841, 912), ('kernel/audit.c', 2424, 2446),
        # Blocking send.
        ('kernel/audit.c', 773, 773), ('kernel/audit.c', 849, 849), ('kernel/audit.c', 890, 890),
        ('kernel/audit.c', 1662, 1663), ('net/netlink/af_netlink.c', 1241, 1279),
        # Review C1: hold-queue loss with only a lost count; C3: cmd-mutex exemption, wait-time setting, dummy
        # context (C2) and the synchronous producers' effect-before-notification window.
        ('kernel/audit.c', 602, 611), ('kernel/audit.c', 854, 858), ('kernel/audit.c', 890, 893),
        ('kernel/audit.c', 232, 257), ('kernel/audit.c', 1340, 1347), ('kernel/auditsc.c', 1843, 1843),
        ('net/ipv4/devinet.c', 418, 431),
        # Overrun and error ordering (F2, F4).
        ('net/netlink/af_netlink.c', 350, 360), ('net/netlink/af_netlink.c', 1706, 1711),
        ('net/netlink/af_netlink.c', 1369, 1374), ('net/core/datagram.c', 248, 256),
        # F3: SO_RCVBUFFORCE doubling.
        ('net/core/sock.c', 957, 975), ('net/core/sock.c', 1267, 1276),
        # Synchronous producers.
        ('net/netlink/af_netlink.c', 1411, 1422), ('lib/kobject_uevent.c', 318, 336),
        ('fs/notify/notification.c', 81, 130),
        # Effect before record, and backlog wait.
        ('arch/arm64/kernel/ptrace.c', 2205, 2221), ('kernel/auditsc.c', 2060, 2079),
        ('kernel/audit.c', 120, 121), ('kernel/audit.c', 1882, 1911),
    ],
    # The S2-D4 kill pair: AUDIT_SECCOMP then AUDIT_ANOM_ABEND, both held until registration (scan X10).
    'AUDIT_DELIVERY': [
        ('kernel/auditsc.c', 2944, 3013), ('kernel/seccomp.c', 1303, 1314), ('fs/coredump.c', 548, 548),
        ('kernel/audit.c', 577, 606),
        # Review C2 and C4: the dummy-context, entry and no-context paths and content degradation; C5: COREDUMP.
        ('kernel/auditsc.c', 2031, 2031), ('kernel/auditsc.c', 2064, 2066), ('kernel/auditsc.c', 1843, 1843),
        ('kernel/auditsc.c', 2017, 2029), ('kernel/auditsc.c', 1061, 1074), ('kernel/auditsc.c', 1155, 1158),
        ('kernel/auditsc.c', 1615, 1618), ('kernel/audit.c', 2149, 2153), ('include/linux/coredump.h', 43, 46),
        ('fs/Kconfig.binfmt', 171, 173),
    ],
    # Review C8: route changes that are never notified, and the netns-cleanup screen.
    'ROUTE_DELIVERY': [
        ('net/ipv6/route.c', 4889, 4890), ('net/ipv6/route.c', 6523, 6523), ('net/core/dev.c', 11544, 11545),
        ('net/ipv4/fib_frontend.c', 1422, 1430),
        # Fix round 1, N1: nexthop-object deletion flushes routes, notified only on RTNLGRP_NEXTHOP; CAP_NET_ADMIN.
        ('net/ipv4/nexthop.c', 1866, 1877), ('net/ipv4/nexthop.c', 1883, 1884), ('net/ipv4/nexthop.c', 860, 860),
        ('net/core/rtnetlink.c', 6537, 6537),
    ],
    # Review C7: what coexistence rests on.
    'AUDIT_RULE_ENUMERATION': [
        ('kernel/auditfilter.c', 1079, 1105), ('kernel/audit.c', 970, 1024), ('kernel/audit.c', 1053, 1072),
    ],
    # Owner decision 2026-11-28: the uevent pre-SEQNUM drop is a named coverage limit (R-UEVENT-PRE-SEQNUM-DROP).
    'UEVENT_NOTIFICATION': [
        ('lib/kobject_uevent.c', 523, 533), ('lib/kobject_uevent.c', 555, 564), ('lib/kobject_uevent.c', 624, 627),
        # Owner decision 2026-11-29 (review C6): the add_uevent_var overflow, and the unreachable no-kset return.
        ('lib/kobject_uevent.c', 536, 553), ('lib/kobject_uevent.c', 485, 490),
    ],
}
ADMISSION_WORDS = ('AUDIT_FIRST_USER_MSG', '1100', 'NLM_F_ACK', 'CAP_AUDIT_WRITE', 'auditd_test_task',
                   'skb_queue_tail', 'ENOBUFS', 'NETLINK_NO_ENOBUFS', 'SO_RCVBUFFORCE', '4194304', 'audit=1',
                   'lost counter == 0')
KILL_PAIR_WORDS = ('AUDIT_SECCOMP', 'AUDIT_ANOM_ABEND', 'ip=', 'exe')

_V1_MEMBERS = {
    'include/uapi/linux/' + n + '.h' for n in
    'audit netlink rtnetlink inotify capability if_addr types posix_types stddef elf-em socket if_link'.split()
} | {'include/uapi/asm-generic/' + n + '.h' for n in 'unistd types int-ll64 posix_types bitsperlong socket'.split()} | {
    'arch/arm64/include/uapi/asm/unistd.h', 'arch/arm64/include/uapi/asm/bitsperlong.h',
    'arch/arm64/include/uapi/asm/posix_types.h', 'arch/arm64/include/uapi/asm/Kbuild',
    'include/uapi/asm-generic/Kbuild', 'fs/notify/inotify/Kconfig', 'init/Kconfig',
}
# Fixed member allowlist, independent of the record under test: no arbitrary member access.
MEMBERS = frozenset(AMEND_ALLOWLIST | {'linux-6.8/' + p for p in _V1_MEMBERS | {
    'kernel/seccomp.c', 'fs/coredump.c', 'arch/arm64/kernel/ptrace.c', 'net/core/sock.c', 'net/core/datagram.c',
    # Review C5 (ruling S2-R11): the COREDUMP configuration dependency of the AUDIT_ANOM_ABEND record.
    'include/linux/coredump.h', 'fs/Kconfig.binfmt',
    # Fix round 1, N1 (rulings S2-R15 and S2-R14): the nexthop flush is cited as a trust-model limit, not a producer.
    'net/ipv4/nexthop.c',
}} | OWNER_EXTENSION)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate field')
        result[key] = value
    return result


class BootstrapReferenceV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (BUNDLE / 'linux-6.8.tar.xz').open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != ARCHIVE_SHA:
                raise ValueError('retained archive mismatch')
        if digest((BUNDLE / 'manifest.json').read_bytes()) != MANIFEST_SHA:
            raise ValueError('retained manifest mismatch')
        cls.members = {}
        with tarfile.open(BUNDLE / 'linux-6.8.tar.xz', 'r|xz') as archive:
            for member in archive:
                if member.name not in MEMBERS:
                    continue
                if not member.isfile() or not 0 < member.size < 1048576 or member.name in cls.members:
                    raise ValueError('invalid retained member')
                data = archive.extractfile(member).read(1048576)
                if len(data) != member.size or b'\0' in data:
                    raise ValueError('invalid member bytes')
                cls.members[member.name] = data
        if set(cls.members) != MEMBERS or sum(map(len, cls.members.values())) > 16777216:
            raise ValueError('missing or oversized retained members')
        cls.members['aapcs64.rst'] = (BUNDLE / 'aapcs64.rst').read_bytes()
        if digest(cls.members['aapcs64.rst']) != ARM_SHA:
            raise ValueError('retained ABI mismatch')
        cls.lines = {name: data.decode().splitlines() for name, data in cls.members.items()}

    def setUp(self):
        self.v1_bytes = V1_PATH.read_bytes()
        self.v1 = json.loads(self.v1_bytes, object_pairs_hook=unique_pairs)
        self.v2_bytes = V2_PATH.read_bytes()
        self.v2 = json.loads(self.v2_bytes, object_pairs_hook=unique_pairs)

    # -- helpers -------------------------------------------------------------------------------------------------
    def stream_lines(self, path, first, last):
        self.assertIn(path, self.lines)
        lines = self.lines[path]
        self.assertTrue(1 <= first <= last <= len(lines), (path, first, last))
        return '\n'.join(lines[first - 1:last])

    def span(self, row):
        self.assertEqual(set(row), {'memberPath', 'memberSHA256', 'firstLine', 'lastLine', 'text'})
        self.assertIs(type(row['firstLine']), int)
        self.assertIs(type(row['lastLine']), int)
        self.assertIn(row['memberPath'], self.members)
        self.assertEqual(row['memberSHA256'], digest(self.members[row['memberPath']]))
        self.assertEqual(self.stream_lines(row['memberPath'], row['firstLine'], row['lastLine']), row['text'])

    def sem(self, ref, name):
        rows = [r for r in ref['semantics'] if r['id'] == name]
        self.assertEqual(len(rows), 1, name)
        return rows[0]

    def covered_lines(self, ref, name):
        covered = set()
        for row in self.sem(ref, name)['evidence']:
            covered |= {(row['memberPath'], n) for n in range(row['firstLine'], row['lastLine'] + 1)}
        return covered

    def all_spans(self, ref):
        for row in ref['semantics']:
            yield from row['evidence']
            for producer in row.get('producers', ()):
                yield from producer['evidence']

    def validate(self, ref):
        self.assertEqual(set(ref), {'version', 'sourceArchiveSHA256', 'parentCoverageSHA256', 'parentReferenceSHA256',
                                    'records', 'semantics'})
        self.assertIs(type(ref['version']), int)
        self.assertEqual(ref['version'], 2)
        self.assertEqual(ref['sourceArchiveSHA256'], ARCHIVE_SHA)
        self.assertEqual(ref['parentCoverageSHA256'], LOST_PARENT_COVERAGE_SHA)
        self.assertEqual(ref['parentReferenceSHA256'], digest(self.v1_bytes))
        # Records: v1's 98 byte-equal, then the new numeric records in v1's shape, sorted by id.
        self.assertEqual(len(self.v1['records']), 98)
        self.assertEqual(ref['records'][:98], self.v1['records'])
        added = ref['records'][98:]
        self.assertEqual([r['id'] for r in added], sorted(NEW_RECORDS))
        for row in added:
            self.assertEqual(set(row), {'id', 'memberPath', 'memberSHA256', 'firstLine', 'lastLine', 'declaration',
                                        'value', 'width', 'signed'})
            member, value, width, signed = NEW_RECORDS[row['id']]
            self.assertEqual(row['memberPath'], 'linux-6.8/' + member)
            self.assertEqual(row['memberSHA256'], digest(self.members[row['memberPath']]))
            self.assertEqual(row['declaration'], self.stream_lines(row['memberPath'], row['firstLine'], row['lastLine']))
            self.assertRegex(row['declaration'], r'^#define\s+' + re.escape(row['id']) + r'\b')
            for key in ('value', 'width'):
                self.assertIs(type(row[key]), int)
            self.assertIs(type(row['signed']), bool)
            self.assertEqual((row['value'], row['width'], row['signed']), (value, width, signed))
        # Semantics: the eight v1 ids plus ADMISSION_FENCE.
        self.assertEqual([r['id'] for r in ref['semantics']], list(SEMANTIC_IDS))
        v1_semantics = {r['id']: r for r in self.v1['semantics']}
        for row in ref['semantics']:
            allowed = {'id', 'status', 'claim', 'evidence', 'limits'}
            if 'producers' in row:
                allowed.add('producers')
            self.assertEqual(set(row), allowed, row['id'])
            self.assertIn(row['status'], ('SUPPORTED', 'UNAVAILABLE'))
            self.assertTrue(row['claim'].isascii() and 0 < len(row['claim']) <= 8192)
            self.assertTrue(1 <= len(row['limits']) <= 16)
            for limit in row['limits']:
                self.assertTrue(limit.isascii() and 0 < len(limit) <= 512)
            self.assertTrue(1 <= len(row['evidence']) <= 64)
            spans = set()
            for evidence in row['evidence']:
                self.span(evidence)
                spans.add((evidence['memberPath'], evidence['firstLine'], evidence['lastLine']))
            self.assertEqual(len(spans), len(row['evidence']), row['id'])
            self.assertEqual(row['status'], STATUSES[row['id']], row['id'])
            old = v1_semantics.get(row['id'])
            old_evidence = old and [{k: e[k] for k in ('memberPath', 'memberSHA256', 'firstLine', 'lastLine')}
                                    for e in row['evidence'][:len(old['evidence'])]]
            if row['id'] in UNCHANGED_SEMANTICS:
                self.assertEqual((row['status'], row['claim'], row['limits']), (old['status'], old['claim'], old['limits']))
                self.assertEqual(len(row['evidence']), len(old['evidence']))
                self.assertEqual(old_evidence, old['evidence'])
            if row['id'] in REWORDED_SEMANTICS:
                self.assertEqual((row['status'], row['limits']), (old['status'], old['limits']))
                self.assertEqual(len(row['evidence']), len(old['evidence']))
                self.assertEqual(old_evidence, old['evidence'])
                self.assertNotIn('Return NATIVE_EVENT_BARRIER_UNAVAILABLE', row['claim'])
                self.assertIn('NATIVE_EFFECT_FENCE_UNAVAILABLE', row['claim'])
                self.assertIn('ADMISSION_FENCE', row['claim'])
            if row['id'] in EXTENDED_SEMANTICS:
                self.assertEqual(row['status'], old['status'])
                self.assertTrue(row['claim'].startswith(old['claim'] + ' '))
                self.assertEqual(row['limits'][:len(old['limits'])], old['limits'])
                self.assertGreater(len(row['limits']), len(old['limits']))
                self.assertEqual(old_evidence, old['evidence'])
            if 'producers' in row:
                source, ids = PRODUCERS[row['id']]
                self.assertEqual([p['id'] for p in row['producers']], list(ids))
            else:
                self.assertNotIn(row['id'], PRODUCERS)
            for producer in row.get('producers', ()):
                self.assertEqual(set(producer), {'id', 'source', 'context', 'class', 'inAllowlist', 'residuals', 'note',
                                                 'evidence'})
                self.assertEqual(producer['source'], source)
                self.assertIn(producer['context'], PRODUCER_CONTEXTS)
                self.assertIn(producer['class'], PRODUCER_CLASSES)
                self.assertIs(type(producer['inAllowlist']), bool)
                self.assertTrue(producer['note'].isascii() and 0 < len(producer['note']) <= 512)
                # Scan X36: every producer carries at least one span; its first span names its own member, which is in
                # AMEND:166's allowlist or the owner's extension.
                self.assertGreaterEqual(len(producer['evidence']), 1, producer['id'])
                for evidence in producer['evidence']:
                    self.span(evidence)
                member = producer['evidence'][0]['memberPath']
                self.assertIn(member, AMEND_ALLOWLIST | OWNER_EXTENSION)
                self.assertEqual(producer['inAllowlist'], member in AMEND_ALLOWLIST)
                expected = ['R-INFLIGHT-PRODUCER'] + (['R-UEVENT-PRE-SEQNUM-DROP'] if source == 'UEVENT' else [])
                self.assertEqual(producer['residuals'], expected)
                # Contract S2 F6: a producer that can drop silently leaves its source UNAVAILABLE.
                if producer['class'] == 'CAN_DROP_SILENTLY':
                    self.assertEqual(row['status'], 'UNAVAILABLE', producer['id'])
        self.assertEqual(self.sem(ref, 'COMBINED_EFFECT_FENCE')['status'], 'UNAVAILABLE')
        # A SUPPORTED fence needs every required range; the kill pair needs its own ranges.
        for name, ranges in REQUIRED.items():
            covered = self.covered_lines(ref, name)
            for path, first, last in ranges:
                for n in range(first, last + 1):
                    self.assertIn(('linux-6.8/' + path, n), covered, (name, path, n))
        fence = self.sem(ref, 'ADMISSION_FENCE')
        for word in ADMISSION_WORDS:
            self.assertIn(word, fence['claim'])
        self.assertIn('no time bound', ' '.join(fence['limits']))
        delivery = self.sem(ref, 'AUDIT_DELIVERY')
        for word in KILL_PAIR_WORDS:
            self.assertIn(word, delivery['claim'])
        # Contract S4: exe is not compared until M07 shows it and Task 23 binds it; ip= is never compared.
        self.assertTrue(any('exe is not compared until measurement M07' in limit for limit in delivery['limits']))
        self.assertFalse(any('exe are' in limit for limit in delivery['limits']))
        route = self.sem(ref, 'ROUTE_DELIVERY')
        self.assertTrue(any('RTNLGRP_NEXTHOP' in limit and 'not subscribed' in limit for limit in route['limits']))
        self.assertTrue(any('trust-model limit' in limit and 'S2-R15' in limit for limit in route['limits']))
        self.assertTrue([p for row in ref['semantics'] for p in row.get('producers', ())])
        # Owner decisions 2026-11-28 recorded with their words (contract S3).
        self.assertIn(OWNER_ALLOW_WORDS, self.sem(ref, 'ROUTE_DELIVERY')['claim'])
        uevent = self.sem(ref, 'UEVENT_NOTIFICATION')
        self.assertIn(OWNER_ALLOW_WORDS, uevent['claim'])
        self.assertIn('R-UEVENT-PRE-SEQNUM-DROP', uevent['claim'])
        self.assertTrue(any('R-UEVENT-PRE-SEQNUM-DROP' in limit and OWNER_RESIDUAL_WORDS in limit
                            and OWNER_EXTEND_WORDS in limit for limit in uevent['limits']))
        self.rule_enumeration_limit(ref)

    def rule_enumeration_limit(self, ref):
        # Owner decision 2026-11-29 (review C7): AUDIT_RULE_ENUMERATION is SUPPORTED only with its stated limit and
        # residual: under an allocation failure the enumeration is not exhaustive.
        row = self.sem(ref, 'AUDIT_RULE_ENUMERATION')
        if row['status'] == 'SUPPORTED':
            self.assertIn(OWNER_RULES_WORDS, row['claim'])
            self.assertIn("AMEND:156's condition", row['claim'])
            self.assertIn('R-RULE-ENUMERATION-NOT-EXHAUSTIVE', row['claim'])
            self.assertTrue(any('R-RULE-ENUMERATION-NOT-EXHAUSTIVE' in limit and 'allocation failure' in limit
                                and 'not exhaustive' in limit and OWNER_RULES_WORDS in limit
                                for limit in row['limits']))

    # -- tests ---------------------------------------------------------------------------------------------------
    def test_v2_shape_and_first_98_records_equal_v1(self):
        self.validate(self.v2)
        self.assertEqual(set(self.v2), {'version', 'sourceArchiveSHA256', 'parentCoverageSHA256',
                                        'parentReferenceSHA256', 'records', 'semantics'})
        self.assertEqual(self.v2['records'][:98], self.v1['records'])

    def test_v2_parent_hashes_pin_lost_coverage_and_v1_reference(self):
        """Scan X11: the same lost parent as v1 and the select_native_kernel identity literal."""
        self.validate(self.v2)
        self.assertEqual(self.v2['parentCoverageSHA256'], self.v1['parentCoverageSHA256'])
        self.assertIn("runtime_identity.coverage_sha256!='" + LOST_PARENT_COVERAGE_SHA + "'",
                      (ROOT / 'guest/confinement.py').read_text())
        self.assertEqual(self.v2['parentReferenceSHA256'], V1_SHA)

    def test_v2_new_numeric_records_match_independent_oracles(self):
        self.validate(self.v2)
        rows = {r['id']: r for r in self.v2['records'][98:]}
        self.assertEqual({k: r['value'] for k, r in rows.items()}, {k: v[1] for k, v in NEW_RECORDS.items()})
        self.assertNotIn('NLM_F_ACK', ' '.join(r['declaration'] for r in rows.values()))

    def test_v2_every_span_matches_streamed_member(self):
        self.validate(self.v2)
        count = 0
        for span in self.all_spans(self.v2):
            self.assertEqual(self.stream_lines(span['memberPath'], span['firstLine'], span['lastLine']), span['text'])
            self.assertEqual(span['memberSHA256'], digest(self.members[span['memberPath']]))
            count += 1
        self.assertGreater(count, 0)

    def test_v2_admission_fence_cites_receiver_exemption_and_user_message_path(self):
        self.validate(self.v2)
        self.assertTrue({('linux-6.8/kernel/auditsc.c', 2031), ('linux-6.8/kernel/audit.c', 1375)}
                        <= self.covered_lines(self.v2, 'ADMISSION_FENCE'))

    def test_v2_limits_state_effect_before_record_and_backlog_wait_without_time_bound(self):
        self.validate(self.v2)
        self.assertIn('no time bound', ' '.join(self.sem(self.v2, 'ADMISSION_FENCE')['limits']))
        covered = self.covered_lines(self.v2, 'ADMISSION_FENCE')
        for path, line in (('arch/arm64/kernel/ptrace.c', 2211), ('arch/arm64/kernel/ptrace.c', 2221),
                           ('kernel/audit.c', 120), ('kernel/audit.c', 1900)):
            self.assertIn(('linux-6.8/' + path, line), covered)

    def test_v2_every_deferred_producer_classified(self):
        self.validate(self.v2)
        producers = self.sem(self.v2, 'ROUTE_DELIVERY')['producers']
        self.assertTrue(all(p['class'] in ('DELAYS', 'CAN_DROP_SILENTLY') for p in producers))
        self.assertTrue(all(len(p['evidence']) >= 1 for p in producers))
        uevent = self.sem(self.v2, 'UEVENT_NOTIFICATION')['producers']
        self.assertTrue(all(p['class'] in ('DELAYS', 'CAN_DROP_SILENTLY') for p in uevent))
        # Contract S2 F6: any CAN_DROP_SILENTLY producer is a stop; the accepted uevent pre-SEQNUM drop is a named
        # limit (R-UEVENT-PRE-SEQNUM-DROP), not a producer class.
        self.assertEqual([p['id'] for p in producers + uevent if p['class'] != 'DELAYS'], [])

    def test_v2_rule_enumeration_supported_only_with_its_limit(self):
        """Owner decision 2026-11-29 (review C7): SUPPORTED with the R-RULE-ENUMERATION-NOT-EXHAUSTIVE limit."""
        self.validate(self.v2)
        row = self.sem(self.v2, 'AUDIT_RULE_ENUMERATION')
        self.assertEqual(row['status'], 'SUPPORTED')
        self.rule_enumeration_limit(self.v2)
        changed = copy.deepcopy(self.v2)
        limits = next(r for r in changed['semantics'] if r['id'] == 'AUDIT_RULE_ENUMERATION')['limits']
        limits[:] = [limit for limit in limits if 'R-RULE-ENUMERATION-NOT-EXHAUSTIVE' not in limit]
        with self.assertRaises(AssertionError):
            self.rule_enumeration_limit(changed)

    def test_v2_combined_effect_fence_unavailable(self):
        self.validate(self.v2)
        self.assertEqual(self.sem(self.v2, 'COMBINED_EFFECT_FENCE')['status'], 'UNAVAILABLE')

    def test_v2_kill_pair_claim_cites_seccomp_and_coredump_records(self):
        """Scan X10: AUDIT_SECCOMP then AUDIT_ANOM_ABEND; ip= is never compared, exe only after M07 (contract S4)."""
        self.validate(self.v2)
        covered = self.covered_lines(self.v2, 'AUDIT_DELIVERY')
        for path, line in (('kernel/seccomp.c', 1307), ('fs/coredump.c', 548), ('kernel/auditsc.c', 3011),
                           ('kernel/auditsc.c', 2987), ('kernel/audit.c', 584)):
            self.assertIn(('linux-6.8/' + path, line), covered)

    def test_v1_reference_bytes_and_five_pins_unchanged(self):
        self.assertEqual(digest(self.v1_bytes), V1_SHA)
        for path in PIN_FILES:
            self.assertEqual((ROOT / path).read_text().count(V1_SHA), 1, path)

    def test_v2_digest_has_exactly_five_pins(self):
        """Scan X38 (fix round 1, m5): the v2 digest is pinned in exactly the five pin files, once each, and nowhere else
        in the repository, docs/ included. Skipped: .git, dependency and build caches, and directories whose .gitignore
        ignores everything (the git-ignored SDD workspace, whose reports quote the digest), which are not repository
        content."""
        v2_sha = digest(self.v2_bytes).encode()
        self.assertNotEqual(v2_sha.decode(), V1_SHA)
        self.assertTrue((REPOSITORY / 'docs').is_dir() and (REPOSITORY / 'tooling/production-acceptance').is_dir())
        skip_names = {'.git', 'node_modules', '.build', '__pycache__'}
        found = {}
        for directory, subdirs, files in os.walk(REPOSITORY):
            path = Path(directory)
            ignore = path / '.gitignore'
            if path != REPOSITORY and ignore.is_file() and '*' in ignore.read_text().split():
                subdirs[:] = []
                continue
            subdirs[:] = [d for d in subdirs if d not in skip_names]
            for name in files:
                file = path / name
                if file.is_symlink() or file.stat().st_size > 16777216:
                    continue
                count = file.read_bytes().count(v2_sha)
                if count:
                    found[file.relative_to(REPOSITORY).as_posix()] = count
        self.assertEqual(found, {'tooling/production-acceptance/' + path: 1 for path in PIN_FILES})

    def test_v2_reference_mutations_denied(self):
        """Step 5 reference mutants: a shifted span line, a SUPPORTED fence without the exemption span, a producer
        with no span, and COMBINED_EFFECT_FENCE flipped to SUPPORTED."""
        self.validate(self.v2)
        mutations = []
        for index, row in enumerate(self.v2['semantics']):
            if row['evidence']:
                changed = copy.deepcopy(self.v2)
                changed['semantics'][index]['evidence'][0]['firstLine'] += 1
                mutations.append(changed)
        changed = copy.deepcopy(self.v2)
        fence = next(r for r in changed['semantics'] if r['id'] == 'ADMISSION_FENCE')
        fence['status'] = 'SUPPORTED'
        fence['evidence'] = [e for e in fence['evidence']
                             if not (e['memberPath'] == 'linux-6.8/kernel/auditsc.c' and e['firstLine'] <= 2031 <= e['lastLine'])]
        mutations.append(changed)
        for index, row in enumerate(self.v2['semantics']):
            for pindex in range(len(row.get('producers', ()))):
                changed = copy.deepcopy(self.v2)
                changed['semantics'][index]['producers'][pindex]['evidence'] = []
                mutations.append(changed)
        changed = copy.deepcopy(self.v2)
        next(r for r in changed['semantics'] if r['id'] == 'COMBINED_EFFECT_FENCE')['status'] = 'SUPPORTED'
        mutations.append(changed)
        changed = copy.deepcopy(self.v2)
        changed['records'][98]['value'] += 1
        mutations.append(changed)
        changed = copy.deepcopy(self.v2)
        changed['parentCoverageSHA256'] = digest(b'coverage')
        mutations.append(changed)
        for changed in mutations:
            with self.assertRaises(AssertionError):
                self.validate(changed)


if __name__ == '__main__':
    unittest.main()
