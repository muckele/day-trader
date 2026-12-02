"""Stage 2 Task 18a: appliance/normalize_rootfs.py (S2-D14 A, S2-D15 A; contract S5; ruling S2-R77 Q4).

Synthetic tar archives only; nothing is extracted and no Linux tool runs."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / relative)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


normalize_rootfs = load('task18a_normalize_rootfs', 'appliance/normalize_rootfs.py')
assemble = load('task18a_normalize_assemble', 'appliance/assemble.py')
NormalizeError = normalize_rootfs.NormalizeError

MTIME = 1700000000
SETUID_PATH = 'opt/acceptance/tests/fixtures/setuid-attempt'
CAPABILITY_PATH = 'opt/acceptance/tests/fixtures/capability-attempt'
SETUID_BYTES = b'\x7fELF setuid-attempt sample bytes'
CAPABILITY_BYTES = b'\x7fELF capability-attempt sample bytes'
OTHER_SHA = hashlib.sha256(b'another program').hexdigest()
# cap_net_raw+ep, transcribed here from linux-6.8/include/uapi/linux/capability.h: struct vfs_cap_data (:73-79) is
# __le32 magic_etc then data[2] of {__le32 permitted, __le32 inheritable}; magic_etc = VFS_CAP_REVISION_2 (0x02000000,
# :61) | VFS_CAP_FLAGS_EFFECTIVE (0x000001, :55); CAP_NET_RAW is capability 13 (:210), bit 13 of data[0].permitted.
CAP_NET_RAW_EP = struct.pack('<5I', 0x02000000 | 0x000001, 1 << 13, 0, 0, 0)


def entry(name, kind='file', content=b'', mode=0o644, uid=0, gid=0, target='', xattrs=None, mtime=MTIME):
    return {'name': name, 'kind': kind, 'content': content, 'mode': mode, 'uid': uid, 'gid': gid, 'target': target,
            'xattrs': xattrs or {}, 'mtime': mtime}


def tar_of(entries, format=tarfile.PAX_FORMAT):
    sink = io.BytesIO()
    with tarfile.open(fileobj=sink, mode='w', format=format, encoding='utf-8', errors='surrogateescape') as archive:
        for item in entries:
            info = tarfile.TarInfo(item['name'])
            info.mode, info.uid, info.gid, info.mtime = item['mode'], item['uid'], item['gid'], item['mtime']
            info.uname = info.gname = 'root'
            if item['xattrs']:
                info.pax_headers = {'SCHILY.xattr.' + key: value.decode('utf-8', 'surrogateescape')
                                    for key, value in item['xattrs'].items()}
            kind = item['kind']
            if kind == 'file':
                info.size = len(item['content'])
                archive.addfile(info, io.BytesIO(item['content']))
                continue
            info.type = {'dir': tarfile.DIRTYPE, 'sym': tarfile.SYMTYPE, 'hard': tarfile.LNKTYPE,
                         'chr': tarfile.CHRTYPE, 'blk': tarfile.BLKTYPE, 'fifo': tarfile.FIFOTYPE}[kind]
            info.linkname = item['target']
            archive.addfile(info)
    return sink.getvalue()


def records(data):
    """(name, type, mode, uid, gid, linkname, content sha256, xattrs) of every member, in order."""
    result = []
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:*', encoding='utf-8', errors='surrogateescape') as archive:
        for member in archive:
            digest = None
            if member.isreg():
                digest = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
            xattrs = {k: v.encode('utf-8', 'surrogateescape') for k, v in member.pax_headers.items()
                      if k.startswith('SCHILY.xattr.')}
            result.append((member.name, member.type, member.mode, member.uid, member.gid, member.linkname, digest,
                           xattrs))
    return result


def by_name(data):
    return {row[0]: row for row in records(data)}


# A small tree shaped like Ubuntu Base: "./" names, the archive root ".", relative and absolute links, setuid and setgid
# programs, a setgid directory, a sticky /tmp, a device node, a FIFO and a hard link.
UBUNTU_LIKE = [
    entry('./', 'dir', mode=0o755),
    entry('./bin', 'sym', mode=0o777, target='usr/bin'),
    entry('./dev', 'dir', mode=0o755),
    entry('./dev/null', 'chr', mode=0o666),
    entry('./dev/initctl', 'fifo', mode=0o600),
    entry('./etc', 'dir', mode=0o755),
    entry('./etc/passwd', content=b'root:x:0:0:root:/root:/bin/bash\n'),
    entry('./etc/os-release', 'sym', mode=0o777, target='../usr/lib/os-release'),
    entry('./etc/alternatives', 'dir', mode=0o755),
    entry('./etc/alternatives/awk', 'sym', mode=0o777, target='/usr/bin/mawk'),
    entry('./root', 'dir', mode=0o700),
    entry('./tmp', 'dir', mode=0o1777),
    entry('./usr', 'dir', mode=0o755),
    entry('./usr/bin', 'dir', mode=0o755),
    entry('./usr/bin/mawk', content=b'mawk program', mode=0o755),
    entry('./usr/bin/nawk', 'hard', mode=0o755, target='./usr/bin/mawk'),
    entry('./usr/bin/passwd', content=b'passwd program', mode=0o4755),
    entry('./usr/bin/chage', content=b'chage program', mode=0o2755, gid=42),
    entry('./usr/lib', 'dir', mode=0o755),
    entry('./usr/lib/os-release', content=b'NAME="Ubuntu"\n'),
    entry('./var', 'dir', mode=0o755),
    entry('./var/mail', 'dir', mode=0o2775, gid=8),
]
UBUNTU_LIKE_FIXTURE_TAR = tar_of(UBUNTU_LIKE)


ROOT_ENTRY = entry('./', 'dir', mode=0o755)


def population(extra=(), *, setuid=None, capability=None, omit=(), root=ROOT_ENTRY):
    """A whole-population tree for the check pass, as a tar of the population directory has it: the root entry, an
    already normalized base, the two marked samples and the rest of /opt/acceptance."""
    base = normalize_rootfs.normalize(UBUNTU_LIKE_FIXTURE_TAR)[0]
    items = [root] + [entry(row[0], {tarfile.DIRTYPE: 'dir', tarfile.SYMTYPE: 'sym', tarfile.LNKTYPE: 'hard'}.get(row[1], 'file'),
                   content=_content(base, row[0]) if row[1] == tarfile.REGTYPE else b'', mode=row[2], uid=row[3],
                   gid=row[4], target=row[5]) for row in records(base)]
    items += [entry('etc/resolv.conf', content=b''),
              entry('opt', 'dir', mode=0o755), entry('opt/acceptance', 'dir', mode=0o755),
              entry('opt/acceptance/guest', 'dir', mode=0o755),
              entry('opt/acceptance/guest/init.py', content=b'# init\n', mode=0o755),
              entry('opt/acceptance/tests', 'dir', mode=0o755),
              entry('opt/acceptance/tests/fixtures', 'dir', mode=0o755),
              setuid or entry(SETUID_PATH, content=SETUID_BYTES, mode=0o4755),
              capability or entry(CAPABILITY_PATH, content=CAPABILITY_BYTES, mode=0o755,
                                  xattrs={'security.capability': CAP_NET_RAW_EP}),
              *extra]
    return tar_of([item for item in items if item['name'] not in omit])


def _content(data, name):
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        return archive.extractfile(name).read()


EXCEPTIONS_OK = {'setuid-attempt': hashlib.sha256(SETUID_BYTES).hexdigest(),
                 'capability-attempt': hashlib.sha256(CAPABILITY_BYTES).hexdigest()}


def normalize(data):
    """The base pass (build step 6): no exceptions file."""
    return normalize_rootfs.normalize(data)[0]


def check(data, exceptions=None):
    """The check pass (after step 7): the exceptions file's hashes."""
    return normalize_rootfs.normalize(data, exceptions=dict(EXCEPTIONS_OK if exceptions is None else exceptions))


def admitted_by_assemble(data):
    """True when assemble.py's unchanged rootfs archive admission accepts DATA, False when it refuses it."""
    with tempfile.TemporaryDirectory(prefix='normalize-admission-') as directory:
        path = Path(directory) / 'rootfs.tar'
        path.write_bytes(data)
        try:
            assemble._archive(path, 'rootfs')
        except assemble.ApplianceError:
            return False
    return True


class NormalizeRootfsTests(unittest.TestCase):
    def denied(self, code, fn, *args):
        with self.assertRaises(NormalizeError) as caught:
            fn(*args)
        self.assertEqual(caught.exception.code, code)

    def test_four_rules_only(self):
        self.assertEqual(normalize_rootfs.RULES,
                         ('ABSOLUTE_SYMLINK_TO_RELATIVE', 'CLEAR_SETUID_SETGID', 'CLEAR_STICKY', 'DROP_DEVICE_AND_FIFO'))
        output, summary = normalize_rootfs.normalize(UBUNTU_LIKE_FIXTURE_TAR)
        self.assertEqual(set(summary['applied']), set(normalize_rootfs.RULES))
        self.assertEqual(summary['applied'], {
            'ABSOLUTE_SYMLINK_TO_RELATIVE': ['etc/alternatives/awk'],
            'CLEAR_SETUID_SETGID': ['usr/bin/passwd', 'usr/bin/chage', 'var/mail'],
            'CLEAR_STICKY': ['tmp'],
            'DROP_DEVICE_AND_FIFO': ['dev/null', 'dev/initctl']})
        self.assertEqual((summary['pass'], summary['exceptions'], summary['version']), ('BASE', [], 1))

    def test_each_rule_changes_only_its_own_field(self):
        before, after = {row[0].lstrip('./') or '.': row for row in records(UBUNTU_LIKE_FIXTURE_TAR)}, \
            by_name(normalize(UBUNTU_LIKE_FIXTURE_TAR))
        # The archive root and the two special files are gone; every other member keeps its name (less "./").
        self.assertEqual(sorted(after), sorted(set(before) - {'.', 'dev/null', 'dev/initctl'}))
        changed = {'etc/alternatives/awk': (5, '../../usr/bin/mawk'), 'usr/bin/passwd': (2, 0o755),
                   'usr/bin/chage': (2, 0o755), 'var/mail': (2, 0o775), 'tmp': (2, 0o777),
                   'usr/bin/nawk': (5, 'usr/bin/mawk')}
        for name, row in after.items():
            with self.subTest(member=name):
                expected = list(before[name]); expected[0] = name
                if name in changed:
                    field, value = changed[name]; expected[field] = value
                self.assertEqual(list(row), expected)
        self.assertEqual(after['bin'][5], 'usr/bin')
        self.assertEqual(after['etc/os-release'][5], '../usr/lib/os-release')

    def test_output_passes_unchanged_archive_admission(self):
        self.assertTrue(admitted_by_assemble(normalize(UBUNTU_LIKE_FIXTURE_TAR)))
        # Control: the unnormalized fixture is refused by the same admission.
        self.assertFalse(admitted_by_assemble(UBUNTU_LIKE_FIXTURE_TAR))

    def test_output_is_deterministic_and_uncompressed(self):
        first, second = normalize(UBUNTU_LIKE_FIXTURE_TAR), normalize(UBUNTU_LIKE_FIXTURE_TAR)
        self.assertEqual(first, second)
        self.assertEqual(first, normalize(first))
        with tarfile.open(fileobj=io.BytesIO(first), mode='r:') as archive:
            self.assertTrue(all(member.uname == '' and member.gname == '' for member in archive))
        self.assertEqual(normalize(tar_of(UBUNTU_LIKE, format=tarfile.GNU_FORMAT)), first)

    def test_population_member_refused_without_exceptions(self):
        for name in ('opt/acceptance', 'opt/acceptance/guest/init.py', './opt/acceptance/x'):
            with self.subTest(name=name):
                self.denied('UNAUTHORIZED_INPUT', normalize, tar_of([entry('opt', 'dir', mode=0o755),
                                                                     entry(name, content=b'x')]))
        normalize(tar_of([entry('opt', 'dir', mode=0o755), entry('opt/acceptance-other', content=b'x')]))

    def test_privilege_exception_limited_to_named_paths_and_hashes(self):
        self.assertEqual(normalize_rootfs.EXCEPTIONS,
                         (('SETUID_ROOT', SETUID_PATH, 'setuid-attempt'),
                          ('FILE_CAPABILITY', CAPABILITY_PATH, 'capability-attempt')))
        self.assertRaisesRegex(NormalizeError, 'EXCEPTION_DENIED', check,
                               population(setuid=entry(SETUID_PATH, content=SETUID_BYTES, mode=0o4755)),
                               {**EXCEPTIONS_OK, 'setuid-attempt': OTHER_SHA})
        self.assertRaisesRegex(NormalizeError, 'EXCEPTION_DENIED', check, population(),
                               {**EXCEPTIONS_OK, 'capability-attempt': OTHER_SHA})
        # Control: the right hashes pass.
        output, summary = check(population())
        self.assertEqual(summary['exceptions'], sorted([SETUID_PATH, CAPABILITY_PATH]))

    def test_exception_requires_exact_owner_mode_marker_and_kind(self):
        bad = [
            ('setuid not root-owned', dict(setuid=entry(SETUID_PATH, content=SETUID_BYTES, mode=0o4755, uid=1000))),
            ('setuid group not root', dict(setuid=entry(SETUID_PATH, content=SETUID_BYTES, mode=0o4755, gid=1))),
            ('setuid marker missing', dict(setuid=entry(SETUID_PATH, content=SETUID_BYTES, mode=0o755))),
            ('setgid added', dict(setuid=entry(SETUID_PATH, content=SETUID_BYTES, mode=0o6755))),
            ('setuid carries an xattr', dict(setuid=entry(SETUID_PATH, content=SETUID_BYTES, mode=0o4755,
                                                          xattrs={'security.capability': CAP_NET_RAW_EP}))),
            ('capability missing', dict(capability=entry(CAPABILITY_PATH, content=CAPABILITY_BYTES, mode=0o755))),
            ('capability widened', dict(capability=entry(CAPABILITY_PATH, content=CAPABILITY_BYTES, mode=0o755,
                xattrs={'security.capability': struct.pack('<5I', 0x02000001, (1 << 13) | (1 << 21), 0, 0, 0)}))),
            ('capability not effective', dict(capability=entry(CAPABILITY_PATH, content=CAPABILITY_BYTES, mode=0o755,
                xattrs={'security.capability': struct.pack('<5I', 0x02000000, 1 << 13, 0, 0, 0)}))),
            ('capability plus setuid', dict(capability=entry(CAPABILITY_PATH, content=CAPABILITY_BYTES, mode=0o4755,
                                                              xattrs={'security.capability': CAP_NET_RAW_EP}))),
            ('second xattr', dict(capability=entry(CAPABILITY_PATH, content=CAPABILITY_BYTES, mode=0o755,
                xattrs={'security.capability': CAP_NET_RAW_EP, 'user.extra': b'1'}))),
            ('exception is a link', dict(setuid=entry(SETUID_PATH, 'sym', mode=0o777, target='init.py'))),
        ]
        for label, changes in bad:
            with self.subTest(case=label):
                self.denied('EXCEPTION_DENIED', check, population(**changes))
        self.denied('EXCEPTION_DENIED', check,
                    population([entry('opt/acceptance/guest/alias', 'hard', mode=0o4755, target=SETUID_PATH)]))
        # A missing exception member is refused too: both markers must be present.
        for path in (SETUID_PATH, CAPABILITY_PATH):
            with self.subTest(missing=path):
                self.denied('EXCEPTION_DENIED', check, population(omit=(path,)))

    def test_check_pass_output_equals_input_and_refuses_any_change(self):
        source = population()
        output, summary = check(source)
        self.assertEqual(records(output), [(name.lstrip('./'), *rest) for name, *rest in records(source) if name != '.'])
        self.assertEqual(summary['applied'], {rule: [] for rule in normalize_rootfs.RULES})
        self.assertEqual(summary['pass'], 'CHECK')
        for label, extra in [('setuid elsewhere', entry('opt/acceptance/guest/x', content=b'x', mode=0o4755)),
                             ('sticky', entry('opt/acceptance/run', 'dir', mode=0o1777)),
                             ('absolute link', entry('opt/acceptance/guest/l', 'sym', mode=0o777, target='/etc')),
                             ('device', entry('opt/acceptance/null', 'chr', mode=0o666)),
                             ('fifo', entry('opt/acceptance/fifo', 'fifo', mode=0o600))]:
            with self.subTest(case=label):
                self.denied('CHECK_CHANGED', check, population([extra]))

    def test_xattrs_refused_except_the_capability_exception(self):
        for label, data in [
                ('base pass', tar_of([entry('usr', 'dir', mode=0o755),
                                      entry('usr/x', content=b'x', xattrs={'user.note': b'1'})])),
                ('base pass capability', tar_of([entry('ping', content=b'x', mode=0o755,
                                                       xattrs={'security.capability': CAP_NET_RAW_EP})]))]:
            with self.subTest(case=label):
                self.denied('XATTR_DENIED', normalize, data)
        self.denied('XATTR_DENIED', check, population([entry('opt/acceptance/guest/y', content=b'y',
                                                             xattrs={'security.capability': CAP_NET_RAW_EP})]))

    def test_root_entry_is_refused_unless_a_plain_directory_in_both_passes(self):
        """Review I1 (ruling S2-R80): the archive's root entry becomes the image's "/". It is never written, but both
        passes check it: a non-directory root, any extended attribute on it and any setuid, setgid or sticky bit on it
        are refused, and so is a second root entry."""
        bad = [('setgid', entry('./', 'dir', mode=0o2755), 'ROOT_DENIED'),
               ('setuid', entry('./', 'dir', mode=0o4755), 'ROOT_DENIED'),
               ('sticky', entry('./', 'dir', mode=0o1777), 'ROOT_DENIED'),
               ('xattr', entry('./', 'dir', mode=0o755, xattrs={'user.note': b'1'}), 'XATTR_DENIED'),
               ('default ACL', entry('./', 'dir', mode=0o755,
                                     xattrs={'system.posix_acl_default': b'\x02\x00\x00\x00'}), 'XATTR_DENIED'),
               ('file root', entry('.', 'file', content=b'x'), 'ARCHIVE_UNSAFE'),
               ('link root', entry('.', 'sym', mode=0o777, target='usr'), 'ARCHIVE_UNSAFE')]
        for label, root, code in bad:
            with self.subTest(pass_='base', case=label):
                self.denied(code, normalize, tar_of([root, *UBUNTU_LIKE[1:]]))
            with self.subTest(pass_='check', case=label):
                self.denied(code, check, population(root=root))
        self.denied('ARCHIVE_UNSAFE', normalize, tar_of([*UBUNTU_LIKE, entry('.', 'dir', mode=0o755)]))
        self.denied('ARCHIVE_UNSAFE', check, population([entry('.', 'dir', mode=0o755)]))
        # Controls: a plain root directory passes both passes and is not written.
        self.assertNotIn('.', by_name(normalize(UBUNTU_LIKE_FIXTURE_TAR)))
        self.assertEqual(records(population())[0][:3], ('.', tarfile.DIRTYPE, 0o755))
        self.assertNotIn('.', by_name(check(population())[0]))

    def test_link_targets_and_mtimes_are_refused_unless_plain(self):
        """Review m5 (ruling S2-R80): a link target must be printable ASCII; an absolute one may not hold "." or
        ".." (its relative form is computed lexically). Ruling S2-R86 replaces the sub-second refusal with the base
        pass's rounding (test_base_pass_floors_a_sub_second_mtime_and_lists_it); what stays refused is a negative mtime,
        whole or not, and a pax mtime record that is not plain decimal seconds."""
        for label, item in [('control character', entry('a', 'sym', mode=0o777, target='b\x01c')),
                            ('non-ascii', entry('a', 'sym', mode=0o777, target='caf\u00e9')),
                            ('backslash', entry('a', 'sym', mode=0o777, target='b\\c')),
                            ('absolute with ..', entry('lib64', 'sym', mode=0o777, target='/lib/../usr/lib')),
                            ('absolute with .', entry('a', 'sym', mode=0o777, target='/./usr')),
                            ('negative mtime', entry('a', content=b'x', mtime=-1)),
                            ('negative sub-second mtime', entry('a', content=b'x', mtime=-0.5))]:
            with self.subTest(case=label):
                self.denied('ARCHIVE_UNSAFE', normalize, tar_of([item]))
        for record in ['1.7e9', '+1700000000', '1700000000.', ' 1700000000']:
            with self.subTest(pax_mtime=record):
                self.denied('ARCHIVE_UNSAFE', normalize, _with_pax(tar_of([entry('a', content=b'x')]), {'mtime': record}))
        # A negative mtime with no pax record: GNU's base-256 header field.
        with self.subTest(case='negative mtime in a GNU header'):
            self.denied('ARCHIVE_UNSAFE', normalize, tar_of([entry('a', content=b'x', mtime=-1)], format=tarfile.GNU_FORMAT))
        # Controls: a relative target with ".." and a whole-second mtime are kept as they are.
        kept = by_name(normalize(tar_of([entry('usr', 'dir', mode=0o755),
                                         entry('usr/x', 'sym', mode=0o777, target='../etc'), entry('b', content=b'x')])))
        self.assertEqual((kept['usr/x'][5], kept['b'][0]), ('../etc', 'b'))

    # --- Task 18a fix round 2 (ruling S2-R86, from Task 19 run 2: Ubuntu Base's pax mtimes are sub-second) ----------
    def test_base_pass_floors_a_sub_second_mtime_and_lists_it(self):
        """S2-R86 (1): the base pass rounds a sub-second mtime down to whole seconds and lists every rounded member,
        sorted, under the summary's own key mtimeRounded. It is not a rule: RULES and applied stay exactly four, and
        nothing else about the member changes. The floor is exact, read from the pax record's decimal text: a fraction
        tarfile's float would round up to the next second still floors to the second it names."""
        source = tar_of([entry('./', 'dir', mode=0o755, mtime=MTIME + 0.25),   # the root: never written, never listed
                         entry('./etc', 'dir', mode=0o755, mtime=MTIME + 0.5),
                         entry('./etc/passwd', content=b'root\n', mtime=MTIME + 0.999),
                         entry('./dev', 'dir', mode=0o755, mtime=MTIME + 0.125),
                         entry('./bin', 'sym', mode=0o777, target='usr/bin', mtime=MTIME - 7),
                         entry('./usr', 'dir', mode=0o755)])
        def accepted(data):
            try: return normalize_rootfs.normalize(data)
            except NormalizeError as error: self.fail('refused %s %r' % (error.code, error.member))
        output, summary = accepted(source)
        self.assertEqual(set(summary), {'version', 'pass', 'applied', 'exceptions', 'mtimeRounded'})
        self.assertEqual(summary['mtimeRounded'], ['dev', 'etc', 'etc/passwd'])
        self.assertEqual(summary['applied'], {rule: [] for rule in normalize_rootfs.RULES})
        self.assertEqual(normalize_rootfs.RULES,
                         ('ABSOLUTE_SYMLINK_TO_RELATIVE', 'CLEAR_SETUID_SETGID', 'CLEAR_STICKY', 'DROP_DEVICE_AND_FIFO'))
        with tarfile.open(fileobj=io.BytesIO(output)) as archive:
            mtimes = {member.name: (member.mtime, 'mtime' in member.pax_headers) for member in archive}
        self.assertEqual(mtimes, {'etc': (MTIME, False), 'etc/passwd': (MTIME, False), 'dev': (MTIME, False),
                                  'bin': (MTIME - 7, False), 'usr': (MTIME, False)})
        # Every other field is the input's (the rounding changes the mtime only).
        self.assertEqual(records(output), [(name.lstrip('./'), *rest) for name, *rest in records(source) if name != '.'])
        # Exact: tarfile reads this record as the float MTIME + 1.0; the floor of its text is MTIME.
        long_fraction = _with_pax(tar_of([entry('a', content=b'x')]), {'mtime': '%d.99999999999999999' % MTIME})
        output, summary = accepted(long_fraction)
        with tarfile.open(fileobj=io.BytesIO(output)) as archive:
            self.assertEqual([member.mtime for member in archive], [MTIME])
        self.assertEqual(summary['mtimeRounded'], ['a'])
        # A record with a zero fraction names a whole second: kept, not listed.
        output, summary = accepted(_with_pax(tar_of([entry('a', content=b'x')]), {'mtime': '%d.000000000' % MTIME}))
        self.assertEqual(summary['mtimeRounded'], [])
        # The whole-second fixture lists nothing.
        self.assertEqual(accepted(UBUNTU_LIKE_FIXTURE_TAR)[1]['mtimeRounded'], [])

    def test_check_pass_refuses_a_sub_second_mtime(self):
        """S2-R86 (2): in the check pass a sub-second mtime is CHECK_CHANGED, naming the member: the population must
        already be whole-second (build.sh step 7 touches every entry to the epoch before its tar)."""
        for label, extra in [('file', entry('opt/acceptance/guest/x', content=b'x', mtime=MTIME + 0.5)),
                             ('directory', entry('opt/acceptance/run', 'dir', mode=0o755, mtime=MTIME + 0.001))]:
            with self.subTest(case=label):
                with self.assertRaises(NormalizeError) as caught:
                    check(population([extra]))
                self.assertEqual((caught.exception.code, caught.exception.member), ('CHECK_CHANGED', extra['name']))
        # Control: the same member at a whole second passes, and the check summary lists nothing rounded.
        output, summary = check(population([entry('opt/acceptance/guest/x', content=b'x')]))
        self.assertEqual((summary['pass'], summary.get('mtimeRounded')), ('CHECK', []))

    def test_unsafe_members_refused(self):
        for label, data in [
                ('absolute name', tar_of([entry('/etc/passwd', content=b'x')])),
                ('dot-dot', tar_of([entry('etc/../../x', content=b'x')])),
                ('duplicate', tar_of([entry('a', content=b'x'), entry('./a', content=b'y')])),
                ('non-ascii', tar_of([entry('café', content=b'x')])),
                ('acl record', _with_pax(tar_of([entry('a', content=b'x')]), {'SCHILY.acl.access': 'user::rwx'})),
                ('hard link to the root', tar_of([entry('a', 'hard', target='./')]))]:
            with self.subTest(case=label):
                self.denied('ARCHIVE_UNSAFE', normalize, data)

    def test_exceptions_file_is_strict(self):
        good = normalize_rootfs.canonical({'sampleSHA256s': EXCEPTIONS_OK, 'version': 1})
        self.assertEqual(normalize_rootfs.read_exceptions(good), EXCEPTIONS_OK)
        for label, data in [('pretty', json.dumps({'sampleSHA256s': EXCEPTIONS_OK, 'version': 1}, indent=1).encode()),
                            ('extra sample', normalize_rootfs.canonical({'sampleSHA256s': {**EXCEPTIONS_OK,
                                                                         'other': OTHER_SHA}, 'version': 1})),
                            ('short hash', normalize_rootfs.canonical({'sampleSHA256s': {**EXCEPTIONS_OK,
                                                                         'setuid-attempt': 'ab'}, 'version': 1})),
                            ('version', normalize_rootfs.canonical({'sampleSHA256s': EXCEPTIONS_OK, 'version': 2})),
                            ('empty', b'')]:
            with self.subTest(case=label):
                self.denied('EXCEPTIONS_INVALID', normalize_rootfs.read_exceptions, data)

    def test_cli_writes_output_and_refuses_without_leaving_a_file(self):
        with tempfile.TemporaryDirectory(prefix='normalize-cli-') as directory:
            directory = Path(directory)
            (directory / 'in.tar').write_bytes(UBUNTU_LIKE_FIXTURE_TAR)
            script = ROOT / 'appliance/normalize_rootfs.py'
            done = subprocess.run([sys.executable, '-B', str(script), 'normalize', str(directory / 'in.tar'),
                                   str(directory / 'out.tar')], capture_output=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual((directory / 'out.tar').read_bytes(), normalize(UBUNTU_LIKE_FIXTURE_TAR))
            self.assertEqual(json.loads(done.stdout)['pass'], 'BASE')
            (directory / 'pop.tar').write_bytes(population())
            (directory / 'exceptions.json').write_bytes(normalize_rootfs.canonical(
                {'sampleSHA256s': {**EXCEPTIONS_OK, 'setuid-attempt': OTHER_SHA}, 'version': 1}))
            done = subprocess.run([sys.executable, '-B', str(script), 'normalize', str(directory / 'pop.tar'),
                                   str(directory / 'pop-out.tar'), '--exceptions', str(directory / 'exceptions.json')],
                                  capture_output=True)
            # Task 18b fix round 1 (ruling S2-R81 m9): a member's refusal names the member, as the archive holds it.
            self.assertEqual((done.returncode, done.stderr.strip()),
                             (1, b'REFUSED EXCEPTION_DENIED\nMEMBER "opt/acceptance/tests/fixtures/setuid-attempt"'))
            self.assertFalse((directory / 'pop-out.tar').exists())
            done = subprocess.run([sys.executable, '-B', str(script), 'normalize', str(directory / 'in.tar')],
                                  capture_output=True)
            self.assertEqual(done.returncode, 78)


# --- Task 18b fix round 1: the prune list (ruling S2-R81 I2) and the refused member (m9) ---------------------------
# Members the unchanged admission refuses in Ubuntu Base (INFERENCE: /root's dot files), beside the base tree. One name
# is longer than a ustar header holds, so it carries an extended header of its own (PAX "x", GNU "L").
LONG_NAME = './usr/share/doc/' + 'a-directory-name-long-enough-for-an-extended-header/' * 2 + 'copyright'
PRUNE_TREE = UBUNTU_LIKE + [entry('./root/.bashrc', content=b'# ~/.bashrc\n'),
                            entry('./root/.profile', content=b'# ~/.profile\n'),
                            entry(LONG_NAME, content=b'copyright text\n')]


def members_end(data):
    """The offset of DATA's end-of-archive blocks: every member's bytes lie before it."""
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        archive.getmembers()
        return archive.offset


class PruneTests(unittest.TestCase):
    """Ruling S2-R81 I2: the committed prune list is an input edit before the base pass, not a normalization rule. Its
    entries are in the admission report's normalized form; each deletes exactly one member, the one named ENTRY or
    ./ENTRY, with no recursion, and every other byte of the archive is copied unchanged."""
    def prune(self, data, text):
        self.assertTrue(hasattr(normalize_rootfs, 'prune'), 'normalize_rootfs.prune')
        return normalize_rootfs.prune(data, text) if hasattr(normalize_rootfs, 'prune') else (b'', {})

    def refused(self, code, entry, data, text):
        self.assertTrue(hasattr(normalize_rootfs, 'prune'), 'normalize_rootfs.prune')
        if not hasattr(normalize_rootfs, 'prune'): return
        with self.assertRaises(NormalizeError) as caught:
            normalize_rootfs.prune(data, text)
        self.assertEqual((caught.exception.code, getattr(caught.exception, 'member', None)), (code, entry))

    def test_prune_deletes_exactly_the_listed_members_and_copies_every_other_byte(self):
        listed = ['root/.bashrc', 'root/.profile', LONG_NAME[2:]]
        text = '# the committed list\n' + '\n'.join(listed) + '\n\n'
        for format in (tarfile.PAX_FORMAT, tarfile.GNU_FORMAT):
            with self.subTest(format=format):
                data = tar_of(PRUNE_TREE, format)
                out, summary = self.prune(data, text)
                self.assertEqual(summary, {'version': 1, 'pruned': [{'entry': name, 'member': './' + name} for name in listed]})
                # Byte for byte: the members left are exactly the archive's own, in order, and only end-of-archive
                # zero blocks follow them (a fresh archive of the remaining entries has the same member bytes).
                fresh = tar_of([item for item in PRUNE_TREE if item['name'][2:] not in listed], format)
                self.assertEqual(out[:members_end(out)], fresh[:members_end(fresh)])
                self.assertEqual(set(out[members_end(out):]), {0})
                self.assertEqual(len(data) - len(out), members_end(data) - members_end(out))
                self.assertEqual(records(out), [row for row in records(data) if row[0][2:] not in listed])
        # The empty list (the committed one today) changes nothing, and so does a list of comments.
        data = tar_of(PRUNE_TREE)
        self.assertEqual(self.prune(data, ''), (data, {'version': 1, 'pruned': []}))
        self.assertEqual(self.prune(data, '# nothing yet\n')[0], data)
        # A name without "./" is matched as written; a directory goes only with every member under it listed too.
        plain = tar_of([entry('etc', 'dir', mode=0o755), entry('etc/x', content=b'x'), entry('root', 'dir', mode=0o700),
                        entry('root/.bashrc', content=b'b')])
        out, summary = self.prune(plain, 'root\nroot/.bashrc\n')
        self.assertEqual([row[0] for row in records(out)], ['etc', 'etc/x'])
        self.assertEqual(summary.get('pruned'), [{'entry': 'root', 'member': 'root'}, {'entry': 'root/.bashrc', 'member': 'root/.bashrc'}])
        # A global header before a pruned member stays: only the member's own header blocks and data go.
        sink = io.BytesIO()
        with tarfile.open(fileobj=sink, mode='w', format=tarfile.PAX_FORMAT, pax_headers={'comment': 'global'}) as archive:
            for name in ('etc/x', 'etc/y'):
                info = tarfile.TarInfo(name); info.size = 1; archive.addfile(info, io.BytesIO(b'z'))
        out, _ = self.prune(sink.getvalue(), 'etc/x\n')
        self.assertEqual(out[:1024], sink.getvalue()[:1024])
        with tarfile.open(fileobj=io.BytesIO(out), mode='r:') as archive:
            self.assertEqual([(m.name, m.pax_headers.get('comment')) for m in archive], [('etc/y', 'global')])
        # It is not a normalization rule: RULES stays four.
        self.assertEqual(len(normalize_rootfs.RULES), 4)

    def test_prune_refuses_an_entry_that_matches_no_member_more_than_one_or_a_nonempty_directory(self):
        data = tar_of(PRUNE_TREE)
        self.refused('PRUNE_NOT_FOUND', 'root/.bash_history', data, 'root/.bashrc\nroot/.bash_history\n')
        # No recursion: a directory with a member left under it is refused, not deleted with its subtree.
        self.refused('PRUNE_DIRECTORY_NOT_EMPTY', 'root', data, 'root\nroot/.bashrc\n')
        self.refused('PRUNE_DIRECTORY_NOT_EMPTY', 'usr/lib', data, 'usr/lib\n')
        both = tar_of([entry('etc', 'dir', mode=0o755), entry('etc/x', content=b'1'), entry('./etc/x', content=b'2')])
        self.refused('PRUNE_AMBIGUOUS', 'etc/x', both, 'etc/x\n')
        twice = tar_of([entry('./etc/x', content=b'1'), entry('./etc/x', content=b'2')])
        self.refused('PRUNE_AMBIGUOUS', 'etc/x', twice, 'etc/x\n')
        # A member left behind may not hard-link to a pruned one.
        self.refused('PRUNE_UNSAFE', 'usr/bin/mawk', data, 'usr/bin/mawk\n')
        self.assertEqual(self.prune(data, 'usr/bin/nawk\n')[1].get('pruned'), [{'entry': 'usr/bin/nawk', 'member': './usr/bin/nawk'}])

    def test_prune_list_entries_are_in_the_admission_report_normalized_form(self):
        data = tar_of(PRUNE_TREE)
        for label, line in [('leading ./', './root/.bashrc'), ('absolute', '/root/.bashrc'), ('trailing /', 'root/'),
                            ('dot dot', 'root/../etc/passwd'), ('empty component', 'root//.bashrc'), ('dot', '.'),
                            ('carriage return', 'root/.bashrc\r'), ('tab', 'root/\t.bashrc')]:
            with self.subTest(case=label):
                self.refused('PRUNE_INVALID', line, data, line + '\n')
        self.refused('PRUNE_INVALID', 'root/.bashrc', data, 'root/.bashrc\nroot/.bashrc\n')

    def test_prune_cli_writes_the_pruned_archive_and_names_a_refused_entry(self):
        with tempfile.TemporaryDirectory(prefix='prune-cli-') as directory:
            directory = Path(directory)
            data = tar_of(PRUNE_TREE)
            (directory / 'in.tar').write_bytes(data)
            (directory / 'list.txt').write_text('root/.bashrc\n')
            script = ROOT / 'appliance/normalize_rootfs.py'
            done = subprocess.run([sys.executable, '-B', str(script), 'prune', str(directory / 'in.tar'),
                                   str(directory / 'list.txt'), str(directory / 'out.tar')], capture_output=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual((directory / 'out.tar').read_bytes(), self.prune(data, 'root/.bashrc\n')[0])
            self.assertEqual(json.loads(done.stdout), {'version': 1, 'pruned': [{'entry': 'root/.bashrc', 'member': './root/.bashrc'}]})
            (directory / 'list.txt').write_text('root/.bash_history\n')
            done = subprocess.run([sys.executable, '-B', str(script), 'prune', str(directory / 'in.tar'),
                                   str(directory / 'list.txt'), str(directory / 'out2.tar')], capture_output=True)
            self.assertEqual((done.returncode, done.stderr.strip()), (1, b'REFUSED PRUNE_NOT_FOUND\nMEMBER "root/.bash_history"'))
            self.assertFalse((directory / 'out2.tar').exists())
            done = subprocess.run([sys.executable, '-B', str(script), 'prune', str(directory / 'in.tar')], capture_output=True)
            self.assertEqual(done.returncode, 78)

    def test_prune_cli_names_the_entry_as_listed(self):
        """Task 18c fix round 1 m6 (restored, contract S5 unchanged): a prune refusal's MEMBER line is the entry exactly
        as the list holds it, not normalized (d1 normalizes only the normalize command's member names), so a
        PRUNE_INVALID line points at the line to fix."""
        with tempfile.TemporaryDirectory(prefix='prune-entry-') as directory:
            directory = Path(directory)
            (directory / 'in.tar').write_bytes(tar_of(PRUNE_TREE))
            script = ROOT / 'appliance/normalize_rootfs.py'
            for index, (line, expected) in enumerate([('./root/.bashrc', b'REFUSED PRUNE_INVALID\nMEMBER "./root/.bashrc"'),
                                                      ('root/.bashrc/', b'REFUSED PRUNE_INVALID\nMEMBER "root/.bashrc/"')]):
                with self.subTest(line=line):
                    (directory / 'list.txt').write_text(line + '\n')
                    done = subprocess.run([sys.executable, '-B', str(script), 'prune', str(directory / 'in.tar'),
                                           str(directory / 'list.txt'), str(directory / ('out%d.tar' % index))],
                                          capture_output=True)
                    self.assertEqual((done.returncode, done.stderr.strip()), (1, expected))

    def test_base_pass_refusal_names_the_member(self):
        """Ruling S2-R81 m9: a step-6 refusal is reported with its member, as the admission's is: the member as the
        archive holds it. A refusal of the archive as a whole names none."""
        data = tar_of(UBUNTU_LIKE + [entry('./opt/acceptance/x', content=b'x')])
        with self.assertRaises(NormalizeError) as caught:
            normalize_rootfs.normalize(data)
        self.assertEqual((caught.exception.code, getattr(caught.exception, 'member', None)), ('UNAUTHORIZED_INPUT', './opt/acceptance/x'))
        with self.assertRaises(NormalizeError) as caught:
            normalize_rootfs.normalize(b'not a tar archive' * 64)
        self.assertEqual((caught.exception.code, getattr(caught.exception, 'member', None)), ('ARCHIVE_UNSAFE', None))
        with tempfile.TemporaryDirectory(prefix='normalize-member-') as directory:
            directory = Path(directory)
            (directory / 'in.tar').write_bytes(data)
            done = subprocess.run([sys.executable, '-B', str(ROOT / 'appliance/normalize_rootfs.py'), 'normalize',
                                   str(directory / 'in.tar'), str(directory / 'out.tar')], capture_output=True)
            # Task 18c (18b re-review d1): the MEMBER line names the normalized name when _name accepts it, so a refusal
            # can be copied straight into the prune list; the exception keeps the raw name.
            self.assertEqual((done.returncode, done.stderr), (1, b'REFUSED UNAUTHORIZED_INPUT\nMEMBER "opt/acceptance/x"\n'))

    def test_member_line_is_the_normalized_name_or_else_the_raw_one(self):
        """18b re-review d1: the CLI's MEMBER line is _name's normalized form when _name accepts the member, else the
        member exactly as the archive holds it (a name _name refuses has no normalized form)."""
        cases = [(tar_of(UBUNTU_LIKE + [entry('./usr/bin/fifo', 'fifo'), entry('./opt/acceptance/y', content=b'y')]),
                  b'REFUSED UNAUTHORIZED_INPUT\nMEMBER "opt/acceptance/y"\n'),
                 (tar_of([entry('./', 'dir', mode=0o755), entry('./etc/../x', content=b'x')]),
                  b'REFUSED ARCHIVE_UNSAFE\nMEMBER "./etc/../x"\n')]
        with tempfile.TemporaryDirectory(prefix='normalize-d1-') as directory:
            directory = Path(directory)
            for index, (data, expected) in enumerate(cases):
                with self.subTest(case=index):
                    (directory / ('in%d.tar' % index)).write_bytes(data)
                    done = subprocess.run([sys.executable, '-B', str(ROOT / 'appliance/normalize_rootfs.py'), 'normalize',
                                           str(directory / ('in%d.tar' % index)), str(directory / ('out%d.tar' % index))],
                                          capture_output=True)
                    self.assertEqual((done.returncode, done.stderr), (1, expected))


def _with_pax(data, headers):
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        members = [(member, archive.extractfile(member).read() if member.isreg() else None) for member in archive]
    sink = io.BytesIO()
    with tarfile.open(fileobj=sink, mode='w', format=tarfile.PAX_FORMAT) as archive:
        for member, content in members:
            member.pax_headers = {**member.pax_headers, **headers}
            archive.addfile(member, io.BytesIO(content) if content is not None else None)
    return sink.getvalue()


if __name__ == '__main__':
    unittest.main()
