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
        ".." (its relative form is computed lexically); a sub-second mtime is refused, never truncated."""
        for label, item in [('control character', entry('a', 'sym', mode=0o777, target='b\x01c')),
                            ('non-ascii', entry('a', 'sym', mode=0o777, target='caf\u00e9')),
                            ('backslash', entry('a', 'sym', mode=0o777, target='b\\c')),
                            ('absolute with ..', entry('lib64', 'sym', mode=0o777, target='/lib/../usr/lib')),
                            ('absolute with .', entry('a', 'sym', mode=0o777, target='/./usr')),
                            ('sub-second mtime', entry('a', content=b'x', mtime=MTIME + 0.5))]:
            with self.subTest(case=label):
                self.denied('ARCHIVE_UNSAFE', normalize, tar_of([item]))
        # Controls: a relative target with ".." and a whole-second mtime are kept as they are.
        kept = by_name(normalize(tar_of([entry('usr', 'dir', mode=0o755),
                                         entry('usr/x', 'sym', mode=0o777, target='../etc'), entry('b', content=b'x')])))
        self.assertEqual((kept['usr/x'][5], kept['b'][0]), ('../etc', 'b'))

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
            self.assertEqual((done.returncode, done.stderr.strip()), (1, b'REFUSED EXCEPTION_DENIED'))
            self.assertFalse((directory / 'pop-out.tar').exists())
            done = subprocess.run([sys.executable, '-B', str(script), 'normalize', str(directory / 'in.tar')],
                                  capture_output=True)
            self.assertEqual(done.returncode, 78)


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
