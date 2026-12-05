"""Stage 2 Task 18a: the construction recipe's Python half (contract S5; rulings S2-R76, S2-R77).

The kernel fragment, the empty initramfs, the checks build.sh calls on tool output (.config, ELF, .pyc, ldd, debugfs),
construct's population manifest and fixed mke2fs argv, the build record, and compare-builds over COMPARISON_SCOPE.
Every input is a small synthetic fixture: no Linux tool, image tool, network or download is used, and build.sh is
never run (Task 18b adds its text tests to this file)."""
import fnmatch
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT.parents[1]


def load(name, relative):
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / relative)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


assemble = load('task18a_construct_assemble', 'appliance/assemble.py')
checks = assemble._construct_checks()
initramfs_module = load('task18a_make_initramfs', 'appliance/make_initramfs.py')
aarch32 = load('task18a_aarch32_sample', 'appliance/make_aarch32_sample.py')
topology = load('task18a_topology', 'guest/topology.py')
ApplianceError, ConstructError = assemble.ApplianceError, checks.ConstructError

FRAGMENT = ROOT / 'appliance/kernel/acceptance-6.8.config'
CONTRACT = REPO / 'docs/STAGE2_CONTRACT.md'
SAMPLES = json.loads((ROOT / 'appliance/helper-samples.json').read_bytes())['samples']
COMMIT = 'c' * 40
EPOCH = 1764633600

# The brief's and the carries' fragment lists (S2-D6 A; rulings S2-R11, S2-R22, S2-R23).
PARENTS = ['NET', 'SYSVIPC', 'VIRTIO_MENU', 'BLK_DEV', 'HW_RANDOM', 'BLK_DEV_INITRD']
REQUIRED_Y = PARENTS + ['IPC_NS', 'PCI', 'PCI_HOST_GENERIC', 'VIRTIO_PCI', 'VIRTIO_MMIO', 'EXT4_FS', 'DEVTMPFS',
                        'DEVTMPFS_MOUNT', 'UNIX', 'INET', 'IPV6', 'HW_RANDOM_VIRTIO', 'BINFMT_ELF', 'BINFMT_SCRIPT',
                        'IKCONFIG', 'IKCONFIG_PROC', 'RTC_CLASS', 'RTC_DRV_PL031', 'COREDUMP', 'SWAP']
FORBIDDEN = ['SECURITY', 'NETFILTER', 'COMPAT', 'MODULES', 'CHECKPOINT_RESTORE', 'EXPERT', 'HIBERNATION']


def fragment_sets():
    lines = FRAGMENT.read_text().splitlines()
    y_options = {line[:-len('=y')] for line in lines if re.fullmatch(r'CONFIG_[A-Z0-9_]+=y', line)}
    not_set = {match.group(1) for match in (re.fullmatch(r'# (CONFIG_[A-Z0-9_]+) is not set', line) for line in lines)
               if match}
    return lines, y_options, not_set


def generated_config(y=None, unset=None, extra=''):
    """A .config in conf_write's shape (task-18a-format-transcriber-report.md §1): the four-line heading, menu blocks,
    "# end of" lines, then the symbol lines."""
    _, y_options, not_set = fragment_sets()
    y = sorted(y_options) if y is None else y
    unset = sorted(not_set) if unset is None else unset
    text = ('#\n# Automatically generated file; DO NOT EDIT.\n# Linux/arm64 6.8.0 Kernel Configuration\n#\n'
            'CONFIG_CC_VERSION_TEXT="gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0"\nCONFIG_CC_IS_GCC=y\nCONFIG_GCC_VERSION=130200\n'
            '\n#\n# General setup\n#\nCONFIG_LOCALVERSION=""\nCONFIG_DEFAULT_HOSTNAME="(none)"\n'
            'CONFIG_DEFAULT_MMAP_MIN_ADDR=4096\nCONFIG_ARCH_MMAP_RND_BITS_MAX=0x21\n'
            + ''.join(name + '=y\n' for name in y) + ''.join('# ' + name + ' is not set\n' for name in unset)
            + '# end of General setup\n\nCONFIG_ARM64=y\n' + extra)
    return text.encode('utf-8')


def denied(test, code, fn, *args, **kwargs):
    with test.assertRaises((ApplianceError, ConstructError)) as caught:
        fn(*args, **kwargs)
    test.assertEqual(caught.exception.code, code)
    return caught.exception


def newc_entry_names(data):
    """The entry names of an uncompressed cpio newc archive (the layout of task-18a-format-transcriber-report.md §3),
    parsed here independently of make_initramfs."""
    names, offset = [], 0
    while True:
        assert data[offset:offset + 6] == b'070701', data[offset:offset + 6]
        fields = [int(data[offset + 6 + 8 * i:offset + 14 + 8 * i], 16) for i in range(13)]
        namesize, filesize = fields[11], fields[6]
        name = data[offset + 110:offset + 110 + namesize]
        assert name.endswith(b'\x00')
        names.append(name[:-1].decode('ascii'))
        offset = offset + 110 + namesize
        offset += -offset % 4
        offset += filesize + (-filesize % 4)
        if names[-1] == 'TRAILER!!!':
            assert not data[offset:].strip(b'\x00')
            return names


def elf64(e_type=2, e_machine=183, elf_class=2, data_encoding=1):
    """A 64-byte ELF64 header (linux-6.8/include/uapi/linux/elf.h:226-241 elf64_hdr; ELFMAG :348, ELFCLASS64 :353,
    ELFDATA2LSB :357, ET_EXEC :72, ET_DYN :73; EM_AARCH64 183 elf-em.h:46, EM_X86_64 62 elf-em.h:32)."""
    ident = b'\x7fELF' + bytes((elf_class, data_encoding, 1, 0)) + bytes(8)
    return struct.pack('<16sHHIQQQIHHHHHH', ident, e_type, e_machine, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0)


def write_samples(directory, change=None):
    directory.mkdir(parents=True, exist_ok=True)
    for sample in SAMPLES:
        if sample['source'].endswith('.c'): data = elf64() + sample['id'].encode()
        else: data = aarch32.aarch32_sample()
        if change and sample['id'] in change: data = change[sample['id']]
        (directory / sample['id']).write_bytes(data)


def pyc(flags):
    """A .pyc header (CPython 3.12.2 importlib/_bootstrap_external.py:682-695): magic, flags (little-endian u32), then
    eight bytes, then the marshalled code."""
    return b'\xcb\r\r\n' + struct.pack('<I', flags) + bytes(8) + b'\xe3code'


# ldd transcripts in the loader's trace forms (task-18a-format-transcriber-report.md §2; elf/rtld.c:2101-2123).
LDD_PYTHON = (b'\tlinux-vdso.so.1 (0x0000ffff8a9e0000)\n'
              b'\tlibm.so.6 => /lib/aarch64-linux-gnu/libm.so.6 (0x0000ffff8a8f0000)\n'
              b'\tlibc.so.6 => /lib/aarch64-linux-gnu/libc.so.6 (0x0000ffff8a740000)\n'
              b'\t/lib/ld-linux-aarch64.so.1 (0x0000ffff8a9a0000)\n')


HEAPQ = '_heapq.cpython-312-aarch64-linux-gnu.so'


def python_prefix(directory):
    """A CPython install prefix: bin/python3 and one lib-dynload module."""
    (directory / 'bin').mkdir(parents=True); (directory / 'bin/python3').write_bytes(b'python3')
    (directory / 'lib/python3.12/lib-dynload').mkdir(parents=True)
    (directory / 'lib/python3.12/lib-dynload' / HEAPQ).write_bytes(b'module')
    (directory / 'lib/python3.12/os.py').write_bytes(b'# os\n')
    return directory


def cli_result(argv):
    """(exit code, stdout words) of construction_cli, or ('RAISED', exception name) if it raised."""
    out, err = io.StringIO(), io.StringIO()
    try:
        code = assemble.construction_cli(argv, out=out, err=err)
    except Exception as error:
        return ('RAISED', type(error).__name__), out.getvalue().split()
    return code, out.getvalue().split()


def rootfs(directory):
    """A root filesystem shaped like Ubuntu 24.04's merged /usr: /lib -> usr/lib and the loader behind a link."""
    (directory / 'usr/lib/aarch64-linux-gnu').mkdir(parents=True)
    (directory / 'lib').symlink_to('usr/lib')
    for name in ('libm.so.6', 'libc.so.6', 'ld-linux-aarch64.so.1'):
        (directory / 'usr/lib/aarch64-linux-gnu' / name).write_bytes(b'ELF ' + name.encode())
    (directory / 'usr/lib/ld-linux-aarch64.so.1').symlink_to('aarch64-linux-gnu/ld-linux-aarch64.so.1')
    return directory


# --- debugfs fixtures (formats transcribed from e2fsprogs 1.47.0, task-19-format-transcriber-report.md; S2-R92) ----
# Each `ls -p` section ends with exactly one empty line (debugfs/ls.c:244); /lost+found's preallocated empty blocks
# print as inode-0 entries `/0/000000/0/0//0/` (ls.c:114-115 with DIRENT_FLAG_INCLUDE_EMPTY), as in run 5.
LS = ('debugfs: ls -p "/"\n'
      '/2/040755/0/0/.//\n/2/040755/0/0/..//\n/11/040700/0/0/lost+found//\n/12/040755/0/0/etc//\n'
      '/14/120777/0/0/bin/7/\n/15/100755/0/0/cap/{cap}/\n\n'
      'debugfs: ls -p "/lost+found"\n/11/040700/0/0/.//\n/2/040755/0/0/..//\n/0/000000/0/0//0/\n/0/000000/0/0//0/\n\n'
      'debugfs: ls -p "/etc"\n/12/040755/0/0/.//\n/2/040755/0/0/..//\n/13/100644/0/0/resolv.conf/0/\n\n')
# Excerpts of Task 19 run 5's real debugfs output (run-a/debugfs/ls.txt and ea.txt; public Ubuntu paths only), copied
# exactly: two ls -p sections and the image's one attribute.
REAL_LS_SECTIONS = {
    '/var/spool': ['/11817/040755/0/0/.//', '/11298/040755/0/0/..//', '/11818/120777/0/0/mail/7/', ''],
    '/lost+found': ['/11/040700/0/0/.//', '/2/040755/0/0/..//', '/0/000000/0/0//0/', '/0/000000/0/0//0/',
                    '/0/000000/0/0//0/', '']}
REAL_EA_SECTION = ['Extended attributes:',
                   '  security.capability (20) = 01 00 00 02 00 20 00 00 00 00 00 00 00 00 00 00 00 00 00 00 ']
CAP = b'\x01\x00\x00\x02\x00\x20\x00\x00' + bytes(12)
EA = ('debugfs: ea_list "/"\ndebugfs: ea_list "/bin"\ndebugfs: ea_list "/cap"\nExtended attributes:\n'
      '  security.capability (20) = 01 00 00 02 00 20 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \n'
      'debugfs: ea_list "/etc"\ndebugfs: ea_list "/etc/resolv.conf"\ndebugfs: ea_list "/lost+found"\n')


def contents_tar(cap=b'capability program', extra=()):
    sink = io.BytesIO()
    with tarfile.open(fileobj=sink, mode='w', format=tarfile.GNU_FORMAT) as archive:
        def add(name, kind, data=b'', target=''):
            info = tarfile.TarInfo(name); info.type = kind; info.linkname = target
            if kind == tarfile.REGTYPE: info.size = len(data)
            archive.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
        add('.', tarfile.DIRTYPE); add('./lost+found', tarfile.DIRTYPE); add('./etc', tarfile.DIRTYPE)
        add('./etc/resolv.conf', tarfile.REGTYPE); add('./bin', tarfile.SYMTYPE, target='usr/bin')
        add('./cap', tarfile.REGTYPE, cap)
        for item in extra: add(*item)
    return sink.getvalue()


def write_debugfs(directory, cap=b'capability program'):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / 'ls.txt').write_text(LS.format(cap=len(cap)))
    (directory / 'ea.txt').write_text(EA)
    (directory / 'contents.tar').write_bytes(contents_tar(cap))


def python_tar(extra=()):
    sink = io.BytesIO()
    with tarfile.open(fileobj=sink, mode='w', format=tarfile.PAX_FORMAT) as archive:
        for name, data in [('bin/python3', b'python3 program'), ('lib/python3.12/os.py', b'# os\n'), *extra]:
            info = tarfile.TarInfo(name); info.size = len(data); info.mode = 0o755; info.mtime = EPOCH
            archive.addfile(info, io.BytesIO(data))
    return sink.getvalue()


def no_xattrs(path):
    return {}


def make_population(directory, *, resolv=b'', extra=None, epoch=EPOCH):
    """A small population tree with every mtime at EPOCH."""
    (directory / 'etc').mkdir(parents=True)
    (directory / 'etc/resolv.conf').write_bytes(resolv)
    (directory / 'opt/acceptance/guest').mkdir(parents=True)
    (directory / 'opt/acceptance/guest/init.py').write_bytes(b'# init\n')
    os.chmod(directory / 'opt/acceptance/guest/init.py', 0o755)
    (directory / 'bin').symlink_to('usr/bin')
    if extra: extra(directory)
    for path in [directory, *sorted(directory.rglob('*'))]:
        os.utime(path, ns=(epoch * 10 ** 9, epoch * 10 ** 9), follow_symlinks=False)
    return directory


class RunFixture:
    """Two construction runs as CI would upload them, each with its build record (assemble.build_record)."""

    def __init__(self, root):
        self.root = root

    def make(self, replica, change=None, facts_change=None):
        change = change or {}
        run, facts = self.root / ('run-' + replica), self.root / ('facts-' + replica)
        run.mkdir(); facts.mkdir()
        base = change.get('base', b'BASE IMAGE BYTES')
        files = {'kernel': change.get('kernel', b'arm64 Image'),
                 'kernel.config': change.get('kernel.config', generated_config()),
                 'initramfs': change.get('initramfs', initramfs_module.initramfs()),
                 'base': base,
                 'runtime/python.tar': change.get('runtime/python.tar', python_tar()),
                 'logs/build.log': b'log of replica ' + replica.encode()}
        epoch = change.get('epoch', EPOCH)
        population = make_population(self.root / ('population-' + replica),
                                     resolv=change.get('population', b''), epoch=epoch)
        files['population-manifest.json'] = assemble.population_manifest(population, epoch=epoch, xattrs=no_xattrs)
        for path, data in files.items():
            (run / path).parent.mkdir(parents=True, exist_ok=True); (run / path).write_bytes(data)
        write_samples(run / 'helper-samples', change.get('helper-samples'))
        readback = {path: b'program ' + name.encode() for path, name in assemble.READBACK_NAMES.items()}
        readback.update(change.get('readback', {}))
        (run / 'readback').mkdir()
        for path, data in readback.items(): (run / 'readback' / assemble.READBACK_NAMES[path]).write_bytes(data)
        (run / 'readback/readback.json').write_bytes(assemble.readback_record(hashlib.sha256(base).hexdigest(), readback))
        write_debugfs(run / 'debugfs', change.get('debugfs-cap', b'capability program'))
        samples = {sample['id']: hashlib.sha256((run / 'helper-samples' / sample['id']).read_bytes()).hexdigest()
                   for sample in SAMPLES}
        fact = {'replica': replica + '\n', 'commit': COMMIT + '\n', 'source-date-epoch': str(epoch) + '\n',
                'runner/image-os': 'ubuntu24\n', 'runner/image-version': '20261201.1.0\n',
                'runner/os-release': 'PRETTY_NAME="Ubuntu 24.04.3 LTS"\nVERSION_ID="24.04"\n',
                'runner/gcc-version': 'gcc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0\n',
                'runner/dpkg-query': 'e2fsprogs\t1.47.0-2.4~exp1ubuntu4.1\ngcc\t4:13.2.0-7ubuntu1\n',
                'python-configure': '--prefix=/opt/acceptance/runtime/python\n',
                'toolchain/make': 'GNU Make 4.3\n'}
        documents = {
            'inputs-verified.json': {'version': 1, 'inputs': [
                {'id': 'kernel', 'url': 'https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.8.tar.xz',
                 'sha256': 'c969dea4e8bb6be991bbf7c010ba0e0a5643a3a8d8fb0a2aaa053406f1e965f3', 'sizeBytes': 142,
                 'verification': 'SHA256_PINNED', 'signingKeyFingerprint': None},
                {'id': 'cpython', 'url': 'https://www.python.org/ftp/python/3.12.2/Python-3.12.2.tar.xz',
                 'sha256': 'a' * 64, 'sizeBytes': 20, 'verification': 'PUBLISHER_SIGNED',
                 'signingKeyFingerprint': 'B' * 40}]},
            'exceptions.json': {'sampleSHA256s': {'capability-attempt': samples['capability-attempt'],
                                                  'setuid-attempt': samples['setuid-attempt']}, 'version': 1},
            'normalize-base.json': {'version': 1, 'pass': 'BASE', 'applied': {}, 'exceptions': []},
            'normalize-check.json': {'version': 1, 'pass': 'CHECK', 'applied': {}, 'exceptions': []},
            'construct.json': {'version': 1, 'base': {'sha256': hashlib.sha256(base).hexdigest(),
                                                      'sizeBytes': len(base)},
                               'populationManifestSHA256': hashlib.sha256(files['population-manifest.json']).hexdigest()},
            'checks/config.json': {'version': 1, 'configSHA256': hashlib.sha256(files['kernel.config']).hexdigest()},
            'checks/elf-exec.json': {'version': 1},
            'checks/pyc.json': {'version': 1}, 'checks/ldd.json': {'version': 1},
            'checks/rootfs-admission.json': {'version': 1, 'admitted': True, 'code': None, 'refused': []}}
        for path, text in fact.items():
            (facts / path).parent.mkdir(parents=True, exist_ok=True); (facts / path).write_text(text)
        for path, value in documents.items():
            (facts / path).parent.mkdir(parents=True, exist_ok=True)
            (facts / path).write_bytes(json.dumps(value, sort_keys=True).encode())
        if facts_change: facts_change(facts)
        (run / 'build-record.json').write_bytes(assemble.build_record(run, facts))
        return run

    def compare(self, a_change=None, b_change=None, b_facts=None):
        run_a, run_b = self.make('a', a_change), self.make('b', b_change, b_facts)
        out, err = io.StringIO(), io.StringIO()
        code = assemble.compare_builds(run_a, run_b, out=out, err=err)
        return code, out.getvalue().split(), err.getvalue()


class KernelFragmentTests(unittest.TestCase):
    # Task 23 (S2-R107 D6, the plan's guard): the fragment as Task 18 built it (a5b5d76), transcribed: its =y options
    # and its "is not set" options. Measurement may only remove options from the guest kernel, never add one.
    TASK18_Y = frozenset('CONFIG_' + name for name in (
        'AUDIT', 'AUDITSYSCALL', 'BINFMT_ELF', 'BINFMT_SCRIPT', 'BLK_DEV', 'BLK_DEV_INITRD', 'COREDUMP', 'DEVTMPFS',
        'DEVTMPFS_MOUNT', 'EXT4_FS', 'HW_RANDOM', 'HW_RANDOM_VIRTIO', 'IKCONFIG', 'IKCONFIG_PROC', 'INET',
        'INOTIFY_USER', 'IPC_NS', 'IPV6', 'NAMESPACES', 'NET', 'PCI', 'PCI_HOST_GENERIC', 'PID_NS', 'PROC_CHILDREN',
        'RTC_CLASS', 'RTC_DRV_PL031', 'SECCOMP', 'SECCOMP_FILTER', 'SWAP', 'SYSVIPC', 'TMPFS', 'UNIX', 'USER_NS',
        'VIRTIO', 'VIRTIO_BLK', 'VIRTIO_CONSOLE', 'VIRTIO_MENU', 'VIRTIO_MMIO', 'VIRTIO_PCI', 'VIRTIO_VSOCKETS',
        'VSOCKETS'))
    TASK18_NOT_SET = frozenset('CONFIG_' + name for name in (
        'CHECKPOINT_RESTORE', 'COMPAT', 'EXPERT', 'HIBERNATION', 'MODULES', 'NETFILTER', 'SECURITY'))

    def test_kernel_fragment_only_removes_options(self):
        # Every =y option is one Task 18 set, and every Task 18 "is not set" line stays: a removal may drop a =y line
        # or turn it into "is not set", nothing else. D6 removes nothing (M20's pci:virtio-pci leaves VIRTIO_MMIO
        # built; the guest refuses that transport instead), so today the two are equal.
        self.assertEqual((len(self.TASK18_Y), len(self.TASK18_NOT_SET)), (41, 7))
        lines, y_options, not_set = fragment_sets()
        self.assertLessEqual(y_options, self.TASK18_Y)
        self.assertGreaterEqual(not_set, self.TASK18_NOT_SET)
        self.assertLessEqual(not_set - self.TASK18_NOT_SET, self.TASK18_Y)
        self.assertEqual(len(lines), len(y_options) + len(not_set))
        self.assertEqual((y_options, not_set), (set(self.TASK18_Y), set(self.TASK18_NOT_SET)))
        # The check's own reach: an added option, or a dropped "is not set" line, is refused.
        for name, changed_y, changed_not_set in (('an added option', y_options | {'CONFIG_NET_NS'}, not_set),
                                                 ('a dropped not-set line', y_options, not_set - {'CONFIG_COMPAT'})):
            with self.subTest(case=name):
                self.assertFalse(changed_y <= self.TASK18_Y and changed_not_set >= self.TASK18_NOT_SET)

    def test_kernel_fragment_sets_features_and_parents_y_and_forbidden_unset(self):
        lines, y_options, not_set = fragment_sets()
        self.assertTrue({'CONFIG_NET', 'CONFIG_SYSVIPC', 'CONFIG_VIRTIO_MENU', 'CONFIG_BLK_DEV', 'CONFIG_HW_RANDOM',
                         'CONFIG_BLK_DEV_INITRD'} <= y_options)
        self.assertEqual(y_options, set(assemble.FEATURES) | {'CONFIG_' + name for name in REQUIRED_Y})
        # Scan X36: every forbidden option is absent as a value and present as an explicit "not set" line.
        self.assertEqual(not_set, {'CONFIG_' + name for name in FORBIDDEN})
        self.assertFalse(any(line.startswith(tuple('CONFIG_' + name + '=' for name in FORBIDDEN)) for line in lines))
        self.assertEqual(len(lines), len(y_options) + len(not_set))
        self.assertEqual(checks.parse_fragment(FRAGMENT.read_bytes()),
                         {**{name[len('CONFIG_'):]: 'y' for name in y_options},
                          **{name[len('CONFIG_'):]: None for name in not_set}})

    def test_kernel_fragment_matches_contract_s5_and_the_schema_v2_features(self):
        """Carry C10: every S5 "=y" and "not set" name is in the fragment, and the fragment holds every v1 and v2
        manifest feature (the schema's v2 kernelFeatures enum is exactly assemble.FEATURES)."""
        text = CONTRACT.read_text()
        section = text[text.index('\n## S5.'):text.index('\n## S6.')]
        y_line = next(line for line in section.splitlines() if line.strip().startswith('- **`=y`:**'))
        unset_line = next(line for line in section.splitlines() if line.strip().startswith('- **not set:**'))
        s5_y = {'CONFIG_' + name for name in re.findall(r'`([A-Z0-9_]+)`', y_line)}
        s5_unset = {'CONFIG_' + name for name in re.findall(r'`([A-Z0-9_]+)`', unset_line)}
        _, y_options, not_set = fragment_sets()
        self.assertEqual(s5_y | set(assemble.FEATURES), y_options)
        self.assertEqual(s5_unset, not_set)
        policy = assemble._SCHEMA['definitions']['policy']['fields']['kernelFeatures']
        self.assertEqual(policy['item']['values'], list(assemble.FEATURES))
        self.assertEqual(policy['max'], len(assemble.FEATURES))
        self.assertTrue(set(assemble.FEATURES) | set(assemble.LEGACY_FEATURES) <= y_options)
        self.assertIn('CONFIG_IPC_NS', assemble.FEATURES)

    def test_check_config_requires_every_fragment_line(self):
        """Carry C10: the generated-config check covers every fragment line."""
        _, y_options, not_set = fragment_sets()
        summary = checks.check_config(generated_config(), FRAGMENT.read_bytes())
        self.assertEqual(summary, {'version': 1, 'configSHA256': hashlib.sha256(generated_config()).hexdigest(),
                                   'set': sorted(y_options),
                                   'notSet': {name: 'NOT_SET' for name in sorted(not_set)}})
        for name in sorted(y_options):
            with self.subTest(missing=name):
                others = sorted(y_options - {name})
                denied(self, 'CONFIG_MISSING', checks.check_config, generated_config(y=others), FRAGMENT.read_bytes())
                denied(self, 'CONFIG_MISSING', checks.check_config,
                       generated_config(y=others, unset=sorted(not_set) + [name]), FRAGMENT.read_bytes())
                denied(self, 'CONFIG_MISSING', checks.check_config,
                       generated_config(y=others, extra=name + '=m\n'), FRAGMENT.read_bytes())
        for name in sorted(not_set):
            with self.subTest(forbidden=name):
                others = sorted(not_set - {name})
                for value in ('y', 'm'):
                    denied(self, 'CONFIG_FORBIDDEN', checks.check_config,
                           generated_config(unset=others, extra=name + '=' + value + '\n'), FRAGMENT.read_bytes())
                # conf_write writes no line at all for a symbol it does not write (confdata.c:963-966): unset.
                absent = checks.check_config(generated_config(unset=others), FRAGMENT.read_bytes())
                self.assertEqual(absent['notSet'][name], 'ABSENT')

    def test_check_config_reads_only_the_transcribed_line_forms(self):
        parsed = checks.parse_config(generated_config())
        self.assertEqual((parsed['LOCALVERSION'], parsed['DEFAULT_HOSTNAME'], parsed['GCC_VERSION'],
                          parsed['ARCH_MMAP_RND_BITS_MAX'], parsed['SECURITY']), ('""', '"(none)"', '130200', '0x21', None))
        for label, data in [('unexpected data', generated_config(extra='FOO=bar\n')),
                            ('no prefix', generated_config(extra='NET=y\n')),
                            ('duplicate', generated_config(extra='CONFIG_ARM64=y\n')),
                            ('duplicate not set', generated_config(extra='# CONFIG_SECURITY is not set\n')),
                            ('carriage return', generated_config().replace(b'\n', b'\r\n')),
                            ('no final newline', generated_config()[:-1]),
                            ('not ascii', generated_config(extra='CONFIG_X="\\u00e9"\n'.encode('ascii').decode(
                                'unicode_escape')))]:
            with self.subTest(case=label):
                denied(self, 'CONFIG_FORMAT', checks.parse_config, data)
        # The reader's own rule (confdata.c:449-470): "#CONFIG_X is not set" or a trailing space is only a comment.
        self.assertNotIn('NET', checks.parse_config(b'#CONFIG_NET is not set\n# CONFIG_NET is not set \n'))
        for label, data in [('comment', b'# comment\nCONFIG_NET=y\n'), ('module', b'CONFIG_NET=m\n'),
                            ('blank', b'CONFIG_NET=y\n\n'), ('duplicate', b'CONFIG_NET=y\nCONFIG_NET=y\n')]:
            with self.subTest(fragment=label):
                denied(self, 'FRAGMENT_FORMAT', checks.parse_fragment, data)


class InitramfsTests(unittest.TestCase):
    def test_initramfs_is_uncompressed_newc_with_only_trailer(self):
        b = initramfs_module.initramfs()
        self.assertEqual(b[:6], b'070701')
        self.assertEqual(newc_entry_names(b), ['TRAILER!!!'])
        self.assertEqual(len(b) % 512, 0)

    def test_initramfs_bytes_are_gen_init_cpios_empty_list(self):
        """Exactly cpio_trailer's bytes (usr/gen_init_cpio.c:78-106): magic, then ino, mode, uid, gid, nlink, mtime,
        filesize, devmajor, devminor, rdevmajor, rdevminor, namesize, check as %08X; the name with its NUL; zero
        padding to 4, then to 512."""
        header = b'070701' + b''.join(b'%08X' % value for value in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, 0))
        self.assertEqual(len(header), 110)
        body = header + b'TRAILER!!!\x00' + bytes(3)
        self.assertEqual(initramfs_module.initramfs(), body + bytes(512 - len(body)))
        with tempfile.TemporaryDirectory(prefix='initramfs-') as directory:
            path = Path(directory) / 'initramfs'
            self.assertEqual(initramfs_module.make_initramfs(path), path.read_bytes())
            with self.assertRaises(FileExistsError): initramfs_module.make_initramfs(path)


class ToolOutputCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='construct-checks-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_check_elf_exec_requires_aarch64_et_exec_for_every_compiled_sample(self):
        """Carry C19: each compiled helper sample is an AArch64 ET_EXEC (so not a static-pie, which is ET_DYN; the check
        reads only the ELF header, so it does not prove the sample static); the AArch32 sample is make_aarch32_sample's
        exact bytes; the directory holds exactly the 16 samples."""
        write_samples(self.root / 'ok')
        digests = checks.check_elf_exec(self.root / 'ok')
        self.assertEqual(sorted(digests), sorted(sample['id'] for sample in SAMPLES))
        self.assertEqual(len(digests), 16)
        compiled = next(s['id'] for s in SAMPLES if s['source'].endswith('.c'))
        for label, data in [('static-pie', elf64(e_type=3)), ('ELF32', elf64(elf_class=1)),
                            ('big-endian', elf64(data_encoding=2)), ('x86-64', elf64(e_machine=62)),
                            ('short', elf64()[:17]), ('not ELF', b'#!/bin/sh\n' + bytes(64))]:
            with self.subTest(case=label):
                write_samples(self.root / label, {compiled: data})
                denied(self, 'ELF_NOT_EXEC', checks.check_elf_exec, self.root / label)
        write_samples(self.root / 'aarch32', {'aarch32-syscall': aarch32.aarch32_sample() + b'\x00'})
        denied(self, 'ELF_NOT_EXEC', checks.check_elf_exec, self.root / 'aarch32')
        write_samples(self.root / 'extra'); (self.root / 'extra/other').write_bytes(elf64())
        denied(self, 'SAMPLES_MISMATCH', checks.check_elf_exec, self.root / 'extra')
        write_samples(self.root / 'missing'); (self.root / 'missing' / compiled).unlink()
        denied(self, 'SAMPLES_MISMATCH', checks.check_elf_exec, self.root / 'missing')

    def test_check_elf_exec_cli_writes_the_exceptions_file(self):
        write_samples(self.root / 'samples')
        out = io.StringIO()
        code = assemble.construction_cli(['check-elf-exec', str(self.root / 'samples'), str(self.root / 'exc.json')],
                                         out=out, err=io.StringIO())
        self.assertEqual(code, 0)
        digest = lambda id: hashlib.sha256((self.root / 'samples' / id).read_bytes()).hexdigest()
        self.assertEqual((self.root / 'exc.json').read_bytes(),
                         json.dumps({'sampleSHA256s': {'capability-attempt': digest('capability-attempt'),
                                                       'setuid-attempt': digest('setuid-attempt')}, 'version': 1},
                                    sort_keys=True, separators=(',', ':')).encode())
        self.assertEqual(json.loads(out.getvalue())['samples']['setuid-attempt'], digest('setuid-attempt'))

    def test_check_pyc_requires_checked_hash_in_every_pyc(self):
        prefix = self.root / 'python/lib/python3.12/__pycache__'; prefix.mkdir(parents=True)
        (prefix / 'os.cpython-312.pyc').write_bytes(pyc(3))
        (prefix / 'os.cpython-312.opt-1.pyc').write_bytes(pyc(3))
        (prefix.parent / 'os.py').write_bytes(b'# os\n')
        self.assertEqual(checks.check_pyc(self.root / 'python'), {'version': 1, 'pycFiles': 2})
        for label, data, code in [('timestamp', pyc(0), 'PYC_NOT_CHECKED_HASH'),
                                  ('unchecked hash', pyc(1), 'PYC_NOT_CHECKED_HASH'),
                                  ('check bit only', pyc(2), 'PYC_NOT_CHECKED_HASH'),
                                  ('short', pyc(3)[:15], 'PYC_HEADER')]:
            with self.subTest(case=label):
                (prefix / 'bad.cpython-312.pyc').write_bytes(data)
                denied(self, code, checks.check_pyc, self.root / 'python')
        (prefix / 'bad.cpython-312.pyc').unlink()
        empty = self.root / 'empty'; empty.mkdir()
        denied(self, 'PYC_NONE', checks.check_pyc, empty)
        # Review m4: a directory the walk cannot read fails the check; it is never skipped.
        locked = self.root / 'python/lib/python3.12/locked'; locked.mkdir(); (locked / 'x.cpython-312.pyc').write_bytes(pyc(0))
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o755)
        denied(self, 'PYC_UNREADABLE', checks.check_pyc, self.root / 'python')

    def test_check_ldd_reads_the_transcribed_trace_forms_and_requires_rootfs_files(self):
        root = rootfs(self.root / 'rootfs'); prefix = python_prefix(self.root / 'python')
        summary = checks.check_ldd(root, prefix, {'python3': LDD_PYTHON, HEAPQ: b'\tstatically linked\n'})
        self.assertEqual(summary['objects'], {HEAPQ: [], 'python3': [
            '/lib/aarch64-linux-gnu/libm.so.6', '/lib/aarch64-linux-gnu/libc.so.6', '/lib/ld-linux-aarch64.so.1']})
        cases = [('not found', LDD_PYTHON + b'\tlibffi.so.8 => not found\n', 'LDD_NOT_FOUND'),
                 ('missing in rootfs', LDD_PYTHON + b'\tlibz.so.1 => /lib/aarch64-linux-gnu/libz.so.1 '
                                                    b'(0x0000ffff8a700000)\n', 'LDD_MISSING'),
                 ('two bare names', b'\tlinux-vdso.so.1 (0x0000ffff8a9e0000)\n' + LDD_PYTHON, 'LDD_FORMAT'),
                 ('not dynamic', b'\tnot a dynamic executable\n', 'LDD_FORMAT'),
                 ('ldd message', b"ldd: ./python3: No such file or directory\n", 'LDD_FORMAT'),
                 ('short address', b'\tlibc.so.6 => /lib/aarch64-linux-gnu/libc.so.6 (0xffff8a74)\n', 'LDD_FORMAT'),
                 ('upper-case address', LDD_PYTHON.replace(b'ffff8a740000', b'FFFF8A740000'), 'LDD_FORMAT'),
                 ('file heading', b'python3:\n' + LDD_PYTHON, 'LDD_FORMAT'),
                 ('static plus more', b'\tstatically linked\n' + LDD_PYTHON, 'LDD_FORMAT'),
                 ('relative path', b'\tlib/x.so (0x0000ffff8a9e0000)\n' + LDD_PYTHON, 'LDD_FORMAT'),
                 ('verbose', LDD_PYTHON + b'\n\tVersion information:\n', 'LDD_FORMAT'),
                 ('vdso only', b'\tlinux-vdso.so.1 (0x0000ffff8a9e0000)\n', 'LDD_FORMAT'),
                 ('empty', b'', 'LDD_FORMAT')]
        for label, data, code in cases:
            with self.subTest(case=label):
                denied(self, code, checks.check_ldd, root, prefix, {'python3': data, HEAPQ: b'\tstatically linked\n'})
        # Links resolve inside the root only: an absolute target restarts at the root, ".." stops there.
        (root / 'usr/lib/escape').symlink_to('../../../../../usr/lib/aarch64-linux-gnu/libc.so.6')
        (root / 'usr/lib/absolute').symlink_to('/usr/lib/aarch64-linux-gnu/libm.so.6')
        (root / 'usr/lib/loop').symlink_to('loop')
        self.assertEqual(checks.resolve_in(root, '/lib/escape'), root / 'usr/lib/aarch64-linux-gnu/libc.so.6')
        self.assertEqual(checks.resolve_in(root, '/lib/absolute'), root / 'usr/lib/aarch64-linux-gnu/libm.so.6')
        self.assertIsNone(checks.resolve_in(root, '/lib/loop'))
        self.assertIsNone(checks.resolve_in(root, '/lib'))

    def test_check_ldd_requires_one_transcript_per_lib_dynload_module(self):
        """Review m9 (ruling S2-R80): the transcripts are exactly python3 and one per .so in the prefix's lib-dynload."""
        root = rootfs(self.root / 'rootfs'); prefix = python_prefix(self.root / 'python')
        static = b'\tstatically linked\n'
        for label, transcripts in [('missing module', {'python3': LDD_PYTHON}),
                                   ('missing python3', {HEAPQ: static}),
                                   ('extra object', {'python3': LDD_PYTHON, HEAPQ: static, 'other.so': static})]:
            with self.subTest(case=label):
                denied(self, 'LDD_INCOMPLETE', checks.check_ldd, root, prefix, transcripts)
        two = python_prefix(self.root / 'two'); (two / 'lib/python3.13/lib-dynload').mkdir(parents=True)
        denied(self, 'LDD_INCOMPLETE', checks.check_ldd, root, two, {'python3': LDD_PYTHON, HEAPQ: static})
        out, err = io.StringIO(), io.StringIO()
        (self.root / 'ldd').mkdir(); (self.root / 'ldd/python3').write_bytes(LDD_PYTHON)
        self.assertEqual(assemble.construction_cli(['check-ldd', str(root), str(prefix), str(self.root / 'ldd/python3')],
                                                   out=out, err=err), 1)
        self.assertEqual(err.getvalue().split()[:2], ['REFUSED', 'LDD_INCOMPLETE'])
        (self.root / 'ldd' / HEAPQ).write_bytes(static)
        self.assertEqual(assemble.construction_cli(['check-ldd', str(root), str(prefix), str(self.root / 'ldd/python3'),
                                                    str(self.root / 'ldd' / HEAPQ)], out=io.StringIO(), err=io.StringIO()), 0)

    def listed(self, ls, ea, contents):
        """debugfs_listing's parsed output, or a test failure naming the refusal (RED stays on assertions)."""
        try: return json.loads(checks.debugfs_listing(ls, ea, contents))
        except ConstructError as error: self.fail('refused %s %s' % (error.code, error.detail))

    def test_debugfs_listing_from_the_raw_outputs(self):
        """The transcribed formats (S2-R92; contract S5): ls -p lines, ea_list lines and the -f echo; any other line is
        refused."""
        cap = b'capability program'
        listing = self.listed(LS.format(cap=len(cap)).encode(), EA.encode(), _tar(self.root, contents_tar()))
        self.assertEqual([entry['path'] for entry in listing['entries']],
                         ['/', '/bin', '/cap', '/etc', '/etc/resolv.conf', '/lost+found'])
        rows = {entry['path']: entry for entry in listing['entries']}
        self.assertEqual(rows['/cap'], {'path': '/cap', 'mode': 0o100755, 'uid': 0, 'gid': 0, 'size': len(cap),
                                        'xattrs': {'security.capability': {'length': 20,
                                                                           'sha256': hashlib.sha256(CAP).hexdigest()}},
                                        'sha256': hashlib.sha256(cap).hexdigest()})
        self.assertEqual(rows['/bin']['sha256'], hashlib.sha256(b'usr/bin').hexdigest())
        self.assertEqual(rows['/etc/resolv.conf']['sha256'], hashlib.sha256(b'').hexdigest())
        self.assertEqual((rows['/']['mode'], rows['/']['size'], rows['/']['sha256']), (0o40755, None, None))
        quoted = EA.replace('  security.capability (20) = 01 00 00 02 00 20 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \n',
                            '  user.note (9) = "a\\001bcdefgh"\n')
        quoted_rows = self.listed(LS.format(cap=len(cap)).encode(), quoted.encode(), _tar(self.root, contents_tar()))['entries']
        self.assertEqual(next(e for e in quoted_rows if e['path'] == '/cap')['xattrs'],
                         {'user.note': {'length': 9, 'sha256': hashlib.sha256(b'a\x01bcdefgh').hexdigest()}})
        ls_ok, ea_ok = LS.format(cap=len(cap)), EA
        bad = [('stray line', ls_ok + 'hello\n', ea_ok, contents_tar(), 'DEBUGFS_FORMAT'),
               ('missing section', ls_ok.replace('debugfs: ls -p "/lost+found"\n/11/040700/0/0/.//\n/2/040755/0/0/..//\n'
                                                 '/0/000000/0/0//0/\n/0/000000/0/0//0/\n\n', ''), ea_ok, contents_tar(),
                'DEBUGFS_FORMAT'),
               ('missing ea section', ls_ok, ea_ok.replace('debugfs: ea_list "/bin"\n', ''), contents_tar(),
                'DEBUGFS_FORMAT'),
               ('length mismatch', ls_ok, ea_ok.replace('(20)', '(21)'), contents_tar(), 'DEBUGFS_FORMAT'),
               # S2-R92 (c): debugfs prints every value of length 1-39 not named system.data (xattrs.c:73-79), so a
               # missing one is a format error; review m1's DEBUGFS_XATTR_UNREAD stays for the values it omits.
               ('value not printed', ls_ok, ea_ok.replace('  security.capability (20) = 01 00 00 02 00 20 00 00 00 00 00 00 '
                                                          '00 00 00 00 00 00 00 00 \n', '  security.capability (20)\n'),
                contents_tar(), 'DEBUGFS_FORMAT'),
               ('long value not printed', ls_ok, ea_ok.replace('Extended attributes:\n', 'Extended attributes:\n  user.long (50)\n'),
                contents_tar(), 'DEBUGFS_XATTR_UNREAD'),
               ('unquoted value', ls_ok, ea_ok.replace('= 01 00', '= zz 00'), contents_tar(), 'DEBUGFS_FORMAT'),
               ('device in image', ls_ok.replace('/13/100644/0/0/resolv.conf/0/', '/13/020666/0/0/resolv.conf/0/'),
                ea_ok, contents_tar(), 'DEBUGFS_FORMAT'),
               ('size of a directory', ls_ok.replace('/12/040755/0/0/etc//', '/12/040755/0/0/etc/4096/'), ea_ok,
                contents_tar(), 'DEBUGFS_FORMAT'),
               ('content size', ls_ok, ea_ok, contents_tar(cap + b'!'), 'DEBUGFS_CONTENTS'),
               ('extra content', ls_ok, ea_ok, contents_tar(extra=[('./extra', tarfile.REGTYPE, b'x')]),
                'DEBUGFS_CONTENTS'),
               ('self mismatch', ls_ok.replace('/12/040755/0/0/.//', '/12/040700/0/0/.//'), ea_ok, contents_tar(),
                'DEBUGFS_FORMAT')]
        for label, ls, ea, contents, code in bad:
            with self.subTest(case=label):
                denied(self, code, checks.debugfs_listing, ls.encode(), ea.encode(), _tar(self.root, contents))

    # --- Task 18a fix round 3 (ruling S2-R92; Task 19 run 5's real debugfs output) --------------------------------
    def test_debugfs_ls_sections_end_with_exactly_one_blank_line(self):
        """S2-R92 (a): debugfs/ls.c:244 prints one empty line after every listing, even an empty or failed one. Each
        section must end with exactly one; a missing, doubled or misplaced one refuses. The real run 5 sections parse."""
        self.assertTrue(hasattr(checks, "_ls_section"), "the ls -p section parser")
        self.assertEqual(sorted(checks._ls_section('/var/spool', REAL_LS_SECTIONS['/var/spool'])), ['.', '..', 'mail'])
        self.assertEqual(checks._ls_section('/var/spool', REAL_LS_SECTIONS['/var/spool'])['mail'], (0o120777, 0, 0, 7))
        cap = b'capability program'; ls_ok = LS.format(cap=len(cap))
        self.listed(ls_ok.encode(), EA.encode(), _tar(self.root, contents_tar()))
        for label, ls in [('missing after the last section', ls_ok[:-1]),
                          ('missing between sections', ls_ok.replace('/cap/%d/\n\n' % len(cap), '/cap/%d/\n' % len(cap))),
                          ('doubled', ls_ok.replace('/cap/%d/\n\n' % len(cap), '/cap/%d/\n\n\n' % len(cap))),
                          ('inside a section', ls_ok.replace('/2/040755/0/0/..//\n/11/', '/2/040755/0/0/..//\n\n/11/'))]:
            with self.subTest(case=label):
                denied(self, 'DEBUGFS_FORMAT', checks.debugfs_listing, ls.encode(), EA.encode(), _tar(self.root, contents_tar()))

    def test_debugfs_inode_zero_entries_only_in_the_exact_form(self):
        """S2-R92 (b): an entry with inode 0 prints with a zeroed inode (ls.c:114-115), so it is accepted only as
        /0/000000/0/0/<name>/0/, its name possibly empty, and skipped as not a file. Any other inode-0 form refuses."""
        self.assertTrue(hasattr(checks, "_ls_section"), "the ls -p section parser")
        section = checks._ls_section('/lost+found', REAL_LS_SECTIONS['/lost+found'])
        self.assertEqual(sorted(section), ['.', '..'])
        named = checks._ls_section('/d', ['/5/040755/0/0/.//', '/2/040755/0/0/..//', '/0/000000/0/0/gone/0/', ''])
        self.assertEqual(sorted(named), ['.', '..'])
        for line in ['/0/000000/0/0//1/', '/0/040755/0/0//0/', '/0/000000/0/0///', '/0/000000/1/0//0/',
                     '/0/000000/0/0//0', '/00/000000/0/0//0/', '/0/0000000/0/0//0/']:
            with self.subTest(line=line):
                denied(self, 'DEBUGFS_FORMAT', checks._ls_section, '/d',
                       ['/5/040755/0/0/.//', '/2/040755/0/0/..//', line, ''])

    def test_debugfs_ea_values_follow_the_transcribed_rendering(self):
        """S2-R92 (c), debugfs/xattrs.c:28-82 and lib/support/cstring.c:99-131: a value is printed only for lengths
        1-39 and names other than system.data; it is hex ("%02x " per byte, lowercase, a trailing space) when its
        printable bytes (0x20-0x7e) number at most len*7/8, else a quoted C string with \\a \\b \\f \\n \\t \\v \\\\ \\'
        \\" and \\ooo for any other byte below 32 or above 126. The printed form must be exactly the one debugfs writes.
        An omitted value (length 0, 40 or more, or system.data) stays DEBUGFS_XATTR_UNREAD. The real line parses."""
        self.assertTrue(hasattr(checks, "_ea_section"), "the ea_list section parser")
        self.assertEqual(checks._ea_section('/x', REAL_EA_SECTION),
                         {'security.capability': {'length': 20, 'sha256': hashlib.sha256(CAP).hexdigest()}})
        def value(line):
            try: return checks._ea_section('/x', ['Extended attributes:', line])['n']
            except ConstructError as error: self.fail('refused %s %s' % (error.code, error.detail))
        def sha(data): return {'length': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
        # One control byte and eight printable ones: 8 > 9*7/8 (7), so each of these is printed as a string.
        escapes = [('\\%s' % letter, bytes([code]) + b'abcdefgh') for letter, code in
                   [('a', 7), ('b', 8), ('f', 12), ('n', 10), ('t', 9), ('v', 11)]]
        escapes += [('\\%03o' % code, bytes([code]) + b'abcdefgh') for code in (0, 13, 27, 127, 128, 255)]
        for label, line, data in [
                *(('escape ' + text, '  n (9) = "%sabcdefgh"' % text, data) for text, data in escapes),
                ('the three printable escapes', '  n (8) = "\\\\\\\'\\"abcde"', b'\\\'"abcde'),
                ('threshold: 8 bytes, 7 printable, hex', '  n (8) = 61 62 63 64 65 66 67 00 ', b'abcdefg\x00'),
                ('threshold: 8 printable, string', '  n (8) = "abcdefgh"', b'abcdefgh'),
                ('one printable byte, string', '  n (1) = "a"', b'a'),
                ('one other byte, hex', '  n (1) = 00 ', b'\x00')]:
            with self.subTest(case=label):
                self.assertEqual(value(line), sha(data))
        for label, line, code in [
                ('hex without its trailing space', '  n (1) = 00', 'DEBUGFS_FORMAT'),
                ('upper-case hex', '  n (1) = 0A ', 'DEBUGFS_FORMAT'),
                ('hex where debugfs prints a string', '  n (3) = 61 62 63 ', 'DEBUGFS_FORMAT'),
                ('a string where debugfs prints hex', '  n (3) = "a\\000b"', 'DEBUGFS_FORMAT'),
                ('octal where a letter escape is due', '  n (9) = "\\007abcdefgh"', 'DEBUGFS_FORMAT'),
                ('a letter escape for carriage return', '  n (9) = "\\rabcdefgh"', 'DEBUGFS_FORMAT'),
                ('octal for a printable byte', '  n (8) = "\\101abcdefg"', 'DEBUGFS_FORMAT'),
                ('octal above a byte', '  n (9) = "\\777abcdefgh"', 'DEBUGFS_FORMAT'),
                ('an unescaped quote', '  n (9) = "a"bcdefgh"', 'DEBUGFS_FORMAT'),
                ('an unknown escape', '  n (9) = "\\qabcdefg"', 'DEBUGFS_FORMAT'),
                ('a value printed at length 40', '  n (40) = "%s"' % ('a' * 40), 'DEBUGFS_FORMAT'),
                ('a value printed at length 0', '  n (0) = ""', 'DEBUGFS_FORMAT'),
                ('a value printed for system.data', '  system.data (3) = "abc"', 'DEBUGFS_FORMAT'),
                ('omitted at length 0', '  n (0)', 'DEBUGFS_XATTR_UNREAD'),
                ('omitted at length 40', '  n (40)', 'DEBUGFS_XATTR_UNREAD'),
                ('omitted for system.data', '  system.data (60)', 'DEBUGFS_XATTR_UNREAD'),
                ('missing at length 5', '  n (5)', 'DEBUGFS_FORMAT'),
                ('a name with a quote', '  n"x (1) = "a"', 'DEBUGFS_FORMAT'),
                ('one space of indent', ' n (1) = "a"', 'DEBUGFS_FORMAT')]:
            with self.subTest(case=label):
                denied(self, code, checks._ea_section, '/x', ['Extended attributes:', line])
        self.assertEqual(checks._ea_section('/x', []), {})   # an inode without attributes prints nothing
        for label, lines in [('heading alone', ['Extended attributes:']), ('no heading', ['  n (1) = "a"']),
                             ('a blank line', ['Extended attributes:', '  n (1) = "a"', '']),
                             ('a name twice', ['Extended attributes:', '  n (1) = "a"', '  n (1) = "b"'])]:
            with self.subTest(case=label):
                denied(self, 'DEBUGFS_FORMAT', checks._ea_section, '/x', lines)

    def test_debugfs_echo_and_banner_as_transcribed(self):
        """S2-R92 (d), debugfs/debugfs.c:2485-2529 and :2568-2569: each command is echoed on stdout as "debugfs: " and
        the command file's line, before its output; the banner "debugfs 1.47.0 (5-Feb-2023)" and every error go to
        stderr, which the listing does not read. So stdout holds nothing before the first echo, and a banner line, a
        comment echoed verbatim or an empty request in stdout refuses."""
        cap = b'capability program'; ls_ok = LS.format(cap=len(cap)); contents = _tar(self.root, contents_tar())
        self.listed(ls_ok.encode(), EA.encode(), contents)
        for label, ls, ea in [('banner first', 'debugfs 1.47.0 (5-Feb-2023)\n' + ls_ok, EA),
                              ('text before the first echo', 'warning\n' + ls_ok, EA),
                              ('a banner in a section', ls_ok.replace('/cap/%d/\n' % len(cap),
                                                                      '/cap/%d/\ndebugfs 1.47.0 (5-Feb-2023)\n' % len(cap)), EA),
                              ('an empty request', ls_ok + 'debugfs: \n', EA),
                              ('a comment echoed', ls_ok + '# ls -p "/x"\n', EA),
                              ('banner in ea', ls_ok, 'debugfs 1.47.0 (5-Feb-2023)\n' + EA),
                              ('unquoted path', ls_ok.replace('debugfs: ls -p "/etc"', 'debugfs: ls -p /etc'), EA)]:
            with self.subTest(case=label):
                denied(self, 'DEBUGFS_FORMAT', checks.debugfs_listing, ls.encode(), ea.encode(), contents)

    def test_debugfs_modes_come_from_ls_never_from_rdump(self):
        """S2-R92 (e), debugfs/dump.c:58-98, :199-247, :298: rdump copies only the nine rwx bits (no setuid, setgid or
        sticky), gives a link no mode or owner, skips special files and copies each hard link as a file of its own.
        So the listing's mode, owner and size come from ls -p; contents.tar gives only kinds, bytes and link targets,
        whatever its modes and owners. A special file in contents.tar refuses (rdump never writes one)."""
        cap = b'capability program'; ls_setuid = LS.format(cap=len(cap)).replace('/15/100755/0/0/cap/', '/15/104755/0/0/cap/')
        sink = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(contents_tar()), mode='r:') as source, \
                tarfile.open(fileobj=sink, mode='w', format=tarfile.GNU_FORMAT) as target:
            for member in source:
                member.mode, member.uid, member.gid = 0o700, 1000, 1000   # rdump's own modes and a non-root dump
                target.addfile(member, source.extractfile(member) if member.isreg() else None)
        rows = {e['path']: e for e in self.listed(ls_setuid.encode(), EA.encode(), _tar(self.root, sink.getvalue()))['entries']}
        self.assertEqual((rows['/cap']['mode'], rows['/cap']['uid'], rows['/etc']['mode']), (0o104755, 0, 0o40755))
        self.assertEqual(rows['/bin']['mode'], 0o120777)
        denied(self, 'DEBUGFS_CONTENTS', checks.debugfs_listing, LS.format(cap=len(cap)).encode(), EA.encode(),
               _tar(self.root, contents_tar(extra=[('./etc/fifo', tarfile.FIFOTYPE)])))



def _tar(root, data):
    path = root / ('contents-' + hashlib.sha256(data).hexdigest()[:12] + '.tar')
    path.write_bytes(data)
    return path


class ConstructTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='construct-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tool = self.root / 'mke2fs'; self.tool.write_bytes(b'SYNTHETIC NONEXECUTABLE TOOL\n')

    def runner(self, size, *, touch=None):
        calls = []
        def run(argv, env):
            calls.append((argv, env))
            with open(argv[-2], 'xb') as handle: handle.truncate(size)
            if touch: touch()
        return run, calls

    def test_construct_argv_is_the_fixed_argv_plus_only_the_extension(self):
        argv = assemble.construct_argv(self.tool, self.root / 'pop', self.root / 'base')
        fixed = (str(self.tool), '-q', '-t', 'ext4', '-b', '4096', '-d', str(self.root / 'pop'), str(self.root / 'base'),
                 '262144')
        self.assertEqual(argv[:6] + argv[10:], fixed)
        self.assertEqual(argv[6:10], ('-U', assemble.MKE2FS_UUID, '-E', 'root_owner=0:0,hash_seed=' + assemble.MKE2FS_HASH_SEED))
        for value in (assemble.MKE2FS_UUID, assemble.MKE2FS_HASH_SEED):
            self.assertRegex(value, '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
        self.assertEqual(assemble.construct_environment(EPOCH),
                         {'E2FSPROGS_FAKE_TIME': str(EPOCH), 'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
        self.assertEqual(assemble.BASE_BYTES, 262144 * 4096)

    def test_construct_records_the_population_and_checks_the_base_image(self):
        """Carry C25: the base is a whole number of 512-byte sectors and exactly the filesystem's size."""
        population = make_population(self.root / 'pop')
        with mock.patch.object(assemble, 'BASE_BYTES', 4096 * 4):
            run, calls = self.runner(4096 * 4)
            manifest, record = assemble.construct(population, self.root / 'base', epoch=EPOCH, tool=self.tool,
                                                  runner=run, xattrs=no_xattrs)
            self.assertEqual(calls, [(assemble.construct_argv(self.tool, population, self.root / 'base'),
                                      assemble.construct_environment(EPOCH))])
            self.assertEqual(manifest, assemble.population_manifest(population, epoch=EPOCH, xattrs=no_xattrs))
            self.assertEqual(record['base'], {'sha256': hashlib.sha256(bytes(4096 * 4)).hexdigest(),
                                              'sizeBytes': 4096 * 4})
            self.assertEqual(record['populationManifestSHA256'], hashlib.sha256(manifest).hexdigest())
            self.assertEqual(record['toolSHA256'], hashlib.sha256(self.tool.read_bytes()).hexdigest())
            self.assertEqual(record['argv'], list(calls[0][0]))
            for size, code in [(4096 * 4 + 100, 'BASE_SECTORS'), (4096 * 4 + 512, 'BASE_SIZE'), (4096 * 3, 'BASE_SIZE')]:
                with self.subTest(size=size):
                    run, _ = self.runner(size); (self.root / 'base').unlink()
                    denied(self, code, assemble.construct, population, self.root / 'base', epoch=EPOCH,
                           tool=self.tool, runner=run, xattrs=no_xattrs)
            def change():
                (population / 'etc/resolv.conf').write_bytes(b'x')
                os.utime(population / 'etc/resolv.conf', ns=(EPOCH * 10 ** 9, EPOCH * 10 ** 9))
            run, _ = self.runner(4096 * 4, touch=change)
            (self.root / 'base').unlink()
            denied(self, 'INPUT_CHANGED', assemble.construct, population, self.root / 'base', epoch=EPOCH,
                   tool=self.tool, runner=run, xattrs=no_xattrs)
            denied(self, 'OUTPUT_EXISTS', assemble.construct, population, self.root / 'base', epoch=EPOCH,
                   tool=self.tool, runner=self.runner(4096 * 4)[0], xattrs=no_xattrs)

    def test_population_manifest_records_every_field(self):
        def extra(directory):
            # The special bits are kept (S_IMODE). macOS drops a non-root setuid chmod, so a sticky directory shows it.
            (directory / 'opt/acceptance/run').mkdir()
            os.chmod(directory / 'opt/acceptance/run', 0o1777)
        population = make_population(self.root / 'pop', extra=extra)
        xattrs = lambda path: ({'security.capability': CAP} if Path(path).name == 'init.py' else {})
        manifest = assemble.population_manifest(population, epoch=EPOCH, xattrs=xattrs)
        value = assemble.read_population_manifest(manifest)
        rows = {entry['path']: entry for entry in value['entries']}
        self.assertEqual(value['sourceDateEpoch'], EPOCH)
        uid, gid = os.getuid(), os.getgid()
        self.assertEqual(rows['/opt/acceptance/guest/init.py'], {
            'path': '/opt/acceptance/guest/init.py', 'type': 'file', 'mode': 0o755, 'uid': uid,
            'gid': os.lstat(population / 'opt/acceptance/guest/init.py').st_gid, 'xattrs': {'security.capability': CAP.hex()},
            'size': 7, 'sha256': hashlib.sha256(b'# init\n').hexdigest(), 'target': None, 'mtime': EPOCH})
        self.assertEqual(rows['/bin'], {'path': '/bin', 'type': 'symlink', 'mode': stat_mode(population / 'bin'),
                                        'uid': uid, 'gid': os.lstat(population / 'bin').st_gid, 'xattrs': {},
                                        'size': 7, 'sha256': None, 'target': 'usr/bin', 'mtime': EPOCH})
        self.assertEqual((rows['/']['type'], rows['/etc']['size'], rows['/etc']['sha256']), ('directory', None, None))
        self.assertEqual(rows['/opt/acceptance/run']['mode'], 0o1777)
        self.assertEqual(list(rows), sorted(rows))
        self.assertEqual(manifest, json.dumps(value, sort_keys=True, separators=(',', ':')).encode())
        denied(self, 'POPULATION_INVALID', assemble.read_population_manifest, json.dumps(value).encode())
        os.utime(population / 'etc/resolv.conf', ns=(EPOCH * 10 ** 9, (EPOCH + 1) * 10 ** 9))
        denied(self, 'POPULATION_MTIME', assemble.population_manifest, population, epoch=EPOCH, xattrs=no_xattrs)
        os.utime(population / 'etc/resolv.conf', ns=(EPOCH * 10 ** 9, EPOCH * 10 ** 9))
        os.mkfifo(population / 'etc/fifo')
        for path in (population / 'etc/fifo', population / 'etc'):
            os.utime(path, ns=(EPOCH * 10 ** 9, EPOCH * 10 ** 9))
        denied(self, 'POPULATION_UNSAFE', assemble.population_manifest, population, epoch=EPOCH, xattrs=no_xattrs)

    def test_population_manifest_records_resolv_conf_as_a_regular_empty_file_the_topology_accepts(self):
        """Carry C15 (S2-R77): the fixed empty /etc/resolv.conf is a regular file in the population manifest, and
        the native topology's resolver parser accepts its bytes with no nameserver."""
        population = make_population(self.root / 'pop')
        rows = {entry['path']: entry for entry in
                json.loads(assemble.population_manifest(population, epoch=EPOCH, xattrs=no_xattrs))['entries']}
        self.assertEqual((rows['/etc/resolv.conf']['type'], rows['/etc/resolv.conf']['size'],
                          rows['/etc/resolv.conf']['sha256']), ('file', 0, hashlib.sha256(b'').hexdigest()))
        self.assertEqual(topology._dns((population / 'etc/resolv.conf').read_bytes()), ())
        with self.assertRaises(Exception):
            topology._dns(b'search example\n')

    def test_construct_cli_refuses_off_linux_without_running_a_tool(self):
        population = make_population(self.root / 'pop')
        argv = ['construct', '--population', str(population), '--base', str(self.root / 'base'), '--epoch', str(EPOCH),
                '--mke2fs', str(self.tool), '--manifest', str(self.root / 'm.json'), '--record', str(self.root / 'r.json')]
        for platform, euid in [('darwin', 0), ('linux', 1000), (None, None)]:
            with self.subTest(platform=platform, euid=euid), \
                    mock.patch.object(assemble, '_native_runner', side_effect=AssertionError('ran')), \
                    mock.patch.object(assemble.os, 'listxattr', create=True, return_value=[]), \
                    mock.patch.object(assemble.os, 'getxattr', create=True, return_value=b''):
                # os.listxattr is Linux-only; providing it here leaves the platform and euid checks to decide.
                err = io.StringIO()
                code = assemble.construction_cli(argv, out=io.StringIO(), err=err, platform=platform, euid=euid)
                self.assertEqual((code, err.getvalue().strip()), (1, 'REFUSED TOOL_UNAVAILABLE'))
        self.assertFalse((self.root / 'base').exists())
        self.assertEqual(assemble.construction_cli(['construct'], out=io.StringIO(), err=io.StringIO()), 78)
        self.assertEqual(assemble.cli(['--inputs', 'x']), 78)

    def test_readback_cli_writes_the_readback_record(self):
        directory = self.root / 'readback'; directory.mkdir()
        files = {path: b'program ' + name.encode() for path, name in assemble.READBACK_NAMES.items()}
        for path, data in files.items(): (directory / assemble.READBACK_NAMES[path]).write_bytes(data)
        (self.root / 'base').write_bytes(b'base image')
        code = assemble.construction_cli(['readback', str(self.root / 'base'), str(directory)], out=io.StringIO(),
                                         err=io.StringIO())
        self.assertEqual(code, 0)
        self.assertEqual((directory / 'readback.json').read_bytes(),
                         assemble.readback_record(hashlib.sha256(b'base image').hexdigest(), files))


def stat_mode(path):
    return os.lstat(path).st_mode & 0o7777


class BuildRecordTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='build-record-'); self.addCleanup(self.temp.cleanup)
        self.runs = RunFixture(Path(self.temp.name))

    def test_build_record_names_the_config_digest_for_m26(self):
        """Carry C11 (ruling S2-R60 Q7): build-record.json keeps the full .config under kernelConfig, whose sha256 and
        sizeBytes are what Task 23 compares with M26's observed configSHA256 and configBytes."""
        run = self.runs.make('a')
        record = assemble.read_build_record((run / 'build-record.json').read_bytes())
        config = (run / 'kernel.config').read_bytes()
        self.assertEqual(record['kernelConfig'], {'sha256': hashlib.sha256(config).hexdigest(),
                                                  'sizeBytes': len(config), 'text': config.decode('ascii')})
        self.assertEqual(sorted(record), sorted(['version', 'replica', 'commit', 'sourceDateEpoch', 'buildEpochMs',
                                                 'network', 'runner', 'inputs', 'privilegeExceptions', 'normalize',
                                                 'construct', 'checks', 'kernelConfig', 'pythonConfigure', 'toolchain',
                                                 'outputs']))
        self.assertEqual((record['replica'], record['commit'], record['sourceDateEpoch'], record['buildEpochMs']),
                         ('a', COMMIT, EPOCH, EPOCH * 1000))
        self.assertEqual(record['network'], 'STEPS_2_TO_9_UNDER_UNSHARE_NET')
        self.assertEqual(sorted(record['runner']), sorted(['imageOS', 'imageVersion', 'osRelease', 'gccVersion',
                                                           'dpkgQuery', 'dpkgQuerySHA256']))
        self.assertEqual(record['runner']['dpkgQuerySHA256'], hashlib.sha256(record['runner']['dpkgQuery'].encode()).hexdigest())
        self.assertIn('logs/build.log', record['outputs'])
        self.assertNotIn('build-record.json', record['outputs'])
        self.assertEqual(record['outputs']['helper-samples/setuid-attempt']['sha256'],
                         record['privilegeExceptions']['setuid-attempt'])

    def test_build_record_refuses_incomplete_runs_and_inconsistent_facts(self):
        def drop(path): return lambda facts: (facts / path).unlink()
        cases = [('exceptions differ from the samples', lambda facts: (facts / 'exceptions.json').write_text(
                      json.dumps({'sampleSHA256s': {'capability-attempt': 'a' * 64, 'setuid-attempt': 'b' * 64},
                                  'version': 1})), 'FACT_INVALID'),
                 ('signed input without fingerprint', lambda facts: _edit_inputs(facts, signingKeyFingerprint=None),
                  'FACT_INVALID'),
                 ('pinned input with fingerprint', lambda facts: _edit_inputs(facts, index=0,
                                                                              signingKeyFingerprint='C' * 40),
                  'FACT_INVALID'),
                 ('replica', lambda facts: (facts / 'replica').write_text('c\n'), 'FACT_INVALID'),
                 ('commit', lambda facts: (facts / 'commit').write_text('C' * 40 + '\n'), 'FACT_INVALID'),
                 ('missing fact', drop('runner/gcc-version'), 'FACT_INVALID'),
                 # Review m6: the epoch binds the population manifest, the config check binds the run's .config.
                 ('epoch other than the population manifest\'s',
                  lambda facts: (facts / 'source-date-epoch').write_text(str(EPOCH + 1) + '\n'), 'FACT_INVALID'),
                 ('config check of another config', lambda facts: (facts / 'checks/config.json').write_text(
                     json.dumps({'version': 1, 'configSHA256': 'a' * 64})), 'FACT_INVALID')]
        for index, (label, change, code) in enumerate(cases):
            with self.subTest(case=label):
                runs = RunFixture(Path(self.temp.name) / str(index)); runs.root.mkdir()
                denied(self, code, runs.make, 'a', None, change)
        runs = RunFixture(Path(self.temp.name) / 'incomplete'); runs.root.mkdir()
        run = runs.make('a'); (run / 'build-record.json').unlink(); (run / 'initramfs').unlink()
        denied(self, 'RUN_INCOMPLETE', assemble.build_record, run, runs.root / 'facts-a')


def _fresh(base, name):
    path = Path(base) / name; path.mkdir(); return path


def _edit_inputs(facts, index=1, **changes):
    value = json.loads((facts / 'inputs-verified.json').read_text())
    value['inputs'][index].update(changes)
    (facts / 'inputs-verified.json').write_text(json.dumps(value))


class CompareBuildsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='compare-builds-'); self.addCleanup(self.temp.cleanup)
        self.count = 0

    def compare(self, differ=None, **kwargs):
        self.count += 1
        root = Path(self.temp.name) / str(self.count); root.mkdir()
        change = {'kernel-image': {'kernel': b'another Image'},
                  'kernel-config': {'kernel.config': generated_config(extra='# a comment\n')},
                  'initramfs': {'initramfs': initramfs_module.initramfs() + bytes(512)},
                  'population-manifest': {'population': b'# changed\n'},
                  'helper-samples': {'helper-samples': {'setuid-attempt': elf64() + b'other'}},
                  'python-members': {'runtime/python.tar': python_tar([('lib/python3.12/extra.py', b'')])},
                  'readback': {'readback': {'/opt/acceptance/guest/proxy.py': b'other proxy'}},
                  'base-debugfs-listing': {'debugfs-cap': b'other capability program'},
                  'base-image-bytes': {'base': b'OTHER BASE IMAGE BYTES'}}.get(differ)
        return RunFixture(root).compare(b_change=change, **kwargs)

    def test_comparison_scope_exact(self):
        self.assertEqual(assemble.COMPARISON_SCOPE['in'], ('kernel-image', 'kernel-config', 'initramfs',
                                                           'population-manifest', 'helper-samples', 'python-members',
                                                           'readback', 'base-debugfs-listing'))
        self.assertEqual(assemble.COMPARISON_SCOPE['out'], ('base-image-bytes', 'build-logs', 'timings', 'tool-paths'))
        self.assertEqual(assemble.COMPARISON_SCOPE['allowlist'], ())
        with self.assertRaises(TypeError): assemble.COMPARISON_SCOPE['allowlist'] = ('kernel-image',)

    def test_compare_builds_fails_on_any_in_scope_difference_only(self):
        compare = lambda differ: self.compare(differ)[0]
        self.assertEqual(compare(differ='population-manifest'), 1); self.assertEqual(compare(differ='base-image-bytes'), 0)
        code, out, err = self.compare()
        self.assertEqual((code, out), (0, []))
        self.assertIn('OUT_OF_SCOPE base-image-bytes EQUAL', err)
        for item in assemble.COMPARISON_SCOPE['in']:
            with self.subTest(item=item):
                self.assertEqual(self.compare(item)[:2], (1, [item]))
        code, out, err = self.compare('base-image-bytes')
        self.assertEqual((code, out), (0, []))
        self.assertIn('OUT_OF_SCOPE base-image-bytes DIFFERENT', err)
        for item in ('build-logs', 'timings', 'tool-paths'):
            self.assertIn('OUT_OF_SCOPE ' + item + ' NOT_COMPARED', err)

    def test_compare_builds_attempts_nothing_when_the_runner_images_differ(self):
        for name, text in [('image-os', 'ubuntu22\n'), ('image-version', '20261202.1.0\n'),
                           ('os-release', 'VERSION_ID="24.10"\n'), ('gcc-version', 'gcc 14\n'),
                           ('dpkg-query', 'gcc\t5\n')]:
            with self.subTest(field=name):
                code, out, err = self.compare(
                    'kernel-image', b_facts=lambda facts, n=name, t=text: (facts / 'runner' / n).write_text(t))
                self.assertEqual((code, out, err), (2, ['runner-image'], ''))

    def test_compare_builds_checks_each_run_against_its_own_record_first(self):
        root = Path(self.temp.name) / 'records'; root.mkdir()
        runs = RunFixture(root)
        run_a, run_b = runs.make('a'), runs.make('b')
        (run_b / 'kernel').write_bytes(b'replaced after the record')
        out = io.StringIO()
        self.assertEqual(assemble.compare_builds(run_a, run_b, out=out, err=io.StringIO()), 1)
        self.assertEqual(out.getvalue().split(), ['record-b'])
        out = io.StringIO()
        self.assertEqual(assemble.compare_builds(run_b, run_a, out=out, err=io.StringIO()), 1)
        self.assertIn('record-a', out.getvalue().split())
        (run_b / 'kernel').write_bytes(b'arm64 Image')
        # With every file matching its record again, swapped runs fail on their replica labels alone.
        out = io.StringIO()
        self.assertEqual(assemble.compare_builds(run_b, run_a, out=out, err=io.StringIO()), 1)
        self.assertEqual(out.getvalue().split(), ['record-a', 'record-b'])
        code, out, _ = self.compare(b_facts=lambda facts: (facts / 'commit').write_text('d' * 40 + '\n'))
        self.assertEqual((code, out), (1, ['commit']))
        code, out, _ = RunFixture(_fresh(self.temp.name, 'epoch')).compare(b_change={'epoch': EPOCH + 1})
        self.assertEqual((code, out), (1, ['commit']))
        (run_a / 'build-record.json').write_bytes(b'{}')
        out = io.StringIO()
        self.assertEqual(assemble.compare_builds(run_a, run_b, out=out, err=io.StringIO()), 1)
        self.assertEqual(out.getvalue().split(), ['record-a'])
        self.assertEqual(assemble.construction_cli(['compare-builds', str(run_a)], out=io.StringIO(),
                                                   err=io.StringIO()), 78)

    def test_build_record_reader_requires_the_run_names_and_the_dpkg_digest(self):
        """Review m6: read_build_record refuses a record whose outputs lack a required run name or whose
        dpkgQuerySHA256 is not its text's digest; compare-builds then prints the record's item, never a KeyError."""
        root = Path(self.temp.name) / 'reader'; root.mkdir()
        runs = RunFixture(root); run_a, run_b = runs.make('a'), runs.make('b')
        good = json.loads((run_b / 'build-record.json').read_bytes())
        for label, change in [('no base', lambda r: r['outputs'].pop('base')),
                              ('no read-back record', lambda r: r['outputs'].pop('readback/readback.json')),
                              ('dpkg digest', lambda r: r['runner'].update(dpkgQuerySHA256='a' * 64))]:
            with self.subTest(case=label):
                record = json.loads(json.dumps(good)); change(record)
                data = assemble._sidecar(record)
                denied(self, 'BUILD_RECORD_INVALID', assemble.read_build_record, data)
                (run_b / 'build-record.json').write_bytes(data)
                self.assertEqual(cli_result(['compare-builds', str(run_a), str(run_b)]), (1, ['record-b']))
        assemble.read_build_record(assemble._sidecar(good))

    def test_compare_builds_prints_an_item_for_every_failure(self):
        """Review m7: an in-scope artifact that cannot be read (here a compressed python.tar, which the comparison
        refuses) is printed as its item, exit 1, never a traceback."""
        import gzip
        root = Path(self.temp.name) / 'unreadable'; root.mkdir()
        runs = RunFixture(root)
        run_a, run_b = runs.make('a'), runs.make('b', {'runtime/python.tar': gzip.compress(python_tar(), mtime=0)})
        self.assertEqual(cli_result(['compare-builds', str(run_a), str(run_b)]), (1, ['python-members']))
        (run_a / 'build-record.json').write_bytes(b'not json')
        self.assertEqual(cli_result(['compare-builds', str(run_a), str(run_b)]), (1, ['record-a']))

    def test_compare_builds_readback_checks_the_base_digest_per_run(self):
        """readback.json's baseSHA256 is the base image's digest, which is out of scope: it must match its own run's
        base, and is not compared across the runs."""
        root = Path(self.temp.name) / 'readback'; root.mkdir()
        runs = RunFixture(root)
        run_a, run_b = runs.make('a'), runs.make('b')
        record = json.loads((run_b / 'readback/readback.json').read_bytes())
        record['baseSHA256'] = 'f' * 64
        (run_b / 'readback/readback.json').write_bytes(json.dumps(record, sort_keys=True, separators=(',', ':')).encode())
        facts = root / 'facts-b'
        (run_b / 'build-record.json').unlink()
        (run_b / 'build-record.json').write_bytes(assemble.build_record(run_b, facts))
        out = io.StringIO()
        self.assertEqual(assemble.compare_builds(run_a, run_b, out=out, err=io.StringIO()), 1)
        self.assertEqual(out.getvalue().split(), ['readback'])


# --- Task 18b: build.sh, inputs.json and the workflow, as text (ruling S2-R76; task-18b-scope.md) -------------------
# Nothing here runs build.sh or the workflow: both are read as text. The Python they call (check-inputs, record-inputs,
# admit-rootfs) is run on fixtures.
CONSTRUCT = ROOT / 'appliance/construct'
BUILD_SH = (CONSTRUCT / 'build.sh').read_text()
WORKFLOW_TEXT = (REPO / '.github/workflows/stage2-appliance.yml').read_text()
INPUTS_JSON = (CONSTRUCT / 'inputs.json').read_bytes()
PACKAGE = json.loads((ROOT / 'package.json').read_bytes())
LOCAL_KERNEL = Path.home() / 'day-trader-references/m4-linux-aarch64-offline-repair-20261002T181543Z/linux-6.8.tar.xz'
KERNEL_SHA = 'c969dea4e8bb6be991bbf7c010ba0e0a5643a3a8d8fb0a2aaa053406f1e965f3'
BRANCH = 'claude/stage2-appliance-build'
RUNNER_LABEL = 'ubuntu-24.04-arm'


def workflow():
    return json.loads(WORKFLOW_TEXT)


def steps():
    return workflow().get('jobs', {}).get('build', {}).get('steps', [])


def uses():
    return [step['uses'] for step in steps() if 'uses' in step]


def step_with(prefix):
    return next((step for step in steps() if step.get('uses', '').startswith(prefix)), {})


def main_commands(src=BUILD_SH):
    """The command lines of build.sh's main section, after its marker, without comments or blank lines."""
    if '# --- main:' not in src: return []
    section = src[src.index('# --- main:'):]
    return [line.strip() for line in section.splitlines()[1:] if line.strip() and not line.strip().startswith('#')]


def commands_after(src, name):
    commands = main_commands(src)
    return commands[commands.index(name) + 1:] if name in commands else []


def function(name, src=BUILD_SH):
    """The body of a top-level shell function NAME() { ... } (to the first line that is exactly "}")."""
    if '\n' + name + '() {\n' not in src: return ''
    start = src.index('\n' + name + '() {\n') + 1
    return src[start:src.index('\n}\n', start) + 2]


def marker_commands(src=BUILD_SH):
    if '# BEGIN PRIVILEGE MARKERS\n' not in src or '# END PRIVILEGE MARKERS\n' not in src: return []
    block = src[src.index('# BEGIN PRIVILEGE MARKERS\n'):src.index('# END PRIVILEGE MARKERS\n')]
    return [line.strip() for line in block.splitlines()[1:] if line.strip()]


def code(text):
    """TEXT without its comment lines."""
    return '\n'.join(line for line in text.splitlines() if not line.strip().startswith('#'))


def pin(id):
    return next((item for item in json.loads(INPUTS_JSON)['inputs'] if item['id'] == id), {}).get('sha256')


def build_run_step():
    return next((step['run'] for step in steps() if 'build.sh' in step.get('run', '')), '')


def payload(src=BUILD_SH):
    """{installed path: repository source} of every file populate installs from the repository, read from its own
    lines: the guest/ loop (every entry of the directory, as build.sh's loop sees it), each `install -m MODE -o 0 -g 0
    SOURCE... DEST` whose sources lie in the repository (globs expanded), and the files populate writes itself (source
    None). Build products ($WORK) and the root filesystem's own files ($POP) are not repository payload."""
    body, result, loop = function('populate', src), {}, []
    roots = {'$TP': ROOT, '$APPLIANCE': ROOT / 'appliance'}
    for line in code(body).splitlines():
        header = re.fullmatch(r'\s*for f in "\$TP"/([a-z/]+)/\*; do', line)
        if header: loop = sorted((ROOT / header.group(1)).iterdir()); continue
        if line.strip() == 'done': loop = []; continue
        written = re.search(r'> "\$acc/([^"]+)"$', line)
        if written and line.strip().startswith('printf '): result['/opt/acceptance/' + written.group(1)] = None; continue
        install = re.fullmatch(r'\s*install -m [0-7]{4} -o 0 -g 0 (.+)', line)
        if not install: continue
        words = shlex.split(install.group(1))
        sources, destination = words[:-1], words[-1]
        if not destination.startswith('$acc'): continue
        destination = '/opt/acceptance' + destination[len('$acc'):]
        for word in sources:
            if word == '$f': paths = loop
            elif word.split('/')[0] in roots:
                head, _, rest = word.partition('/')
                paths = sorted(roots[head].glob(rest)) if '*' in rest else [roots[head] / rest]
            else: continue
            for path in paths:
                result[destination + path.name if destination.endswith('/') else destination] = path
    return result


INSTALL_RUN = ("set -eu\nsudo apt-get update\nsudo apt-get install -y --no-install-recommends $(grep -v '^#' "
               "tooling/production-acceptance/appliance/construct/apt-packages.txt)\n")
# Ruling S2-R85: TMPDIR is no longer set here or passed through sudo (glibc strips it; build.sh derives its own).
BUILD_RUN = ('set -eu\nSOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)\nCOMMIT=$(git rev-parse HEAD)\n'
             '[ "$COMMIT" = "$GITHUB_SHA" ]\nREPLICA=${{ matrix.replica }}\n'
             'export SOURCE_DATE_EPOCH COMMIT REPLICA\nsudo --preserve-env=SOURCE_DATE_EPOCH,REPLICA,COMMIT,ImageOS,'
             'ImageVersion tooling/production-acceptance/appliance/construct/build.sh "$CONSTRUCT_ROOT/run-$REPLICA" '
             '"$CONSTRUCT_ROOT/work"\n')
# The variables the build step passes through sudo, and nothing else (ruling S2-R85).
PRESERVED = ['SOURCE_DATE_EPOCH', 'REPLICA', 'COMMIT', 'ImageOS', 'ImageVersion']
# glibc 2.39's UNSECURE_ENVVARS, which the dynamic loader removes from a set-user-ID program's environment (so sudo
# never sees them): {name: line} of member glibc-2.39/sysdeps/generic/unsecvars.h (the macro spans lines 4-38), read
# with `tar -xJOf` from the pinned glibc-2.39.tar.xz of the offline-repair M4 reference bundle (SHA-256 f77bd47c…2d926,
# as its manifest.json records); glibc-2.39/elf/rtld.c:2578 walks the list and unsets each name.
GLIBC_UNSECURE_ENVVARS = {
    'GCONV_PATH': 5, 'GETCONF_DIR': 6, 'GLIBC_TUNABLES': 7, 'HOSTALIASES': 8, 'LD_AUDIT': 9, 'LD_BIND_NOT': 10,
    'LD_BIND_NOW': 11, 'LD_DEBUG': 12, 'LD_DEBUG_OUTPUT': 13, 'LD_DYNAMIC_WEAK': 14, 'LD_HWCAP_MASK': 15,
    'LD_LIBRARY_PATH': 16, 'LD_ORIGIN_PATH': 17, 'LD_PRELOAD': 18, 'LD_PROFILE': 19, 'LD_SHOW_AUXV': 20,
    'LD_VERBOSE': 21, 'LD_WARN': 22, 'LOCALDOMAIN': 23, 'LOCPATH': 24, 'MALLOC_ARENA_MAX': 25, 'MALLOC_ARENA_TEST': 26,
    'MALLOC_MMAP_MAX_': 27, 'MALLOC_MMAP_THRESHOLD_': 28, 'MALLOC_PERTURB_': 29, 'MALLOC_TOP_PAD_': 30,
    'MALLOC_TRACE': 31, 'MALLOC_TRIM_THRESHOLD_': 32, 'NIS_PATH': 33, 'NLSPATH': 34, 'RESOLV_HOST_CONF': 35,
    'RES_OPTIONS': 36, 'TMPDIR': 37, 'TZDIR': 38}
# Ruling S2-R87: the committed prune list, exactly the 64 entries the owner approved on 2026-12-02 ("Approve all") from
# Task 19 run 2's diagnosis of Ubuntu Base 24.04.3 arm64 (task-18a report FR2.5), in that list's order.
_LC_TIME_LOCALES = ('af be bg ca cs da de el eo es et eu fi fr ga gl hr hu ia id it ja ka kk ko lg lt ms nb nl pl pt '
                    'pt_BR ro ru sk sl sr sv ta tr uk vi zh_CN zh_TW').split()
PRUNE_ENTRIES = [
    'root/.bashrc', 'root/.profile', 'usr/lib/aarch64-linux-gnu/libgnutls.so.30.37.1',
    'var/log/btmp', 'var/log/lastlog', 'var/log/wtmp',
    'etc/alternatives/pager',
    'etc/systemd/system/multi-user.target.wants/e2scrub_reap.service',
    'etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer',
    'etc/systemd/system/timers.target.wants/apt-daily.timer',
    'etc/systemd/system/timers.target.wants/dpkg-db-backup.timer',
    'etc/systemd/system/timers.target.wants/e2scrub_all.timer',
    'etc/systemd/system/timers.target.wants/fstrim.timer',
    'etc/systemd/system/timers.target.wants/motd-news.timer',
    'usr/bin/pager',
    'usr/share/doc/apt/NEWS.Debian.gz', 'usr/share/doc/base-files/FAQ', 'usr/share/doc/procps/NEWS.Debian.gz',
    *('usr/share/locale/%s/LC_TIME/coreutils.mo' % locale for locale in _LC_TIME_LOCALES),
    'usr/lib/aarch64-linux-gnu/libgnutls.so.30']
# Ruling S2-R87, option (b): the five base directories whose sticky or setgid bit the base pass clears (0777 or 0775
# after it) become 0755 in step 7, path-exact, after the base is extracted and before the mtimes are set.
MODE_DIRECTORIES = ['tmp', 'var/tmp', 'run/lock', 'var/local', 'var/mail']
MODE_BLOCK = ('  for f in tmp var/tmp run/lock var/local var/mail; do\n'
              '    [ -d "$POP/$f" ] && [ ! -L "$POP/$f" ] || refuse "BASE_DIRECTORY $f"\n'
              '  done\n'
              + ''.join('  chmod 0755 "$POP/%s"\n' % name for name in MODE_DIRECTORIES))
# Ruling S2-R88 (owner: "Approve option (a) and run 4"): the CPython optional modules pinned off with configure's own
# py_cv_module_<name>=n/a, so none links a library only the runner's preinstalled -dev packages provide (Task 19 run 3:
# _sqlite3 was built against the runner's libsqlite3, which Ubuntu Base lacks; check-ldd refused it).
PY_DISABLED_MODULES = ['_sqlite3', '_bz2', '_lzma', '_uuid', 'readline', '_dbm', '_gdbm', '_tkinter', 'nis']
PY_CONFIGURE_BLOCK = ("  local pins='' name state\n"
                      '  for name in $PY_DISABLED_MODULES; do pins="$pins py_cv_module_$name=n/a"; done\n'
                      '  (cd "$WORK/python-src/Python-3.12.2" && ./configure --prefix="$PY_PREFIX" $PY_CONFIGURE_FLAGS $pins) \\\n'
                      '    > "$OUT/logs/python-configure.log" 2>&1\n'
                      '  printf \'%s\\n\' "--prefix=$PY_PREFIX $PY_CONFIGURE_FLAGS$pins" > "$FACTS/python-configure"\n')
PY_GUARD_BLOCK = ("  sed -n 's/^checking for stdlib extension module \\([^ ]*\\)\\.\\.\\. \\(.*\\)$/\\1 \\2/p' \\\n"
                  '    "$OUT/logs/python-configure.log" > "$OUT/logs/python-modules.txt"\n'
                  '  cp "$OUT/logs/python-modules.txt" "$FACTS/toolchain/python-modules"\n'
                  '  for name in $PY_DISABLED_MODULES; do\n'
                  '    state=$(awk -v m="$name" \'$1 == m { $1 = ""; sub(/^ /, ""); print }\' "$OUT/logs/python-modules.txt")\n'
                  '    [ "$state" = n/a ] || refuse "PYTHON_MODULE_PIN $name ${state:-absent}"\n'
                  '  done\n')
# The line format the guard parses, OBSERVED, not transcribed: no CPython source is on the Mac, and its tarball arrives
# only in CI. These are lines 686 and 702-711 of Task 19 run 3's logs/python-configure.log (Python-3.12.2 on the
# ubuntu-24.04-arm runner), copied exactly.
OBSERVED_RUN3_MODULE_LINES = (
    'checking for stdlib extension module _scproxy... n/a\n'
    'checking for stdlib extension module _dbm... missing\n'
    'checking for stdlib extension module _gdbm... missing\n'
    'checking for stdlib extension module nis... missing\n'
    'checking for stdlib extension module readline... missing\n'
    'checking for stdlib extension module _sqlite3... yes\n'
    'checking for stdlib extension module _tkinter... missing\n'
    'checking for stdlib extension module _uuid... missing\n'
    'checking for stdlib extension module zlib... yes\n'
    'checking for stdlib extension module _bz2... missing\n'
    'checking for stdlib extension module _lzma... missing\n')
# Rulings S2-R89 and S2-R91 (Task 19 run 4: mke2fs could not allocate a block in the fixed 1 GiB image). CPython's install
# is trimmed after make install: the static library is never built (--without-static-libpython; run 4's configure log
# line 59 "checking for --with-static-libpython... yes" shows the option in 3.12.2) and none may be installed; the
# test suite is never installed (--disable-test-modules; line 676 "checking for --disable-test-modules... no") and must
# be absent; five unused packages and the optimized .pyc files are removed; then the debug information is stripped.
PY_CONFIGURE_FLAGS = '--without-ensurepip --disable-test-modules --without-static-libpython'
PY_TRIM_PACKAGES = ['idlelib', 'tkinter', 'lib2to3', 'turtledemo', 'ensurepip']
PY_STATIC_GUARD = ('  found=$(find "$PY_ROOT$PY_PREFIX" -name \'libpython*.a\' -print)\n'
                   '  [ -z "$found" ] || refuse "PYTHON_STATIC_LIBRARY $found"\n')
PY_TRIM_BLOCK = ('  [ ! -e "$lib/test" ] || refuse \'PYTHON_TRIM test is present\'\n'
                 '  for item in $PY_TRIM_PACKAGES; do\n'
                 '    [ -d "$lib/$item" ] && [ ! -L "$lib/$item" ] || refuse "PYTHON_TRIM $item"\n'
                 '    rm -r "$lib/$item"\n'
                 '  done\n'
                 '  for item in opt-1 opt-2; do\n'
                 '    [ -n "$(find "$PY_ROOT$PY_PREFIX" -name "*.$item.pyc" -print -quit)" ] || refuse "PYTHON_TRIM *.$item.pyc"\n'
                 '    find "$PY_ROOT$PY_PREFIX" -name "*.$item.pyc" -type f -delete\n'
                 '  done\n')
PY_STRIP = '  strip --strip-debug "$PY_ROOT$PY_PREFIX/bin/python3.12" "$lib"/lib-dynload/*.so\n'
# Rulings S2-R89 and S2-R91: the population's size per part, before mke2fs (construct_image, before assemble construct).
SIZE_PARTS = ['base', 'node', 'chromium', 'python', 'playwright', 'guest', 'total']
SIZE_REPORT = ('  local acc=$POP/opt/acceptance\n'
               '  {\n'
               "    printf 'part\\tapparentBytes\\tallocatedBytes\\n'\n"
               '    part_size base --exclude="$acc" "$POP"\n'
               '    part_size node "$acc/runtime/node"\n'
               '    part_size chromium "$acc/runtime/chromium"\n'
               '    part_size python "$acc/runtime/python"\n'
               '    part_size playwright "$acc/node_modules"\n'
               '    part_size guest --exclude="$acc/runtime" --exclude="$acc/node_modules" "$acc"\n'
               '    part_size total "$POP"\n'
               '  } > "$OUT/logs/population-sizes.txt"\n')
PART_SIZE = ('part_size() {\n'
             '  # One line of logs/population-sizes.txt: NAME, then du -s over the rest (one path, with any --exclude), in\n'
             '  # apparent bytes and in allocated bytes.\n'
             '  local name=$1; shift\n'
             '  printf \'%s\\t%s\\t%s\\n\' "$name" "$(du -s -B1 --apparent-size "$@" | cut -f1)" "$(du -s -B1 "$@" | cut -f1)"\n'
             '}\n')
# Ruling S2-R94 (owner: "Approve (a), run 7"): npm leaves the installed Node tree before its tar and the population. Its
# TLS documentation carries a key-like marker the unchanged SECRET_MATERIAL scan refuses (run 6's finalize). Corepack
# stays. finalize's Node upstream correspondence accepts exactly this exclusion (assemble.RUNTIME_EXCLUSIONS['node']).
NODE_EXCLUDED = ['lib/node_modules/npm', 'bin/npm', 'bin/npx']
NODE_EXCLUDE_BLOCK = ('  for f in $NODE_EXCLUDED; do\n'
                      '    [ -e "$acc/runtime/node/$f" ] || [ -L "$acc/runtime/node/$f" ] || refuse "NODE_EXCLUDED $f"\n'
                      '  done\n'
                      '  (cd "$acc/runtime/node" && find $NODE_EXCLUDED \\( -type f -o -type l \\) -print | LC_ALL=C sort) \\\n'
                      '    > "$OUT/logs/node-excluded.txt"\n'
                      '  printf \'count %s\\nsha256 %s\\n\' "$(wc -l < "$OUT/logs/node-excluded.txt" | tr -d \' \')" \\\n'
                      '    "$(sha256sum "$OUT/logs/node-excluded.txt" | cut -d\' \' -f1)" > "$FACTS/toolchain/node-excluded"\n'
                      '  (cd "$acc/runtime/node" && rm -r $NODE_EXCLUDED)\n')
# Ruling S2-R81 I3: the only ${{ }} expressions the workflow may hold.
ALLOWED_EXPRESSIONS = {'matrix.replica', 'github.sha', 'github.workspace', 'env.CONSTRUCT_ROOT', 'success()', 'failure()'}
STEP_NAMES = ['build_kernel', 'make_initramfs', 'build_python', 'build_samples', 'normalize_base', 'populate',
              'construct_image', 'read_back', 'write_record']
DISPATCHER = ['if [ "${1:-}" = step ]; then', 'STEP=$2; shift 2', 'case "$STEP" in', '|'.join(STEP_NAMES) + ') ;;',
              '*) refuse "STEP $STEP";;', 'esac', 'setup "$@"; "$STEP"; exit 0', 'fi']


class RecipeTextTests(unittest.TestCase):
    def assertBefore(self, text, first, second):
        """FIRST and SECOND both occur in TEXT, FIRST's first occurrence before SECOND's."""
        self.assertIn(first, text); self.assertIn(second, text)
        self.assertLess(text.index(first), text.index(second))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='recipe-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    # --- the brief's 18b tests ------------------------------------------------------------------------------------
    def test_build_checks_generated_config_before_upload(self):
        src = BUILD_SH + WORKFLOW_TEXT
        self.assertIn('check_config', src); self.assertIn('upload', src)
        self.assertLess(src.index('check_config'), src.index('upload'))
        # Within build.sh: the check runs after olddefconfig and before (and after) the kernel build; in the workflow,
        # the step that runs build.sh comes before the step that keeps the run directory.
        body = function('build_kernel')
        self.assertBefore(body, 'olddefconfig', 'check_config')
        self.assertBefore(body, 'check_config', ' Image ')
        self.assertIn('assemble check-config "$KSRC/.config" "$FRAGMENT" > "$FACTS/checks/config.json"',
                      function('check_config'))
        names = [step.get('uses', step.get('run', '')) for step in steps()]
        self.assertLess(next((i for i, s in enumerate(names) if 'build.sh' in s), 99),
                        next((i for i, s in enumerate(names) if s.startswith('actions/upload-artifact@')), -1))

    def test_inputs_json_pins_match_package_json(self):
        RT = PACKAGE['acceptanceRuntime']
        self.assertEqual((pin('node'), pin('chromium'), pin('kernel')),
                         (RT['node']['archiveSha256'], RT['chromium']['archiveSha256'], KERNEL_SHA))
        self.assertEqual((pin('playwright'), pin('playwright-core')),
                         (RT['playwright']['packageSha256'], RT['playwright']['coreSha256']))

    def test_workflow_push_branch_only_pinned_label_and_sha_actions(self):
        wf = workflow()
        self.assertEqual(wf['on'], {'push': {'branches': [BRANCH]}})
        self.assertTrue(all(re.fullmatch(r'[^@]+@[0-9a-f]{40}', u) for u in uses()))
        # The two actions (upload-artifact twice since S2-R81 m2: the run directory on success, the refusal on failure).
        self.assertEqual(sorted(set(u.split('@')[0] for u in uses())), ['actions/checkout', 'actions/upload-artifact'])
        self.assertEqual(wf['permissions'], {'contents': 'read'})
        self.assertEqual(wf['jobs']['build']['runs-on'], RUNNER_LABEL)
        self.assertNotIn('secrets.', WORKFLOW_TEXT)
        self.assertEqual(list(wf['jobs']), ['build'])

    def test_build_steps_after_fetch_run_under_unshare_net(self):
        self.assertIn('fetch_inputs', main_commands())
        self.assertTrue(all(cmd.startswith('unshare --net') for cmd in commands_after(BUILD_SH, 'fetch_inputs')))
        self.assertEqual([cmd.split()[5] for cmd in commands_after(BUILD_SH, 'fetch_inputs')],
                         ['build_kernel', 'make_initramfs', 'build_python', 'build_samples', 'normalize_base',
                          'populate', 'construct_image', 'read_back', 'write_record'])
        # The step dispatcher (ruling S2-R81 m6), then the main sequence.
        self.assertEqual(main_commands()[:len(DISPATCHER)], DISPATCHER)
        self.assertEqual(main_commands()[len(DISPATCHER):len(DISPATCHER) + 3], ['setup "$@"', 'start', 'fetch_inputs'])
        # Only step 1 reaches the network: curl appears in fetch() alone, called only by step 1's functions.
        self.assertEqual([line for line in BUILD_SH.splitlines() if 'curl ' in line], [line for line in function('fetch').splitlines() if 'curl ' in line])
        # Any call of fetch (a command line starting with it), in any function but fetch itself.
        callers = {name for name in re.findall(r'^([a-z_]+)\(\) \{$', BUILD_SH, re.M)
                   if name != 'fetch' and re.search(r'^\s*fetch\s', code(function(name)), re.M)}
        self.assertEqual(callers, {'fetch_inputs', 'verify_signature'})

    def test_population_runs_as_root_and_sets_exactly_two_markers(self):
        self.assertEqual(marker_commands(BUILD_SH), ['chown 0:0 $POP/opt/acceptance/tests/fixtures/setuid-attempt', 'chmod 4755 $POP/opt/acceptance/tests/fixtures/setuid-attempt', 'setcap cap_net_raw+ep $POP/opt/acceptance/tests/fixtures/capability-attempt'])
        self.assertIn('[ "$(id -u)" = 0 ] || refuse', function('setup'))
        self.assertIn('sudo --preserve-env=SOURCE_DATE_EPOCH,REPLICA,COMMIT,ImageOS,ImageVersion '
                      'tooling/production-acceptance/appliance/construct/build.sh', build_run_step())
        # No other setuid, setgid or capability is set anywhere.
        outside = BUILD_SH.replace('\n'.join(['  # BEGIN PRIVILEGE MARKERS', *['  ' + c for c in marker_commands()], '  # END PRIVILEGE MARKERS']), '')
        self.assertNotRegex(outside, r'setcap|chmod [ugoa]*\+[st]|(chmod|-m) [1-7][0-7]{3}\b')
        # The markers come after the population's chown -R and before the mtimes are set.
        body = function('populate')
        self.assertBefore(body, 'chown -R 0:0 "$acc"', '# BEGIN PRIVILEGE MARKERS')
        self.assertBefore(body, '# END PRIVILEGE MARKERS', 'touch -h -d @$SOURCE_DATE_EPOCH')

    def test_two_parallel_jobs_on_one_commit(self):
        wf = workflow()
        self.assertEqual(wf['jobs']['build']['strategy']['matrix']['replica'], ['a', 'b']); self.assertNotIn('git commit', BUILD_SH + WORKFLOW_TEXT)
        self.assertEqual(wf['jobs']['build']['strategy']['matrix'], {'replica': ['a', 'b']})
        self.assertIs(wf['jobs']['build']['strategy']['fail-fast'], False)
        # Scan X36: both jobs check out the pushed commit, and the build step refuses any other.
        checkout = step_with('actions/checkout@')
        self.assertEqual(checkout.get('with'), {'ref': '${{ github.sha }}', 'fetch-depth': 1, 'persist-credentials': False})
        self.assertIn('[ "$COMMIT" = "$GITHUB_SHA" ]', build_run_step())
        self.assertNotIn('needs', wf['jobs']['build'])

    def test_epoch_constants_derived_from_commit_time(self):
        # X34 (ruling S2-R1, upheld by S2-R77): computed in the workflow as the runner user, passed into sudo.
        run = build_run_step()
        self.assertIn('SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)', run)
        self.assertBefore(run, 'SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)', 'sudo ')
        self.assertNotIn('git log', BUILD_SH)
        self.assertIn('BUILD_EPOCH_MS=$((SOURCE_DATE_EPOCH*1000))', BUILD_SH)
        self.assertIn("case \"${SOURCE_DATE_EPOCH:-}\" in ''|0*|*[!0-9]*|??????????????*) refuse 'SOURCE_DATE_EPOCH';; esac",
                      function('setup'))
        self.assertIn('export KBUILD_BUILD_TIMESTAMP="@$SOURCE_DATE_EPOCH" KBUILD_BUILD_USER=acceptance '
                      'KBUILD_BUILD_HOST=acceptance', function('build_kernel'))
        self.assertIn('printf \'{"buildEpochMs":%s,"version":1}\' "$BUILD_EPOCH_MS" > "$acc/guest/build-epoch.json"',
                      function('populate'))

    def test_pyc_checked_hash_and_mtimes_normalized(self):
        self.assertIn('check_pyc_flags 3', BUILD_SH); self.assertIn('touch -h -d @$SOURCE_DATE_EPOCH', BUILD_SH)
        self.assertIn('SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH make -C "$WORK/python-src/Python-3.12.2" install',
                      function('build_python'))
        self.assertIn('assemble check-pyc "$PY_ROOT$PY_PREFIX" > "$FACTS/checks/pyc.json"', function('check_pyc_flags'))
        self.assertIn('find "$POP" -exec touch -h -d @$SOURCE_DATE_EPOCH {} +', function('populate'))

    # --- carried items ------------------------------------------------------------------------------------------
    def test_inputs_json_signed_inputs_are_exact_and_unsized(self):
        """Carries C3-C5, S2-R77 Q5 and Q8: the three PUBLISHER_SIGNED inputs (an exact Ubuntu Base point release,
        CPython 3.12.2, the e2fsprogs release the build checks against the installed one) carry a signature URL, a key
        URL and a 40-hex fingerprint, and null sha256 and size; a pinned input may lack only its size, and the kernel
        tarball's size is the local reference bundle's."""
        value = json.loads(INPUTS_JSON)
        rows = {item['id']: item for item in value['inputs']}
        self.assertEqual(sorted(rows), sorted(assemble.INPUT_IDS))
        for id in ('ubuntu-base', 'cpython', 'e2fsprogs'):
            with self.subTest(input=id):
                row = rows[id]
                self.assertEqual((row['verification'], row['sha256'], row['sizeBytes']), ('PUBLISHER_SIGNED', None, None))
                self.assertRegex(row['signingKeyFingerprint'], '^[0-9A-F]{40}$')
                for key in ('url', 'signatureUrl', 'signingKeyUrl'):
                    self.assertRegex(row[key], '^https://')
        self.assertRegex(rows['ubuntu-base']['file'], r'^ubuntu-base-24\.04\.[0-9]+-base-arm64\.tar\.gz$')
        self.assertEqual(rows['ubuntu-base']['signatureKind'], 'CHECKSUM_FILE')
        # Ruling S2-R81 m4: the exact point release's own directory, not the releases/24.04/ alias.
        release = rows['ubuntu-base']['file'][len('ubuntu-base-'):-len('-base-arm64.tar.gz')]
        directory = 'https://cdimage.ubuntu.com/ubuntu-base/releases/%s/release/' % release
        self.assertEqual((rows['ubuntu-base']['url'], rows['ubuntu-base']['checksumUrl'], rows['ubuntu-base']['signatureUrl']),
                         (directory + rows['ubuntu-base']['file'], directory + 'SHA256SUMS', directory + 'SHA256SUMS.gpg'))
        self.assertEqual((rows['cpython']['file'], rows['cpython']['signatureKind']), ('Python-3.12.2.tar.xz', 'DETACHED'))
        version = (re.search(r'^  E2FSPROGS_VERSION=([0-9.]+)$', BUILD_SH, re.M) or re.match('()', '')).group(1)
        self.assertEqual(rows['e2fsprogs']['file'], 'e2fsprogs-%s.tar.xz' % version)
        self.assertEqual(rows['e2fsprogs']['signatureKind'], 'DETACHED_UNCOMPRESSED')
        for id in ('kernel', 'node', 'chromium', 'playwright', 'playwright-core'):
            self.assertEqual(rows[id]['verification'], 'SHA256_PINNED')
        if LOCAL_KERNEL.exists():
            self.assertEqual(rows['kernel']['sizeBytes'], LOCAL_KERNEL.stat().st_size)
        # build.sh refers to each input it unpacks by its committed file name; the e2fsprogs source is fetched,
        # verified and kept, for Task 19's transcription of the debugfs formats (ruling S2-R77 Q8), and read only for
        # its own version file (ruling S2-R81 m3).
        for id, row in rows.items():
            if id != 'e2fsprogs': self.assertIn('input %s %s' % (id, row['file']), BUILD_SH)
        self.assertIn('input e2fsprogs "e2fsprogs-$E2FSPROGS_VERSION.tar.xz"', function('check_source_versions'))
        self.assertNotIn('input e2fsprogs', BUILD_SH.replace(function('check_source_versions'), ''))

    def test_check_inputs_refuses_unpinned_inputs_before_any_download(self):
        """Carry C6: an input whose sha256 is null is refused unless it is PUBLISHER_SIGNED with a fingerprint
        (check-inputs, run first in step 1)."""
        plan = assemble.input_plan(INPUTS_JSON)
        lines = [line.split('\t') for line in plan.splitlines()]
        self.assertEqual([line[0] for line in lines], [item['id'] for item in json.loads(INPUTS_JSON)['inputs']])
        self.assertTrue(all(len(line) == 11 for line in lines))
        good = json.loads(INPUTS_JSON)
        def variant(id, **changes):
            value = json.loads(json.dumps(good))
            next(item for item in value['inputs'] if item['id'] == id).update(changes)
            return json.dumps(value).encode()
        for label, data, code in [
                ('pinned without sha256', variant('node', sha256=None), 'UNPINNED_INPUT'),
                ('signed without fingerprint', variant('cpython', signingKeyFingerprint=None), 'UNPINNED_INPUT'),
                ('signed with an empty fingerprint', variant('cpython', signingKeyFingerprint=''), 'UNPINNED_INPUT'),
                ('unknown verification', variant('node', verification='TRUST_ON_FIRST_USE'), 'INPUTS_INVALID'),
                ('signed with a sha256', variant('cpython', sha256='a' * 64), 'INPUTS_INVALID'),
                ('pinned with a signature', variant('node', signatureUrl='https://example.invalid/x.asc'), 'INPUTS_INVALID'),
                ('http', variant('kernel', url='http://cdn.kernel.org/x'), 'INPUTS_INVALID'),
                ('short fingerprint', variant('cpython', signingKeyFingerprint='A821E680E5FA6305'), 'INPUTS_INVALID'),
                ('size of a signed input', variant('cpython', sizeBytes=1), 'INPUTS_INVALID'),
                ('missing input', json.dumps({'version': 1, 'inputs': good['inputs'][1:]}).encode(), 'INPUTS_INVALID')]:
            with self.subTest(case=label):
                denied(self, code, assemble.input_plan, data)
        self.assertIn('fetch_inputs', main_commands())
        self.assertEqual(main_commands().index('fetch_inputs'), len(DISPATCHER) + 2)
        body = function('fetch_inputs')
        self.assertBefore(body, 'assemble check-inputs "$HERE/inputs.json" > "$WORK/inputs.tsv"', 'fetch "$url"')
        self.assertIn('SHA256_PINNED) [ "$sha" != - ] || refuse "UNPINNED_INPUT $id";;', body)

    def test_signatures_verify_against_exactly_the_pinned_fingerprint(self):
        """Carry C6: a signed input's signature must verify against exactly the pinned key: only the key with the
        pinned fingerprint is exported into the keyring gpgv uses, an empty export refuses, and every signature kind
        calls gpgv with that keyring alone."""
        body = function('verify_signature')
        self.assertIn('[ -n "$7" ] && [ "$7" != - ] || refuse "UNPINNED_INPUT $1"', body)
        self.assertIn('gpg --batch --quiet --homedir "$home" --export "$7" > "$home/pinned.gpg"', body)
        self.assertIn('[ -s "$home/pinned.gpg" ] || refuse "SIGNING_KEY_NOT_PINNED $1"', body)
        self.assertBefore(code(body), '--export "$7"', 'gpgv')
        gpgv = [line.strip() for line in code(body).splitlines() if 'gpgv' in line]
        self.assertEqual(len(gpgv), 3)
        self.assertTrue(all('gpgv --keyring "$home/pinned.gpg" ' in line and '|| refuse "SIGNATURE $1"' in line for line in gpgv))
        self.assertNotIn('--keyring', code(body).replace('--keyring "$home/pinned.gpg"', ''))
        self.assertIn('sha256sum --check --strict --status -) || refuse "CHECKSUM $1"', body)
        self.assertIn('*) refuse "SIGNATURE_KIND $1";;', body)

    def test_record_inputs_rechecks_the_pins_and_writes_the_verified_list(self):
        """Step 1's last call: every pinned SHA-256 and size is checked again on the fetched bytes, and the list is the
        build record's inputs-verified.json."""
        value = json.loads(INPUTS_JSON)
        directory = self.root / 'inputs'
        for item in value['inputs']:
            (directory / item['id']).mkdir(parents=True)
            (directory / item['id'] / item['file']).write_bytes(b'fixture ' + item['id'].encode())
            if item['verification'] == 'SHA256_PINNED':
                item['sha256'] = hashlib.sha256(b'fixture ' + item['id'].encode()).hexdigest()
                item['sizeBytes'] = None if item['id'] != 'kernel' else len(b'fixture kernel')
        plan = json.dumps(value).encode()
        record = json.loads(assemble.record_inputs(plan, directory))
        self.assertEqual(assemble._verified_inputs(record), record['inputs'])
        rows = {row['id']: row for row in record['inputs']}
        self.assertEqual(rows['cpython']['sha256'], hashlib.sha256(b'fixture cpython').hexdigest())
        self.assertEqual(rows['cpython']['signingKeyFingerprint'], next(i for i in value['inputs'] if i['id'] == 'cpython')['signingKeyFingerprint'])
        self.assertEqual((rows['node']['signingKeyFingerprint'], rows['node']['sizeBytes']), (None, len(b'fixture node')))
        (directory / 'node' / 'node-v24.21.0-linux-arm64.tar.xz').write_bytes(b'tampered')
        denied(self, 'INPUT_MISMATCH', assemble.record_inputs, plan, directory)
        (directory / 'node' / 'node-v24.21.0-linux-arm64.tar.xz').write_bytes(b'fixture node')
        (directory / 'kernel' / 'linux-6.8.tar.xz').write_bytes(b'fixture kernel!')
        denied(self, 'INPUT_MISMATCH', assemble.record_inputs, plan, directory)
        self.assertIn('assemble record-inputs "$HERE/inputs.json" "$OUT/inputs" "$FACTS/inputs-verified.json"',
                      function('fetch_inputs'))

    def test_build_checks_every_view_source_before_construct(self):
        """Task 22 (S2-R95): construct_image runs `assemble check-view-sources` over the population, with the list read
        from the guest/confinement.py the image installs, before `assemble construct`; under set -e a refusal stops the
        build there."""
        body = code(function('construct_image'))
        check = 'assemble check-view-sources "$POP" "$POP/opt/acceptance/guest/confinement.py"'
        self.assertIn(check, body)
        self.assertLess(body.index(check), body.index('assemble construct'))
        self.assertEqual(payload().get('/opt/acceptance/guest/confinement.py'), ROOT / 'guest/confinement.py')

    def test_population_installs_every_guest_file_and_the_payload(self):
        """Carries C12-C18: every file of guest/ (the derived set; GUEST_MODULES and storage.py, protocol.py and
        observation.cjs among them), init.py 0755, the root's /proc, /sys, /run and /dev, the fixed empty
        /etc/resolv.conf as a regular file, the manifest schema, helper-samples.json and the samples at their installed
        paths, the build epoch's canonical body, and the two probe modules the guest loads by path."""
        coverage = load('task18b_abi_coverage', 'tests/unit/abi_coverage_test.py')
        guest = {path.name for path in (ROOT / 'guest').iterdir()}
        self.assertTrue(set(coverage.GUEST_MODULES) | {'storage.py', 'protocol.py', 'observation.cjs'} <= guest)
        body = function('populate')
        self.assertIn('for f in "$TP"/guest/*; do\n    [ -f "$f" ] && [ ! -L "$f" ] || refuse "PAYLOAD $f"\n'
                      '    install -m 0644 -o 0 -g 0 "$f" "$acc/guest/"\n  done\n', body)
        # Ruling S2-R81 m7: build.sh's loop refuses any guest/ entry that is not a regular file (a subdirectory or a
        # link), so the test does too, and the installed guest set is the directory's every entry.
        self.assertEqual(sorted(path.name for path in (ROOT / 'guest').iterdir() if not path.is_file() or path.is_symlink()), [])
        self.assertEqual({path for path in payload() if path.startswith('/opt/acceptance/guest/')},
                         {'/opt/acceptance/guest/' + name for name in guest} | {'/opt/acceptance/guest/build-epoch.json'})
        # Ruling S2-R81 I1: the package manifest browser.cjs and browser-worker.cjs read at load.
        self.assertIn('install -m 0644 -o 0 -g 0 "$TP/package.json" "$acc/package.json"', body)
        self.assertEqual(payload().get('/opt/acceptance/package.json'), ROOT / 'package.json')
        self.assertIn('chmod 0755 "$acc/guest/init.py"', body)
        self.assertIn('install -d -m 0755 -o 0 -g 0 "$POP/proc" "$POP/sys" "$POP/run" "$POP/dev"', body)
        self.assertIn('rm -f "$POP/etc/resolv.conf"\n  install -m 0644 -o 0 -g 0 /dev/null "$POP/etc/resolv.conf"', body)
        self.assertIn('install -m 0644 -o 0 -g 0 "$APPLIANCE/manifest.schema.json" "$acc/appliance/manifest.schema.json"', body)
        self.assertIn('install -m 0644 -o 0 -g 0 "$APPLIANCE/helper-samples.json" "$acc/tests/fixtures/helper-samples.json"', body)
        self.assertIn('install -m 0755 -o 0 -g 0 "$WORK/samples"/* "$acc/tests/fixtures/"', body)
        self.assertTrue(all(sample['installedPath'] == '/opt/acceptance/tests/fixtures/' + sample['id'] for sample in SAMPLES))
        # The probe modules the guest loads by fixed path (topology.py, bootstrap_entry.py) are installed beside it.
        loaded = set(re.findall(r"tests/guest/([a-z_]+\.py)", (ROOT / 'guest/topology.py').read_text() + (ROOT / 'guest/bootstrap_entry.py').read_text()))
        self.assertEqual(loaded - {'topology_test.py'}, {'confinement_probe.py', 'probe_fixtures.py'})
        self.assertIn('install -m 0644 -o 0 -g 0 "$TP/tests/guest/confinement_probe.py" "$TP/tests/guest/probe_fixtures.py"', body)
        self.assertIn('install -m 0644 -o 0 -g 0 "$TP"/contracts/*.json "$acc/contracts/"', body)
        # The build epoch's canonical body is what the guest reads.
        epoch = 1764633600 * 1000
        self.assertEqual(('{"buildEpochMs":%s,"version":1}' % epoch).encode(),
                         json.dumps({'buildEpochMs': epoch, 'version': 1}, sort_keys=True, separators=(',', ':')).encode())

    def test_every_relative_require_of_an_installed_module_is_installed(self):
        """Ruling S2-R81 I1: browser.cjs and browser-worker.cjs read ../package.json at load, so without
        /opt/acceptance/package.json the BROWSER role fails before WAITING. Every relative require('./…') or
        require('../…') target of every installed .cjs module, and every file it reads relative to __dirname, resolves
        exactly (no extension guessed) to an installed file; any other require is a Node built-in or a package
        populate extracts under node_modules."""
        installed = payload()
        modules = {path: source for path, source in installed.items() if path.endswith('.cjs')}
        self.assertTrue({'/opt/acceptance/guest/browser.cjs', '/opt/acceptance/guest/browser-worker.cjs'} <= set(modules))
        targets = set()
        for path, source in sorted(modules.items()):
            text = source.read_text()
            self.assertFalse(re.findall(r'require\(\s*[^\'"\s]', text), path)   # no require of a computed name
            for target in re.findall(r'require\(\s*[\'"]([^\'"]+)[\'"]\s*\)', text) + re.findall(r'join\(__dirname,\s*[\'"]([^\'"]+)[\'"]\)', text):
                with self.subTest(module=path, target=target):
                    if target.startswith(('./', '../')):
                        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
                        self.assertIn(resolved, installed); targets.add(resolved)
                    else:
                        self.assertTrue(target.startswith('node:') or target in ('playwright', 'playwright-core'), target)
        self.assertTrue({'/opt/acceptance/package.json', '/opt/acceptance/contracts/routes.json',
                         '/opt/acceptance/contracts/schema.json'} <= targets)
        for package in ('playwright', 'playwright-core'):
            self.assertIn('-C "$acc/node_modules/%s"' % package, function('populate'))

    def test_population_root_is_created_0755_and_root_owned(self):
        """18a re-review carry: normalization does not refuse a 0700 root, so build.sh creates it 0755, owned 0:0,
        before extracting the base into it."""
        body = function('normalize_base')
        self.assertBefore(body, 'install -d -m 0755 -o 0 -g 0 "$POP"', 'tar --numeric-owner -xpf "$OUT/rootfs.tar" -C "$POP"')
        self.assertNotIn('mkdir', BUILD_SH)

    def test_helper_samples_built_static_without_stack_protector_and_checked(self):
        """Carry C19: -static and -fno-stack-protector (nolibc's _start_c would otherwise call getrandom), the pinned
        tree's nolibc and its make headers_install UAPI headers, the generated AArch32 sample, then check-elf-exec on
        all 16, which writes the exceptions file the check pass reads."""
        self.assertEqual((re.search(r"^  SAMPLE_CFLAGS='([^']*)'$", BUILD_SH, re.M) or re.match('()', '')).group(1).split()[:4],
                         ['-static', '-nostdlib', '-ffreestanding', '-fno-stack-protector'])
        body = function('build_samples')
        self.assertBefore(body, 'headers_install INSTALL_HDR_PATH="$WORK/uapi"', 'gcc $SAMPLE_CFLAGS')
        self.assertIn('gcc $SAMPLE_CFLAGS -include "$KSRC/tools/include/nolibc/nolibc.h" -I "$KSRC/tools/include/nolibc" \\\n'
                      '             -I "$WORK/uapi/include" $defines -o "$WORK/samples/$id" "$TP/$source" -lgcc;;', body)
        self.assertIn('appliance/make_aarch32_sample.py) python3 -I -B "$APPLIANCE/make_aarch32_sample.py" "$WORK/samples/$id";;', body)
        self.assertIn('assemble check-elf-exec "$WORK/samples" "$FACTS/exceptions.json" > "$FACTS/checks/elf-exec.json"', body)
        self.assertIn('--exceptions "$FACTS/exceptions.json"', function('populate'))
        self.assertIn('printf \'%s\\n\' "$SAMPLE_CFLAGS" > "$FACTS/toolchain/sample-cflags"', function('start'))

    def test_runner_tmpdir_and_runner_image_facts(self):
        """Carry C29 and the runner-image equality, as ruling S2-R85 changes them: build.sh derives TMPDIR itself as
        $WORK/tmp (never read from its inherited environment, since glibc strips it under sudo), refuses a WORK under
        /private/var/folders (S2-R49 N3's intent), exports it for its own steps, and start creates it root-owned, mode
        0700, with WORK; the run text no longer names TMPDIR. The facts carry ImageOS, ImageVersion, /etc/os-release,
        gcc --version and dpkg-query -W."""
        run = build_run_step()
        self.assertNotIn('TMPDIR', run)
        self.assertEqual(workflow().get('jobs', {}).get('build', {}).get('env'), {'CONSTRUCT_ROOT': '${{ github.workspace }}/_construct'})
        setup = function('setup')
        for line in ["  case \"$WORK\" in /private/var/folders/*) refuse 'WORK under /private/var/folders';; esac\n",
                     '  TMPDIR=$WORK/tmp\n', '  export TMPDIR\n']:
            with self.subTest(line=line.strip()):
                self.assertIn(line, setup)
        self.assertBefore(setup, "case \"$WORK\" in /*) ;; *) refuse 'WORK is not absolute';; esac", 'TMPDIR=$WORK/tmp')
        self.assertBefore(setup, "/private/var/folders/*) refuse 'WORK under", 'TMPDIR=$WORK/tmp')
        self.assertNotIn('${TMPDIR', BUILD_SH)
        self.assertBefore(function('start'), 'install -d -m 0755 "$WORK" "$FACTS"', '  install -d -m 0700 -o 0 -g 0 "$TMPDIR"\n')
        body = function('start')
        for line in ['printf \'%s\\n\' "$ImageOS" > "$FACTS/runner/image-os"',
                     'printf \'%s\\n\' "$ImageVersion" > "$FACTS/runner/image-version"',
                     'cp /etc/os-release "$FACTS/runner/os-release"', 'gcc --version > "$FACTS/runner/gcc-version"',
                     'dpkg-query -W > "$FACTS/runner/dpkg-query"']:
            self.assertIn(line, body)

    def test_build_record_facts_are_the_ones_the_writer_reads(self):
        """Carry C11 (written): build.sh writes every fact build_record reads, checks/config.json from check-config's
        own summary (it carries configSHA256), and the run's kernel.config, the .config M26 is compared with."""
        root = Path(self.temp.name) / 'facts-run'; root.mkdir()
        facts = root / 'facts-a'
        RunFixture(root).make('a')
        written = sorted(str(path.relative_to(facts)) for path in facts.rglob('*') if path.is_file() and 'toolchain' not in path.parts)
        for name in written:
            with self.subTest(fact=name):
                self.assertIn('"$FACTS/%s"' % name, BUILD_SH)
        self.assertIn('cp "$KSRC/.config" "$OUT/kernel.config"', function('build_kernel'))
        self.assertIn('assemble build-record "$OUT" "$FACTS" "$OUT/build-record.json"', function('write_record'))
        self.assertIn('debugfs -V > "$FACTS/toolchain/debugfs-V" 2>&1', function('start'))
        self.assertIn('mke2fs -V > "$FACTS/toolchain/mke2fs-V" 2>&1', function('start'))

    def test_runtime_tars_are_deterministic_and_python_uncompressed(self):
        """Ruling S2-R77 Q1 and Q6: each installed runtime tree, and the installed Playwright packages, become a
        sorted, uncompressed GNU tar with owner and group 0, mtimes at the epoch and member names relative to the
        tree (bin/python3, not ./bin/python3)."""
        body = function('runtime_tar')
        self.assertIn("find . -mindepth 1 -printf '%P\\n' | sort", body)
        self.assertIn('tar --create --format=gnu --no-recursion --numeric-owner --owner=0 --group=0 --mtime="@$SOURCE_DATE_EPOCH"', body)
        self.assertNotRegex(body, r'--gzip|--xz|-z |-J |--zstd|--auto-compress')
        populate = function('populate')
        for tree, name in [('runtime/python', 'python'), ('runtime/node', 'node'), ('runtime/chromium', 'chromium'),
                           ('node_modules', 'playwright')]:
            self.assertIn('runtime_tar "$acc/%s" "$OUT/runtime/%s.tar"' % (tree, name), populate)
        self.assertBefore(populate, 'find "$POP" -exec touch', 'runtime_tar ')
        self.assertEqual(assemble.RUN_PYTHON, 'runtime/python.tar')
        # bin/python3 must be a regular file (EXECUTABLE_MAPPING, the read-back): the install's link is replaced.
        self.assertIn('cp -p "$PY_ROOT$PY_PREFIX/bin/python3.12" "$PY_ROOT$PY_PREFIX/bin/python3"', function('build_python'))

    def test_playwright_is_extracted_with_no_install_scripts(self):
        """Ruling S2-R77 Q6: the two verified npm tarballs are extracted under node_modules with their package/ prefix
        stripped; npm (and so every install script) never runs. Since S2-R94 the only code line naming npm or npx is
        the list of paths populate removes (NODE_EXCLUDED)."""
        executable = code(BUILD_SH).replace("  NODE_EXCLUDED='%s'\n" % ' '.join(NODE_EXCLUDED), '', 1)
        self.assertEqual(code(BUILD_SH).count("  NODE_EXCLUDED='%s'\n" % ' '.join(NODE_EXCLUDED)), 1)
        self.assertNotRegex(executable + WORKFLOW_TEXT, r'\bnpm\b|\bnpx\b|\byarn\b|postinstall')
        body = function('populate')
        self.assertIn('tar -xzf "$(input playwright playwright-1.58.2.tgz)" -C "$acc/node_modules/playwright" --strip-components=1', body)
        self.assertIn('tar -xzf "$(input playwright-core playwright-core-1.58.2.tgz)" -C "$acc/node_modules/playwright-core" \\\n    --strip-components=1', body)

    def test_debugfs_raw_outputs_kept_with_stderr_apart(self):
        """Ruling S2-R77 Q8 and m8: the installed e2fsprogs must be the fetched source's release (else a stop); the
        raw debugfs outputs are kept, stdout and stderr each in its own file; the listing is derived on the Mac
        (compare-builds), never in CI."""
        self.assertIn("case \"$(dpkg-query -W -f='${Version}' e2fsprogs)\" in \"$E2FSPROGS_VERSION\"-*) ;; *) refuse 'E2FSPROGS_VERSION';; esac",
                      function('start'))
        body = function('read_back')
        for line in ['debugfs -f "$WORK/debugfs-ls.cmd" "$OUT/base" > "$OUT/debugfs/ls.txt" 2> "$OUT/debugfs/ls.stderr.txt"',
                     'debugfs -f "$WORK/debugfs-ea.cmd" "$OUT/base" > "$OUT/debugfs/ea.txt" 2> "$OUT/debugfs/ea.stderr.txt"',
                     '--file="$OUT/debugfs/contents.tar" .']:
            self.assertIn(line, body)
        self.assertEqual(tuple('debugfs/' + name for name in ('ls.txt', 'ea.txt', 'contents.tar')), assemble.RUN_DEBUGFS)
        self.assertNotIn('debugfs-listing', BUILD_SH)
        self.assertNotRegex(code(BUILD_SH), r'\bmount\b')

    def test_readback_dumps_the_seven_installed_programs(self):
        """Step 9 (S2-D20 B): each installed program is dumped by debugfs, with no mount, under the name
        readback_record reads; then readback.json."""
        body = function('read_back')
        dumps = re.findall(r'debugfs -R "dump -p (\S+) \$OUT/readback/(\S+)" "\$OUT/base"', body)
        self.assertEqual(dict(dumps), assemble.READBACK_NAMES)
        self.assertIn('assemble readback "$OUT/base" "$OUT/readback"', body)

    def test_ldd_transcripts_named_python3_and_the_lib_dynload_modules(self):
        """18a re-review carry: the transcripts are named exactly python3 and each lib-dynload module's file name,
        and check-ldd runs against the normalized root filesystem."""
        body = function('build_python')
        self.assertIn('ldd "$PY_ROOT$PY_PREFIX/bin/python3" > "$WORK/ldd/python3"', body)
        self.assertIn('for module in "$PY_ROOT$PY_PREFIX"/lib/python3.12/lib-dynload/*.so; do\n'
                      '    ldd "$module" > "$WORK/ldd/$(basename "$module")"', body)
        self.assertIn('assemble check-ldd "$POP" "$PY_ROOT$PY_PREFIX" "$WORK/ldd"/* > "$FACTS/checks/ldd.json"',
                      function('normalize_base'))

    def test_prune_list_is_path_exact_and_admission_reports_every_refusal(self):
        """Rulings S2-R78 (3) and S2-R81 I2, m2, m9: the committed prune list (entries in the admission report's
        normalized form; no patterns) is applied by normalize_rootfs.py prune before the base pass, never by tar
        --delete. Since ruling S2-R87 it holds exactly the 64 owner-approved entries (PRUNE_ENTRIES), in order, as
        normalize_rootfs's own reader reads them. A prune or base-pass refusal names its entry or member in logs/, and
        the unchanged admission's every refused member is written into the run directory before the step fails. The run
        directory is kept on success only; on failure, only the admission report and logs/, never a rejected input."""
        text = (CONSTRUCT / 'rootfs-prune.txt').read_text()
        entries = [line for line in text.splitlines() if line.strip() and not line.startswith('#')]
        self.assertEqual(len(PRUNE_ENTRIES), 64)
        self.assertEqual(entries, PRUNE_ENTRIES)
        self.assertEqual(assemble._normalize_rootfs().read_prune_list(text.encode('ascii')), PRUNE_ENTRIES)
        self.assertFalse(any(ch in line for line in entries for ch in '*?[]'))
        self.assertIn("the admission report's normalized form", ' '.join(line.lstrip('# ') for line in text.splitlines()))
        body = function('normalize_base')
        self.assertNotIn('tar --delete', BUILD_SH)
        self.assertIn('  if ! python3 -I -B "$APPLIANCE/normalize_rootfs.py" prune "$WORK/ubuntu-base.tar" "$PRUNE_LIST" '
                      '"$WORK/ubuntu-base-pruned.tar" \\\n      > "$OUT/logs/rootfs-prune.json" 2> "$OUT/logs/rootfs-prune.stderr.txt"; then\n'
                      '    cat "$OUT/logs/rootfs-prune.stderr.txt" >&2\n', body)
        self.assertIn('  if ! python3 -I -B "$APPLIANCE/normalize_rootfs.py" normalize "$WORK/ubuntu-base-pruned.tar" '
                      '"$OUT/rootfs.tar" \\\n      > "$FACTS/normalize-base.json" 2> "$OUT/logs/normalize-base.stderr.txt"; then\n'
                      '    cat "$OUT/logs/normalize-base.stderr.txt" >&2\n', body)
        self.assertBefore(body, 'normalize_rootfs.py" prune', 'normalize_rootfs.py" normalize')
        self.assertBefore(body, 'normalize_rootfs.py" normalize', 'assemble admit-rootfs')
        self.assertIn('if ! assemble admit-rootfs "$OUT/rootfs.tar" "$FACTS/checks/rootfs-admission.json"; then\n'
                      '    cp "$FACTS/checks/rootfs-admission.json" "$OUT/rootfs-admission.json"', body)
        keep = [step for step in steps() if step.get('uses', '').startswith('actions/upload-artifact@')]
        self.assertEqual([step.get('if') for step in keep], ['${{ success() }}', '${{ failure() }}'])
        run = '${{ env.CONSTRUCT_ROOT }}/run-${{ matrix.replica }}'
        self.assertEqual([step.get('with') for step in keep], [
            {'name': 'run-${{ matrix.replica }}', 'path': run, 'if-no-files-found': 'error', 'retention-days': 30},
            {'name': 'refusal-${{ matrix.replica }}', 'path': run + '/rootfs-admission.json\n' + run + '/logs/',
             'if-no-files-found': 'warn', 'retention-days': 30}])

    def test_admit_rootfs_reports_every_refused_member(self):
        """admit-rootfs runs assemble.py's own rootfs admission (_archive), collecting every member refusal instead of
        stopping at the first; an admitted archive is admitted by the strict admission too."""
        def tar(entries):
            sink = io.BytesIO()
            with tarfile.open(fileobj=sink, mode='w', format=tarfile.GNU_FORMAT) as archive:
                for name, kind, mode, target in entries:
                    info = tarfile.TarInfo(name); info.mode = mode; info.linkname = target
                    info.type = {'dir': tarfile.DIRTYPE, 'file': tarfile.REGTYPE, 'sym': tarfile.SYMTYPE}[kind]
                    archive.addfile(info, io.BytesIO(b'') if kind == 'file' else None)
            path = self.root / ('t%d.tar' % len(list(self.root.iterdir())))
            path.write_bytes(sink.getvalue())
            return path
        bad = tar([('etc', 'dir', 0o755, ''), ('etc/mtab', 'sym', 0o777, '../proc/self/mounts'),
                   ('root', 'dir', 0o700, ''), ('root/.bashrc', 'file', 0o644, ''), ('root/.profile', 'file', 0o644, ''),
                   ('usr', 'dir', 0o755, ''), ('usr/bin', 'dir', 0o755, ''), ('usr/bin/passwd', 'file', 0o4755, '')])
        refused = []
        with self.assertRaises(ApplianceError): assemble._archive(bad, 'rootfs', refused=refused)
        self.assertEqual(refused, [('root/.bashrc', 'UNAUTHORIZED_INPUT'), ('root/.profile', 'UNAUTHORIZED_INPUT'),
                                   ('usr/bin/passwd', 'ARCHIVE_UNSAFE'), ('etc/mtab', 'ARCHIVE_UNSAFE')])
        with self.assertRaises(ApplianceError) as strict: assemble._archive(bad, 'rootfs')
        self.assertEqual(strict.exception.code, 'UNAUTHORIZED_INPUT')
        out = self.root / 'admission.json'
        self.assertEqual(assemble.construction_cli(['admit-rootfs', str(bad), str(out)], out=io.StringIO(), err=io.StringIO()), 1)
        self.assertEqual(json.loads(out.read_bytes()), {'version': 1, 'admitted': False, 'code': 'UNAUTHORIZED_INPUT', 'refused': [
            {'member': 'root/.bashrc', 'code': 'UNAUTHORIZED_INPUT'}, {'member': 'root/.profile', 'code': 'UNAUTHORIZED_INPUT'},
            {'member': 'usr/bin/passwd', 'code': 'ARCHIVE_UNSAFE'}, {'member': 'etc/mtab', 'code': 'ARCHIVE_UNSAFE'}]})
        good = tar([('etc', 'dir', 0o755, ''), ('etc/os-release', 'file', 0o644, ''), ('bin', 'sym', 0o777, 'etc')])
        out = self.root / 'admitted.json'
        self.assertEqual(assemble.construction_cli(['admit-rootfs', str(good), str(out)], out=io.StringIO(), err=io.StringIO()), 0)
        self.assertEqual(json.loads(out.read_bytes()), {'version': 1, 'admitted': True, 'code': None, 'refused': []})
        assemble._archive(good, 'rootfs')

    def test_build_record_keeps_the_rootfs_admission(self):
        """The admission's result is a build-record check; a record whose admission did not admit is refused."""
        root = Path(self.temp.name) / 'admission-run'; root.mkdir()
        run = RunFixture(root).make('a')
        record = assemble.read_build_record((run / 'build-record.json').read_bytes())
        self.assertEqual(record['checks']['rootfsAdmission'], {'version': 1, 'admitted': True, 'code': None, 'refused': []})
        facts = root / 'facts-a'
        (facts / 'checks/rootfs-admission.json').write_text(json.dumps(
            {'version': 1, 'admitted': False, 'code': 'UNAUTHORIZED_INPUT', 'refused': [{'member': 'root/.bashrc', 'code': 'UNAUTHORIZED_INPUT'}]}))
        (run / 'build-record.json').unlink()
        denied(self, 'FACT_INVALID', assemble.build_record, run, facts)

    def test_workflow_installs_named_build_tools_and_keeps_the_run_directory(self):
        """The tools come from the runner's apt archive by name (each version recorded by dpkg-query -W and compared
        across replicas); the run directory is kept even when a step fails, so a refusal's report reaches the Mac."""
        names = [line for line in (CONSTRUCT / 'apt-packages.txt').read_text().splitlines() if line and not line.startswith('#')]
        self.assertTrue({'e2fsprogs', 'libcap2-bin', 'gnupg', 'libffi-dev', 'zlib1g-dev', 'unzip', 'bison', 'flex', 'bc'} <= set(names))
        self.assertTrue(all(re.fullmatch(r'[a-z0-9][a-z0-9.+-]*', name) for name in names))
        install = next((step['run'] for step in steps() if 'apt-get install' in step.get('run', '')), '')
        self.assertIn('appliance/construct/apt-packages.txt', install)
        self.assertLess(next((i for i, s in enumerate(steps()) if 'apt-get install' in s.get('run', '')), 99),
                        next((i for i, s in enumerate(steps()) if 'build.sh' in s.get('run', '')), -1))

    # --- Task 18b fix round 1 (ruling S2-R81) ---------------------------------------------------------------------
    def test_workflow_jobs_and_steps_are_exactly_the_hardened_shape(self):
        """Ruling S2-R81 I3: the workflow, its one job and each step hold exactly their keys (so no job- or step-level
        permissions, env, container, services or shell), the steps are exactly these five in this order, and both run
        lines are exact (so no added download)."""
        wf = workflow()
        self.assertEqual(set(wf), {'name', 'on', 'permissions', 'jobs'})
        self.assertEqual(set(wf.get('jobs', {})), {'build'})
        job = wf.get('jobs', {}).get('build', {})
        self.assertEqual(set(job), {'name', 'runs-on', 'timeout-minutes', 'strategy', 'env', 'steps'})
        self.assertEqual(job.get('strategy'), {'fail-fast': False, 'matrix': {'replica': ['a', 'b']}})
        self.assertEqual(job.get('env'), {'CONSTRUCT_ROOT': '${{ github.workspace }}/_construct'})
        self.assertEqual([(step.get('name'), sorted(step)) for step in steps()], [
            ('Check out the pushed commit', ['name', 'uses', 'with']),
            ('Install the build tools', ['name', 'run']),
            ('Construct the appliance', ['name', 'run']),
            ('Keep the run directory', ['if', 'name', 'uses', 'with']),
            ('Keep the refusal report and logs', ['if', 'name', 'uses', 'with'])])
        self.assertEqual([step.get('run') for step in steps() if 'run' in step], [INSTALL_RUN, BUILD_RUN])
        self.assertEqual([step['uses'].split('@')[0] for step in steps() if 'uses' in step],
                         ['actions/checkout', 'actions/upload-artifact', 'actions/upload-artifact'])

    def test_workflow_expressions_are_allowlisted_and_no_token_or_permission_is_added(self):
        """Ruling S2-R81 I3: every ${{ }} expression in the file is one of six, so no github.event.*, github.head_ref
        or github.token value reaches a run line or a step; no job or step has permissions or env of its own."""
        expressions = {expression.strip() for expression in re.findall(r'\$\{\{(.*?)\}\}', WORKFLOW_TEXT, re.S)}
        self.assertLessEqual(expressions, ALLOWED_EXPRESSIONS)
        self.assertNotIn('${{', re.sub(r'\$\{\{.*?\}\}', '', WORKFLOW_TEXT, flags=re.S))
        for word in ('token', 'TOKEN', 'secrets', 'github.event', 'head_ref', 'id-token'):
            with self.subTest(word=word):
                self.assertNotIn(word, WORKFLOW_TEXT)
        self.assertEqual(workflow().get('permissions'), {'contents': 'read'})
        self.assertNotIn('permissions', workflow().get('jobs', {}).get('build', {}))
        self.assertEqual([step.get('name') for step in steps() if 'permissions' in step or 'env' in step], [])

    # --- Task 18b fix round 2 (ruling S2-R85, from Task 19's first CI run) --------------------------------------------
    def test_no_glibc_unsecure_variable_crosses_sudo(self):
        """Ruling S2-R85: sudo is set-user-ID, so glibc 2.39's loader removes every UNSECURE_ENVVARS name from its
        environment before sudo runs (Task 19 run 1 stopped at REFUSED TMPDIR so), and --preserve-env cannot pass one.
        So none may be relied on across the boundary: every --preserve-env list (the workflow's run text and build.sh's
        own usage line) is exactly PRESERVED and holds none of them, and build.sh reads none of them from its inherited
        environment: a name that appears in its code at all appears first as an assignment in setup(), whose value
        does not read it, and setup is the first command of both entry paths (setUp and the dispatcher test bind
        that)."""
        self.assertEqual(len(GLIBC_UNSECURE_ENVVARS), 34)
        self.assertEqual(sorted(GLIBC_UNSECURE_ENVVARS.values()), list(range(5, 39)))   # unsecvars.h:5-38, one a line
        runs = '\n'.join(step.get('run', '') for step in steps())
        lists = re.findall(r'--preserve-env(?:=(\S*))?', runs + '\n' + BUILD_SH)
        self.assertEqual(len(lists), 2, lists)   # the run text's and build.sh's usage line, nothing else
        for names in lists:
            with self.subTest(preserved=names):
                self.assertEqual(names.split(','), PRESERVED)
                self.assertEqual(set(names.split(',')) & set(GLIBC_UNSECURE_ENVVARS), set())
        self.assertNotRegex(runs, r'sudo\s+(-[A-Za-z]*E[A-Za-z]*\s|--preserve-env\s)')   # no blanket preservation either
        body = code(BUILD_SH)
        setup_start = body.index('setup() {\n'); setup_end = body.index('\n}\n', setup_start)
        for name, line in GLIBC_UNSECURE_ENVVARS.items():
            with self.subTest(name=name, unsecvars_h=line):
                uses = [match.start() for match in re.finditer(r'(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])' % name, body)]
                if not uses: continue
                assignment = body.find('\n  %s=' % name, setup_start, setup_end) + 3
                self.assertGreater(assignment, setup_start + 3, name + ' is used but not assigned in setup()')
                self.assertEqual(uses[0], assignment, name + ' is read before setup() assigns it')
                value = body[assignment + len(name) + 1:body.index('\n', assignment)]
                self.assertNotRegex(value, r'(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])' % name)

    # --- Run 7 prep (ruling S2-R94; run 6's finalize refused SECRET_MATERIAL in npm's documentation) ---------------
    def test_npm_leaves_the_node_tree_before_its_tar_and_the_population(self):
        """S2-R94: one committed list, NODE_EXCLUDED in setup, equal to finalize's RUNTIME_EXCLUSIONS['node']. populate
        removes it from the installed Node tree right after the copy: each listed path must be there (NODE_EXCLUDED
        <path>), the excluded files and links are listed sorted in logs/node-excluded.txt, and their count and SHA-256
        become the toolchain fact node-excluded (the build record's toolchain map, no schema change). It happens
        before the mtimes are set, the population is tarred and the node runtime tar is written. Corepack stays."""
        self.assertIn("  NODE_EXCLUDED='%s'\n" % ' '.join(NODE_EXCLUDED), function('setup'))
        self.assertEqual(tuple(NODE_EXCLUDED), getattr(assemble, 'RUNTIME_EXCLUSIONS', {}).get('node'))
        body = function('populate')
        self.assertIn(NODE_EXCLUDE_BLOCK, body)
        self.assertBefore(body, 'cp -a "$WORK/node/node-v24.21.0-linux-arm64/." "$acc/runtime/node/"', NODE_EXCLUDE_BLOCK)
        self.assertBefore(body, NODE_EXCLUDE_BLOCK, 'find "$POP" -exec touch -h -d @$SOURCE_DATE_EPOCH {} +')
        self.assertBefore(body, NODE_EXCLUDE_BLOCK, 'runtime_tar "$acc/runtime/node" "$OUT/runtime/node.tar"')
        self.assertNotIn('corepack', code(BUILD_SH))
        self.assertEqual(code(body).count('rm -r '), 1)

    def test_no_guest_file_references_npm_or_npx(self):
        """S2-R94: nothing the guest runs needs npm: no repository file populate installs (every guest/ file, the
        package manifest, the probe modules, the contracts and the schema) names npm or npx."""
        files = sorted({path for path in payload().values() if path})
        self.assertTrue(any(str(path).endswith('guest/browser.cjs') for path in files))
        self.assertTrue(any(str(path).endswith('package.json') for path in files))
        for path in files:
            with self.subTest(file=str(path)):
                self.assertNotRegex(Path(path).read_bytes().decode('utf-8', 'replace'), r'\bnpm\b|\bnpx\b')

    # --- Task 18b fix round 5 (rulings S2-R89, S2-R91; Task 19 run 4: the population does not fit the 1 GiB image) ----
    def _after_install(self):
        body = function('build_python')
        install = 'SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH make -C "$WORK/python-src/Python-3.12.2" install DESTDIR="$PY_ROOT"'
        self.assertIn(install, body)
        return body, install

    def test_python_static_library_is_not_built_and_none_is_installed(self):
        """S2-R91 (N2): configure gets --without-static-libpython (with the two earlier flags, in setup's one
        PY_CONFIGURE_FLAGS, so the facts' python-configure line records it), and after make install a guard refuses
        PYTHON_STATIC_LIBRARY if any libpython*.a is anywhere under the install prefix."""
        self.assertIn("  PY_CONFIGURE_FLAGS='%s'\n" % PY_CONFIGURE_FLAGS, function('setup'))
        self.assertEqual(PY_CONFIGURE_FLAGS.split(), ['--without-ensurepip', '--disable-test-modules', '--without-static-libpython'])
        body, install = self._after_install()
        self.assertIn(PY_CONFIGURE_BLOCK, body)   # the flags reach configure and the facts unchanged in form
        self.assertIn(PY_STATIC_GUARD, body)
        self.assertBefore(body, install, PY_STATIC_GUARD)
        self.assertBefore(body, PY_STATIC_GUARD, PY_TRIM_BLOCK)

    def test_python_install_is_trimmed_path_exact(self):
        """S2-R89 and S2-R91 (N1): one committed list, PY_TRIM_PACKAGES in setup: each of the five must be a directory
        (not a link) under lib/python3.12, else PYTHON_TRIM <name>, and is removed. lib/python3.12/test must be absent.
        Every *.opt-1.pyc and *.opt-2.pyc under the prefix is removed; a pattern that matches nothing refuses. It runs
        after make install, then the strip, then the python3 copy, then the unchanged checked-hash check of every .pyc
        left and the ldd transcripts."""
        self.assertIn("  PY_TRIM_PACKAGES='%s'\n" % ' '.join(PY_TRIM_PACKAGES), function('setup'))
        self.assertEqual(len(re.findall(r'^\s*PY_TRIM_PACKAGES=', code(BUILD_SH), re.M)), 1)
        body, install = self._after_install()
        self.assertIn('  local lib="$PY_ROOT$PY_PREFIX/lib/python3.12" item found\n', body)
        self.assertIn(PY_TRIM_BLOCK, body)
        self.assertBefore(body, install, PY_TRIM_BLOCK)
        self.assertBefore(body, PY_TRIM_BLOCK, PY_STRIP)
        self.assertBefore(body, PY_STRIP, 'cp -p "$PY_ROOT$PY_PREFIX/bin/python3.12" "$PY_ROOT$PY_PREFIX/bin/python3"')
        self.assertBefore(body, 'cp -p "$PY_ROOT$PY_PREFIX/bin/python3.12"', '  check_pyc_flags 3\n')
        self.assertBefore(body, '  check_pyc_flags 3\n', 'ldd "$PY_ROOT$PY_PREFIX/bin/python3" > "$WORK/ldd/python3"')
        self.assertEqual(body.count('rm -r '), 1)

    def test_python_debug_information_is_stripped_before_the_copy(self):
        """S2-R89: strip --strip-debug, exactly once, on the python3.12 program and every lib-dynload module, after the
        trim and before python3 is copied from python3.12 (so both are stripped) and before the ldd transcripts."""
        body, install = self._after_install()
        self.assertIn(PY_STRIP, body)
        self.assertEqual(len(re.findall(r'^\s*strip\s', code(BUILD_SH), re.M)), 1)
        self.assertBefore(body, PY_STRIP, 'cp -p "$PY_ROOT$PY_PREFIX/bin/python3.12" "$PY_ROOT$PY_PREFIX/bin/python3"')
        self.assertBefore(body, PY_STRIP, 'for module in "$PY_ROOT$PY_PREFIX"/lib/python3.12/lib-dynload/*.so; do')

    def test_population_sizes_are_reported_before_mke2fs(self):
        """S2-R89 and S2-R91: construct_image writes logs/population-sizes.txt before assemble construct (mke2fs), so
        a full image is quantified and logs/ reaches the Mac on failure: for each part (base outside opt/acceptance,
        node, chromium, python, playwright, guest as the rest of opt/acceptance, and the total), du -s's apparent bytes
        and allocated bytes."""
        self.assertIn('\n' + PART_SIZE, BUILD_SH)
        body = function('construct_image')
        self.assertIn(SIZE_REPORT, body)
        self.assertBefore(body, SIZE_REPORT, 'assemble construct --population "$POP"')
        self.assertEqual(re.findall(r'^    part_size (\w+)', SIZE_REPORT, re.M), SIZE_PARTS)
        self.assertBefore('\n'.join(main_commands()), 'step populate', 'step construct_image')

    def test_guest_imports_none_of_the_trimmed_packages(self):
        """S2-R89: the guest's imports stay satisfied. No installed Python file of the payload (every guest/*.py and
        the two probe modules, as populate installs them) imports a removed package or the absent test suite, at any
        depth of the file (an import inside a function counts)."""
        import ast
        files = sorted({path for installed, path in payload().items() if str(path).endswith('.py')})
        self.assertTrue(any(str(path).endswith('guest/init.py') for path in files))
        self.assertTrue(any(str(path).endswith('tests/guest/confinement_probe.py') for path in files))
        removed = set(PY_TRIM_PACKAGES) | {'test'}
        for path in files:
            imported = set()
            for node in ast.walk(ast.parse(Path(path).read_text())):
                if isinstance(node, ast.Import): imported |= {alias.name.split('.')[0] for alias in node.names}
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    imported.add(node.module.split('.')[0])
            with self.subTest(file=str(path)):
                self.assertEqual(imported & removed, set())

    # --- Task 18b fix round 4 (ruling S2-R88, owner: "Approve option (a) and run 4") ----------------------------------
    def test_python_optional_modules_are_pinned_off_in_configure(self):
        """Ruling S2-R88 (1): one committed list, PY_DISABLED_MODULES in setup(), exactly the nine; build_python passes
        configure py_cv_module_<name>=n/a for each, and the facts' python-configure line records them. Each of the nine
        is in run 3's observed lines: _sqlite3 built against the runner's library, the other eight missing only because
        the runner lacked their -dev packages (a runner update could build them)."""
        self.assertEqual(len(PY_DISABLED_MODULES), 9)
        self.assertIn("  PY_DISABLED_MODULES='%s'\n" % ' '.join(PY_DISABLED_MODULES), function('setup'))
        self.assertEqual(len(re.findall(r'^\s*PY_DISABLED_MODULES=', code(BUILD_SH), re.M)), 1)
        body = function('build_python')
        self.assertIn(PY_CONFIGURE_BLOCK, body)
        self.assertBefore(body, 'tar -xJf "$(input cpython Python-3.12.2.tar.xz)"', PY_CONFIGURE_BLOCK)
        self.assertEqual(body.count('./configure'), 1)
        observed = dict(re.findall(r'^checking for stdlib extension module ([^ ]*)\.\.\. (.*)$', OBSERVED_RUN3_MODULE_LINES, re.M))
        self.assertEqual({name: observed[name] for name in PY_DISABLED_MODULES},
                         {'_sqlite3': 'yes', '_bz2': 'missing', '_lzma': 'missing', '_uuid': 'missing', 'readline': 'missing',
                          '_dbm': 'missing', '_gdbm': 'missing', '_tkinter': 'missing', 'nis': 'missing'})

    def test_python_module_states_are_kept_and_each_pinned_module_must_be_n_a(self):
        """Ruling S2-R88 (2, 3): after configure and before make, build_python keeps configure's own module-state lines
        as "<name> <state>" in logs/python-modules.txt and in the build record (facts toolchain/python-modules: the
        record's toolchain map takes every toolchain fact, so 18a's schema is unchanged), then refuses
        PYTHON_MODULE_PIN <name> <state> unless each pinned module reports exactly n/a (absent, twice or anything else
        refuses). The line format is the one OBSERVED in run 3's log; the guard's pattern matches every observed line,
        and run 3 itself would have been refused at _sqlite3 (yes). check-ldd is unchanged."""
        body = function('build_python')
        self.assertIn(PY_GUARD_BLOCK, body)
        self.assertBefore(body, PY_CONFIGURE_BLOCK, PY_GUARD_BLOCK)
        self.assertBefore(body, PY_GUARD_BLOCK, 'make -C "$WORK/python-src/Python-3.12.2" -j"$(nproc)"')
        self.assertIn('install -d -m 0755 "$WORK" "$FACTS" "$FACTS/runner" "$FACTS/checks" "$FACTS/toolchain"', function('start'))
        # The guard's sed pattern, as a Python regex, keeps exactly the observed lines' (name, state).
        pattern = r'^checking for stdlib extension module ([^ ]*)\.\.\. (.*)$'
        self.assertIn("'s/^checking for stdlib extension module \\([^ ]*\\)\\.\\.\\. \\(.*\\)$/\\1 \\2/p'", PY_GUARD_BLOCK)
        self.assertEqual(len(re.findall(pattern, OBSERVED_RUN3_MODULE_LINES, re.M)), len(OBSERVED_RUN3_MODULE_LINES.splitlines()))
        states = dict(re.findall(pattern, OBSERVED_RUN3_MODULE_LINES, re.M))
        self.assertEqual(states['_scproxy'], 'n/a')   # the n/a state, as configure prints it
        self.assertEqual([name for name in PY_DISABLED_MODULES if states[name] != 'n/a'], PY_DISABLED_MODULES)
        # check-ldd is unchanged (S2-R88 (4)).
        self.assertIn('assemble check-ldd "$POP" "$PY_ROOT$PY_PREFIX" "$WORK/ldd"/* > "$FACTS/checks/ldd.json"',
                      function('normalize_base'))

    # --- Task 18b fix round 3 (ruling S2-R87, owner: "Approve all, option (b)") ---------------------------------------
    def test_population_makes_the_five_cleared_base_directories_0755(self):
        """Ruling S2-R87, option (b): step 7 refuses unless each of tmp, var/tmp, run/lock, var/local and var/mail is a
        directory (not a link) under $POP, then runs chmod 0755 on exactly those five, path-exact, with no chown. The
        block comes after the base is extracted into $POP (step 6) and the markers, and before the mtimes are set and the
        population is tarred for the check pass, so the population manifest records 0755. No other chmod names $POP."""
        populate = function('populate')
        self.assertIn(MODE_BLOCK, populate)
        self.assertEqual(MODE_DIRECTORIES, ['tmp', 'var/tmp', 'run/lock', 'var/local', 'var/mail'])
        self.assertBefore(populate, '# END PRIVILEGE MARKERS', MODE_BLOCK)
        self.assertBefore(populate, MODE_BLOCK, 'find "$POP" -exec touch -h -d @$SOURCE_DATE_EPOCH {} +')
        self.assertBefore(populate, MODE_BLOCK, 'tar --create --format=posix')
        self.assertIn('tar --numeric-owner -xpf "$OUT/rootfs.tar" -C "$POP"', function('normalize_base'))
        self.assertBefore(BUILD_SH, '\nnormalize_base() {\n', '\npopulate() {\n')
        self.assertBefore('\n'.join(main_commands()), 'step normalize_base', 'step populate')
        # Exactly these chmod lines in the whole script: the guest's init.py, the setuid marker, and the five.
        chmods = [line.strip() for line in code(BUILD_SH).splitlines() if re.match(r'\s*chmod\b', line)]
        self.assertEqual(chmods, ['chmod 0755 "$acc/guest/init.py"', 'chmod 4755 $POP/opt/acceptance/tests/fixtures/setuid-attempt',
                                  *('chmod 0755 "$POP/%s"' % name for name in MODE_DIRECTORIES)])
        self.assertNotRegex(MODE_BLOCK, r'chown|chgrp|-R\b')

    def test_signed_sources_are_checked_against_their_own_version_files(self):
        """Ruling S2-R81 m3: a detached signature binds the bytes, not the release, so once every input is verified,
        each signed source's own version file must name the pinned release, before anything is built. INFERENCE: the
        line formats of CPython's Include/patchlevel.h and e2fsprogs' version.h; a mismatch fails closed."""
        body = function('check_source_versions')
        e2fsprogs = (re.search(r'^  E2FSPROGS_VERSION=([0-9.]+)$', BUILD_SH, re.M) or re.match('()', '')).group(1)
        self.assertEqual(e2fsprogs, '1.47.0')
        for line in ['  install -d -m 0755 "$WORK/versions"\n',
                     '  tar -xJOf "$(input cpython Python-3.12.2.tar.xz)" Python-3.12.2/Include/patchlevel.h \\\n'
                     '    > "$WORK/versions/cpython-patchlevel.h" || refuse \'SOURCE_VERSION cpython\'\n',
                     '  grep -Eq \'^#define[[:space:]]+PY_VERSION[[:space:]]+"%s"$\' "$WORK/versions/cpython-patchlevel.h" \\\n'
                     '    || refuse \'SOURCE_VERSION cpython\'\n' % re.escape('3.12.2'),
                     '  tar -xJOf "$(input e2fsprogs "e2fsprogs-$E2FSPROGS_VERSION.tar.xz")" "e2fsprogs-$E2FSPROGS_VERSION/version.h" \\\n'
                     '    > "$WORK/versions/e2fsprogs-version.h" || refuse \'SOURCE_VERSION e2fsprogs\'\n',
                     '  grep -Eq \'^#define[[:space:]]+E2FSPROGS_VERSION[[:space:]]+"%s"$\' "$WORK/versions/e2fsprogs-version.h" \\\n'
                     '    || refuse \'SOURCE_VERSION e2fsprogs\'\n' % re.escape(e2fsprogs)]:
            with self.subTest(line=line.split()[0:2]):
                self.assertIn(line, body)
        # Run last in step 1, after record-inputs, so a wrong release stops the build before anything is built.
        self.assertEqual([line.strip() for line in code(function('fetch_inputs')).splitlines()][-3:],
                         ['assemble record-inputs "$HERE/inputs.json" "$OUT/inputs" "$FACTS/inputs-verified.json"',
                          'check_source_versions', '}'])

    def test_free_space_is_checked_at_start_and_fails_closed(self):
        """Ruling S2-R81 m5: before any download, the file systems holding OUT and WORK must each have MIN_FREE_KIB
        free (16 GiB; the run holds about 10-11 GB at once, INFERENCE); the df output is kept in logs/ and anything
        unreadable refuses."""
        self.assertIn('  MIN_FREE_KIB=16777216\n', function('setup'))
        body = function('start')
        self.assertIn('  for dir in "$(dirname "$OUT")" "$(dirname "$WORK")"; do\n'
                      '    df -Pk -- "$dir" | tee -a "$OUT/logs/free-space.txt" \\\n'
                      "      | awk -v min=\"$MIN_FREE_KIB\" 'NR == 2 { ok = $4 ~ /^[0-9]+$/ && $4 + 0 >= min + 0 } "
                      "END { exit !(NR == 2 && ok) }' \\\n"
                      '      || refuse "FREE_SPACE (each needs $MIN_FREE_KIB KiB: logs/free-space.txt)"\n  done\n', body)
        self.assertBefore(body, 'install -d -m 0755 "$OUT"', 'df -Pk')
        self.assertBefore(code(BUILD_SH), 'df -Pk', 'fetch "$url"')

    def test_step_dispatcher_runs_only_the_nine_steps(self):
        """Ruling S2-R81 m6: `build.sh step NAME` runs NAME only if it is one of the nine steps the main sequence runs
        under unshare --net; anything else refuses before setup."""
        self.assertEqual([cmd.split()[5] for cmd in commands_after(BUILD_SH, 'fetch_inputs')], STEP_NAMES)
        self.assertEqual(main_commands()[:len(DISPATCHER)], DISPATCHER)
        allowed = next((line[:-len(') ;;')].split('|') for line in main_commands() if line.endswith(') ;;')), [])
        self.assertEqual(allowed, STEP_NAMES)
        self.assertBefore('\n'.join(main_commands()), '*) refuse "STEP $STEP";;', 'setup "$@"; "$STEP"; exit 0')

    def test_setup_accepts_exactly_the_epochs_the_build_record_accepts(self):
        """Ruling S2-R81 m8: setup refuses 0, a leading zero (which $((…)) would read as octal) and more than 13 digits
        before any download, as build_record would at step 10. The case patterns are matched here as the shell
        matches them (fnmatch: *, ? and [!…])."""
        line = next((line for line in function('setup').splitlines() if 'case "${SOURCE_DATE_EPOCH:-}" in' in line), '')
        patterns = (re.search(r' in (.*)\) refuse', line) or re.match('()', '')).group(1).split('|')
        patterns = [pattern.strip("'") for pattern in patterns]
        self.assertTrue(patterns)
        for value in ['', '0', '00', '0123', '01764633600', '1', '9', '10', '1764633600', '1' + '0' * 12, '1' + '0' * 13,
                      '12a', ' 1', '-1', '1e9', '+1', '1764633600\n']:
            with self.subTest(value=value):
                refused = any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)
                self.assertEqual(not refused, bool(re.fullmatch('[1-9][0-9]{0,12}', value)))

    # --- Task 18c: what finalize reads of the recipe (rulings S2-R82 N2, S2-R77 Q1/Q6) --------------------------
    def test_construct_step_keeps_the_mke2fs_it_ran(self):
        """Ruling S2-R82 N2: step 8 keeps the exact mke2fs binary construct ran as OUT/tools/mke2fs (assemble.RUN_TOOL),
        uploaded with the run directory, so finalize can pin the manifest's tool by its bytes (construct.json's
        toolSHA256 is the same file's). On failure only the admission report and logs/ are kept (unchanged)."""
        body = function('construct_image')
        self.assertIn('  local tool\n  tool=$(command -v mke2fs)\n', body)
        self.assertIn('--mke2fs "$tool" --manifest "$OUT/population-manifest.json" --record "$FACTS/construct.json"', body)
        self.assertBefore(body, 'assemble construct ', 'install -m 0644 "$tool" "$OUT/tools/mke2fs"')
        self.assertIn('  install -d -m 0755 "$OUT/tools"\n  install -m 0644 "$tool" "$OUT/tools/mke2fs"\n', body)
        self.assertEqual(getattr(assemble, 'RUN_TOOL', None), 'tools/mke2fs')
        keep = [step for step in steps() if step.get('uses', '').startswith('actions/upload-artifact@')]
        self.assertEqual([step.get('with', {}).get('path') for step in keep][:1],
                         ['${{ env.CONSTRUCT_ROOT }}/run-${{ matrix.replica }}'])

    def test_finalize_reads_the_payload_and_runtimes_as_populate_installs_them(self):
        """finalize's payload correspondence (assemble.payload_sources), the directories populate creates
        (POPULATE_DIRECTORIES, ROOT_ADDITIONS), the probe modules (GUEST_PROBE_FILES), the runtime tar names and roots,
        and the upstream prefixes are build.sh's own (its populate lines, read here by payload())."""
        expected = {installed: path.relative_to(ROOT).as_posix() for installed, path in payload().items() if path}
        files = [path.relative_to(ROOT).as_posix() for directory in ('guest', 'contracts', 'tests/guest', 'appliance')
                 for path in (ROOT / directory).iterdir() if path.is_file()] + ['package.json']
        sources = getattr(assemble, 'payload_sources', None)
        self.assertEqual(sources(files) if sources else None, expected)
        body = function('populate')
        directories = set()
        for line in re.findall(r'install -d -m 0755 -o 0 -g 0 ((?:"[^"]+" ?|\\\n\s*)+)', body):
            directories |= {word.replace('$POP', '').replace('$acc', '/opt/acceptance') for word in shlex.split(line.replace('\\\n', ' '))}
        self.assertEqual(directories, set(getattr(assemble, 'POPULATE_DIRECTORIES', ())) |
                         {path for path in getattr(assemble, 'ROOT_ADDITIONS', ()) if path != '/etc/resolv.conf'})
        self.assertIn('/etc/resolv.conf', getattr(assemble, 'ROOT_ADDITIONS', ()))
        self.assertIn('install -m 0644 -o 0 -g 0 /dev/null "$POP/etc/resolv.conf"', body)
        probes = re.search(r'install -m 0644 -o 0 -g 0 ((?:"\$TP/tests/guest/[a-z_]+\.py" )+)"\$acc/tests/guest/"', body)
        self.assertEqual(tuple(word.rpartition('/')[2] for word in shlex.split(probes.group(1))) if probes else (),
                         getattr(assemble, 'GUEST_PROBE_FILES', None))
        runtime = dict(re.findall(r'runtime_tar "\$acc/([a-z_/]+)" "\$OUT/(runtime/[a-z]+\.tar)"', body))
        self.assertEqual({'/opt/acceptance/' + tree: name for tree, name in runtime.items()},
                         {getattr(assemble, 'RUNTIME_ROOTS', {}).get(id): name
                          for id, name in getattr(assemble, 'RUN_RUNTIMES', {}).items()})
        upstream = getattr(assemble, 'RUNTIME_UPSTREAM', {})
        self.assertIn('cp -a "$WORK/node/%s." "$acc/runtime/node/"' % upstream.get('node', (('', '', ''),))[0][1], body)
        self.assertIn('cp -a "$WORK/chromium/%s." "$acc/runtime/chromium/"' % upstream.get('chromium', (('', '', ''),))[0][1], body)
        self.assertEqual([(id, strip, add) for id, strip, add in upstream.get('playwright', ())],
                         [('playwright', 'package/', 'playwright/'), ('playwright-core', 'package/', 'playwright-core/')])
        self.assertIn('-C "$acc/node_modules/playwright" --strip-components=1', body)
        self.assertEqual(getattr(assemble, 'RUN_ROOTFS', None), 'rootfs.tar')
        self.assertIn('"$OUT/rootfs.tar"', function('normalize_base'))


if __name__ == '__main__':
    unittest.main()
