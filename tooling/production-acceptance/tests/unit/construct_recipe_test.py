"""Stage 2 Task 18a: the construction recipe's Python half (contract S5; rulings S2-R76, S2-R77).

The kernel fragment, the empty initramfs, the checks build.sh calls on tool output (.config, ELF, .pyc, ldd, debugfs),
construct's population manifest and fixed mke2fs argv, the build record, and compare-builds over COMPARISON_SCOPE.
Every input is a small synthetic fixture: no Linux tool, image tool, network or download is used, and build.sh is
never run (Task 18b adds its text tests to this file)."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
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


# --- debugfs fixtures (INFERENCE formats; contract S5) -------------------------------------------------------------
LS = ('debugfs: ls -p "/"\n'
      '/2/040755/0/0/.//\n/2/040755/0/0/..//\n/11/040700/0/0/lost+found//\n/12/040755/0/0/etc//\n'
      '/14/120777/0/0/bin/7/\n/15/100755/0/0/cap/{cap}/\n'
      'debugfs: ls -p "/lost+found"\n/11/040700/0/0/.//\n/2/040755/0/0/..//\n'
      'debugfs: ls -p "/etc"\n/12/040755/0/0/.//\n/2/040755/0/0/..//\n/13/100644/0/0/resolv.conf/0/\n')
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
            'checks/pyc.json': {'version': 1}, 'checks/ldd.json': {'version': 1}}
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

    def test_debugfs_listing_from_the_raw_outputs(self):
        """INFERENCE formats (contract S5): ls -p lines, ea_list lines and the -f echo; any other line is refused."""
        cap = b'capability program'
        listing = json.loads(checks.debugfs_listing(LS.format(cap=len(cap)).encode(), EA.encode(), _tar(self.root, contents_tar())))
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
                            '  user.note (4) = "a\\001bc"\n')
        quoted_rows = json.loads(checks.debugfs_listing(LS.format(cap=len(cap)).encode(), quoted.encode(),
                                                        _tar(self.root, contents_tar())))['entries']
        self.assertEqual(next(e for e in quoted_rows if e['path'] == '/cap')['xattrs'],
                         {'user.note': {'length': 4, 'sha256': hashlib.sha256(b'a\x01bc').hexdigest()}})
        ls_ok, ea_ok = LS.format(cap=len(cap)), EA
        bad = [('stray line', ls_ok + 'hello\n', ea_ok, contents_tar(), 'DEBUGFS_FORMAT'),
               ('missing section', ls_ok.replace('debugfs: ls -p "/lost+found"\n/11/040700/0/0/.//\n/2/040755/0/0/..//\n',
                                                 ''), ea_ok, contents_tar(), 'DEBUGFS_FORMAT'),
               ('missing ea section', ls_ok, ea_ok.replace('debugfs: ea_list "/bin"\n', ''), contents_tar(),
                'DEBUGFS_FORMAT'),
               ('length mismatch', ls_ok, ea_ok.replace('(20)', '(21)'), contents_tar(), 'DEBUGFS_FORMAT'),
               # Review m1: an attribute whose value debugfs does not print cannot be fully read, so it is refused.
               ('value not printed', ls_ok, ea_ok.replace('  security.capability (20) = 01 00 00 02 00 20 00 00 00 00 00 00 '
                                                          '00 00 00 00 00 00 00 00 \n', '  security.capability (20)\n'),
                contents_tar(), 'DEBUGFS_XATTR_UNREAD'),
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


if __name__ == '__main__':
    unittest.main()
