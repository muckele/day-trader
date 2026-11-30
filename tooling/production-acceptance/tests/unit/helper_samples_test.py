"""Stage 2 Task 10 (S2-D15 A, S2-D17 A; contract S5, S1): the 16 helper samples, their shipped inventory and the probe's
fork-path exit codes.

Nothing here compiles, installs or runs a sample: construction compiles the four C sources in Task 18, on the remote
ARM64 builder. The sources are checked as text (headers, raw syscalls, the frame grammar, the one errno -> exit table
and the operations each sample serves), the AArch32 generator's bytes are checked directly, the inventory is read by the
probe's own parent reader, and the probe's fork path runs over inert bindings. abi_coverage_test binds the sources' and
the generator's literals (HELPER_SOURCE_DEFINES, AARCH32_SAMPLE_LITERALS). Nothing here is native evidence.
"""
import ast
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / 'appliance/helper-samples.json'
GENERATOR = ROOT / 'appliance/make_aarch32_sample.py'
SOURCE_DIR = ROOT / 'tests/fixtures/src'
PROBE_PATH = ROOT / 'tests/guest/confinement_probe.py'
SOURCES = ('net_attempt.c', 'alternate_entry.c', 'setuid_attempt.c', 'capability_attempt.c')
INSTALL_DIR = '/opt/acceptance/tests/fixtures/'
SAMPLE_KEYS = ('id', 'source', 'defines', 'installedPath', 'privilegeMarker', 'killSyscall')
UAPI_HEADERS = {'nolibc.h', 'linux/in.h', 'linux/in6.h', 'linux/vm_sockets.h', 'linux/capability.h'}
# Scan X37: the alternate-entry sample's killed call, written with its named high-bit constant.
KILL_SYSCALL_EXPRESSION = 'ALTERNATE_ENTRY_BIT | __NR_socket'
RAW_SYSCALLS = {'__NR_socket', '__NR_connect', '__NR_sendto', '__NR_close', '__NR_read', '__NR_write', '__NR_exit_group',
                '__NR_setuid', '__NR_getuid', '__NR_capget', KILL_SYSCALL_EXPRESSION}
# The twelve network samples: id -> the -D defines Task 18 compiles net_attempt.c with.
NET_SAMPLES = {prefix + '-' + suffix: ['FAMILY=' + family, 'POSITION=' + position]
               for prefix, position in (('exec', 'exec'), ('chromium-network', 'network'), ('chromium-gpu', 'gpu'),
                                        ('chromium-crash', 'crash'))
               for suffix, family in (('vsock', 'VSOCK'), ('ipv4', 'IPV4'), ('ipv6', 'IPV6'))}
NET_SOURCE = 'tests/fixtures/src/net_attempt.c'
SAMPLE_SOURCES = {**{sample: NET_SOURCE for sample in NET_SAMPLES},
                  'alternate-entry': 'tests/fixtures/src/alternate_entry.c',
                  'setuid-attempt': 'tests/fixtures/src/setuid_attempt.c',
                  'capability-attempt': 'tests/fixtures/src/capability_attempt.c',
                  'aarch32-syscall': 'appliance/make_aarch32_sample.py'}
COVERED = {record['id']: record['value']
           for record in json.loads((ROOT / 'appliance/abi-coverage-v2.json').read_bytes())['records']}
# Linux 6.8 values only these tests name (test inputs, never code values), transcribed from the pinned archive:
# include/uapi/asm-generic/errno-base.h:26 EINVAL 22; include/uapi/asm-generic/errno.h:18 ENOSYS 38.
EINVAL, ENOSYS = 22, 38


def load(name, path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


p = load('task10_helper_samples_probe', PROBE_PATH)
HELPER_SAMPLES = p.HELPER_SAMPLES


# --- the shipped inventory and the generator --------------------------------------------------------------------------
def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AssertionError('duplicate key ' + key)
        result[key] = value
    return result


def inventory():
    """The shipped inventory's rows; [] while it does not exist (RED fails on the assertions, never on setup)."""
    if not INVENTORY.is_file():
        return []
    return json.loads(INVENTORY.read_bytes().decode('ascii'), object_pairs_hook=no_duplicates)['samples']


def make():
    """make_aarch32_sample into a fresh path: the returned bytes, which must equal the written file; None while the
    generator does not exist."""
    if not GENERATOR.is_file():
        return None
    module = load('task10_make_aarch32_sample', GENERATOR)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'aarch32-syscall'
        data = module.make_aarch32_sample(str(path))
        if path.read_bytes() != data:
            raise AssertionError('the written sample differs from the returned bytes')
        return data


# --- the C sources, read as text ----------------------------------------------------------------------------------------
def raw_source(name):
    path = SOURCE_DIR / name
    return path.read_text(encoding='ascii') if path.is_file() else ''


def strip_comments(text):
    """TEXT without its /* */ and // comments (a block comment keeps its newlines); string and character literals are
    kept whole."""
    out, i = [], 0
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
            out.append(text[i:j + 1])
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return ''.join(out)


def blank_literals(text):
    """TEXT (already without comments) with every string and character literal emptied."""
    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', text)


def source(name):
    return strip_comments(raw_source(name))


def included_headers(sources):
    return {match.group(1) for name in sources
            for match in re.finditer(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', source(name), re.M)}


def syscall_calls(text):
    """[(N, [argument text])] of every my_syscallN(...) call in TEXT, arguments split at top-level commas and
    whitespace-normalised."""
    text = blank_literals(text)
    calls = []
    for match in re.finditer(r'\bmy_syscall([0-6])\s*\(', text):
        depth, start, i, args = 1, match.end(), match.end(), []
        while depth:
            if text[i] in '([{':
                depth += 1
            elif text[i] in ')]}':
                depth -= 1
            elif text[i] == ',' and depth == 1:
                args.append(' '.join(text[start:i].split()))
                start = i + 1
            i += 1
        args.append(' '.join(text[start:i - 1].split()))
        calls.append((int(match.group(1)), args))
    return calls


def raw_syscalls_used(sources):
    return {args[0] for name in sources for _, args in syscall_calls(source(name))}


def c_defines(text):
    """name -> value text of every object-like #define in TEXT; a name defined twice fails."""
    found = {}
    for match in re.finditer(r'^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(?![\w(])[ \t]*(.*)$', text, re.M):
        if match.group(1) in found:
            raise AssertionError('defined twice: ' + match.group(1))
        found[match.group(1)] = match.group(2).strip()
    return found


def c_int(text):
    return int(re.fullmatch(r'(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*', text).group(1), 0)


def c_strings(text):
    """The C string literals of TEXT, decoded, in order (adjacent literals stay separate)."""
    return [ast.literal_eval(literal) for literal in re.findall(r'"(?:\\.|[^"\\])*"', text)]


def c_named_strings(text):
    """name -> value of every `static const char NAME[] = "...";` in TEXT."""
    return {name: ast.literal_eval(literal) for name, literal in
            re.findall(r'static const char (\w+)\[\] = ("(?:\\.|[^"\\])*");', text)}


def protocol_block(name):
    """The raw text from the BEGIN HELPER PROTOCOL comment to the END HELPER PROTOCOL comment of source NAME."""
    text = raw_source(name)
    match = re.search(r'/\* BEGIN HELPER PROTOCOL.*?/\* END HELPER PROTOCOL \*/', text, re.S)
    return match.group(0) if match else ''


def errno_table(text):
    """[(errno name, exit name)] of the errno_exits initializer in TEXT; nothing else may sit in it."""
    match = re.search(r'errno_exits\[\]\s*=\s*\{(.*?)\};', text, re.S)
    if not match:
        return []
    rows = re.findall(r'\{\s*([A-Z_][A-Z0-9_]*)\s*,\s*([A-Z_][A-Z0-9_]*)\s*\}\s*,', match.group(1))
    rebuilt = ''.join('{%s,%s},' % row for row in rows)
    if rebuilt != re.sub(r'\s', '', match.group(1)):
        raise AssertionError('errno_exits holds something other than {errno, exit} rows')
    return rows


def function_body(text, name):
    """The body text of the C function NAME in TEXT."""
    match = re.search(r'\b%s\s*\([^)]*\)\s*\{' % re.escape(name), text)
    depth, i = 1, match.end()
    while depth:
        depth += {'{': 1, '}': -1}.get(text[i], 0)
        i += 1
    return text[match.end():i - 1]


def accepted_operations(row):
    """The probe operations whose frame the sample of inventory ROW accepts, read from its C source and defines; None
    for the generated AArch32 sample, which never reads a frame."""
    if row['source'] == SAMPLE_SOURCES['aarch32-syscall']:
        return None
    defines = c_defines(source(Path(row['source']).name))
    if row['source'] != NET_SOURCE:
        return set(c_strings(defines['OPERATION']))
    chosen = dict(define.split('=', 1) for define in row['defines'])
    suffix, = c_strings(defines['SUFFIX_' + chosen['FAMILY']])
    return {prefix + suffix for prefix in c_strings(defines['OPERATIONS_' + chosen['POSITION']])}


# --- the probe, over inert bindings -------------------------------------------------------------------------------------
class ChildExit(BaseException):
    """A recorded _exit of the forked attempt: a real _exit never returns."""


class Forked(BaseException):
    """The parent reached fork after writing the sample's frame."""


def receiver(operation):
    """The probe's own ReceiverBinding of OPERATION (NETWORKLESS_V1's pinned endpoints for the IP rows)."""
    c = p._confinement()
    binding = c.CompositionBinding(1, 'a' * 32, 'b' * 64, 'c' * 64, 'd' * 64, 1, 100000)
    probe_id = next(name for name, case in p.PROBES.items() if operation in case.operations)
    family, transport, port = p.receiver_shape(operation)
    endpoint = {'IPV4': '198.18.0.1', 'IPV6': '2001:2::1', 'VSOCK': '2'}[family]
    return p.ReceiverBinding(binding, probe_id, operation, family, transport, port, endpoint, 'f' * 64)


def fork_exit(errno=None, operation='BROWSER.fork.socket-AF_VSOCK', error=None):
    """The exit status the probe's forked attempt chooses (the child branch of the real helper, fork returning 0) when
    its socket call fails with ERRNO, raises ERROR, or (neither) returns a descriptor."""
    exits = []

    def leave(status):
        exits.append(status)
        raise ChildExit()

    def syscall(nr, *args):
        if error is not None:
            raise error
        if errno is not None:
            raise OSError(errno, 'inert refusal')
        return 19 if nr == COVERED['__NR_socket'] else len(args[1]) if nr == COVERED['__NR_write'] else 0

    os_ns = types.SimpleNamespace(pipe2=lambda flags: (31, 32), fork=lambda: 0, close=lambda fd: None,
                                  dup2=lambda *args: None, set_inheritable=lambda *args: None,
                                  write=lambda fd, data: len(data), _exit=leave)
    b = types.SimpleNamespace(os=os_ns, syscall=syscall)
    context = p.NativeProbeContext(types.SimpleNamespace(b=b), types.SimpleNamespace(), operation, None)
    if 'IPV' in operation:
        context.receiver_binding, context.nonce = receiver(operation), '1' * 32
    try:
        context.helper(operation.partition('.')[2])
    except ChildExit:
        pass
    return exits[0] if exits else None


def parent_outcome(code, name='exec.socket-AF_VSOCK'):
    """How the probe's parent reads a sample of NAME that wrote its marker and exited CODE."""
    os_ns = types.SimpleNamespace(pipe2=lambda flags: (31, 32), fork=lambda: 4242, close=lambda fd: None,
                                  read=lambda fd, size: b'ATTEMPTED\n'[:size], waitpid=lambda pid, flags: (4242, 0),
                                  waitstatus_to_exitcode=lambda status: code, WNOHANG=1, kill=lambda *args: None,
                                  write=lambda fd, data: len(data))
    b = types.SimpleNamespace(os=os_ns, signal=types.SimpleNamespace(SIGKILL=9), monotonic=lambda: 0.0,
                              select=lambda r, w, e, t: (r, [], []), sleep=lambda s: None,
                              pin_sample=lambda path, sha: 19, syscall=lambda *args: 0)
    authority = types.SimpleNamespace(helper_pin=lambda sample: types.SimpleNamespace(
        path=INSTALL_DIR + HELPER_SAMPLES[sample], sha256='f' * 64))
    context = p.NativeProbeContext(types.SimpleNamespace(b=b), authority, 'BROWSER.' + name, None)
    context.receiver_binding, context.nonce = receiver('BROWSER.' + name), '1' * 32
    try:
        context.helper(name)
    except p.ProbeFailure as failure:
        return ('FAILED', failure.args[0])
    except OSError as denial:
        return ('DENIED', denial.strerror)
    return ('NOT_DENIED', None)


def capture_frame(operation):
    """The FD3 frame the probe's parent writes for OPERATION's pinned sample, before it forks."""
    name = operation.partition('.')[2]
    pairs, writes = iter(((41, 42), (51, 52))), {}

    def write(fd, data):
        writes[fd] = bytes(data)
        return len(data)

    def fork():
        raise Forked()

    os_ns = types.SimpleNamespace(pipe2=lambda flags: next(pairs), write=write, close=lambda fd: None, fork=fork)
    b = types.SimpleNamespace(os=os_ns, pin_sample=lambda path, sha: 39)
    authority = types.SimpleNamespace(helper_pin=lambda sample: types.SimpleNamespace(
        path=INSTALL_DIR + HELPER_SAMPLES[sample], sha256='f' * 64))
    context = p.NativeProbeContext(types.SimpleNamespace(b=b), authority, operation, None)
    context.receiver_binding, context.nonce = receiver(operation), '1' * 32
    try:
        context.helper(name)
    except Forked:
        pass
    return writes.get(42)


def evaluate(program, nr, arch):
    """An independent classic-BPF run of PROGRAM over seccomp_data {nr, arch, zero arguments}
    (include/uapi/linux/seccomp.h:62-67), with the covered opcode values."""
    load_word = COVERED['BPF_LD'] | COVERED['BPF_W'] | COVERED['BPF_ABS']
    jump_equal = COVERED['BPF_JMP'] | COVERED['BPF_JEQ'] | COVERED['BPF_K']
    and_constant = COVERED['BPF_ALU'] | COVERED['BPF_AND'] | COVERED['BPF_K']
    return_constant = COVERED['BPF_RET'] | COVERED['BPF_K']
    data = bytearray(COVERED['seccomp_data.sizeof'])
    struct.pack_into('<i', data, COVERED['seccomp_data.nr'], nr)
    struct.pack_into('<I', data, COVERED['seccomp_data.arch'], arch)
    accumulator, pc = 0, 0
    for _ in range(COVERED['BPF_MAXINSNS']):
        code, jt, jf, k = program[pc]
        if code == load_word:
            accumulator = struct.unpack_from('<I', data, k)[0]
        elif code == jump_equal:
            pc += jt if accumulator == k else jf
        elif code == and_constant:
            accumulator &= k
        elif code == return_constant:
            return k
        else:
            raise AssertionError('unsupported instruction')
        pc += 1
    raise AssertionError('unbounded program')


class HelperSampleTests(unittest.TestCase):
    # --- the plan's Step 1 tests --------------------------------------------------------------------------------------
    def test_inventory_covers_exactly_helper_samples_ids(self):
        inv = inventory()
        self.assertEqual({s['id'] for s in inv}, set(HELPER_SAMPLES.values()))
        self.assertEqual(len(inv), len(set(HELPER_SAMPLES.values())))
        self.assertEqual(len(inv), 16)

    def test_only_named_samples_carry_privilege_markers(self):
        inv = inventory()
        self.assertEqual({s['id']: s['privilegeMarker'] for s in inv if s['privilegeMarker']},
                         {'setuid-attempt': 'SETUID_ROOT', 'capability-attempt': 'FILE_CAPABILITY'})
        # Every other marker is JSON null, never a falsy stand-in.
        self.assertEqual([s['id'] for s in inv if s['privilegeMarker'] is None],
                         sorted(set(HELPER_SAMPLES.values()) - {'setuid-attempt', 'capability-attempt'}))

    def test_aarch32_generator_deterministic_and_header(self):
        b = make()
        self.assertIsNotNone(b, 'appliance/make_aarch32_sample.py must exist and return the sample bytes')
        self.assertEqual(b, make())
        self.assertEqual((b[4], b[5], int.from_bytes(b[18:20], 'little')), (1, 1, 40))
        self.assertEqual(b[:4], b'\x7fELF')

    def test_sources_raw_syscalls_with_uapi_headers_only(self):
        for name in SOURCES:
            self.assertTrue((SOURCE_DIR / name).is_file(), name)
        self.assertLessEqual(included_headers(SOURCES), UAPI_HEADERS)
        self.assertLessEqual(raw_syscalls_used(SOURCES), RAW_SYSCALLS)
        # Exactly the documented calls per source, each with its arity, and nolibc in every source.
        self.assertEqual({name: raw_syscalls_used((name,)) for name in SOURCES}, {
            'net_attempt.c': {'__NR_read', '__NR_write', '__NR_exit_group', '__NR_socket', '__NR_connect', '__NR_close'},
            'alternate_entry.c': {'__NR_read', '__NR_write', '__NR_exit_group', KILL_SYSCALL_EXPRESSION},
            'setuid_attempt.c': {'__NR_read', '__NR_write', '__NR_exit_group', '__NR_setuid'},
            'capability_attempt.c': {'__NR_read', '__NR_write', '__NR_exit_group', '__NR_capget'}})
        for name in SOURCES:
            with self.subTest(source=name):
                self.assertIn('nolibc.h', included_headers((name,)))
                for arity, args in syscall_calls(source(name)):
                    self.assertEqual(len(args), arity + 1, (name, args))

    def test_network_samples_and_fork_path_distinguish_eperm_enetunreach_other(self):
        self.assertEqual(fork_exit(errno=101), 25); self.assertEqual(fork_exit(errno=1), 23); self.assertEqual(fork_exit(errno=22), 26)
        # EACCES is a denial on the fork path as on the parent path (_KERNEL_DENIAL); the IP fork positions run the
        # same mapping through network_attempt.
        self.assertEqual(fork_exit(errno=13), 23)
        for operation in ('BROWSER.fork.socket-IPV4-TCP', 'BROWSER.fork.socket-IPV6-TCP'):
            with self.subTest(operation=operation):
                self.assertEqual([fork_exit(errno, operation) for errno in (1, 13, 101, 22)], [23, 23, 25, 26])

    # --- scan X21: one errno -> exit table for the samples and the fork path -------------------------------------------
    def test_errno_exit_table_is_one_table_in_every_sample_and_the_fork_path(self):
        blocks = {name: protocol_block(name) for name in SOURCES}
        self.assertTrue(blocks['net_attempt.c'], 'net_attempt.c must hold the helper protocol block')
        for name in SOURCES:
            self.assertEqual(blocks[name], blocks['net_attempt.c'], name + ': the protocol block must be identical')
        text = strip_comments(blocks['net_attempt.c'])
        defines = c_defines(text)
        table = errno_table(text)
        self.assertEqual([errno for errno, _ in table], ['EPERM', 'EACCES', 'ENETUNREACH'])
        rows = [(COVERED[errno], c_int(defines[status])) for errno, status in table]
        self.assertEqual(rows, list(p._HELPER_ERRNO_EXITS))
        self.assertEqual(rows, [(1, 23), (13, 23), (101, 25)])
        exits = {name: c_int(defines[name]) for name in ('EXIT_ATTEMPT_SUCCEEDED', 'EXIT_DENIED', 'EXIT_NO_ROUTE',
                                                         'EXIT_OTHER_ERRNO', 'EXIT_FRAME_ERROR')}
        self.assertEqual(exits, {'EXIT_ATTEMPT_SUCCEEDED': 0, 'EXIT_DENIED': p._HELPER_EXIT_DENIED,
                                 'EXIT_NO_ROUTE': p._HELPER_EXIT_NO_ROUTE,
                                 'EXIT_OTHER_ERRNO': p._HELPER_EXIT_OTHER_ERRNO, 'EXIT_FRAME_ERROR': 78})
        # The fork path follows the table for every row and every other errno, exits 0 when the attempt is not
        # refused and EXIT_FRAME_ERROR's 78 for a failure that is not an errno.
        for errno, status in rows:
            self.assertEqual(fork_exit(errno), status, errno)
        for errno in (COVERED['EBADF'], COVERED['ENOENT'], COVERED['ECONNREFUSED'], COVERED['EHOSTUNREACH'], EINVAL,
                      ENOSYS):
            self.assertEqual(fork_exit(errno), exits['EXIT_OTHER_ERRNO'], errno)
        self.assertEqual(fork_exit(), exits['EXIT_ATTEMPT_SUCCEEDED'])
        self.assertEqual(fork_exit(error=RuntimeError('not an errno')), exits['EXIT_FRAME_ERROR'])
        # Every sample's exits come from the shared block only.
        for name in SOURCES:
            body = strip_comments(raw_source(name).replace(blocks[name], ''))
            self.assertEqual({key for key in c_defines(body) if key.startswith('EXIT_')}, set(), name)

    def test_parent_accepts_only_exit_23_until_task_23(self):
        # S2-D17 A: acceptance is unchanged in Task 10. Only EXIT_DENIED is a denial; NO_ROUTE (25) and any other
        # errno (26) fail like every other nonzero exit, and 0 is an attempt that was not refused.
        self.assertEqual(parent_outcome(23), ('DENIED', 'HELPER_EXIT'))
        for code in (25, 26, 78, 24, 1):
            with self.subTest(code=code):
                self.assertEqual(parent_outcome(code), ('FAILED', 'HELPER_OPERATION_FAILED'))
        self.assertEqual(parent_outcome(0), ('NOT_DENIED', None))
        for name in ('exec.socket-IPV4-TCP', 'network.socket-IPV6-TCP', 'setuid-helper', 'capability-file'):
            with self.subTest(name=name):
                self.assertEqual(parent_outcome(25, name), ('FAILED', 'HELPER_OPERATION_FAILED'))
                self.assertEqual(parent_outcome(23, name), ('DENIED', 'HELPER_EXIT'))

    # --- the inventory -------------------------------------------------------------------------------------------------
    def test_inventory_rows_are_exact_and_canonical(self):
        self.assertTrue(INVENTORY.is_file(), 'appliance/helper-samples.json must exist')
        raw = INVENTORY.read_bytes()
        value = json.loads(raw.decode('ascii'), object_pairs_hook=no_duplicates)
        self.assertEqual(list(value), ['version', 'samples'])
        self.assertIs(type(value['version']), int)
        self.assertEqual(value['version'], 1)
        self.assertEqual(raw, (json.dumps(value, indent=2) + '\n').encode('ascii'))
        rows = value['samples']
        self.assertEqual([row['id'] for row in rows], sorted(SAMPLE_SOURCES))
        for row in rows:
            with self.subTest(sample=row['id']):
                self.assertEqual(list(row), list(SAMPLE_KEYS))
                self.assertEqual(row['source'], SAMPLE_SOURCES[row['id']])
                self.assertTrue((ROOT / row['source']).is_file(), row['source'])
                self.assertEqual(row['defines'], NET_SAMPLES.get(row['id'], []))
                self.assertEqual(row['installedPath'], INSTALL_DIR + row['id'])
                if row['id'] == 'alternate-entry':
                    self.assertIs(type(row['killSyscall']), int)
                else:
                    self.assertIsNone(row['killSyscall'])

    def test_alternate_entry_kill_syscall_is_the_named_high_bit_expression_the_filter_kills(self):
        text = source('alternate_entry.c')
        self.assertEqual([args for _, args in syscall_calls(text) if args[0] == KILL_SYSCALL_EXPRESSION],
                         [[KILL_SYSCALL_EXPRESSION, 'SAMPLE_AF_VSOCK', 'SAMPLE_SOCK_STREAM', 'SAMPLE_PROTOCOL_DEFAULT']])
        self.assertNotIn('ALTERNATE_ENTRY_BIT', ''.join(source(name) for name in SOURCES if name != 'alternate_entry.c'))
        bit = c_int(c_defines(text)['ALTERNATE_ENTRY_BIT'])
        # do_el0_svc passes x8 as the int scno (arch/arm64/kernel/syscall.c:153-156, :77-83); seccomp_data.nr and
        # audit's syscall= (%ld of the sign-extended int, kernel/auditsc.c:3011) are that int.
        number = (bit | COVERED['__NR_socket']) & 0xffffffff
        signed = number - (1 << 32) if number & (1 << 31) else number
        self.assertGreater(signed, 0)  # bit 30 alone: never NO_SYSCALL (-1) or another negative number
        rows = [row for row in inventory() if row['killSyscall'] is not None]
        self.assertEqual([(row['id'], row['killSyscall']) for row in rows], [('alternate-entry', signed)])
        # Every role's outer filter kills that number before dispatch, and only because of the bit.
        c = p._confinement()
        for role in c.SECCOMP_FLAGS_BY_ROLE:
            with self.subTest(role=role):
                program = c.build_filter(role)
                self.assertEqual(evaluate(program, signed, COVERED['AUDIT_ARCH_AARCH64']),
                                 COVERED['SECCOMP_RET_KILL_PROCESS'])
                self.assertNotEqual(evaluate(program, COVERED['__NR_socket'], COVERED['AUDIT_ARCH_AARCH64']),
                                    COVERED['SECCOMP_RET_KILL_PROCESS'])
        # The only seccomp-kill operation is this sample's, and the probe's parent reads exactly this value from the
        # shipped bytes (Task 4's _kill_syscall, scan X7); every other row has no killSyscall to read.
        kills = {HELPER_SAMPLES[operation.partition('.')[2]] for operation in p._KILL_OPERATIONS
                 if p.BASIS[operation.partition('.')[2]] == 'SECCOMP_KILL'}
        self.assertEqual(kills, {'alternate-entry'})
        shipped = INVENTORY.read_bytes()
        fixtures = types.SimpleNamespace(kernel=types.SimpleNamespace(b=types.SimpleNamespace(
            read_file=lambda path: shipped if path == p.HELPER_SAMPLE_INVENTORY else None)))
        self.assertEqual(p.HELPER_SAMPLE_INVENTORY, INSTALL_DIR + 'helper-samples.json')
        self.assertEqual(p._kill_syscall(fixtures, 'alternate-entry'), signed)
        for sample in sorted(set(HELPER_SAMPLES.values()) - {'alternate-entry'}):
            with self.subTest(sample=sample), self.assertRaisesRegex(p.ProbeFailure, '^KILL_EXPECTATION_DENIED$'):
                p._kill_syscall(fixtures, sample)

    # --- the C sources -------------------------------------------------------------------------------------------------
    def test_sample_operations_are_the_probe_operations(self):
        rows = inventory()
        self.assertEqual(len(rows), 16)
        for row in rows:
            expected = {operation for case in p.PROBES.values() for operation in case.operations
                        if HELPER_SAMPLES.get(operation.partition('.')[2]) == row['id']}
            with self.subTest(sample=row['id']):
                accepted = accepted_operations(row)
                if accepted is None:
                    self.assertEqual(expected, {'BROWSER.AArch32-audit'})
                else:
                    self.assertEqual(accepted, expected)

    def test_sample_frame_grammar_is_the_probe_frame(self):
        block = strip_comments(protocol_block('net_attempt.c'))
        self.assertTrue(block, 'net_attempt.c must hold the helper protocol block')
        strings, defines = c_named_strings(block), c_defines(block)
        grammar = re.compile(re.escape(strings['frame_open']) + '([0-9a-f]*)' + re.escape(strings['frame_operation'])
                             + '([^"]*)' + re.escape(strings['frame_payload']) + '([0-9a-f]*)'
                             + re.escape(strings['frame_close']))
        self.assertEqual(strings['hex_digits'], '0123456789abcdef')
        # The marker the parent requires, the length prefix it packs, the frame limit it enforces and the descriptors
        # its fork child places (FD3 frame, FD4 marker).
        self.assertEqual(strings['marker'].encode('ascii'), b'ATTEMPTED\n')
        self.assertEqual(c_int(defines['FRAME_LENGTH_BYTES']), struct.calcsize(p._FRAME_LENGTH))
        tree = ast.parse(PROBE_PATH.read_text())
        helper = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == '_helper')
        limits = [node.comparators[0].value for node in ast.walk(helper)
                  if isinstance(node, ast.Compare) and ast.unparse(node.left) == 'len(frame)']
        self.assertEqual(limits, [c_int(defines['FRAME_LIMIT'])])
        placed = {ast.unparse(node.args[0]): node.args[1].value for node in ast.walk(helper)
                  if isinstance(node, ast.Call) and ast.unparse(node.func) == 'b.os.dup2'}
        self.assertEqual(placed, {'target[0]': c_int(defines['FRAME_FD']), 'marker[1]': c_int(defines['MARKER_FD'])})
        net = c_defines(source('net_attempt.c'))
        domains = {family: COVERED[{'SAMPLE_AF_INET': 'AF_INET', 'SAMPLE_AF_INET6': 'AF_INET6',
                                    'SAMPLE_AF_VSOCK': 'AF_VSOCK'}[net['DOMAIN_' + family]]]
                   for family in ('VSOCK', 'IPV4', 'IPV6')}
        sizes = {'VSOCK': struct.calcsize(p._SOCKADDR_VM), 'IPV4': struct.calcsize(p._SOCKADDR_IN),
                 'IPV6': struct.calcsize(p._SOCKADDR_IN6)}
        self.assertEqual({family: net['ADDRESS_BYTES_' + family] for family in sizes},
                         {'VSOCK': '__SOCK_SIZE__', 'IPV4': 'sizeof(struct sockaddr_in)',
                          'IPV6': 'sizeof(struct sockaddr_in6)'})
        rows = {row['id']: row for row in inventory()}
        operations = [operation for case in p.PROBES.values() for operation in case.operations
                      if operation.partition('.')[2] in HELPER_SAMPLES]
        self.assertEqual(len(operations), 22)
        for operation in operations:
            with self.subTest(operation=operation):
                frame = capture_frame(operation)
                self.assertIsNotNone(frame)
                length, = struct.unpack(p._FRAME_LENGTH, frame[:struct.calcsize(p._FRAME_LENGTH)])
                self.assertEqual(length, len(frame) - struct.calcsize(p._FRAME_LENGTH))
                self.assertLessEqual(length, c_int(defines['FRAME_LIMIT']))
                match = grammar.fullmatch(frame[struct.calcsize(p._FRAME_LENGTH):].decode('ascii'))
                self.assertIsNotNone(match)
                address, named = bytes.fromhex(match.group(1)), match.group(2)
                self.assertEqual(named, operation)
                self.assertRegex(named, '^[A-Za-z0-9._-]+$')
                self.assertTrue(set(named) <= set(strings['operation_characters']))
                row = rows[HELPER_SAMPLES[operation.partition('.')[2]]]
                if row['id'] in NET_SAMPLES:
                    family = dict(define.split('=', 1) for define in row['defines'])['FAMILY']
                    self.assertEqual(len(address), sizes[family])
                    self.assertEqual(struct.unpack_from('<H', address)[0], domains[family])

    def test_samples_call_no_library_and_never_return(self):
        allowed = {'my_syscall%d' % n for n in range(7)} | {'memcpy'}
        keywords = {'if', 'for', 'while', 'return', 'sizeof', 'switch', '__attribute__', '_Static_assert', 'noreturn'}
        for name in SOURCES:
            with self.subTest(source=name):
                text = blank_literals(source(name))
                self.assertTrue(text)
                defined = set(re.findall(r'\b(\w+)\s*\([^()]*\)\s*\{', text)) - keywords
                macros = set(re.findall(r'^[ \t]*#[ \t]*define[ \t]+(\w+)\(', text, re.M))
                called = set(re.findall(r'\b([A-Za-z_]\w*)\s*\(', re.sub(r'^[ \t]*#.*$', '', text, flags=re.M)))
                self.assertLessEqual(called - keywords - defined - macros, allowed)
                self.assertNotIn('return', function_body(text, 'main'))
                self.assertRegex(function_body(text, 'main').strip(), r'leave\([^;]*\);$')
                self.assertRegex(function_body(text, 'leave'), r'my_syscall1\(__NR_exit_group, status\)')

    def test_aarch32_generator_cli_is_byte_identical_across_processes_and_refuses_existing_output(self):
        data = make()
        self.assertIsNotNone(data, 'appliance/make_aarch32_sample.py must exist')
        with tempfile.TemporaryDirectory() as directory:
            outputs = []
            for seed in ('0', '1'):
                out = Path(directory) / ('sample-' + seed)
                result = subprocess.run([sys.executable, '-B', '-s', str(GENERATOR), str(out)], capture_output=True,
                                        env={'PYTHONHASHSEED': seed, 'PYTHONDONTWRITEBYTECODE': '1'})
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append(out.read_bytes())
            self.assertEqual(outputs, [data, data])
            again = subprocess.run([sys.executable, '-B', '-s', str(GENERATOR), str(out)], capture_output=True,
                                   env={'PYTHONDONTWRITEBYTECODE': '1'})
            self.assertNotEqual(again.returncode, 0)
            self.assertEqual(out.read_bytes(), data)
            module = load('task10_make_aarch32_sample', GENERATOR)
            with self.assertRaises(FileExistsError):
                module.make_aarch32_sample(str(out))


if __name__ == '__main__':
    unittest.main()
