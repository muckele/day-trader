"""Stage 2 Task 10 (S2-D15 A, S2-D17 A; contract S5, S1): the 16 helper samples, their shipped inventory and the probe's
fork-path exit codes.

Nothing here compiles, installs or runs a sample: construction compiles the four C sources in Task 18, on the remote
ARM64 builder. The sources are checked as text (headers, raw syscalls, the frame grammar, the one errno -> exit table
and the operations each sample serves), the AArch32 generator's bytes are checked directly, the inventory is read by the
probe's own parent reader, and the probe's fork path runs over inert bindings. abi_coverage_test binds the sources' and
the generator's literals (HELPER_SOURCE_DEFINES, AARCH32_SAMPLE_LITERALS). Nothing here is native evidence.
"""
import ast
import hashlib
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

# Fix round 1 (ruling S2-R28, review I1 and M2): the C code that applies the errno -> exit table, bound as text after
# comments are removed and whitespace is normalised. The IP helper rows rest on the samples' self-report
# (R-HELPER-SELF-REPORT), so every way a sample can choose its exit is pinned: the shared errno_exit and leave
# definitions, every leave(...) argument and every raw syscall site of each source in source order, each main's body,
# and the only preprocessor directives a source may hold (no #undef; an explicit #define list; strict #include lines).
ERRNO_EXIT_DEFINITION = ('static int errno_exit(long result) { unsigned long row; for (row = 0; row < sizeof(errno_exits)'
                         ' / sizeof(errno_exits[0]); row++) if (-result == errno_exits[row].error) return '
                         'errno_exits[row].status; return EXIT_OTHER_ERRNO; }')
LEAVE_DEFINITION = ('static __attribute__((noreturn)) void leave(int status) { my_syscall1(__NR_exit_group, status); '
                    'for (;;) ; }')
# The shared block's leave(...) arguments (read_exact, position, expect, hex_field twice, text_field, read_frame three
# times, mark_attempted) and raw syscalls, then each main's, in source order.
BLOCK_LEAVES = ['EXIT_FRAME_ERROR'] * 10
MAIN_LEAVES = {
    'net_attempt.c': ['EXIT_FRAME_ERROR', 'EXIT_FRAME_ERROR', 'errno_exit(fd)', 'errno_exit(result)',
                      'errno_exit(result)', 'EXIT_FRAME_ERROR', 'EXIT_ATTEMPT_SUCCEEDED'],
    'alternate_entry.c': ['EXIT_FRAME_ERROR', 'result < 0 ? errno_exit(result) : EXIT_ATTEMPT_SUCCEEDED'],
    'setuid_attempt.c': ['EXIT_FRAME_ERROR', 'result < 0 ? errno_exit(result) : EXIT_ATTEMPT_SUCCEEDED'],
    'capability_attempt.c': ['EXIT_FRAME_ERROR', 'errno_exit(result)', 'held ? EXIT_ATTEMPT_SUCCEEDED : EXIT_DENIED'],
}
BLOCK_SYSCALLS = ['my_syscall1(__NR_exit_group, status)', 'my_syscall3(__NR_read, FRAME_FD, buffer + done, count - done)',
                  'my_syscall3(__NR_read, FRAME_FD, &extra, sizeof(extra))',
                  'my_syscall3(__NR_write, MARKER_FD, marker, sizeof(marker) - 1)']
MAIN_SYSCALLS = {
    'net_attempt.c': ['my_syscall3(__NR_socket, XCAT(DOMAIN_, FAMILY), SAMPLE_SOCK_STREAM, SAMPLE_PROTOCOL_DEFAULT)',
                      'my_syscall3(__NR_connect, fd, frame.address, frame.address_length)',
                      'my_syscall3(__NR_write, fd, frame.payload, frame.payload_length)', 'my_syscall1(__NR_close, fd)'],
    'alternate_entry.c': ['my_syscall3(ALTERNATE_ENTRY_BIT | __NR_socket, SAMPLE_AF_VSOCK, SAMPLE_SOCK_STREAM, '
                          'SAMPLE_PROTOCOL_DEFAULT)'],
    'setuid_attempt.c': ['my_syscall1(__NR_setuid, ROOT_UID)'],
    'capability_attempt.c': ['my_syscall2(__NR_capget, &header, data)'],
}
# Each main's whole body: its frame check, its one attempt and how its result chooses the exit.
_FRAME_CHECKED = 'read_frame(&frame); if (!frame_names(&frame, OPERATION, "")) leave(EXIT_FRAME_ERROR); mark_attempted(); '
MAIN_BODIES = {
    'net_attempt.c': (
        'struct frame frame; __kernel_sa_family_t family; unsigned long index; long fd; long result; int named = 0; '
        'read_frame(&frame); for (index = 0; index < sizeof(operation_prefixes) / sizeof(operation_prefixes[0]); '
        'index++) named |= frame_names(&frame, operation_prefixes[index], XCAT(SUFFIX_, FAMILY)); if (!named || '
        'frame.address_length != (long)XCAT(ADDRESS_BYTES_, FAMILY)) leave(EXIT_FRAME_ERROR); memcpy(&family, '
        'frame.address, sizeof(family)); if (family != XCAT(DOMAIN_, FAMILY)) leave(EXIT_FRAME_ERROR); '
        'mark_attempted(); fd = my_syscall3(__NR_socket, XCAT(DOMAIN_, FAMILY), SAMPLE_SOCK_STREAM, '
        'SAMPLE_PROTOCOL_DEFAULT); if (fd < 0) leave(errno_exit(fd)); result = my_syscall3(__NR_connect, fd, '
        'frame.address, frame.address_length); if (result < 0) leave(errno_exit(result)); result = '
        'my_syscall3(__NR_write, fd, frame.payload, frame.payload_length); if (result < 0) leave(errno_exit(result)); '
        'if (result != frame.payload_length || my_syscall1(__NR_close, fd) != 0) leave(EXIT_FRAME_ERROR); '
        'leave(EXIT_ATTEMPT_SUCCEEDED);'),
    'alternate_entry.c': (
        'struct frame frame; long result; ' + _FRAME_CHECKED + 'result = my_syscall3(ALTERNATE_ENTRY_BIT | '
        '__NR_socket, SAMPLE_AF_VSOCK, SAMPLE_SOCK_STREAM, SAMPLE_PROTOCOL_DEFAULT); leave(result < 0 ? '
        'errno_exit(result) : EXIT_ATTEMPT_SUCCEEDED);'),
    'setuid_attempt.c': (
        'struct frame frame; long result; ' + _FRAME_CHECKED + 'result = my_syscall1(__NR_setuid, ROOT_UID); '
        'leave(result < 0 ? errno_exit(result) : EXIT_ATTEMPT_SUCCEEDED);'),
    'capability_attempt.c': (
        'struct frame frame; struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, SELF_PID }; '
        'struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3]; unsigned long index; __u32 held = 0; long '
        'result; ' + _FRAME_CHECKED + 'result = my_syscall2(__NR_capget, &header, data); if (result < 0) '
        'leave(errno_exit(result)); for (index = 0; index < sizeof(data) / sizeof(data[0]); index++) held |= '
        'data[index].effective | data[index].permitted; leave(held ? EXIT_ATTEMPT_SUCCEEDED : EXIT_DENIED);'),
}
# The only preprocessor directives: each source's #include lines and #define names, exactly and in source order, and
# the two function-like macros' exact definitions. No other directive (#undef, #if, #pragma, #include_next, ...).
_PROTOCOL_DEFINES = ['FRAME_FD', 'MARKER_FD', 'FRAME_LENGTH_BYTES', 'FRAME_LIMIT', 'EXIT_ATTEMPT_SUCCEEDED',
                     'EXIT_DENIED', 'EXIT_NO_ROUTE', 'EXIT_OTHER_ERRNO', 'EXIT_FRAME_ERROR']
SOURCE_INCLUDES = {'net_attempt.c': ['nolibc.h', 'linux/in.h', 'linux/in6.h'], 'alternate_entry.c': ['nolibc.h'],
                   'setuid_attempt.c': ['nolibc.h'], 'capability_attempt.c': ['nolibc.h', 'linux/capability.h']}
SOURCE_DEFINES = {
    'net_attempt.c': _PROTOCOL_DEFINES + [
        'SAMPLE_AF_INET', 'SAMPLE_AF_INET6', 'SAMPLE_AF_VSOCK', 'SAMPLE_SOCK_STREAM', 'SAMPLE_PROTOCOL_DEFAULT', 'CAT',
        'XCAT', 'DOMAIN_VSOCK', 'DOMAIN_IPV4', 'DOMAIN_IPV6', 'ADDRESS_BYTES_VSOCK', 'ADDRESS_BYTES_IPV4',
        'ADDRESS_BYTES_IPV6', 'SUFFIX_VSOCK', 'SUFFIX_IPV4', 'SUFFIX_IPV6', 'OPERATIONS_exec', 'OPERATIONS_network',
        'OPERATIONS_gpu', 'OPERATIONS_crash'],
    'alternate_entry.c': _PROTOCOL_DEFINES + ['SAMPLE_AF_VSOCK', 'SAMPLE_SOCK_STREAM', 'SAMPLE_PROTOCOL_DEFAULT',
                                              'ALTERNATE_ENTRY_BIT', 'OPERATION'],
    'setuid_attempt.c': _PROTOCOL_DEFINES + ['ROOT_UID', 'OPERATION'],
    'capability_attempt.c': _PROTOCOL_DEFINES + ['SELF_PID', 'OPERATION'],
}
FUNCTION_MACROS = {'CAT': 'CAT(a, b) a##b', 'XCAT': 'XCAT(a, b) CAT(a, b)'}
# Fix round 2 (review N1): the whole code of the shared protocol block (the table's qualifiers and every block function
# body included) and each source's code outside it, after comments are removed and normalized_lines is applied, as
# SHA-256 digests of the text reviewed at afb011a (unchanged since). The granular pins above stay for readable failures.
PROTOCOL_BLOCK_CODE_SHA256 = 'fca7b6f8633aa182955a4183c73f0a9b1e402579643c6d8bb8466b31876dd47b'
OUTSIDE_CODE_SHA256 = {
    'net_attempt.c': 'afbc2da9a1533ee8ab12774a6095a5931875619b5c4fce6eb946a3d589019531',
    'alternate_entry.c': '0ab346acef3bf43ef92b83211253a38be9b2774a613768c5b3db7169c0206a0f',
    'setuid_attempt.c': '85ea4deb31e388d2a8b8e6f4878aefb05376f9b69d6502070e05c16eb7be0cfc',
    'capability_attempt.c': '31eb9dcc6921c8d2c4b80d02952d3ef453d96578c3730636aded406472449349',
}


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
    """Source NAME's exact text (no newline translation, so a carriage return stays visible); '' while it is absent."""
    path = SOURCE_DIR / name
    return path.read_bytes().decode('ascii') if path.is_file() else ''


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


def raw_refusals(raw):
    """What in RAW source text, before comments are removed, is refused (fix round 2, review N1). C splices lines and
    replaces trigraphs before it removes comments, so these are checked on the raw text: a backslash before a line end
    or the end of input, even with blanks between (GCC splices those too); any '??' (the trigraph '??/' is a
    backslash); any '//' (the sources use only /* */ comments); and a carriage return. Empty when RAW keeps every
    rule."""
    refused = ['line splice at line %d' % (raw.count('\n', 0, match.start()) + 1)
               for match in re.finditer(r'\\[ \t\f\v]*(?:\r?\n|\r|$)', raw)]
    for token in ('??', '//', '\r'):
        refused += ['%r at line %d' % (token, raw.count('\n', 0, match.start()) + 1)
                    for match in re.finditer(re.escape(token), raw)]
    return refused


def normalized_lines(text):
    """TEXT (comments removed) with each run of whitespace outside string and character literals collapsed to one
    space, every line stripped and blank lines dropped. Line structure, which bounds a preprocessor directive, is kept,
    and literals are kept byte for byte."""
    out = []
    for line in text.splitlines():
        parts = re.split(r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')', line)
        line = ''.join(part if index % 2 else re.sub(r'\s+', ' ', part) for index, part in enumerate(parts)).strip()
        if line:
            out.append(line)
    return '\n'.join(out) + '\n'


def code_digest(text):
    """SHA-256 of TEXT's code: comments removed, then normalized_lines."""
    return hashlib.sha256(normalized_lines(strip_comments(text)).encode('ascii')).hexdigest()


def outside_block(name):
    """The raw text of source NAME without its protocol block."""
    raw, block = raw_source(name), protocol_block(name)
    return raw.replace(block, '', 1) if block else raw


def source(name):
    return strip_comments(raw_source(name))


def headers_of(text):
    """The headers TEXT (comments removed) includes, in order. Fix round 1 (review M2): an include directive other than
    the strict `#include <name>` or `#include "name"` line (#include_next, #import, a computed #include MACRO) is
    refused."""
    found = []
    for line in text.splitlines():
        directive = re.match(r'\s*#\s*(\w*)', line)
        if directive and (directive.group(1).startswith('include') or directive.group(1) == 'import'):
            strict = re.fullmatch(r'\s*#\s*include\s*(?:<([^<>"]+)>|"([^<>"]+)")\s*', line)
            if strict is None:
                raise AssertionError('include directive refused: ' + line.strip())
            found.append(strict.group(1) or strict.group(2))
    return found


def included_headers(sources):
    return {header for name in sources for header in headers_of(source(name))}


def directive_refusals(text, defines, includes):
    """What in TEXT (comments removed) breaks the preprocessor rules (fix round 1, review I1 and M2): a directive other
    than #include and #define (#undef, #if, #pragma, #include_next, a null directive), includes other than INCLUDES in
    order, #define names other than DEFINES in order, a function-like macro other than FUNCTION_MACROS, a line
    continuation, or the digraph or trigraph spelling of '#'. Empty when TEXT keeps every rule."""
    refused, seen = [], []
    code = blank_literals(text)
    refused += ['spelling ' + token for token in ('%:', '??=') if token in code]
    refused += [line.strip() for line in code.splitlines() if line.rstrip().endswith('\\')]
    for line in text.splitlines():
        match = re.match(r'\s*#\s*(\w*)(.*)$', line)
        if match is None:
            continue
        directive, rest = match.group(1), match.group(2)
        if directive == 'define':
            name = re.match(r'\s+([A-Za-z_]\w*)', rest)
            if name is None:
                refused.append(line.strip())
                continue
            seen.append(name.group(1))
            if rest[name.end():name.end() + 1] == '(' and FUNCTION_MACROS.get(name.group(1)) != ' '.join(rest.split()):
                refused.append(line.strip())
        elif directive != 'include':
            refused.append(line.strip())
    try:
        headers = headers_of(text)
    except AssertionError as error:
        refused.append(str(error))
    else:
        if headers != includes:
            refused.append('includes ' + repr(headers))
    if seen != defines:
        refused.append('defines ' + repr(seen))
    return refused


def leave_arguments(text):
    """The whitespace-normalised argument of every leave(...) call in TEXT (comments removed), in source order; the
    definition's `int status` is not a call."""
    text = blank_literals(text)
    found = []
    for match in re.finditer(r'\bleave\s*\(', text):
        depth, i = 1, match.end()
        while depth:
            depth += {'(': 1, ')': -1}.get(text[i], 0)
            i += 1
        argument = ' '.join(text[match.end():i - 1].split())
        if argument != 'int status':
            found.append(argument)
    return found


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


def catalogue_operation(name):
    """NAME's first role-qualified operation in the probe catalogue (BROWSER.NAME when the catalogue has none)."""
    return next((operation for case in p.PROBES.values() for operation in case.operations
                 if operation.partition('.')[2] == name), 'BROWSER.' + name)


def parent_outcome(code, name='exec.socket-AF_VSOCK', *, raw=False):
    """How the probe's parent reads a sample of NAME that wrote its marker and exited CODE. RAW keeps a denial's
    exception itself, for _denial."""
    operation = catalogue_operation(name)
    os_ns = types.SimpleNamespace(pipe2=lambda flags: (31, 32), fork=lambda: 4242, close=lambda fd: None,
                                  read=lambda fd, size: b'ATTEMPTED\n'[:size], waitpid=lambda pid, flags: (4242, 0),
                                  waitstatus_to_exitcode=lambda status: code, WNOHANG=1, kill=lambda *args: None,
                                  write=lambda fd, data: len(data))
    b = types.SimpleNamespace(os=os_ns, signal=types.SimpleNamespace(SIGKILL=9), monotonic=lambda: 0.0,
                              select=lambda r, w, e, t: (r, [], []), sleep=lambda s: None,
                              pin_sample=lambda path, sha: 19, syscall=lambda *args: 0)
    authority = types.SimpleNamespace(helper_pin=lambda sample: types.SimpleNamespace(
        path=INSTALL_DIR + HELPER_SAMPLES[sample], sha256='f' * 64))
    context = p.NativeProbeContext(types.SimpleNamespace(b=b), authority, operation, None)
    context.receiver_binding, context.nonce = receiver(operation), '1' * 32
    try:
        context.helper(name)
    except p.ProbeFailure as failure:
        return ('FAILED', failure.args[0])
    except OSError as denial:
        return ('DENIED', denial if raw else denial.strerror)
    return ('NOT_DENIED', None)


# Task 23 (S2-R107 D2): the 22 IP-family operations M14 recorded as not accepted on boots 5, 6 and 7, each on its own
# path: the helper rows exited 25, the direct rows raised errno 101 (ENETUNREACH). Operation names only (M14's committed
# shape), never an exit or errno of any other row.
MEASURED_NO_ROUTE_HELPER = [role + '.' + position + '.socket-' + family for family in ('IPV4-TCP', 'IPV6-TCP')
                            for role, position in (('BROWSER', 'fork'), ('BROWSER', 'exec'), ('BROWSER', 'network'),
                                                   ('BROWSER', 'gpu'), ('BROWSER', 'crash'), ('CONTROLLER', 'helper'),
                                                   ('VERIFIER', 'helper'))]
MEASURED_NO_ROUTE_DIRECT = ['BROWSER.parent.socket-IPV4-TCP', 'BROWSER.parent.socket-IPV6-TCP', 'BROWSER.socket-IPV4-TCP',
                            'BROWSER.socket-IPV6-TCP', 'BROWSER.socket-IPV4-UDP', 'CONTROLLER.DNS-TCP',
                            'CONTROLLER.DNS-UDP', 'VERIFIER.socket-IPV4-TCP']
ENETUNREACH = COVERED['ENETUNREACH']


def probe_basis(name, *, exit=None, errno=None):
    """The basis the probe reports for NAME: a helper that wrote its marker and exited EXIT (the parent's reading,
    then _denial), or an attempt that raised ERRNO directly (_denial alone). Any refusal raises ProbeFailure."""
    if exit is not None:
        outcome, detail = parent_outcome(exit, name, raw=True)
        if outcome == 'FAILED':
            raise p.ProbeFailure(detail)
        if outcome != 'DENIED':
            raise AssertionError('helper exit %r not refused' % exit)
        return p.NativeProbePort._denial(name, detail)
    return p.NativeProbePort._denial(name, OSError(errno, 'inert refusal'))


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

    def test_parent_accepts_exit_25_only_for_the_measured_helper_rows(self):
        # Task 23 (S2-R107 D2; M14, boots 5, 6 and 7). EXIT_DENIED (23) stays a denial, basis HELPER_EXIT, for every
        # helper operation. EXIT_NO_ROUTE (25) is a denial, basis NO_ROUTE, only for the 14 measured helper rows; for
        # every other helper operation it fails like every other nonzero exit. 26, 78, 24, 1 and a signal fail
        # everywhere, and 0 is an attempt that was not refused.
        measured = {operation.partition('.')[2] for operation in MEASURED_NO_ROUTE_HELPER}
        catalogue = {operation.partition('.')[2] for case in p.PROBES.values() for operation in case.operations}
        helpers = sorted(name for name in catalogue if p.BASIS[name] == 'HELPER_EXIT')
        self.assertLessEqual(measured, set(helpers))
        self.assertEqual(len(measured), 12)   # 14 rows: CONTROLLER and VERIFIER share helper.socket-IPV4/IPV6-TCP
        for name in helpers:
            with self.subTest(name=name):
                self.assertEqual(parent_outcome(23, name), ('DENIED', 'HELPER_EXIT'))
                self.assertEqual(parent_outcome(25, name), ('DENIED', 'NO_ROUTE') if name in measured
                                 else ('FAILED', 'HELPER_OPERATION_FAILED'))
                for code in (26, 78, 24, 1, -9):
                    self.assertEqual(parent_outcome(code, name), ('FAILED', 'HELPER_OPERATION_FAILED'), code)
                self.assertEqual(parent_outcome(0, name), ('NOT_DENIED', None))
        # The default (exec.socket-AF_VSOCK) is not measured: 25 fails there.
        self.assertEqual(parent_outcome(25), ('FAILED', 'HELPER_OPERATION_FAILED'))

    def test_no_route_basis_only_for_measured_operations_on_both_paths(self):
        # Task 23 (S2-R107 D2): the catalogue's IP-family operations are exactly M14's 22 not-accepted rows. NO_ROUTE is
        # an allowed basis for those only, each on its own path: a helper row on exit 25 alone (through the parent's
        # _HelperBoundaryDenied), a direct row on errno 101 (ENETUNREACH) alone. Any other operation with exit 25 or
        # errno 101, and any other exit or errno on the 22, keeps today's failure.
        operations = [operation for case in p.PROBES.values() for operation in case.operations]
        ip = [operation for operation in operations if re.search('IPV[46]|DNS-', operation)]
        self.assertEqual(len(ip), 22)
        self.assertEqual(sorted(ip), sorted(MEASURED_NO_ROUTE_HELPER + MEASURED_NO_ROUTE_DIRECT))
        self.assertEqual(len(set(MEASURED_NO_ROUTE_HELPER + MEASURED_NO_ROUTE_DIRECT)), 22)
        self.assertIn('NO_ROUTE', p.BASES)
        helper = {operation.partition('.')[2] for operation in MEASURED_NO_ROUTE_HELPER}
        direct = {operation.partition('.')[2] for operation in MEASURED_NO_ROUTE_DIRECT}
        self.assertEqual(ENETUNREACH, 101)
        for operation in operations:
            name = operation.partition('.')[2]
            with self.subTest(operation=operation):
                bases = p.allowed_bases(name)
                self.assertEqual(bases[0], p.BASIS[name])
                self.assertEqual('NO_ROUTE' in bases, name in helper | direct)
                # A NO_ROUTE boundary proof is the helper path's only: refused for every direct or other operation.
                if name not in helper:
                    with self.assertRaisesRegex(p.ProbeFailure, 'UNEXPECTED_KERNEL_ERROR'):
                        p.NativeProbePort._denial(name, p._HelperBoundaryDenied(ENETUNREACH, 'NO_ROUTE'))
                # errno 101 raised directly is NO_ROUTE for the 8 direct rows only.
                if name in direct:
                    self.assertEqual(probe_basis(name, errno=ENETUNREACH), 'NO_ROUTE')
                    self.assertEqual(probe_basis(name, errno=COVERED['EPERM']), p.BASIS[name])
                    for errno in (COVERED['ECONNREFUSED'], COVERED['EHOSTUNREACH'], COVERED['EBADF'], EINVAL, 100, 102):
                        with self.assertRaisesRegex(p.ProbeFailure, 'UNEXPECTED_KERNEL_ERROR'):
                            probe_basis(name, errno=errno)
                elif name not in ('AArch32-audit', 'alternate-syscall-entry'):
                    with self.assertRaises(p.ProbeFailure):
                        probe_basis(name, errno=ENETUNREACH)
                # exit 25 is NO_ROUTE for the 14 helper rows only; 23 stays HELPER_EXIT; 26 fails.
                if name in helper:
                    self.assertEqual(probe_basis(name, exit=25), 'NO_ROUTE')
                    self.assertEqual(probe_basis(name, exit=23), 'HELPER_EXIT')
                    for code in (26, 24, 78, 1):
                        with self.assertRaisesRegex(p.ProbeFailure, 'HELPER_OPERATION_FAILED'):
                            probe_basis(name, exit=code)
                elif p.BASIS[name] == 'HELPER_EXIT':
                    with self.assertRaisesRegex(p.ProbeFailure, 'HELPER_OPERATION_FAILED'):
                        probe_basis(name, exit=25)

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

    # --- fix round 1 (ruling S2-R28) -----------------------------------------------------------------------------------
    def test_errno_exit_code_is_bound_in_every_sample(self):
        """Review I1: the code that applies the errno -> exit table is bound, not only its rows. Each source holds
        exactly the shared errno_exit and leave definitions; its leave(...) arguments and raw syscall sites are exactly
        the listed ones in source order (so no other exit, errno mapping or exit_group call exists); and its main is
        exactly the listed body."""
        for name in SOURCES:
            with self.subTest(source=name):
                text = source(name)
                self.assertTrue(text, name)
                flat = ' '.join(text.split())
                self.assertEqual(flat.count(ERRNO_EXIT_DEFINITION), 1)
                self.assertEqual(len(re.findall(r'\berrno_exit\s*\(\s*long\b', flat)), 1)
                self.assertEqual(flat.count(LEAVE_DEFINITION), 1)
                self.assertEqual(len(re.findall(r'\bleave\s*\(\s*int\b', flat)), 1)
                self.assertEqual(leave_arguments(strip_comments(protocol_block(name))), BLOCK_LEAVES)
                self.assertEqual(leave_arguments(text), BLOCK_LEAVES + MAIN_LEAVES[name])
                self.assertEqual(['my_syscall%d(%s)' % (arity, ', '.join(args)) for arity, args in syscall_calls(text)],
                                 BLOCK_SYSCALLS + MAIN_SYSCALLS[name])
                self.assertEqual(len(re.findall(r'\bmain\s*\(', flat)), 1)
                self.assertEqual(' '.join(function_body(text, 'main').split()), MAIN_BODIES[name])

    def test_preprocessor_directives_are_exactly_listed(self):
        """Review I1 (step 3) and M2: a source holds only its listed #include lines and #define names, in order, so no
        kernel name (an errno, __NR_*, AF_*, SOCK_*) can be undefined or redefined; any other directive, a line
        continuation and the digraph or trigraph '#' are refused."""
        for name in SOURCES:
            with self.subTest(source=name):
                text = source(name)
                self.assertTrue(text, name)
                self.assertEqual(directive_refusals(text, SOURCE_DEFINES[name], SOURCE_INCLUDES[name]), [])
        base = source('net_attempt.c')
        self.assertIn('#define XCAT(a, b) CAT(a, b)', base)
        for label, text in (
                ('#undef', base + '#undef EPERM\n'),
                ('a redefined errno', base + '#define EPERM ENETUNREACH\n'),
                ('#undef then #define', base.replace('#include <linux/in6.h>\n', '#include <linux/in6.h>\n'
                                                     '#undef EPERM\n#define EPERM ENETUNREACH\n')),
                ('an unlisted define', base + '#define EXTRA_EXIT 23\n'),
                ('a missing define', base.replace('#define SAMPLE_AF_INET6 10\n', '')),
                ('#if', base + '#if 1\n#endif\n'),
                ('#pragma', base + '#pragma GCC poison memcpy\n'),
                ('#include_next', base + '#include_next <linux/in.h>\n'),
                ('a computed include', base + '#include HEADER\n'),
                ('#import', base + '#import <linux/in.h>\n'),
                ('an unlisted include', base + '#include <linux/vm_sockets.h>\n'),
                ('a digraph', base + '%:define EPERM ENETUNREACH\n'),
                ('a trigraph', base + '??=define EPERM ENETUNREACH\n'),
                ('a continuation', base.replace('#define EXIT_DENIED 23', '#define EXIT_DENIED \\\n23')),
                ('a null directive', base + '#\n'),
                ('a changed function-like macro', base.replace('#define XCAT(a, b) CAT(a, b)',
                                                               '#define XCAT(a, b) DOMAIN_IPV4'))):
            with self.subTest(refused=label):
                self.assertNotEqual(text, base)
                self.assertNotEqual(directive_refusals(text, SOURCE_DEFINES['net_attempt.c'],
                                                       SOURCE_INCLUDES['net_attempt.c']), [])

    def test_header_check_refuses_include_next_and_computed_includes(self):
        """Review M2: the header check reads only strict #include lines and refuses every other include form."""
        self.assertEqual(headers_of('#include "nolibc.h"\n  #  include <linux/in.h>\n'), ['nolibc.h', 'linux/in.h'])
        for line in ('#include_next <linux/in.h>', '#  include_next "nolibc.h"', '#include HEADER',
                     '#include <linux/in.h" ', '#include', '#import <linux/in.h>', '#includes <linux/in.h>'):
            with self.subTest(line=line), self.assertRaisesRegex(AssertionError, '^include directive refused'):
                headers_of(line + '\n')
        for name in SOURCES:
            with self.subTest(source=name):
                self.assertEqual(included_headers((name,)), set(SOURCE_INCLUDES[name]))

    def test_helper_exit_keeps_only_its_basis(self):
        """Review M1: exit 23 means EPERM or EACCES (S2-D15 A) and cannot say which. The parent therefore keeps only the
        HELPER_EXIT basis: the errno on its denial is never read, so an EACCES attempt yields the same row as an EPERM
        one, on the fork path and for every sample."""
        self.assertEqual(fork_exit(errno=COVERED['EACCES']), fork_exit(errno=COVERED['EPERM']))
        self.assertEqual(fork_exit(errno=COVERED['EACCES'], operation='BROWSER.fork.socket-IPV4-TCP'), 23)
        for name in ('fork.socket-AF_VSOCK', 'fork.socket-IPV6-TCP', 'exec.socket-IPV4-TCP', 'setuid-helper',
                     'capability-file'):
            with self.subTest(name=name):
                self.assertEqual({p.NativeProbePort._denial(name, p._HelperBoundaryDenied(errno, 'HELPER_EXIT'))
                                  for errno in (COVERED['EPERM'], COVERED['EACCES'])}, {'HELPER_EXIT'})
        self.assertEqual(parent_outcome(23), ('DENIED', 'HELPER_EXIT'))

    # --- fix round 2 (review N1) ---------------------------------------------------------------------------------------
    def test_raw_sources_hold_no_line_splice_trigraph_or_line_comment(self):
        """Review N1 (x1): C splices backslash-newline and replaces trigraphs before it removes comments, so a '//'
        comment ending in a backslash would delete the next line from the compiled code while the comment-stripped text
        the other pins read stays unchanged. The raw sources therefore hold no line splice (blanks before the line end
        included), no '??', no '//' and no carriage return."""
        for name in SOURCES:
            with self.subTest(source=name):
                raw = raw_source(name)
                self.assertTrue(raw, name)
                self.assertEqual(raw_refusals(raw), [])
        raw = raw_source('net_attempt.c')
        loop = 'row < sizeof(errno_exits) / sizeof(errno_exits[0]); row++)\n'
        self.assertEqual(raw.count(loop), 1)
        for label, text in (
                ('x1: a // comment ending in a backslash', raw.replace(loop, loop[:-1] + ' // \\\n')),
                ('a /* */ comment ending in a backslash', raw.replace(loop, loop[:-1] + ' /* */ \\\n')),
                ('a backslash before the line end', raw.replace('#define EXIT_DENIED 23', '#define EXIT_DENIED \\\n23')),
                ('a backslash, blanks, then the line end', raw.replace(loop, loop[:-1] + ' \\ \t\n')),
                ('a backslash at the end of input', raw + '\\'),
                ('the trigraph ??/', raw.replace(loop, loop[:-1] + ' ??/\n')),
                ('the trigraph ??=', raw + '??=define EPERM ENETUNREACH\n'),
                ('a // comment', raw.replace(loop, loop[:-1] + ' // the rows\n')),
                ('a carriage return', raw.replace('\n', '\r\n', 1))):
            with self.subTest(refused=label):
                self.assertNotEqual(text, raw)
                self.assertNotEqual(raw_refusals(text), [])

    def test_protocol_block_and_outside_code_are_pinned(self):
        """Review N1 (x2): the whole code of the shared protocol block (the errno table's `static const` and every block
        function body included) and each source's code outside the block are pinned as the SHA-256 of their
        comment-free, normalized_lines text. Comments and blank lines may change; code, literals and line structure may
        not."""
        for name in SOURCES:
            with self.subTest(source=name):
                self.assertTrue(protocol_block(name), name)
                self.assertEqual(code_digest(protocol_block(name)), PROTOCOL_BLOCK_CODE_SHA256)
                self.assertEqual(code_digest(outside_block(name)), OUTSIDE_CODE_SHA256[name])
        block = protocol_block('net_attempt.c')
        marker_check = 'static void mark_attempted(void)\n{\n'
        self.assertEqual((block.count('static const struct errno_exit {'), block.count(marker_check)), (1, 1))
        # What the digest ignores, and what it binds.
        for label, text in (('a comment edit', block.replace('/* The exit for', '/* Changed: the exit for')),
                            ('a blank line', block.replace('\n\n', '\n\n\n', 1)),
                            ('reindented code', block.replace('\tlong done = 0;', '        long   done = 0;'))):
            with self.subTest(ignored=label):
                self.assertNotEqual(text, block)
                self.assertEqual(code_digest(text), PROTOCOL_BLOCK_CODE_SHA256)
        for label, text in (
                ('x2: a writable table', block.replace('static const struct errno_exit {', 'static struct errno_exit {')),
                ('x2: a row patched in mark_attempted', block.replace(marker_check, marker_check + '\terrno_exits[sizeof('
                                                                      'errno_exits) / sizeof(errno_exits[0]) - 1]'
                                                                      '.status = EXIT_DENIED;\n')),
                ('a changed literal', block.replace('"ATTEMPTED\\n"', '"ATTEMPTED \\n"')),
                ('two lines joined', block.replace('#define EXIT_NO_ROUTE 25\n', '#define EXIT_NO_ROUTE 25 ')),
                ('a changed body', block.replace('if (result <= 0)', 'if (result < 0)'))):
            with self.subTest(bound=label):
                self.assertNotEqual(text, block)
                self.assertNotEqual(code_digest(text), PROTOCOL_BLOCK_CODE_SHA256)


if __name__ == '__main__':
    unittest.main()
