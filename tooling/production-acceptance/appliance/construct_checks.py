"""The checks construction runs on tool output (Stage 2 Task 18a; contract S5), each an assemble.py subcommand.

build.sh (Task 18b) calls these on the Linux runner; compare-builds and the tests call them on the Mac. Nothing here
runs a tool: each function reads bytes a tool wrote and refuses anything outside the exact form it expects
(ConstructError with a code). The formats:

- **.config lines** (check_config): linux-6.8 scripts/kconfig/confdata.c conf_write and its reader, transcribed
  independently (task-18a-format-transcriber-report.md §1).
- **ldd output** (check_ldd): glibc 2.39 elf/ldd.bash.in and the loader's trace lines, elf/rtld.c:2101-2123
  (the same report, §2). The vDSO's soname and the loader's installed path were not determined there, so neither is
  assumed: a path is only ever looked up in the root filesystem, and at most one bare-name line (the vDSO) is allowed.
- **ELF header** (check_elf_exec): linux-6.8/include/uapi/linux/elf.h; ET_EXEC, ELFMAG and ELFDATA2LSB are the
  AArch32 sample generator's bound constants, ELFCLASS64 and EM_AARCH64 are bound here (abi_coverage_test).
- **.pyc header** (check_pyc): CPython 3.12.2 Lib/importlib/_bootstrap_external.py _classify_pyc (:682-695) and
  _code_to_hash_pyc (:774-782), read from the pinned 3.12.2 interpreter's own standard library on the Mac, not from
  the CI build's tree.
- **debugfs output** (debugfs_listing): e2fsprogs 1.47.0 debugfs "ls -p" and "ea_list" lines, the "debugfs: <command>"
  echo of a -f command file and rdump's tree, as Task 19's independent transcriber read them from the runner's
  e2fsprogs 1.47.0 source (task-19-format-transcriber-report.md; ruling S2-R92). What that source does not settle
  stays INFERENCE: lib/ss's tokenizing of the quoted path, Ubuntu's package patches, and the entries of inline-data
  and htree interior directory blocks (beyond the inode-0 form).
"""
import glob
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import tarfile

_APPLIANCE = Path(__file__).resolve().parent
HELPER_SAMPLES = _APPLIANCE / 'helper-samples.json'
_spec = importlib.util.spec_from_file_location('_construct_aarch32_sample', _APPLIANCE / 'make_aarch32_sample.py')
_aarch32 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_aarch32)

# ELF: the AArch32 generator's bound values, and two more (abi_coverage_test CONSTRUCT_CHECK_LITERALS).
_ELFMAG = _aarch32._ELFMAG
_ELFDATA2LSB = _aarch32._ELFDATA2LSB
_ET_EXEC = _aarch32._ET_EXEC
_ELFCLASS64 = 2
_EM_AARCH64 = 183
_ELF64_HEAD = '<16sHH'
# .pyc: magic (4 bytes), flags (little-endian 32-bit), then 8 bytes; flags 3 = hash-based and checked.
_PYC_HEADER_BYTES = 16
_PYC_HEAD = '<4sI'
_PYC_CHECKED_HASH = 3
# Not an ABI value: assemble.py's own link-chain bound (_archive), not the kernel's MAXSYMLINKS.
_MAX_LINK_HOPS = 32
MAX_TEXT_BYTES = 64 * 1024 * 1024


class ConstructError(ValueError):
    def __init__(self, code, detail=''):
        self.code, self.detail = code, detail
        super().__init__(code + (' ' + detail if detail else ''))


def _fail(code, detail=''):
    raise ConstructError(code, detail)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _lines(data, code):
    """ASCII text that ends with a newline, split into its lines; a carriage return is refused."""
    try:
        if type(data) is not bytes or len(data) > MAX_TEXT_BYTES: raise ValueError
        text = data.decode('ascii')
    except (ValueError, UnicodeError):
        _fail(code)
    if not text.endswith('\n') or '\r' in text: _fail(code)
    return text[:-1].split('\n')


# --- .config -------------------------------------------------------------------------------------------------------
_CONFIG_SET = re.compile(r'CONFIG_([A-Za-z0-9_]+)=(.*)')
_CONFIG_NOT_SET = re.compile(r'# CONFIG_([A-Za-z0-9_]+) is not set')


def parse_config(data):
    """{symbol: value} of a .config, None for "# CONFIG_X is not set". Blank lines and other "#" lines (the heading,
    menu headings, "# end of" lines) carry no value; any other line, a duplicate symbol or a CR is CONFIG_FORMAT."""
    result = {}
    for line in _lines(data, 'CONFIG_FORMAT'):
        if not line: continue
        unset = _CONFIG_NOT_SET.fullmatch(line)
        if unset: name, value = unset.group(1), None
        elif line.startswith('#'): continue
        else:
            match = _CONFIG_SET.fullmatch(line)
            if not match: _fail('CONFIG_FORMAT', line[:80])
            name, value = match.groups()
        if name in result: _fail('CONFIG_FORMAT', name)
        result[name] = value
    return result


def parse_fragment(data):
    """The committed fragment: only "CONFIG_X=y" and "# CONFIG_X is not set" lines, each symbol once."""
    result = {}
    for line in _lines(data, 'FRAGMENT_FORMAT'):
        unset = _CONFIG_NOT_SET.fullmatch(line)
        match = _CONFIG_SET.fullmatch(line)
        if unset: name, value = unset.group(1), None
        elif match and match.group(2) == 'y': name, value = match.group(1), 'y'
        else: _fail('FRAGMENT_FORMAT', line[:80])
        if name in result: _fail('FRAGMENT_FORMAT', name)
        result[name] = value
    return result


def check_config(config, fragment):
    """Every fragment "=y" symbol is "=y" in CONFIG (else CONFIG_MISSING); every fragment "not set" symbol has no
    value in CONFIG: either its "# ... is not set" line or no line at all, which conf_write gives a symbol it does not
    write (confdata.c:963-966), else CONFIG_FORBIDDEN. Returns the summary build-record.json keeps, with the checked
    config's SHA-256 (configSHA256), which build_record binds to the run's kernel.config (review m6)."""
    wanted, generated = parse_fragment(fragment), parse_config(config)
    states = {}
    for name, value in sorted(wanted.items()):
        if value == 'y':
            if generated.get(name) != 'y': _fail('CONFIG_MISSING', 'CONFIG_' + name)
        elif name in generated and generated[name] is not None:
            _fail('CONFIG_FORBIDDEN', 'CONFIG_' + name)
        else:
            states['CONFIG_' + name] = 'NOT_SET' if name in generated else 'ABSENT'
    return {'version': 1, 'configSHA256': hashlib.sha256(config).hexdigest(),
            'set': sorted('CONFIG_' + n for n, v in wanted.items() if v == 'y'), 'notSet': states}


# --- helper samples (ELF) ------------------------------------------------------------------------------------------
def _elf_exec(data):
    """A little-endian ELF64 AArch64 fixed-address executable, ET_EXEC: so not a static-pie, which is ET_DYN and which
    nolibc 6.8 cannot self-relocate. Only the ELF header is read, so this does not prove the sample static (review
    m3); -static is build.sh's."""
    prefix = _ELFMAG + bytes((_ELFCLASS64, _ELFDATA2LSB))
    if len(data) < struct.calcsize(_ELF64_HEAD): _fail('ELF_NOT_EXEC')
    ident, e_type, e_machine = struct.unpack_from(_ELF64_HEAD, data)
    if ident[:len(prefix)] != prefix or e_type != _ET_EXEC or e_machine != _EM_AARCH64: _fail('ELF_NOT_EXEC')


def _samples(path=HELPER_SAMPLES):
    document = json.loads(Path(path).read_bytes())
    return [(sample['id'], sample['source']) for sample in document['samples']]


def check_elf_exec(directory, samples_path=HELPER_SAMPLES):
    """DIRECTORY holds exactly the helper samples, each named by its id: every compiled sample (a .c source) is an
    AArch64 ET_EXEC, and the AArch32 sample is exactly make_aarch32_sample's bytes. Returns {id: sha256}."""
    directory = Path(directory); samples = _samples(samples_path)
    try:
        names = sorted(entry.name for entry in os.scandir(directory))
    except OSError:
        _fail('SAMPLES_MISMATCH')
    if names != sorted(id for id, _ in samples): _fail('SAMPLES_MISMATCH')
    digests = {}
    for id, source in samples:
        path = directory / id
        if not stat.S_ISREG(os.lstat(path).st_mode): _fail('SAMPLES_MISMATCH', id)
        data = path.read_bytes()
        if source.endswith('.c'): _elf_exec(data)
        elif source == 'appliance/make_aarch32_sample.py':
            if data != _aarch32.aarch32_sample(): _fail('ELF_NOT_EXEC', id)
        else: _fail('SAMPLES_MISMATCH', id)
        digests[id] = hashlib.sha256(data).hexdigest()
    return digests


# --- .pyc ----------------------------------------------------------------------------------------------------------
def _pyc_flags(head):
    if len(head) < _PYC_HEADER_BYTES: _fail('PYC_HEADER')
    magic, flags = struct.unpack_from(_PYC_HEAD, head)
    return flags


def check_pyc(directory):
    """Every .pyc under DIRECTORY (links not followed) has the checked-hash flags word; at least one exists. A directory
    the walk cannot read is PYC_UNREADABLE, never skipped (review m4)."""
    count = 0
    def unreadable(error): _fail('PYC_UNREADABLE', os.path.basename(getattr(error, 'filename', '') or ''))
    for root, dirs, files in os.walk(directory, followlinks=False, onerror=unreadable):
        dirs.sort()
        for name in sorted(files):
            if not name.endswith('.pyc'): continue
            path = os.path.join(root, name)
            if not stat.S_ISREG(os.lstat(path).st_mode): _fail('PYC_HEADER', name)
            with open(path, 'rb') as handle: head = handle.read(_PYC_HEADER_BYTES)
            if _pyc_flags(head) != _PYC_CHECKED_HASH: _fail('PYC_NOT_CHECKED_HASH', name)
            count += 1
    if not count: _fail('PYC_NONE')
    return {'version': 1, 'pycFiles': count}


# --- ldd -----------------------------------------------------------------------------------------------------------
_LDD_ADDRESS = r' \(0x[0-9a-f]{16}\)'
_LDD_RESOLVED = re.compile(r'\t([^\s/]\S*) => (/\S*)' + _LDD_ADDRESS)
_LDD_NOT_FOUND = re.compile(r'\t(\S+) => not found')
_LDD_DIRECT = re.compile(r'\t(\S+)' + _LDD_ADDRESS)
_LDD_STATIC = '\tstatically linked'


def resolve_in(root, path):
    """The regular file PATH names inside the tree at ROOT, following its links inside that tree (an absolute target
    restarts at ROOT, ".." stops at ROOT), or None."""
    root = Path(root); queue = [p for p in path.split('/') if p not in ('', '.')]; current = []; hops = 0
    while queue:
        part = queue.pop(0)
        if part == '..':
            if current: current.pop()
            continue
        candidate = root.joinpath(*current, part)
        try: mode = os.lstat(candidate).st_mode
        except OSError: return None
        if stat.S_ISLNK(mode):
            hops += 1
            if hops > _MAX_LINK_HOPS: return None
            target = os.readlink(candidate)
            if target.startswith('/'): current = []
            queue = [p for p in target.split('/') if p not in ('', '.')] + queue
        elif queue and not stat.S_ISDIR(mode): return None
        else: current.append(part)
    final = root.joinpath(*current)
    return final if current and stat.S_ISREG(os.lstat(final).st_mode) else None


def ldd_dependencies(data):
    """The absolute paths one ldd transcript names (the loader's own line included), in order."""
    lines = _lines(data, 'LDD_FORMAT')
    if lines == [_LDD_STATIC]: return []
    paths = []; bare = 0
    for line in lines:
        if _LDD_NOT_FOUND.fullmatch(line): _fail('LDD_NOT_FOUND', line.strip())
        resolved, direct = _LDD_RESOLVED.fullmatch(line), _LDD_DIRECT.fullmatch(line)
        if resolved: paths.append(resolved.group(2))
        elif direct and direct.group(1).startswith('/'): paths.append(direct.group(1))
        elif direct and '/' not in direct.group(1):
            bare += 1
            if bare > 1: _fail('LDD_FORMAT', line.strip())
        else: _fail('LDD_FORMAT', line.strip()[:80])
    if not paths: _fail('LDD_FORMAT')
    return paths


def ldd_objects(prefix):
    """The objects whose ldd output check_ldd needs: python3 and every .so in the prefix's one lib/python3.*/lib-dynload
    directory (review m9)."""
    directories = sorted(glob.glob(os.path.join(glob.escape(str(prefix)), 'lib', 'python3.*', 'lib-dynload')))
    if len(directories) != 1 or not stat.S_ISDIR(os.lstat(directories[0]).st_mode): _fail('LDD_INCOMPLETE')
    return {'python3'} | {entry.name for entry in os.scandir(directories[0])
                          if entry.name.endswith('.so') and entry.is_file(follow_symlinks=False)}


def check_ldd(rootfs, prefix, transcripts):
    """TRANSCRIPTS maps an object name to its ldd output, exactly one per ldd_objects(PREFIX) (LDD_INCOMPLETE); every
    dependency path must be a regular file in ROOTFS."""
    if set(transcripts) != ldd_objects(prefix): _fail('LDD_INCOMPLETE')
    result = {}
    for name, data in sorted(transcripts.items()):
        paths = ldd_dependencies(data)
        for path in paths:
            if resolve_in(rootfs, path) is None: _fail('LDD_MISSING', name + ': ' + path)
        result[name] = paths
    return {'version': 1, 'objects': result}


# --- debugfs listing (formats transcribed from e2fsprogs 1.47.0; ruling S2-R92) -------------------------------------
# Every form below is from the independent transcription of the runner's e2fsprogs 1.47.0 source
# (task-19-format-transcriber-report.md; e2fsprogs-1.47.0.tar.xz SHA-256 144af53f…97d5db): format facts, not numeric
# defines, so abi_oracles.py gains no entry (ruling S2-R62's precedent).
# debugfs/debugfs.c:2507-2520 echoes each command-file line on stdout as "debugfs: <line>"; the banner (:2568-2569) and
# every error (com_err) go to stderr, which the listing does not read.
_LS_COMMAND = re.compile(r'debugfs: ls -p "([^"\\]*)"')
_EA_COMMAND = re.compile(r'debugfs: ea_list "([^"\\]*)"')
# debugfs/ls.c:110-123: "/%u/%06o/%d/%d/%.*s/" then "/" for a directory, else "%llu/" of the size.
_LS_ENTRY = re.compile(r'/([1-9][0-9]*)/([0-7]{6})/([0-9]+)/([0-9]+)/([^/]+)/([0-9]*)/')
# ls.c:114-115 with DIRENT_FLAG_INCLUDE_EMPTY (ls.c:189; lib/ext2fs/dir_iterate.c:239-254): an inode-0 entry prints a
# zeroed inode, its name possibly empty (S2-R92 (b)).
_LS_EMPTY_ENTRY = re.compile(r'/0/000000/0/0/[^/]*/0/')
_EA_HEADING = 'Extended attributes:'   # debugfs/xattrs.c:111
# xattrs.c:88, :71-79: two spaces, the name (printed without quotes; a name holding a space, a quote or a backslash, or
# one debugfs would print as hex, is refused here), " (len)", then " = value" when printed.
_EA_LINE = re.compile(r'  ([!#-&(-\[\]-~]+) \(([0-9]+)\)(?: = (.*))?')
_EA_VALUE_LIMIT = 40           # xattrs.c:76-77: a value is printed only when value_len < 40
_EA_UNPRINTED_NAME = 'system.data'   # xattrs.c:73-75
_EA_HEX_RATIO = (7, 8)         # xattrs.c:47-55: hex when the printable bytes number at most len*7/8
_EA_PRINTABLE = (0x20, 0x7e)   # isprint in the C locale (debugfs never calls setlocale)
# lib/support/cstring.c:99-131: the letter escapes, in its order; any other byte below 32 or above 126 is \ooo.
_EA_ESCAPES = {0x07: 'a', 0x08: 'b', 0x0c: 'f', 0x0a: 'n', 0x09: 't', 0x0b: 'v', 0x5c: '\\', 0x27: "'", 0x22: '"'}
_EA_HEX = re.compile(r'(?:[0-9a-f]{2} )+')   # xattrs.c:28-34: "%02x " per byte, the last one too
_EA_STRING = re.compile(r'"((?:\\[abfntv\\\'"]|\\[0-7]{3}|[^\\])*)"')
_EA_TOKEN = re.compile(r'\\([abfntv\\\'"])|\\([0-7]{3})|([^\\])')


def _sections(lines, command, code):
    result = {}; current = None
    for line in lines:
        match = command.fullmatch(line)
        if match:
            current = match.group(1)
            if current in result or not (current == '/' or (current.startswith('/') and not current.endswith('/'))):
                _fail(code, current)
            result[current] = []
        elif current is None: _fail(code, line[:80])
        else: result[current].append(line)
    return result


def _child(directory, name):
    return '/' + name if directory == '/' else directory + '/' + name


def _ls_section(directory, lines):
    """{name: (mode, uid, gid, size or None)} of one `ls -p` section. S2-R92 (a): ls.c:244 ends every listing with
    exactly one empty line. (b): an inode-0 entry is skipped, and only in its exact form. Only directories, regular files
    and symbolic links may be listed; `.` and `..` must be."""
    if not lines or lines[-1] != '' or '' in lines[:-1]: _fail('DEBUGFS_FORMAT', directory)
    result = {}
    for line in lines[:-1]:
        if _LS_EMPTY_ENTRY.fullmatch(line): continue
        match = _LS_ENTRY.fullmatch(line)
        if not match: _fail('DEBUGFS_FORMAT', line[:80])
        ino, mode, uid, gid, name, size = match.groups()
        mode = int(mode, 8)
        is_dir = stat.S_ISDIR(mode)
        if name in result or is_dir != (size == '') or not (is_dir or stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            _fail('DEBUGFS_FORMAT', line[:80])
        result[name] = (mode, int(uid), int(gid), None if is_dir else int(size))
    if not {'.', '..'} <= set(result): _fail('DEBUGFS_FORMAT', directory)
    return result


def _ea_render(value):
    """VALUE as debugfs prints it (xattrs.c:37-66, cstring.c:99-131): hex when at most len*7/8 of its bytes are
    printable, else a quoted C string."""
    low, high = _EA_PRINTABLE
    printable = sum(low <= byte <= high for byte in value)
    if printable <= len(value) * _EA_HEX_RATIO[0] // _EA_HEX_RATIO[1]: return ''.join('%02x ' % byte for byte in value)
    return '"' + ''.join('\\' + _EA_ESCAPES[byte] if byte in _EA_ESCAPES else
                         '\\%03o' % byte if byte < low or byte > high else chr(byte) for byte in value) + '"'


def _ea_decode(text):
    if _EA_HEX.fullmatch(text): return bytes.fromhex(text.replace(' ', ''))
    match = _EA_STRING.fullmatch(text)
    if not match: _fail('DEBUGFS_FORMAT', text[:80])
    letters = {letter: byte for byte, letter in _EA_ESCAPES.items()}; value = bytearray()
    for token in _EA_TOKEN.finditer(match.group(1)):
        letter, octal, raw = token.groups()
        byte = letters.get(letter, -1) if letter else int(octal, 8) if octal else ord(raw)
        if not 0 <= byte <= 0xff: _fail('DEBUGFS_FORMAT', text[:80])
        value.append(byte)
    return bytes(value)


def _ea_value(name, text, length):
    """{length, sha256} of one attribute (S2-R92 (c)). debugfs omits the value at length 0, at 40 or more and for
    system.data (xattrs.c:73-77); such an attribute cannot be fully read, so it is DEBUGFS_XATTR_UNREAD (review m1). Any
    other value must be printed, and exactly as debugfs prints it (_ea_render), else DEBUGFS_FORMAT."""
    omitted = length == 0 or length >= _EA_VALUE_LIMIT or name == _EA_UNPRINTED_NAME
    if text is None:
        if omitted: _fail('DEBUGFS_XATTR_UNREAD', '%s length %d' % (name, length))
        _fail('DEBUGFS_FORMAT', name)
    if omitted: _fail('DEBUGFS_FORMAT', name)
    value = _ea_decode(text)
    if len(value) != length or _ea_render(value) != text: _fail('DEBUGFS_FORMAT', text[:80])
    return {'length': length, 'sha256': hashlib.sha256(value).hexdigest()}


def _ea_section(path, lines):
    """{name: {length, sha256}} of one `ea_list` section: nothing for an inode without attributes (xattrs.c:99-108),
    else the heading and one line per attribute."""
    if not lines: return {}
    if lines[0] != _EA_HEADING or len(lines) < 2: _fail('DEBUGFS_FORMAT', path)
    xattrs = {}
    for line in lines[1:]:
        match = _EA_LINE.fullmatch(line)
        if not match or match.group(1) in xattrs: _fail('DEBUGFS_FORMAT', line[:80])
        xattrs[match.group(1)] = _ea_value(match.group(1), match.group(3), int(match.group(2)))
    return xattrs


def _contents(path):
    """{tree path: (kind, sha256 or None)} of the dumped tree's tar (only the bytes, link targets and kinds count)."""
    result = {}; links = {}
    with tarfile.open(path, mode='r:*') as archive:
        for member in archive:
            name = member.name[2:] if member.name.startswith('./') else member.name
            if name in ('.', ''): continue
            key = '/' + name
            if key in result: _fail('DEBUGFS_CONTENTS', key)
            if member.isreg():
                digest = hashlib.sha256()
                with archive.extractfile(member) as stream:
                    for chunk in iter(lambda: stream.read(1048576), b''): digest.update(chunk)
                result[key] = ('file', digest.hexdigest(), member.size)
            elif member.issym():
                target = member.linkname.encode('utf-8', 'surrogateescape')
                result[key] = ('symlink', hashlib.sha256(target).hexdigest(), len(target))
            elif member.isdir(): result[key] = ('directory', None, None)
            elif member.islnk(): links[key] = '/' + (member.linkname[2:] if member.linkname.startswith('./')
                                                     else member.linkname)
            else: _fail('DEBUGFS_CONTENTS', key)
    for key, target in links.items():
        if result.get(target, ('',))[0] != 'file': _fail('DEBUGFS_CONTENTS', key)
        result[key] = result[target]
    return result


def debugfs_listing(ls_output, ea_output, contents_tar):
    """The base image's content listing from three raw construction outputs: LS_OUTPUT, a debugfs -f transcript of
    'ls -p "<dir>"' for every directory; EA_OUTPUT, one of 'ea_list "<path>"' for every path; CONTENTS_TAR, a tar of
    rdump's tree. Each record is {path, mode (the inode's i_mode), uid, gid, size (null for a directory), xattrs {name:
    {length, sha256}}, sha256 (a file's bytes, a link's target, null for a directory)}, sorted by path.
    S2-R92 (e): mode, owner and size come from `ls -p` only. rdump (debugfs/dump.c:58-98, :199-247, :298) copies only
    the nine rwx bits, gives a link no mode or owner, skips special files and copies each hard link as a file of its
    own, so CONTENTS_TAR gives only kinds, bytes and link targets."""
    sections = _sections(_lines(ls_output, 'DEBUGFS_FORMAT'), _LS_COMMAND, 'DEBUGFS_FORMAT')
    if '/' not in sections: _fail('DEBUGFS_FORMAT', 'no root section')
    entries = {}; directories = {'/'}; selves = {}
    for directory, lines in sections.items():
        for name, record in _ls_section(directory, lines).items():
            if name == '.': selves[directory] = record; continue
            if name == '..': continue
            path = _child(directory, name)
            entries[path] = record
            if stat.S_ISDIR(record[0]): directories.add(path)
    entries['/'] = selves['/']
    if set(sections) != directories: _fail('DEBUGFS_FORMAT', 'directory sections')
    for directory in directories:
        if selves[directory] != entries[directory]: _fail('DEBUGFS_FORMAT', directory)
    attributes = _sections(_lines(ea_output, 'DEBUGFS_FORMAT'), _EA_COMMAND, 'DEBUGFS_FORMAT')
    if set(attributes) != set(entries): _fail('DEBUGFS_FORMAT', 'ea_list sections')
    contents = _contents(contents_tar)
    if set(contents) != set(entries) - {'/'}: _fail('DEBUGFS_CONTENTS', 'paths')
    records = []
    for path in sorted(entries):
        mode, uid, gid, size = entries[path]
        xattrs = _ea_section(path, attributes[path])
        kind = 'directory' if stat.S_ISDIR(mode) else 'file' if stat.S_ISREG(mode) else 'symlink'
        digest = None
        if path != '/':
            found = contents[path]
            if found[0] != kind or found[2] != size: _fail('DEBUGFS_CONTENTS', path)
            digest = found[1]
        records.append({'path': path, 'mode': mode, 'uid': uid, 'gid': gid, 'size': size, 'xattrs': xattrs,
                        'sha256': digest})
    return canonical({'version': 1, 'entries': records})
