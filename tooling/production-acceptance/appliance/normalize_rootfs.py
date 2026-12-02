"""Root filesystem normalization for the measurement appliance (Stage 2 Task 18a; S2-D14 A, S2-D15 A, contract S5).

    normalize_rootfs.py normalize IN.tar OUT.tar [--exceptions FILE]

It reads a tar archive (any compression tarfile reads) and writes an uncompressed PAX tar of the same tree with exactly
four rules applied (RULES): an absolute symbolic link becomes the equivalent relative one; setuid and setgid bits are
cleared; the sticky bit is cleared; device nodes and FIFOs are dropped. Nothing else about the tree changes: no member
is added, renamed, re-owned or re-timed. The only name change is the tar encoding's own: a leading "./" is removed and
the archive's root entry (".") is not written, so every output name is the tree's relative path.

It runs twice in construction (ruling S2-R77 Q4):
- **Base pass** (build.sh step 6, no --exceptions): over Ubuntu Base. Any opt/acceptance member is refused
  (UNAUTHORIZED_INPUT): the population does not exist yet.
- **Check pass** (after step 7, with --exceptions): over the whole population. Its output must equal its input, so
  any rule that would change a member is refused (CHECK_CHANGED). The two privilege markers are its only exceptions
  (EXCEPTIONS), each matched by path, owner, mode and SHA-256, the hashes read from the exceptions file (step 5's
  record of the two marker samples). Both must be present.

Extended attributes are refused everywhere (XATTR_DENIED) except the one FILE_CAPABILITY exception, whose
security.capability value must be exactly cap_net_raw+ep. That refusal is not a rule: it changes nothing.

The archive's root entry becomes the image's "/" (review I1): it is not written, but both passes refuse a root that
is not a directory or appears twice (ARCHIVE_UNSAFE), carries any extended attribute (XATTR_DENIED) or any setuid,
setgid or sticky bit (ROOT_DENIED). Review m5: a link target must be printable ASCII without a backslash, an absolute
one may not hold a "." or ".." component (its relative form is computed lexically), and a sub-second mtime is
refused rather than truncated (ARCHIVE_UNSAFE).

Refusal codes: ARCHIVE_UNSAFE, UNAUTHORIZED_INPUT, EXCEPTION_DENIED, EXCEPTIONS_INVALID, XATTR_DENIED,
CHECK_CHANGED, ROOT_DENIED. The CLI prints the canonical summary on success (exit 0), "REFUSED <code>" on a refusal (exit 1), and
exits 78 on a usage error. It never extracts anything.
"""
import hashlib
import io
import json
import os
import posixpath
import re
import stat
import struct
import sys
import tarfile

RULES = ('ABSOLUTE_SYMLINK_TO_RELATIVE', 'CLEAR_SETUID_SETGID', 'CLEAR_STICKY', 'DROP_DEVICE_AND_FIFO')
# (marker, member path, helper sample id). The paths are the samples' installed paths (appliance/helper-samples.json).
EXCEPTIONS = (('SETUID_ROOT', 'opt/acceptance/tests/fixtures/setuid-attempt', 'setuid-attempt'),
              ('FILE_CAPABILITY', 'opt/acceptance/tests/fixtures/capability-attempt', 'capability-attempt'))
POPULATION = 'opt/acceptance'
EXCEPTIONS_MAX_BYTES = 4096
EXCEPTION_MAX_BYTES = 16 * 1024 * 1024   # a helper sample is a small static program
_HEX64 = re.compile('[0-9a-f]{64}')
_XATTR = 'SCHILY.xattr.'
_CAPABILITY_XATTR = 'security.capability'
# PAX keywords tarfile interprets (Lib/tarfile.py:130-131 PAX_FIELDS), the two time records GNU tar adds, and
# hdrcharset; any other keyword is refused.
_PAX_KEYWORDS = frozenset(('path', 'linkpath', 'size', 'mtime', 'atime', 'ctime', 'uid', 'gid', 'uname', 'gname',
                           'hdrcharset'))
# The exception files' permission bits: build.sh installs every sample 0755 (policy, Task 18b).
_SAMPLE_PERMISSIONS = 0o755
_ROOT_ID = 0
# cap_net_raw+ep as setcap (libcap) writes it from the initial user namespace: struct vfs_cap_data revision 2,
# linux-6.8/include/uapi/linux/capability.h:55, :61-63, :73-79, :210, :430 (abi_coverage_test binds these; INFERENCE that libcap writes
# revision 2 when the namespace root is 0).
_VFS_CAP_REVISION_2 = 0x02000000
_VFS_CAP_FLAGS_EFFECTIVE = 0x000001
_CAP_NET_RAW = 13
_CAP_MASK_BIT = 1
_EMPTY_SET = 0
_VFS_CAP_DATA_V2 = '<5I'


class NormalizeError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _fail(code):
    raise NormalizeError(code)


def capability_value():
    """The exact security.capability bytes of cap_net_raw+ep: magic_etc (revision 2, effective), then data[0]
    {permitted = CAP_TO_MASK(CAP_NET_RAW), inheritable = 0} and data[1] {0, 0}, each __le32."""
    return struct.pack(_VFS_CAP_DATA_V2, _VFS_CAP_REVISION_2 | _VFS_CAP_FLAGS_EFFECTIVE,
                       _CAP_MASK_BIT << _CAP_NET_RAW, _EMPTY_SET, _EMPTY_SET, _EMPTY_SET)


def read_exceptions(data):
    """The exceptions file: canonical {"sampleSHA256s":{"capability-attempt":H,"setuid-attempt":H},"version":1}."""
    try:
        if type(data) is not bytes or not 0 < len(data) <= EXCEPTIONS_MAX_BYTES: raise ValueError
        value = json.loads(data.decode('ascii'), object_pairs_hook=_pairs)
        samples = value['sampleSHA256s']
        if (set(value) != {'sampleSHA256s', 'version'} or value['version'] != 1 or type(value['version']) is not int
                or type(samples) is not dict or set(samples) != {sample for _, _, sample in EXCEPTIONS}
                or any(type(v) is not str or not _HEX64.fullmatch(v) for v in samples.values())
                or canonical(value) != data):
            raise ValueError
        return dict(samples)
    except (ValueError, KeyError, TypeError, UnicodeError):
        _fail('EXCEPTIONS_INVALID')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError
        result[key] = value
    return result


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _name(raw):
    """The tree's relative path of member name RAW (tarfile has already removed a directory's trailing "/"), or None
    for the archive's root entry. Anything not a plain relative printable-ASCII path is ARCHIVE_UNSAFE."""
    if raw in ('.', './'): return None
    name = raw[2:] if raw.startswith('./') else raw
    if (not name or name.startswith('/') or '\\' in name or name.endswith('/')
            or any(not 0x20 <= ord(c) <= 0x7e for c in name)
            or any(part in ('', '.', '..') for part in name.split('/'))):
        _fail('ARCHIVE_UNSAFE')
    return name


def _target(name, target):
    """A link target as it may be written: printable ASCII without a backslash; an absolute one with no "." or ".."
    component (review m5)."""
    if (not target or '\\' in target or any(not 0x20 <= ord(c) <= 0x7e for c in target)
            or (target.startswith('/') and any(part in ('.', '..') for part in target.split('/')))):
        _fail('ARCHIVE_UNSAFE')
    return target


def _xattrs(member):
    result = {}
    for key, value in member.pax_headers.items():
        if key.startswith(_XATTR):
            result[key[len(_XATTR):]] = value.encode('utf-8', 'surrogateescape')
        elif key not in _PAX_KEYWORDS:
            _fail('ARCHIVE_UNSAFE')
    return result


def _relative(name, target):
    """The relative link target equivalent to absolute TARGET for a link at NAME (both inside the tree)."""
    resolved = posixpath.normpath('/' + target.lstrip('/')).lstrip('/') or '.'
    return posixpath.relpath(resolved, posixpath.dirname(name) or '.')


def _exception(name, member, xattrs, sha256, expected):
    """Check the member at an exception path; any difference is EXCEPTION_DENIED."""
    marker = next(marker for marker, path, _ in EXCEPTIONS if path == name)
    sample = next(sample for _, path, sample in EXCEPTIONS if path == name)
    mode = _SAMPLE_PERMISSIONS | (stat.S_ISUID if marker == 'SETUID_ROOT' else _EMPTY_SET)
    wanted = {_CAPABILITY_XATTR: capability_value()} if marker == 'FILE_CAPABILITY' else {}
    if (not member.isreg() or member.uid != _ROOT_ID or member.gid != _ROOT_ID or member.mode != mode
            or xattrs != wanted or sha256 != expected[sample]):
        _fail('EXCEPTION_DENIED')


def _copy(source, sink, size, digest):
    remaining = size
    while remaining:
        chunk = source.read(min(remaining, 1048576))
        if not chunk: _fail('ARCHIVE_UNSAFE')
        remaining -= len(chunk)
        digest.update(chunk)
        sink.write(chunk)


def normalize_stream(source, sink, *, exceptions=None):
    """Normalize the tar archive in binary file SOURCE into SINK; return the summary. EXCEPTIONS is None (base pass)
    or the mapping read_exceptions returns (check pass)."""
    check = exceptions is not None
    applied = {rule: [] for rule in RULES}
    seen = set(); found = []; root_seen = False
    exception_paths = {path for _, path, _ in EXCEPTIONS}
    try:
        with tarfile.open(fileobj=source, mode='r:*', encoding='utf-8', errors='surrogateescape') as archive, \
                tarfile.open(fileobj=sink, mode='w', format=tarfile.PAX_FORMAT, encoding='utf-8',
                             errors='surrogateescape') as output:
            for member in archive:
                name = _name(member.name)
                xattrs = _xattrs(member)
                if name is None:
                    # The root entry (review I1): never written, refused unless a plain directory, in both passes.
                    if root_seen or not member.isdir() or member.mode != stat.S_IMODE(member.mode):
                        _fail('ARCHIVE_UNSAFE')
                    root_seen = True
                    if xattrs: _fail('XATTR_DENIED')
                    if member.mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX): _fail('ROOT_DENIED')
                    continue
                if member.mtime != int(member.mtime): _fail('ARCHIVE_UNSAFE')
                if name in seen: _fail('ARCHIVE_UNSAFE')
                seen.add(name)
                if name == POPULATION or name.startswith(POPULATION + '/'):
                    if not check: _fail('UNAUTHORIZED_INPUT')
                if member.ischr() or member.isblk() or member.isfifo():
                    applied['DROP_DEVICE_AND_FIFO'].append(name)
                    continue
                if not (member.isreg() or member.isdir() or member.issym() or member.islnk()) or member.issparse():
                    _fail('ARCHIVE_UNSAFE')
                if member.mode != stat.S_IMODE(member.mode): _fail('ARCHIVE_UNSAFE')
                info = tarfile.TarInfo(name)
                info.type = tarfile.REGTYPE if member.isreg() else member.type
                info.uid, info.gid, info.uname, info.gname = member.uid, member.gid, '', ''
                info.mtime = int(member.mtime)
                info.mode = member.mode
                if member.issym():
                    info.linkname = _target(name, member.linkname)
                    if member.linkname.startswith('/'):
                        info.linkname = _relative(name, member.linkname)
                        applied['ABSOLUTE_SYMLINK_TO_RELATIVE'].append(name)
                elif member.islnk():
                    info.linkname = _name(member.linkname)
                    if info.linkname is None: _fail('ARCHIVE_UNSAFE')
                    if info.linkname in exception_paths: _fail('EXCEPTION_DENIED')
                if name in exception_paths and check:
                    digest = hashlib.sha256(); body = io.BytesIO()
                    if member.size > EXCEPTION_MAX_BYTES: _fail('EXCEPTION_DENIED')
                    if member.isreg():
                        with archive.extractfile(member) as stream: _copy(stream, body, member.size, digest)
                    _exception(name, member, xattrs, digest.hexdigest(), exceptions)
                    found.append(name)
                    info.size = member.size
                    if xattrs: info.pax_headers = {_XATTR + key: value.decode('utf-8', 'surrogateescape')
                                                   for key, value in sorted(xattrs.items())}
                    output.addfile(info, io.BytesIO(body.getvalue()))
                    continue
                if xattrs: _fail('XATTR_DENIED')
                if member.mode & (stat.S_ISUID | stat.S_ISGID):
                    info.mode &= ~(stat.S_ISUID | stat.S_ISGID)
                    applied['CLEAR_SETUID_SETGID'].append(name)
                if member.mode & stat.S_ISVTX:
                    info.mode &= ~stat.S_ISVTX
                    applied['CLEAR_STICKY'].append(name)
                if member.isreg():
                    info.size = member.size
                    with archive.extractfile(member) as stream:
                        output.addfile(info, _Bounded(stream, member.size))
                else:
                    output.addfile(info)
    except NormalizeError: raise
    except (tarfile.TarError, OSError, ValueError, EOFError): _fail('ARCHIVE_UNSAFE')
    if check:
        if sorted(found) != sorted(exception_paths): _fail('EXCEPTION_DENIED')
        if any(applied.values()): _fail('CHECK_CHANGED')
    return {'version': 1, 'pass': 'CHECK' if check else 'BASE', 'applied': applied, 'exceptions': sorted(found)}


class _Bounded:
    """A reader of exactly SIZE bytes of STREAM for tarfile.addfile; a short member is ARCHIVE_UNSAFE."""
    def __init__(self, stream, size): self.stream, self.remaining = stream, size
    def read(self, n=-1):
        if n is None or n < 0: n = self.remaining
        chunk = self.stream.read(min(n, self.remaining))
        if len(chunk) != min(n, self.remaining): _fail('ARCHIVE_UNSAFE')
        self.remaining -= len(chunk)
        return chunk


def normalize(data, *, exceptions=None):
    """normalize_stream over bytes: (output bytes, summary)."""
    sink = io.BytesIO()
    summary = normalize_stream(io.BytesIO(data), sink, exceptions=exceptions)
    return sink.getvalue(), summary


def main(argv):
    if len(argv) not in (3, 5) or argv[0] != 'normalize' or (len(argv) == 5 and argv[3] != '--exceptions'):
        print('usage: normalize_rootfs.py normalize IN.tar OUT.tar [--exceptions FILE]', file=sys.stderr)
        return 78
    source_path, output_path = argv[1], argv[2]
    try:
        exceptions = None
        if len(argv) == 5:
            with open(argv[4], 'rb') as handle: exceptions = read_exceptions(handle.read(EXCEPTIONS_MAX_BYTES + 1))
        with open(source_path, 'rb') as source, open(output_path, 'xb') as sink:
            try:
                summary = normalize_stream(source, sink, exceptions=exceptions)
            except BaseException:
                sink.close()
                os.unlink(output_path)
                raise
    except NormalizeError as error:
        print('REFUSED ' + error.code, file=sys.stderr)
        return 1
    except OSError:
        print('REFUSED ARCHIVE_UNSAFE', file=sys.stderr)
        return 1
    sys.stdout.write(canonical(summary).decode('ascii') + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
