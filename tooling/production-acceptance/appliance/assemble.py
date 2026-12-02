"""Bounded offline appliance identity/assembly contract; no operational default.

ImageToolRunner is an explicit trusted effect boundary. M3 accepts SYNTHETIC
inputs only for assembly and emits nonbootable fixture files. Stage 2 Task 18a
adds native construction (construct: run by build.sh on the Linux runner as
root, refused anywhere else) and the comparison of two construction runs.
Signer trust and runtime qualification remain unavailable.
"""
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from types import MappingProxyType
from typing import Mapping, Protocol

_spec = importlib.util.spec_from_file_location('acceptance_protocol', Path(__file__).resolve().parents[1] / 'guest/protocol.py')
_protocol = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_protocol)
_SCHEMA_PATH = Path(__file__).with_name('manifest.schema.json')
_SCHEMA = json.loads(_SCHEMA_PATH.read_bytes())
if (set(_SCHEMA) != {'schemaVersion','maxBytes','maxDepth','definitions','inputManifest','applianceManifest','legacyInputManifest','legacyApplianceManifest'}
        or _SCHEMA['schemaVersion'] != 2 or _SCHEMA['maxBytes'] != 65536 or _SCHEMA['maxDepth'] != 8
        or set(_SCHEMA['definitions']) != {'identity','policy','legacyIdentity','legacyPolicy'}):
    raise ValueError('INVALID_MANIFEST')

BASE_IDS = frozenset(['rootfs','kernel','initramfs','kernelConfig','node','python','playwright','chromium','hostLauncher','hostBroker','contracts'])
LEGACY_PAYLOAD_IDS = frozenset(['guestBootstrap','controller','proxy','verifier','rolePolicy','seccompPolicy','routePolicy','guestProbes'])
PAYLOAD_IDS = LEGACY_PAYLOAD_IDS | {'browserWorker'}
RUNTIME_IDS = frozenset(['node','python','playwright','chromium'])
ARCHIVE_IDS = frozenset(['rootfs','node','python','playwright','chromium','contracts','guestProbes'])
REQUIRED_FILES = {'node':'bin/node','python':'bin/python3','chromium':'chrome'}
LEGACY_FEATURES = tuple(sorted(['CONFIG_NAMESPACES','CONFIG_PID_NS','CONFIG_SECCOMP','CONFIG_SECCOMP_FILTER','CONFIG_TMPFS','CONFIG_USER_NS','CONFIG_VIRTIO','CONFIG_VIRTIO_BLK','CONFIG_VIRTIO_CONSOLE','CONFIG_VIRTIO_VSOCKETS','CONFIG_VSOCKETS']))
FEATURES = tuple(sorted((*LEGACY_FEATURES,'CONFIG_AUDIT','CONFIG_AUDITSYSCALL','CONFIG_INOTIFY_USER','CONFIG_IPC_NS','CONFIG_PROC_CHILDREN')))
EXECUTABLE_MAPPING = (
    ('browserWorker','','/opt/acceptance/guest/browser-worker.cjs'),
    ('chromium','chrome','/opt/acceptance/runtime/chromium/chrome'),
    ('controller','','/opt/acceptance/guest/controller.cjs'),
    ('node','bin/node','/opt/acceptance/runtime/node/bin/node'),
    ('proxy','','/opt/acceptance/guest/proxy.py'),
    ('python','bin/python3','/opt/acceptance/runtime/python/bin/python3'),
    ('verifier','','/opt/acceptance/guest/verifier.cjs'))
MAX_ARCHIVE_MEMBERS = 100000
MAX_EXPANDED_BYTES = 68719476736
MAX_SYNTHETIC_BYTES = 16 * 1024 * 1024

class ApplianceError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _fail(code): raise ApplianceError(code)
def _sha(data): return hashlib.sha256(data).hexdigest()
def _rule(value):
    if type(value) is not dict: _fail('INVALID_MANIFEST')
    key = {'ASSEMBLY_INPUTS':'inputManifest','APPLIANCE_MANIFEST':'applianceManifest'}.get(value.get('kind'))
    if key is None: _fail('INVALID_MANIFEST')
    version=value.get('manifestVersion')
    if type(version) is not int or version not in (1,2): _fail('INVALID_MANIFEST')
    return _SCHEMA[key if version == 2 else 'legacy'+key[0].upper()+key[1:]]

def _policy_rule(value):
    return _SCHEMA['definitions']['policy' if value['manifestVersion'] == 2 else 'legacyPolicy']


def _policy_shape(value, rule):
    """Separate structural omissions from correctly shaped forbidden policy."""
    if rule.get('type') == 'object':
        if type(value) is not dict or value.keys() != rule['fields'].keys(): _fail('INVALID_MANIFEST')
        for key, child in rule['fields'].items(): _policy_shape(value[key], child)


def _composition_correlated(record, policy):
    """Stage 2 Task 2 (contract S3; scan X9): the composition enums list each version's eventSource and reference
    digest at the same position. A record must take all three from one position; the digests are read from the
    trusted schema, never from a literal here."""
    fields=policy['fields']['bootstrapComposition']['fields']
    index=fields['version']['values'].index(record['version'])
    for key in ('eventSource','referenceDigest'):
        if fields[key]['values'].index(record[key]) != index: _fail('POLICY')


def _semantics(value):
    if value['architecture'] != 'aarch64': _fail('ARCHITECTURE')
    policy=_policy_rule(value)
    _policy_shape(value['policy'], policy)
    try: _protocol._check(value['policy'], policy, definitions=_SCHEMA['definitions'])
    except _protocol.InvalidFrame: _fail('POLICY')
    if value['manifestVersion'] == 2: _composition_correlated(value['policy']['bootstrapComposition'], policy)
    payload=PAYLOAD_IDS if value['manifestVersion'] == 2 else LEGACY_PAYLOAD_IDS
    features=FEATURES if value['manifestVersion'] == 2 else LEGACY_FEATURES
    if value['policy']['kernelFeatures'] != list(features): _fail('KERNEL_FEATURE')
    identities = value['artifacts'] if value['kind'] == 'ASSEMBLY_INPUTS' else value['components']
    ids = [item['id'] for item in identities]
    if ids != sorted(set(ids)) or set(ids) - BASE_IDS - payload: _fail('UNAUTHORIZED_INPUT')
    if not RUNTIME_IDS <= set(ids): _fail('MISSING_RUNTIME')
    if not BASE_IDS <= set(ids): _fail('UNAUTHORIZED_INPUT')
    missing = sorted(payload - set(ids))
    if value['missingPayload'] != missing or value['payloadState'] != ('INCOMPLETE' if missing else 'COMPLETE'):
        _fail('PAYLOAD_INCOMPLETE')
    tools = value['tools'] if value['kind'] == 'ASSEMBLY_INPUTS' else value['provenance']['tools']
    if [item['id'] for item in tools] != ['mke2fs']: _fail('UNAUTHORIZED_INPUT')
    if value['kind'] == 'APPLIANCE_MANIFEST':
        if [x['id'] for x in value['outputs']] != ['base','initramfs','kernel']: _fail('UNAUTHORIZED_INPUT')
        by_id = {x['id']:x for x in identities}
        for item in value['outputs'][1:]:
            if item != by_id[item['id']]: _fail('ARTIFACT_MISMATCH')


def _validated(value):
    try:
        rule = _rule(value)
        # Structural checks happen before semantic indexing. The same finite
        # descriptor is used except policy/architecture checks classified below.
        structural = {**rule, 'fields':dict(rule['fields'])}
        structural['fields']['architecture'] = {'type':'string','pattern':'[A-Za-z0-9_]+','max':32}
        _policy_shape(value.get('policy'), _policy_rule(value))
        # Validate every non-policy field exactly; policy is still validated below.
        fields = structural['fields']; fields.pop('policy')
        remaining = dict(value); remaining.pop('policy')
        _protocol._check(remaining, structural, definitions=_SCHEMA['definitions'])
        _semantics(value)
        _protocol._check(value, rule, definitions=_SCHEMA['definitions'])
        return value
    except ApplianceError: raise
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError): _fail('INVALID_MANIFEST')


def _policy_wire_shape(rule):
    """Trusted schema-derived type check before exact semantic error reporting.

    No value is returned to callers before _validated enforces the original
    complete schema and policy. Receipt decoding never uses this shape.
    """
    kind = rule['type']
    if kind == 'object':
        return {'type':'object','fields':{k:_policy_wire_shape(v) for k,v in rule['fields'].items()}}
    if kind == 'array':
        return {**rule,'item':_policy_wire_shape(rule['item'])}
    if kind == 'integer': return {'type':'integer','min':0,'max':9007199254740991}
    if kind == 'enum':
        value = rule['values'][0]
        if type(value) is bool: return {'type':'boolean'}
        if type(value) is int: return {'type':'integer','min':0,'max':9007199254740991}
        return {'type':'string','pattern':'[ -~]*','max':256}
    return rule


def _decode(data, kind):
    try:
        # Parse with M1 strict primitive using a schema-specific structural rule.
        # Classification never adds a permissive generic JSON admission path.
        # Strict bounded JSON discrimination first. Every field then traverses
        # only one of the two frozen trusted descriptors, never a caller rule.
        if type(data) is not bytes or not 0 < len(data) <= 65536: _fail('INVALID_MANIFEST')
        discriminator=json.loads(data,object_pairs_hook=_protocol._pairs,parse_int=_protocol._integer,
                                 parse_float=lambda _: _fail('INVALID_MANIFEST'),parse_constant=lambda _: _fail('INVALID_MANIFEST'))
        rule = _rule(discriminator)
        if discriminator.get('kind') != kind: _fail('INVALID_MANIFEST')
        wire_rule = {**rule,'fields':dict(rule['fields'])}
        wire_rule['fields']['architecture'] = {'type':'string','pattern':'[A-Za-z0-9_]+','max':32}
        wire_rule['fields']['policy'] = _policy_wire_shape(_policy_rule(discriminator))
        value = _protocol.decode_document(data, rule=wire_rule, definitions=_SCHEMA['definitions'], max_bytes=65536)
        return _validated(value)
    except ApplianceError: raise
    except (_protocol.InvalidFrame,ValueError,TypeError,RecursionError): _fail('INVALID_MANIFEST')


def decode_inputs(data: bytes) -> dict: return _decode(data, 'ASSEMBLY_INPUTS')
def decode_appliance(data: bytes) -> dict: return _decode(data, 'APPLIANCE_MANIFEST')
def canonical_manifest(value: dict) -> bytes:
    _validated(value)
    try:
        return _protocol.canonical_document(value, rule=_rule(value), definitions=_SCHEMA['definitions'], max_bytes=65536)
    except _protocol.InvalidFrame: _fail('INVALID_MANIFEST')

def manifest_digest(value: dict) -> str: return _sha(canonical_manifest(value))


def _safe_path(path, code='UNAUTHORIZED_INPUT'):
    path = Path(path).absolute()
    if '..' in path.parts: _fail(code)
    for current in reversed([path, *path.parents]):
        try:
            if stat.S_ISLNK(current.lstat().st_mode): _fail(code)
        except FileNotFoundError: pass
    return path


def _fingerprint(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_nlink,s.st_uid,s.st_gid)


def _open_checked(path, code):
    path = _safe_path(path, code)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            os.close(fd); _fail(code)
        return os.fdopen(fd,'rb'), _fingerprint(s)
    except OSError: _fail(code)


def _hash_file(path, identity, code, destination=None):
    source, before = _open_checked(path, code)
    total = 0; digest = hashlib.sha256()
    with source:
        while True:
            chunk = source.read(1024*1024)
            if not chunk: break
            total += len(chunk)
            if total > identity['sizeBytes']: _fail(code)
            digest.update(chunk)
            if destination is not None: destination.write(chunk)
        if _fingerprint(os.fstat(source.fileno())) != before: _fail(code)
    if total != identity['sizeBytes'] or digest.hexdigest() != identity['sha256']: _fail(code)
    try:
        if _fingerprint(Path(path).lstat()) != before: _fail(code)
    except OSError: _fail(code)
    return before


def _member_name(name):
    if not name or len(name.encode()) > 4096 or '\\' in name or any(ord(c)<32 or ord(c)>126 for c in name): _fail('ARCHIVE_UNSAFE')
    p = PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts or str(p) != name.rstrip('/') or str(p) == '.': _fail('ARCHIVE_UNSAFE')
    return str(p)


def _link_target(name, link, hard):
    if not link or link.startswith('/') or '\\' in link: _fail('ARCHIVE_UNSAFE')
    parts = [] if hard else name.split('/')[:-1]
    for part in link.split('/'):
        if part == '..':
            if not parts: _fail('ARCHIVE_UNSAFE')
            parts.pop()
        elif part not in ['', '.']: parts.append(part)
    if not parts: _fail('ARCHIVE_UNSAFE')
    return _member_name('/'.join(parts))


def _reject_known_secret(stream, max_bytes):
    """Screen bounded archive members and direct authored payloads identically."""
    tail = b''
    consumed = 0
    while True:
        chunk = stream.read(65536)
        if not chunk: break
        consumed += len(chunk)
        if consumed > max_bytes: _fail('INPUT_CHANGED')
        window = tail + chunk
        if b'PRIVATE KEY-----' in window: _fail('SECRET_MATERIAL')
        tail = window[-128:]


def _archive(path, id, refused=None):
    """Bounded archive admission. With REFUSED None (every existing caller) the first refusal raises, as always. With
    REFUSED a list (Stage 2 Task 18b, ruling S2-R78 (3); admit-rootfs), each member refusal is appended as (member,
    code) and the walk goes on, so every refused member is reported; the archive is then refused with the first code.
    The checks and their order are the same in both modes. Limits on the whole archive (member count, expanded size,
    its bytes changing) and an unreadable archive refuse at once in both."""
    def refuse(code, name):
        if refused is None: _fail(code)
        refused.append((name, code))
    source, before = _open_checked(path, 'UNAUTHORIZED_INPUT')
    entries = {}; total = 0
    try:
        with source, tarfile.open(fileobj=source,mode='r:*') as tf:
            for member in tf:
                try: name = _member_name(member.name)
                except ApplianceError as error:
                    refuse(error.code, ascii(member.name)[1:-1]); continue
                if len(entries) >= MAX_ARCHIVE_MEMBERS: _fail('ARCHIVE_UNSAFE')
                if name in entries:
                    refuse('ARCHIVE_UNSAFE', name); continue
                total += member.size
                if total > MAX_EXPANDED_BYTES: _fail('ARCHIVE_UNSAFE')
                code = _member_refusal(tf, member, name, id)
                target = None
                if code is None and (member.issym() or member.islnk()):
                    try: target = _link_target(name,member.linkname,member.islnk())
                    except ApplianceError as error: code = error.code
                if code is not None: refuse(code, name)
                entries[name] = (member, target)
            for name,(member,target) in entries.items():
                code = None
                for parent in PurePosixPath(name).parents:
                    if str(parent) in entries and not entries[str(parent)][0].isdir(): code = 'ARCHIVE_UNSAFE'; break
                seen = set(); cursor = name
                while code is None and entries[cursor][1] is not None:
                    if cursor in seen or len(seen)>32: code = 'ARCHIVE_UNSAFE'; break
                    seen.add(cursor); cursor=entries[cursor][1]
                    if cursor not in entries: code = 'ARCHIVE_UNSAFE'
                if code is None and member.islnk() and not entries[cursor][0].isfile(): code = 'ARCHIVE_UNSAFE'
                if code is not None: refuse(code, name)
            if refused: _fail(refused[0][1])
            if id in REQUIRED_FILES:
                member = entries.get(REQUIRED_FILES[id],(None,None))[0]
                if member is None or not member.isfile() or not member.mode & 0o111: _fail('MISSING_RUNTIME')
            if _fingerprint(os.fstat(source.fileno())) != before: _fail('INPUT_CHANGED')
    except ApplianceError: raise
    except (tarfile.TarError,OSError,ValueError): _fail('ARCHIVE_UNSAFE')


def _member_refusal(tf, member, name, id):
    """The first per-member refusal code of _archive's checks, in their original order, or None."""
    if member.size < 0 or member.mode & 0o7000: return 'ARCHIVE_UNSAFE'
    if not (member.isfile() or member.isdir() or member.issym() or member.islnk()): return 'ARCHIVE_UNSAFE'
    if member.isfile() and member.mode & 0o022: return 'ARCHIVE_UNSAFE'
    lowered = name.lower(); pieces = lowered.split('/')
    if any(p in {'.env','.aws','.ssh','id_rsa','id_ed25519','cookies.json','storagestate.json','credentials.json','credentials','secrets'} for p in pieces):
        return 'SECRET_MATERIAL'
    if id == 'rootfs' and (name == 'opt/acceptance' or name.startswith('opt/acceptance/') or (pieces[0] in ['root','home'] and not member.isdir())):
        return 'UNAUTHORIZED_INPUT'
    if member.isfile():
        # Reject recognizable private-key material, without treating
        # public CA certificates as secrets or exporting any bytes.
        stream = tf.extractfile(member)
        if stream is None: return 'ARCHIVE_UNSAFE'
        try:
            with stream: _reject_known_secret(stream, member.size)
        except ApplianceError as error: return error.code
    return None

def _kernel(path):
    source, _ = _open_checked(path,'UNAUTHORIZED_INPUT')
    with source: data=source.read(1024*1024+1)
    if len(data)>1024*1024: _fail('KERNEL_FEATURE')
    try: lines=data.decode('ascii').splitlines()
    except UnicodeError: _fail('KERNEL_FEATURE')
    for feature in FEATURES:
        declarations = [line for line in lines if line.startswith(feature+'=')
                        or re.fullmatch(r'#\s*'+re.escape(feature)+r'\s+is\s+not\s+set\s*', line.strip())]
        if declarations != [feature+'=y']: _fail('KERNEL_FEATURE')


@dataclass(frozen=True)
class _Captured:
    id: str
    path: Path
    identity_bytes: bytes
    fingerprint: tuple
    owner: object
    @property
    def identity(self): return json.loads(self.identity_bytes)


class _RetainedSource:
    """Original regular-file handle, retained independently of its pathname."""
    def __init__(self,path,identity,fingerprint):
        self.path=path; self.identity_bytes=json.dumps(identity,sort_keys=True,separators=(',',':')).encode()
        self.file,self.fingerprint=_open_checked(path,'INPUT_CHANGED')
        if self.fingerprint != fingerprint: self.file.close(); _fail('INPUT_CHANGED')
        self.recheck()
    def chunks(self):
        size=json.loads(self.identity_bytes)['sizeBytes']; offset=0
        while offset < size:
            data=os.pread(self.file.fileno(),min(1048576,size-offset),offset)
            if not data: _fail('INPUT_CHANGED')
            offset+=len(data); yield data
    def __del__(self):
        source=getattr(self,'file',None)
        if source is not None: source.close()
    def recheck(self):
        try:
            before=_fingerprint(os.fstat(self.file.fileno()))
            if before != self.fingerprint or _fingerprint(self.path.lstat()) != before: _fail('INPUT_CHANGED')
            digest=hashlib.sha256(); size=0
            for data in self.chunks(): digest.update(data); size+=len(data)
            identity=json.loads(self.identity_bytes)
            if digest.hexdigest()!=identity['sha256'] or size!=identity['sizeBytes']: _fail('INPUT_CHANGED')
            if _fingerprint(os.fstat(self.file.fileno()))!=before or _fingerprint(self.path.lstat())!=before: _fail('INPUT_CHANGED')
        except (OSError,ValueError): _fail('INPUT_CHANGED')
    def recheck_safe(self):
        self.recheck()
        if os.fstat(self.file.fileno()).st_mode & 0o7022: _fail('ARTIFACT_MISMATCH')


_INPUT_TOKEN = object()
@dataclass(frozen=True, init=False)
class ApprovedInputs:
    """Checked integrity snapshot; not operator, signer or runtime authority."""
    canonical: bytes
    captured: tuple
    tools: tuple
    def __init__(self, canonical, captured, tools, *, _token=None):
        if _token is not _INPUT_TOKEN: _fail('UNAUTHORIZED_INPUT')
        object.__setattr__(self,'canonical',canonical)
        object.__setattr__(self,'captured',captured)
        object.__setattr__(self,'tools',tools)


def validate_inputs(manifest: dict, *, locations: Mapping[str,Path], tool_locations: Mapping[str,Path], expected_inputs_digest: str) -> ApprovedInputs:
    canonical = canonical_manifest(manifest)
    if manifest['kind'] != 'ASSEMBLY_INPUTS' or manifest['manifestVersion'] != 2: _fail('INVALID_MANIFEST')
    if type(expected_inputs_digest) is not str or not re.fullmatch('[a-f0-9]{64}',expected_inputs_digest) or _sha(canonical) != expected_inputs_digest:
        _fail('IDENTITY_MISMATCH')
    if set(locations) != {x['id'] for x in manifest['artifacts']} or set(tool_locations) != {'mke2fs'}: _fail('UNAUTHORIZED_INPUT')
    groups=[]
    for identities, paths in [(manifest['artifacts'],locations),(manifest['tools'],tool_locations)]:
        captured=[]
        for identity in identities:
            id=identity['id']; path=_safe_path(paths[id])
            # Reject links separately from otherwise valid files with wrong bytes.
            handle, _ = _open_checked(path,'UNAUTHORIZED_INPUT'); handle.close()
            fingerprint=_hash_file(path,identity,'ARTIFACT_MISMATCH')
            if id in ARCHIVE_IDS: _archive(path,id)
            elif id in PAYLOAD_IDS:
                source, _ = _open_checked(path,'UNAUTHORIZED_INPUT')
                with source:
                    if os.fstat(source.fileno()).st_mode & 0o7022: _fail('UNAUTHORIZED_INPUT')
                    _reject_known_secret(source, identity['sizeBytes'])
                if id == 'browserWorker' and tarfile.is_tarfile(path): _fail('UNAUTHORIZED_INPUT')
            if id=='kernelConfig': _kernel(path)
            if _hash_file(path,identity,'INPUT_CHANGED') != fingerprint: _fail('INPUT_CHANGED')
            owner=_RetainedSource(path,identity,fingerprint)
            captured.append(_Captured(id,path,json.dumps(identity,sort_keys=True,separators=(',',':')).encode(),fingerprint,owner))
        groups.append(tuple(captured))
    return ApprovedInputs(canonical,*groups,_token=_INPUT_TOKEN)


@dataclass(frozen=True)
class ImageCommand:
    tool_path: Path
    tool_identity_bytes: bytes
    argv: tuple[str,...]
    population: Path
    output: Path
    snapshots: tuple[tuple[str,Path],...]
    @property
    def tool_identity(self): return json.loads(self.tool_identity_bytes)


class ImageToolRunner(Protocol):
    def run(self, command: ImageCommand) -> None: ...


def _unchanged(inputs):
    for item in (*inputs.captured,*inputs.tools):
        item.owner.recheck()
        if _hash_file(item.path,item.identity,'INPUT_CHANGED') != item.fingerprint: _fail('INPUT_CHANGED')


class _MemberSnapshot:
    """Private inert byte snapshot; no archive extraction or executable launch."""
    def __init__(self,chunks):
        self.file=tempfile.TemporaryFile(mode='w+b')
        digest=hashlib.sha256(); size=0
        try:
            for data in chunks:
                size+=len(data)
                if size > MAX_EXPANDED_BYTES: _fail('ARCHIVE_UNSAFE')
                self.file.write(data); digest.update(data)
            if size == 0: _fail('ARTIFACT_MISMATCH')
            self.file.flush(); self.size=size; self.digest=digest.hexdigest()
            self.fingerprint=_fingerprint(os.fstat(self.file.fileno()))
        except BaseException: self.file.close(); raise
    def __del__(self):
        source=getattr(self,'file',None)
        if source is not None: source.close()
    def recheck(self):
        try:
            before=_fingerprint(os.fstat(self.file.fileno()))
            if before != self.fingerprint: _fail('INPUT_CHANGED')
            offset=0; digest=hashlib.sha256()
            while offset < self.size:
                data=os.pread(self.file.fileno(),min(1048576,self.size-offset),offset)
                if not data: _fail('INPUT_CHANGED')
                offset+=len(data); digest.update(data)
            if digest.hexdigest()!=self.digest or _fingerprint(os.fstat(self.file.fileno()))!=before: _fail('INPUT_CHANGED')
        except (OSError,ValueError): _fail('INPUT_CHANGED')


_MEMBER_TOKEN=object()
@dataclass(frozen=True,init=False)
class ValidatedExecutableMembers:
    inputs: ApprovedInputs
    canonical: bytes
    snapshots: tuple
    def __init__(self,inputs,rows,snapshots,*,_token=None):
        if _token is not _MEMBER_TOKEN: _fail('UNAUTHORIZED_INPUT')
        object.__setattr__(self,'inputs',inputs)
        object.__setattr__(self,'canonical',json.dumps(rows,sort_keys=True,separators=(',',':')).encode())
        object.__setattr__(self,'snapshots',snapshots)
    @property
    def rows(self): return json.loads(self.canonical)
    def recheck(self):
        _unchanged(self.inputs)
        if len(self.snapshots)!=7: _fail('ARTIFACT_MISMATCH')
        for row,(component,member,path),snapshot in zip(self.rows,EXECUTABLE_MAPPING,self.snapshots):
            snapshot.recheck()
            artifact=next(item for item in self.inputs.captured if item.id==component).identity
            expected={'componentId':component,'artifactSHA256':artifact['sha256'],'memberPath':member,
                      'memberSHA256':snapshot.digest,'sizeBytes':snapshot.size,'installedPath':path}
            if row != expected: _fail('ARTIFACT_MISMATCH')
        _unchanged(self.inputs)


def derive_executable_members(inputs: ApprovedInputs) -> ValidatedExecutableMembers:
    if type(inputs) is not ApprovedInputs: _fail('UNAUTHORIZED_INPUT')
    manifest=decode_inputs(inputs.canonical)
    if manifest['manifestVersion']!=2: _fail('INVALID_MANIFEST')
    if manifest['payloadState']!='COMPLETE': _fail('PAYLOAD_INCOMPLETE')
    _unchanged(inputs); captured={item.id:item for item in inputs.captured}; rows=[]; snapshots=[]
    for component,member,path in EXECUTABLE_MAPPING:
        item=captured[component]; owner=item.owner; owner.recheck()
        if member:
            # Borrow the original retained artifact, rather than reopening a
            # possibly replaced path. tarfile yields inert member bytes only.
            with os.fdopen(os.dup(owner.file.fileno()),'rb') as source:
                source.seek(0)
                with tarfile.open(fileobj=source,mode='r:*') as tf:
                    candidates=[entry for entry in tf if entry.name==member]
                    if len(candidates)!=1: _fail('ARCHIVE_UNSAFE')
                    entry=candidates[0]
                    if not entry.isfile() or entry.mode & 0o7022 or not entry.mode & 0o111: _fail('ARCHIVE_UNSAFE')
                    with tf.extractfile(entry) as stream:
                        snapshot=_MemberSnapshot(iter(lambda:stream.read(1048576),b''))
                    if snapshot.size!=entry.size: _fail('ARTIFACT_MISMATCH')
        else: snapshot=_MemberSnapshot(owner.chunks())
        owner.recheck(); snapshots.append(snapshot)
        rows.append({'componentId':component,'artifactSHA256':item.identity['sha256'],'memberPath':member,
                     'memberSHA256':snapshot.digest,'sizeBytes':snapshot.size,'installedPath':path})
    result=ValidatedExecutableMembers(inputs,rows,tuple(snapshots),_token=_MEMBER_TOKEN)
    result.recheck(); return result


_POPULATION_TOKEN=object()
@dataclass(frozen=True,init=False)
class NativePopulationOwner:
    """Reserved trusted adapter result. No native adapter/factory exists here.

    A future approved adapter must retain the original base and seven installed
    regular-file owners, in exact immutable install order. A hash getter, wire
    record or caller mode flag cannot substitute for those originals.
    """
    members: ValidatedExecutableMembers
    manifest_bytes: bytes
    base: _RetainedSource
    installed: tuple
    def __init__(self,members,manifest,base,installed,*,_token=None):
        if _token is not _POPULATION_TOKEN: _fail('UNAUTHORIZED_INPUT')
        if type(members) is not ValidatedExecutableMembers or type(base) is not _RetainedSource: _fail('UNAUTHORIZED_INPUT')
        installed=tuple(installed)
        if len(installed)!=7 or any(type(source) is not _RetainedSource for _,source in installed): _fail('UNAUTHORIZED_INPUT')
        object.__setattr__(self,'members',members)
        object.__setattr__(self,'manifest_bytes',canonical_manifest(manifest))
        object.__setattr__(self,'base',base); object.__setattr__(self,'installed',installed)


_INVENTORY_TOKEN=object()
@dataclass(frozen=True,init=False)
class InstalledExecutableInventory:
    members: ValidatedExecutableMembers
    population_owner: NativePopulationOwner
    canonical: bytes
    def __init__(self,members,population_owner,canonical,*,_token=None):
        if _token is not _INVENTORY_TOKEN: _fail('UNAUTHORIZED_INPUT')
        object.__setattr__(self,'members',members); object.__setattr__(self,'population_owner',population_owner)
        object.__setattr__(self,'canonical',canonical)
    def recheck(self):
        manifest=decode_appliance(self.population_owner.manifest_bytes)
        verify_installed_members(self.members,self.population_owner,manifest['outputs'][0])


@dataclass(frozen=True,init=False)
class OfflineInstalledExecutableInventory:
    members: ValidatedExecutableMembers
    canonical: bytes
    def __init__(self,members,canonical,*,_token=None):
        if _token is not _INVENTORY_TOKEN: _fail('UNAUTHORIZED_INPUT')
        object.__setattr__(self,'members',members); object.__setattr__(self,'canonical',canonical)


def _inventory_document(members,manifest,state):
    inputs=decode_inputs(members.inputs.canonical)
    if manifest['manifestVersion']!=2 or manifest['inputsDigest']!=_sha(members.inputs.canonical): _fail('IDENTITY_MISMATCH')
    if manifest['components']!=inputs['artifacts']: _fail('ARTIFACT_MISMATCH')
    # Duplicated output facts must agree with the retained input owner; an
    # output digest cannot independently certify its own altered policy.
    for key in ['manifestVersion','architecture','distribution','policy','payloadState','missingPayload']:
        if manifest[key]!=inputs[key]: _fail('POLICY' if key=='policy' else 'IDENTITY_MISMATCH')
    for key in ['sourceRevision','approvalId','buildEnvironmentId']:
        if manifest['provenance'][key]!=inputs['provenance'][key]: _fail('IDENTITY_MISMATCH')
    if manifest['provenance']['tools']!=inputs['tools']: _fail('ARTIFACT_MISMATCH')
    # inputClass and assemblyMode intentionally belong to different stages.
    if state=='VERIFIED':
        if (inputs['provenance']['inputClass']!='APPROVED_CANDIDATE'
                or manifest['provenance']['assemblyMode']!='NATIVE_ARM64_LINUX'): _fail('SYNTHETIC_ONLY')
    elif manifest['provenance']['assemblyMode']!='SYNTHETIC': _fail('SYNTHETIC_ONLY')
    return json.dumps({'inventoryVersion':1,'inputsDigest':manifest['inputsDigest'],
                       'manifestDigest':manifest_digest(manifest),'baseIdentity':manifest['outputs'][0],
                       'populationState':state,'members':members.rows},sort_keys=True,separators=(',',':')).encode()


def offline_installed_members(members,manifest) -> OfflineInstalledExecutableInventory:
    if type(members) is not ValidatedExecutableMembers: _fail('UNAUTHORIZED_INPUT')
    manifest=decode_appliance(canonical_manifest(manifest)); members.recheck()
    canonical=_inventory_document(members,manifest,'UNPERFORMED'); members.recheck()
    return OfflineInstalledExecutableInventory(members,canonical,_token=_INVENTORY_TOKEN)


def verify_installed_members(members,population_owner,base_identity) -> InstalledExecutableInventory:
    if type(members) is not ValidatedExecutableMembers or type(population_owner) is not NativePopulationOwner: _fail('UNAUTHORIZED_INPUT')
    if population_owner.members is not members: _fail('IDENTITY_MISMATCH')
    members.recheck(); manifest=decode_appliance(population_owner.manifest_bytes)
    canonical=_inventory_document(members,manifest,'VERIFIED')
    if base_identity != manifest['outputs'][0] or json.loads(population_owner.base.identity_bytes)!=base_identity: _fail('IDENTITY_MISMATCH')
    population_owner.base.recheck_safe()
    for row,(path,source) in zip(members.rows,population_owner.installed):
        if path!=row['installedPath']: _fail('ARTIFACT_MISMATCH')
        identity=json.loads(source.identity_bytes)
        if identity['sha256']!=row['memberSHA256'] or identity['sizeBytes']!=row['sizeBytes']: _fail('ARTIFACT_MISMATCH')
        source.recheck_safe()
    # No identity changes during any source/base/installed consumption.
    members.recheck(); population_owner.base.recheck_safe()
    for _,source in population_owner.installed: source.recheck_safe()
    return InstalledExecutableInventory(members,population_owner,canonical,_token=_INVENTORY_TOKEN)


# Stage 2 Task 14a (contract S7, S14; scan X18; rulings S2-R46, S2-R50, S2-R51): the three sidecars `finalize` writes
# beside the manifest (the manifest's directory, which is also the verifier's --artifacts), and the read-back record of
# construction step 9. The Swift host reads them (host/Sources/AcceptanceCore/NativeSidecars.swift); one shared vector
# binds both sides (tests/unit/appliance_test.py test_native_sidecars_export, NATIVE_SIDECARS_EXCHANGE). Each is the
# canonical JSON of the manifest rule (sorted keys, compact, ASCII). Task 18's finalize and build step 9 call these.
SIDECAR_NAMES=('executable-members.json','receiver-catalogue.json','runtime-identity.json')
READBACK_RECORD='readback.json'
# A read-back file lies in the read-back directory under its installed path's last component (seven distinct names).
READBACK_NAMES={path:PurePosixPath(path).name for _,_,path in EXECUTABLE_MAPPING}
if len(set(READBACK_NAMES.values())) != len(EXECUTABLE_MAPPING): raise ValueError('READBACK_NAMES')
_PROBE_CATALOGUE=Path(__file__).resolve().parents[1]/'tests/guest/confinement_probe.py'
_HEX64=re.compile('[0-9a-f]{64}')
_NO_SAMPLE_DIGEST='0'*64   # probe_fixtures NO_SAMPLE_DIGEST: never a sample's digest


def _sidecar(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')


def _native_manifest(manifest):
    """MANIFEST decoded and re-checked: a COMPLETE v2 appliance manifest of a native assembly whose composition record is
    version 2. A v1 composition never runs natively (scan X26)."""
    manifest=decode_appliance(canonical_manifest(manifest))
    if manifest['manifestVersion']!=2 or manifest['payloadState']!='COMPLETE': _fail('INVALID_MANIFEST')
    if manifest['provenance']['assemblyMode']!='NATIVE_ARM64_LINUX': _fail('SYNTHETIC_ONLY')
    if manifest['policy']['bootstrapComposition']['version']!=2: _fail('POLICY')
    return manifest


def executable_members_sidecar(members, manifest) -> bytes:
    """executable-members.json (scan X18): {version:1, manifestDigest, inputsDigest, baseIdentity, members}, the seven
    rows {componentId, artifactSHA256, memberPath, memberSHA256, sizeBytes, installedPath} in EXECUTABLE_MAPPING order,
    derived on the Mac from the verified input archives (derive_executable_members)."""
    if type(members) is not ValidatedExecutableMembers: _fail('UNAUTHORIZED_INPUT')
    manifest=_native_manifest(manifest); members.recheck()
    if manifest['inputsDigest']!=_sha(members.inputs.canonical): _fail('IDENTITY_MISMATCH')
    components={item['id']:item for item in manifest['components']}
    rows=members.rows
    if [(row['componentId'],row['memberPath'],row['installedPath']) for row in rows]!=list(EXECUTABLE_MAPPING): _fail('ARTIFACT_MISMATCH')
    if any(row['artifactSHA256']!=components[row['componentId']]['sha256'] for row in rows): _fail('ARTIFACT_MISMATCH')
    return _sidecar({'version':1,'manifestDigest':manifest_digest(manifest),'inputsDigest':manifest['inputsDigest'],
                     'baseIdentity':manifest['outputs'][0],'members':rows})


def _probe_catalogue():
    """tests/guest/confinement_probe.py, loaded by path under its own module name (as the gate verifier loads it). Only
    PROBES and HELPER_SAMPLES are read. The module body only binds constants, classes and functions; its one load of
    guest code, _confinement(), runs only inside functions this module never calls, so no guest/ module is loaded
    (appliance_test checks it in a fresh interpreter)."""
    name='_appliance_receiver_catalogue'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,_PROBE_CATALOGUE)
        module=importlib.util.module_from_spec(spec); sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None); raise
    return sys.modules[name]


def receiver_catalogue_rows(probe):
    """The one derivation of the catalogue rows (Stage 2 Task 14a fix round 1, ruling S2-R53 M5): PROBE's 94 operations
    in catalogue order (PROBES, then each case's operations), each {probeId, operationId, helperSample}, helperSample the
    HELPER_SAMPLES id of the operation's name after its role prefix, or None. tests/guest/probe_fixtures.py's
    ReceiverInventoryPolicy, the guest's own check of INIT, accepts exactly this rule; appliance_test checks it there."""
    return [{'probeId':name,'operationId':operation,'helperSample':probe.HELPER_SAMPLES.get(operation.partition('.')[2])}
            for name,case in probe.PROBES.items() for operation in case.operations]


def receiver_catalogue_sidecar(manifest, sample_digests) -> bytes:
    """receiver-catalogue.json (ruling S2-R46, field names those of the host's ReceiverCatalogueEntry): {version:1,
    manifestDigest, catalogue, sampleDigests}. The catalogue is the probe catalogue's 94 rows {probeId, operationId,
    helperSample} in its order (PROBES, then each case's operations), helperSample the operation's HELPER_SAMPLES id or
    null; sampleDigests maps exactly the 16 helper samples to their artifacts' SHA-256. The host derives each row's shape
    and endpoint itself; the guest's ReceiverInventoryPolicy re-checks INIT's inventory, so a wrong sidecar fails closed."""
    manifest=_native_manifest(manifest); probe=_probe_catalogue()
    samples=set(probe.HELPER_SAMPLES.values())
    if (type(sample_digests) is not dict or set(sample_digests)!=samples
            or any(type(value) is not str or not _HEX64.fullmatch(value) or value==_NO_SAMPLE_DIGEST
                   for value in sample_digests.values())): _fail('ARTIFACT_MISMATCH')
    return _sidecar({'version':1,'manifestDigest':manifest_digest(manifest),'catalogue':receiver_catalogue_rows(probe),
                     'sampleDigests':dict(sample_digests)})


def runtime_identity_sidecar(manifest, libc_path, libc_sha256, build_epoch_ms) -> bytes:
    """runtime-identity.json (ruling S2-R51 Q1; contract S7's "finalize's build record" for these fields): {version:1,
    manifestDigest, libcPath, libcSHA256, buildEpochMs}. INIT's imageSHA256 is the manifest's base output, not here. A
    wrong value fails closed in the guest: LinuxBindings hashes libc, and a clock below the build epoch is CLOCK_DENIED."""
    manifest=_native_manifest(manifest)
    if (type(libc_path) is not str or not libc_path.startswith('/') or len(libc_path)>4096
            or not all(0x21<=ord(c)<=0x7e for c in libc_path)
            or type(libc_sha256) is not str or not _HEX64.fullmatch(libc_sha256)
            or type(build_epoch_ms) is not int or not 1<=build_epoch_ms<=9007199254740991): _fail('INVALID_MANIFEST')
    return _sidecar({'version':1,'manifestDigest':manifest_digest(manifest),'libcPath':libc_path,
                     'libcSHA256':libc_sha256,'buildEpochMs':build_epoch_ms})


def readback_record(base_sha256, files) -> bytes:
    """readback.json (contract S14): {baseSHA256, files:{installedPath:{sha256,size}}} for exactly the seven installed
    programs read back out of the built image (FILES maps each installed path to its non-empty bytes)."""
    if (type(base_sha256) is not str or not _HEX64.fullmatch(base_sha256) or type(files) is not dict
            or set(files)!=set(READBACK_NAMES) or any(type(data) is not bytes or not data for data in files.values())):
        _fail('ARTIFACT_MISMATCH')
    return _sidecar({'baseSHA256':base_sha256,
                     'files':{path:{'sha256':_sha(data),'size':len(data)} for path,data in files.items()}})


def _cleanup_owned(path, inode):
    try:
        s=path.lstat()
        if stat.S_ISDIR(s.st_mode) and (s.st_dev,s.st_ino)==inode: shutil.rmtree(path)
    except FileNotFoundError: pass


def _publish(partial, output, names):
    # Reserve final pathname exclusively; all bytes are validated before this.
    # manifest.json is linked last. Never replace another producer's destination.
    try: output.mkdir(mode=0o700)
    except FileExistsError: _fail('OUTPUT_EXISTS')
    s=output.lstat(); inode=(s.st_dev,s.st_ino)
    fd=os.open(output,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for name in names:
            os.link(partial/name,name,dst_dir_fd=fd,follow_symlinks=False)
        if (output.lstat().st_dev,output.lstat().st_ino)!=inode: _fail('OUTPUT_EXISTS')
    except BaseException:
        _cleanup_owned(output,inode)
        raise
    finally: os.close(fd)


def assemble(inputs: ApprovedInputs, output: Path, *, image_tool: ImageToolRunner) -> dict:
    if type(inputs) is not ApprovedInputs: _fail('UNAUTHORIZED_INPUT')
    manifest=decode_inputs(inputs.canonical)
    if os.path.lexists(output): _fail('OUTPUT_EXISTS')
    output=_safe_path(output)
    if image_tool is None or not callable(getattr(image_tool,'run',None)): _fail('TOOL_UNAVAILABLE')
    if manifest['provenance']['inputClass'] != 'SYNTHETIC': _fail('TOOL_UNAVAILABLE')
    if sum(x.identity['sizeBytes'] for x in (*inputs.captured,*inputs.tools))>MAX_SYNTHETIC_BYTES: _fail('UNAUTHORIZED_INPUT')
    _unchanged(inputs)
    if not output.parent.is_dir(): _fail('UNAUTHORIZED_INPUT')
    partial=Path(tempfile.mkdtemp(prefix='.'+output.name+'.partial-',dir=output.parent))
    s=partial.lstat(); inode=(s.st_dev,s.st_ino)
    try:
        staging=partial/'inputs'; staging.mkdir(mode=0o700)
        snapshots=[]
        for item in (*inputs.captured,*inputs.tools):
            path=staging/(item.id+'.synthetic')
            with path.open('xb') as f: _hash_file(item.path,item.identity,'INPUT_CHANGED',f)
            path.chmod(0o400); snapshots.append((item.id,path))
        paths=dict(snapshots); base=partial/'base.synthetic'
        population=partial/'population-unperformed'
        # This is the fixed future argv contract. The M3 fake receives only small
        # archive snapshots, never an extracted rootfs or a real image file.
        argv=(str(paths['mke2fs']),*MKE2FS_FIXED,'-d',str(population),str(base),MKE2FS_BLOCKS)
        command=ImageCommand(paths['mke2fs'],inputs.tools[0].identity_bytes,argv,population,base,tuple(snapshots))
        try: image_tool.run(command)
        except ApplianceError: raise
        except Exception: _fail('TOOL_FAILURE')
        _unchanged(inputs)
        for item in (*inputs.captured,*inputs.tools):
            _hash_file(paths[item.id],item.identity,'INPUT_CHANGED')
        source,before=_open_checked(base,'ARTIFACT_MISMATCH')
        with source: data=source.read(MAX_SYNTHETIC_BYTES+1)
        if not data or len(data)>MAX_SYNTHETIC_BYTES or _fingerprint(base.lstat())!=before: _fail('ARTIFACT_MISMATCH')
        outputs=[{'id':'base','sha256':_sha(data),'sizeBytes':len(data),'version':'synthetic-v1','sourceId':'synthetic-assembly'}]
        by_id={x['id']:x for x in manifest['artifacts']}
        for id in ['initramfs','kernel']:
            with (partial/(id+'.synthetic')).open('xb') as f: _hash_file(paths[id],by_id[id],'INPUT_CHANGED',f)
            outputs.append(by_id[id])
        common={k:manifest[k] for k in ['manifestVersion','architecture','distribution','policy','payloadState','missingPayload']}
        provenance={k:manifest['provenance'][k] for k in ['sourceRevision','approvalId','buildEnvironmentId']}
        result={**common,'kind':'APPLIANCE_MANIFEST','inputsDigest':_sha(inputs.canonical),'components':manifest['artifacts'],'outputs':outputs,'provenance':{**provenance,'assemblyMode':'SYNTHETIC','tools':manifest['tools']},'manifestSigning':'UNPERFORMED','runtimeQualification':'UNPERFORMED'}
        encoded=canonical_manifest(result)
        proof={'inputsDigest':result['inputsDigest'],'manifestDigest':_sha(encoded),'components':manifest['artifacts'],'tools':manifest['tools'],'argv':list(argv),'assemblyMode':'SYNTHETIC','population':'UNPERFORMED'}
        with (partial/'manifest.json').open('xb') as f: f.write(encoded)
        with (partial/'provenance.json').open('xb') as f: f.write(json.dumps(proof,sort_keys=True,separators=(',',':')).encode())
        for item in outputs: _hash_file(partial/(item['id']+'.synthetic'),item,'ARTIFACT_MISMATCH')
        _publish(partial,output,['base.synthetic','initramfs.synthetic','kernel.synthetic','provenance.json','manifest.json'])
        return decode_appliance(encoded)
    except ApplianceError: raise
    except (OSError,ValueError): _fail('TOOL_FAILURE')
    finally: _cleanup_owned(partial,inode)


def require_qualified(manifest: dict):
    _validated(manifest)
    if manifest['manifestVersion'] != 2: _fail('INVALID_MANIFEST')
    if manifest['payloadState']=='INCOMPLETE': _fail('PAYLOAD_INCOMPLETE')
    if manifest['provenance'].get('assemblyMode')=='SYNTHETIC': _fail('SYNTHETIC_ONLY')
    _fail('SIGNING_UNAVAILABLE')




# Stage 2 Task 18a (contract S5; rulings S2-R76, S2-R77): native construction on the Linux runner and the comparison
# of its two runs on the Mac. build.sh (Task 18b) calls the subcommands below; finalize (Task 18c) reads the build
# record. Nothing here downloads, mounts or signs anything, and `construct` refuses to run anywhere but Linux as root.
_CONSTRUCT_CHECKS = Path(__file__).with_name('construct_checks.py')
MKE2FS_FIXED = ('-q','-t','ext4','-b','4096')
MKE2FS_BLOCKS = '262144'
# Construction's reproducibility constants (review N2): a fixed filesystem UUID and directory hash seed. Arbitrary
# fixed values; neither is a secret or a host value.
MKE2FS_UUID = '6b8a9a52-4c7e-4b8e-9f1d-2a5d0c3e7f18'
MKE2FS_HASH_SEED = '1f0e2d3c-4b5a-4968-8776-a5b4c3d2e1f0'
MKE2FS_EXTENSION = ('-U',MKE2FS_UUID,'-E','root_owner=0:0,hash_seed='+MKE2FS_HASH_SEED)
BASE_BYTES = int(MKE2FS_FIXED[-1]) * int(MKE2FS_BLOCKS)
VZ_SECTOR_BYTES = 512   # VZ refuses a disk image that is not a whole number of 512-byte sectors (Task 14 concern 7)
POPULATION_TYPES = ('directory','file','symlink')
POPULATION_MAX_BYTES = 256 * 1024 * 1024
BUILD_RECORD = 'build-record.json'
BUILD_RECORD_NETWORK = 'STEPS_2_TO_9_UNDER_UNSHARE_NET'
BUILD_RECORD_MAX_BYTES = 16 * 1024 * 1024
# The artifact names in one construction run's directory (what CI uploads per replica, and what compare-builds reads).
RUN_KERNEL, RUN_CONFIG, RUN_INITRAMFS, RUN_BASE = 'kernel', 'kernel.config', 'initramfs', 'base'
RUN_POPULATION = 'population-manifest.json'
RUN_SAMPLES = 'helper-samples'
RUN_PYTHON = 'runtime/python.tar'
RUN_READBACK = 'readback'
RUN_DEBUGFS = ('debugfs/ls.txt','debugfs/ea.txt','debugfs/contents.tar')
# The reviewed comparison scope (contract S5). In scope: byte equality required. Out of scope: recorded only. The
# reviewed allowlist of expected in-scope differences is empty.
COMPARISON_SCOPE = MappingProxyType({
    'in': ('kernel-image','kernel-config','initramfs','population-manifest','helper-samples','python-members',
           'readback','base-debugfs-listing'),
    'out': ('base-image-bytes','build-logs','timings','tool-paths'),
    'allowlist': ()})
_RUNNER_FIELDS = ('imageOS','imageVersion','osRelease','gccVersion','dpkgQuerySHA256')
_INPUT_VERIFICATION = ('SHA256_PINNED','PUBLISHER_SIGNED')
_FINGERPRINT = re.compile('[0-9A-F]{40}')
_COMMIT = re.compile('[0-9a-f]{40}')


def _construct_checks():
    name='_appliance_construct_checks'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,_CONSTRUCT_CHECKS)
        module=importlib.util.module_from_spec(spec); sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None); raise
    return sys.modules[name]


def _strict_json(data, code, max_bytes):
    try:
        if type(data) is not bytes or not 0 < len(data) <= max_bytes: raise ValueError
        return json.loads(data.decode('utf-8'),object_pairs_hook=_protocol._pairs,
                          parse_float=lambda _: _fail(code),parse_constant=lambda _: _fail(code))
    except ApplianceError: raise
    except (ValueError,TypeError,UnicodeError,_protocol.InvalidFrame,RecursionError): _fail(code)


def _file_sha(path):
    digest=hashlib.sha256(); size=0
    with open(path,'rb') as handle:
        for chunk in iter(lambda: handle.read(1048576),b''): digest.update(chunk); size+=len(chunk)
    return digest.hexdigest(),size


# Stage 2 Task 18b (contract S5): the construction inputs. appliance/construct/inputs.json is
# {version:1, inputs:[{id, file, url, sha256, sizeBytes, verification, signatureKind, signatureUrl, checksumUrl,
# signingKeyUrl, signingKeyFingerprint}]}: exactly INPUT_IDS, each fetched over https into OUT/inputs/<id>/<file>.
INPUT_IDS = ('kernel','node','chromium','playwright','playwright-core','ubuntu-base','cpython','e2fsprogs')
_INPUT_FIELDS = ('id','file','url','sha256','sizeBytes','verification','signatureKind','signatureUrl','checksumUrl',
                 'signingKeyUrl','signingKeyFingerprint')
_SIGNATURE_KINDS = ('DETACHED','DETACHED_UNCOMPRESSED','CHECKSUM_FILE')
_HTTPS = re.compile('https://[!-~]{1,2000}')
_INPUT_FILE = re.compile('[A-Za-z0-9][A-Za-z0-9._-]{0,127}')


def read_inputs(data) -> list:
    """The checked inputs plan. An input whose sha256 is null is refused unless it is PUBLISHER_SIGNED with a
    non-empty fingerprint (UNPINNED_INPUT, carry C6); a PUBLISHER_SIGNED input has null sha256 and sizeBytes (both
    recorded after the signature verifies), a signature kind, signature and key URLs (a checksum-file URL exactly for
    CHECKSUM_FILE) and a 40-hex fingerprint; a SHA256_PINNED input has a sha256, an optional size (ruling S2-R77 Q5)
    and no signature field. Anything else is INPUTS_INVALID."""
    value=_strict_json(data,'INPUTS_INVALID',1<<20)
    try:
        items=value['inputs']
        if set(value)!={'version','inputs'} or value['version']!=1 or type(items) is not list: raise ValueError
        if [item['id'] for item in items]!=list(INPUT_IDS) or any(set(item)!=set(_INPUT_FIELDS) for item in items):
            raise ValueError
        for item in items:
            if (type(item['file']) is not str or not _INPUT_FILE.fullmatch(item['file'])
                    or type(item['url']) is not str or not _HTTPS.fullmatch(item['url'])
                    or item['verification'] not in ('SHA256_PINNED','PUBLISHER_SIGNED')): raise ValueError
            signed=item['verification']=='PUBLISHER_SIGNED'
            if item['sha256'] is None and not (signed and type(item['signingKeyFingerprint']) is str
                                               and item['signingKeyFingerprint']): _fail('UNPINNED_INPUT')
            if signed:
                if (item['sha256'] is not None or item['sizeBytes'] is not None
                        or item['signatureKind'] not in _SIGNATURE_KINDS
                        or not _FINGERPRINT.fullmatch(item['signingKeyFingerprint'])
                        or any(type(item[key]) is not str or not _HTTPS.fullmatch(item[key])
                               for key in ('signatureUrl','signingKeyUrl'))
                        or (item['signatureKind']=='CHECKSUM_FILE')!=(item['checksumUrl'] is not None)
                        or (item['checksumUrl'] is not None and (type(item['checksumUrl']) is not str
                                                                 or not _HTTPS.fullmatch(item['checksumUrl'])))):
                    raise ValueError
            elif (type(item['sha256']) is not str or not _HEX64.fullmatch(item['sha256'])
                    or not (item['sizeBytes'] is None or (type(item['sizeBytes']) is int and item['sizeBytes']>0))
                    or any(item[key] is not None for key in ('signatureKind','signatureUrl','checksumUrl',
                                                             'signingKeyUrl','signingKeyFingerprint'))):
                raise ValueError
        return items
    except ApplianceError: raise
    except (ValueError,TypeError,KeyError,AttributeError): _fail('INPUTS_INVALID')


def input_plan(data) -> str:
    """check-inputs: one tab-separated line per input for build.sh's fetch loop (id, file, url, sha256, sizeBytes,
    verification, signatureKind, signatureUrl, checksumUrl, signingKeyUrl, signingKeyFingerprint; "-" for null)."""
    return ''.join('\t'.join('-' if item[key] is None else str(item[key]) for key in _INPUT_FIELDS)+'\n'
                   for item in read_inputs(data))


def record_inputs(data, directory) -> bytes:
    """record-inputs: the verified-inputs fact (build record inputs). Every fetched file DIRECTORY/<id>/<file> is
    hashed; a pinned input's SHA-256, and its size when pinned, must match (INPUT_MISMATCH). A PUBLISHER_SIGNED input's
    observed SHA-256 and size are recorded with its fingerprint (build.sh has already verified its signature)."""
    rows=[]
    for item in read_inputs(data):
        path=Path(directory)/item['id']/item['file']
        try:
            if not stat.S_ISREG(os.lstat(path).st_mode): _fail('INPUT_MISMATCH')
            sha,size=_file_sha(path)
        except OSError: _fail('INPUT_MISMATCH')
        if item['verification']=='SHA256_PINNED' and (sha!=item['sha256'] or
                                                      (item['sizeBytes'] is not None and size!=item['sizeBytes'])):
            _fail('INPUT_MISMATCH')
        rows.append({'id':item['id'],'url':item['url'],'sha256':sha,'sizeBytes':size,'verification':item['verification'],
                     'signingKeyFingerprint':item['signingKeyFingerprint']})
    value={'version':1,'inputs':rows}
    _verified_inputs(value)
    return _sidecar(value)


def rootfs_admission(path) -> dict:
    """admit-rootfs: {version:1, admitted, code, refused:[{member, code}]} from assemble.py's own rootfs admission,
    every member refusal collected (ruling S2-R78 (3)); admitted only if the strict admission admits it too."""
    refused=[]
    try:
        _archive(path,'rootfs',refused=refused)
        _archive(path,'rootfs')
        code=None
    except ApplianceError as error: code=error.code
    return {'version':1,'admitted':code is None,'code':code,
            'refused':[{'member':member,'code':reason} for member,reason in refused]}


def construct_argv(tool, population, base):
    """The fixed mke2fs argv of assemble(), extended only by MKE2FS_EXTENSION (fixed UUID, root_owner=0:0, fixed hash
    seed); the fixed time is E2FSPROGS_FAKE_TIME in construct_environment."""
    return (str(tool),*MKE2FS_FIXED,*MKE2FS_EXTENSION,'-d',str(population),str(base),MKE2FS_BLOCKS)


def construct_environment(epoch):
    """mke2fs's whole environment. E2FSPROGS_FAKE_TIME fixes the filesystem's own timestamps where the runner's
    e2fsprogs honours it (INFERENCE; the base image's bytes are out of the comparison scope either way)."""
    return {'E2FSPROGS_FAKE_TIME':str(epoch),'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin'}


def _linux_xattrs(path):
    return {name:os.getxattr(path,name,follow_symlinks=False)
            for name in sorted(os.listxattr(path,follow_symlinks=False))}


def _population_name(name):
    if not name or name in ('.','..') or '/' in name or '\\' in name or any(not 0x20<=ord(c)<=0x7e for c in name):
        _fail('POPULATION_UNSAFE')
    return name


def population_manifest(root, *, epoch, xattrs=_linux_xattrs) -> bytes:
    """The canonical population manifest of the tree at ROOT (links never followed): {version:1, sourceDateEpoch,
    entries:[{path, type, mode, uid, gid, xattrs, size, sha256, target, mtime}]} sorted by path, "/" the root. mode
    is the permission bits (S_IMODE); size and sha256 are a file's bytes, size a link's target length, both null for a
    directory; target is a link's target, else null. Every mtime must be EPOCH (build.sh step 7's touch), else
    POPULATION_MTIME; anything but a directory, regular file or link is POPULATION_UNSAFE."""
    if type(epoch) is not int or not 1<=epoch<=9007199254740: _fail('POPULATION_UNSAFE')
    entries=[]; stack=[(Path(root),'/')]
    while stack:
        path,name=stack.pop()
        s=os.lstat(path)
        if s.st_mtime_ns!=epoch*1000000000: _fail('POPULATION_MTIME')
        kind=('directory' if stat.S_ISDIR(s.st_mode) else 'file' if stat.S_ISREG(s.st_mode)
              else 'symlink' if stat.S_ISLNK(s.st_mode) else None)
        if kind is None: _fail('POPULATION_UNSAFE')
        entry={'path':name,'type':kind,'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid,
               'xattrs':{key:value.hex() for key,value in sorted(xattrs(path).items())},
               'size':None,'sha256':None,'target':None,'mtime':epoch}
        if kind=='file': entry['sha256'],entry['size']=_file_sha(path)
        elif kind=='symlink':
            target=os.readlink(path)
            if not target or any(not 0x20<=ord(c)<=0x7e for c in target): _fail('POPULATION_UNSAFE')
            entry['target']=target; entry['size']=len(target)
        else:
            for child in sorted(os.listdir(path),reverse=True):
                stack.append((path/child,(name if name!='/' else '')+'/'+_population_name(child)))
        entries.append(entry)
    entries.sort(key=lambda entry:entry['path'])
    return _sidecar({'version':1,'sourceDateEpoch':epoch,'entries':entries})


def read_population_manifest(data) -> dict:
    """The strict reader of population_manifest's bytes (canonical, exact fields), for compare-builds and finalize."""
    value=_strict_json(data,'POPULATION_INVALID',POPULATION_MAX_BYTES)
    try:
        ok=(set(value)=={'version','sourceDateEpoch','entries'} and value['version']==1
            and type(value['sourceDateEpoch']) is int and type(value['entries']) is list and _sidecar(value)==data)
        paths=[]
        for entry in value['entries'] if ok else []:
            ok=ok and set(entry)=={'path','type','mode','uid','gid','xattrs','size','sha256','target','mtime'} \
                and entry['type'] in POPULATION_TYPES and entry['mtime']==value['sourceDateEpoch'] \
                and all(type(entry[key]) is int for key in ('mode','uid','gid')) and type(entry['xattrs']) is dict
            paths.append(entry.get('path'))
        if not ok or paths!=sorted(paths) or len(set(paths))!=len(paths) or not paths or paths[0]!='/': raise ValueError
        return value
    except (ValueError,TypeError,KeyError,AttributeError): _fail('POPULATION_INVALID')


def construct(population, base, *, epoch, tool, runner, xattrs=_linux_xattrs):
    """Build step 8: record the population manifest, run the fixed mke2fs argv (construct_argv) through RUNNER(argv,
    env) to write BASE, check that the population did not change, and check the image: a whole number of 512-byte
    sectors (BASE_SECTORS) and exactly the filesystem's own size (BASE_SIZE). Returns (manifest bytes, record)."""
    population=_safe_path(population,'POPULATION_UNSAFE'); base=_safe_path(base,'UNAUTHORIZED_INPUT')
    if os.path.lexists(base): _fail('OUTPUT_EXISTS')
    manifest=population_manifest(population,epoch=epoch,xattrs=xattrs)
    argv=construct_argv(tool,population,base); env=construct_environment(epoch)
    tool_sha,_=_file_sha(tool)
    try: runner(argv,env)
    except ApplianceError: raise
    except Exception: _fail('TOOL_FAILURE')
    if population_manifest(population,epoch=epoch,xattrs=xattrs)!=manifest: _fail('INPUT_CHANGED')
    try: s=os.lstat(base)
    except OSError: _fail('TOOL_FAILURE')
    if not stat.S_ISREG(s.st_mode): _fail('ARTIFACT_MISMATCH')
    if s.st_size%VZ_SECTOR_BYTES: _fail('BASE_SECTORS')
    if s.st_size!=BASE_BYTES: _fail('BASE_SIZE')
    base_sha,size=_file_sha(base)
    return manifest,{'version':1,'argv':list(argv),'environment':env,'toolSHA256':tool_sha,
                     'base':{'sha256':base_sha,'sizeBytes':size},'populationManifestSHA256':_sha(manifest)}


def _native_runner(argv, env):
    import subprocess
    subprocess.run(list(argv),env=env,stdin=subprocess.DEVNULL,check=True)


def _text_fact(path, *, single=False):
    try:
        text=Path(path).read_bytes().decode('utf-8')
    except (OSError,UnicodeError): _fail('FACT_INVALID')
    if single:
        if text.endswith('\n'): text=text[:-1]
        if not text or '\n' in text or any(not 0x20<=ord(c)<=0x7e for c in text): _fail('FACT_INVALID')
    return text


def _verified_inputs(value):
    if (type(value) is not dict or set(value)!={'version','inputs'} or value['version']!=1
            or type(value['inputs']) is not list or not value['inputs']): _fail('FACT_INVALID')
    ids=[]
    for item in value['inputs']:
        if (type(item) is not dict or set(item)!={'id','url','sha256','sizeBytes','verification','signingKeyFingerprint'}
                or type(item['id']) is not str or not re.fullmatch('[A-Za-z0-9._-]{1,64}',item['id'])
                or type(item['url']) is not str or not re.fullmatch('https://[!-~]{1,2000}',item['url'])
                or type(item['sha256']) is not str or not _HEX64.fullmatch(item['sha256'])
                or type(item['sizeBytes']) is not int or not 0<item['sizeBytes']<=MAX_EXPANDED_BYTES
                or item['verification'] not in _INPUT_VERIFICATION
                or (item['verification']=='PUBLISHER_SIGNED')!=(type(item['signingKeyFingerprint']) is str)
                or (item['signingKeyFingerprint'] is not None and not _FINGERPRINT.fullmatch(item['signingKeyFingerprint']))):
            _fail('FACT_INVALID')
        ids.append(item['id'])
    if len(set(ids))!=len(ids): _fail('FACT_INVALID')
    return value['inputs']


def _run_files(run):
    """{relative path: {sha256, sizeBytes}} of every regular file in the run directory but build-record.json."""
    run=Path(run); result={}
    for root,dirs,files in os.walk(run,followlinks=False):
        for name in dirs:
            if stat.S_ISLNK(os.lstat(os.path.join(root,name)).st_mode): _fail('RUN_UNSAFE')
        for name in files:
            path=Path(root)/name; relative=path.relative_to(run).as_posix()
            if relative==BUILD_RECORD: continue
            if not stat.S_ISREG(os.lstat(path).st_mode): _fail('RUN_UNSAFE')
            sha,size=_file_sha(path); result[relative]={'sha256':sha,'sizeBytes':size}
    return dict(sorted(result.items()))


def _required_run_files():
    samples=[RUN_SAMPLES+'/'+id for id,_ in _construct_checks()._samples()]
    readback=[RUN_READBACK+'/'+name for name in sorted(READBACK_NAMES.values())]+[RUN_READBACK+'/'+READBACK_RECORD]
    return sorted([RUN_KERNEL,RUN_CONFIG,RUN_INITRAMFS,RUN_BASE,RUN_POPULATION,RUN_PYTHON,*RUN_DEBUGFS,*samples,*readback])


def build_record(run, facts) -> bytes:
    """Build step 10: build-record.json for the run directory RUN from the facts directory FACTS (contract S5 lists
    each file). The full .config is kept under kernelConfig, whose sha256 and sizeBytes are the values M26 is compared
    with (ruling S2-R60 Q7)."""
    run=Path(run); facts=Path(facts); outputs=_run_files(run)
    missing=[name for name in _required_run_files() if name not in outputs]
    if missing: _fail('RUN_INCOMPLETE')
    epoch_text=_text_fact(facts/'source-date-epoch',single=True)
    if not re.fullmatch('[1-9][0-9]{0,12}',epoch_text): _fail('FACT_INVALID')
    epoch=int(epoch_text); replica=_text_fact(facts/'replica',single=True); commit=_text_fact(facts/'commit',single=True)
    if replica not in ('a','b') or not _COMMIT.fullmatch(commit): _fail('FACT_INVALID')
    dpkg=_text_fact(facts/'runner/dpkg-query')
    runner={'imageOS':_text_fact(facts/'runner/image-os',single=True),
            'imageVersion':_text_fact(facts/'runner/image-version',single=True),
            'osRelease':_text_fact(facts/'runner/os-release'),'gccVersion':_text_fact(facts/'runner/gcc-version'),
            'dpkgQuery':dpkg,'dpkgQuerySHA256':_sha(dpkg.encode('utf-8'))}
    def document(name): return _strict_json(_read_fact(facts/name),'FACT_INVALID',BUILD_RECORD_MAX_BYTES)
    inputs=_verified_inputs(document('inputs-verified.json'))
    exceptions=document('exceptions.json')
    if (type(exceptions) is not dict or set(exceptions)!={'sampleSHA256s','version'}
            or type(exceptions['sampleSHA256s']) is not dict
            or any(exceptions['sampleSHA256s'].get(id)!=outputs[RUN_SAMPLES+'/'+id]['sha256']
                   for id in ('capability-attempt','setuid-attempt'))
            or len(exceptions['sampleSHA256s'])!=2): _fail('FACT_INVALID')
    # Review m6: the epoch is the population manifest's, and the config check is of this run's kernel.config.
    if read_population_manifest((run/RUN_POPULATION).read_bytes())['sourceDateEpoch']!=epoch: _fail('FACT_INVALID')
    config_check=document('checks/config.json')
    if type(config_check) is not dict or config_check.get('configSHA256')!=outputs[RUN_CONFIG]['sha256']:
        _fail('FACT_INVALID')
    admission=document('checks/rootfs-admission.json')
    if type(admission) is not dict or admission.get('admitted') is not True or admission.get('refused')!=[]:
        _fail('FACT_INVALID')
    construct_record=document('construct.json')
    if (type(construct_record) is not dict or construct_record.get('base')!=outputs[RUN_BASE]
            or construct_record.get('populationManifestSHA256')!=outputs[RUN_POPULATION]['sha256']): _fail('FACT_INVALID')
    config=(run/RUN_CONFIG).read_bytes()
    try: config_text=config.decode('ascii')
    except UnicodeError: _fail('FACT_INVALID')
    toolchain={}
    if (facts/'toolchain').is_dir():
        for path in sorted((facts/'toolchain').iterdir()): toolchain[_population_name(path.name)]=_text_fact(path)
    record={'version':1,'replica':replica,'commit':commit,'sourceDateEpoch':epoch,'buildEpochMs':epoch*1000,
            'network':BUILD_RECORD_NETWORK,'runner':runner,'inputs':inputs,
            'privilegeExceptions':exceptions['sampleSHA256s'],
            'normalize':{'base':document('normalize-base.json'),'check':document('normalize-check.json')},
            'construct':construct_record,
            'checks':{'config':config_check,'elfExec':document('checks/elf-exec.json'),
                      'pyc':document('checks/pyc.json'),'ldd':document('checks/ldd.json'),'rootfsAdmission':admission},
            'kernelConfig':{'sha256':outputs[RUN_CONFIG]['sha256'],'sizeBytes':outputs[RUN_CONFIG]['sizeBytes'],
                            'text':config_text},
            'pythonConfigure':_text_fact(facts/'python-configure'),'toolchain':toolchain,'outputs':outputs}
    data=_sidecar(record)
    if len(data)>BUILD_RECORD_MAX_BYTES: _fail('FACT_INVALID')
    return data


def _read_fact(path):
    try: return Path(path).read_bytes()
    except OSError: _fail('FACT_INVALID')


def read_build_record(data) -> dict:
    """The strict reader of build-record.json: canonical bytes, the exact top-level fields, the fields compare-builds
    and finalize use checked by type, dpkgQuerySHA256 the digest of dpkgQuery, and every required run name in outputs
    (review m6)."""
    value=_strict_json(data,'BUILD_RECORD_INVALID',BUILD_RECORD_MAX_BYTES)
    try:
        runner=value['runner']; config=value['kernelConfig']; outputs=value['outputs']
        ok=(set(value)=={'version','replica','commit','sourceDateEpoch','buildEpochMs','network','runner','inputs',
                         'privilegeExceptions','normalize','construct','checks','kernelConfig','pythonConfigure',
                         'toolchain','outputs'}
            and value['version']==1 and value['replica'] in ('a','b') and type(value['commit']) is str
            and _COMMIT.fullmatch(value['commit']) is not None and type(value['sourceDateEpoch']) is int
            and value['buildEpochMs']==value['sourceDateEpoch']*1000 and value['network']==BUILD_RECORD_NETWORK
            and set(runner)=={*_RUNNER_FIELDS,'dpkgQuery'} and all(type(v) is str for v in runner.values())
            and runner['dpkgQuerySHA256']==_sha(runner['dpkgQuery'].encode('utf-8'))
            and set(config)=={'sha256','sizeBytes','text'} and type(config['text']) is str
            and config['sha256']==_sha(config['text'].encode('ascii')) and config['sizeBytes']==len(config['text'])
            and type(outputs) is dict and outputs.get(RUN_CONFIG)=={'sha256':config['sha256'],'sizeBytes':config['sizeBytes']}
            and all(type(v) is dict and set(v)=={'sha256','sizeBytes'} and type(v['sha256']) is str
                    and _HEX64.fullmatch(v['sha256']) and type(v['sizeBytes']) is int for v in outputs.values())
            and set(_required_run_files())<=set(outputs)
            and _sidecar(value)==data)
        if not ok: raise ValueError
        return value
    except (ValueError,TypeError,KeyError,AttributeError,UnicodeError): _fail('BUILD_RECORD_INVALID')


def _python_members(path):
    rows=[]
    with tarfile.open(path,mode='r:') as archive:   # uncompressed only: CI writes the runtime tars plain (review m7)
        for member in archive:
            row={'name':member.name,'type':member.type.decode('latin-1'),'mode':member.mode,'size':member.size,
                 'linkname':member.linkname or None,'sha256':None}
            if member.isreg():
                digest=hashlib.sha256()
                with archive.extractfile(member) as stream:
                    for chunk in iter(lambda: stream.read(1048576),b''): digest.update(chunk)
                row['sha256']=digest.hexdigest()
            rows.append(row)
    return rows


def _readback_item(run):
    """The seven read-back files and readback.json's files map. readback.json's baseSHA256 is the base image's digest,
    which is out of scope: it is checked against this run's own base instead of compared."""
    directory=Path(run)/RUN_READBACK
    record=_strict_json((directory/READBACK_RECORD).read_bytes(),'READBACK_INVALID',65536)
    files={path:(directory/name).read_bytes() for path,name in READBACK_NAMES.items()}
    if (set(record)!={'baseSHA256','files'} or record['baseSHA256']!=_file_sha(Path(run)/RUN_BASE)[0]
            or readback_record(record['baseSHA256'],files)!=(directory/READBACK_RECORD).read_bytes()):
        _fail('READBACK_INVALID')
    return {'files':record['files'],'bytes':{path:_sha(data) for path,data in sorted(files.items())}}


def _comparison_items(run):
    """{in-scope item id: comparable value} of one run (COMPARISON_SCOPE['in'] order)."""
    run=Path(run); checks=_construct_checks()
    def item(id):
        if id=='kernel-image': return _file_sha(run/RUN_KERNEL)
        if id=='kernel-config': return _file_sha(run/RUN_CONFIG)
        if id=='initramfs': return _file_sha(run/RUN_INITRAMFS)
        if id=='population-manifest':
            data=(run/RUN_POPULATION).read_bytes(); read_population_manifest(data); return _sha(data)
        if id=='helper-samples': return checks.check_elf_exec(run/RUN_SAMPLES)
        if id=='python-members': return _python_members(run/RUN_PYTHON)
        if id=='readback': return _readback_item(run)
        if id=='base-debugfs-listing':
            ls,ea,contents=(run/name for name in RUN_DEBUGFS)
            return _sha(checks.debugfs_listing(ls.read_bytes(),ea.read_bytes(),contents))
        raise KeyError(id)
    result={}
    for id in COMPARISON_SCOPE['in']:
        try: result[id]=item(id)
        except Exception as error:   # any failure is that item's (review m7): printed, never a traceback
            result[id]=('UNREADABLE',getattr(error,'code',type(error).__name__))
    return result


def compare_builds(run_a, run_b, *, out=None, err=None) -> int:
    """Compare the two construction runs over exactly COMPARISON_SCOPE. Exit 2 (printing runner-image) when the runner
    images differ: no comparison is attempted. Otherwise each run is first checked against its own build record (every
    file's digest; record-a or record-b printed on a mismatch), the commit, epoch and replicas are checked, and every
    in-scope item that differs (or cannot be read) is printed: exit 1 if any line was printed, else 0. Out-of-scope
    items go to ERR as OUT_OF_SCOPE lines and never change the exit status."""
    out=sys.stdout if out is None else out; err=sys.stderr if err is None else err
    records=[]
    for label,run in (('a',run_a),('b',run_b)):
        try: records.append(read_build_record((Path(run)/BUILD_RECORD).read_bytes()))
        except Exception:
            print('record-'+label,file=out); return 1
    a,b=records
    if [a['runner'][key] for key in _RUNNER_FIELDS]!=[b['runner'][key] for key in _RUNNER_FIELDS]:
        print('runner-image',file=out); return 2
    differing=[]
    for label,run,record in (('a',run_a,a),('b',run_b,b)):
        try: files=_run_files(run)
        except Exception: files=None
        if files!=record['outputs'] or record['replica']!=label: differing.append('record-'+label)
    if (a['commit'],a['sourceDateEpoch'])!=(b['commit'],b['sourceDateEpoch']): differing.append('commit')
    if not differing:
        left,right=_comparison_items(run_a),_comparison_items(run_b)
        differing=[id for id in COMPARISON_SCOPE['in']
                   if left[id]!=right[id] or (type(left[id]) is tuple and left[id][:1]==('UNREADABLE',))]
        base_equal=a['outputs'][RUN_BASE]==b['outputs'][RUN_BASE]
        print('OUT_OF_SCOPE base-image-bytes '+('EQUAL' if base_equal else 'DIFFERENT'),file=err)
        for id in COMPARISON_SCOPE['out'][1:]: print('OUT_OF_SCOPE '+id+' NOT_COMPARED',file=err)
    for id in differing: print(id,file=out)
    return 1 if differing else 0


def _usage(err):
    print('usage: assemble.py construct|readback|build-record|compare-builds|check-config|check-elf-exec|check-pyc|'
          'check-ldd|debugfs-listing|check-inputs|record-inputs|admit-rootfs ...',file=err)
    return 78


def _write_new(path, data):
    with open(path,'xb') as handle: handle.write(data)


def construction_cli(argv, *, out=None, err=None, platform=None, euid=None):
    """The construction subcommands (contract S5). Each prints its canonical summary and exits 0, or prints
    "REFUSED <code>" and exits 1; a usage error exits 78."""
    out=sys.stdout if out is None else out; err=sys.stderr if err is None else err
    if not argv: return _usage(err)
    command,args=argv[0],argv[1:]
    if command=='compare-builds':
        if len(args)!=2: return _usage(err)
        try: return compare_builds(args[0],args[1],out=out,err=err)
        except Exception:   # a last guard (review m7): an item id, never a traceback
            print('compare-builds',file=out); return 1
    checks=_construct_checks()
    try:
        if command=='check-inputs' and len(args)==1:
            out.write(input_plan(Path(args[0]).read_bytes())); return 0
        if command=='admit-rootfs' and len(args)==2:
            report=rootfs_admission(args[0]); _write_new(args[1],_sidecar(report))
            if not report['admitted']: _fail('ROOTFS_ADMISSION')
            summary={'version':1,'admitted':True}
        elif command=='record-inputs' and len(args)==3:
            data=record_inputs(Path(args[0]).read_bytes(),args[1]); _write_new(args[2],data)
            summary={'version':1,'inputsVerifiedSHA256':_sha(data)}
        elif command=='check-config' and len(args)==2:
            summary=checks.check_config(Path(args[0]).read_bytes(),Path(args[1]).read_bytes())
        elif command=='check-elf-exec' and len(args)==2:
            digests=checks.check_elf_exec(args[0])
            _write_new(args[1],_sidecar({'sampleSHA256s':{id:digests[id] for id in ('capability-attempt','setuid-attempt')},
                                         'version':1}))
            summary={'version':1,'samples':digests}
        elif command=='check-pyc' and len(args)==1: summary=checks.check_pyc(args[0])
        elif command=='check-ldd' and len(args)>=3:
            names=[Path(p).name for p in args[2:]]
            if len(set(names))!=len(names): _fail('LDD_FORMAT')
            summary=checks.check_ldd(args[0],args[1],{Path(p).name:Path(p).read_bytes() for p in args[2:]})
        elif command=='debugfs-listing' and len(args)==4:
            _write_new(args[3],checks.debugfs_listing(Path(args[0]).read_bytes(),Path(args[1]).read_bytes(),args[2]))
            summary={'version':1,'listingSHA256':_file_sha(args[3])[0]}
        elif command=='readback' and len(args)==2:
            directory=Path(args[1])
            files={path:(directory/name).read_bytes() for path,name in READBACK_NAMES.items()}
            data=readback_record(_file_sha(args[0])[0],files); _write_new(directory/READBACK_RECORD,data)
            summary={'version':1,'readbackSHA256':_sha(data)}
        elif command=='build-record' and len(args)==3:
            data=build_record(args[0],args[1]); _write_new(args[2],data)
            summary={'version':1,'buildRecordSHA256':_sha(data)}
        elif command=='construct' and len(args)==12 and args[0::2]==['--population','--base','--epoch','--mke2fs',
                                                                    '--manifest','--record']:
            options=dict(zip(args[0::2],args[1::2]))
            platform=sys.platform if platform is None else platform
            euid=(os.geteuid() if euid is None else euid)
            if not platform.startswith('linux') or euid!=0 or not hasattr(os,'listxattr'): _fail('TOOL_UNAVAILABLE')
            if not re.fullmatch('[1-9][0-9]{0,12}',options['--epoch']): _fail('POPULATION_UNSAFE')
            manifest,record=construct(options['--population'],options['--base'],epoch=int(options['--epoch']),
                                      tool=options['--mke2fs'],runner=_native_runner)
            _write_new(options['--manifest'],manifest); _write_new(options['--record'],_sidecar(record))
            summary={'version':1,'baseSHA256':record['base']['sha256']}
        else: return _usage(err)
    except (ApplianceError,checks.ConstructError) as error:
        print('REFUSED '+error.code+(' '+error.detail if getattr(error,'detail','') else ''),file=err); return 1
    except (OSError,ValueError,tarfile.TarError,EOFError) as error:
        print('REFUSED IO '+type(error).__name__,file=err); return 1
    print(_sidecar(summary).decode('ascii'),file=out)
    return 0


def cli(argv):
    """The construction subcommands (Stage 2 Task 18a, construction_cli). Anything else is reserved: exit 78, no runner
    and no input effects. finalize is Task 18c's."""
    return construction_cli(argv)


if __name__=='__main__':
    sys.exit(cli(sys.argv[1:]))
