"""Synthetic byte fixtures; actual image tools and appliance construction never run."""
import copy
import hashlib
import importlib.util
import io
import json
import os
import subprocess
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('appliance_assembly', ROOT / 'appliance/assemble.py')
a = importlib.util.module_from_spec(spec)
import sys
sys.modules[spec.name] = a
spec.loader.exec_module(a)

def sha(data): return hashlib.sha256(data).hexdigest()
def wire(value): return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

FEATURES = ['CONFIG_NAMESPACES', 'CONFIG_PID_NS', 'CONFIG_SECCOMP', 'CONFIG_SECCOMP_FILTER', 'CONFIG_TMPFS', 'CONFIG_USER_NS', 'CONFIG_VIRTIO', 'CONFIG_VIRTIO_BLK', 'CONFIG_VIRTIO_CONSOLE', 'CONFIG_VIRTIO_VSOCKETS', 'CONFIG_VSOCKETS']
PAYLOAD = ['controller', 'guestBootstrap', 'guestProbes', 'proxy', 'rolePolicy', 'routePolicy', 'seccompPolicy', 'verifier']
LEGACY_FEATURES = FEATURES[:]
LEGACY_PAYLOAD = PAYLOAD[:]
FEATURES = sorted(FEATURES + ['CONFIG_AUDIT', 'CONFIG_AUDITSYSCALL', 'CONFIG_INOTIFY_USER', 'CONFIG_IPC_NS', 'CONFIG_PROC_CHILDREN'])
PAYLOAD = sorted(PAYLOAD + ['browserWorker'])
REFERENCE_DIGEST = 'a2e1be5762976e07f270c6646ce5e4d94c48efcc2c78dacaf29ed3e32471be7d'
# Stage 2 Task 2: the event reference v2 digest (one of its five pins; contract S3).
REFERENCE_V2_DIGEST = 'b2afa2eb4239d275e6a310167057ecb26dceb1d22daa4a3baf014fb0513fed6d'
MEMBER_MAPPING = {
    'browserWorker':('', '/opt/acceptance/guest/browser-worker.cjs'),
    'controller':('', '/opt/acceptance/guest/controller.cjs'),
    'proxy':('', '/opt/acceptance/guest/proxy.py'),
    'verifier':('', '/opt/acceptance/guest/verifier.cjs'),
    'node':('bin/node', '/opt/acceptance/runtime/node/bin/node'),
    'python':('bin/python3', '/opt/acceptance/runtime/python/bin/python3'),
    'chromium':('chrome', '/opt/acceptance/runtime/chromium/chrome')}
BASE = ['chromium', 'contracts', 'hostBroker', 'hostLauncher', 'initramfs', 'kernel', 'kernelConfig', 'node', 'playwright', 'python', 'rootfs']

def policy(version=2):
    return {
        'layout': {'guest': '/opt/acceptance/guest', 'contracts': '/opt/acceptance/contracts', 'nodeModules': '/opt/acceptance/node_modules', 'probes': '/opt/acceptance/tests/guest', 'bootstrap': '/opt/acceptance/guest/confinement.py', **{n+'Root': '/run/acceptance/'+n for n in ['controller','browser','verifier','proxy']}},
        'roles': {'controller':10001, 'browser':10002, 'verifier':10003, 'proxy':10004},
        'devices': {'bootLoader':'LINUX', 'baseBlock':'VIRTIO_READ_ONLY', 'entropy':1, 'serial':1, 'serialAttachment':'PRIVATE_PIPE', 'vsock':1, 'vsockHostCID':2, 'vsockPort':4050, **{n:0 for n in ['network','networkAttachments','shares','usb','audio','graphics','input','balloon','extra','hostTCPAdmin']}},
        'storage': {'baseReadOnly':True, 'writableDisks':0, 'runState':'TMPFS', **{n:False for n in ['guestSwap','zramSwap','hibernation','saveRestore','persistentCrash','hostShares']}},
        'resources': {'cpuCount':2, 'memoryBytes':2147483648, 'runTmpfsBytes':268435456, 'crashTmpfsBytes':1048576, 'shmBytes':67108864, 'tmpfsInodes':4096, 'aggregateTunnelBytes':1048576, 'idleTimeoutMs':10000, 'runTimeoutMs':60000, 'maxTunnels':16},
        'runtime': {'nodePath':'/opt/acceptance/runtime/node/bin/node', 'pythonPath':'/opt/acceptance/runtime/python/bin/python3', 'browserPath':'/opt/acceptance/runtime/chromium/chrome', 'browserSandbox':True, 'headless':True, 'nativeABIOnly':True, 'guestProxyAddress':'127.0.0.1', 'guestProxyPort':3128, 'vsockRole':'proxy', 'consoleRole':'controller', 'secretInputs':'NONE', 'downloads':False},
        'kernelFeatures':FEATURES if version == 2 else LEGACY_FEATURES,
        'compatibility':{'macOSMinimum':'14.0', 'sdkVersion':'27.0', 'hostArchitecture':'arm64'}}

def archive(entries):
    sink=io.BytesIO()
    with tarfile.open(fileobj=sink, mode='w') as tf:
        for name, content, kind, target, mode in entries:
            info=tarfile.TarInfo(name); info.mode=mode
            if kind == 'file':
                info.size=len(content); tf.addfile(info, io.BytesIO(content))
            else:
                info.type={'sym':tarfile.SYMTYPE,'hard':tarfile.LNKTYPE,'fifo':tarfile.FIFOTYPE,'dir':tarfile.DIRTYPE}[kind]
                info.linkname=target; tf.addfile(info)
    return sink.getvalue()

ARCHIVE_PATHS={'rootfs':'usr/share/synthetic-marker', 'node':'bin/node', 'python':'bin/python3', 'chromium':'chrome', 'playwright':'package.json', 'contracts':'schema.json'}

def artifact(id, data):
    return {'id':id, 'sha256':sha(data), 'sizeBytes':len(data), 'version':'synthetic-v1', 'sourceId':'synthetic-'+id}

class Fixture:
    def __init__(self, root, version=2):
        self.root=root; self.locations={}; self.bytes={}
        for id in BASE:
            data=('SYNTHETIC NONBOOTABLE '+id+'\n').encode()
            if id in ARCHIVE_PATHS:
                data=archive([(ARCHIVE_PATHS[id],data,'file','',0o755 if id in ['node','python','chromium'] else 0o644)])
            if id == 'kernelConfig': data=''.join(k+'=y\n' for k in (FEATURES if version == 2 else LEGACY_FEATURES)).encode()
            self.bytes[id]=data
            path=root/(id+'.fixture'); path.write_bytes(data); self.locations[id]=path
        tool=b'SYNTHETIC NONEXECUTABLE TOOL\n'; self.tool=root/'mke2fs.fixture'; self.tool.write_bytes(tool)
        self.manifest={'manifestVersion':version,'kind':'ASSEMBLY_INPUTS','architecture':'aarch64','distribution':'ubuntu-24.04','policy':policy(version),'payloadState':'INCOMPLETE','missingPayload':PAYLOAD if version == 2 else LEGACY_PAYLOAD,'artifacts':[artifact(id,self.bytes[id]) for id in BASE],'tools':[artifact('mke2fs',tool)],'provenance':{'sourceRevision':'0'*40,'approvalId':'synthetic-review','buildEnvironmentId':'synthetic-offline','inputClass':'SYNTHETIC'}}
        if version == 2:
            self.manifest['policy']['layout']['browserWorker']='/opt/acceptance/guest/browser-worker.cjs'
            self.manifest['policy']['bootstrapComposition']={'version':1,'eventSource':'LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V1','referenceDigest':REFERENCE_DIGEST,'frameBytes':16384,'cleanupMs':60000,'eventQueueCount':256,'eventQueueBytes':1048576}
    def complete(self):
        for id in PAYLOAD:
            data=('SYNTHETIC '+id+'\n').encode()
            if id == 'guestProbes': data=archive([('probe.txt',data,'file','',0o644)])
            path=self.root/(id+'.fixture'); path.write_bytes(data)
            self.bytes[id]=data; self.locations[id]=path
            self.manifest['artifacts'].append(artifact(id,data))
        self.manifest['artifacts'].sort(key=lambda x:x['id'])
        self.manifest['payloadState']='COMPLETE'; self.manifest['missingPayload']=[]
    def replace(self,id,data):
        self.bytes[id]=data; self.locations[id].write_bytes(data)
        self.manifest['artifacts']=[artifact(id,data) if x['id']==id else x for x in self.manifest['artifacts']]
    def validate(self, manifest=None):
        m=manifest if manifest is not None else self.manifest
        return a.validate_inputs(m,locations=self.locations,tool_locations={'mke2fs':self.tool},expected_inputs_digest=sha(wire(m)))

class FakeImageTool:
    def __init__(self, action=None): self.commands=[]; self.action=action; self.consumed={}
    def run(self, command):
        self.commands.append(command)
        if self.action: return self.action(command)
        self.consumed={id:path.read_bytes() for id,path in command.snapshots}
        command.output.write_bytes(b'SYNTHETIC BASE CONTRACT BYTES\n')

class ApplianceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='appliance-contract-'); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.f=Fixture(self.root)
    def denied(self, code, fn):
        with self.assertRaises(a.ApplianceError) as caught: fn()
        self.assertEqual(caught.exception.code,code)
    def test_wrong_architecture_denied(self):
        self.f.manifest['architecture']='x86_64'; self.denied('ARCHITECTURE',self.f.validate)
    def test_unknown_duplicate_and_ambiguous_wire_denied(self):
        raw=wire(self.f.manifest)
        for replacement in [b'2,"manifestVersion":2',b'2.0',b'2e0',b'true',b'-0',b'3']:
            changed=raw.replace(b'"manifestVersion":2',b'"manifestVersion":'+replacement)
            self.denied('INVALID_MANIFEST',lambda:a.decode_inputs(changed))
        for changed in [raw[:-1]+b',"extra":0}',b' '*65537+raw]:
            with self.subTest(wire=changed[:30]): self.denied('INVALID_MANIFEST',lambda:a.decode_inputs(changed))
    def test_missing_resources_and_integer_bounds_denied(self):
        for key,value in [('cpuCount',0),('memoryBytes',17179869185),('maxTunnels',17),('shmBytes',0),('tmpfsInodes',65537),('aggregateTunnelBytes',1073741825)]:
            m=copy.deepcopy(self.f.manifest); m['policy']['resources'][key]=value
            with self.subTest(key=key): self.denied('POLICY',lambda:self.f.validate(m))
        m=copy.deepcopy(self.f.manifest); del m['policy']['resources']['cpuCount']
        self.denied('INVALID_MANIFEST',lambda:self.f.validate(m))
    def test_role_device_layout_storage_runtime_drift_denied(self):
        for group,key,value in [('roles','browser',0),('devices','network',1),('devices','serial',2),('devices','serialAttachment','STDIO'),('devices','vsockPort',4051),('storage','baseReadOnly',False),('storage','writableDisks',1),('storage','saveRestore',True),('runtime','browserSandbox',False),('runtime','downloads',True),('layout','guest','/home/guest')]:
            m=copy.deepcopy(self.f.manifest); m['policy'][group][key]=value
            with self.subTest(key=key): self.denied('POLICY',lambda:self.f.validate(m))
    def test_missing_or_unpinned_runtime_denied(self):
        for id in ['node','python','playwright','chromium']:
            m=copy.deepcopy(self.f.manifest); m['artifacts']=[x for x in m['artifacts'] if x['id']!=id]
            with self.subTest(id=id): self.denied('MISSING_RUNTIME',lambda:self.f.validate(m))
        m=copy.deepcopy(self.f.manifest); m['artifacts'][0]['sha256']=''
        self.denied('INVALID_MANIFEST',lambda:self.f.validate(m))
    def test_identity_and_byte_hash_denied(self):
        self.denied('IDENTITY_MISMATCH',lambda:a.validate_inputs(self.f.manifest,locations=self.f.locations,tool_locations={'mke2fs':self.f.tool},expected_inputs_digest='f'*64))
        self.f.locations['kernel'].write_bytes(b'tampered')
        self.denied('ARTIFACT_MISMATCH',self.f.validate)
    def test_missing_module_or_contradictory_kernel_config_denied(self):
        for suffix in [b'',b'CONFIG_VSOCKETS=m\n',b'CONFIG_VSOCKETS=y\nCONFIG_VSOCKETS=n\n']:
            self.f.replace('kernelConfig',''.join(k+'=y\n' for k in FEATURES if k!='CONFIG_VSOCKETS').encode()+suffix)
            with self.subTest(suffix=suffix): self.denied('KERNEL_FEATURE',self.f.validate)
    def test_unauthorized_extra_input_and_location_denied(self):
        self.f.locations['secret']=self.f.tool
        self.denied('UNAUTHORIZED_INPUT',self.f.validate)
    def test_incomplete_payload_cannot_be_declared_complete(self):
        self.f.manifest['payloadState']='COMPLETE'; self.f.manifest['missingPayload']=[]
        self.denied('PAYLOAD_INCOMPLETE',self.f.validate)
    def test_archive_traversal_absolute_and_special_denied(self):
        for entry in [('../escape',b'x','file','',0o644),('/absolute',b'x','file','',0o644),('usr/fifo',b'','fifo','',0o644),('usr/bin/x',b'x','file','',0o4755)]:
            self.f.replace('rootfs',archive([entry])); self.denied('ARCHIVE_UNSAFE',self.f.validate)
    def test_archive_symlink_hardlink_escape_and_cycle_denied(self):
        for entries in [[('usr/link',b'','sym','../../escape',0o777)],[('usr/link',b'','hard','../escape',0o644)],[('a',b'','sym','b',0o777),('b',b'','sym','a',0o777)],[('usr',b'','sym','etc',0o777),('usr/new',b'x','file','',0o644)]]:
            self.f.replace('rootfs',archive(entries)); self.denied('ARCHIVE_UNSAFE',self.f.validate)
    def test_archive_safe_relative_links_and_bounded_members(self):
        self.f.replace('rootfs',archive([('usr/data',b'synthetic','file','',0o644),('usr/link',b'','sym','data',0o777),('usr/hard',b'','hard','usr/data',0o644)]))
        self.assertIsNotNone(self.f.validate())
        self.f.replace('rootfs',archive([('usr/data',b'x','file','',0o644),('usr/data',b'y','file','',0o644)]))
        self.denied('ARCHIVE_UNSAFE',self.f.validate)
    def test_archive_runtime_secret_and_unauthorized_path_denied(self):
        for name,code in [('etc/.env','SECRET_MATERIAL'),('home/matt/cookies.json','SECRET_MATERIAL'),('root/.ssh/id_rsa','SECRET_MATERIAL'),('opt/acceptance/guest/injected.py','UNAUTHORIZED_INPUT')]:
            self.f.replace('rootfs',archive([(name,b'synthetic forbidden material','file','',0o600)])); self.denied(code,self.f.validate)
    def test_runtime_archive_must_contain_fixed_executable(self):
        self.f.replace('chromium',archive([('other',b'x','file','',0o755)]))
        self.denied('MISSING_RUNTIME',self.f.validate)
    def test_symlink_and_hardlinked_input_denied(self):
        original=self.f.locations['kernel']; alias=self.root/'alias'; alias.symlink_to(original)
        self.f.locations['kernel']=alias; self.denied('UNAUTHORIZED_INPUT',self.f.validate)
        alias.unlink(); os.link(original,alias); self.denied('UNAUTHORIZED_INPUT',self.f.validate)
    def test_input_substitution_before_consumption_denied(self):
        checked=self.f.validate(); self.f.locations['kernel'].write_bytes(b'substitution')
        fake=FakeImageTool(); self.denied('INPUT_CHANGED',lambda:a.assemble(checked,self.root/'out',image_tool=fake))
        self.assertEqual(fake.commands,[]); self.assertFalse((self.root/'out').exists())
    def test_tool_substitution_denied(self):
        checked=self.f.validate(); self.f.tool.write_bytes(b'substitution')
        self.denied('INPUT_CHANGED',lambda:a.assemble(checked,self.root/'out',image_tool=FakeImageTool()))
    def test_input_mutation_by_runner_denied_and_partial_cleanup_confined(self):
        checked=self.f.validate(); sibling=self.root/'keep'; sibling.write_bytes(b'keep')
        def attack(command):
            self.f.locations['kernel'].write_bytes(b'substitution'); command.output.write_bytes(b'fake')
        self.denied('INPUT_CHANGED',lambda:a.assemble(checked,self.root/'out',image_tool=FakeImageTool(attack)))
        self.assertEqual(sibling.read_bytes(),b'keep'); self.assertFalse((self.root/'out').exists())
        self.assertEqual(list(self.root.glob('.out.partial-*')),[])
    def test_output_exists_file_directory_and_symlink_denied(self):
        for kind in ['file','directory','symlink']:
            out=self.root/kind
            if kind=='file': out.write_bytes(b'keep')
            elif kind=='directory': out.mkdir(); (out/'keep').write_bytes(b'keep')
            else: out.symlink_to(self.root/'missing')
            self.denied('OUTPUT_EXISTS',lambda:a.assemble(self.f.validate(),out,image_tool=FakeImageTool()))
            self.assertTrue(os.path.lexists(out))
    def test_symlink_output_parent_denied(self):
        alias=self.root/'alias'; alias.symlink_to(self.root,target_is_directory=True)
        self.denied('UNAUTHORIZED_INPUT',lambda:a.assemble(self.f.validate(),alias/'out',image_tool=FakeImageTool()))
    def test_runner_failure_cleanup_and_no_fallback(self):
        def fail(command): command.output.write_bytes(b'partial'); raise RuntimeError('private detail')
        self.denied('TOOL_FAILURE',lambda:a.assemble(self.f.validate(),self.root/'out',image_tool=FakeImageTool(fail)))
        self.assertFalse((self.root/'out').exists()); self.assertEqual(list(self.root.glob('.out.partial-*')),[])
        self.denied('TOOL_UNAVAILABLE',lambda:a.assemble(self.f.validate(),self.root/'out2',image_tool=None))
    def test_runner_output_symlink_substitution_denied(self):
        outside=self.root/'outside'; outside.write_bytes(b'keep')
        def attack(command): command.output.symlink_to(outside)
        self.denied('ARTIFACT_MISMATCH',lambda:a.assemble(self.f.validate(),self.root/'out',image_tool=FakeImageTool(attack)))
        self.assertEqual(outside.read_bytes(),b'keep')
    def test_synthetic_assembly_binds_exact_inputs_outputs_and_command(self):
        fake=FakeImageTool(); result=a.assemble(self.f.validate(),self.root/'out',image_tool=fake)
        self.assertIn('outputs',result)
        self.assertEqual(result['inputsDigest'],sha(wire(self.f.manifest)))
        self.assertEqual(result['components'],self.f.manifest['artifacts'])
        self.assertEqual(result['provenance']['assemblyMode'],'SYNTHETIC')
        self.assertEqual(result['manifestSigning'],'UNPERFORMED'); self.assertEqual(result['runtimeQualification'],'UNPERFORMED')
        outputs={x['id']:x for x in result['outputs']}
        self.assertEqual(outputs['base']['sha256'],sha(b'SYNTHETIC BASE CONTRACT BYTES\n'))
        self.assertEqual(outputs['kernel']['sha256'],sha(self.f.bytes['kernel']))
        self.assertEqual(len(fake.commands),1)
        self.assertEqual(fake.consumed,{**self.f.bytes,'mke2fs':b'SYNTHETIC NONEXECUTABLE TOOL\n'})
        cmd=fake.commands[0]
        self.assertEqual(cmd.argv,(str(cmd.tool_path),'-q','-t','ext4','-b','4096','-d',str(cmd.population),str(cmd.output),'262144'))
        self.assertEqual(cmd.tool_identity['sha256'],sha(self.f.tool.read_bytes()))
        provenance=json.loads((self.root/'out/provenance.json').read_bytes())
        self.assertEqual(provenance['inputsDigest'],result['inputsDigest'])
        self.assertEqual(provenance['manifestDigest'],sha(wire(result)))
        self.assertEqual(provenance['argv'],list(cmd.argv))
        self.assertEqual(a.decode_appliance(wire(result)),result)
    def test_synthetic_and_incomplete_cannot_be_qualified(self):
        result=a.assemble(self.f.validate(),self.root/'out',image_tool=FakeImageTool())
        self.denied('PAYLOAD_INCOMPLETE',lambda:a.require_qualified(result))
        # The wire cannot claim future proofs, even if a caller supplies them.
        changed=copy.deepcopy(result); changed['manifestSigning']='VERIFIED'
        self.denied('INVALID_MANIFEST',lambda:a.decode_appliance(wire(changed)))
    def test_cli_never_constructs_or_invokes_tool(self):
        self.assertNotEqual(a.cli(['--inputs',str(self.root/'nonexistent'),'--output',str(self.root/'out')]),0)
        self.assertFalse((self.root/'out').exists())
    def test_canonical_output_and_tamper_rejection(self):
        result=a.assemble(self.f.validate(),self.root/'out',image_tool=FakeImageTool())
        self.assertIn('outputs',result)
        self.assertEqual(a.canonical_manifest(result),wire(result))
        result['outputs'][1]['sha256']='f'*64
        self.denied('ARTIFACT_MISMATCH',lambda:a.decode_appliance(wire(result)))
    def test_private_key_material_denied_but_public_certificate_allowed(self):
        public=b"-----BEGIN CERTIFICATE-----\nSYNTHETIC PUBLIC CERTIFICATE DATA\n-----END CERTIFICATE-----\n"
        self.f.replace('rootfs',archive([('etc/ssl/certs/public.pem',public,'file','',0o644)]))
        self.assertIsNotNone(self.f.validate())
        private=b"SYNTHETIC DO NOT USE\n-----BEGIN PRIVATE KEY-----\nNOT A REAL KEY\n"
        self.f.replace('rootfs',archive([('etc/ssl/unknown.pem',private,'file','',0o600)]))
        self.denied('SECRET_MATERIAL',self.f.validate)
    def test_group_world_writable_payload_denied(self):
        self.f.replace('node',archive([('bin/node',b'synthetic','file','',0o777)]))
        self.denied('ARCHIVE_UNSAFE',self.f.validate)
    def test_snapshot_substitution_by_runner_denied(self):
        def attack(command):
            path=dict(command.snapshots)['kernel']; path.chmod(0o600); path.write_bytes(b'tampered')
            command.output.write_bytes(b'fake')
        self.denied('INPUT_CHANGED',lambda:a.assemble(self.f.validate(),self.root/'out',image_tool=FakeImageTool(attack)))
        self.assertFalse((self.root/'out').exists())
    def test_output_appearing_during_runner_preserved(self):
        out=self.root/'out'
        def attack(command):
            out.mkdir(); (out/'keep').write_bytes(b'other producer'); command.output.write_bytes(b'fake')
        self.denied('OUTPUT_EXISTS',lambda:a.assemble(self.f.validate(),out,image_tool=FakeImageTool(attack)))
        self.assertEqual((out/'keep').read_bytes(),b'other producer')
    def test_hardlinked_output_denied(self):
        outside=self.root/'outside'; outside.write_bytes(b'keep')
        def attack(command): os.link(outside,command.output)
        self.denied('ARTIFACT_MISMATCH',lambda:a.assemble(self.f.validate(),self.root/'out',image_tool=FakeImageTool(attack)))
        self.assertEqual(outside.read_bytes(),b'keep')
    def test_complete_synthetic_payload_still_cannot_qualify(self):
        for id in PAYLOAD:
            data=('SYNTHETIC '+id+'\n').encode()
            if id=='guestProbes': data=archive([('probe.txt',data,'file','',0o644)])
            path=self.root/(id+'.fixture'); path.write_bytes(data); self.f.locations[id]=path
            self.f.manifest['artifacts'].append(artifact(id,data))
        self.f.manifest['artifacts'].sort(key=lambda x:x['id'])
        self.f.manifest['payloadState']='COMPLETE'; self.f.manifest['missingPayload']=[]
        result=a.assemble(self.f.validate(),self.root/'out',image_tool=FakeImageTool())
        self.denied('SYNTHETIC_ONLY',lambda:a.require_qualified(result))
        changed=copy.deepcopy(result); changed['provenance']['assemblyMode']='NATIVE_ARM64_LINUX'
        self.denied('SIGNING_UNAVAILABLE',lambda:a.require_qualified(changed))
    def test_caller_record_cannot_create_approved_inputs(self):
        self.denied('UNAUTHORIZED_INPUT',lambda:a.ApprovedInputs(wire(self.f.manifest),(),()))
        self.denied('UNAUTHORIZED_INPUT',lambda:a.assemble(self.f.manifest,self.root/'out',image_tool=FakeImageTool()))
    def test_m1_helper_ceiling_and_safe_integer_unchanged(self):
        rule={'type':'object','fields':{'n':{'type':'integer','min':0,'max':9007199254740991}}}
        for data,limit in [(b'{"n":0}',65537),(b'{"n":1.0}',32),(b'{"n":-0}',32),(b'{"n":true}',32),(b'{"n":9007199254740992}',64),(b'{"n":1,"n":2}',32)]:
            with self.subTest(data=data,limit=limit), self.assertRaises(a._protocol.InvalidFrame):
                a._protocol.decode_document(data,rule=rule,definitions={},max_bytes=limit)
        self.assertEqual(a._protocol.canonical_document({'n':7},rule=rule,definitions={},max_bytes=32),b'{"n":7}')
    def test_wire_semantic_failures_have_stable_codes(self):
        wrong=copy.deepcopy(self.f.manifest); wrong['architecture']='x86_64'
        self.denied('ARCHITECTURE',lambda:a.decode_inputs(wire(wrong)))
        wrong=copy.deepcopy(self.f.manifest); wrong['policy']['devices']['network']=1
        self.denied('POLICY',lambda:a.decode_inputs(wire(wrong)))
    def test_required_kernel_disabled_declaration_rejected_in_both_orders(self):
        original=self.f.bytes['kernelConfig']
        for feature in FEATURES:
            disabled=('# '+feature+' is not set\n').encode()
            for data in [disabled+original,original+disabled]:
                with self.subTest(feature=feature,disabled_first=data.startswith(disabled)):
                    self.f.replace('kernelConfig',data)
                    self.denied('KERNEL_FEATURE',self.f.validate)
    def test_kernel_unrelated_comments_remain_allowed(self):
        self.f.replace('kernelConfig',self.f.bytes['kernelConfig']+b'# ordinary synthetic note\n# CONFIG_UNRELATED is not set\n')
        self.assertIsNotNone(self.f.validate())
    def direct_payload_validation(self,id,data):
        path=self.root/(id+'.direct'); path.write_bytes(data)
        manifest=copy.deepcopy(self.f.manifest)
        manifest['artifacts'].append(artifact(id,data)); manifest['artifacts'].sort(key=lambda item:item['id'])
        manifest['missingPayload']=[item for item in manifest['missingPayload'] if item!=id]
        return a.validate_inputs(manifest,locations={**self.f.locations,id:path},tool_locations={'mke2fs':self.f.tool},expected_inputs_digest=sha(wire(manifest)))
    def test_direct_authored_payload_private_marker_denied(self):
        data=b'SYNTHETIC NONSECRET TEST\n-----BEGIN PRIVATE KEY-----\nNOT A REAL KEY\n'
        for id in ['controller','guestBootstrap','proxy','verifier','rolePolicy','seccompPolicy','routePolicy']:
            with self.subTest(id=id):
                self.denied('SECRET_MATERIAL',lambda:self.direct_payload_validation(id,data))
    def test_direct_marker_across_stream_chunks_denied(self):
        data=b'SYNTHETIC '+b'.'*(65530-len(b'SYNTHETIC '))+b'PRIVATE KEY-----\nNOT A REAL KEY\n'
        self.denied('SECRET_MATERIAL',lambda:self.direct_payload_validation('controller',data))
    def test_direct_public_certificate_allowed(self):
        public=b'-----BEGIN CERTIFICATE-----\nSYNTHETIC PUBLIC CERTIFICATE\n-----END CERTIFICATE-----\n'
        self.assertIsNotNone(self.direct_payload_validation('controller',public))
    def test_composition_export(self):
        destination=os.environ.get('M3_APPLIANCE_OUTPUT')
        if not destination: return
        self.f.complete()
        checked=self.f.validate()
        result=a.assemble(checked,self.root/'assembled',image_tool=FakeImageTool())
        self.assertIn('outputs',result)
        out=Path(destination)
        self.assertFalse(os.path.lexists(out)); out.mkdir()
        files={id:id+'.synthetic' for id in ['base','initramfs','kernel']}
        for id,filename in files.items():
            with (out/filename).open('xb') as f: f.write((self.root/'assembled'/filename).read_bytes())
        bundle={'bundleVersion':1,'manifest':result,'expectedManifestDigest':sha(wire(result)),'files':files}
        with (out/'bundle.json').open('xb') as f: f.write(wire(bundle))
        members=a.derive_executable_members(checked)
        inventory=a.offline_installed_members(members, result)
        self.assertIs(type(inventory),a.OfflineInstalledExecutableInventory)
        with (out/'executable-members.json').open('xb') as f: f.write(inventory.canonical)
        self.assertEqual(len(list(out.iterdir())),5)

    # --- Stage 2 Task 14a (contract S7, S14; scan X18; rulings S2-R46, S2-R50, S2-R51): the three finalize sidecars and
    # the read-back record. test_native_sidecars_export is the NATIVE_SIDECARS_EXCHANGE producer; the Swift host reads its
    # directory as NATIVE_SIDECARS_INPUT (VMConfigurationTests, BootstrapGateTests). Test values only.
    def native_assembly(self):
        """(validated inputs, the assembled SYNTHETIC manifest, its native twin, the twin's base image): the twin has
        assemblyMode NATIVE_ARM64_LINUX, the schema's v2 composition record, and a base of whole 512-byte sectors (the
        synthetic base zero-padded; a raw disk image is whole sectors, and VZ refuses any other size)."""
        self.f.complete(); checked=self.f.validate()
        result=a.assemble(checked,self.root/'assembled',image_tool=FakeImageTool())
        native=copy.deepcopy(result); native['provenance']['assemblyMode']='NATIVE_ARM64_LINUX'
        native['policy']['bootstrapComposition'].update(version=2,eventSource='LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2',
                                                        referenceDigest=REFERENCE_V2_DIGEST)
        base=(self.root/'assembled'/'base.synthetic').read_bytes()
        image=base+b'\0'*(-len(base)%512)
        native['outputs'][0]=dict(native['outputs'][0],sha256=sha(image),sizeBytes=len(image))
        return checked,result,a.decode_appliance(a.canonical_manifest(native)),image
    def member_bytes(self, rows):
        """Each executable member's bytes, read from the fixture's own inputs (archive members extracted)."""
        result={}
        for row in rows:
            data=self.f.bytes[row['componentId']]
            if row['memberPath']:
                with tarfile.open(fileobj=io.BytesIO(data)) as tf: data=tf.extractfile(row['memberPath']).read()
            self.assertEqual((sha(data),len(data)),(row['memberSHA256'],row['sizeBytes']))
            result[row['installedPath']]=data
        return result
    def probe_catalogue(self):
        spec=importlib.util.spec_from_file_location('_appliance_test_probe_catalogue',ROOT/'tests/guest/confinement_probe.py')
        module=importlib.util.module_from_spec(spec); sys.modules[spec.name]=module; spec.loader.exec_module(module)
        return module
    def guest_receiver_policy(self, catalogue, samples, manifest_digest):
        """The guest's own receiver inventory rule over CATALOGUE (Task 14a fix round 1, ruling S2-R53 M5): an independent
        expectation. tests/guest/probe_fixtures.py ReceiverInventoryPolicy accepts INIT's receiverInventory only when its
        rows are the probe catalogue's (probeId, operationId) in order and each helper operation, and only such an
        operation, carries its sample's digest, one per sample, all 16. The INIT rows are built here from CATALOGUE and
        SAMPLES with the probe module's own receiver_shape and NETWORKLESS_V1 endpoints; '2' is the VSOCK row's endpoint,
        the host CID (contract S7). Raises ProbeFailure (RECEIVER_INVENTORY_DENIED) otherwise."""
        spec=importlib.util.spec_from_file_location('_appliance_test_probe_fixtures',ROOT/'tests/guest/probe_fixtures.py')
        pf=importlib.util.module_from_spec(spec); sys.modules[spec.name]=pf; spec.loader.exec_module(pf)
        p=pf.p
        binding=p._confinement().CompositionBinding.from_record({'version':1,'runId':'1'*32,'manifestDigest':manifest_digest,
            'configIdentity':'a'*64,'rolePolicyDigest':'c'*64,'epoch':1,'expiresAtMs':1})
        rows=[]
        for row in catalogue:
            family,transport,port=p.receiver_shape(row['operationId'])
            rows.append({'probeId':row['probeId'],'operationId':row['operationId'],'family':family,'transport':transport,
                         'port':port,'numericEndpoint':p.NETWORKLESS_V1_ENDPOINTS.get(family,'2'),
                         'sampleDigest':'0'*64 if row['helperSample'] is None else samples[row['helperSample']]})
        return pf,pf.ReceiverInventoryPolicy({'version':1,'profile':p.RECEIVER_PROFILE,'rows':rows},binding)
    def guest_accepts(self, catalogue, samples, manifest_digest):
        """guest_receiver_policy's policy, or a test failure (never an error) when the guest refuses the catalogue."""
        try: return self.guest_receiver_policy(catalogue,samples,manifest_digest)[1]
        except Exception as error: self.fail('the guest refused the catalogue rows: %r' % (error,))
    SAMPLE_DIGEST=staticmethod(lambda sample: sha(('synthetic helper sample '+sample).encode()))
    LIBC=('/usr/lib/aarch64-linux-gnu/libc.so.6',sha(b'synthetic libc'),1764000000000)

    def test_native_sidecars_export(self):
        checked,_,native,image=self.native_assembly()
        self.assertEqual((len(image)%512,native['outputs'][0]['sha256']),(0,sha(image)))
        members=a.derive_executable_members(checked)
        digest=a.manifest_digest(native)
        # executable-members.json (scan X18): exactly the five fields, the seven rows in the fixed mapping order.
        raw=a.executable_members_sidecar(members,native)
        self.assertEqual(raw,wire(json.loads(raw)) if raw else b'not canonical')
        self.assertEqual(json.loads(raw or b'{}'),{'version':1,'manifestDigest':digest,'inputsDigest':native['inputsDigest'],
                                                  'baseIdentity':native['outputs'][0],'members':members.rows})
        self.assertEqual([(r['componentId'],r['memberPath'],r['installedPath']) for r in members.rows],list(a.EXECUTABLE_MAPPING))
        # receiver-catalogue.json (S2-R46): the 94 catalogue rows {probeId, operationId, helperSample} and each helper
        # sample's digest, exactly the 16. The expectation is the guest's own rule (guest_receiver_policy), not the
        # writer's derivation restated (S2-R53 M5).
        p=self.probe_catalogue()
        samples={sample:self.SAMPLE_DIGEST(sample) for sample in sorted(set(p.HELPER_SAMPLES.values()))}
        catalogue=a.receiver_catalogue_sidecar(native,samples)
        written=json.loads(catalogue)
        self.assertEqual(catalogue,wire(written))
        self.assertEqual(set(written),{'version','manifestDigest','catalogue','sampleDigests'})
        self.assertEqual((written['version'],written['manifestDigest'],written['sampleDigests']),(1,digest,samples))
        self.assertEqual((len(written['catalogue']),len(samples)),(94,16))
        self.assertTrue(all(set(row)=={'probeId','operationId','helperSample'} for row in written['catalogue']))
        policy=self.guest_accepts(written['catalogue'],samples,digest)
        self.assertEqual([(row.probeId,row.operationId) for row in policy.rows],
                         [(row['probeId'],row['operationId']) for row in written['catalogue']])
        self.assertEqual(dict(policy.sample_digests),samples)
        # runtime-identity.json (S2-R51 Q1): finalize's build record for the libc pin and the build epoch.
        identity=a.runtime_identity_sidecar(native,*self.LIBC)
        self.assertEqual(identity,wire({'version':1,'manifestDigest':digest,'libcPath':self.LIBC[0],'libcSHA256':self.LIBC[1],
                                        'buildEpochMs':self.LIBC[2]}))
        # readback.json (contract S14): {baseSHA256, files:{installedPath:{sha256,size}}}; each file lies in the read-back
        # directory under its installed path's last component, seven distinct names.
        files=self.member_bytes(members.rows)
        record=a.readback_record(native['outputs'][0]['sha256'],files)
        self.assertEqual(record,wire({'baseSHA256':native['outputs'][0]['sha256'],
                                      'files':{r['installedPath']:{'sha256':r['memberSHA256'],'size':r['sizeBytes']} for r in members.rows}}))
        self.assertEqual(a.READBACK_NAMES,{path:PurePosixPath(path).name for _,_,path in a.EXECUTABLE_MAPPING})
        self.assertEqual(len(set(a.READBACK_NAMES.values())),7)
        self.assertEqual(a.SIDECAR_NAMES,('executable-members.json','receiver-catalogue.json','runtime-identity.json'))
        destination=os.environ.get('NATIVE_SIDECARS_EXCHANGE')
        if not destination: return
        # The manifest's directory as finalize lays it out (S2-R51 Q2): the manifest, the three artifacts, the three
        # sidecars, and (for the test) the read-back directory.
        out=Path(destination); self.assertFalse(os.path.lexists(out)); out.mkdir()
        def put(path,data):
            with path.open('xb') as f: f.write(data)
        put(out/'appliance.json',a.canonical_manifest(native))
        put(out/'base',image)
        for id in ['initramfs','kernel']: put(out/id,(self.root/'assembled'/(id+'.synthetic')).read_bytes())
        for name,data in zip(a.SIDECAR_NAMES,(raw,catalogue,identity)): put(out/name,data)
        readback=out/'readback'; readback.mkdir()
        for path,data in files.items(): put(readback/a.READBACK_NAMES[path],data)
        put(readback/a.READBACK_RECORD,record)
        self.assertEqual(len(list(out.iterdir())),8); self.assertEqual(len(list(readback.iterdir())),8)

    def test_receiver_catalogue_rows_are_one_derivation_the_guest_policy_accepts(self):
        """S2-R53 M5: the writer's catalogue is one function, assemble.receiver_catalogue_rows, which the guest's own
        ReceiverInventoryPolicy accepts and which refuses a moved helper sample; and the writer loads the probe catalogue
        by path without loading any guest/ module (confinement_probe.py's body binds only constants, classes and
        functions; its guest load, _confinement(), runs only inside functions the writer never calls)."""
        _,_,native,_=self.native_assembly()
        # In a fresh interpreter (this one may already hold guest modules): loading the catalogue adds no guest/ module.
        probe=subprocess.run([sys.executable,'-I','-B','-c',
            'import importlib.util,sys,pathlib\n'
            'root=pathlib.Path(sys.argv[1]); guest=str((root/"guest").resolve())+"/"\n'
            'spec=importlib.util.spec_from_file_location("appliance_assembly",root/"appliance/assemble.py")\n'
            'a=importlib.util.module_from_spec(spec); sys.modules[spec.name]=a; spec.loader.exec_module(a)\n'
            'held=lambda: sorted(n for n,m in list(sys.modules.items()) if str(getattr(m,"__file__",None) or "").startswith(guest))\n'
            'before=held(); a._probe_catalogue(); print(before==held(), sum(len(c.operations) for c in a._probe_catalogue().PROBES.values()))',
            str(ROOT)],capture_output=True,text=True,timeout=60)
        self.assertEqual((probe.returncode,probe.stdout.split()),(0,['True','94']),probe.stderr)
        p=self.probe_catalogue()
        samples={sample:self.SAMPLE_DIGEST(sample) for sample in set(p.HELPER_SAMPLES.values())}
        written=json.loads(a.receiver_catalogue_sidecar(native,samples))
        rows=a.receiver_catalogue_rows(p)
        self.assertEqual(len(rows),94)
        self.assertEqual(written['catalogue'],rows)
        policy=self.guest_accepts(rows,samples,a.manifest_digest(native))
        self.assertEqual(len(policy.rows),94)
        helper=next(index for index,row in enumerate(rows) if row['helperSample'] is not None)
        moved=[dict(row) for row in rows]; moved[helper]['helperSample']=None
        pf,_=self.guest_receiver_policy(rows,samples,a.manifest_digest(native))
        with self.assertRaises(pf.ProbeFailure): self.guest_receiver_policy(moved,samples,a.manifest_digest(native))
    def test_native_sidecar_writers_refuse_synthetic_v1_and_foreign_inputs(self):
        checked,synthetic,native,_=self.native_assembly()
        members=a.derive_executable_members(checked)
        p=self.probe_catalogue()
        samples={sample:self.SAMPLE_DIGEST(sample) for sample in set(p.HELPER_SAMPLES.values())}
        writers=[lambda m:a.executable_members_sidecar(members,m),lambda m:a.receiver_catalogue_sidecar(m,samples),
                 lambda m:a.runtime_identity_sidecar(m,*self.LIBC)]
        for writer in writers:
            self.denied('SYNTHETIC_ONLY',lambda:writer(synthetic))
        legacy=copy.deepcopy(native)
        legacy['policy']['bootstrapComposition'].update(version=1,eventSource='LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V1',
                                                        referenceDigest=REFERENCE_DIGEST)
        for writer in writers:
            self.denied('POLICY',lambda:writer(legacy))   # a v1 composition never runs natively (X26)
        self.denied('UNAUTHORIZED_INPUT',lambda:a.executable_members_sidecar(members.rows,native))
        foreign=copy.deepcopy(native); foreign['inputsDigest']='0'*64
        self.denied('IDENTITY_MISMATCH',lambda:a.executable_members_sidecar(members,foreign))
        some=sorted(samples)[0]
        for bad in [{k:v for k,v in samples.items() if k!=some},{**samples,'extra-sample':samples[some]},
                    {**samples,some:'0'*64},{**samples,some:samples[some].upper()},{**samples,some:None}]:
            self.denied('ARTIFACT_MISMATCH',lambda:a.receiver_catalogue_sidecar(native,bad))
        for libc in [('lib/libc.so.6',self.LIBC[1],self.LIBC[2]),('/usr/lib/libc so',self.LIBC[1],self.LIBC[2]),
                     (self.LIBC[0],'0'*63,self.LIBC[2]),(self.LIBC[0],self.LIBC[1],0),(self.LIBC[0],self.LIBC[1],True),
                     (self.LIBC[0],self.LIBC[1],2**53)]:
            self.denied('INVALID_MANIFEST',lambda:a.runtime_identity_sidecar(native,*libc))
        files=self.member_bytes(members.rows); path=sorted(files)[0]
        for bad in [{k:v for k,v in files.items() if k!=path},{**files,'/opt/acceptance/guest/extra':b'x'},{**files,path:b''}]:
            self.denied('ARTIFACT_MISMATCH',lambda:a.readback_record(native['outputs'][0]['sha256'],bad))
        self.denied('ARTIFACT_MISMATCH',lambda:a.readback_record('0'*63,files))

    def test_v1_browser_worker_is_direct_required_payload(self):
        self.assertIn('browserWorker',a.PAYLOAD_IDS)
        self.assertEqual(len(a.PAYLOAD_IDS),9)
        self.assertEqual(a.decode_inputs(wire(self.f.manifest)),self.f.manifest)
        self.denied('SECRET_MATERIAL',lambda:self.direct_payload_validation('browserWorker',b'SYNTHETIC PRIVATE KEY-----'))
        self.f.complete()
        self.assertEqual(len(self.f.manifest['artifacts']),20)
        members=a.derive_executable_members(self.f.validate())
        self.assertEqual({r['componentId']:(r['memberPath'],r['installedPath']) for r in members.rows},MEMBER_MAPPING)
        for r in members.rows:
            self.assertEqual(set(r),{'componentId','artifactSHA256','memberPath','memberSHA256','sizeBytes','installedPath'})

    def test_v1_legacy_manifest_inspection_never_admits_composition(self):
        legacy=self.root/'legacy'; legacy.mkdir(); f=Fixture(legacy,version=1)
        raw=wire(f.manifest)
        self.assertEqual(a.decode_inputs(raw),f.manifest)
        self.assertEqual(a.canonical_manifest(f.manifest),raw)
        self.denied('INVALID_MANIFEST',f.validate)
        result={k:f.manifest[k] for k in ['manifestVersion','architecture','distribution','policy','payloadState','missingPayload']}
        result.update(kind='APPLIANCE_MANIFEST',inputsDigest=sha(raw),components=f.manifest['artifacts'],outputs=[artifact('base',b'legacy'),*[x for x in f.manifest['artifacts'] if x['id'] in ['initramfs','kernel']]],provenance={**{k:f.manifest['provenance'][k] for k in ['sourceRevision','approvalId','buildEnvironmentId']},'assemblyMode':'SYNTHETIC','tools':f.manifest['tools']},manifestSigning='UNPERFORMED',runtimeQualification='UNPERFORMED')
        self.assertEqual(a.decode_appliance(wire(result)),result)
        self.assertEqual(a.canonical_manifest(result),wire(result))
        self.denied('INVALID_MANIFEST',lambda:a.require_qualified(result))

    def test_v1_member_hash_is_not_archive_hash(self):
        self.assertTrue(callable(getattr(a,'derive_executable_members',None)),'byte-derived member producer required')
        self.f.complete(); members=a.derive_executable_members(self.f.validate())
        for row in members.rows:
            if row['memberPath']:
                data=('SYNTHETIC NONBOOTABLE '+row['componentId']+'\n').encode()
                self.assertEqual(row['memberSHA256'],sha(data)); self.assertEqual(row['sizeBytes'],len(data))
                self.assertNotEqual(row['memberSHA256'],row['artifactSHA256'])
            else: self.assertEqual(row['memberSHA256'],row['artifactSHA256'])
        changed=members.rows; changed[0]['installedPath']='/wrong'
        self.assertEqual(members.rows[0]['installedPath'],MEMBER_MAPPING[members.rows[0]['componentId']][1])

    def test_archive_member_without_exec_bit_denied(self):
        # compA M-6: every executable archive member needs an exec bit. A 0o644 member (no group/world write, no
        # setuid, so it passes every other archive rule) is refused when the inputs are validated: _archive's
        # REQUIRED_FILES check gives MISSING_RUNTIME before any ApprovedInputs exists. derive_executable_members
        # accepts only ApprovedInputs from that validation, fingerprint-retained, so its own exec-bit recheck
        # (ARCHIVE_UNSAFE, assemble.py derive_executable_members) is unreachable defence in depth (Task 9 report).
        self.f.complete(); members=a.derive_executable_members(self.f.validate())
        self.assertEqual(sorted(row['memberPath'] for row in members.rows if row['memberPath']),
                         ['bin/node','bin/python3','chrome'])
        for id,path in (('node','bin/node'),('python','bin/python3'),('chromium','chrome')):
            for mode in (0o644,0o600,0o444):
                with self.subTest(member=path,mode=oct(mode)):
                    f=Fixture(Path(tempfile.mkdtemp(dir=self.root))); f.complete()
                    f.replace(id,archive([(path,('SYNTHETIC NONBOOTABLE '+id+'\n').encode(),'file','',mode)]))
                    self.denied('MISSING_RUNTIME',f.validate)
                    f.replace(id,archive([(path,('SYNTHETIC NONBOOTABLE '+id+'\n').encode(),'file','',mode|0o100)]))
                    self.assertIn(path,[row['memberPath'] for row in a.derive_executable_members(f.validate()).rows])

    def test_v1_member_snapshot_substitution_denied(self):
        self.assertTrue(callable(getattr(a,'derive_executable_members',None)),'retained member snapshots required')
        self.f.complete(); checked=self.f.validate(); members=a.derive_executable_members(checked)
        self.f.locations['node'].write_bytes(self.f.bytes['node'])
        self.denied('INPUT_CHANGED',members.recheck)
        self.denied('INPUT_CHANGED',lambda:a.derive_executable_members(checked))

    def test_v1_installed_inventory_requires_population_owner(self):
        self.assertTrue(callable(getattr(a,'verify_installed_members',None)),'original population owner required')
        self.f.complete(); checked=self.f.validate(); members=a.derive_executable_members(checked)
        result=a.assemble(checked,self.root/'installed',image_tool=FakeImageTool())
        offline=a.offline_installed_members(members,result)
        self.assertIs(type(offline),a.OfflineInstalledExecutableInventory)
        self.assertNotIsInstance(offline,a.InstalledExecutableInventory)
        self.assertEqual(json.loads(offline.canonical)['populationState'],'UNPERFORMED')
        for owner in [None,True,{},offline,lambda p: 'f'*64]:
            self.denied('UNAUTHORIZED_INPUT',lambda:a.verify_installed_members(members,owner,result['outputs'][0]))
        self.denied('UNAUTHORIZED_INPUT',lambda:a.InstalledExecutableInventory(members,None,None))

    def test_v1_worker_probe_archive_alias_denied(self):
        self.assertIn('browserWorker',a.PAYLOAD_IDS)
        self.f.complete()
        self.f.replace('browserWorker',self.f.bytes['guestProbes'])
        self.denied('UNAUTHORIZED_INPUT',self.f.validate)
        self.f.replace('browserWorker',b'SYNTHETIC worker\n')
        self.f.locations['browserWorker'].chmod(0o666)
        self.denied('UNAUTHORIZED_INPUT',self.f.validate)

    def test_v1_bootstrap_features_and_reference_digest_required(self):
        self.assertEqual(a._SCHEMA['schemaVersion'],2,'strict version2 descriptor required')
        self.assertEqual(a.decode_inputs(wire(self.f.manifest)),self.f.manifest)
        self.assertEqual(sha((ROOT/'appliance/bootstrap-event-reference.json').read_bytes()),REFERENCE_DIGEST)
        for key in ['bootstrapComposition']:
            m=copy.deepcopy(self.f.manifest); del m['policy'][key]
            self.denied('INVALID_MANIFEST',lambda:a.decode_inputs(wire(m)))
        for key,value in [('referenceDigest','f'*64),('version',True),('eventQueueCount',257)]:
            m=copy.deepcopy(self.f.manifest); m['policy']['bootstrapComposition'][key]=value
            self.denied('INVALID_MANIFEST' if type(value) is bool else 'POLICY',lambda:a.decode_inputs(wire(m)))
        for feature in ['CONFIG_AUDIT','CONFIG_AUDITSYSCALL','CONFIG_INOTIFY_USER','CONFIG_PROC_CHILDREN']:
            m=copy.deepcopy(self.f.manifest); m['policy']['kernelFeatures'].remove(feature)
            self.denied('KERNEL_FEATURE',lambda:a.decode_inputs(wire(m)))

    def test_ipc_ns_required_in_v2_features(self):
        """Stage 2 Task 18a (contract S5, "CONFIG_IPC_NS joins the manifest feature list"): a v2 manifest must list
        CONFIG_IPC_NS and its kernel config must set it; the v1 list never has it."""
        self.assertIn('CONFIG_IPC_NS',a.FEATURES)
        self.assertNotIn('CONFIG_IPC_NS',a.LEGACY_FEATURES)
        self.assertEqual(list(a.FEATURES),sorted(a.FEATURES))
        self.assertEqual(self.f.manifest['policy']['kernelFeatures'],list(a.FEATURES))
        self.assertEqual(a.decode_inputs(wire(self.f.manifest)),self.f.manifest)
        m=copy.deepcopy(self.f.manifest); m['policy']['kernelFeatures'].remove('CONFIG_IPC_NS')
        self.denied('KERNEL_FEATURE',lambda:a.decode_inputs(wire(m)))
        (self.root/'legacy').mkdir(); legacy=Fixture(self.root/'legacy',version=1)
        self.assertNotIn('CONFIG_IPC_NS',legacy.manifest['policy']['kernelFeatures'])
        m=copy.deepcopy(legacy.manifest); m['policy']['kernelFeatures']=sorted(LEGACY_FEATURES+['CONFIG_IPC_NS'])
        self.denied('INVALID_MANIFEST',lambda:a.decode_inputs(wire(m)))
        self.f.replace('kernelConfig',''.join(k+'=y\n' for k in FEATURES if k!='CONFIG_IPC_NS').encode())
        self.denied('KERNEL_FEATURE',self.f.validate)

    def test_v1_proc_children_required_for_composition_only(self):
        self.assertIn('CONFIG_PROC_CHILDREN',self.f.manifest['policy']['kernelFeatures'])
        self.assertEqual(self.f.manifest['policy']['kernelFeatures'],sorted(set(self.f.manifest['policy']['kernelFeatures'])))
        self.assertEqual(a.decode_inputs(wire(self.f.manifest)),self.f.manifest)
        self.assertEqual(list(a.LEGACY_FEATURES),['CONFIG_NAMESPACES','CONFIG_PID_NS','CONFIG_SECCOMP','CONFIG_SECCOMP_FILTER','CONFIG_TMPFS','CONFIG_USER_NS','CONFIG_VIRTIO','CONFIG_VIRTIO_BLK','CONFIG_VIRTIO_CONSOLE','CONFIG_VIRTIO_VSOCKETS','CONFIG_VSOCKETS'])
        self.assertNotIn('CONFIG_PROC_CHILDREN',a.LEGACY_FEATURES)
        self.assertIn('CONFIG_PROC_CHILDREN',a.FEATURES)

    def population_contract_fixture(self):
        """Trusted adapter double over inert files; never a native population."""
        self.f.complete(); self.f.manifest['provenance']['inputClass']='APPROVED_CANDIDATE'
        checked=self.f.validate(); members=a.derive_executable_members(checked)
        base_data=b'SYNTHETIC NATIVE CONTRACT DOUBLE\n'
        result={k:self.f.manifest[k] for k in ['manifestVersion','architecture','distribution','policy','payloadState','missingPayload']}
        result.update(kind='APPLIANCE_MANIFEST',inputsDigest=sha(checked.canonical),components=self.f.manifest['artifacts'],outputs=[artifact('base',base_data),*[x for x in self.f.manifest['artifacts'] if x['id'] in ['initramfs','kernel']]],provenance={**{k:self.f.manifest['provenance'][k] for k in ['sourceRevision','approvalId','buildEnvironmentId']},'assemblyMode':'NATIVE_ARM64_LINUX','tools':self.f.manifest['tools']},manifestSigning='UNPERFORMED',runtimeQualification='UNPERFORMED')
        def retain(name,data,identity):
            path=self.root/(name+'.inert'); path.write_bytes(data); path.chmod(0o400)
            source,fp=a._open_checked(path,'ARTIFACT_MISMATCH'); source.close()
            return a._RetainedSource(path,identity,fp)
        base=retain('base',base_data,result['outputs'][0]); installed=[]
        for row in members.rows:
            data=self.f.bytes[row['componentId']] if not row['memberPath'] else ('SYNTHETIC NONBOOTABLE '+row['componentId']+'\n').encode()
            installed.append((row['installedPath'],retain(row['componentId'],data,artifact(row['componentId'],data))))
        owner=a.NativePopulationOwner(members,result,base,tuple(installed),_token=a._POPULATION_TOKEN)
        return members,result,owner

    def test_v1_population_observations_bind_original_base_members_and_paths(self):
        members,result,owner=self.population_contract_fixture()
        inventory=a.verify_installed_members(members,owner,result['outputs'][0])
        self.assertIs(type(inventory),a.InstalledExecutableInventory); inventory.recheck()
        self.denied('IDENTITY_MISMATCH',lambda:a.verify_installed_members(members,owner,{**result['outputs'][0],'sha256':'f'*64}))
        def changed(installed,manifest=result,base=owner.base):
            return a.NativePopulationOwner(members,manifest,base,installed,_token=a._POPULATION_TOKEN)
        swapped=list(owner.installed); swapped[0]=('/wrong',swapped[0][1])
        self.denied('ARTIFACT_MISMATCH',lambda:a.verify_installed_members(members,changed(swapped),result['outputs'][0]))
        swapped=list(owner.installed); swapped[0]=(swapped[0][0],swapped[1][1])
        self.denied('ARTIFACT_MISMATCH',lambda:a.verify_installed_members(members,changed(swapped),result['outputs'][0]))
        synthetic=copy.deepcopy(result); synthetic['provenance']['assemblyMode']='SYNTHETIC'
        self.denied('SYNTHETIC_ONLY',lambda:a.verify_installed_members(members,changed(owner.installed,synthetic),result['outputs'][0]))
        self.denied('UNAUTHORIZED_INPUT',lambda:a.NativePopulationOwner(members,result,owner.base,owner.installed))
        victim=owner.installed[0][1]; victim.path.chmod(0o600); victim.path.write_bytes(b'substitution')
        self.denied('INPUT_CHANGED',inventory.recheck)

    def test_v1_population_writable_installed_member_denied(self):
        members,result,owner=self.population_contract_fixture()
        old=owner.installed[0][1]; old.path.chmod(0o666)
        source,fp=a._open_checked(old.path,'ARTIFACT_MISMATCH'); source.close()
        replacement=a._RetainedSource(old.path,json.loads(old.identity_bytes),fp)
        installed=((owner.installed[0][0],replacement),*owner.installed[1:])
        changed=a.NativePopulationOwner(members,result,owner.base,installed,_token=a._POPULATION_TOKEN)
        self.denied('ARTIFACT_MISMATCH',lambda:a.verify_installed_members(members,changed,result['outputs'][0]))

    def output_copy_drift_cases(self,result):
        cases=[]
        for group,key,value,code in [
            ('policy','resources',{'cpuCount':8},'POLICY'),
            ('policy','compatibility',{'sdkVersion':'different-sdk'},'POLICY'),
            ('provenance','sourceRevision','1'*40,'IDENTITY_MISMATCH'),
            ('provenance','approvalId','different-review','IDENTITY_MISMATCH'),
            ('provenance','buildEnvironmentId','different-venue','IDENTITY_MISMATCH')]:
            changed=copy.deepcopy(result)
            if group=='policy': changed[group][key].update(value)
            else: changed[group][key]=value
            cases.append((group+'.'+key,changed,code))
        for key,value in [('sha256','f'*64),('sizeBytes',1),('version','different-version'),('sourceId','different-source')]:
            changed=copy.deepcopy(result); changed['provenance']['tools'][0][key]=value
            cases.append(('tool.'+key,changed,'ARTIFACT_MISMATCH'))
        return cases

    def test_v1_offline_inventory_rejects_retained_input_policy_and_provenance_drift(self):
        self.f.complete(); members=a.derive_executable_members(self.f.validate())
        result=a.assemble(members.inputs,self.root/'copy-binding',image_tool=FakeImageTool())
        self.assertIs(type(a.offline_installed_members(members,result)),a.OfflineInstalledExecutableInventory)
        for name,changed,code in self.output_copy_drift_cases(result):
            with self.subTest(field=name):
                self.assertEqual(changed['inputsDigest'],result['inputsDigest'])
                self.assertEqual(changed['components'],result['components'])
                self.denied(code,lambda:a.offline_installed_members(members,changed))

    def test_v1_native_inventory_rejects_retained_input_policy_and_provenance_drift(self):
        members,result,owner=self.population_contract_fixture()
        self.assertIs(type(a.verify_installed_members(members,owner,result['outputs'][0])),a.InstalledExecutableInventory)
        for name,changed,code in self.output_copy_drift_cases(result):
            with self.subTest(field=name):
                altered=a.NativePopulationOwner(members,changed,owner.base,owner.installed,_token=a._POPULATION_TOKEN)
                self.assertEqual(changed['inputsDigest'],result['inputsDigest'])
                self.assertEqual(changed['components'],result['components'])
                self.denied(code,lambda:a.verify_installed_members(members,altered,result['outputs'][0]))

    def test_v1_native_population_base_rejects_unsafe_modes_and_retains_safe_original(self):
        members,result,owner=self.population_contract_fixture()
        inventory=a.verify_installed_members(members,owner,result['outputs'][0]); inventory.recheck()
        for mode in [0o666,0o620,0o602,0o1400]:
            with self.subTest(mode=oct(mode)):
                path=self.root/('base-mode-'+str(mode))
                path.write_bytes(owner.base.path.read_bytes()); path.chmod(mode)
                source,fp=a._open_checked(path,'ARTIFACT_MISMATCH'); source.close()
                base=a._RetainedSource(path,result['outputs'][0],fp)
                altered=a.NativePopulationOwner(members,result,base,owner.installed,_token=a._POPULATION_TOKEN)
                self.denied('ARTIFACT_MISMATCH',lambda:a.verify_installed_members(members,altered,result['outputs'][0]))
        # macOS strips setuid/setgid from these inert files. Model only those
        # original stat observations; bytes and retained descriptors stay real.
        path=self.root/'base-privileged-stat'; path.write_bytes(owner.base.path.read_bytes()); path.chmod(0o400)
        original=path.lstat(); real_fstat=os.fstat; real_lstat=Path.lstat
        for mode in [0o4400,0o2400]:
            with self.subTest(privileged_mode=oct(mode)):
                observed=SimpleNamespace(**{key:getattr(original,key) for key in ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink','st_uid','st_gid']})
                observed.st_mode=(original.st_mode & ~0o7777) | mode
                def fstat(fd):
                    actual=real_fstat(fd)
                    return observed if (actual.st_dev,actual.st_ino)==(original.st_dev,original.st_ino) else actual
                def lstat(p): return observed if p==path else real_lstat(p)
                with patch.object(os,'fstat',side_effect=fstat), patch.object(Path,'lstat',lstat):
                    source,fp=a._open_checked(path,'ARTIFACT_MISMATCH'); source.close()
                    base=a._RetainedSource(path,result['outputs'][0],fp)
                    altered=a.NativePopulationOwner(members,result,base,owner.installed,_token=a._POPULATION_TOKEN)
                    self.denied('ARTIFACT_MISMATCH',lambda:a.verify_installed_members(members,altered,result['outputs'][0]))
        original=owner.base.path.lstat()
        for key in ['st_uid','st_gid']:
            with self.subTest(changed_original_owner=key):
                observed=SimpleNamespace(**{name:getattr(original,name) for name in ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink','st_uid','st_gid']})
                setattr(observed,key,getattr(observed,key)+1)
                def fstat(fd): return observed if fd==owner.base.file.fileno() else real_fstat(fd)
                with patch.object(os,'fstat',side_effect=fstat):
                    self.denied('INPUT_CHANGED',inventory.recheck)
        inventory.recheck()
        owner.base.path.chmod(0o600)
        self.denied('INPUT_CHANGED',inventory.recheck)

    def test_v1_retained_member_bytes_and_original_inode_cannot_be_substituted(self):
        self.f.complete(); checked=self.f.validate(); members=a.derive_executable_members(checked)
        members.snapshots[0].file.seek(0); members.snapshots[0].file.write(b'tampered'); members.snapshots[0].file.flush()
        self.denied('INPUT_CHANGED',members.recheck)
        checked=self.f.validate(); path=self.f.locations['node']; replacement=self.root/'replacement'
        replacement.write_bytes(self.f.bytes['node']); replacement.replace(path)
        self.denied('INPUT_CHANGED',lambda:a.derive_executable_members(checked))

    def test_v1_exact_payload_complement_duplicate_and_boolean_denied(self):
        self.f.complete()
        for mutation in ['missing','duplicate','boolean','extra']:
            m=copy.deepcopy(self.f.manifest)
            if mutation=='missing': m['artifacts']=[x for x in m['artifacts'] if x['id']!='browserWorker']
            elif mutation=='duplicate': m['artifacts'][0]=copy.deepcopy(m['artifacts'][1])
            elif mutation=='boolean': m['artifacts'][0]['sizeBytes']=True
            else: m['policy']['bootstrapComposition']['extra']=1
            self.denied({'missing':'PAYLOAD_INCOMPLETE','duplicate':'UNAUTHORIZED_INPUT'}.get(mutation,'INVALID_MANIFEST'),lambda:a.decode_inputs(wire(m)))
        self.f.replace('node',archive([('bin/node',b'','sym','real',0o777),('bin/real',b'fake','file','',0o755)]))
        self.denied('MISSING_RUNTIME',self.f.validate)

    # Stage 2 Task 2 (contract S3; scan X9): composition version 2 by extended enums, correlation enforced in code.
    def v2_composition(self,**changes):
        m=copy.deepcopy(self.f.manifest)
        m['policy']['bootstrapComposition'].update({'version':2,'eventSource':'LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2','referenceDigest':REFERENCE_V2_DIGEST},**changes)
        return m

    def test_v2_manifest_pins_v2_reference(self):
        self.assertEqual(sha((ROOT/'appliance/bootstrap-event-reference-v2.json').read_bytes()),REFERENCE_V2_DIGEST)
        fields=a._SCHEMA['definitions']['policy']['fields']['bootstrapComposition']['fields']
        self.assertEqual(fields['version'],{'type':'enum','values':[1,2]})
        self.assertEqual(fields['eventSource'],{'type':'enum','values':['LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V1','LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2']})
        self.assertEqual(fields['referenceDigest'],{'type':'enum','values':[REFERENCE_DIGEST,REFERENCE_V2_DIGEST]})
        for key in ['frameBytes','cleanupMs','eventQueueCount','eventQueueBytes']:
            self.assertEqual(len(fields[key]['values']),1,key)
        m=self.v2_composition()
        self.assertEqual(a.decode_inputs(wire(m)),m)
        self.assertEqual(m['policy']['bootstrapComposition'],{'version':2,'eventSource':'LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2','referenceDigest':REFERENCE_V2_DIGEST,'frameBytes':16384,'cleanupMs':60000,'eventQueueCount':256,'eventQueueBytes':1048576})
        self.assertNotIn(REFERENCE_V2_DIGEST,(ROOT/'appliance/assemble.py').read_text())
        self.assertNotIn(REFERENCE_DIGEST,(ROOT/'appliance/assemble.py').read_text())
        self.f.complete(); self.f.manifest=self.v2_composition()
        self.assertIsNotNone(a.derive_executable_members(self.f.validate()))

    def test_v1_digest_in_v2_record_rejected(self):
        # Positive control first: the exact v2 record decodes, so each refusal below is the correlation, not the enum.
        self.assertEqual(a.decode_inputs(wire(self.v2_composition())),self.v2_composition())
        for changes in [{'referenceDigest':REFERENCE_DIGEST},
                        {'eventSource':'LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V1'},
                        {'version':1},
                        {'version':1,'referenceDigest':REFERENCE_DIGEST},
                        {'version':1,'eventSource':'LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V1'}]:
            with self.subTest(changes=changes):
                self.denied('POLICY',lambda:a.decode_inputs(wire(self.v2_composition(**changes))))
                self.denied('POLICY',lambda:self.f.validate(self.v2_composition(**changes)))
        self.denied('POLICY',lambda:a.decode_inputs(wire(self.v2_composition(version=3))))
        self.denied('INVALID_MANIFEST',lambda:a.decode_inputs(wire(self.v2_composition(version=True))))

    def test_v1_composition_record_decodes_but_never_qualifies(self):
        # The v1 record still decodes exactly as before; its reference keeps every delivery fence UNAVAILABLE and
        # has no ADMISSION_FENCE, so a v1 composition cannot supply native admission (contract S3).
        composition=self.f.manifest['policy']['bootstrapComposition']
        self.assertEqual((composition['version'],composition['eventSource'],composition['referenceDigest']),(1,'LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V1',REFERENCE_DIGEST))
        self.assertEqual(a.decode_inputs(wire(self.f.manifest)),self.f.manifest)
        v1=json.loads((ROOT/'appliance/bootstrap-event-reference.json').read_bytes())
        statuses={row['id']:row['status'] for row in v1['semantics']}
        self.assertNotIn('ADMISSION_FENCE',statuses)
        for name in ['AUDIT_DELIVERY','ROUTE_DELIVERY','AUDIT_RULE_ENUMERATION','COMBINED_EFFECT_FENCE']:
            self.assertEqual(statuses[name],'UNAVAILABLE',name)
        v2=json.loads((ROOT/'appliance/bootstrap-event-reference-v2.json').read_bytes())
        self.assertEqual(v2['parentReferenceSHA256'],REFERENCE_DIGEST)
        self.assertIn('ADMISSION_FENCE',{row['id'] for row in v2['semantics']})
        self.f.complete(); result=a.assemble(self.f.validate(),self.root/'v1-out',image_tool=FakeImageTool())
        self.denied('SYNTHETIC_ONLY',lambda:a.require_qualified(result))
        native=copy.deepcopy(result); native['provenance']['assemblyMode']='NATIVE_ARM64_LINUX'
        self.denied('SIGNING_UNAVAILABLE',lambda:a.require_qualified(native))
        # v2 control (fix round 1, m2). The difference between the versions is the reference each record names: the
        # decoded record's referenceDigest selects the committed reference, and only v2's has a SUPPORTED
        # ADMISSION_FENCE. require_qualified refuses every manifest, v2 included, so it is not the v1 gate; the hard
        # v1-never-native refusal is Swift's requireNativeComposition (wired into the native constructors in Task 14)
        # and the guest's digest check (Tasks 3 and 12).
        references={sha(path.read_bytes()):json.loads(path.read_bytes()) for path in
                    [ROOT/'appliance/bootstrap-event-reference.json',ROOT/'appliance/bootstrap-event-reference-v2.json']}
        def fence(manifest):
            record=a.decode_inputs(wire(manifest))['policy']['bootstrapComposition']
            rows={row['id']:row['status'] for row in references[record['referenceDigest']]['semantics']}
            return rows.get('ADMISSION_FENCE')
        self.assertIsNone(fence(self.f.manifest))
        v2_manifest=self.v2_composition()
        self.assertEqual(fence(v2_manifest),'SUPPORTED')
        v2_result=a.assemble(self.f.validate(v2_manifest),self.root/'v2-out',image_tool=FakeImageTool())
        self.denied('SYNTHETIC_ONLY',lambda:a.require_qualified(v2_result))
        v2_native=copy.deepcopy(v2_result); v2_native['provenance']['assemblyMode']='NATIVE_ARM64_LINUX'
        self.denied('SIGNING_UNAVAILABLE',lambda:a.require_qualified(v2_native))

# --- Stage 2 Task 18c: finalize on the Mac (contract S9, S12, S14; rulings S2-R73, S2-R77, S2-R78, S2-R82) ------------
# Every input is a small fixture: two construction runs as CI uploads them (each with its build record, written by
# assemble.build_record), a `git archive`-shaped source tar of the reviewed commit, and the two host programs. Nothing is
# downloaded, signed or booted.
import posixpath
import re
import stat
import zipfile

COMMIT18C='3c1f0a5e9b7d2c4e6a8f0b1d3e5a7c9f1b2d4e6a'
EPOCH18C=1764633600
SOURCE_PREFIX='tooling/production-acceptance/'
APPROVAL='owner-approval:A1-A3.2026-12-02'
# Installed trees (name, kind, mode, bytes or link target), sorted by name as build.sh's runtime_tar writes them.
NODE_TREE=[('bin','dir',0o755,None),('bin/node','file',0o755,b'node program'),
           ('lib','dir',0o755,None),('lib/npm.js','file',0o644,b'npm')]
# Ruling S2-R94: what the upstream Node archive holds beyond the installed tree, npm, which build.sh removes
# (assemble.RUNTIME_EXCLUSIONS['node']). Its files and links, sorted, give the run's toolchain fact node-excluded.
NODE_UPSTREAM_ONLY=[('bin/npm','symlink',0o777,'../lib/node_modules/npm/bin/npm-cli.js'),
                    ('bin/npx','symlink',0o777,'../lib/node_modules/npm/bin/npx-cli.js'),
                    ('lib/node_modules','dir',0o755,None),('lib/node_modules/npm','dir',0o755,None),
                    ('lib/node_modules/npm/bin','dir',0o755,None),
                    ('lib/node_modules/npm/bin/npm-cli.js','file',0o644,b'npm cli'),
                    ('lib/node_modules/npm/bin/npx-cli.js','file',0o644,b'npx cli'),
                    ('lib/node_modules/npm/docs/config.md','file',0o644,b'# npm config')]
NODE_EXCLUDED_NAMES=sorted(name for name,kind,_,_ in NODE_UPSTREAM_ONLY if kind!='dir')
NODE_EXCLUDED_FACT='count %d\nsha256 %s\n' % (len(NODE_EXCLUDED_NAMES),
                                              hashlib.sha256(''.join(n+'\n' for n in NODE_EXCLUDED_NAMES).encode()).hexdigest())
CHROMIUM_TREE=[('chrome','file',0o755,b'chrome program'),('locales','dir',0o755,None),('locales/en-US.pak','file',0o644,b'pak')]
PYTHON_TREE=[('bin','dir',0o755,None),('bin/python3','file',0o755,b'python3 program'),('lib','dir',0o755,None),
             ('lib/python3.12','dir',0o755,None),('lib/python3.12/os.py','file',0o644,b'# os\n')]
PLAYWRIGHT_TREE=[('playwright','dir',0o755,None),('playwright/index.js','file',0o644,b'playwright'),
                 ('playwright/package.json','file',0o644,b'{"name":"playwright"}'),('playwright-core','dir',0o755,None),
                 ('playwright-core/lib','dir',0o755,None),('playwright-core/lib/server.js','file',0o644,b'server'),
                 ('playwright-core/package.json','file',0o644,b'{"name":"playwright-core"}')]
ROOTFS_TREE=[('bin','symlink',0o777,'usr/bin'),('etc','dir',0o755,None),('etc/os-release','file',0o644,b'NAME="Ubuntu"\n'),
             ('etc/resolv.conf','file',0o644,b''),('lib','symlink',0o777,'usr/lib'),('opt','dir',0o755,None),
             ('proc','dir',0o555,None),('usr','dir',0o755,None),('usr/bin','dir',0o755,None),('usr/lib','dir',0o755,None),
             ('usr/lib/aarch64-linux-gnu','dir',0o755,None),('usr/lib/aarch64-linux-gnu/libc.so.6','file',0o755,b'ELF libc')]
# What build.sh's populate creates (step 7) beside the runtime trees, written out here independently of finalize.
POPULATE_DIRS=['/opt/acceptance','/opt/acceptance/appliance','/opt/acceptance/contracts','/opt/acceptance/guest',
               '/opt/acceptance/node_modules','/opt/acceptance/runtime','/opt/acceptance/runtime/chromium',
               '/opt/acceptance/runtime/node','/opt/acceptance/runtime/python','/opt/acceptance/tests',
               '/opt/acceptance/tests/fixtures','/opt/acceptance/tests/guest']
RUNTIME_TREES={'/opt/acceptance/runtime/node':NODE_TREE,'/opt/acceptance/runtime/chromium':CHROMIUM_TREE,
               '/opt/acceptance/runtime/python':PYTHON_TREE,'/opt/acceptance/node_modules':PLAYWRIGHT_TREE}
# S2-R73: everything finalize --out holds.
LAYOUT=sorted(['base','initramfs','kernel','manifest.json','executable-members.json','receiver-catalogue.json',
               'runtime-identity.json','build.json','build-record-a.json','build-record-b.json','readback.json',
               'browser-worker.cjs','chrome','controller.cjs','node','proxy.py','python3','verifier.cjs'])


def recipe():
    """construct_recipe_test.py, loaded by path for its construction fixtures (samples, debugfs output, .config,
    initramfs) and for payload(), its reading of build.sh's populate lines."""
    name='_appliance_test_recipe'
    if name not in sys.modules:
        spec=importlib.util.spec_from_file_location(name,ROOT/'tests/unit/construct_recipe_test.py')
        module=importlib.util.module_from_spec(spec); sys.modules[name]=module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name,None); raise
    return sys.modules[name]


def tree_tar(tree, *, prefix='', fmt=tarfile.GNU_FORMAT, compression=''):
    sink=io.BytesIO()
    with tarfile.open(fileobj=sink,mode='w:'+compression if compression else 'w',format=fmt) as archive:
        for name,kind,mode,data in tree:
            info=tarfile.TarInfo(prefix+name); info.mode=mode; info.mtime=EPOCH18C; info.uname=info.gname=''
            if kind=='file': info.size=len(data); archive.addfile(info,io.BytesIO(data))
            else:
                info.type=tarfile.SYMTYPE if kind=='symlink' else tarfile.DIRTYPE
                if kind=='symlink': info.linkname=data
                archive.addfile(info)
    return sink.getvalue()


def chromium_zip(tree, prefix='chrome-linux/'):
    sink=io.BytesIO()
    with zipfile.ZipFile(sink,'w') as archive:
        for name,kind,mode,data in [('','dir',0o755,None)]+tree:
            info=zipfile.ZipInfo(prefix+name+('/' if kind=='dir' and name else ''))
            info.create_system=3
            info.external_attr=({'dir':stat.S_IFDIR,'file':stat.S_IFREG,'symlink':stat.S_IFLNK}[kind]|mode)<<16
            archive.writestr(info,b'' if kind=='dir' else data.encode() if kind=='symlink' else data)
    return sink.getvalue()


def entry(path, kind, mode, data=None, xattrs=None):
    """One population manifest entry (assemble.population_manifest's fields), owned 0:0 at the build epoch."""
    value={'path':path,'type':{'dir':'directory','file':'file','symlink':'symlink'}[kind],'mode':mode,'uid':0,'gid':0,
           'xattrs':xattrs or {},'size':None,'sha256':None,'target':None,'mtime':EPOCH18C}
    if kind=='file': value['size'],value['sha256']=len(data),sha(data)
    elif kind=='symlink': value['size'],value['target']=len(data),data
    return value


def ea_text(data):
    """An attribute value as debugfs 1.47.0's ea_list prints it (debugfs/xattrs.c:28-66, lib/support/cstring.c:99-131,
    as Task 19 transcribed them), written here from the transcription for the fixtures: hex, "%02x " per byte, when at
    most len*7/8 bytes are printable; else a quoted C string."""
    printable=sum(0x20<=b<=0x7e for b in data)
    if printable<=len(data)*7//8: return ''.join('%02x ' % b for b in data)
    letters={7:'a',8:'b',12:'f',10:'n',9:'t',11:'v',0x5c:'\\',0x27:"'",0x22:'"'}
    return '"'+''.join('\\'+letters[b] if b in letters else '\\%03o' % b if b<0x20 or b>0x7e else chr(b)
                       for b in data)+'"'


def debugfs_outputs(directory, entries, contents, change=None):
    """Construction step 9's three raw outputs (debugfs/ls.txt, ea.txt, contents.tar) for a base image holding exactly
    ENTRIES (the population manifest's) plus /lost+found, written in e2fsprogs 1.47.0's formats as Task 19 transcribed
    them (ruling S2-R92): each ls -p section ends with one empty line, /lost+found shows its preallocated empty blocks
    as inode-0 entries (as run 5's did), and each value is printed as debugfs would (ea_text). CHANGE edits the image's
    rows first, as an mke2fs that got something wrong would have: a row's 'data' overrides its file bytes. Bytes not
    known are zeros of the entry's size."""
    rows=[dict(item) for item in entries]+[entry('/lost+found','dir',0o700)]
    if change: change(rows)
    by={row['path']:row for row in rows}
    kinds={'directory':stat.S_IFDIR,'file':stat.S_IFREG,'symlink':stat.S_IFLNK}
    inode={path:index+2 for index,path in enumerate(sorted(by))}
    def line(path, name):
        row=by[path]; size='' if row['type']=='directory' else str(row['size'])
        return '/%d/%06o/%d/%d/%s/%s/' % (inode[path],kinds[row['type']]|row['mode'],row['uid'],row['gid'],name,size)
    ls=[]
    for d in sorted(path for path,row in by.items() if row['type']=='directory'):
        ls+=['debugfs: ls -p "%s"' % d,line(d,'.'),line(posixpath.dirname(d),'..')]
        ls+=[line(path,posixpath.basename(path)) for path in sorted(by) if path!='/' and posixpath.dirname(path)==d]
        if d=='/lost+found': ls+=['/0/000000/0/0//0/']*3
        ls.append('')
    ea=[]
    for path in sorted(by):
        ea.append('debugfs: ea_list "%s"' % path)
        if by[path]['xattrs']:
            ea.append('Extended attributes:')
            for name,value in sorted(by[path]['xattrs'].items()):
                data=bytes.fromhex(value); ea.append('  %s (%d) = %s' % (name,len(data),ea_text(data)))
    sink=io.BytesIO()
    with tarfile.open(fileobj=sink,mode='w',format=tarfile.GNU_FORMAT) as archive:
        root=tarfile.TarInfo('.'); root.type=tarfile.DIRTYPE; archive.addfile(root)
        for path in sorted(by):
            if path=='/': continue
            row=by[path]; info=tarfile.TarInfo('.'+path)
            if row['type']=='directory': info.type=tarfile.DIRTYPE; archive.addfile(info)
            elif row['type']=='symlink': info.type=tarfile.SYMTYPE; info.linkname=row['target']; archive.addfile(info)
            else:
                data=row.get('data',contents.get(path))
                if data is None or ('data' not in row and len(data)!=row['size']): data=b'\0'*row['size']
                info.size=len(data); archive.addfile(info,io.BytesIO(data))
    directory.mkdir(parents=True,exist_ok=True)
    (directory/'ls.txt').write_text('\n'.join(ls)+'\n'); (directory/'ea.txt').write_text('\n'.join(ea)+'\n')
    (directory/'contents.tar').write_bytes(sink.getvalue())


class FinalizeFixture:
    """Two construction runs (run-a, run-b under artifacts/), the reviewed commit's source tar and the two host
    programs, consistent with each other as a real construction would leave them."""
    LAUNCHER=b'signed acceptance-host launcher bytes'
    BROKER=b'acceptance-broker program bytes'
    MKE2FS=b'mke2fs program bytes'

    def __init__(self, root):
        self.root=root; r=recipe(); self.r=r
        self.payload={installed:(path.relative_to(ROOT).as_posix() if path else None) for installed,path in r.payload().items()}
        repository={path for path in self.payload.values() if path}|{
            'appliance/make_initramfs.py','appliance/construct/build.sh','appliance/construct/role-policy.json',
            'appliance/construct/seccomp-policy.json','appliance/construct/manifest-policy.json'}
        repository|=set(getattr(a,'finalize_code_files',lambda:[])())   # fix round 2: the code finalize runs
        self.source={path:(ROOT/path).read_bytes() if (ROOT/path).is_file() else b'' for path in sorted(repository)}
        self.inputs={'kernel':b'linux-6.8 source tarball','ubuntu-base':b'ubuntu base tarball',
                     'cpython':b'cpython source tarball','e2fsprogs':b'e2fsprogs source tarball',
                     'node':tree_tar([('','dir',0o755,None)]+NODE_TREE+NODE_UPSTREAM_ONLY,prefix='node-v24.21.0-linux-arm64/',compression='xz'),
                     'chromium':chromium_zip(CHROMIUM_TREE),
                     'playwright':tree_tar([(n[len('playwright/'):],k,m,d) for n,k,m,d in PLAYWRIGHT_TREE
                                            if n.startswith('playwright/') and k!='dir'],prefix='package/',compression='gz'),
                     'playwright-core':tree_tar([(n[len('playwright-core/'):],k,m,d) for n,k,m,d in PLAYWRIGHT_TREE
                                                 if n.startswith('playwright-core/') and k!='dir'],prefix='package/',compression='gz')}
        plan=json.loads((ROOT/'appliance/construct/inputs.json').read_bytes())
        for item in plan['inputs']:
            if item['verification']=='SHA256_PINNED':
                item['sha256']=sha(self.inputs[item['id']])
                if item['sizeBytes'] is not None: item['sizeBytes']=len(self.inputs[item['id']])
        self.plan=plan
        self.source['appliance/construct/inputs.json']=json.dumps(plan,indent=2).encode()
        self.comment=COMMIT18C
        self.samples={}

    def programs(self):
        """The seven installed programs' bytes, by installed path (EXECUTABLE_MAPPING)."""
        trees={'/opt/acceptance/runtime/chromium/chrome':b'chrome program','/opt/acceptance/runtime/node/bin/node':b'node program',
               '/opt/acceptance/runtime/python/bin/python3':b'python3 program'}
        return {path:trees.get(path) or self.source['guest/'+PurePosixPath(path).name] for _,_,path in a.EXECUTABLE_MAPPING}

    def population(self):
        """The population manifest; self.contents keeps each file's bytes for the image (debugfs_outputs)."""
        self.contents={}
        def add(path, kind, mode, data=None, xattrs=None):
            if kind=='file': self.contents[path]=data
            return entry(path,kind,mode,data,xattrs)
        entries=[add('/','dir',0o755)]+[add('/'+n,k,m,d) for n,k,m,d in ROOTFS_TREE]
        entries+=[add(path,'dir',0o755) for path in ['/dev','/run','/sys',*POPULATE_DIRS]]
        for installed,path in self.payload.items():
            if path: entries.append(add(installed,'file',0o755 if installed.endswith('/init.py') else 0o644,self.source[path]))
        entries.append(add('/opt/acceptance/guest/build-epoch.json','file',0o644,
                           ('{"buildEpochMs":%d,"version":1}' % (EPOCH18C*1000)).encode()))
        for id,data in self.samples.items():
            mode,xattrs=0o755,{}
            if id=='setuid-attempt': mode=0o4755
            if id=='capability-attempt': xattrs={'security.capability':self.r.CAP.hex()}
            entries.append(add('/opt/acceptance/tests/fixtures/'+id,'file',mode,data,xattrs))
        for root,tree in RUNTIME_TREES.items():
            entries+=[add(root+'/'+n,k,m,d) for n,k,m,d in tree]
        entries.sort(key=lambda item:item['path'])
        return {'version':1,'sourceDateEpoch':EPOCH18C,'entries':entries}

    def make_run(self, replica, change=None):
        change=change or {}; r=self.r
        run=self.root/'artifacts'/('run-'+replica); facts=self.root/('facts-'+replica)
        run.mkdir(parents=True); facts.mkdir()
        r.write_samples(run/'helper-samples')
        self.samples={sample['id']:(run/'helper-samples'/sample['id']).read_bytes() for sample in r.SAMPLES}
        base=change.get('base',b'B'*1024)
        files={'kernel':b'arm64 Image','kernel.config':r.generated_config(),'initramfs':r.initramfs_module.initramfs(),
               'base':base,'rootfs.tar':tree_tar(ROOTFS_TREE,fmt=tarfile.PAX_FORMAT),'runtime/node.tar':tree_tar(NODE_TREE),
               'runtime/python.tar':tree_tar(PYTHON_TREE),'runtime/chromium.tar':tree_tar(CHROMIUM_TREE),
               'runtime/playwright.tar':tree_tar(PLAYWRIGHT_TREE),'tools/mke2fs':self.MKE2FS,'logs/build.log':b'log '+replica.encode()}
        population=self.population()
        if 'population' in change: change['population'](population['entries'])
        files['population-manifest.json']=json.dumps(population,sort_keys=True,separators=(',',':')).encode()
        for item in self.plan['inputs']: files['inputs/'+item['id']+'/'+item['file']]=self.inputs[item['id']]
        files.update(change.get('files',{}))
        for path,data in files.items():
            (run/path).parent.mkdir(parents=True,exist_ok=True); (run/path).write_bytes(data)
        programs=self.programs(); (run/'readback').mkdir()
        for path,data in programs.items(): (run/'readback'/a.READBACK_NAMES[path]).write_bytes(data)
        (run/'readback/readback.json').write_bytes(a.readback_record(sha(base),programs))
        debugfs_outputs(run/'debugfs',population['entries'],self.contents,change.get('image'))
        fact={'replica':replica+'\n','commit':COMMIT18C+'\n','source-date-epoch':str(EPOCH18C)+'\n',
              'runner/image-os':'ubuntu24\n','runner/image-version':'20261201.1.0\n',
              'runner/os-release':'PRETTY_NAME="Ubuntu 24.04.3 LTS"\n','runner/gcc-version':'gcc 13.3.0\n',
              'runner/dpkg-query':'e2fsprogs\t1.47.0-2.4~exp1ubuntu4.1\n','python-configure':'--prefix=/opt/acceptance/runtime/python\n',
              'toolchain/mke2fs-V':'mke2fs 1.47.0 (5-Feb-2023)\n','toolchain/node-excluded':NODE_EXCLUDED_FACT}
        documents={'exceptions.json':{'sampleSHA256s':{id:sha(self.samples[id]) for id in ('capability-attempt','setuid-attempt')},'version':1},
                   'normalize-base.json':{'version':1},'normalize-check.json':{'version':1},
                   'construct.json':{'version':1,'toolSHA256':sha(self.MKE2FS),'base':{'sha256':sha(base),'sizeBytes':len(base)},
                                     'populationManifestSHA256':sha(files['population-manifest.json'])},
                   'checks/config.json':{'version':1,'configSHA256':sha(files['kernel.config'])},
                   'checks/elf-exec.json':{'version':1},'checks/pyc.json':{'version':1},'checks/ldd.json':{'version':1},
                   'checks/rootfs-admission.json':{'version':1,'admitted':True,'code':None,'refused':[]}}
        for path,text in fact.items():
            (facts/path).parent.mkdir(parents=True,exist_ok=True); (facts/path).write_text(text)
        for path,value in documents.items():
            (facts/path).parent.mkdir(parents=True,exist_ok=True); (facts/path).write_bytes(json.dumps(value,sort_keys=True).encode())
        (facts/'inputs-verified.json').write_bytes(a.record_inputs(self.source['appliance/construct/inputs.json'],run/'inputs'))
        if 'facts' in change: change['facts'](facts)
        (run/'build-record.json').write_bytes(a.build_record(run,facts))
        return run

    def source_tar(self):
        sink=io.BytesIO()
        headers={} if self.comment is None else {'comment':self.comment}
        with tarfile.open(fileobj=sink,mode='w',format=tarfile.PAX_FORMAT,pax_headers=headers) as archive:
            for path,data in sorted(self.source.items()):
                info=tarfile.TarInfo(SOURCE_PREFIX+path); info.size=len(data); info.mode=0o644; info.mtime=EPOCH18C
                archive.addfile(info,io.BytesIO(data))
        return sink.getvalue()

    def set_input(self, id, data):
        """Replace upstream input ID's bytes, and its pin when it has one (before make)."""
        self.inputs[id]=data
        item=next(item for item in self.plan['inputs'] if item['id']==id)
        if item['verification']=='SHA256_PINNED':
            item['sha256']=sha(data)
            if item['sizeBytes'] is not None: item['sizeBytes']=len(data)

    def make(self, a_change=None, b_change=None):
        self.source['appliance/construct/inputs.json']=json.dumps(self.plan,indent=2).encode()
        self.make_run('a',a_change); self.make_run('b',b_change)
        (self.root/'source.tar').write_bytes(self.source_tar())
        (self.root/'acceptance-host').write_bytes(self.LAUNCHER); (self.root/'acceptance-broker').write_bytes(self.BROKER)
        return self

    def arguments(self, **overrides):
        args=dict(artifacts=self.root/'artifacts',source=self.root/'source.tar',approval_id=APPROVAL,
                  host_launcher=self.root/'acceptance-host',host_broker=self.root/'acceptance-broker',out=self.root/'out')
        args.update(overrides); return args


def set_construct_tool(digest):
    """A facts change: construct.json's toolSHA256 replaced by DIGEST."""
    def change(facts):
        value=json.loads((facts/'construct.json').read_bytes()); value['toolSHA256']=digest
        (facts/'construct.json').write_bytes(json.dumps(value,sort_keys=True).encode())
    return change


class ViewSourceTests(unittest.TestCase):
    """Task 22 (ruling S2-R95): every directory a role view binds read-only (guest/confinement.py VIEW_BIND_SOURCES,
    read from the code) exists in the population as a directory, or as a link that resolves to one inside it."""
    CODE = ROOT / 'guest/confinement.py'

    def tree(self, links=None, files=(), dirs=('opt', 'usr', 'usr/lib', 'etc')):
        root = Path(tempfile.mkdtemp(prefix='view-sources-')); self.addCleanup(shutil_rmtree, root)
        for name in dirs: (root / name).mkdir(parents=True, exist_ok=True)
        for name in files: (root / name).write_bytes(b'x')
        for name, target in (links if links is not None else {'lib': 'usr/lib'}).items(): os.symlink(target, root / name)
        return root

    def test_the_list_is_read_from_the_confinement_code(self):
        reader = getattr(a, 'view_bind_sources', None)
        self.assertTrue(callable(reader), 'no view_bind_sources')
        self.assertEqual(reader(self.CODE.read_bytes()), ('opt', 'usr', 'lib', 'etc'))
        spec = importlib.util.spec_from_file_location('task22_confinement', self.CODE)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        self.assertEqual(reader(self.CODE.read_bytes()), module.VIEW_BIND_SOURCES)
        code = self.CODE.read_text()
        line = next(l for l in code.splitlines() if l.startswith('VIEW_BIND_SOURCES='))
        for name, changed in (('absent', code.replace(line, '')),
                              ('twice', code.replace(line, line + '\n' + line)),
                              ('rebound', code + '\nVIEW_BIND_SOURCES+=()\n'),
                              ('not a literal', code.replace(line, 'VIEW_BIND_SOURCES=tuple(())')),
                              ('a list', code.replace(line, "VIEW_BIND_SOURCES=['opt']")),
                              ('empty', code.replace(line, 'VIEW_BIND_SOURCES=()')),
                              ('repeated', code.replace(line, "VIEW_BIND_SOURCES=('opt','opt')")),
                              ('a path', code.replace(line, "VIEW_BIND_SOURCES=('usr/lib',)")),
                              ('a parent', code.replace(line, "VIEW_BIND_SOURCES=('..',)")),
                              ('not text', code.replace(line, 'VIEW_BIND_SOURCES=(1,)')),
                              ('no code', '(')):
            with self.subTest(code=name):
                with self.assertRaises(a.ApplianceError) as caught:
                    reader(changed.encode())
                self.assertEqual(caught.exception.code, 'VIEW_SOURCES_INVALID')

    def verdict(self, check):
        try: return check()
        except a.ApplianceError as error: return (error.code, error.detail)

    def test_a_population_holds_every_source_as_a_directory(self):
        """The population tree as build.sh holds it before construct, never followed outside it: /lib -> usr/lib (as in
        Ubuntu 24.04.3 arm64) passes and resolves to /usr/lib; a source that is missing, a file, a dangling link, a link
        to a file or a looping link is VIEW_SOURCE_MISSING naming the source. An absolute link resolves from the
        population root, never the host's."""
        check = getattr(a, 'check_view_sources', None)
        self.assertTrue(callable(check), 'no check_view_sources')
        sources = ('opt', 'usr', 'lib', 'etc')
        self.assertEqual(check(sources, a.population_lookup(self.tree())),
                         [{'source': '/opt', 'resolved': '/opt'}, {'source': '/usr', 'resolved': '/usr'},
                          {'source': '/lib', 'resolved': '/usr/lib'}, {'source': '/etc', 'resolved': '/etc'}])
        passing = {'absolute': {'lib': '/usr/lib'}, 'above the root': {'lib': '../../usr/lib'},
                   'two links': {'lib': 'lib2', 'lib2': 'usr/./lib/'}}
        for name, links in passing.items():
            with self.subTest(passes=name):
                self.assertEqual(check(sources, a.population_lookup(self.tree(links)))[2],
                                 {'source': '/lib', 'resolved': '/usr/lib'})
        refused = {'missing': self.tree({}), 'dangling': self.tree({'lib': 'usr/lib64'}),
                   'to a file': self.tree({'lib': 'usr/lib/x'}, files=('usr/lib/x',)),
                   'a file': self.tree({}, files=('lib',)), 'a loop': self.tree({'lib': 'lib'}),
                   'a longer loop': self.tree({'lib': 'lib2', 'lib2': 'lib'}),
                   'through a file': self.tree({'lib': 'etc/x/lib'}, files=('etc/x',)),
                   'a host path': self.tree({'lib': '/System/Library'})}
        for name, tree in refused.items():
            with self.subTest(refused=name):
                self.assertEqual(self.verdict(lambda: check(sources, a.population_lookup(tree))),
                                 ('VIEW_SOURCE_MISSING', '/lib'))

    def test_the_population_manifest_is_checked_the_same_way(self):
        """finalize's form: the same check over population manifest entries."""
        check = getattr(a, 'check_view_sources', None)
        self.assertTrue(callable(check), 'no check_view_sources')
        base = [entry('/', 'dir', 0o755), entry('/etc', 'dir', 0o755), entry('/opt', 'dir', 0o755),
                entry('/usr', 'dir', 0o755), entry('/usr/lib', 'dir', 0o755)]
        def entries(*extra): return {e['path']: e for e in base + list(extra)}
        sources = ('opt', 'usr', 'lib', 'etc')
        self.assertEqual(check(sources, a.manifest_lookup(entries(entry('/lib', 'symlink', 0o777, 'usr/lib'))))[2],
                         {'source': '/lib', 'resolved': '/usr/lib'})
        for name, extra in (('missing', ()), ('dangling', (entry('/lib', 'symlink', 0o777, 'usr/lib64'),)),
                            ('a file', (entry('/lib', 'file', 0o644, b'x'),))):
            with self.subTest(refused=name):
                self.assertEqual(self.verdict(lambda: check(sources, a.manifest_lookup(entries(*extra)))),
                                 ('VIEW_SOURCE_MISSING', '/lib'))

    def test_check_view_sources_cli(self):
        """build.sh's subcommand: check-view-sources POPULATION CONFINEMENT prints its summary and exits 0, or prints
        REFUSED and the source and exits 1; any other argument count is a usage error (78)."""
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(a.construction_cli(['check-view-sources', str(self.tree()), str(self.CODE)], out=out, err=err), 0,
                         err.getvalue())
        self.assertEqual(json.loads(out.getvalue())['viewSources'][2], {'source': '/lib', 'resolved': '/usr/lib'})
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(a.construction_cli(['check-view-sources', str(self.tree({})), str(self.CODE)], out=out, err=err), 1)
        self.assertEqual(err.getvalue(), 'REFUSED VIEW_SOURCE_MISSING "/lib"\n')
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(a.construction_cli(['check-view-sources', str(self.tree())], out=out, err=err), 78)


def shutil_rmtree(path):
    import shutil
    shutil.rmtree(path, ignore_errors=True)


class FinalizeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='finalize-'); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    def fixture(self, a_change=None, b_change=None, name='fx', adjust=None):
        (self.root/name).mkdir()
        fx=FinalizeFixture(self.root/name)
        if adjust: adjust(fx)
        return fx.make(a_change,b_change)

    def run_finalize(self, fx, **overrides):
        """(manifest, None) on success, or (None, the refusal code); (None, 'MISSING') while finalize does not exist.
        The refusal's item (Task 18c fix round 1, I2) is kept as self.detail; anything but a named refusal is kept as
        self.raised (m2)."""
        finalize=getattr(a,'finalize',None); self.detail=self.raised=None
        if finalize is None: return None,'MISSING'
        try: return finalize(**fx.arguments(**overrides)),None
        except a.ApplianceError as error:
            self.detail=getattr(error,'detail',None); return None,error.code
        except Exception as error:
            self.raised=type(error).__name__; return None,'RAISED'

    def finalized(self):
        fx=self.fixture(); manifest,code=self.run_finalize(fx)
        self.assertIsNone(code); self.assertIsNotNone(manifest)
        return fx,manifest or {}

    def verifier(self):
        spec=importlib.util.spec_from_file_location('_appliance_test_verifier',ROOT/'appliance/verify_gate_receipt.py')
        module=importlib.util.module_from_spec(spec); sys.modules[spec.name]=module; spec.loader.exec_module(module)
        return module

    def receipt_for(self, fx, manifest_bytes, launcher=None):
        """The receipt fields the verifier's _artifacts reads (S12), for the finalized output."""
        out=fx.root/'out'
        def digest(name): return sha((out/name).read_bytes()) if (out/name).is_file() else '0'*64
        return {'repository':{'commit':COMMIT18C},'host':{'launcherSHA256':launcher or sha(fx.LAUNCHER)},
                'appliance':{'manifestDigest':sha(manifest_bytes),'kernelSHA256':digest('kernel'),
                             'initramfsSHA256':digest('initramfs'),'baseSHA256':digest('base'),
                             'eventReferenceDigest':REFERENCE_V2_DIGEST,
                             'coverageDigest':sha((ROOT/'appliance/abi-coverage-v2.json').read_bytes()),
                             'buildRecordSHA256s':[digest('build-record-a.json'),digest('build-record-b.json')]}}

    # --- the brief's two tests ----------------------------------------------------------------------------------
    def test_finalize_binds_signed_launcher_hash_and_payload_correspondence(self):
        """Task 17 Step 5 (ae04c55) and C28: exactly one hostLauncher component carrying the signed launcher's SHA-256,
        in the shape the verifier's reader takes: the verifier accepts the finalized artifacts for a receipt naming that
        launcher and refuses one naming another (ARTIFACT_MISMATCH). The payload correspondence: every installed
        repository file equals the reviewed commit's `git archive` bytes; a changed one or an unmapped installed file
        refuses (build-epoch.json is the one installed guest file not in the archive)."""
        fx,manifest=self.finalized()
        launchers=[item for item in manifest.get('components',[]) if item['id']=='hostLauncher']
        self.assertEqual(launchers,[{'id':'hostLauncher','sha256':sha(fx.LAUNCHER),'sizeBytes':len(fx.LAUNCHER),
                                     'version':COMMIT18C,'sourceId':'acceptance-host'}])
        raw=(fx.root/'out/manifest.json').read_bytes() if (fx.root/'out/manifest.json').is_file() else b''
        v=self.verifier()
        try: v._artifacts(self.receipt_for(fx,raw),fx.root/'out',fx.root/'out/manifest.json'); accepted=True
        except v.ReceiptError: accepted=False
        self.assertTrue(accepted)
        with self.assertRaises(v.ReceiptError) as caught:
            v._artifacts(self.receipt_for(fx,raw,launcher=sha(b'another launcher')),fx.root/'out',fx.root/'out/manifest.json')
        self.assertEqual(caught.exception.code,'ARTIFACT_MISMATCH')
        self.assertNotIn('guest/build-epoch.json',fx.source)
        # A changed installed repository file, and an installed file nothing maps.
        changed=self.fixture(name='changed'); changed.source['guest/proxy.py']+=b'# changed\n'
        (changed.root/'source.tar').write_bytes(changed.source_tar())
        self.assertEqual(self.run_finalize(changed)[1],'PAYLOAD_MISMATCH')
        def unmapped(entries):
            entries.append(entry('/opt/acceptance/guest/extra.py','file',0o644,b'x')); entries.sort(key=lambda e:e['path'])
        extra=self.fixture({'population':unmapped},{'population':unmapped},name='extra')
        self.assertEqual(self.run_finalize(extra)[1],'PAYLOAD_UNMAPPED')

    def test_require_qualified_still_refuses_after_finalize(self):
        """C27: finalize writes a COMPLETE native manifest, which require_qualified still refuses (no signer)."""
        _,manifest=self.finalized()
        with self.assertRaises(a.ApplianceError) as caught: a.require_qualified(manifest)
        self.assertEqual(caught.exception.code,'SIGNING_UNAVAILABLE')

    # --- the carried items ------------------------------------------------------------------------------------
    def test_finalize_writes_exactly_the_s2_r73_layout_from_replica_a(self):
        """C26, S2-R73, S2-R82 N6: one directory holds exactly the eighteen names; kernel, initramfs, base, readback.json
        and the seven read-back files are replica a's (its base may differ from b's: out of scope); the two build
        records are copied as build-record-a/b.json; unequal runs refuse (finalize runs compare-builds itself)."""
        fx=self.fixture(b_change={'base':b'C'*1024}); manifest,code=self.run_finalize(fx)
        self.assertIsNone(code)
        out=fx.root/'out'; run_a=fx.root/'artifacts/run-a'
        self.assertEqual(sorted(path.name for path in out.iterdir()) if out.exists() else [],LAYOUT)
        for name in ['kernel','initramfs','base']:
            self.assertEqual((out/name).read_bytes(),(run_a/name).read_bytes(),name)
        for name in [*a.READBACK_NAMES.values(),'readback.json']:
            self.assertEqual((out/name).read_bytes(),(run_a/'readback'/name).read_bytes(),name)
        for replica in 'ab':
            self.assertEqual((out/('build-record-%s.json' % replica)).read_bytes(),
                             (fx.root/'artifacts'/('run-'+replica)/'build-record.json').read_bytes())
        self.assertEqual((manifest or {'outputs':[{}]})['outputs'][0].get('sha256'),sha(b'B'*1024))
        other=self.fixture(b_change={'files':{'kernel':b'another Image'}},name='other')
        self.assertEqual(self.run_finalize(other)[1],'COMPARE_BUILDS')
        self.assertEqual(self.run_finalize(fx)[1],'OUTPUT_EXISTS')

    def test_finalize_build_json_and_source_revision_are_the_reviewed_commit(self):
        """C22, C23, S2-R82 N5: build.json is exactly the canonical {buildRecordSHA256s:[a,b], commit, version:1} with no
        newline, read back by the verifier's reader; provenance.sourceRevision is that commit; the source tar's pax
        comment must be that 40-hex commit."""
        fx,manifest=self.finalized()
        out=fx.root/'out'
        data=(out/'build.json').read_bytes() if (out/'build.json').is_file() else b''
        records=[sha((fx.root/'artifacts'/('run-'+r)/'build-record.json').read_bytes()) for r in 'ab']
        self.assertEqual(data,wire({'buildRecordSHA256s':records,'commit':COMMIT18C,'version':1}))
        self.assertEqual(self.verifier().read_build_json(data) if data else None,(COMMIT18C,tuple(records)))
        self.assertEqual(manifest.get('provenance',{}).get('sourceRevision'),COMMIT18C)
        for comment in ['d'*40,'C'*40,COMMIT18C[:39],None]:
            with self.subTest(comment=comment):
                other=self.fixture(name='c-%s' % comment); other.comment=comment
                (other.root/'source.tar').write_bytes(other.source_tar())
                self.assertEqual(self.run_finalize(other)[1],'SOURCE_MISMATCH')

    def test_finalize_refuses_a_changed_payload_file_nothing_else_binds(self):
        """Fix round 1 m7: a payload file that is neither a read-back program nor a component (guest/topology.py), so
        only the payload correspondence binds it to the reviewed commit."""
        quiet=self.fixture(name='changed-topology'); quiet.source['guest/topology.py']+=b'# changed\n'
        (quiet.root/'source.tar').write_bytes(quiet.source_tar())
        self.assertEqual((self.run_finalize(quiet)[1],self.detail),('PAYLOAD_MISMATCH','/opt/acceptance/guest/topology.py'))

    def test_finalize_manifest_is_canonical_complete_native_v2_and_at_most_64_kib(self):
        """C24: the canonical bytes; a COMPLETE v2 APPLIANCE_MANIFEST, NATIVE_ARM64_LINUX, the v2 composition record;
        at most 64 KiB, the verifier's and the host's bound."""
        fx,manifest=self.finalized()
        path=fx.root/'out/manifest.json'
        raw=path.read_bytes() if path.is_file() else b''
        self.assertEqual(raw,a.canonical_manifest(manifest) if manifest else b'-')
        self.assertEqual((manifest.get('kind'),manifest.get('manifestVersion'),manifest.get('payloadState'),manifest.get('missingPayload')),
                         ('APPLIANCE_MANIFEST',2,'COMPLETE',[]))
        self.assertEqual(manifest.get('provenance',{}).get('assemblyMode'),'NATIVE_ARM64_LINUX')
        self.assertEqual(manifest.get('policy',{}).get('bootstrapComposition'),
                         {'version':2,'eventSource':'LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2','referenceDigest':REFERENCE_V2_DIGEST,
                          'frameBytes':16384,'cleanupMs':60000,'eventQueueCount':256,'eventQueueBytes':1048576})
        self.assertLessEqual(len(raw),65536)
        self.assertEqual((getattr(a,'MANIFEST_MAX_BYTES',None),self.verifier()._MANIFEST_MAX),(65536,65536))
        bounded=getattr(a,'bounded_manifest',None)
        self.assertIsNotNone(bounded)
        if bounded is None: return
        self.assertEqual(bounded(b'x'*65536),b'x'*65536)
        for data in [b'x'*65537,b'']:
            with self.assertRaises(a.ApplianceError) as caught: bounded(data)
            self.assertEqual(caught.exception.code,'MANIFEST_TOO_LARGE')

    def test_finalize_sidecars_come_from_the_14a_writers(self):
        """C21: the three sidecars are the 14a writers' bytes for the finalized manifest, the members derived from the
        verified components, run-a's sixteen helper samples, and the population's libc."""
        fx,manifest=self.finalized()
        out=fx.root/'out'
        def read(name): return (out/name).read_bytes() if (out/name).is_file() else b'{}'
        members=json.loads(read('executable-members.json'))
        self.assertEqual(set(members),{'version','manifestDigest','inputsDigest','baseIdentity','members'})
        self.assertEqual((members['manifestDigest'],members['inputsDigest'],members['baseIdentity']),
                         (a.manifest_digest(manifest),manifest['inputsDigest'],manifest['outputs'][0]))
        programs=fx.programs()
        self.assertEqual([(row['installedPath'],row['memberSHA256'],row['sizeBytes']) for row in members['members']],
                         [(path,sha(programs[path]),len(programs[path])) for _,_,path in a.EXECUTABLE_MAPPING])
        samples={id:sha(data) for id,data in fx.samples.items()}
        self.assertEqual(read('receiver-catalogue.json'),a.receiver_catalogue_sidecar(manifest,samples))
        self.assertEqual(read('runtime-identity.json'),
                         a.runtime_identity_sidecar(manifest,'/usr/lib/aarch64-linux-gnu/libc.so.6',sha(b'ELF libc'),EPOCH18C*1000))

    def test_finalize_component_identities_follow_ruling_s2_r82(self):
        """N1, N3, N4: each component's version and sourceId; a repository sourceId maps back to a file (or the tar's
        directory) of the reviewed commit; a path holding ':' is refused; guestProbes holds exactly the two installed
        probe modules; the tool is the mke2fs both runs ran."""
        fx,manifest=self.finalized()
        identity={item['id']:(item['version'],item['sourceId']) for item in manifest.get('components',[])}
        expected={'rootfs':('24.04.3','ubuntu-base'),'kernel':('6.8','kernel'),'kernelConfig':('6.8','kernel'),
                  'node':('24.21.0','node'),'chromium':('145.0.7632.6','chromium'),'playwright':('1.58.2','playwright'),
                  'python':('3.12.2','cpython'),'initramfs':(COMMIT18C,'appliance:make_initramfs.py'),
                  'contracts':(COMMIT18C,'contracts'),'guestProbes':(COMMIT18C,'tests:guest'),
                  'guestBootstrap':(COMMIT18C,'guest:confinement.py'),'controller':(COMMIT18C,'guest:controller.cjs'),
                  'proxy':(COMMIT18C,'guest:proxy.py'),'verifier':(COMMIT18C,'guest:verifier.cjs'),
                  'browserWorker':(COMMIT18C,'guest:browser-worker.cjs'),'routePolicy':(COMMIT18C,'contracts:routes.json'),
                  'rolePolicy':(COMMIT18C,'appliance:construct:role-policy.json'),
                  'seccompPolicy':(COMMIT18C,'appliance:construct:seccomp-policy.json'),
                  'hostLauncher':(COMMIT18C,'acceptance-host'),'hostBroker':(COMMIT18C,'acceptance-broker')}
        self.assertEqual(identity,expected)
        if not manifest: return
        self.assertEqual((manifest['outputs'][0]['version'],manifest['outputs'][0]['sourceId']),(COMMIT18C,'appliance:construct:build.sh'))
        self.assertEqual(manifest['provenance']['tools'],[{'id':'mke2fs','sha256':sha(fx.MKE2FS),'sizeBytes':len(fx.MKE2FS),
                                                           'version':'1.47.0','sourceId':'runner:e2fsprogs'}])
        # N1: the encoding inverts. Every repository sourceId names a file, or the directory of a tar, in the source.
        for id,(version,source_id) in identity.items():
            if version!=COMMIT18C or id in ('hostLauncher','hostBroker'): continue
            path=source_id.replace(':','/')
            with self.subTest(component=id):
                self.assertTrue(path in fx.source or any(name.startswith(path+'/') for name in fx.source))
                self.assertEqual(a.repository_source_id(path),source_id)
        for bad in ['guest/a:b.py','/guest/x.py','guest//x.py','guest/../x.py','guest/','']:
            with self.subTest(path=bad):
                with self.assertRaises(a.ApplianceError) as caught: a.repository_source_id(bad)
                self.assertEqual(caught.exception.code,'SOURCE_INVALID')
        # N3: guestProbes is the tar of exactly the installed probe modules, which equal the source's.
        by_id={item['id']:item for item in manifest['components']}
        probes=tree_tar([(name,'file',0o644,fx.source['tests/guest/'+name]) for name in ('confinement_probe.py','probe_fixtures.py')])
        self.assertEqual((by_id['guestProbes']['sha256'],by_id['guestProbes']['sizeBytes']),(sha(probes),len(probes)))
        contracts=tree_tar([(name,'file',0o644,fx.source['contracts/'+name]) for name in ('routes.json','schema.json','vectors.json')])
        self.assertEqual((by_id['contracts']['sha256'],by_id['contracts']['sizeBytes']),(sha(contracts),len(contracts)))
        for id,path in [('guestBootstrap','guest/confinement.py'),('routePolicy','contracts/routes.json'),
                        ('rolePolicy','appliance/construct/role-policy.json')]:
            self.assertEqual(by_id[id]['sha256'],sha(fx.source[path]),id)
        self.assertEqual(by_id['rootfs']['sha256'],sha(tree_tar(ROOTFS_TREE,fmt=tarfile.PAX_FORMAT)))
        self.assertEqual(by_id['hostBroker']['sha256'],sha(fx.BROKER))

    def test_finalize_tool_is_the_mke2fs_both_runs_ran(self):
        """N2: both runs' tools/mke2fs are byte-equal and equal to both records' construct.toolSHA256."""
        self.assertIsNone(self.run_finalize(self.fixture())[1])
        missing=self.fixture(name='tool-missing')
        for replica in 'ab':
            run=missing.root/'artifacts'/('run-'+replica)
            (run/'tools/mke2fs').unlink(); (run/'build-record.json').unlink()
            (run/'build-record.json').write_bytes(a.build_record(run,missing.root/('facts-'+replica)))
        cases=[('copies differ',self.fixture(b_change={'files':{'tools/mke2fs':b'another mke2fs'}},name='tool-copies')),
               ('records name another tool',self.fixture({'facts':set_construct_tool('0'*64)},{'facts':set_construct_tool('0'*64)},
                                                       name='tool-record')),
               ('missing',missing)]
        for label,fx in cases:
            with self.subTest(case=label):
                self.assertEqual(self.run_finalize(fx)[1],'TOOL_MISMATCH')

    def test_finalize_reverifies_inputs_and_binds_runtime_tars_to_upstream(self):
        """S2-R77 Q1/Q6, S2-R82 N5: each uploaded input's SHA-256 equals both records' and the pin; each runtime tar's
        files and links equal the upstream archive's byte for byte (prefix stripped: node's folder, chromium's
        chrome-linux/ read with zipfile, Playwright's package/); a runtime tree admission refuses (never relaxed)."""
        self.assertIsNone(self.run_finalize(self.fixture())[1])
        # An uploaded input whose bytes are not its record's is compare-builds' (each run against its own record); the
        # inputs' own refusals are a pin the reviewed commit does not hold, and two runs that fetched different bytes.
        for label,field,value in [('pin',          'sha256','0'*64),
                                  ('pinned size',  'sizeBytes',1),
                                  ('fingerprint',  'signingKeyFingerprint','A'*40)]:
            fx=self.fixture(name='input-'+label.replace(' ','-'))
            plan=json.loads(fx.source['appliance/construct/inputs.json'])
            item=next(item for item in plan['inputs'] if item['id']==('cpython' if field=='signingKeyFingerprint' else 'node'))
            item[field]=value
            fx.source['appliance/construct/inputs.json']=json.dumps(plan,indent=2).encode()
            (fx.root/'source.tar').write_bytes(fx.source_tar())
            with self.subTest(case=label):
                self.assertEqual(self.run_finalize(fx)[1],'INPUT_MISMATCH')
        fetched=self.fixture(b_change={'files':{'inputs/ubuntu-base/ubuntu-base-24.04.3-base-arm64.tar.gz':b'another base tarball'}},
                             name='input-fetched')
        self.assertEqual(self.run_finalize(fetched)[1],'INPUT_MISMATCH')
        def runtime(tree, root):
            def change(entries):
                entries[:]=[e for e in entries if not e['path'].startswith(root+'/')]+[entry(root+'/'+n,k,m,d) for n,k,m,d in tree]
                entries.sort(key=lambda e:e['path'])
            return change
        drifted=[(n,k,m,b'another pak' if n=='locales/en-US.pak' else d) for n,k,m,d in CHROMIUM_TREE]
        extra=NODE_TREE+[('lib/extra.js','file',0o644,b'not upstream')]
        writable=[(n,k,0o664 if n=='lib/npm.js' else m,d) for n,k,m,d in NODE_TREE]
        lacking=[row for row in CHROMIUM_TREE if row[0]!='locales/en-US.pak']   # fix round 1 m7: upstream has it, the tree not
        for label,name,tree,root,code in [('chromium member drifts','runtime/chromium.tar',drifted,'/opt/acceptance/runtime/chromium','RUNTIME_MISMATCH'),
                                          ('node file not upstream','runtime/node.tar',extra,'/opt/acceptance/runtime/node','RUNTIME_MISMATCH'),
                                          ('chromium tree lacks an upstream file','runtime/chromium.tar',lacking,'/opt/acceptance/runtime/chromium','RUNTIME_MISMATCH'),
                                          ('group-writable node file','runtime/node.tar',writable,'/opt/acceptance/runtime/node','ARCHIVE_UNSAFE')]:
            change={'files':{name:tree_tar(tree)},'population':runtime(tree,root)}
            fx=self.fixture(change,change,name=label.replace(' ','-'))
            with self.subTest(case=label):
                self.assertEqual(self.run_finalize(fx)[1],code)

    def test_finalize_node_correspondence_accepts_exactly_the_declared_npm_exclusion(self):
        """Ruling S2-R94: build.sh removes npm (lib/node_modules/npm, bin/npm, bin/npx) from the installed Node tree,
        because its TLS documentation carries a key-like marker the unchanged SECRET_MATERIAL scan refuses. finalize's
        Node correspondence accepts exactly that exclusion: every upstream member at or under a listed path must be
        absent from the runtime tar (RUNTIME_MISMATCH naming it), each listed path must hold an upstream member, and
        every other upstream member stays present and byte-equal. Both records' toolchain fact node-excluded must be
        the count and SHA-256 of the excluded files and links, sorted (RUNTIME_MISMATCH node:excluded)."""
        self.assertEqual(getattr(a,'RUNTIME_EXCLUSIONS',{}).get('node'),('lib/node_modules/npm','bin/npm','bin/npx'))
        self.assertIsNone(self.run_finalize(self.fixture())[1])
        def runtime(tree):
            def change(entries):
                root='/opt/acceptance/runtime/node'
                entries[:]=[e for e in entries if not e['path'].startswith(root+'/')]+[entry(root+'/'+n,k,m,d) for n,k,m,d in tree]
                entries.sort(key=lambda e:e['path'])
            return {'files':{'runtime/node.tar':tree_tar(tree)},'population':change}
        upstream={row[0]:row for row in NODE_UPSTREAM_ONLY}
        with_npm_link=sorted(NODE_TREE+[upstream['bin/npm']])
        with_npm_cli=sorted(NODE_TREE+[upstream[n] for n in ('lib/node_modules','lib/node_modules/npm','lib/node_modules/npm/bin',
                                                              'lib/node_modules/npm/bin/npm-cli.js')])
        lacking=[row for row in NODE_TREE if row[0]!='lib/npm.js']
        for label,tree,item in [('bin/npm kept',with_npm_link,'node:bin/npm'),
                                ('npm subtree kept',with_npm_cli,'node:lib/node_modules/npm'),
                                ('an unlisted upstream file absent',lacking,'node:lib/npm.js')]:
            change=runtime(tree)
            fx=self.fixture(change,change,name='npm-'+label.replace(' ','-').replace('/','-'))
            with self.subTest(case=label):
                self.assertEqual((self.run_finalize(fx)[1],self.detail),('RUNTIME_MISMATCH',item))
        # A sibling of a listed path is not excluded: upstream lib/node_modules/npmx/a.js must be present.
        def sibling(fx):
            fx.set_input('node',tree_tar([('','dir',0o755,None)]+NODE_TREE+NODE_UPSTREAM_ONLY
                                         +[('lib/node_modules/npmx','dir',0o755,None),('lib/node_modules/npmx/a.js','file',0o644,b'x')],
                                         prefix='node-v24.21.0-linux-arm64/',compression='xz'))
        self.assertEqual((self.run_finalize(self.fixture(name='npm-sibling',adjust=sibling))[1],self.detail),
                         ('RUNTIME_MISMATCH','node:lib/node_modules/npmx/a.js'))
        # A listed path that upstream does not hold: the declared list is stale.
        def no_npx(fx):
            fx.set_input('node',tree_tar([('','dir',0o755,None)]+NODE_TREE+[r for r in NODE_UPSTREAM_ONLY if r[0]!='bin/npx'],
                                         prefix='node-v24.21.0-linux-arm64/',compression='xz'))
        self.assertEqual((self.run_finalize(self.fixture(name='npm-no-npx',adjust=no_npx))[1],self.detail),
                         ('RUNTIME_MISMATCH','node:bin/npx'))
        # Each record must carry the exclusion's count and digest.
        for label,text in [('count off',NODE_EXCLUDED_FACT.replace('count %d' % len(NODE_EXCLUDED_NAMES),'count %d' % (len(NODE_EXCLUDED_NAMES)+1))),
                           ('digest off',NODE_EXCLUDED_FACT[:-2]+('0' if NODE_EXCLUDED_FACT[-2]!='0' else '1')+'\n')]:
            def fact(facts, text=text): (facts/'toolchain/node-excluded').write_text(text)
            fx=self.fixture({'facts':fact},{'facts':fact},name='npm-fact-'+label.replace(' ','-'))
            with self.subTest(case=label):
                self.assertEqual((self.run_finalize(fx)[1],self.detail),('RUNTIME_MISMATCH','node:excluded'))
        def missing(facts): (facts/'toolchain/node-excluded').unlink()
        fx=self.fixture({'facts':missing},{'facts':missing},name='npm-fact-missing')
        self.assertEqual((self.run_finalize(fx)[1],self.detail),('RUNTIME_MISMATCH','node:excluded'))

    def test_finalize_cross_checks_the_privilege_markers(self):
        """S2-R78 (Q4): the records' privilegeExceptions equal the population's two marker entries: the setuid sample
        mode 4755 owned 0:0, the capability sample with exactly cap_net_raw+ep, each the recorded SHA-256."""
        def marker(path, **fields):
            def change(entries):
                for e in entries:
                    if e['path']==path: e.update(fields)
            return change
        setuid='/opt/acceptance/tests/fixtures/setuid-attempt'; cap='/opt/acceptance/tests/fixtures/capability-attempt'
        for label,change in [('setuid hash',marker(setuid,sha256='0'*64)),('setuid mode',marker(setuid,mode=0o755)),
                             ('setuid owner',marker(setuid,uid=1000)),('capability missing',marker(cap,xattrs={})),
                             ('capability value',marker(cap,xattrs={'security.capability':'00'*20}))]:
            fx=self.fixture({'population':change},{'population':change},name=label.replace(' ','-'))
            with self.subTest(case=label):
                self.assertEqual(self.run_finalize(fx)[1],'MARKER_MISMATCH')

    def test_finalize_population_matches_rootfs_and_runtime_trees(self):
        """The population manifest (in compare-builds' scope) is bound to the components: every rootfs member is in it
        with its content (bar the fixed /etc/resolv.conf), nothing outside /opt/acceptance is unexplained, and each
        runtime tar is exactly its installed tree."""
        def changed(entries):
            for e in entries:
                if e['path']=='/etc/os-release': e['sha256']='0'*64
        def unexplained(entries):
            entries.append(entry('/srv','dir',0o755)); entries.sort(key=lambda e:e['path'])
        def missing(entries):
            entries[:]=[e for e in entries if e['path']!='/opt/acceptance/runtime/node/lib/npm.js']
        for label,change in [('rootfs member changed',changed),('unexplained root entry',unexplained),
                             ('runtime entry missing',missing)]:
            fx=self.fixture({'population':change},{'population':change},name=label.replace(' ','-'))
            with self.subTest(case=label):
                self.assertEqual(self.run_finalize(fx)[1],'POPULATION_MISMATCH')

    def test_finalize_cli(self):
        """`finalize --artifacts D --source T --approval-id ID --host-launcher F --host-broker F --out D` (ruling S2-R82
        N5): its summary on success, REFUSED <code> on a refusal, exit 78 on any other shape."""
        fx=self.fixture()
        args=fx.arguments()
        argv=['finalize','--artifacts',str(args['artifacts']),'--source',str(args['source']),'--approval-id',APPROVAL,
              '--host-launcher',str(args['host_launcher']),'--host-broker',str(args['host_broker']),'--out',str(args['out'])]
        out,err=io.StringIO(),io.StringIO()
        self.assertEqual(a.construction_cli(argv,out=out,err=err),0,err.getvalue())
        manifest=args['out']/'manifest.json'
        self.assertEqual(json.loads(out.getvalue() or '{}'),
                         {'version':1,'manifestSHA256':sha(manifest.read_bytes()) if manifest.is_file() else None})
        out,err=io.StringIO(),io.StringIO()
        self.assertEqual(a.construction_cli(argv,out=out,err=err),1)
        self.assertEqual(err.getvalue().strip(),'REFUSED OUTPUT_EXISTS '+json.dumps(str(args['out'])))   # I2: the item
        for bad in [argv[:-2],argv[:5]+['--approval','x']+argv[7:]]:
            self.assertEqual(a.construction_cli(bad,out=io.StringIO(),err=io.StringIO()),78)
        out,err=io.StringIO(),io.StringIO()
        link=argv[:6]+['https://example.invalid/approval']+argv[7:-1]+[str(fx.root/'out2')]
        self.assertEqual(a.construction_cli(link,out=out,err=err),1)
        self.assertEqual(err.getvalue().strip(),'REFUSED APPROVAL_INVALID "--approval-id"')


    # --- Task 18c fix round 1 (ruling S2-R83) ------------------------------------------------------------------
    def test_finalize_checks_the_booted_image_against_the_population(self):
        """I1 (and m5 for everything in the image): run-a's base listing, derived on the Mac from the raw debugfs
        outputs, must hold exactly the population manifest's entries (plus /lost+found), each with its kind, mode
        (special bits included), owner, size, extended attributes and content SHA-256. An mke2fs that dropped the setuid
        bit or the capability attribute in both runs is refused (BASE_MISMATCH, naming the path); and nothing in the
        image may carry an attribute but the capability marker."""
        self.assertIsNone(self.run_finalize(self.fixture())[1])
        setuid='/opt/acceptance/tests/fixtures/setuid-attempt'; cap='/opt/acceptance/tests/fixtures/capability-attempt'
        def row(path, **fields):
            def change(rows):
                for item in rows:
                    if item['path']==path: item.update(fields)
            return change
        def added(rows): rows.append(entry('/opt/acceptance/guest/stray.py','file',0o644,b'stray'))
        def missing(rows): rows[:]=[item for item in rows if item['path']!='/etc/os-release']
        os_release=next(data for name,_,_,data in ROOTFS_TREE if name=='etc/os-release')
        def attribute(entries):
            for item in entries:
                if item['path']=='/etc/os-release': item['xattrs']={'user.note':'6869'}
        cases=[('setuid bit dropped',{'image':row(setuid,mode=0o755)},setuid),
               ('capability attribute dropped',{'image':row(cap,xattrs={})},cap),
               ('capability attribute changed',{'image':row(cap,xattrs={'security.capability':'00'*20})},cap),
               ('file bytes differ',{'image':row('/etc/os-release',data=bytes(len(os_release)))},'/etc/os-release'),
               ('owner differs',{'image':row('/opt/acceptance/guest/proxy.py',uid=1000)},'/opt/acceptance/guest/proxy.py'),
               ('mode differs',{'image':row('/usr/lib/aarch64-linux-gnu/libc.so.6',mode=0o775)},'/usr/lib/aarch64-linux-gnu/libc.so.6'),
               ('a path the population lacks',{'image':added},'/opt/acceptance/guest/stray.py'),
               ('a path the image lacks',{'image':missing},'/etc/os-release'),
               ('an attribute outside the marker',{'population':attribute},'/etc/os-release')]
        for label,change,path in cases:
            fx=self.fixture(change,change,name='image-'+label.replace(' ','-'))
            with self.subTest(case=label):
                self.assertEqual((self.run_finalize(fx)[1],self.detail),('BASE_MISMATCH',path))

    def test_finalize_checks_every_view_source_in_the_population(self):
        """Task 22 (S2-R95): finalize repeats the build's check over the population manifest, with the list read from
        the reviewed commit's guest/confinement.py: an image whose /lib link dangles is refused (VIEW_SOURCE_MISSING,
        /lib) before anything is written."""
        def dangling(entries):
            entries[:] = [entry('/lib', 'symlink', 0o777, 'usr/lib64') if e['path'] == '/lib' else e for e in entries]
        fx = self.fixture({'population': dangling}, {'population': dangling}, name='view-sources')
        self.assertEqual((self.run_finalize(fx)[1], self.detail), ('VIEW_SOURCE_MISSING', '/lib'))
        self.assertFalse((fx.root / 'out').exists())

    def test_finalize_refusals_name_their_item(self):
        """I2: every refusal carries its item (ApplianceError.detail) and the CLI prints it after the code as a JSON
        string; compare-builds' differing items pass through finalize."""
        cases=[('COMPARE_BUILDS',{'b_change':{'files':{'kernel':b'another Image'}}},'kernel-image'),
               ('TOOL_MISMATCH',{'b_change':{'files':{'tools/mke2fs':b'another mke2fs'}}},'tools/mke2fs'),
               ('PAYLOAD_UNMAPPED',{'a_change':{'population':lambda e:(e.append(entry('/opt/acceptance/x','file',0o644,b'x')),e.sort(key=lambda i:i['path']))},
                                    'b_change':{'population':lambda e:(e.append(entry('/opt/acceptance/x','file',0o644,b'x')),e.sort(key=lambda i:i['path']))}},
                '/opt/acceptance/x'),
               ('POPULATION_MISMATCH',{'a_change':{'population':lambda e:(e.append(entry('/srv','dir',0o755)),e.sort(key=lambda i:i['path']))},
                                       'b_change':{'population':lambda e:(e.append(entry('/srv','dir',0o755)),e.sort(key=lambda i:i['path']))}},
                '/srv')]
        for code,kwargs,detail in cases:
            fx=self.fixture(name='detail-'+code.lower(),**kwargs)
            with self.subTest(code=code):
                self.assertEqual((self.run_finalize(fx)[1],self.detail),(code,detail))
        pinned=self.fixture(name='detail-input')
        plan=json.loads(pinned.source['appliance/construct/inputs.json'])
        next(item for item in plan['inputs'] if item['id']=='node')['sha256']='0'*64
        pinned.source['appliance/construct/inputs.json']=json.dumps(plan).encode()
        (pinned.root/'source.tar').write_bytes(pinned.source_tar())
        self.assertEqual((self.run_finalize(pinned)[1],self.detail),('INPUT_MISMATCH','node'))
        self.assertEqual((self.run_finalize(pinned,approval_id='a/b')[1],self.detail),('APPROVAL_INVALID','--approval-id'))
        lacking=[row for row in CHROMIUM_TREE if row[0]!='locales/en-US.pak']
        def chromium(entries):
            entries[:]=[e for e in entries if e['path']!='/opt/acceptance/runtime/chromium/locales/en-US.pak']
        tree=self.fixture({'files':{'runtime/chromium.tar':tree_tar(lacking)},'population':chromium},
                          {'files':{'runtime/chromium.tar':tree_tar(lacking)},'population':chromium},name='detail-runtime')
        self.assertEqual((self.run_finalize(tree)[1],self.detail),('RUNTIME_MISMATCH','chromium:locales/en-US.pak'))
        # The CLI prints the item after the code.
        fx=self.fixture(b_change={'files':{'kernel':b'another Image'}},name='detail-cli')
        args=fx.arguments()
        out,err=io.StringIO(),io.StringIO()
        self.assertEqual(a.construction_cli(['finalize','--artifacts',str(args['artifacts']),'--source',str(args['source']),
                                             '--approval-id',APPROVAL,'--host-launcher',str(args['host_launcher']),
                                             '--host-broker',str(args['host_broker']),'--out',str(args['out'])],out=out,err=err),1)
        self.assertEqual(err.getvalue(),'REFUSED COMPARE_BUILDS "kernel-image"\n')

    def test_finalize_versions_follow_the_pins(self):
        """I3: every upstream version in the manifest is derived from the reviewed commit's pins (inputs.json's file
        names, package.json's acceptanceRuntime), so a pin that changes moves the identity with it; a package.json
        version that disagrees with inputs.json's file is refused."""
        def bump(fx):
            item=next(item for item in fx.plan['inputs'] if item['id']=='ubuntu-base')
            item['file']='ubuntu-base-24.04.9-base-arm64.tar.gz'; item['url']=item['url'].replace('24.04.3','24.04.9')
            for item in fx.plan['inputs']:
                if item['id']=='e2fsprogs': item['file']='e2fsprogs-1.47.9.tar.xz'
            package=json.loads(fx.source['package.json']); package['acceptanceRuntime']['chromium']['browserVersion']='146.0.7680.1'
            fx.source['package.json']=json.dumps(package,indent=2).encode()+b'\n'
        fx=self.fixture(name='bumped',adjust=bump); manifest,code=self.run_finalize(fx)
        self.assertIsNone(code,self.detail)
        identity={item['id']:item['version'] for item in (manifest or {}).get('components',[])}
        self.assertEqual((identity.get('rootfs'),identity.get('chromium'),identity.get('node'),identity.get('kernel'),
                          identity.get('python'),identity.get('playwright')),
                         ('24.04.9','146.0.7680.1','24.21.0','6.8','3.12.2','1.58.2'))
        self.assertEqual([tool['version'] for tool in (manifest or {}).get('provenance',{}).get('tools',[])],['1.47.9'])
        def disagree(fx):
            package=json.loads(fx.source['package.json']); package['acceptanceRuntime']['playwright']['version']='1.59.0'
            fx.source['package.json']=json.dumps(package,indent=2).encode()+b'\n'
        self.assertEqual((self.run_finalize(self.fixture(name='disagree',adjust=disagree))[1],self.detail),('SOURCE_INVALID','playwright'))

    def test_finalize_publishes_the_manifest_last(self):
        """m1: _publish links manifest.json last (its own rule), so an interrupted publish never leaves a manifest
        without the files it names."""
        fx=self.fixture()
        with patch.object(a,'_publish',wraps=a._publish) as publish:
            self.assertIsNone(self.run_finalize(fx)[1])
        names=list(publish.call_args[0][2]) if publish.call_args else []
        self.assertEqual((sorted(names),names[-1:]),(LAYOUT,['manifest.json']))

    def test_finalize_raises_nothing_but_named_refusals(self):
        """m2: malformed record fields and an archive tarfile or zipfile cannot read are named refusals, never a
        traceback (the CLI prints REFUSED <code> and the item)."""
        def record_field(field, value):
            def change(run):
                record=json.loads((run/'build-record.json').read_bytes()); record[field]=value
                (run/'build-record.json').write_bytes(json.dumps(record,sort_keys=True,separators=(',',':')).encode())
            return change
        for field,value in [('construct',[]),('privilegeExceptions',[]),('inputs',{})]:
            fx=self.fixture(name='record-'+field)
            for replica in 'ab': record_field(field,value)(fx.root/'artifacts'/('run-'+replica))
            with self.subTest(field=field):
                self.assertEqual((self.run_finalize(fx)[1],self.detail,self.raised),('BUILD_RECORD_INVALID',field,None))
        def unsupported(fx):
            data=bytearray(chromium_zip(CHROMIUM_TREE))
            for signature,offset in ((b'PK\x03\x04',8),(b'PK\x01\x02',10)):
                start=0
                while (start:=data.find(signature,start))!=-1:
                    data[start+offset:start+offset+2]=(99).to_bytes(2,'little'); start+=4
            fx.set_input('chromium',bytes(data))
        fx=self.fixture(name='zip-method',adjust=unsupported)
        self.assertEqual((self.run_finalize(fx)[1],self.raised),('RUNTIME_MISMATCH',None))

    def test_finalize_components_equal_run_a_records(self):
        """m3: each component taken from run-a is the file run-a's build record names (sha256 and size), checked when it
        is hashed for the manifest, so a file replaced after compare-builds read it is refused."""
        fx=self.fixture()
        config=fx.root/'artifacts/run-a/kernel.config'
        config.write_bytes(config.read_bytes()+b'# replaced after compare-builds\n')
        with patch.object(a,'compare_builds',return_value=0):
            self.assertEqual((self.run_finalize(fx)[1],self.detail),('COMPONENT_MISMATCH','kernelConfig'))

    def test_finalize_regenerates_the_initramfs(self):
        """m4: the initramfs is make_initramfs.initramfs(), regenerated on the Mac and required byte-equal."""
        other=recipe().initramfs_module.initramfs()+bytes(512)
        fx=self.fixture({'files':{'initramfs':other}},{'files':{'initramfs':other}})
        self.assertEqual((self.run_finalize(fx)[1],self.detail),('INITRAMFS_MISMATCH','initramfs'))

    # --- Task 18c fix round 2 (ruling S2-R84) ------------------------------------------------------------------
    def test_finalize_refuses_any_special_bit_but_the_setuid_marker(self):
        """m5's special-bit half: a setuid, setgid or sticky bit on any population entry, present in both runs (so
        compare-builds and the image check pass), is refused (SPECIAL_BIT, naming the path). The one exception is the
        setuid marker, matched by its path and the recorded hash."""
        self.assertIsNone(self.run_finalize(self.fixture())[1])
        def mode(path, value):
            def change(entries):
                for item in entries:
                    if item['path']==path: item['mode']=value
            return change
        for label,path,value in [('setuid file','/usr/lib/aarch64-linux-gnu/libc.so.6',0o4755),
                                 ('setgid payload file','/opt/acceptance/guest/proxy.py',0o2644),
                                 ('sticky directory','/opt',0o1755),
                                 ('setgid directory','/run',0o2755)]:
            change=mode(path,value)
            fx=self.fixture({'population':change},{'population':change},name='bit-'+label.replace(' ','-'))
            with self.subTest(case=label):
                self.assertEqual((self.run_finalize(fx)[1],self.detail),('SPECIAL_BIT',path))

    def test_finalize_runs_only_the_reviewed_commits_code(self):
        """Fix round 2: finalize compares the bytes of the code it runs (finalize_code_files: this module and every tree
        module or file its loaded modules reach, derived from the modules themselves) with the same paths in --source,
        and refuses FINALIZE_CODE_MISMATCH naming the path. A stale or edited Mac checkout writes no manifest."""
        files=getattr(a,'finalize_code_files',lambda:[])()
        self.assertTrue({'appliance/assemble.py','appliance/construct_checks.py','appliance/make_aarch32_sample.py',
                         'appliance/make_initramfs.py','appliance/normalize_rootfs.py','guest/protocol.py',
                         'tests/guest/confinement_probe.py','appliance/manifest.schema.json',
                         'appliance/helper-samples.json'}<=set(files),files)
        # Every file assemble.py loads by spec_from_file_location is in the derived list.
        text=(ROOT/'appliance/assemble.py').read_text()
        loaded={'guest/protocol.py'}|{name for name in re.findall(r"with_name\('([a-z_]+\.py)'\)",text)}
        self.assertTrue({path if '/' in path else 'appliance/'+path for path in loaded}|{'tests/guest/confinement_probe.py'}<=set(files))
        for path in ['appliance/normalize_rootfs.py','guest/protocol.py','appliance/make_aarch32_sample.py']:
            fx=self.fixture(name='code-'+path.replace('/','-'))
            fx.source[path]+=b'# edited in the reviewed commit, not in this checkout\n'
            (fx.root/'source.tar').write_bytes(fx.source_tar())
            with self.subTest(path=path):
                self.assertEqual((self.run_finalize(fx)[1],self.detail),('FINALIZE_CODE_MISMATCH',path))
        missing=self.fixture(name='code-missing'); del missing.source['appliance/assemble.py']
        (missing.root/'source.tar').write_bytes(missing.source_tar())
        self.assertEqual((self.run_finalize(missing)[1],self.detail),('FINALIZE_CODE_MISMATCH','appliance/assemble.py'))

    def test_finalize_keeps_a_construct_errors_own_code(self):
        """Fix round 2: a ConstructError surfacing inside finalize outside the listing path keeps its own code and item;
        it never becomes FINALIZE_INTERNAL."""
        checks=a._construct_checks()
        fx=self.fixture()
        with patch.object(a,'_marker_cross_check',side_effect=checks.ConstructError('SAMPLES_INVALID','helper-samples.json')):
            self.assertEqual((self.run_finalize(fx)[1],self.detail),('SAMPLES_INVALID','helper-samples.json'))


class FinalizePolicyTests(unittest.TestCase):
    """S2-R77 Q2/Q3: the three committed policy files under appliance/construct/, each canonical JSON, each bound to the
    code's own values so drift fails."""
    def document(self, name):
        path=ROOT/'appliance/construct'/name
        self.assertTrue(path.is_file(),name)
        data=path.read_bytes() if path.is_file() else b'{}'
        value=json.loads(data)
        self.assertEqual(data,wire(value),name)   # canonical, no trailing newline
        return value

    def test_role_policy_is_the_manifest_roles_and_the_guest_role_table(self):
        value=self.document('role-policy.json')
        spec=importlib.util.spec_from_file_location('_appliance_test_confinement',ROOT/'guest/confinement.py')
        confinement=sys.modules.get(spec.name)
        if confinement is None:
            confinement=importlib.util.module_from_spec(spec); sys.modules[spec.name]=confinement; spec.loader.exec_module(confinement)
        roles=a._SCHEMA['definitions']['policy']['fields']['roles']['fields']
        self.assertEqual(value.get('policyRoles'),{name:rule['values'][0] for name,rule in roles.items()})
        self.assertEqual(value.get('roles'),[{'role':role,'uid':uid,'argv':list(confinement.ARGV[role])}
                                             for role,uid in confinement.UIDS.items()])
        self.assertEqual((set(value),value.get('version')),({'version','policyRoles','roles'},1))

    def test_seccomp_policy_is_the_role_filter_digests_of_both_sides(self):
        value=self.document('seccomp-policy.json')
        spec=importlib.util.spec_from_file_location('_appliance_test_abi_coverage',ROOT/'tests/unit/abi_coverage_test.py')
        coverage=sys.modules.get(spec.name)
        if coverage is None:
            coverage=importlib.util.module_from_spec(spec); sys.modules[spec.name]=coverage; spec.loader.exec_module(coverage)
        self.assertEqual(value.get('roleFilterDigests'),coverage.ROLE_FILTER_DIGESTS)
        swift=(ROOT/'host/Sources/AcceptanceCore/BootstrapHandoff.swift').read_text()
        rows=dict(re.findall(r'\("([A-Z]+)",1000[1-4],"([0-9a-f]{64})"\)',swift))
        self.assertEqual(len(rows),4)
        self.assertEqual(value.get('roleFilterDigests'),rows)
        self.assertEqual((set(value),value.get('version')),({'version','roleFilterDigests'},1))

    def test_manifest_policy_values_and_their_schema_bounds(self):
        """S2-R77 Q3: resources, sdkVersion 27.2 and inputClass APPROVED_CANDIDATE; every resource within the schema's
        bounds, the fixed ones exactly the schema's; each derived in task-18c-report.md from the contract's budgets."""
        value=self.document('manifest-policy.json')
        self.assertEqual(set(value),{'version','resources','compatibility','inputClass'})
        self.assertEqual((value.get('version'),value.get('compatibility'),value.get('inputClass')),
                         (1,{'sdkVersion':'27.2'},'APPROVED_CANDIDATE'))
        self.assertEqual(value.get('resources'),{'cpuCount':2,'memoryBytes':2147483648,'runTmpfsBytes':268435456,
                                                 'crashTmpfsBytes':1048576,'shmBytes':67108864,'tmpfsInodes':4096,
                                                 'aggregateTunnelBytes':1048576,'idleTimeoutMs':10000,'runTimeoutMs':300000,
                                                 'maxTunnels':16})
        rules=a._SCHEMA['definitions']['policy']['fields']['resources']['fields']
        self.assertEqual(set(rules),set(value.get('resources') or {}))
        for name,rule in rules.items():
            self.assertTrue(rule['min']<=(value.get('resources') or {}).get(name,-1)<=rule['max'],name)
        # Fix round 1 m8: the binding expires runTimeoutMs after prepare's clock sample (NativeRun.configuration), before
        # the VM exists. From there: S7's 60000 ms READY bound, C2's 120000 ms initial deadline, S13's 30000 ms window and
        # its last 2000 ms check, S13's 10000 ms guest-stop wait and S7's 60000 ms stop cleanup (282000 ms), with the S7
        # worst hash gap at the assumed floor (about 8400 ms) for the composition before INIT.
        self.assertGreaterEqual((value.get('resources') or {}).get('runTimeoutMs',0),60000+120000+30000+2000+10000+60000+8400)


if __name__=='__main__': unittest.main()
