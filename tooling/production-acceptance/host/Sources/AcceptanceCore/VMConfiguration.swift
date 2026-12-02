import Foundation
import CoreFoundation
import CryptoKit
import Darwin
import Virtualization

public enum ApplianceFailure: String, Error, Sendable {
    case invalidManifest = "INVALID_MANIFEST", identityMismatch = "IDENTITY_MISMATCH", artifactMismatch = "ARTIFACT_MISMATCH", inputChanged = "INPUT_CHANGED", architecture = "ARCHITECTURE", kernelFeature = "KERNEL_FEATURE", policy = "POLICY", missingRuntime = "MISSING_RUNTIME", payloadIncomplete = "PAYLOAD_INCOMPLETE", unauthorizedInput = "UNAUTHORIZED_INPUT", syntheticOnly = "SYNTHETIC_ONLY", signingUnavailable = "SIGNING_UNAVAILABLE", qualificationUnavailable = "QUALIFICATION_UNAVAILABLE"
}
func applianceHash(_ data: Data) -> String { SHA256.hash(data:data).map { String(format:"%02x",$0) }.joined() }

private struct ApplianceSchema {
    let rule:[String:Any], definitions:[String:[String:Any]], policyName:String
    init(version:Int) throws {
        let url = URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("appliance/manifest.schema.json")
        let data = try Data(contentsOf:url)
        guard data.count <= 65536, let s = try JSONSerialization.jsonObject(with:data) as? [String:Any],
              Set(s.keys) == Set(["schemaVersion","maxBytes","maxDepth","definitions","inputManifest","applianceManifest","legacyInputManifest","legacyApplianceManifest"]),
              s["schemaVersion"] as? Int == 2, s["maxBytes"] as? Int == 65536, s["maxDepth"] as? Int == 8,
              [1,2].contains(version),
              let definitions = s["definitions"] as? [String:[String:Any]], Set(definitions.keys) == Set(["identity","policy","legacyIdentity","legacyPolicy"]),
              let rule = s[version == 1 ? "legacyApplianceManifest":"applianceManifest"] as? [String:Any] else { throw ApplianceFailure.invalidManifest }
        self.rule = rule; self.definitions = definitions; policyName = version == 1 ? "legacyPolicy":"policy"
    }
    // Type-only policy stage preserves finite semantic error codes. The complete trusted
    // descriptor is always applied before returning the immutable decoded value.
    func shape(_ rule:[String:Any]) -> [String:Any] {
        switch rule["type"] as? String {
        case "object": return ["type":"object","fields":(rule["fields"] as! [String:[String:Any]]).mapValues(shape)]
        case "array": var r = rule; r["item"] = shape(rule["item"] as! [String:Any]); return r
        case "integer": return ["type":"integer","min":Int64(0),"max":9007199254740991 as Int64]
        case "enum":
            let value = (rule["values"] as! [Any])[0]
            if let number = value as? NSNumber { return CFGetTypeID(number) == CFBooleanGetTypeID() ? ["type":"boolean"] : ["type":"integer","min":Int64(0),"max":9007199254740991 as Int64] }
            return ["type":"string","pattern":"[ -~]*","max":256]
        default: return rule
        }
    }
    // Stage 2 Task 2 (contract S3; scan X9): each composition version's eventSource and reference digest sit at the
    // same position in the trusted schema's enums, and a record must take all three from one position. The digests
    // come from the schema; there is no digest literal here.
    func requireCorrelatedComposition(_ policy:[String:Any]) throws {
        guard let fields = (definitions[policyName]?["fields"] as? [String:[String:Any]])?["bootstrapComposition"]?["fields"] as? [String:[String:Any]],
              let versions = fields["version"]?["values"] as? [NSNumber],
              let sources = fields["eventSource"]?["values"] as? [String],
              let digests = fields["referenceDigest"]?["values"] as? [String],
              let record = policy["bootstrapComposition"] as? [String:Any],
              let version = (record["version"] as? NSNumber)?.intValue,
              let source = record["eventSource"] as? String, let digest = record["referenceDigest"] as? String,
              let index = versions.firstIndex(where: { $0.intValue == version }),
              sources.firstIndex(of:source) == index, digests.firstIndex(of:digest) == index else { throw ApplianceFailure.policy }
    }
}
// The only initializer is the successful strict decoder. JSON containers are private
// immutable value copies; callers cannot mutate an admitted manifest through aliases.
public struct ApplianceManifest: @unchecked Sendable {
    private let value:[String:Any], canonical:Data
    private init(value:[String:Any],canonical:Data) { self.value = value; self.canonical = canonical }
    public static func decode(_ data: Data) throws -> Self {
        do {
            guard data.count <= 65536,
                  let header = try JSONSerialization.jsonObject(with:data) as? [String:Any],
                  let version = header["manifestVersion"] as? NSNumber,
                  CFGetTypeID(version) != CFBooleanGetTypeID(), [1.0,2.0].contains(version.doubleValue) else { throw ApplianceFailure.invalidManifest }
            // This lookahead selects a frozen descriptor only; the strict M1 scanner
            // below still rejects duplicates, exponents and noncanonical integers.
            let schema = try ApplianceSchema(version:version.intValue); var wire = schema.rule, fields = wire["fields"] as! [String:[String:Any]]
            fields["architecture"] = ["type":"string","pattern":"[A-Za-z0-9_]+","max":32]
            fields["policy"] = schema.shape(schema.definitions[schema.policyName]!); wire["fields"] = fields
            let value = try Contracts.decodeDocument(data,rule:wire,definitions:schema.definitions,maxBytes:65536)
            guard value["architecture"] as? String == "aarch64" else { throw ApplianceFailure.architecture }
            let policy = value["policy"] as! [String:Any]
            do { _ = try Contracts.canonicalDocument(policy,rule:schema.definitions[schema.policyName]!,definitions:schema.definitions,maxBytes:65536) }
            catch { throw ApplianceFailure.policy }
            if version.intValue == 2 { try schema.requireCorrelatedComposition(policy) }
            let features = (version.intValue == 2 ? ["CONFIG_AUDIT","CONFIG_AUDITSYSCALL","CONFIG_INOTIFY_USER","CONFIG_IPC_NS"]:[]) + ["CONFIG_NAMESPACES","CONFIG_PID_NS"] + (version.intValue == 2 ? ["CONFIG_PROC_CHILDREN"]:[]) + ["CONFIG_SECCOMP","CONFIG_SECCOMP_FILTER","CONFIG_TMPFS","CONFIG_USER_NS","CONFIG_VIRTIO","CONFIG_VIRTIO_BLK","CONFIG_VIRTIO_CONSOLE","CONFIG_VIRTIO_VSOCKETS","CONFIG_VSOCKETS"]
            guard policy["kernelFeatures"] as? [String] == features else { throw ApplianceFailure.kernelFeature }
            let components = value["components"] as! [[String:Any]], ids = components.map { $0["id"] as! String }
            let base:Set<String> = ["rootfs","kernel","initramfs","kernelConfig","node","python","playwright","chromium","hostLauncher","hostBroker","contracts"]
            var payload:Set<String> = ["guestBootstrap","controller","proxy","verifier","rolePolicy","seccompPolicy","routePolicy","guestProbes"]
            if version.intValue == 2 { payload.insert("browserWorker") }
            guard ids == Set(ids).sorted(), Set(ids).isSubset(of:base.union(payload)) else { throw ApplianceFailure.unauthorizedInput }
            guard Set(["node","python","playwright","chromium"]).isSubset(of:Set(ids)) else { throw ApplianceFailure.missingRuntime }
            guard base.isSubset(of:Set(ids)) else { throw ApplianceFailure.unauthorizedInput }
            let missing = payload.subtracting(ids).sorted()
            guard value["missingPayload"] as? [String] == missing, value["payloadState"] as? String == (missing.isEmpty ? "COMPLETE":"INCOMPLETE") else { throw ApplianceFailure.payloadIncomplete }
            let provenance = value["provenance"] as! [String:Any], tools = provenance["tools"] as! [[String:Any]], outputs = value["outputs"] as! [[String:Any]]
            guard tools.map({ $0["id"] as! String }) == ["mke2fs"], outputs.map({ $0["id"] as! String }) == ["base","initramfs","kernel"] else { throw ApplianceFailure.unauthorizedInput }
            for output in outputs.dropFirst() {
                guard let input = components.first(where: { $0["id"] as? String == output["id"] as? String }), NSDictionary(dictionary:input).isEqual(to:output) else { throw ApplianceFailure.artifactMismatch }
            }
            let canonical = try Contracts.canonicalDocument(value,rule:schema.rule,definitions:schema.definitions,maxBytes:65536)
            return Self(value:value,canonical:canonical)
        } catch let error as ApplianceFailure { throw error } catch { throw ApplianceFailure.invalidManifest }
    }
    public func canonicalBytes() throws -> Data { canonical }
    public var digest: String { applianceHash(canonical) }
    var version:Int { value["manifestVersion"] as! Int }
    fileprivate var document:[String:Any] { value }
    func requireComposition() throws {
        guard version == 2 else { throw ApplianceFailure.qualificationUnavailable }
        guard value["payloadState"] as? String == "COMPLETE" else { throw ApplianceFailure.payloadIncomplete }
    }
    // Stage 2 Task 2 (contract S3; scan X26): a v1 composition never reaches native admission. This stays apart from
    // the shared requireComposition(), which the offline inventory and population paths call. Decode already ties a
    // version-2 record to the v2 event source and the v2 reference digest.
    func requireNativeComposition() throws {
        try requireComposition()
        guard let record = (value["policy"] as? [String:Any])?["bootstrapComposition"] as? [String:Any],
              (record["version"] as? NSNumber)?.intValue == 2 else { throw ApplianceFailure.qualificationUnavailable }
    }
    // Stage 2 Task 14a (contract S14): read-only facts of the decoded manifest the native constructors and sidecars bind.
    var assemblyMode:String? { (value["provenance"] as? [String:Any])?["assemblyMode"] as? String }
    var inputsDigest:String? { value["inputsDigest"] as? String }
    // outputs[0], the base image's identity record (decode fixes the outputs order: base, initramfs, kernel).
    var baseIdentity:[String:Any]? { (value["outputs"] as? [[String:Any]])?.first }
    func componentSHA256(_ id:String) -> String? { component(id)?["sha256"] as? String }
    func componentSize(_ id:String) -> Int? { component(id)?["sizeBytes"] as? Int }
    private func component(_ id:String) -> [String:Any]? {
        (value["components"] as? [[String:Any]])?.first(where:{ $0["id"] as? String == id })
    }
    public var runtimeBlockers: [ApplianceFailure] {
        var reasons:[ApplianceFailure] = []
        if value["payloadState"] as? String != "COMPLETE" { reasons.append(.payloadIncomplete) }
        if (value["provenance"] as! [String:Any])["assemblyMode"] as? String == "SYNTHETIC" { reasons.append(.syntheticOnly) }
        return reasons + [.signingUnavailable,.qualificationUnavailable]
    }
    var resources:[String:Int] { (value["policy"] as! [String:Any])["resources"] as! [String:Int] }
    public func verifyArtifacts(locations:[String:URL],expectedManifestDigest:String) throws -> ArtifactVerifiedAppliance {
        guard expectedManifestDigest == digest else { throw ApplianceFailure.identityMismatch }
        guard Set(locations.keys) == Set(["base","initramfs","kernel"]) else { throw ApplianceFailure.artifactMismatch }
        var artifacts:[String:RetainedArtifact] = [:]
        for row in value["outputs"] as! [[String:Any]] {
            let id = row["id"] as! String
            artifacts[id] = try RetainedArtifact(url:locations[id]!,hash:row["sha256"] as! String,size:row["sizeBytes"] as! Int)
        }
        return ArtifactVerifiedAppliance(manifest:self,artifacts:artifacts)
    }
}

// Retain regular artifact handles and stream their hashes. Neither native VZ attachments
// nor whole-file allocations up to the 64 GiB document ceiling occur here.
private final class RetainedArtifact: @unchecked Sendable {
    let url:URL, hash:String, size:Int
    private var fd:Int32 = -1
    private let lock = NSLock()
    private var original = stat()
    // Stage 2 Task 14a fix round 1 (ruling S2-R52): the full-file hashes made of this artifact so far, an observation only.
    private var _hashes = 0
    var hashes:Int { lock.withLock { _hashes } }
    init(url:URL,hash:String,size:Int) throws {
        self.url = url; self.hash = hash; self.size = size
        guard url.isFileURL else { throw ApplianceFailure.artifactMismatch }
        fd = Darwin.open(url.path,O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        do {
            guard fd >= 0, fstat(fd,&original) == 0, original.st_mode & S_IFMT == S_IFREG, original.st_nlink == 1, original.st_size == size else { throw ApplianceFailure.artifactMismatch }
            try check()
        } catch { if fd >= 0 { _ = Darwin.close(fd); fd = -1 }; throw ApplianceFailure.artifactMismatch }
    }
    deinit { if fd >= 0 { _ = Darwin.close(fd) } }
    private func same(_ s:stat) -> Bool {
        s.st_dev == original.st_dev && s.st_ino == original.st_ino && s.st_size == original.st_size && s.st_mode == original.st_mode && s.st_uid == original.st_uid && s.st_gid == original.st_gid && s.st_nlink == 1 && s.st_mtimespec.tv_sec == original.st_mtimespec.tv_sec && s.st_mtimespec.tv_nsec == original.st_mtimespec.tv_nsec && s.st_ctimespec.tv_sec == original.st_ctimespec.tv_sec && s.st_ctimespec.tv_nsec == original.st_ctimespec.tv_nsec
    }
    private func consume(capture:Bool) throws -> Data {
        _hashes += 1   // under the lock, as every caller holds it
        var observed = stat(), path = stat()
        guard fstat(fd,&observed) == 0, same(observed), lstat(url.path,&path) == 0, same(path) else { throw ApplianceFailure.inputChanged }
        var hasher = SHA256(), result = Data(), offset = 0, buffer = [UInt8](repeating:0,count:max(1,min(size,1048576)))   // up to 1 MiB reads (S2-R52)
        while offset < size {
            let count = buffer.withUnsafeMutableBytes { pread(fd,$0.baseAddress!,min($0.count,size-offset),off_t(offset)) }
            guard count > 0 else { throw ApplianceFailure.inputChanged }
            let chunk = Data(buffer.prefix(count)); hasher.update(data:chunk); if capture { result.append(chunk) }; offset += count
        }
        guard hasher.finalize().map({ String(format:"%02x",$0) }).joined() == hash,
              fstat(fd,&observed) == 0, same(observed), lstat(url.path,&path) == 0, same(path) else { throw ApplianceFailure.inputChanged }
        return result
    }
    func check() throws { try lock.withLock { _ = try consume(capture:false) } }
    // The mode the artifact was retained with has no other-write, group-write, set-id or sticky bit; check() then requires
    // the current mode to be that same mode. No hash here (Stage 2 Task 14a fix round 1, S2-R52).
    func requireSafeMode() throws {
        guard original.st_mode & 0o7022 == 0 else { throw ApplianceFailure.artifactMismatch }
    }
    func checkSafe() throws {
        try requireSafeMode()
        try check()
    }
    func bytes() throws -> Data {
        // Explicit small inspection/relay input capture, never used for native attachment.
        guard size <= 16 * 1024 * 1024 else { throw ApplianceFailure.unauthorizedInput }
        return try lock.withLock { try consume(capture:true) }
    }
}

public final class ArtifactVerifiedAppliance: @unchecked Sendable {
    public let manifest:ApplianceManifest
    private let artifacts:[String:RetainedArtifact]
    fileprivate init(manifest:ApplianceManifest,artifacts:[String:RetainedArtifact]) { self.manifest = manifest; self.artifacts = artifacts }
    public func recheck() throws { for id in artifacts.keys.sorted() { try artifacts[id]!.check() } }
    // The appliance recheck plus the base's safe mode, hashing the base once (S2-R52; it was hashed twice).
    fileprivate func recheckPopulationBase() throws { try artifacts["base"]!.requireSafeMode(); try recheck() }
    public func artifactBytes(_ id:String) throws -> Data { guard let artifact = artifacts[id] else { throw ApplianceFailure.artifactMismatch }; return try artifact.bytes() }
    // Stage 2 Task 14a fix round 1 (S2-R52): full-file hashes made of each artifact so far (base, kernel, initramfs).
    var hashCounts:[String:Int] { artifacts.mapValues(\.hashes) }
    // Fixed policy projection: a complete plan, but deliberately incomplete VZ object
    // until a future admitted adapter supplies read-only base and private serial handles.
    public var plan: VMConfigurationPlan { VMConfigurationPlan(manifest:manifest) }
    public func inspectionConfiguration() throws -> VZVirtualMachineConfiguration {
        try recheck(); let p = plan
        try p.validateResources()
        let c = VZVirtualMachineConfiguration(), boot = VZLinuxBootLoader(kernelURL:artifacts["kernel"]!.url)
        boot.initialRamdiskURL = artifacts["initramfs"]!.url; boot.commandLine = VMConfigurationPlan.bootCommandLine
        c.bootLoader = boot; c.platform = VZGenericPlatformConfiguration(); c.cpuCount = p.cpuCount; c.memorySize = p.memoryBytes
        c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]; c.serialPorts = [VZVirtioConsoleDeviceSerialPortConfiguration()]; c.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        c.storageDevices = []; c.networkDevices = []; c.directorySharingDevices = []; c.consoleDevices = []; c.audioDevices = []; c.graphicsDevices = []; c.keyboards = []; c.pointingDevices = []; c.memoryBalloonDevices = []
        if #available(macOS 15,*) { c.usbControllers = [] }
        if #available(macOS 27,*) { c.customVirtioDevices = []; c.label = nil }
        try inspect(c); return c
    }
    public func inspect(_ c:VZVirtualMachineConfiguration) throws {
        try recheck(); try plan.validateResources()
        guard type(of:c) == VZVirtualMachineConfiguration.self, type(of:c.platform) == VZGenericPlatformConfiguration.self,
              let boot = c.bootLoader as? VZLinuxBootLoader, type(of:boot) == VZLinuxBootLoader.self,
              boot.kernelURL == artifacts["kernel"]!.url, boot.initialRamdiskURL == artifacts["initramfs"]!.url, boot.commandLine == VMConfigurationPlan.bootCommandLine,
              c.cpuCount == plan.cpuCount, c.memorySize == plan.memoryBytes,
              c.networkDevices.isEmpty, c.directorySharingDevices.isEmpty, c.consoleDevices.isEmpty, c.audioDevices.isEmpty, c.graphicsDevices.isEmpty, c.keyboards.isEmpty, c.pointingDevices.isEmpty, c.memoryBalloonDevices.isEmpty, c.storageDevices.isEmpty,
              c.entropyDevices.count == 1, type(of:c.entropyDevices[0]) == VZVirtioEntropyDeviceConfiguration.self,
              c.serialPorts.count == 1, type(of:c.serialPorts[0]) == VZVirtioConsoleDeviceSerialPortConfiguration.self, c.serialPorts[0].attachment == nil,
              c.socketDevices.count == 1, type(of:c.socketDevices[0]) == VZVirtioSocketDeviceConfiguration.self else { throw ApplianceFailure.policy }
        if #available(macOS 15,*) { guard c.usbControllers.isEmpty else { throw ApplianceFailure.policy } }
        if #available(macOS 27,*) { guard c.customVirtioDevices.isEmpty, c.label == nil else { throw ApplianceFailure.policy } }
    }
    // The retained base artifact's verified digest (read-only).
    var baseSHA256:String { artifacts["base"]!.hash }
    // Stage 2 Task 14a (contract S6, S7; scan X17): the configuration a run starts from. The inspection shell's fixed
    // objects and policy, plus exactly one virtio block device over the retained base, read-only, and the one serial port
    // attached to two private pipes this call creates. inspect(_:) and the shell are unchanged; inspectRun(_:) is the
    // run variant's check. No VM object is made: VZ needs the entitlement for that (VZVirtualMachine.h:71), and
    // validate() is never called (a configuration is invalid without it, VZVirtualMachineConfiguration.h:46-47).
    public func runConfiguration() throws -> VMRunConfiguration {
        let c = try inspectionConfiguration(), serial = try PrivateSerialPipes()
        do {
            let disk = try VZDiskImageStorageDeviceAttachment(url:artifacts["base"]!.url,readOnly:true)
            c.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment:disk)]
            c.serialPorts[0].attachment = VZFileHandleSerialPortAttachment(fileHandleForReading:serial.vmRead,fileHandleForWriting:serial.vmWrite)
            let run = VMRunConfiguration(configuration:c,serial:serial,appliance:self)
            try inspectRun(run); return run
        } catch { serial.close(); throw (error as? ApplianceFailure) ?? ApplianceFailure.policy }
    }
    // The run variant of inspect(_:): every inspection-shell rule except the two the run supplies, which are exact here.
    // Exactly one virtio block device whose attachment is a read-only disk image of the retained base, and exactly one
    // virtio console serial port attached to this run's own private pipes, still open and unchanged.
    public func inspectRun(_ run:VMRunConfiguration) throws {
        try recheck(); try plan.validateResources()
        let c = run.configuration
        guard type(of:c) == VZVirtualMachineConfiguration.self, type(of:c.platform) == VZGenericPlatformConfiguration.self,
              let boot = c.bootLoader as? VZLinuxBootLoader, type(of:boot) == VZLinuxBootLoader.self,
              boot.kernelURL == artifacts["kernel"]!.url, boot.initialRamdiskURL == artifacts["initramfs"]!.url, boot.commandLine == VMConfigurationPlan.bootCommandLine,
              c.cpuCount == plan.cpuCount, c.memorySize == plan.memoryBytes,
              c.networkDevices.isEmpty, c.directorySharingDevices.isEmpty, c.consoleDevices.isEmpty, c.audioDevices.isEmpty, c.graphicsDevices.isEmpty, c.keyboards.isEmpty, c.pointingDevices.isEmpty, c.memoryBalloonDevices.isEmpty,
              c.storageDevices.count == 1, type(of:c.storageDevices[0]) == VZVirtioBlockDeviceConfiguration.self,
              let disk = c.storageDevices[0].attachment as? VZDiskImageStorageDeviceAttachment, type(of:disk) == VZDiskImageStorageDeviceAttachment.self,
              disk.isReadOnly, disk.url == artifacts["base"]!.url,
              c.entropyDevices.count == 1, type(of:c.entropyDevices[0]) == VZVirtioEntropyDeviceConfiguration.self,
              c.serialPorts.count == 1, type(of:c.serialPorts[0]) == VZVirtioConsoleDeviceSerialPortConfiguration.self,
              let serial = c.serialPorts[0].attachment as? VZFileHandleSerialPortAttachment, type(of:serial) == VZFileHandleSerialPortAttachment.self,
              serial.fileHandleForReading === run.serial.vmRead, serial.fileHandleForWriting === run.serial.vmWrite, run.serial.intact,
              c.socketDevices.count == 1, type(of:c.socketDevices[0]) == VZVirtioSocketDeviceConfiguration.self else { throw ApplianceFailure.policy }
        if #available(macOS 15,*) { guard c.usbControllers.isEmpty else { throw ApplianceFailure.policy } }
        if #available(macOS 27,*) { guard c.customVirtioDevices.isEmpty, c.label == nil else { throw ApplianceFailure.policy } }
    }
}

// Stage 2 Task 14a (contract S7; scan X17): the run's two private serial pipes, created by the run configuration and
// never supplied by a caller. The VM reads the guest's input from GUEST INPUT's read end and writes the guest's output to
// GUEST OUTPUT's write end; the host keeps the other two ends (PipeSerialIO's guestOutputRead and guestInputWrite). Every
// end is close-on-exec, so no child of the launcher inherits one. Each end's FIFO identity is recorded at creation.
// Ownership (Stage 2 Task 14a fix round 1, ruling S2-R53 M2; contract S7): only PrivateSerialPipes closes these four
// descriptors, in close() or when it is released. VZ's two FileHandles are made closeOnDealloc:false, and the host's two
// raw ends are lent, never handed over: nothing else may close them. The VMRunConfiguration that owns these pipes must
// therefore outlive the VM built from its configuration; a host IO over the host ends comes from serialIO(), which holds
// the pipes open for as long as the IO exists.
// Stage 2 Task 14b (ruling S2-R55, 14a re-review N2): the pipes lend their host ends to one IO at a time, and close()
// refuses, closing nothing, while that IO is outstanding; the IO returns the loan when it is released.
public final class PrivateSerialPipes: @unchecked Sendable {
    let vmRead:FileHandle, vmWrite:FileHandle
    let hostGuestOutputRead:Int32, hostGuestInputWrite:Int32
    private let identities:[(fd:Int32,device:Int32,inode:UInt64,mode:Int32)]
    private let lock = NSLock(); private var closed = false, lent = false
    init() throws {
        var input:[Int32] = [-1,-1], output:[Int32] = [-1,-1]
        guard pipe(&input) == 0 else { throw VMFailure.descriptor }
        guard pipe(&output) == 0 else { _ = Darwin.close(input[0]); _ = Darwin.close(input[1]); throw VMFailure.descriptor }
        let ends = [(input[0],O_RDONLY),(output[1],O_WRONLY),(output[0],O_RDONLY),(input[1],O_WRONLY)]
        var observed:[(fd:Int32,device:Int32,inode:UInt64,mode:Int32)] = []
        for (fd,mode) in ends {
            var facts = stat()
            guard fcntl(fd,F_SETFD,FD_CLOEXEC) == 0, fstat(fd,&facts) == 0, facts.st_mode & S_IFMT == S_IFIFO, isatty(fd) == 0,
                  fcntl(fd,F_GETFL) & O_ACCMODE == mode else {
                ends.forEach { _ = Darwin.close($0.0) }; throw VMFailure.descriptor
            }
            observed.append((fd,facts.st_dev,facts.st_ino,mode))
        }
        vmRead = FileHandle(fileDescriptor:input[0],closeOnDealloc:false)
        vmWrite = FileHandle(fileDescriptor:output[1],closeOnDealloc:false)
        hostGuestOutputRead = output[0]; hostGuestInputWrite = input[1]; identities = observed
    }
    deinit { close() }
    // True while all four ends are open and are still the FIFO ends created here, in their directions.
    var intact:Bool {
        lock.withLock {
            !closed && identities.allSatisfy { end in
                var facts = stat()
                return fstat(end.fd,&facts) == 0 && facts.st_mode & S_IFMT == S_IFIFO && facts.st_dev == end.device
                    && facts.st_ino == end.inode && isatty(end.fd) == 0 && fcntl(end.fd,F_GETFL) & O_ACCMODE == end.mode
            }
        }
    }
    // Closes the four ends, once; true when they are closed. While a host IO over them is outstanding it refuses: false,
    // and nothing is closed (S2-R55).
    @discardableResult func close() -> Bool {
        let ends = lock.withLock { () -> [Int32]? in
            if lent { return nil }
            if closed { return [] }
            closed = true; return identities.map(\.fd)
        }
        guard let ends else { return false }
        ends.forEach { _ = Darwin.close($0) }
        return true
    }
    // One outstanding host IO at a time (S2-R55): a loan of the host ends, refused once they are closed or lent.
    fileprivate func lend() -> Bool { lock.withLock { guard !closed, !lent else { return false }; lent = true; return true } }
    fileprivate func giveBack() { lock.withLock { lent = false } }
}

// The configuration a run starts from: the VZ configuration and the private serial pipes it is attached to. It owns the
// pipes (PrivateSerialPipes above): keep it alive for as long as a VM built from `configuration` runs.
public final class VMRunConfiguration: @unchecked Sendable {
    public let configuration:VZVirtualMachineConfiguration
    let serial:PrivateSerialPipes
    // Stage 2 Task 14b fix round 1 (S2-R56 m6): the appliance this configuration was made from, so the production VM factory
    // can inspect the configuration again (inspectRun) right before it creates the VM.
    let appliance:ArtifactVerifiedAppliance
    private let lock = NSLock(); private var issued = false
    fileprivate init(configuration:VZVirtualMachineConfiguration, serial:PrivateSerialPipes, appliance:ArtifactVerifiedAppliance) {
        self.configuration = configuration; self.serial = serial; self.appliance = appliance
    }
    // The host's serial IO over the guest-output read end and the guest-input write end (Task 13's PipeSerialIO, which
    // makes both non-blocking and never closes them). The IO holds the pipes, so they stay open while it exists.
    // One use (S2-R55): a run configuration gives out one IO, ever; a second call is a descriptor failure.
    func serialIO() throws -> any SerialIO {
        try lock.withLock { guard !issued else { throw VMFailure.descriptor }; issued = true }
        return try OwnedPipeSerialIO(pipes:serial)
    }
}
// PipeSerialIO plus a strong reference to the pipes it reads and writes (ruling S2-R53 M2), and their loan (S2-R55): while
// it exists the pipes refuse to close; it gives the loan back when it is released.
private final class OwnedPipeSerialIO: SerialIO, @unchecked Sendable {
    private let pipes:PrivateSerialPipes, io:PipeSerialIO
    init(pipes:PrivateSerialPipes) throws {
        guard pipes.intact, pipes.lend() else { throw VMFailure.descriptor }
        self.pipes = pipes
        do { io = try PipeSerialIO(guestOutputRead:pipes.hostGuestOutputRead,guestInputWrite:pipes.hostGuestInputWrite) }
        catch { pipes.giveBack(); throw error }
    }
    deinit { pipes.giveBack() }
    func wait(writable:Bool, timeoutMs:Int) throws -> Bool { try io.wait(writable:writable,timeoutMs:timeoutMs) }
    func read(max:Int) throws -> Data { try io.read(max:max) }
    func write(_ data:Data) throws -> Int { try io.write(data) }
}
public struct VMConfigurationPlan: Sendable, Equatable {
    public let manifestDigest:String, cpuCount:Int, memoryBytes:UInt64
    public let readOnlyBase = true, privateSerial = true, socketPort:UInt32 = 4050, hostCID:UInt32 = 2
    public let writableDisks = 0, networkDevices = 0, hostTCPListeners = 0, saveRestore = false
    // Contract S6 (Stage 2 Task 11, S2-D7 A): the kernel mounts the read-only ext4 root and runs the appliance init as
    // PID 1; boot audit=1 (compA D-2, C10-01) with no audit_backlog_limit=; loglevel=4 keeps KERN_ERR and above only.
    static let bootCommandLine = "console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/acceptance/guest/init.py audit=1 loglevel=4"
    fileprivate init(manifest:ApplianceManifest) { manifestDigest = manifest.digest; cpuCount = manifest.resources["cpuCount"]!; memoryBytes = UInt64(manifest.resources["memoryBytes"]!) }
    func validateResources() throws {
        guard cpuCount >= VZVirtualMachineConfiguration.minimumAllowedCPUCount, cpuCount <= VZVirtualMachineConfiguration.maximumAllowedCPUCount,
              memoryBytes % 1048576 == 0, memoryBytes >= VZVirtualMachineConfiguration.minimumAllowedMemorySize, memoryBytes <= VZVirtualMachineConfiguration.maximumAllowedMemorySize else { throw ApplianceFailure.policy }
    }
}

// Wire inventories describe planned installation. Neither a wire document nor
// byte equality supplies the missing original native population authority.
struct ExecutableMemberRecord: Sendable, Equatable {
    let componentID:String, artifactSHA256:String, memberPath:String, memberSHA256:String, sizeBytes:Int, installedPath:String
}
// Stage 2 Task 14a (contract S14, ruling Q11 as widened by S2-R2): where a member set came from. Only the offline
// inventory makes .offline; only ValidatedExecutableMembers.native makes .native.
enum MembersOrigin { case offline(OfflineInstalledExecutableInventory), native(manifestDigest:String) }
final class ValidatedExecutableMembers: @unchecked Sendable {
    let manifestDigest:String, records:[ExecutableMemberRecord]
    fileprivate let origin:MembersOrigin
    private let snapshots:[String:Data]
    private init(manifest:ApplianceManifest,records:[ExecutableMemberRecord],snapshots:[String:Data],origin:MembersOrigin) {
        manifestDigest=manifest.digest; self.records=records; self.snapshots=snapshots; self.origin=origin
    }
    // Stage 2 Task 14a (contract S14, review N3; scan X18): the native members. RECORDS are the executable-members.json
    // sidecar's rows, which finalize derives on the Mac from the verified input archives and the payload. Each row must be
    // the fixed mapping's row at its position (component, member path, installed path) and name its manifest
    // component's artifact; a direct member (no member path) is that artifact itself. BYTES are the read-back files,
    // hashed and size-checked against each row. The origin is .native(manifestDigest:); nothing here makes an inventory.
    static func native(manifest:ApplianceManifest,records:[ExecutableMemberRecord],bytes:[String:Data]) throws -> ValidatedExecutableMembers {
        let mapping = OfflineInstalledExecutableInventory.mapping
        guard records.count == mapping.count else { throw ApplianceFailure.artifactMismatch }
        for (row,expected) in zip(records,mapping) {
            guard row.componentID == expected.0, row.memberPath == expected.1, row.installedPath == expected.2,
                  let artifact = manifest.componentSHA256(expected.0), row.artifactSHA256 == artifact,
                  row.sizeBytes > 0 else { throw ApplianceFailure.artifactMismatch }
            if expected.1.isEmpty {
                guard row.memberSHA256 == artifact,
                      row.sizeBytes == manifest.componentSize(expected.0) else { throw ApplianceFailure.artifactMismatch }
            }
        }
        guard Set(bytes.keys) == Set(records.map(\.installedPath)) else { throw ApplianceFailure.artifactMismatch }
        for row in records {
            guard let data = bytes[row.installedPath], data.count == row.sizeBytes,
                  applianceHash(data) == row.memberSHA256 else { throw ApplianceFailure.artifactMismatch }
        }
        return ValidatedExecutableMembers(manifest:manifest,records:records,snapshots:bytes,origin:.native(manifestDigest:manifest.digest))
    }
    // Explicit inert byte validation only. Archive membership was established by
    // the Python producer; transported rows cannot confer its nominal authority.
    // This path never constructs InstalledExecutableInventory.
    fileprivate static func offline(manifest:ApplianceManifest,records:[ExecutableMemberRecord],bytes:[String:Data],origin:OfflineInstalledExecutableInventory) throws -> ValidatedExecutableMembers {
        guard Set(bytes.keys) == Set(records.map(\.installedPath)) else { throw ApplianceFailure.artifactMismatch }
        for row in records {
            guard let data=bytes[row.installedPath], data.count == row.sizeBytes,
                  applianceHash(data) == row.memberSHA256 else { throw ApplianceFailure.artifactMismatch }
        }
        return ValidatedExecutableMembers(manifest:manifest,records:records,snapshots:bytes,origin:.offline(origin))
    }
    // Stage 2 Task 14a fix round 1 (S2-R52): how many times the member bytes were re-hashed, an observation only.
    private let countLock = NSLock(); private var _rechecks = 0
    var recheckCount:Int { countLock.withLock { _rechecks } }
    fileprivate func recheck() throws {
        countLock.withLock { _rechecks += 1 }
        for row in records {
            guard let data=snapshots[row.installedPath], data.count == row.sizeBytes,
                  applianceHash(data) == row.memberSHA256 else { throw ApplianceFailure.inputChanged }
        }
    }
}

final class InstalledExecutableInventory: @unchecked Sendable {
    // Only native(members:appliance:readBack:) (Stage 2 Task 14a) calls this private initializer: it establishes the
    // native members, the verified base and the read-back ownership first; a hash getter cannot implement this type.
    private let members:ValidatedExecutableMembers, appliance:ArtifactVerifiedAppliance
    private let installed:[String:RetainedArtifact]
    private init(members:ValidatedExecutableMembers,appliance:ArtifactVerifiedAppliance,installed:[String:RetainedArtifact]) {
        self.members=members; self.appliance=appliance; self.installed=installed
    }
    static func requireNative(_ value:Any) throws -> InstalledExecutableInventory {
        guard let inventory=value as? InstalledExecutableInventory else { throw ApplianceFailure.qualificationUnavailable }
        return inventory
    }
    // Stage 2 Task 14a (contract S14; S2-D20 B, ruling Q11 as widened by S2-R2): the native inventory, from construction's
    // read-back of the seven installed programs out of the built base image (READBACK: readback.json and the seven files,
    // each under its installed path's last component). It requires, in this order:
    // - members of the native origin (offline-origin members are refused: qualificationUnavailable);
    // - a manifest whose composition may run natively: v2 (scan X26; never the shared requireComposition() alone);
    // - members of this manifest, and assemblyMode NATIVE_ARM64_LINUX (identityMismatch);
    // - readback.json's baseSHA256 equal to the verified base artifact (identityMismatch);
    // - readback.json exact: exactly the seven installed programs (else invalidManifest), the members' paths, each listed
    //   with its member's SHA-256 and size;
    // - each file retained as a RetainedArtifact whose bytes hash to its member record, safe (no write or set-id bit) and
    //   single-linked (artifactMismatch).
    // Each artifact is hashed once here (S2-R52): the members and the base, then each read-back file as it is retained.
    // pins(manifest:), which BootstrapExecutableAuthority.qualify calls next, rechecks all of them again.
    static func native(members:ValidatedExecutableMembers,appliance:ArtifactVerifiedAppliance,readBack:URL) throws -> InstalledExecutableInventory {
        guard case .native(let origin) = members.origin else { throw ApplianceFailure.qualificationUnavailable }
        let manifest = appliance.manifest
        try manifest.requireNativeComposition()
        guard origin == manifest.digest, members.manifestDigest == manifest.digest,
              manifest.assemblyMode == "NATIVE_ARM64_LINUX" else { throw ApplianceFailure.identityMismatch }
        try members.recheck(); try appliance.recheckPopulationBase()
        let record = try NativeSidecar.readBackRecord(try NativeSidecar.read(NativeSidecar.readBackRecordName,in:readBack))
        guard record.baseSHA256 == appliance.baseSHA256 else { throw ApplianceFailure.identityMismatch }
        var installed:[String:RetainedArtifact] = [:]
        for row in members.records {
            guard let file = record.files[row.installedPath], file.sha256 == row.memberSHA256, file.size == row.sizeBytes
                  else { throw ApplianceFailure.artifactMismatch }
            let owner = try RetainedArtifact(url:readBack.appendingPathComponent(NativeSidecar.readBackName(row.installedPath)),
                                             hash:row.memberSHA256,size:row.sizeBytes)
            try owner.requireSafeMode(); installed[row.installedPath] = owner   // retaining it hashed it
        }
        return InstalledExecutableInventory(members:members,appliance:appliance,installed:installed)
    }
    // Stage 2 Task 14a fix round 1 (S2-R52): full-file hashes of each read-back program so far (by installed path), and
    // the member-bytes re-hashes ("members"). An observation only.
    var hashCounts:[String:Int] { installed.mapValues(\.hashes).merging(["members":members.recheckCount]) { $1 } }
    // compA M-5: executed by the Task 14a tests (contract S14) through native(members:appliance:readBack:).
    // One recheck point (S2-R52): each read-back program, the member bytes, the base, kernel and initramfs hashed once.
    func pins(manifest:ApplianceManifest) throws -> [String:String] {
        try manifest.requireComposition()
        try manifest.requireNativeComposition()
        guard manifest.digest == appliance.manifest.digest, manifest.digest == members.manifestDigest,
              (manifest.document["provenance"] as! [String:Any])["assemblyMode"] as? String == "NATIVE_ARM64_LINUX" else { throw ApplianceFailure.identityMismatch }
        guard Set(installed.keys) == Set(members.records.map(\.installedPath)) else { throw ApplianceFailure.artifactMismatch }
        for row in members.records {
            guard let owner=installed[row.installedPath], owner.hash == row.memberSHA256, owner.size == row.sizeBytes else { throw ApplianceFailure.artifactMismatch }
            try owner.checkSafe()
        }
        try members.recheck(); try appliance.recheckPopulationBase()
        return Dictionary(uniqueKeysWithValues:members.records.map { ($0.installedPath,$0.memberSHA256) })
    }
}

final class OfflineInstalledExecutableInventory: @unchecked Sendable {
    let records:[ExecutableMemberRecord], manifestDigest:String
    private let appliance:ArtifactVerifiedAppliance
    private let installed:[String:RetainedArtifact]
    private let retainedMembers:ValidatedExecutableMembers?
    private init(records:[ExecutableMemberRecord],appliance:ArtifactVerifiedAppliance,installed:[String:RetainedArtifact] = [:],members:ValidatedExecutableMembers? = nil) {
        self.records=records; self.appliance=appliance; manifestDigest=appliance.manifest.digest
        self.installed=installed; retainedMembers=members
    }
    static let mapping:[(String,String,String)] = [
        ("browserWorker","","/opt/acceptance/guest/browser-worker.cjs"),
        ("chromium","chrome","/opt/acceptance/runtime/chromium/chrome"),
        ("controller","","/opt/acceptance/guest/controller.cjs"),
        ("node","bin/node","/opt/acceptance/runtime/node/bin/node"),
        ("proxy","","/opt/acceptance/guest/proxy.py"),
        ("python","bin/python3","/opt/acceptance/runtime/python/bin/python3"),
        ("verifier","","/opt/acceptance/guest/verifier.cjs")
    ]
    static func decode(_ data:Data,appliance:ArtifactVerifiedAppliance) throws -> OfflineInstalledExecutableInventory {
        do {
            let manifest=appliance.manifest; try manifest.requireComposition(); try appliance.recheck()
            let schema=try ApplianceSchema(version:2)
            let hash:[String:Any]=["type":"string","pattern":"[a-f0-9]{64}","max":64]
            let string:[String:Any]=["type":"string","pattern":"[ -~]*","max":128]
            let member:[String:Any]=["type":"object","fields":["componentId":string,"artifactSHA256":hash,"memberPath":string,
                "memberSHA256":hash,"sizeBytes":["type":"integer","min":Int64(1),"max":Int64(68719476736)],"installedPath":string]]
            let rule:[String:Any]=["type":"object","fields":["inventoryVersion":["type":"enum","values":[1]],
                "inputsDigest":hash,"manifestDigest":hash,"baseIdentity":["ref":"identity"],
                "populationState":["type":"enum","values":["UNPERFORMED"]],"members":["type":"array","item":member,"min":7,"max":7]]]
            let document=try Contracts.decodeDocument(data,rule:rule,definitions:schema.definitions,maxBytes:65536)
            let original=manifest.document
            guard document["manifestDigest"] as? String == manifest.digest,
                  document["inputsDigest"] as? String == original["inputsDigest"] as? String,
                  NSDictionary(dictionary:document["baseIdentity"] as! [String:Any]).isEqual(to:(original["outputs"] as! [[String:Any]])[0]) else { throw ApplianceFailure.identityMismatch }
            guard (original["provenance"] as! [String:Any])["assemblyMode"] as? String == "SYNTHETIC" else { throw ApplianceFailure.syntheticOnly }
            let components=original["components"] as! [[String:Any]], rows=document["members"] as! [[String:Any]]
            var records:[ExecutableMemberRecord]=[]
            for (row,expected) in zip(rows,mapping) {
                guard row["componentId"] as? String == expected.0, row["memberPath"] as? String == expected.1,
                      row["installedPath"] as? String == expected.2,
                      let component=components.first(where:{ $0["id"] as? String == expected.0 }),
                      row["artifactSHA256"] as? String == component["sha256"] as? String else { throw ApplianceFailure.artifactMismatch }
                if expected.1.isEmpty {
                    guard row["memberSHA256"] as? String == component["sha256"] as? String,
                          row["sizeBytes"] as? Int == component["sizeBytes"] as? Int else { throw ApplianceFailure.artifactMismatch }
                }
                records.append(ExecutableMemberRecord(componentID:expected.0,artifactSHA256:row["artifactSHA256"] as! String,
                    memberPath:expected.1,memberSHA256:row["memberSHA256"] as! String,sizeBytes:row["sizeBytes"] as! Int,installedPath:expected.2))
            }
            try appliance.recheck()
            return OfflineInstalledExecutableInventory(records:records,appliance:appliance)
        } catch let failure as ApplianceFailure { throw failure } catch { throw ApplianceFailure.invalidManifest }
    }
    func validateMemberBytes(_ bytes:[String:Data]) throws -> ValidatedExecutableMembers {
        try appliance.recheck()
        let members=try ValidatedExecutableMembers.offline(manifest:appliance.manifest,records:records,bytes:bytes,origin:self)
        try appliance.recheck(); return members
    }
    // Exercises the shared retained-byte/population contract with inert files;
    // even complete byte equality returns this separately typed offline result.
    func observeOfflinePopulation(members:ValidatedExecutableMembers,originalBase:ArtifactVerifiedAppliance,installedLocations:[String:URL]) throws -> OfflineInstalledExecutableInventory {
        guard originalBase === appliance, case .offline(let origin) = members.origin, origin === self,
              members.manifestDigest == manifestDigest, members.records == records else { throw ApplianceFailure.identityMismatch }
        guard Set(installedLocations.keys) == Set(records.map(\.installedPath)) else { throw ApplianceFailure.artifactMismatch }
        try members.recheck(); try appliance.recheckPopulationBase()
        var retained:[String:RetainedArtifact]=[:]
        for row in records {
            let owner=try RetainedArtifact(url:installedLocations[row.installedPath]!,hash:row.memberSHA256,size:row.sizeBytes)
            try owner.checkSafe(); retained[row.installedPath]=owner
        }
        try members.recheck(); try appliance.recheckPopulationBase()
        for owner in retained.values { try owner.checkSafe() }
        return OfflineInstalledExecutableInventory(records:records,appliance:appliance,installed:retained,members:members)
    }
    func recheck() throws {
        try appliance.recheck(); try retainedMembers?.recheck()
        if retainedMembers != nil { try appliance.recheckPopulationBase() }
        for owner in installed.values { try owner.checkSafe() }
    }
}
