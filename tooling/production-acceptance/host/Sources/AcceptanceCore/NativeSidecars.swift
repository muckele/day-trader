import Foundation
import Darwin

// Stage 2 Task 14a (contract S7, S14; scan X18; rulings S2-R46, S2-R50, S2-R51): the host's readers of the three sidecars
// `finalize` writes beside the manifest (the manifest's directory, which is also the verifier's --artifacts), and of
// construction's readback.json. appliance/assemble.py writes all four (executable_members_sidecar,
// receiver_catalogue_sidecar, runtime_identity_sidecar, readback_record); one shared vector binds both sides
// (tests/unit/appliance_test.py test_native_sidecars_export -> NATIVE_SIDECARS_EXCHANGE / NATIVE_SIDECARS_INPUT).
//
// - Each document is the canonical body of the serial records (SerialJSON.parseCanonical): ASCII, keys sorted, compact,
//   no duplicate key, no float, integers within +/-(2^53 - 1); Python's json.dumps(sort_keys=True, separators=(',', ':'))
//   writes exactly that. Anything else, or any other key set or value, is invalidManifest.
// - A document bound to another manifest (its manifestDigest, inputsDigest or baseIdentity) is identityMismatch.
// - Nothing here grants authority: the members feed ValidatedExecutableMembers.native, the receiver inventory and the
//   runtime identity feed INIT, which the guest re-checks (ReceiverInventoryPolicy; LinuxBindings hashes libc; a clock
//   below the build epoch is CLOCK_DENIED), so a wrong sidecar fails closed.
enum NativeSidecar {
    static let executableMembersName = "executable-members.json", receiverCatalogueName = "receiver-catalogue.json"
    static let runtimeIdentityName = "runtime-identity.json", readBackRecordName = "readback.json"
    static let maxBytes = 65536
    private static let maxMemberBytes = 68719476736   // the offline inventory document's sizeBytes bound

    // DIRECTORY/NAME: a regular file, never a link (opened O_NOFOLLOW), at most maxBytes.
    static func read(_ name:String, in directory:URL) throws -> Data {
        guard directory.isFileURL, !name.isEmpty, !name.contains("/") else { throw ApplianceFailure.invalidManifest }
        let fd = open(directory.appendingPathComponent(name).path,O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw ApplianceFailure.invalidManifest }
        defer { close(fd) }
        var facts = stat()
        guard fstat(fd,&facts) == 0, facts.st_mode & S_IFMT == S_IFREG, facts.st_size <= maxBytes else { throw ApplianceFailure.invalidManifest }
        var bytes = [UInt8](repeating:0,count:maxBytes + 1), filled = 0
        while filled < bytes.count {
            let count = bytes.withUnsafeMutableBytes { Darwin.read(fd,$0.baseAddress! + filled,$0.count - filled) }
            if count < 0, errno == EINTR { continue }
            guard count >= 0 else { throw ApplianceFailure.invalidManifest }
            if count == 0 { break }
            filled += count
        }
        guard filled <= maxBytes else { throw ApplianceFailure.invalidManifest }
        return Data(bytes[0..<filled])
    }

    // executable-members.json (scan X18): {version:1, manifestDigest, inputsDigest, baseIdentity, members}; the seven
    // member rows {componentId, artifactSHA256, memberPath, memberSHA256, sizeBytes, installedPath} in file order
    // (ValidatedExecutableMembers.native checks them against the fixed mapping and the manifest's components).
    static func executableMembers(_ data:Data, manifest:ApplianceManifest) throws -> [ExecutableMemberRecord] {
        let value = try document(data)
        guard value.keys == ["version","manifestDigest","inputsDigest","baseIdentity","members"], value["version"] == .integer(1),
              let digest = value["manifestDigest"]?.stringValue, hex64(digest),
              let inputs = value["inputsDigest"]?.stringValue, hex64(inputs),
              let base = value["baseIdentity"], base.keys != nil,
              let rows = value["members"]?.arrayValue, rows.count == OfflineInstalledExecutableInventory.mapping.count
              else { throw ApplianceFailure.invalidManifest }
        let records = try rows.map { row -> ExecutableMemberRecord in
            guard row.keys == ["componentId","artifactSHA256","memberPath","memberSHA256","sizeBytes","installedPath"],
                  let component = row["componentId"]?.stringValue, name(component),
                  let artifact = row["artifactSHA256"]?.stringValue, hex64(artifact),
                  let member = row["memberPath"]?.stringValue, member.isEmpty || name(member),
                  let memberSHA256 = row["memberSHA256"]?.stringValue, hex64(memberSHA256),
                  let size = row["sizeBytes"]?.integerValue, (1...maxMemberBytes).contains(size),
                  let installed = row["installedPath"]?.stringValue, name(installed) else { throw ApplianceFailure.invalidManifest }
            return ExecutableMemberRecord(componentID:component,artifactSHA256:artifact,memberPath:member,memberSHA256:memberSHA256,
                                          sizeBytes:size,installedPath:installed)
        }
        guard digest == manifest.digest, inputs == manifest.inputsDigest, let identity = manifest.baseIdentity,
              (try? SerialJSON.from(foundation:identity)) == base else { throw ApplianceFailure.identityMismatch }
        return records
    }

    // receiver-catalogue.json (ruling S2-R46): {version:1, manifestDigest, catalogue, sampleDigests}. The catalogue rows
    // carry ReceiverCatalogueEntry's fields {probeId, operationId, helperSample (a sample id or null)}; sampleDigests maps
    // each helper sample to its SHA-256. ReceiverInventory.build then derives each row's shape and pinned endpoint and
    // applies NO_SAMPLE_DIGEST (94 unique rows, the positive control once, exactly the samples used). The manifest
    // carries no helper-sample identity, so the digests are not bound here; the guest re-checks INIT's inventory.
    static func receiverInventory(_ data:Data, manifest:ApplianceManifest) throws -> ReceiverInventory {
        let value = try document(data)
        guard value.keys == ["version","manifestDigest","catalogue","sampleDigests"], value["version"] == .integer(1),
              let digest = value["manifestDigest"]?.stringValue, hex64(digest),
              let rows = value["catalogue"]?.arrayValue, case .object(let members)? = value["sampleDigests"]
              else { throw ApplianceFailure.invalidManifest }
        let catalogue = try rows.map { row -> ReceiverCatalogueEntry in
            guard row.keys == ["probeId","operationId","helperSample"], let probe = row["probeId"]?.stringValue,
                  let operation = row["operationId"]?.stringValue, let sample = row["helperSample"],
                  sample.isNull || sample.stringValue != nil else { throw ApplianceFailure.invalidManifest }
            return ReceiverCatalogueEntry(probeId:probe,operationId:operation,helperSample:sample.stringValue)
        }
        var samples:[String:String] = [:]
        for (key,item) in members {
            guard let sample = key.string, let digest = item.stringValue else { throw ApplianceFailure.invalidManifest }
            samples[sample] = digest
        }
        guard digest == manifest.digest else { throw ApplianceFailure.identityMismatch }
        do { return try ReceiverInventory.build(catalogue:catalogue,sampleDigests:samples) } catch { throw ApplianceFailure.invalidManifest }
    }

    // runtime-identity.json (ruling S2-R51 Q1; contract S7's "finalize's build record" for these fields): {version:1,
    // manifestDigest, libcPath, libcSHA256, buildEpochMs}. INIT's imageSHA256 is the verified manifest's base output.
    static func runtimeIdentity(_ data:Data, manifest:ApplianceManifest) throws -> NativeRuntimeIdentity {
        let value = try document(data)
        guard value.keys == ["version","manifestDigest","libcPath","libcSHA256","buildEpochMs"], value["version"] == .integer(1),
              let digest = value["manifestDigest"]?.stringValue, hex64(digest),
              let libc = value["libcPath"]?.stringValue, libc.first == "/", libc.utf8.count <= 4096,
              libc.utf8.allSatisfy({ (0x21...0x7E).contains($0) }),
              let libcSHA256 = value["libcSHA256"]?.stringValue, hex64(libcSHA256),
              let epoch = value["buildEpochMs"]?.integerValue, epoch >= 1 else { throw ApplianceFailure.invalidManifest }
        guard digest == manifest.digest, let image = manifest.baseIdentity?["sha256"] as? String, hex64(image)
              else { throw ApplianceFailure.identityMismatch }
        return NativeRuntimeIdentity(runtime:.init(libcPath:libc,libcSHA256:libcSHA256,imageSHA256:image),buildEpochMs:epoch)
    }

    // readback.json (contract S14): {baseSHA256, files:{installedPath:{sha256,size}}} for exactly the seven installed
    // programs (BootstrapExecutableAuthority.requiredPaths).
    static func readBackRecord(_ data:Data) throws -> ReadBackRecord {
        let value = try document(data)
        guard value.keys == ["baseSHA256","files"], let base = value["baseSHA256"]?.stringValue, hex64(base),
              case .object(let members)? = value["files"] else { throw ApplianceFailure.invalidManifest }
        var files:[String:ReadBackRecord.File] = [:]
        for (key,item) in members {
            guard let path = key.string, item.keys == ["sha256","size"], let sha256 = item["sha256"]?.stringValue, hex64(sha256),
                  let size = item["size"]?.integerValue, (1...maxMemberBytes).contains(size) else { throw ApplianceFailure.invalidManifest }
            files[path] = ReadBackRecord.File(sha256:sha256,size:size)
        }
        guard Set(files.keys) == Set(BootstrapExecutableAuthority.requiredPaths) else { throw ApplianceFailure.invalidManifest }
        return ReadBackRecord(baseSHA256:base,files:files)
    }

    // A read-back file lies in the read-back directory under its installed path's last component; the seven names are
    // distinct (assemble.READBACK_NAMES).
    static func readBackName(_ installedPath:String) -> String { (installedPath as NSString).lastPathComponent }

    private static func document(_ data:Data) throws -> SerialJSON {
        guard data.count <= maxBytes else { throw ApplianceFailure.invalidManifest }
        do { return try SerialJSON.parseCanonical(data) } catch { throw ApplianceFailure.invalidManifest }
    }
    // 64 lowercase hex digits. Internal: the native composition reuses it (S2-R53 M4).
    static func hex64(_ value:String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }
    // BYTES as lowercase hex, two digits each (Stage 2 Task 14b fix round 1, S2-R56 m10: the one encoder of the native path).
    static func lowercaseHex<Bytes:Sequence>(_ bytes:Bytes) -> String where Bytes.Element == UInt8 {
        bytes.map { String(format:"%02x",$0) }.joined()
    }
    private static func name(_ value:String) -> Bool {
        !value.isEmpty && value.utf8.count <= 128 && value.utf8.allSatisfy { (0x21...0x7E).contains($0) }
    }
}
// The runtime identity INIT carries (contract S7) and the build epoch INIT's hostWallMs may not precede.
struct NativeRuntimeIdentity: Equatable, Sendable { let runtime:BootstrapInit.RuntimeIdentity, buildEpochMs:Int }
// readback.json: the base image's digest and each installed program's digest and size.
struct ReadBackRecord: Equatable, Sendable {
    struct File: Equatable, Sendable { let sha256:String, size:Int }
    let baseSHA256:String, files:[String:File]
}
