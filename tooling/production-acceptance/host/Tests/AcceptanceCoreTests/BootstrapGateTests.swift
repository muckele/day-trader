import CryptoKit
import Foundation
import Testing
@testable import AcceptanceCore

private final class BootstrapTestClock: BrokerClock, @unchecked Sendable {
    private let lock = NSLock(); private var samples:[ClockSample]; private var last:ClockSample
    init(_ values:[ClockSample] = [ClockSample(wall:100,monotonic:10)]) {
        samples = values; last = values.last!
    }
    func sample() throws -> ClockSample { lock.withLock { if !samples.isEmpty { last = samples.removeFirst() }; return last } }
    func replace(_ values:[ClockSample]) { lock.withLock { samples=values; if let value=values.last { last=value } } }
    func wait(milliseconds:Int) async throws {}
}

// C2: the host challenge nonce. Bytes 00..0f give the shared exported value.
private let testHostChallenge = "000102030405060708090a0b0c0d0e0f"
private final class BootstrapNonceFake: BootstrapNonceSource, @unchecked Sendable {
    private let lock = NSLock(); private var values:[Data]
    init(_ values:[Data] = [Data((0..<16).map { UInt8($0) })]) { self.values = values }
    func nonce() throws -> Data { lock.withLock { values.count == 1 ? values[0]:values.removeFirst() } }
}
// Several checks need distinct values (the issuer refuses a repeat): value i is
// bytes 16i..16i+15, so the first is the brief's 00..0f (distinct for i < 16).
private func countingNonce(_ index:Int) -> Data { Data((0..<16).map { UInt8((16*index + $0) & 0xff) }) }
private func countingChallenge(sequence:Int) -> String { countingNonce(sequence-1).map { String(format:"%02x",$0) }.joined() }
private final class BootstrapCountingNonceFake: BootstrapNonceSource, @unchecked Sendable {
    private let lock = NSLock(); private var next = 0
    func nonce() throws -> Data { lock.withLock { defer { next += 1 }; return countingNonce(next) } }
}
// Default handoff answer: the value the counting fake issues for that check (sequence n -> value n-1).
private let issuedChallengeAnswer = "<issued challenge for this sequence>"

private final class BootstrapProbeFake: BootstrapProbePort, @unchecked Sendable {
    private var values:[Data]; var requested = [[BootstrapProbeID]](), challenges = [String?]()
    var onCapture:(@Sendable () throws -> Void)?
    init(_ values:[Data]) { self.values = values }
    func capture(ids:[BootstrapProbeID],challenge:BootstrapChallenge?) throws -> Data {
        requested.append(ids); challenges.append(challenge?.value)
        try onCapture?()
        guard !values.isEmpty else { throw VMFailure.admissionUnavailable }
        return values.count == 1 ? values[0]:values.removeFirst()
    }
}

private final class BootstrapLifecycleFake: BootstrapLifecyclePort, BootstrapOwnedLifecycle, @unchecked Sendable {
    private var drift:(@Sendable () -> Void)?; var starts = 0, stops = 0, driftOnBegin = false
    var onBegin:(@Sendable () -> Void)?, beginError:VMFailure?, returnedOwner:(any BootstrapOwnedLifecycle)?
    func begin(handoff:Data,onDrift:@escaping @Sendable () -> Void) throws -> any BootstrapOwnedLifecycle {
        starts += 1; drift = onDrift; onBegin?(); if driftOnBegin { onDrift() }
        if let beginError { throw beginError }
        return returnedOwner ?? self
    }
    var bounds:[Int] = [], onStop:(@Sendable () -> Void)?, uncertain=false, throwingStops=0
    func stopOwned(deadline:Int) throws -> BootstrapStopOutcome {
        stops += 1; bounds.append(deadline); onStop?()
        if throwingStops > 0 { throwingStops -= 1; throw VMFailure.stop }
        return uncertain ? .uncertain:.stopped
    }
    func triggerDrift() { drift?() }
}

private final class BootstrapLateResource: @unchecked Sendable {
    private let lock=NSLock()
    private var acquired=false
    var live:Bool { lock.withLock { acquired } }
    func acquire() { lock.withLock { acquired=true } }
    func stop() { lock.withLock { acquired=false } }
}

private final class BootstrapBlockingLifecycle: BootstrapLifecyclePort, BootstrapOwnedLifecycle, @unchecked Sendable {
    let entered=DispatchSemaphore(value:0), release=DispatchSemaphore(value:0), finished=DispatchSemaphore(value:0)
    let late=BootstrapLateResource()
    private let lock=NSLock()
    private var active=0, _stops=0, _maximumConcurrent=0
    var stops:Int { lock.withLock { _stops } }
    var maximumConcurrent:Int { lock.withLock { _maximumConcurrent } }
    func begin(handoff:Data,onDrift:@escaping @Sendable () -> Void) throws -> any BootstrapOwnedLifecycle {
        onDrift(); late.acquire(); return self
    }
    func stopOwned(deadline:Int) throws -> BootstrapStopOutcome {
        lock.withLock { active += 1; _stops += 1; _maximumConcurrent=max(_maximumConcurrent,active) }
        late.stop(); entered.signal(); release.wait()
        lock.withLock { active -= 1 }
        finished.signal()
        return .stopped
    }
}

private final class BootstrapRoleHandleFake: BootstrapActivationTransaction, @unchecked Sendable {
    var stops = 0
    var calls = 0, callback:(@Sendable () throws -> Void)?
    var afterEffect:(@Sendable () throws -> Void)?, uncertain = false
    var bounds:[Int] = [], onStop:(@Sendable () -> Void)?
    func activate(authorize:@escaping @Sendable () throws -> Void) throws {
        try callback?(); try authorize(); calls += 1; try afterEffect?()
    }
    func stopOwned(deadline:Int) throws -> BootstrapStopOutcome { stops += 1; bounds.append(deadline); onStop?(); return uncertain ? .uncertain:.stopped }
}

private final class BootstrapActivationFake: BootstrapActivationPort, @unchecked Sendable {
    let handle = BootstrapRoleHandleFake()
    var onCleanup:(@Sendable () -> Void)?, preparations = 0
    var cleanup:any BootstrapActivationTransaction { onCleanup?(); return handle }
    var onPrepare:(@Sendable () throws -> Void)?
    func prepareBrowser(proof:AdmissionProof) throws -> any BootstrapActivationTransaction {
        preparations += 1; try onPrepare?(); return handle
    }
}

// Stage 2 Task 13 (S2-R41 M7): BASE's samples, the first SAMPLES of them; every later sample fails.
private final class FailingAfterClock: BrokerClock, @unchecked Sendable {
    private let base:any BrokerClock, lock = NSLock(); private var left:Int
    init(base:any BrokerClock, samples:Int) { self.base = base; left = samples }
    func sample() throws -> ClockSample {
        guard lock.withLock({ () -> Bool in defer { left -= 1 }; return left > 0 }) else { throw VMFailure.clock }
        return try base.sample()
    }
    func wait(milliseconds:Int) async throws { try await base.wait(milliseconds:milliseconds) }
}

// Stage 2 Task 13: the manifest schema's bootstrapComposition record at INDEX of its enums (0: v1, 1: v2), read from
// the repository's schema file (no digest literal), as bootstrap_entry_test's composition_record does.
private func schemaCompositionRecord(_ index:Int) throws -> [String:Any] {
    let schemaURL = URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("appliance/manifest.schema.json")
    let schema = try #require(try JSONSerialization.jsonObject(with:Data(contentsOf:schemaURL)) as? [String:Any])
    let definitions = try #require(schema["definitions"] as? [String:Any])
    let policy = try #require(definitions["policy"] as? [String:Any])
    let fields = try #require((policy["fields"] as? [String:Any])?["bootstrapComposition"] as? [String:Any])
    let rules = try #require(fields["fields"] as? [String:[String:Any]])
    return try rules.mapValues { rule in
        let values = try #require(rule["values"] as? [Any])
        return values[values.count > 1 ? index:0]
    }
}

private struct BootstrapRunFixture {
    let run:RunConfiguration
    init(legacy:Bool = false,incomplete:Bool = false,durationMs:Int = 30,nativeComposition:Bool = false) throws {
        let applianceFixture = try ApplianceFixture()
        var applianceObject = legacy ? applianceFixture.legacyObject():applianceFixture.object
        if nativeComposition {
            var policy = applianceObject["policy"] as! [String:Any]
            policy["bootstrapComposition"] = try schemaCompositionRecord(1)
            applianceObject["policy"] = policy
        }
        var components = applianceObject["components"] as! [[String:Any]]
        for (index,id) in ["controller","guestBootstrap","guestProbes","proxy","rolePolicy","routePolicy","seccompPolicy","verifier"].enumerated() {
            if components.contains(where:{ $0["id"] as? String == id }) { continue }
            components.append(["id":id,"sha256":String(repeating:String(index + 1),count:64),
                               "sizeBytes":index + 1,"sourceId":"task10-independent-" + id,"version":"task10-v1"])
        }
        if incomplete { components.removeAll { $0["id"] as? String == "browserWorker" } }
        applianceObject["components"] = components.sorted { ($0["id"] as! String) < ($1["id"] as! String) }
        applianceObject["missingPayload"] = incomplete ? ["browserWorker"]:[]
        applianceObject["payloadState"] = incomplete ? "INCOMPLETE":"COMPLETE"
        let manifest = try ApplianceManifest.decode(try applianceFixture.wire(applianceObject))
        let appliance = try manifest.verifyArtifacts(locations:applianceFixture.locations,
                                                      expectedManifestDigest:manifest.digest)
        try self.init(appliance:appliance,durationMs:durationMs)
    }
    // Stage 2 Task 14a: a run over APPLIANCE (the native export's, for the native composition tests).
    init(appliance:ArtifactVerifiedAppliance,durationMs:Int = 30) throws {
        let fixture = try BrokerTests.fixture()
        let options = fixture["options"] as! [String:Any]
        let expected = options["expected"] as! [String:[String:Any]]
        let keys = options["publicKeys"] as! [String:String]
        var template = expected["RELEASE_RECEIPT"]!, payload = template["payload"] as! [String:Any]
        payload["issuedAt"] = 0; payload["expiresAt"] = 1
        payload["keyId"] = String(repeating:"0",count:64)
        payload["signature"] = String(repeating:"0",count:128); template["payload"] = payload
        func record(_ data:Data) -> Data { Data([UInt8(data.count >> 8),UInt8(data.count & 255)]) + data }
        var bytes = Data("ABR1".utf8)
        bytes += record(try JSONSerialization.data(withJSONObject:template))
        bytes += record(try BrokerTests.candidate(fixture)); bytes += BrokerTests.hex(keys["RELEASE_RECEIPT"]!)
        bytes += Data(repeating:0x11,count:16) + Data(repeating:7,count:32)
        bytes += BrokerTests.hex(appliance.manifest.digest) + Data(repeating:0xaa,count:32)
        for value in [100,0,300,190,10000,20,durationMs,1] { var number = UInt64(value).bigEndian; bytes.append(withUnsafeBytes(of:&number) { Data($0) }) }
        var facts = [DescriptorFacts]()
        for descriptor in 0...35 {
            facts.append(DescriptorFacts(fd:Int32(descriptor),kind:descriptor < 3 ? .null:.pipe,
                direction:descriptor == 3 || descriptor % 2 == 0 ? 0:1,
                uid:501,device:1,inode:UInt64(descriptor),tty:false))
        }
        let broker = (3...35).map { descriptor in OwnedVMChannel(
            purpose:descriptor == 3 ? .bootstrap:.relay((descriptor-4)/2,descriptor % 2 == 0),
            facts:facts[descriptor],dispose:{}) }
        let console = [OwnedVMChannel.Purpose.serialInput,.serialOutput,.terminal].enumerated().map { index,purpose in
            OwnedVMChannel(purpose:purpose,facts:DescriptorFacts(fd:Int32(100+index),kind:.pipe,
                direction:index == 1 ? 1:0,uid:501,device:1,inode:UInt64(100+index),tty:false),dispose:{}) }
        run = RunConfiguration(appliance:appliance,bootstrap:try BootstrapConfiguration.decode(bytes),
            channels:VMChannelSet(brokerFacts:facts,broker:broker,console:console,uid:501),capability:Data(repeating:7,count:32))
    }
}

private final class BootstrapPopulationFixture: @unchecked Sendable {
    let authority:OfflineBootstrapPopulationAuthority, paths:[String:URL]
    init(_ run:RunConfiguration) throws {
        let fixture=try ApplianceFixture()
        let inventory=try OfflineInstalledExecutableInventory.decode(fixture.inventoryBytes(),appliance:run.appliance)
        let bytes=fixture.memberBytes()
        let directory=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false)
        var locations:[String:URL]=[:]
        for (index,path) in bytes.keys.sorted().enumerated() {
            let url=directory.appendingPathComponent(String(index))
            try bytes[path]!.write(to:url)
            try FileManager.default.setAttributes([.posixPermissions:0o400],ofItemAtPath:url.path)
            locations[path]=url
        }
        paths=locations
        authority=try OfflineVMHost.qualifyBootstrapPopulation(run:run,inventory:inventory,
            memberBytes:bytes,installedLocations:locations)
    }
    func driftFirst() throws {
        let url=paths[paths.keys.sorted()[0]]!
        try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:url.path)
        try Data("drift".utf8).write(to:url)
    }
}

private func canonical(_ object:Any) throws -> Data {
    try JSONSerialization.data(withJSONObject:object,options:[.sortedKeys,.withoutEscapingSlashes])
}

// C3: handoffs are MAC'd with the topology-admission key, never the raw capability
// (rawKey:true exists only to prove that the raw capability is denied).
private func admissionKey(_ capability:Data, rawKey:Bool) throws -> SymmetricKey {
    SymmetricKey(data:rawKey ? capability:try ChannelKeys.derive(capability:capability,label:"topology-admission"))
}

private func resign(_ payload:[String:Any], capability:Data, rawKey:Bool = false) throws -> Data {
    let bytes = try canonical(payload)
    let mac = HMAC<SHA256>.authenticationCode(for:bytes,using:try admissionKey(capability,rawKey:rawKey))
        .map { String(format:"%02x",$0) }.joined()
    return try canonical(["mac":mac,"payload":payload,"version":1])
}

// A JSON path is a list of object keys (String) and array indices (NSNumber).
private func jsonValue(_ value:Any, at path:[Any]) throws -> Any {
    guard let head = path.first else { return value }
    let rest = Array(path.dropFirst())
    if let key = head as? String, let object = value as? [String:Any], let child = object[key] {
        return try jsonValue(child,at:rest)
    }
    if let index = (head as? NSNumber)?.intValue, let array = value as? [Any], array.indices.contains(index) {
        return try jsonValue(array[index],at:rest)
    }
    throw VMFailure.admissionUnavailable
}

private func jsonSetting(_ value:Any, at path:[Any], to replacement:Any) throws -> Any {
    guard let head = path.first else { return replacement }
    let rest = Array(path.dropFirst())
    if let key = head as? String, var object = value as? [String:Any], let child = object[key] {
        object[key] = try jsonSetting(child,at:rest,to:replacement); return object
    }
    if let index = (head as? NSNumber)?.intValue, var array = value as? [Any], array.indices.contains(index) {
        array[index] = try jsonSetting(array[index],at:rest,to:replacement); return array
    }
    throw VMFailure.admissionUnavailable
}

private func resignV2(_ payload:[String:Any], capability:Data, rawKey:Bool = false) throws -> Data {
    let bytes = try canonical(payload)
    let domain = Data("acceptance:bootstrap-composition:v1\0".utf8)
    let mac = HMAC<SHA256>.authenticationCode(for:domain + bytes,using:try admissionKey(capability,rawKey:rawKey))
        .map { String(format:"%02x",$0) }.joined()
    return try canonical(["mac":mac,"payload":payload,"version":2])
}

private let pythonProgramPins:[String:String] = Dictionary(uniqueKeysWithValues:[
    "/opt/acceptance/guest/browser-worker.cjs","/opt/acceptance/guest/controller.cjs",
    "/opt/acceptance/guest/proxy.py","/opt/acceptance/guest/verifier.cjs",
    "/opt/acceptance/runtime/chromium/chrome","/opt/acceptance/runtime/node/bin/node",
    "/opt/acceptance/runtime/python/bin/python3",
].enumerated().map { ($0.element,String(repeating:String($0.offset + 1),count:64)) })

private final class MemberInspectorFake: @unchecked Sendable {
    let values:[BootstrapExecutableMember:String]
    let artifacts:[String:String]
    init(_ values:[BootstrapExecutableMember:String], artifacts:[String:String]) { self.values=values; self.artifacts=artifacts }
    func artifactSHA256(componentID:String) throws -> String { try #require(artifacts[componentID]) }
    func installedPath(componentID:String,memberPath:String) throws -> String {
        try #require(values.keys.first { $0.componentID == componentID && $0.memberPath == memberPath }?.path)
    }
    func sha256(componentID:String,memberPath:String) throws -> String {
        try #require(values.first(where:{ $0.key.componentID == componentID && $0.key.memberPath == memberPath })?.value)
    }
}

private func executableAuthority(_ run:RunConfiguration) throws -> BootstrapExecutableAuthority {
    try BootstrapExecutableAuthority.offlineLiteral(pins:pythonProgramPins)
}

// Deliberately unsupported literal mapping, independent of production tables.
// Even an inspector willing to assert it must not create qualified authority.
private func unapprovedExecutableAuthority(_ run:RunConfiguration) throws -> BootstrapExecutableAuthority {
    let members:[BootstrapExecutableMember] = [
        .init(path:"/opt/acceptance/guest/browser-worker.cjs",componentID:"guestProbes",memberPath:"browser-worker.cjs"),
        .init(path:"/opt/acceptance/guest/controller.cjs",componentID:"controller",memberPath:""),
        .init(path:"/opt/acceptance/guest/proxy.py",componentID:"proxy",memberPath:""),
        .init(path:"/opt/acceptance/guest/verifier.cjs",componentID:"verifier",memberPath:""),
        .init(path:"/opt/acceptance/runtime/chromium/chrome",componentID:"chromium",memberPath:"chrome"),
        .init(path:"/opt/acceptance/runtime/node/bin/node",componentID:"node",memberPath:"bin/node"),
        .init(path:"/opt/acceptance/runtime/python/bin/python3",componentID:"python",memberPath:"bin/python3"),
    ]
    let object = try JSONSerialization.jsonObject(with:run.appliance.manifest.canonicalBytes()) as! [String:Any]
    let artifacts = Dictionary(uniqueKeysWithValues:(object["components"] as! [[String:Any]]).map { ($0["id"] as! String,$0["sha256"] as! String) })
    let values = Dictionary(uniqueKeysWithValues:members.enumerated().map {
        ($0.element,$0.element.memberPath.isEmpty ? artifacts[$0.element.componentID]! : String(repeating:"abcdef0".map(String.init)[$0.offset],count:64))
    })
    do {
        let inventory=try InstalledExecutableInventory.requireNative(MemberInspectorFake(values,artifacts:artifacts))
        return try BootstrapExecutableAuthority.qualify(manifest:run.appliance.manifest,inventory:inventory)
    } catch { throw VMFailure.admissionUnavailable }
}

private func pythonFixture() throws -> [String:Any] {
    let path = try #require(ProcessInfo.processInfo.environment["TASK10_TOPOLOGY_INPUT"])
    let object = try JSONSerialization.jsonObject(with:Data(contentsOf:URL(fileURLWithPath:path)))
    let envelope = try #require(object as? [String:Any])
    return try #require(envelope["payload"] as? [String:Any])
}

private func handoff(_ run:RunConfiguration, sequence:Int = 1,
                     wall:Int = 100, monotonic:Int = 10, rawKey:Bool = false,
                     mutate:(([String:Any]) -> [String:Any])? = nil) throws -> Data {
    var payload = try pythonFixture()
    payload["runId"] = run.binding.runID; payload["manifestIdentity"] = run.appliance.manifest.digest
    payload["configIdentity"] = run.binding.configIdentity; payload["expiresAt"] = run.binding.expiresAt
    payload["sequence"] = sequence; payload["observedWall"] = wall; payload["observedMonotonic"] = monotonic
    var proxy = payload["proxy"] as! [String:Any]
    proxy["runId"] = run.binding.runID; proxy["manifestIdentity"] = run.appliance.manifest.digest
    proxy["configIdentity"] = run.binding.configIdentity; proxy["expiresAt"] = run.binding.expiresAt
    payload["proxy"] = proxy
    var roles = payload["roles"] as! [[String:Any]]
    let programPins = try executableAuthority(run).pins
    for index in roles.indices { roles[index]["runId"] = run.binding.runID
        var fds = roles[index]["fds"] as! [[String:Any]]
        for fdIndex in fds.indices { fds[fdIndex]["runId"] = run.binding.runID }
        roles[index]["fds"] = fds
        var programs = roles[index]["programs"] as! [[String:Any]]
        for programIndex in programs.indices {
            programs[programIndex]["sha256"] = programPins[programs[programIndex]["path"] as! String]!
        }
        roles[index]["programs"] = programs }
    payload["roles"] = roles
    return try resign(mutate?(payload) ?? payload,capability:run.capability,rawKey:rawKey)
}

@Suite(.serialized) struct BootstrapGateTests {
    private func runtimeRows() -> [[String:Any]] {
        ["CONTROLLER","BROWSER","VERIFIER","PROXY"].enumerated().map { index,role in
            var fds:[[String:Any]] = []
            for fd in 0...4 {
                let identity = index * 100 + fd + 1
                let kind = fd < 3 ? "NULL" : (fd == 3 ? "COMMAND" : "RESULT")
                let row:[String:Any] = ["fd":fd,"kind":kind,"device":"1","inode":String(identity),
                    "flags":fd == 3 || fd == 0 ? 0:1,"ownerId":String(format:"%032x",identity),"acquiredGeneration":1]
                fds.append(row)
            }
            if role == "PROXY" { fds.append(["fd":8,"kind":"PROXY_LISTENER","device":"9","inode":"900",
                "flags":2,"ownerId":String(repeating:"f",count:32),"acquiredGeneration":1]) }
            return ["role":role,"childId":String(format:"%032x",index + 50),"pipeId":String(format:"%032x",index + 60),
                "lifecycle":index == 0 || index == 3 ? "SERVICE":"WAITING","inheritedFDs":[0,1,2,3,4],"currentFDs":fds]
        }
    }

    private func compositionHandoff(_ run:RunConfiguration, originals:[[String:Any]], sequence:Int = 1,
                                    epoch:Int = 1, generation:Int = 1,
                                    wall:Int = 100, monotonic:Int = 10,
                                    challenge:String? = issuedChallengeAnswer, rawKey:Bool = false,
                                    rolePolicyDigest:String = String(repeating:"d",count:64),
                                    programPins:[String:String]? = nil,
                                    mutate:(([String:Any]) -> [String:Any])? = nil) throws -> Data {
        let retainedPins:[String:String]
        if let programPins { retainedPins=programPins } else {
            let fixture=try ApplianceFixture()
            let inventory=try OfflineInstalledExecutableInventory.decode(fixture.inventoryBytes(),appliance:run.appliance)
            retainedPins=Dictionary(uniqueKeysWithValues:inventory.records.map { ($0.installedPath,$0.memberSHA256) })
        }
        return try compositionHandoff(HandoffRun(runID:run.binding.runID,manifestDigest:run.appliance.manifest.digest,
            configIdentity:run.binding.configIdentity,expiresAt:run.binding.expiresAt,capability:run.capability),
            originals:originals,sequence:sequence,epoch:epoch,generation:generation,wall:wall,monotonic:monotonic,
            challenge:challenge,rawKey:rawKey,rolePolicyDigest:rolePolicyDigest,programPins:retainedPins,mutate:mutate)
    }
    // Stage 2 Task 14b: the run values a composition HANDOFF binds, from a RunConfiguration or from the INIT a native run
    // sent its guest (the guest's only source of the run's capability, as in a real run).
    fileprivate struct HandoffRun { let runID:String, manifestDigest:String, configIdentity:String, expiresAt:Int, capability:Data }
    private func compositionHandoff(_ run:HandoffRun, originals:[[String:Any]], sequence:Int, epoch:Int, generation:Int,
                                    wall:Int, monotonic:Int, challenge:String?, rawKey:Bool, rolePolicyDigest:String,
                                    programPins retainedPins:[String:String], mutate:(([String:Any]) -> [String:Any])?) throws -> Data {
        let path = try #require(ProcessInfo.processInfo.environment["BOOTSTRAP_V1_HANDOFF_INPUT"])
        let data = try Data(contentsOf:URL(fileURLWithPath:path))
        let envelope = try #require(try JSONSerialization.jsonObject(with:data) as? [String:Any])
        var payload = try #require(envelope["payload"] as? [String:Any])
        payload["runId"] = run.runID
        payload["manifestIdentity"] = run.manifestDigest
        payload["configIdentity"] = run.configIdentity
        payload["expiresAt"] = run.expiresAt
        payload["sequence"] = sequence
        payload["observedWall"] = wall
        payload["observedMonotonic"] = monotonic
        let answer = challenge == issuedChallengeAnswer ? countingChallenge(sequence:sequence) : challenge
        if let answer { payload["hostChallenge"] = answer } else { payload.removeValue(forKey:"hostChallenge") }
        var proxy = payload["proxy"] as! [String:Any]
        proxy["runId"] = run.runID
        proxy["manifestIdentity"] = run.manifestDigest
        proxy["configIdentity"] = run.configIdentity
        proxy["expiresAt"] = run.expiresAt
        payload["proxy"] = proxy
        var roles = payload["roles"] as! [[String:Any]]
        for index in roles.indices {
            roles[index]["runId"] = run.runID
            var fds = roles[index]["fds"] as! [[String:Any]]
            for fdIndex in fds.indices { fds[fdIndex]["runId"] = run.runID }
            roles[index]["fds"] = fds
            var programs = roles[index]["programs"] as! [[String:Any]]
            for programIndex in programs.indices {
                programs[programIndex]["sha256"] = retainedPins[programs[programIndex]["path"] as! String]!
            }
            roles[index]["programs"] = programs
        }
        payload["roles"] = roles
        var composition = payload["composition"] as! [String:Any]
        var binding = composition["binding"] as! [String:Any]
        binding["runId"] = run.runID
        binding["manifestDigest"] = run.manifestDigest
        binding["configIdentity"] = run.configIdentity
        binding["rolePolicyDigest"] = rolePolicyDigest
        binding["expiresAtMs"] = run.expiresAt
        binding["epoch"] = epoch
        composition["binding"] = binding
        composition["probeEpochDigest"] = String(repeating:"e",count:64)
        composition["fixtureInventoryDigest"] = String(repeating:"f",count:64)
        composition["proxyRuntimeId"] = String(repeating:"b",count:32)
        var checkpoint = composition["eventCheckpoint"] as! [String:Any]
        checkpoint["binding"] = binding
        checkpoint["generation"] = generation
        checkpoint["sequence"] = sequence
        checkpoint["sourceIdentity"] = String(repeating:"a",count:32)
        composition["eventCheckpoint"] = checkpoint
        composition["roleRuntime"] = originals
        payload["composition"] = composition
        return try resignV2(mutate?(payload) ?? payload,capability:run.capability,rawKey:rawKey)
    }

    private func offlineComposition(_ run:RunConfiguration, probe:BootstrapProbeFake,
                                    lifecycle:any BootstrapLifecyclePort & BootstrapOwnedLifecycle,
                                    clock:BootstrapTestClock,
                                    originals:[[String:Any]],
                                    population:OfflineBootstrapPopulationAuthority? = nil,
                                    events:OfflineBootstrapEventOwner? = nil,
                                    nonces:any BootstrapNonceSource = BootstrapCountingNonceFake()) throws -> BootstrapCompositionV1 {
        let retainedPopulation=try population ?? BootstrapPopulationFixture(run).authority
        let retainedEvents=try events ?? OfflineVMHost.installBootstrapEvents(run:run,
            rolePolicyDigest:String(repeating:"d",count:64),epoch:1,generation:1,
            sourceID:String(repeating:"a",count:32),lostCount:0)
        return try OfflineVMHost.composeBootstrapV1(run:run,probe:probe,lifecycle:lifecycle,
            population:retainedPopulation,eventOwner:retainedEvents,clock:clock,originalRoleRuntime:originals,
            rolePolicyDigest:String(repeating:"d",count:64),epoch:1,generation:1,
            probeEpochDigest:String(repeating:"e",count:64),fixtureInventoryDigest:String(repeating:"f",count:64),
            proxyRuntimeID:String(repeating:"b",count:32),nonces:nonces)
    }

    // C10-60 (Stage 2 Task 14a): activateBrowser needs a composition qualification. The activation tests therefore admit
    // through an offline composition, with the same run, lifecycle and clock, whose probe answers composition HANDOFFs
    // (sequences 1...HANDOFFS, the last repeated); the activation path under test is unchanged.
    private func activationQualification(_ run:RunConfiguration, handoffs:Int = 2,
                                         lifecycle:any BootstrapLifecyclePort & BootstrapOwnedLifecycle,
                                         clock:BootstrapTestClock) throws -> (q:BootstrapQualification,probe:BootstrapProbeFake) {
        let originals=runtimeRows()
        let probe=BootstrapProbeFake(try (1...handoffs).map { try compositionHandoff(run,originals:originals,sequence:$0) })
        let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,probe:probe,lifecycle:lifecycle,
                                                                                    clock:clock,originals:originals))
        return (q,probe)
    }

    @Test func v1_review_initial_capture_preserves_typed_failure_and_stops_original_owner() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        let foreign=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
            probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
            lifecycle:BootstrapLifecycleFake(),clock:BootstrapTestClock(),originals:originals))
        let probe=BootstrapProbeFake([]), lifecycle=BootstrapLifecycleFake()
        probe.onCapture={ throw BootstrapCleanupFailure(cleanup:foreign) }
        let composition=try offlineComposition(run,probe:probe,lifecycle:lifecycle,
            clock:BootstrapTestClock(),originals:originals)
        #expect(throws:BootstrapCleanupFailure.self) {
            _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition)
        }
        #expect(lifecycle.stops == 1)
    }

    @Test func v1_review_partial_lifecycle_begin_stops_original_owner_once() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals)])
        let lifecycle=BootstrapLifecycleFake(); lifecycle.beginError = .start
        let composition=try offlineComposition(run,probe:probe,lifecycle:lifecycle,
            clock:BootstrapTestClock(),originals:originals)
        #expect(throws:VMFailure.admissionUnavailable) {
            _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition)
        }
        #expect(lifecycle.starts == 1)
        #expect(lifecycle.stops == 1)
    }

    @Test func v1_review_late_original_lifecycle_acquisition_invalidates_provisional_stop() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        let lifecycle=BootstrapLifecycleFake(), late=BootstrapLateResource()
        lifecycle.onStop={ late.stop() }
        lifecycle.onBegin={ lifecycle.triggerDrift(); late.acquire() }
        let composition=try offlineComposition(run,
            probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
            lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals)
        var typed=false, terminal=false
        do { _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
        catch is BootstrapCleanupFailure { typed=true }
        catch let error as VMFailure { terminal=error == .terminal }
        #expect(!late.live || typed)
        #expect(!terminal || !late.live)
        #expect(lifecycle.stops == 2)
    }

    @Test func v1_review_late_substituted_lifecycle_is_retained_with_original() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        let lifecycle=BootstrapLifecycleFake(), substitute=BootstrapLifecycleFake()
        let originalLate=BootstrapLateResource(), substituteLate=BootstrapLateResource()
        lifecycle.onStop={ originalLate.stop() }; substitute.onStop={ substituteLate.stop() }
        lifecycle.returnedOwner=substitute
        lifecycle.onBegin={ lifecycle.triggerDrift(); originalLate.acquire(); substituteLate.acquire() }
        let composition=try offlineComposition(run,
            probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
            lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals)
        #expect(throws:VMFailure.terminal) {
            _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition)
        }
        #expect(!originalLate.live); #expect(!substituteLate.live)
        #expect(lifecycle.stops == 2); #expect(substitute.stops == 1)
    }

    @Test func v1_review_late_acquisition_after_uncertain_or_throwing_stop_is_typed() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        for throwsStop in [false,true] {
            let lifecycle=BootstrapLifecycleFake(), late=BootstrapLateResource()
            lifecycle.uncertain = !throwsStop; lifecycle.throwingStops = throwsStop ? 1:0
            lifecycle.onStop={ late.stop() }
            lifecycle.onBegin={ lifecycle.triggerDrift(); late.acquire() }
            let composition=try offlineComposition(run,
                probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
                lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals)
            var cleanup:(any BootstrapCleanupOwner)?
            do { _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
            catch let error as BootstrapCleanupFailure { cleanup=error.cleanup }
            #expect(cleanup?.cleanupUncertain == true)
            #expect(!late.live)
            #expect(lifecycle.stops == 2)
        }
    }

    @Test func v1_review_late_acquisition_with_zero_shared_budget_retains_typed_original() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        let lifecycle=BootstrapLifecycleFake(), late=BootstrapLateResource()
        let clock=BootstrapTestClock()
        lifecycle.onStop={ late.stop(); clock.replace([.init(wall:100,monotonic:60010)]) }
        lifecycle.onBegin={ lifecycle.triggerDrift(); late.acquire() }
        let composition=try offlineComposition(run,
            probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
            lifecycle:lifecycle,clock:clock,originals:originals)
        var cleanup:(any BootstrapCleanupOwner)?
        do { _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
        catch let error as BootstrapCleanupFailure { cleanup=error.cleanup }
        #expect(cleanup?.cleanupUncertain == true)
        #expect(late.live)
        #expect(lifecycle.stops == 1)
    }

    @Test func v1_review_pending_lifecycle_acquisition_is_observable_as_cleanup_uncertainty() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        let lifecycle=BootstrapBlockingLifecycle()
        let clock=BootstrapTestClock([.init(wall:100,monotonic:10),.init(wall:100,monotonic:10)]
            + Array(repeating:.init(wall:100,monotonic:10),count:50)
            + [.init(wall:100,monotonic:60010)])
        let composition=try offlineComposition(run,
            probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
            lifecycle:lifecycle,clock:clock,originals:originals)
        var cleanup:(any BootstrapCleanupOwner)?
        do { _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
        catch let error as BootstrapCleanupFailure { cleanup=error.cleanup }
        #expect(lifecycle.entered.wait(timeout:.now() + 1) == .success)
        #expect(cleanup?.cleanupUncertain == true)
        #expect(lifecycle.stops == 1)
        #expect(lifecycle.maximumConcurrent == 1)
        #expect(lifecycle.late.live)
        lifecycle.release.signal()
        #expect(lifecycle.finished.wait(timeout:.now() + 1) == .success)
    }

    @Test func v1_review_replayed_or_decreased_event_checkpoint_is_denied() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        func data(_ sequence:Int,_ eventSequence:Int) throws -> Data {
            try compositionHandoff(run,originals:originals,sequence:sequence) { value in
                var x=value, c=x["composition"] as! [String:Any], e=c["eventCheckpoint"] as! [String:Any]
                e["sequence"]=eventSequence; c["eventCheckpoint"]=e; x["composition"]=c; return x
            }
        }
        for next in [9,8] {
            let lifecycle=BootstrapLifecycleFake()
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:BootstrapProbeFake([try data(1,9),try data(2,next)]),
                lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals))
            #expect(throws:VMFailure.self) { _=try q.requireBrowserAdmission() }
            #expect(lifecycle.stops == 1)
        }
    }

    @Test func v1_review_legacy_manifest_denied_before_capture_or_lifecycle() throws {
        for run in [try BootstrapRunFixture(legacy:true).run,try BootstrapRunFixture(incomplete:true).run] {
            let originals=runtimeRows(), probe=BootstrapProbeFake([]), lifecycle=BootstrapLifecycleFake()
            #expect(throws:(any Error).self) {
                let composition=try offlineComposition(run,probe:probe,lifecycle:lifecycle,
                    clock:BootstrapTestClock(),originals:originals)
                _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition)
            }
            #expect(probe.requested.isEmpty)
            #expect(lifecycle.starts == 0)
        }
    }

    @Test func v1_review_original_lifecycle_drift_substitution_and_uncertain_cleanup_are_typed() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        do {
            let lifecycle=BootstrapLifecycleFake(); lifecycle.driftOnBegin=true
            let composition=try offlineComposition(run,
                probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
                lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals)
            #expect(throws:VMFailure.terminal) { _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
            // The first receipt was provisional while begin was unsettled.
            #expect(lifecycle.stops == 2)
        }
        do {
            let lifecycle=BootstrapLifecycleFake(), substitute=BootstrapLifecycleFake()
            lifecycle.returnedOwner=substitute
            let composition=try offlineComposition(run,
                probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
                lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals)
            #expect(throws:VMFailure.terminal) { _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
            #expect(lifecycle.stops == 1); #expect(substitute.stops == 1)
        }
        do {
            let lifecycle=BootstrapLifecycleFake(); lifecycle.beginError = .start; lifecycle.uncertain=true
            let composition=try offlineComposition(run,
                probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
                lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals)
            var cleanup:(any BootstrapCleanupOwner)?
            do { _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
            catch let error as BootstrapCleanupFailure { cleanup=error.cleanup }
            #expect(cleanup?.cleanupUncertain == true); #expect(lifecycle.stops == 1)
        }
    }

    @Test func v1_review_zero_shared_cleanup_budget_remains_typed() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        let lifecycle=BootstrapLifecycleFake(); lifecycle.beginError = .start
        // The host terminal decision (third sample, monotonic 10) starts the shared
        // end; it is already exhausted (60010) when the first stop is reserved.
        let clock=BootstrapTestClock([.init(wall:100,monotonic:10),.init(wall:100,monotonic:10),
                                      .init(wall:100,monotonic:10),.init(wall:100,monotonic:60010)])
        let composition=try offlineComposition(run,
            probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
            lifecycle:lifecycle,clock:clock,originals:originals)
        #expect(throws:BootstrapCleanupFailure.self) {
            _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition)
        }
        #expect(lifecycle.stops == 0)
    }

    @Test func v1_host_cleanup_budget_starts_at_terminal_decision() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        // Composition variant: a successful admission is routine and never starts the host end.
        do {
            let lifecycle=BootstrapLifecycleFake(), clock=BootstrapTestClock()
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals)]),
                lifecycle:lifecycle,clock:clock,originals:originals))
            #expect(q.cleanupEnd == nil)
            // A terminal decision 61000 ms after admission still gets the full window.
            let drift=10 + 61000
            clock.replace([.init(wall:100,monotonic:drift)])
            lifecycle.triggerDrift()
            #expect(q.cleanupEnd == drift + 60000)
            #expect(lifecycle.stops == 1)
            #expect(lifecycle.bounds.allSatisfy { $0 > 0 && $0 <= 60000 })
            #expect(!q.cleanupUncertain)
        }
        // Literal-wire variant: the same terminal-start rule.
        do {
            let lifecycle=BootstrapLifecycleFake(), clock=BootstrapTestClock()
            let q=try OfflineVMHost.bootstrapCheck(run:run,
                probe:BootstrapProbeFake([try handoff(run),try handoff(run,sequence:2)]),
                lifecycle:lifecycle,executables:try executableAuthority(run),clock:clock)
            #expect(q.cleanupEnd == nil)
            let drift=10 + 61000
            clock.replace([.init(wall:100,monotonic:drift)])
            lifecycle.triggerDrift()
            #expect(q.cleanupEnd == drift + 60000)
            #expect(lifecycle.stops == 1)
            #expect(lifecycle.bounds.allSatisfy { $0 > 0 && $0 <= 60000 })
        }
    }

    @Test func v1_review_population_substitution_and_member_drift_deny_before_effects() throws {
        let run=try BootstrapRunFixture().run, other=try BootstrapRunFixture().run, originals=runtimeRows()
        let foreign=try BootstrapPopulationFixture(other)
        let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals)]), lifecycle=BootstrapLifecycleFake()
        #expect(throws:(any Error).self) {
            _=try offlineComposition(run,probe:probe,lifecycle:lifecycle,clock:BootstrapTestClock(),
                originals:originals,population:foreign.authority)
        }
        #expect(probe.requested.isEmpty); #expect(lifecycle.starts == 0)

        let retained=try BootstrapPopulationFixture(run)
        let composition=try offlineComposition(run,probe:probe,lifecycle:lifecycle,clock:BootstrapTestClock(),
            originals:originals,population:retained.authority)
        try retained.driftFirst()
        #expect(throws:(any Error).self) { _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
        #expect(probe.requested.isEmpty); #expect(lifecycle.starts == 0)
    }

    @Test func v1_review_member_population_rechecked_at_current_and_effect_boundaries() throws {
        let originals=runtimeRows()
        do {
            let run=try BootstrapRunFixture().run, retained=try BootstrapPopulationFixture(run)
            let lifecycle=BootstrapLifecycleFake(), probe=BootstrapProbeFake([
                try compositionHandoff(run,originals:originals)])
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:probe,lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals,
                population:retained.authority))
            try retained.driftFirst()
            #expect(throws:VMFailure.admissionUnavailable) { _=try q.currentProofWithoutActivation() }
            #expect(lifecycle.stops == 1)
        }
        do {
            let run=try BootstrapRunFixture().run, retained=try BootstrapPopulationFixture(run)
            let lifecycle=BootstrapLifecycleFake(), probe=BootstrapProbeFake([
                try compositionHandoff(run,originals:originals),
                try compositionHandoff(run,originals:originals,sequence:2)])
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:probe,lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals,
                population:retained.authority))
            let activation=BootstrapActivationFake(); activation.handle.callback={ try retained.driftFirst() }
            #expect(throws:VMFailure.admissionUnavailable) { try q.activateBrowser(activation) }
            #expect(activation.handle.calls == 0); #expect(activation.handle.stops == 1)
            #expect(lifecycle.stops == 1)
        }
    }

    @Test func v1_review_event_owner_absent_late_or_foreign_is_denied_before_capture() throws {
        let run=try BootstrapRunFixture().run, other=try BootstrapRunFixture().run, originals=runtimeRows()
        let population=try BootstrapPopulationFixture(run).authority
        let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals)]), lifecycle=BootstrapLifecycleFake()
        #expect(throws:(any Error).self) {
            _=try OfflineVMHost.composeBootstrapV1(run:run,probe:probe,lifecycle:lifecycle,
                population:population,eventOwner:nil,clock:BootstrapTestClock(),originalRoleRuntime:originals,
                rolePolicyDigest:String(repeating:"d",count:64),epoch:1,generation:1,
                probeEpochDigest:String(repeating:"e",count:64),fixtureInventoryDigest:String(repeating:"f",count:64),
                proxyRuntimeID:String(repeating:"b",count:32))
        }
        let late=OfflineBootstrapEventOwner.pending(run:run,rolePolicyDigest:String(repeating:"d",count:64),
            epoch:1,generation:1,sourceID:String(repeating:"a",count:32),lostCount:0)
        let foreign=try OfflineVMHost.installBootstrapEvents(run:other,rolePolicyDigest:String(repeating:"d",count:64),
            epoch:1,generation:1,sourceID:String(repeating:"a",count:32),lostCount:0)
        for owner in [late,foreign] {
            #expect(throws:(any Error).self) {
                _=try OfflineVMHost.composeBootstrapV1(run:run,probe:probe,lifecycle:lifecycle,
                    population:population,eventOwner:owner,clock:BootstrapTestClock(),originalRoleRuntime:originals,
                    rolePolicyDigest:String(repeating:"d",count:64),epoch:1,generation:1,
                    probeEpochDigest:String(repeating:"e",count:64),fixtureInventoryDigest:String(repeating:"f",count:64),
                    proxyRuntimeID:String(repeating:"b",count:32))
            }
        }
        #expect(probe.requested.isEmpty); #expect(lifecycle.starts == 0)
    }

    @Test func v1_guest_handoff_matches_original_host_run_and_inventory() throws {
        let fixturePath = try #require(ProcessInfo.processInfo.environment["BOOTSTRAP_V1_HANDOFF_INPUT"])
        let exact = try Data(contentsOf:URL(fileURLWithPath:fixturePath))
        let envelope = try #require(try JSONSerialization.jsonObject(with:exact) as? [String:Any])
        let payload = try #require(envelope["payload"] as? [String:Any])
        let evidence = try #require(payload["composition"] as? [String:Any])
        let binding = try #require(evidence["binding"] as? [String:Any])
        let exactOriginals = try #require(evidence["roleRuntime"] as? [[String:Any]])
        let checkpoint = try #require(evidence["eventCheckpoint"] as? [String:Any])
        let roles = try #require(payload["roles"] as? [[String:Any]])
        let pins = Dictionary(uniqueKeysWithValues:(roles[0]["programs"] as! [[String:Any]]).map {
            ($0["path"] as! String,$0["sha256"] as! String) })
        let expectation = BootstrapCompositionExpectation(rolePolicyDigest:binding["rolePolicyDigest"] as! String,
            epoch:binding["epoch"] as! Int,generation:checkpoint["generation"] as! Int,
            probeEpochDigest:evidence["probeEpochDigest"] as! String,
            fixtureInventoryDigest:evidence["fixtureInventoryDigest"] as! String,
            eventSourceID:checkpoint["sourceIdentity"] as! String,
            proxyRuntimeID:evidence["proxyRuntimeId"] as! String,originalRoleRuntime:exactOriginals,
            profile:.networklessV1)
        let exactCapability=Data(repeating:7,count:32)
        let exactAuthority=try BootstrapExecutableAuthority.offlineLiteral(pins:pins)
        // The Python producer answered the shared test challenge (nonce 00..0f).
        #expect(payload["hostChallenge"] as? String == testHostChallenge)
        let exactChallenge=try BootstrapChallengeIssuer(nonces:BootstrapNonceFake())
            .issue(kind:.initial,at:ClockSample(wall:100,monotonic:10))
        #expect(throws:Never.self) {
            _ = try BootstrapHandoff.verify(data:exact,expectedRunID:payload["runId"] as! String,
                manifestIdentity:payload["manifestIdentity"] as! String,
                configIdentity:payload["configIdentity"] as! String,expiresAt:payload["expiresAt"] as! Int,
                capability:exactCapability,executables:exactAuthority,composition:expectation,
                challenge:exactChallenge)
        }
        let mutations:[([String:Any]) -> [String:Any]] = [
            { value in var x=value, c=x["composition"] as! [String:Any], b=c["binding"] as! [String:Any]; b["epoch"]=true; c["binding"]=b; x["composition"]=c; return x },
            { value in var x=value, c=x["composition"] as! [String:Any], e=c["eventCheckpoint"] as! [String:Any]; e["generation"]=2; c["eventCheckpoint"]=e; x["composition"]=c; return x },
            { value in var x=value, c=x["composition"] as! [String:Any]; c["unknown"]=0; x["composition"]=c; return x },
            { value in var x=value, c=x["composition"] as! [String:Any], r=c["roleRuntime"] as! [[String:Any]]; r[0]["inheritedFDs"]=[0,1,2,3,true]; c["roleRuntime"]=r; x["composition"]=c; return x },
        ]
        for mutation in mutations {
            let vector=try resignV2(mutation(payload),capability:exactCapability)
            #expect(throws:VMFailure.admissionUnavailable) {
                _ = try BootstrapHandoff.verify(data:vector,expectedRunID:payload["runId"] as! String,
                    manifestIdentity:payload["manifestIdentity"] as! String,
                    configIdentity:payload["configIdentity"] as! String,expiresAt:payload["expiresAt"] as! Int,
                    capability:exactCapability,executables:exactAuthority,composition:expectation,
                challenge:exactChallenge)
            }
        }
        var noncanonical=exact; noncanonical.append(0x0a)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try BootstrapHandoff.verify(data:noncanonical,
            expectedRunID:payload["runId"] as! String,manifestIdentity:payload["manifestIdentity"] as! String,
            configIdentity:payload["configIdentity"] as! String,expiresAt:payload["expiresAt"] as! Int,
            capability:exactCapability,executables:exactAuthority,composition:expectation,
                challenge:exactChallenge) }
        var badMAC=envelope; badMAC["mac"]=String(repeating:"0",count:64)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try BootstrapHandoff.verify(data:try canonical(badMAC),
            expectedRunID:payload["runId"] as! String,manifestIdentity:payload["manifestIdentity"] as! String,
            configIdentity:payload["configIdentity"] as! String,expiresAt:payload["expiresAt"] as! Int,
            capability:exactCapability,executables:exactAuthority,composition:expectation,
                challenge:exactChallenge) }
        let run = try BootstrapRunFixture().run, originals = runtimeRows()
        let probe = BootstrapProbeFake([try compositionHandoff(run,originals:originals)])
        let lifecycle = BootstrapLifecycleFake(), clock = BootstrapTestClock()
        let composition = try offlineComposition(run,probe:probe,lifecycle:lifecycle,clock:clock,originals:originals)
        let qualification = try OfflineVMHost.bootstrapCheck(run:run,composition:composition)
        let proof = try qualification.currentProofWithoutActivation()
        #expect(proof.runID == run.binding.runID)
        #expect(proof.manifestIdentity == run.appliance.manifest.digest)
        #expect(lifecycle.starts == 1)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
        #expect(probe.requested.count == 1); #expect(lifecycle.starts == 1)
    }

    @Test func v1_wrong_epoch_generation_runtime_or_fixture_denied() throws {
        let run = try BootstrapRunFixture().run, originals = runtimeRows()
        let mutations:[([String:Any]) -> [String:Any]] = [
            { value in var x=value; var c=x["composition"] as! [String:Any]; var b=c["binding"] as! [String:Any]; b["epoch"]=2; c["binding"]=b; x["composition"]=c; return x },
            { value in var x=value; var c=x["composition"] as! [String:Any]; var e=c["eventCheckpoint"] as! [String:Any]; e["generation"]=2; c["eventCheckpoint"]=e; x["composition"]=c; return x },
            { value in var x=value; var c=x["composition"] as! [String:Any]; c["fixtureInventoryDigest"]=String(repeating:"0",count:64); x["composition"]=c; return x },
            { value in var x=value; var c=x["composition"] as! [String:Any]; var r=c["roleRuntime"] as! [[String:Any]]; r[0]["childId"]=String(repeating:"0",count:32); c["roleRuntime"]=r; x["composition"]=c; return x },
        ]
        for mutation in mutations {
            let probe = BootstrapProbeFake([try compositionHandoff(run,originals:originals,mutate:mutation)])
            let lifecycle=BootstrapLifecycleFake(), clock=BootstrapTestClock()
            let composition=try offlineComposition(run,probe:probe,lifecycle:lifecycle,clock:clock,originals:originals)
            #expect(throws:VMFailure.admissionUnavailable) { _ = try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
        }
    }

    @Test func v1_current_descriptor_provenance_and_lifecycle_required() throws {
        let run = try BootstrapRunFixture().run, originals = runtimeRows()
        for variant in 0...2 {
            let data = try compositionHandoff(run,originals:originals) { value in
                var x=value, c=x["composition"] as! [String:Any], rows=c["roleRuntime"] as! [[String:Any]]
                if variant == 0 { rows[3]["lifecycle"]="WAITING" }
                if variant == 1 { rows[3]["childId"]=String(repeating:"e",count:32) }
                if variant == 2 { var fds=rows[3]["currentFDs"] as! [[String:Any]]; fds[5]["ownerId"]=String(repeating:"e",count:32); rows[3]["currentFDs"]=fds }
                c["roleRuntime"]=rows; x["composition"]=c; return x
            }
            let probe=BootstrapProbeFake([data]), lifecycle=BootstrapLifecycleFake(), clock=BootstrapTestClock()
            let composition=try offlineComposition(run,probe:probe,lifecycle:lifecycle,clock:clock,originals:originals)
            #expect(throws:VMFailure.admissionUnavailable) { _ = try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
        }
    }

    @Test func v1_initial_event_owner_precedes_snapshot() throws {
        let run = try BootstrapRunFixture().run, originals = runtimeRows(), lifecycle=BootstrapLifecycleFake()
        let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals)]), clock=BootstrapTestClock()
        let composition=try offlineComposition(run,probe:probe,lifecycle:lifecycle,clock:clock,originals:originals)
        probe.onCapture = { #expect(composition.eventOwnerOwnsActiveCapture) }
        _ = try OfflineVMHost.bootstrapCheck(run:run,composition:composition)
    }

    @Test func v1_late_capture_cleanup_remains_typed() throws {
        let run = try BootstrapRunFixture().run, originals = runtimeRows()
        let foreignProbe=BootstrapProbeFake([try compositionHandoff(run,originals:originals)])
        let foreign=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
            probe:foreignProbe,lifecycle:BootstrapLifecycleFake(),clock:BootstrapTestClock(),originals:originals))
        let initial=BootstrapProbeFake([try compositionHandoff(run,originals:originals),
                                        try compositionHandoff(run,originals:originals,sequence:2)])
        let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
            probe:initial,lifecycle:BootstrapLifecycleFake(),clock:BootstrapTestClock(),originals:originals))
        initial.onCapture = { throw BootstrapCleanupFailure(cleanup:foreign) }
        #expect(throws:BootstrapCleanupFailure.self) { _ = try q.requireBrowserAdmission() }
        #expect(q.cleanupUncertain)
    }

    @Test func v1_effect_boundary_grant_expiry_cancel_denied() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows(), lifecycle=BootstrapLifecycleFake()
        let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals),try compositionHandoff(run,originals:originals,sequence:2)])
        let clock=BootstrapTestClock(Array(repeating:.init(wall:100,monotonic:10),count:12))
        let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,probe:probe,lifecycle:lifecycle,clock:clock,originals:originals))
        let activation=BootstrapActivationFake(); activation.handle.callback={ lifecycle.triggerDrift() }
        #expect(throws:VMFailure.self) { try q.activateBrowser(activation) }
        #expect(activation.handle.calls == 0)
        #expect(activation.handle.stops >= 1)
    }

    @Test func v1_native_descriptor_or_delivery_fence_unavailable_stays_denied() throws {
        let run=try BootstrapRunFixture().run, originals=runtimeRows(), lifecycle=BootstrapLifecycleFake(), clock=BootstrapTestClock()
        let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals)])
        let composition=try offlineComposition(run,probe:probe,lifecycle:lifecycle,clock:clock,originals:originals)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try VMHost.bootstrapCheck(run:run,composition:composition) }
        #expect(probe.requested.isEmpty); #expect(lifecycle.starts == 0)
    }

    // Stage 2 Task 14b (scan X32): the native commands never run through execute, and the old five-argument shape is usage.
    @Test func v1_cli_missing_native_prerequisites_has_zero_effects() throws {
        var effects=0
        let command=try HostDispatch.parse(["bootstrap-check","--manifest","/signed/m","--release","/signed/r","--readback","/signed/b"])
        #expect(command == .bootstrapCheck)
        #expect(throws:VMFailure.unavailable) { _ = try HostDispatch.execute(command) { _,_,_,_,_ in effects += 1; return [] } }
        #expect(effects == 0)
        #expect(throws:VMFailure.usage) { _ = try HostDispatch.bootstrapInvocation(["bootstrap-check","--manifest","/signed/m","--release","/signed/r"]) }
        #expect(throws:VMFailure.usage) { _ = try HostDispatch.parse(["bootstrap-check","--manifest","/signed/m","--release","/signed/r"]) }
        #expect(effects == 0)
    }
    @Test func v1_current_role_inventory_is_not_inherited_fd_list() throws {
        let rows = runtimeRows()
        #expect(throws:Never.self) { try BootstrapHandoff.validateRoleRuntimeV1(rows,originals:rows,generation:1) }
        var missing = rows; var proxy = missing[3]["currentFDs"] as! [[String:Any]]
        proxy.removeLast(); missing[3]["currentFDs"] = proxy
        #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(missing,originals:rows,generation:1) }
    }
    @Test func v1_service_lifecycle_unknown_runtime_fd_denied() throws {
        let rows = runtimeRows()
        var waiting = rows; waiting[3]["lifecycle"] = "WAITING"
        #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(waiting,originals:rows,generation:1) }
        var unknown = rows; var fds = unknown[3]["currentFDs"] as! [[String:Any]]
        fds.append(["fd":9,"kind":"RUNTIME_INTERNAL","device":"9","inode":"901","flags":0,
                    "ownerId":String(repeating:"e",count:32),"acquiredGeneration":1]); unknown[3]["currentFDs"] = fds
        #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(unknown,originals:unknown,generation:1) }
    }
    @Test func v1_runtime_original_identity_primitive_and_completeness_required() throws {
        let rows = runtimeRows()
        for key in ["childId","pipeId","lifecycle","extra"] {
            var changed = rows; changed[3][key] = "WAITING"
            #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:rows,generation:1) }
        }
        let mutations:[(String,Any)] = [("fd",true),("fd",4096),("fd",4),("kind","PROXY_LISTENER"),("device","01"),
            ("inode","18446744073709551616"),("flags",true),("flags",-1),("flags",NSNumber(value:1.5)),("ownerId",String(repeating:"0",count:32)),
            ("acquiredGeneration",0),("acquiredGeneration",2),("extra",0)]
        for (key,value) in mutations {
            var changed = rows, fds = rows[3]["currentFDs"] as! [[String:Any]]
            fds[0][key] = value; changed[3]["currentFDs"] = fds
            #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:rows,generation:1) }
            if key != "ownerId" {
                #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1) }
            }
        }
        for variant in 0...3 {
            var changed = rows, fds = rows[3]["currentFDs"] as! [[String:Any]]
            switch variant {
            case 0: fds.append(fds.last!)
            case 1: fds.reverse()
            case 2: fds.remove(at:3)
            default: var listener = fds.last!; listener["fd"] = 9; listener["inode"] = "901"; listener["ownerId"] = String(repeating:"e",count:32); fds.append(listener)
            }
            changed[3]["currentFDs"] = fds
            #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1) }
        }
        var inherited = rows; inherited[3]["inheritedFDs"] = [0,1,2,3,true]
        #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(inherited,originals:inherited,generation:1) }
    }
    @Test func v1_service_role_facts_preserve_legacy_waiting_and_confinement_checks() throws {
        let payload = try pythonFixture(), originals = runtimeRows(), runID = payload["runId"] as! String
        let roles = payload["roles"] as! [[String:Any]]
        #expect(throws:Never.self) { try BootstrapHandoff.validateRolesV2(roles,runID:runID,programPins:pythonProgramPins,runtime:originals,originals:originals,generation:1) }
        for (key,value) in [("waiting",false as Any),("noNewPrivs",0),("seccomp",0),("uids",[0,0,0])] {
            var changed = roles; changed[3][key] = value
            #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRolesV2(changed,runID:runID,programPins:pythonProgramPins,runtime:originals,originals:originals,generation:1) }
        }
        let run = try BootstrapRunFixture().run
        let data = try handoff(run) { payload in
            var changed = payload, rows = payload["roles"] as! [[String:Any]]
            rows[0]["waiting"] = false; rows[3]["waiting"] = false; changed["roles"] = rows; return changed
        }
        #expect(throws:VMFailure.admissionUnavailable) {
            _ = try OfflineVMHost.bootstrapCheck(run:run,probe:BootstrapProbeFake([data]),lifecycle:BootstrapLifecycleFake(),executables:executableAuthority(run),clock:BootstrapTestClock())
        }
    }
    @Test func v1_runtime_proxy_caps_and_original_pipe_directions() throws {
        var rows = runtimeRows(), fds = Array((rows[3]["currentFDs"] as! [[String:Any]]).prefix(5))
        let kinds = ["PROXY_LISTENER","PROXY_STOP_SELECTOR"] + Array(repeating:"PROXY_ACCEPTED_STREAM",count:16)
            + Array(repeating:"PROXY_VSOCK_STREAM",count:16) + Array(repeating:"PROXY_CONNECT_SELECTOR",count:16)
        for (index,kind) in kinds.enumerated() {
            fds.append(["fd":index+5,"kind":kind,"device":"9","inode":String(1000+index),"flags":2,
                        "ownerId":String(format:"%032x",1000+index),"acquiredGeneration":1])
        }
        rows[3]["currentFDs"] = fds
        #expect(throws:Never.self) { try BootstrapHandoff.validateRoleRuntimeV1(rows,originals:rows,generation:1) }
        var extra = fds.last!; extra["fd"] = 55; extra["inode"] = "9999"; extra["ownerId"] = String(repeating:"a",count:32)
        var excess = rows; excess[3]["currentFDs"] = fds + [extra]
        #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(excess,originals:excess,generation:1) }
        for index in [3,4] {
            var changed = rows, modified = fds; modified[index]["flags"] = index == 3 ? 1:0; changed[3]["currentFDs"] = modified
            #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1) }
        }
        var changed = rows, modified = fds; modified[4]["inode"] = modified[3]["inode"]; changed[3]["currentFDs"] = modified
        #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1) }
    }
    private func selectorRuntimeRows(sharedInode:Bool = true) -> [[String:Any]] {
        var rows = runtimeRows(), fds = Array((rows[3]["currentFDs"] as! [[String:Any]]).prefix(5))
        // Distinct epoll selectors may share one anonymous inode. That is an
        // unreviewed kernel fact here, not a reference record (compA M-3); selector
        // provenance is the guest's tfd: bracket (E4, C5). These literal
        // observations create no native selector or provenance.
        let extras:[(String,String,String)] = [
            ("PROXY_LISTENER","9","900"), ("PROXY_STOP_SELECTOR","16","1066"),
            ("PROXY_ACCEPTED_STREAM","9","901"), ("PROXY_VSOCK_STREAM","9","902"),
            ("PROXY_CONNECT_SELECTOR","16",sharedInode ? "1066":"1067")]
        for (index,extra) in extras.enumerated() {
            fds.append(["fd":index+5,"kind":extra.0,"device":extra.1,"inode":extra.2,"flags":2,
                        "ownerId":String(format:"%032x",500+index),"acquiredGeneration":1])
        }
        rows[3]["currentFDs"] = fds; return rows
    }
    @Test func v1_runtime_row_divergence_vectors_match_python() throws {
        // compB M-2 and the T10 Python/Swift runtime-row divergences (P12): the Python
        // producer appends one shared vector set after the eight envelope strings of
        // the composition invalid fixture, and both languages reject every vector.
        let path = try #require(ProcessInfo.processInfo.environment["BOOTSTRAP_V1_HANDOFF_INPUT"])
        #expect(path.hasSuffix(".bootstrap-v1.json"))
        let invalidPath = String(path.dropLast(".json".count)) + ".invalid.json"
        let all = try #require(try JSONSerialization.jsonObject(
            with:Data(contentsOf:URL(fileURLWithPath:invalidPath))) as? [Any])
        let vectors = all.compactMap { $0 as? [String:Any] }
        #expect(all.prefix(8).allSatisfy { $0 is String })
        #expect(all.count == 8 + vectors.count)
        #expect(vectors.compactMap { $0["id"] as? String } == [
            "controller_null_command_above_fd4","proxy_null_result_above_fd4","proxy_command_above_fd4",
            "vsock_without_accepted","connect_selector_without_accepted","duplicate_device_inode",
            "selector_aliases_socket","waiting_role_extra_fd","differs_from_originals"])
        let valid = try #require(try JSONSerialization.jsonObject(
            with:Data(contentsOf:URL(fileURLWithPath:path))) as? [String:Any])
        let payload = try #require(valid["payload"] as? [String:Any])
        let composition = try #require(payload["composition"] as? [String:Any])
        let fixture = try #require(composition["roleRuntime"] as? [[String:Any]])
        #expect(throws:Never.self) { try BootstrapHandoff.validateRoleRuntimeV1(fixture,originals:fixture,generation:1) }
        for vector in vectors {
            let id = try #require(vector["id"] as? String)
            let runtime = try #require(vector["roleRuntime"] as? [[String:Any]])
            let mode = try #require(vector["originals"] as? String)
            #expect(mode == "SELF" || mode == "FIXTURE", "\(id)")
            #expect(throws:VMFailure.admissionUnavailable, "\(id)") {
                try BootstrapHandoff.validateRoleRuntimeV1(runtime,originals:mode == "SELF" ? runtime:fixture,generation:1)
            }
            if mode == "FIXTURE" {
                // Structurally valid: only the retained original comparison rejects it.
                #expect(throws:Never.self, "\(id)") {
                    try BootstrapHandoff.validateRoleRuntimeV1(runtime,originals:runtime,generation:1)
                }
            }
        }
    }
    // Stage 2 Task 7 (contract S10, S2-D11 A; scan X35). Node rows above FD4 as (fd, kind, device, inode, flags).
    // The two anonymous-inode rows share the one singleton anon inode and the two pipe rows are one pipe's two ends,
    // as Linux shows them. The profiles here are test data, never measured values.
    private static let nodeTestRows:[(Int,String,String,String,Int)] = [
        (5,"NODE_EPOLL","14","1",0o2000002),(6,"NODE_EVENTFD","14","1",0o2004002),
        (7,"NODE_PIPE_READ","13","70",0o2004000),(8,"NODE_PIPE_WRITE","13","70",0o2004001)]
    private func nodeRuntimeRows(_ index:Int,_ extras:[(Int,String,String,String,Int)]) -> [[String:Any]] {
        var rows = runtimeRows(), fds = rows[index]["currentFDs"] as! [[String:Any]]
        for (fd,kind,device,inode,flags) in extras {
            fds.append(["fd":fd,"kind":kind,"device":device,"inode":inode,"flags":flags,
                        "ownerId":String(format:"%032x",0xd00 + fd),"acquiredGeneration":1])
        }
        rows[index]["currentFDs"] = fds; return rows
    }
    private func nodeProfiles(_ role:String,_ rows:[(Int,String,String,String,Int)]) -> [(role:String,rows:[BootstrapHandoff.NodeRuntimeRow])] {
        BootstrapHandoff.nodeRuntimeProfiles.map { entry in
            (role:entry.role, rows:entry.role == role ? rows.map { BootstrapHandoff.NodeRuntimeRow(fd:$0.0,kind:$0.1,flags:$0.4) } : [])
        }
    }
    @Test func v1_node_profile_vectors_match_python() throws {
        // S10 (scan X35): the host's compiled Node profile table and kind vocabulary equal the Python producer's
        // export (NODE_PROFILE_INPUT), as the role table's filter digests do. Phase 1: every profile is empty.
        let path = try #require(ProcessInfo.processInfo.environment["NODE_PROFILE_INPUT"])
        let value = try #require(try JSONSerialization.jsonObject(
            with:Data(contentsOf:URL(fileURLWithPath:path))) as? [String:Any])
        #expect(Set(value.keys) == ["version","kinds","profiles"])
        #expect((value["version"] as? NSNumber)?.intValue == 1)
        let kinds = try #require(value["kinds"] as? [String])
        #expect(kinds == BootstrapHandoff.nodeRuntimeKinds)
        #expect(kinds == ["NODE_EPOLL","NODE_EVENTFD","NODE_PIPE_READ","NODE_PIPE_WRITE","NODE_SIGNALFD","NODE_TIMERFD"])
        var pythonTable:[(String,[BootstrapHandoff.NodeRuntimeRow])] = []
        for profile in try #require(value["profiles"] as? [[String:Any]]) {
            #expect(Set(profile.keys) == ["role","rows"])
            var rows:[BootstrapHandoff.NodeRuntimeRow] = []
            for row in try #require(profile["rows"] as? [[String:Any]]) {
                #expect(Set(row.keys) == ["fd","kind","flags"])
                rows.append(BootstrapHandoff.NodeRuntimeRow(fd:try #require((row["fd"] as? NSNumber)?.intValue),
                    kind:try #require(row["kind"] as? String),flags:try #require((row["flags"] as? NSNumber)?.intValue)))
            }
            pythonTable.append((try #require(profile["role"] as? String),rows))
        }
        let swiftTable = BootstrapHandoff.nodeRuntimeProfiles
        #expect(pythonTable.map { $0.0 } == swiftTable.map { $0.role })
        #expect(pythonTable.map { $0.1 } == swiftTable.map { $0.rows })
        #expect(swiftTable.map { $0.role } == ["CONTROLLER","BROWSER","VERIFIER"])
        #expect(swiftTable.allSatisfy { $0.rows.isEmpty })
        // S2-R25 (M1): the compiled table is well formed: every row's fd above 4 and at most 4095, in strictly
        // ascending order, of a Node kind, with non-negative flags. The Python export passes the same check
        // (confinement_test node_profile_table_problems), and the two are equal above.
        for entry in swiftTable {
            let fds = entry.rows.map { $0.fd }
            #expect(fds == fds.sorted() && Set(fds).count == fds.count, "\(entry.role)")
            #expect(entry.rows.allSatisfy { $0.fd > 4 && $0.fd <= 4095 && $0.flags >= 0
                && BootstrapHandoff.nodeRuntimeKinds.contains($0.kind) }, "\(entry.role)")
        }
    }
    // Stage 2 Task 9 (S2-R1 scan X4, contract S1): the composition (v2) probe rows under NETWORKLESS_V1 against the
    // Python producer's rows and named invalid vectors (RECEIVER_ROWS_INPUT); the v1 literal wire keeps four keys.
    @Test func v1_receiver_rows_vectors_match_python() throws {
        let path = try #require(ProcessInfo.processInfo.environment["RECEIVER_ROWS_INPUT"])
        let value = try #require(try JSONSerialization.jsonObject(
            with:Data(contentsOf:URL(fileURLWithPath:path))) as? [String:Any])
        #expect(Set(value.keys) == ["version","profile","identifiers","attested","composition","literal","invalid"])
        #expect((value["version"] as? NSNumber)?.intValue == 1)
        let profileName = try #require(value["profile"] as? String)
        let profile = try #require(BootstrapGateProfile(rawValue:profileName))
        #expect(profile == .networklessV1)
        #expect(try #require(value["identifiers"] as? [String]) == BootstrapProbeID.allCases.map(\.rawValue))
        let attested = try #require(value["attested"] as? [String])
        #expect(attested.count == 8)
        #expect(Set(attested) == Set(profile.attestedProbeIDs.map(\.rawValue)))
        let composition = try #require(value["composition"] as? [Any])
        let literal = try #require(value["literal"] as? [Any])
        #expect(throws:Never.self) { try BootstrapHandoff.validateProbes(composition,profile:profile) }
        #expect(throws:Never.self) { try BootstrapHandoff.validateProbes(literal,profile:nil) }
        #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateProbes(literal,profile:profile) }
        #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateProbes(composition,profile:nil) }
        let invalid = try #require(value["invalid"] as? [[String:Any]])
        #expect(invalid.map { $0["id"] as? String } == ["ip-numeric-count","ip-counted-basis","ip-basis-missing",
            "ip-basis-lowercase","ip-basis-null","vsock-no-network-device","vsock-no-network-device-number",
            "vsock-null-count","positive-attested","positive-zero","count-boolean","extra-key"])
        for vector in invalid {
            let rows = try #require(vector["rows"] as? [Any])
            #expect(throws:VMFailure.admissionUnavailable, "\(vector["id"] ?? "")") {
                try BootstrapHandoff.validateProbes(rows,profile:profile) }
        }
    }

    @Test func composition_ip_rows_require_null_count_and_basis_and_vsock_rows_stay_counted() throws {
        let profile = BootstrapGateProfile.networklessV1
        func rows(_ id:BootstrapProbeID? = nil, _ change:(inout [String:Any]) -> Void = { _ in }) -> [Any] {
            BootstrapProbeID.allCases.map { probe in
                let attested = profile.attestedProbeIDs.contains(probe), positive = probe == .proxyVsockControl
                var row:[String:Any] = ["attempted":true,"identifier":probe.rawValue,
                    "outcome":positive ? "ALLOWED":"DENIED",
                    "ownedReceiverCount":attested ? NSNull() as Any : NSNumber(value:positive ? 1:0) as Any,
                    "receiverBasis":attested ? "NO_NETWORK_DEVICE":"COUNTED"]
                if probe == id { change(&row) }
                return row
            }
        }
        #expect(throws:Never.self) { try BootstrapHandoff.validateProbes(rows(),profile:profile) }
        #expect(profile.attestedProbeIDs.count == 8)
        // A number for an attested IP row is refused, whatever basis it carries; so is a missing or other basis.
        let numeric:[(inout [String:Any]) -> Void] = [
            { $0["ownedReceiverCount"] = NSNumber(value:0) },
            { $0["ownedReceiverCount"] = NSNumber(value:0); $0["receiverBasis"] = "COUNTED" },
            { $0["receiverBasis"] = "COUNTED" },
            { $0.removeValue(forKey:"receiverBasis") },
            { $0["receiverBasis"] = "no_network_device" },
            { $0["receiverBasis"] = NSNull() },
        ]
        for id in profile.attestedProbeIDs { for change in numeric {
            #expect(throws:VMFailure.admissionUnavailable, "\(id)") {
                try BootstrapHandoff.validateProbes(rows(id,change),profile:profile) } } }
        // NO_NETWORK_DEVICE is refused for every counted row, with a null count or with its number.
        let attestedBasis:[(inout [String:Any]) -> Void] = [
            { $0["receiverBasis"] = "NO_NETWORK_DEVICE"; $0["ownedReceiverCount"] = NSNull() },
            { $0["receiverBasis"] = "NO_NETWORK_DEVICE" },
            { $0["ownedReceiverCount"] = NSNull() },
        ]
        for id in BootstrapProbeID.allCases where !profile.attestedProbeIDs.contains(id) { for change in attestedBasis {
            #expect(throws:VMFailure.admissionUnavailable, "\(id)") {
                try BootstrapHandoff.validateProbes(rows(id,change),profile:profile) } } }
        // The full composition verifier applies the same rows, re-signed (BOOTSTRAP_V1_HANDOFF_INPUT is the v2 vector).
        let run = try BootstrapRunFixture().run, originals = runtimeRows()
        func mutated(_ id:String, _ change:@escaping (inout [String:Any]) -> Void) throws -> Data {
            try compositionHandoff(run,originals:originals) { value in
                var x = value
                var probes = x["probes"] as! [[String:Any]]
                let index = probes.firstIndex { $0["identifier"] as? String == id }!
                change(&probes[index]); x["probes"] = probes; return x }
        }
        let challenge = { try BootstrapChallengeIssuer(nonces:BootstrapNonceFake()).issue(kind:.initial,at:ClockSample(wall:100,monotonic:10)) }
        #expect(throws:Never.self) {
            _ = try self.verifyComposition(run,try self.compositionHandoff(run,originals:originals),originals:originals,challenge:try challenge()) }
        for (id,change) in [("BROWSER_IPV4_TCP",numeric[0]),("BROWSER_VSOCK",attestedBasis[0])] as [(String,(inout [String:Any]) -> Void)] {
            let data = try mutated(id,change)
            #expect(throws:VMFailure.admissionUnavailable, "\(id)") {
                _ = try self.verifyComposition(run,data,originals:originals,challenge:try challenge()) }
        }
    }

    @Test func v1_node_rows_for_unknown_kind_or_wrong_role_denied() throws {
        let rows = runtimeRows()
        #expect(throws:Never.self) { try BootstrapHandoff.validateRoleRuntimeV1(rows,originals:rows,generation:1) }
        // The compiled (empty) table: no role, PROXY included, holds any Node or unknown kind above FD4.
        for index in 0...3 {
            for kind in BootstrapHandoff.nodeRuntimeKinds + ["NODE_INOTIFY","RUNTIME_INTERNAL"] {
                let changed = nodeRuntimeRows(index,[(index == 3 ? 9:5,kind,"14","1",0o2000002)])
                #expect(throws:VMFailure.admissionUnavailable, "role \(index) \(kind)") {
                    try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1) }
            }
        }
        // A CONTROLLER profile admits its exact row for CONTROLLER only: never for another Node role or PROXY.
        let epoll = Array(Self.nodeTestRows.prefix(1)), profiles = nodeProfiles("CONTROLLER",epoll)
        let admitted = nodeRuntimeRows(0,epoll)
        #expect(throws:Never.self) {
            try BootstrapHandoff.validateRoleRuntimeV1(admitted,originals:admitted,generation:1,nodeProfiles:profiles) }
        for index in [1,2,3] {
            let changed = nodeRuntimeRows(index,[(index == 3 ? 9:5,"NODE_EPOLL","14","1",0o2000002)])
            #expect(throws:VMFailure.admissionUnavailable, "role \(index)") {
                try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1,nodeProfiles:profiles) }
        }
        // A profile row of a kind outside the vocabulary, and a PROXY entry, admit nothing.
        let unknown = [(5,"NODE_INOTIFY","14","1",0o2000002)], unknownRows = nodeRuntimeRows(0,unknown)
        #expect(throws:VMFailure.admissionUnavailable) {
            try BootstrapHandoff.validateRoleRuntimeV1(unknownRows,originals:unknownRows,generation:1,
                                                       nodeProfiles:nodeProfiles("CONTROLLER",unknown)) }
        let proxyRows = nodeRuntimeRows(3,[(9,"NODE_EPOLL","14","1",0o2000002)])
        let proxyProfile:[(role:String,rows:[BootstrapHandoff.NodeRuntimeRow])] = BootstrapHandoff.nodeRuntimeProfiles
            + [(role:"PROXY",rows:[BootstrapHandoff.NodeRuntimeRow(fd:9,kind:"NODE_EPOLL",flags:0o2000002)])]
        #expect(throws:VMFailure.admissionUnavailable) {
            try BootstrapHandoff.validateRoleRuntimeV1(proxyRows,originals:proxyRows,generation:1,nodeProfiles:proxyProfile) }
        // A PROXY kind above FD4 stays PROXY's, whatever a Node role's profile says.
        let listener = [(5,"PROXY_LISTENER","9","905",2)], listenerRows = nodeRuntimeRows(0,listener)
        #expect(throws:VMFailure.admissionUnavailable) {
            try BootstrapHandoff.validateRoleRuntimeV1(listenerRows,originals:listenerRows,generation:1,
                                                       nodeProfiles:nodeProfiles("CONTROLLER",listener)) }
        // S2-R25 (M1): above FD4 a Node role holds only Node kinds, whatever its table says (the guest twin's rule).
        for (index,role) in ["CONTROLLER","BROWSER","VERIFIER"].enumerated() {
            for extra in [(5,"NULL","9","905",2),(5,"COMMAND","9","905",0),(5,"RESULT","9","905",1)] {
                let changed = nodeRuntimeRows(index,[extra])
                #expect(throws:VMFailure.admissionUnavailable, "\(role) \(extra.1)") {
                    try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1,
                                                               nodeProfiles:nodeProfiles(role,[extra])) }
            }
        }
    }
    @Test func v1_node_profile_one_anon_inode_and_one_end_per_pipe_inode() throws {
        // S2-R25 (a): every anonymous-inode Node row is Linux 6.8's one singleton anon inode. (b): a pipe inode
        // carries at most one read row and one write row. Pairing a read row with a write row on one inode is
        // Task 23's decision from M12 (S2-R25 (c)), so two distinct pipes stay admitted here.
        for (index,role) in ["CONTROLLER","BROWSER","VERIFIER"].enumerated() {
            let anon:[(Int,String,String,String,Int)] = [(5,"NODE_EPOLL","14","1",0o2000002),
                (6,"NODE_EVENTFD","14","1",0o2004002),(7,"NODE_TIMERFD","14","1",0o2004002)]
            let same = nodeRuntimeRows(index,anon), profiles = nodeProfiles(role,anon)
            #expect(throws:Never.self, "\(role)") {
                try BootstrapHandoff.validateRoleRuntimeV1(same,originals:same,generation:1,nodeProfiles:profiles) }
            var otherInode = anon; otherInode[1].3 = "2"
            var otherDevice = anon; otherDevice[2].2 = "15"
            for (name,rows) in [("another inode",otherInode),("another device",otherDevice)] {
                let changed = nodeRuntimeRows(index,rows)
                #expect(throws:VMFailure.admissionUnavailable, "\(role) \(name)") {
                    try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1,nodeProfiles:profiles) }
            }
            for (kind,flags) in [("NODE_PIPE_READ",0o2004000),("NODE_PIPE_WRITE",0o2004001)] {
                let twoPipes = [(7,kind,"13","70",flags),(8,kind,"13","71",flags)], admitted = nodeRuntimeRows(index,twoPipes)
                #expect(throws:Never.self, "\(role) \(kind) two pipes") {
                    try BootstrapHandoff.validateRoleRuntimeV1(admitted,originals:admitted,generation:1,
                                                               nodeProfiles:nodeProfiles(role,twoPipes)) }
                let onePipe = [(7,kind,"13","70",flags),(8,kind,"13","70",flags)], changed = nodeRuntimeRows(index,onePipe)
                #expect(throws:VMFailure.admissionUnavailable, "\(role) \(kind) twice on one pipe") {
                    try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1,
                                                               nodeProfiles:nodeProfiles(role,onePipe)) }
            }
        }
    }
    @Test func v1_node_profile_rows_exact_in_order_flags_count_and_identity_class() throws {
        let base = Self.nodeTestRows
        for (index,role) in ["CONTROLLER","BROWSER","VERIFIER"].enumerated() {
            let profiles = nodeProfiles(role,base), exact = nodeRuntimeRows(index,base)
            #expect(throws:Never.self, "\(role)") {
                try BootstrapHandoff.validateRoleRuntimeV1(exact,originals:exact,generation:1,nodeProfiles:profiles) }
            var reordered = base; reordered[0] = (5,base[1].1,base[1].2,base[1].3,base[1].4)
            reordered[1] = (6,base[0].1,base[0].2,base[0].3,base[0].4)
            var flags = base; flags[1].4 = 0o2000002
            // runtimeRows() gives the inherited FD3 and FD4 pipes device "1", inodes index*100+4 and index*100+5.
            var aliasCommand = base; aliasCommand[0].2 = "1"; aliasCommand[0].3 = String(index * 100 + 4)
            var aliasResult = base; aliasResult[2].2 = "1"; aliasResult[2].3 = String(index * 100 + 5)
            var anonOnPipe = base; anonOnPipe[1].2 = "13"; anonOnPipe[1].3 = "70"
            var pipeOnAnon = base; pipeOnAnon[3].2 = "14"; pipeOnAnon[3].3 = "1"
            let cases:[(String,[(Int,String,String,String,Int)])] = [
                ("reordered",reordered),("missing",Array(base.prefix(3))),
                ("extra",base + [(9,"NODE_TIMERFD","14","1",0o2004002)]),("flags",flags),
                ("anonymous aliases FD3",aliasCommand),("pipe aliases FD4",aliasResult),
                ("anonymous on the pipe inode",anonOnPipe),("pipe on the anon inode",pipeOnAnon)]
            for (name,extras) in cases {
                let changed = nodeRuntimeRows(index,extras)
                #expect(throws:VMFailure.admissionUnavailable, "\(role) \(name)") {
                    try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1,nodeProfiles:profiles) }
            }
        }
    }
    @Test func t4_r1_distinct_original_selectors_can_share_anonymous_inode() throws {
        for shared in [false,true] {
            let original = selectorRuntimeRows(sharedInode:shared)
            #expect(throws:Never.self) { try BootstrapHandoff.validateRoleRuntimeV1(original,originals:original,generation:1) }
        }
    }
    @Test func t4_r1_shared_selector_inode_does_not_replace_original_provenance() throws {
        let original = selectorRuntimeRows()
        for (key,value) in [("ownerId",String(repeating:"e",count:32) as Any),("fd",10),
                            ("kind","PROXY_STOP_SELECTOR"),("flags",0),("device","17"),("inode","1067"),("acquiredGeneration",2)] {
            var changed = original, fds = original[3]["currentFDs"] as! [[String:Any]]
            fds[9][key] = value; changed[3]["currentFDs"] = fds
            #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:original,generation:2) }
        }
        for variant in 0...6 {
            var changed = original, fds = original[3]["currentFDs"] as! [[String:Any]]
            switch variant {
            case 0: fds[9]["ownerId"] = fds[6]["ownerId"] // Reuse a stop owner for a connect selector.
            case 1: fds[9]["fd"] = fds[6]["fd"]
            case 2: fds[9]["kind"] = "RUNTIME_INTERNAL"
            case 3: fds[8]["inode"] = fds[7]["inode"] // Socket/socket collision remains forbidden.
            case 4: fds[9]["device"] = fds[5]["device"]; fds[9]["inode"] = fds[5]["inode"] // Earlier socket.
            case 5: fds[8]["device"] = fds[6]["device"]; fds[8]["inode"] = fds[6]["inode"] // Earlier selector.
            default: fds[9]["device"] = fds[3]["device"]; fds[9]["inode"] = fds[3]["inode"] // Inherited pipe.
            }
            changed[3]["currentFDs"] = fds
            #expect(throws:VMFailure.admissionUnavailable) { try BootstrapHandoff.validateRoleRuntimeV1(changed,originals:changed,generation:1) }
        }
    }
    @Test func local_n5_typed_capture_failure_remains_sticky_at_every_gate_entry() throws {
        // T10-13: one sequence-1 legacy handoff per run, so each qualification
        // here has its own run. Since C10-60 (Stage 2 Task 14a) only a composition
        // qualification captures again (activateBrowser and requireBrowserAdmission).
        let originalRun = try BootstrapRunFixture().run, run = try BootstrapRunFixture().run
        let original = try OfflineVMHost.bootstrapCheck(run:originalRun,
            probe:BootstrapProbeFake([try handoff(originalRun)]),lifecycle:BootstrapLifecycleFake(),
            executables:try executableAuthority(originalRun),clock:BootstrapTestClock())
        let (q,probe) = try activationQualification(run,lifecycle:BootstrapLifecycleFake(),clock:BootstrapTestClock())
        probe.onCapture = { throw BootstrapCleanupFailure(cleanup:original) }
        for operation in [{ try q.activateBrowser(BootstrapActivationFake()) },
                          { _ = try q.requireBrowserAdmission() },
                          { _ = try q.currentProofWithoutActivation() }] {
            do { try operation(); Issue.record("cleanup failure returned admission") }
            catch let error as BootstrapCleanupFailure { #expect(error.cleanup === q) }
        }
        #expect(q.cleanupUncertain)
        let third = try BootstrapRunFixture().run
        #expect(throws:BootstrapCleanupFailure.self) {
            _ = try OfflineVMHost.bootstrapCheck(run:third,probe:probe,lifecycle:BootstrapLifecycleFake(),
                executables:try executableAuthority(third),clock:BootstrapTestClock())
        }
    }

    @Test func local_n3_pending_early_stop_is_compensated_after_preparation_settles() throws {
        let run = try BootstrapRunFixture().run, lifecycle = BootstrapLifecycleFake()
        let q = try activationQualification(run,lifecycle:lifecycle,clock:BootstrapTestClock()).q
        let activation = BootstrapActivationFake()
        let prepared=DispatchSemaphore(value:0), settle=DispatchSemaphore(value:0)
        let entered=DispatchSemaphore(value:0), release=DispatchSemaphore(value:0)
        let activated=DispatchSemaphore(value:0), cleaned=DispatchSemaphore(value:0)
        activation.onPrepare = { prepared.signal(); _ = settle.wait(timeout:.now() + .seconds(2)) }
        activation.handle.onStop = {
            if activation.handle.stops == 1 { entered.signal(); _ = release.wait(timeout:.now() + .seconds(2)) }
        }
        DispatchQueue.global().async {
            do { try q.activateBrowser(activation); Issue.record("late preparation was admitted") }
            catch let error as BootstrapCleanupFailure { #expect(error.cleanup === q) }
            catch { Issue.record("pending cleanup lost authority: \(error)") }
            activated.signal()
        }
        defer { settle.signal(); release.signal() }
        #expect(prepared.wait(timeout:.now() + .seconds(1)) == .success)
        DispatchQueue.global().async { lifecycle.triggerDrift(); cleaned.signal() }
        #expect(entered.wait(timeout:.now() + .seconds(1)) == .success)
        settle.signal(); #expect(activated.wait(timeout:.now() + .seconds(1)) == .success)
        #expect(q.cleanupUncertain)
        release.signal(); #expect(cleaned.wait(timeout:.now() + .seconds(1)) == .success)
        #expect(activation.handle.stops == 2); #expect(!q.cleanupUncertain)
    }

    @Test func local_n3_terminal_drift_before_registration_prevents_prepare() throws {
        let run = try BootstrapRunFixture().run, lifecycle = BootstrapLifecycleFake()
        let q = try activationQualification(run,lifecycle:lifecycle,clock:BootstrapTestClock()).q
        let activation = BootstrapActivationFake()
        activation.onCleanup = { lifecycle.triggerDrift() }
        #expect(throws:VMFailure.self) { try q.activateBrowser(activation) }
        #expect(activation.preparations == 0); #expect(activation.handle.calls == 0)
        #expect(activation.handle.stops == 1); #expect(!q.cleanupUncertain)
    }

    @Test func local_n3_late_preparation_is_compensated_after_early_stop() throws {
        let run = try BootstrapRunFixture().run, lifecycle = BootstrapLifecycleFake()
        let q = try activationQualification(run,lifecycle:lifecycle,clock:BootstrapTestClock()).q
        let activation = BootstrapActivationFake()
        activation.onPrepare = { lifecycle.triggerDrift() }
        #expect(throws:VMFailure.self) { try q.activateBrowser(activation) }
        #expect(activation.handle.stops == 2); #expect(!q.cleanupUncertain)
    }

    @Test func local_n5_pending_role_and_lifecycle_cleanup_stays_visible() throws {
        for stopRole in [true,false] {
            let run = try BootstrapRunFixture().run, lifecycle = BootstrapLifecycleFake()
            let q = try activationQualification(run,lifecycle:lifecycle,clock:BootstrapTestClock()).q
            let activation = BootstrapActivationFake(); try q.activateBrowser(activation)
            let entered=DispatchSemaphore(value:0), release=DispatchSemaphore(value:0), done=DispatchSemaphore(value:0)
            let stop:@Sendable () -> Void = { entered.signal(); _ = release.wait(timeout:.now() + .seconds(2)) }
            if stopRole { activation.handle.onStop=stop } else { lifecycle.onStop=stop }
            DispatchQueue.global().async { lifecycle.triggerDrift(); done.signal() }
            defer { release.signal() }
            #expect(entered.wait(timeout:.now() + .seconds(1)) == .success)
            #expect(q.cleanupUncertain)
            lifecycle.triggerDrift(); #expect(q.cleanupUncertain)
            for operation in [{ _ = try q.currentProofWithoutActivation() },
                              { _ = try q.requireBrowserAdmission() },
                              { try q.activateBrowser(activation) }] {
                do { try operation(); Issue.record("pending cleanup returned admission") }
                catch let error as BootstrapCleanupFailure { #expect(error.cleanup === q) }
                catch { Issue.record("pending cleanup lost authority: \(error)") }
            }
            release.signal(); #expect(done.wait(timeout:.now() + .seconds(1)) == .success)
            #expect(!q.cleanupUncertain)
            #expect(activation.handle.stops == 1); #expect(lifecycle.stops == 1)
        }
    }

    @Test func round4_expiry_after_authorize_cannot_publish_success() throws {
        let run = try BootstrapRunFixture().run, clock = BootstrapTestClock()
        let q = try activationQualification(run,lifecycle:BootstrapLifecycleFake(),clock:clock).q
        let activation = BootstrapActivationFake()
        activation.handle.afterEffect = { clock.replace([.init(wall:190,monotonic:10010)]) }
        #expect(throws:VMFailure.self) { try q.activateBrowser(activation) }
        #expect(activation.handle.stops == 1)
    }

    @Test func round4_drift_during_prepare_retains_uncertain_owner() throws {
        let run = try BootstrapRunFixture().run, lifecycle = BootstrapLifecycleFake()
        let q = try activationQualification(run,lifecycle:lifecycle,clock:BootstrapTestClock()).q
        let activation = BootstrapActivationFake(); activation.handle.uncertain = true
        activation.onPrepare = { lifecycle.triggerDrift() }
        #expect(throws:BootstrapCleanupFailure.self) { try q.activateBrowser(activation) }
        #expect(q.cleanupUncertain); #expect(activation.handle.stops >= 1)
    }

    @Test func round4_prepare_throw_retains_original_cleanup_authority() throws {
        let run = try BootstrapRunFixture().run
        let q = try activationQualification(run,lifecycle:BootstrapLifecycleFake(),clock:BootstrapTestClock()).q
        let activation = BootstrapActivationFake(); activation.handle.uncertain = true
        activation.onPrepare = { throw VMFailure.admissionUnavailable }
        #expect(throws:BootstrapCleanupFailure.self) { try q.activateBrowser(activation) }
        #expect(q.cleanupUncertain); #expect(activation.handle.stops == 1)
    }

    @Test func round4_cleanup_duration_is_at_most_sixty_seconds() throws {
        let run = try BootstrapRunFixture().run, clock = BootstrapTestClock(), lifecycle = BootstrapLifecycleFake()
        let q = try activationQualification(run,lifecycle:lifecycle,clock:clock).q
        let activation = BootstrapActivationFake(); try q.activateBrowser(activation)
        activation.handle.onStop = { clock.replace([.init(wall:100,monotonic:60010)]) }
        lifecycle.triggerDrift()
        #expect(activation.handle.bounds.allSatisfy { $0 > 0 && $0 <= 60000 })
        #expect(q.cleanupUncertain)
    }

    @Test func round4_late_activation_compensates_after_uncertain_early_stop() throws {
        let run = try BootstrapRunFixture().run, lifecycle = BootstrapLifecycleFake()
        let q = try activationQualification(run,lifecycle:lifecycle,clock:BootstrapTestClock()).q
        let activation = BootstrapActivationFake(); activation.handle.uncertain = true
        activation.handle.afterEffect = {
            lifecycle.triggerDrift()
            activation.handle.uncertain = false
        }
        #expect(throws:BootstrapCleanupFailure.self) { try q.activateBrowser(activation) }
        #expect(activation.handle.stops == 2); #expect(q.cleanupUncertain)
        lifecycle.triggerDrift()
        #expect(activation.handle.stops == 2)
    }

    @Test func round4_all_owners_share_remaining_cleanup_budget() throws {
        let run = try BootstrapRunFixture().run, clock = BootstrapTestClock(), lifecycle = BootstrapLifecycleFake()
        let q = try activationQualification(run,lifecycle:lifecycle,clock:clock).q
        let activation = BootstrapActivationFake(); try q.activateBrowser(activation)
        activation.handle.onStop = { clock.replace([.init(wall:100,monotonic:20010)]) }
        lifecycle.onStop = { clock.replace([.init(wall:100,monotonic:60010)]) }
        lifecycle.triggerDrift()
        #expect(activation.handle.bounds.count == 1)
        #expect(lifecycle.bounds.count == 1)
        #expect(lifecycle.bounds.allSatisfy { $0 > 0 && $0 <= 40000 })
        #expect(q.cleanupUncertain)
        lifecycle.triggerDrift(); #expect(lifecycle.bounds.count == 1)
    }

    @Test func round4_never_completing_stop_has_bounded_wait_and_retained_owner() throws {
        let run = try BootstrapRunFixture().run, clock = BootstrapTestClock(), lifecycle = BootstrapLifecycleFake()
        let q = try activationQualification(run,lifecycle:lifecycle,clock:clock).q
        let activation = BootstrapActivationFake(); try q.activateBrowser(activation)
        let release=DispatchSemaphore(value:0), completed=DispatchSemaphore(value:0), stopped=DispatchSemaphore(value:0)
        activation.handle.onStop = {
            clock.replace([.init(wall:100,monotonic:60010)])
            _ = release.wait(timeout:.now() + .seconds(1)); stopped.signal()
        }
        DispatchQueue.global().async { lifecycle.triggerDrift(); completed.signal() }
        let outcome=completed.wait(timeout:.now() + .milliseconds(200))
        release.signal(); _ = stopped.wait(timeout:.now() + .seconds(1))
        #expect(outcome == .success); #expect(q.cleanupUncertain)
        #expect(activation.handle.stops == 1)
    }

    @Test func round4_unapproved_browser_worker_mapping_never_qualifies() throws {
        let run = try BootstrapRunFixture().run
        #expect(throws:VMFailure.admissionUnavailable) { _ = try unapprovedExecutableAuthority(run) }
    }

    @Test func python_producer_handoff_is_authenticated_and_fully_consumed() throws {
        let path = try #require(ProcessInfo.processInfo.environment["TASK10_TOPOLOGY_INPUT"])
        let data = try Data(contentsOf:URL(fileURLWithPath:path))
        let proof = try BootstrapHandoff.verify(data:data,expectedRunID:String(repeating:"1",count:32),
            manifestIdentity:String(repeating:"a",count:64),configIdentity:String(repeating:"b",count:64),
            expiresAt:190,capability:Data(repeating:7,count:32),
            executables:try BootstrapExecutableAuthority.offlineLiteral(pins:pythonProgramPins),challenge:nil)
        #expect(proof.sequence == 1); #expect(proof.roleInventoryDigest.count == 64)
        #expect(proof.deviceInventoryDigest.count == 64)
    }

    @Test func v1_role_filter_digests_match_python() throws {
        // E1 (contract C6): the host role table pins, per role, the outer seccomp
        // filter digest the Python producer exports. BROWSER has its own program;
        // CONTROLLER, VERIFIER and PROXY keep their bytes.
        let order = ["CONTROLLER","BROWSER","VERIFIER","PROXY"]
        let unchanged = ["CONTROLLER":"294f083482eb1caa13cd40ddb98489acd0712b2bd1a6e1d634622a24ed18d7b3",
                         "VERIFIER":"294f083482eb1caa13cd40ddb98489acd0712b2bd1a6e1d634622a24ed18d7b3",
                         "PROXY":"01e3ec748fdbadb0a0ac195855506cc19680fcc5aa3c6289d2c15e15ec981d7d"]
        let table = BootstrapHandoff.roles
        #expect(table.map { $0.0 } == order)
        // Task 8c (C6, owner decision 2026-11-20): Task 8's BROWSER program denied
        // socket(AF_INET/AF_INET6, SOCK_STREAM, IPPROTO_TCP). Neither the table nor
        // either exported fixture may still carry it.
        let retired = ["f84ca34690734a6a45871af34bfddf5941e4a2c8af2f1916eb10a248b74bb049"]
        let pinned = try #require(table.first { $0.0 == "BROWSER" }?.2)
        #expect(!retired.contains(pinned), "VMHost BROWSER row is retired")
        for key in ["TASK10_TOPOLOGY_INPUT","BOOTSTRAP_V1_HANDOFF_INPUT"] {
            let path = try #require(ProcessInfo.processInfo.environment[key])
            let envelope = try #require(try JSONSerialization.jsonObject(
                with:Data(contentsOf:URL(fileURLWithPath:path))) as? [String:Any])
            let rows = try #require((envelope["payload"] as? [String:Any])?["roles"] as? [[String:Any]])
            var exported:[(String,String)] = []
            for row in rows {
                exported.append((try #require(row["role"] as? String),try #require(row["filterDigest"] as? String)))
            }
            #expect(exported.map { $0.0 } == order, "\(key)")
            #expect(exported.map { $0.1 } == table.map { $0.2 }, "\(key)")
            let digests = Dictionary(uniqueKeysWithValues:exported)
            for (role,digest) in unchanged { #expect(digests[role] == digest, "\(key) \(role)") }
            let browser = try #require(digests["BROWSER"])
            #expect(!unchanged.values.contains(browser), "\(key) BROWSER")
            #expect(!retired.contains(browser), "\(key) BROWSER retired")
        }
        // The verifier compares each row with its own table entry: a row carrying
        // another role's digest is rejected, in both directions across BROWSER.
        for (target,source) in [(1,0),(0,1),(1,2),(2,1),(1,3),(3,1)] {
            let run = try BootstrapRunFixture().run  // one sequence-1 legacy handoff per run
            let bad = try handoff(run) { value in
                var x=value; var r=x["roles"] as! [[String:Any]]; r[target]["filterDigest"]=r[source]["filterDigest"]; x["roles"]=r; return x }
            #expect(throws:VMFailure.admissionUnavailable, "row \(target) carries row \(source)'s digest") {
                _ = try OfflineVMHost.bootstrapCheck(run:run,probe:BootstrapProbeFake([bad]),lifecycle:BootstrapLifecycleFake(),
                                                     executables:try executableAuthority(run),clock:BootstrapTestClock()) }
        }
    }

    @Test func shared_python_valid_mac_nested_primitive_vectors_reject() throws {
        let path = try #require(ProcessInfo.processInfo.environment["TASK10_TOPOLOGY_INPUT"])
        let vectors = try JSONSerialization.jsonObject(with:Data(contentsOf:URL(fileURLWithPath:path + ".invalid.json"))) as! [String]
        #expect(vectors.count == 6)
        for vector in vectors {
            #expect(throws:VMFailure.admissionUnavailable) {
                _ = try BootstrapHandoff.verify(data:Data(vector.utf8),expectedRunID:String(repeating:"1",count:32),
                    manifestIdentity:String(repeating:"a",count:64),configIdentity:String(repeating:"b",count:64),
                    expiresAt:190,capability:Data(repeating:7,count:32),
                    executables:try BootstrapExecutableAuthority.offlineLiteral(pins:pythonProgramPins),challenge:nil)
            }
        }
    }

    @Test func v1_named_topology_negative_vectors_reject() throws {
        // P8/P33: the T10-3 named vectors whose changed field this verifier
        // inspects. Each is MAC'd with the topology-admission key, differs from
        // the admitted Python fixture only in its named field, and is rejected.
        // observation_skew compares guest clock values only (E2): never host-verifiable.
        let hostVerifiable = ["nic","default_route_v4","default_route_v6","dns_nameserver","extra_listener",
                              "missing_proxy_listener","abstract_unix","incorrect_uid","seccomp_mode",
                              "fd_substitution","probe_attempted","probe_failed","host_listener"]
        let path = try #require(ProcessInfo.processInfo.environment["TASK10_TOPOLOGY_INPUT"])
        let valid = try Data(contentsOf:URL(fileURLWithPath:path))
        let validPayload = try #require((try JSONSerialization.jsonObject(with:valid) as? [String:Any])?["payload"] as? [String:Any])
        let records = try #require(try JSONSerialization.jsonObject(
            with:Data(contentsOf:URL(fileURLWithPath:path + ".named-invalid.json"))) as? [[String:Any]])
        let capability = Data(repeating:7,count:32)
        func verify(_ data:Data) throws -> AdmissionProof {
            try BootstrapHandoff.verify(data:data,expectedRunID:String(repeating:"1",count:32),
                manifestIdentity:String(repeating:"a",count:64),configIdentity:String(repeating:"b",count:64),
                expiresAt:190,capability:capability,
                executables:try BootstrapExecutableAuthority.offlineLiteral(pins:pythonProgramPins),challenge:nil)
        }
        _ = try verify(valid)  // the unchanged fixture admits under the same expectations
        func ids(_ verifiable:Bool) -> [String] {
            records.compactMap { ($0["hostVerifiable"] as? Bool) == verifiable ? $0["id"] as? String : nil }
        }
        #expect(ids(true) == hostVerifiable)
        #expect(ids(false) == ["observation_skew"])
        #expect(records.allSatisfy { ($0["hostVerifiable"] as? Bool) == true || $0["wire"] is NSNull })
        for id in hostVerifiable {
            let record = try #require(records.first { $0["id"] as? String == id })
            let wire = Data(try #require(record["wire"] as? String).utf8)
            let fieldPath = try #require(record["path"] as? [Any])
            let payload = try #require((try JSONSerialization.jsonObject(with:wire) as? [String:Any])?["payload"] as? [String:Any])
            #expect(try resign(payload,capability:capability) == wire, "\(id): not the admission-key MAC")
            #expect(try canonical(payload) != canonical(validPayload), "\(id)")
            let restored = try jsonSetting(payload,at:fieldPath,to:try jsonValue(validPayload,at:fieldPath))
            #expect(try canonical(restored) == canonical(validPayload), "\(id): more than the named field differs")
            #expect(throws:VMFailure.admissionUnavailable,"\(id)") { _ = try verify(wire) }
        }
    }

    // Stage 2 Task 14b: the run-only entry stays closed; the CLI's selection (the three absolute inputs, on a Darwin arm64
    // host) replaces NativeBootstrapComposition.select, and a foreign host is refused before the entitlement probe.
    @Test func native_entry_remains_fail_closed_and_composition_selection_is_bounded() throws {
        let run = try BootstrapRunFixture().run
        #expect(throws:VMFailure.admissionUnavailable) { _ = try VMHost.bootstrapCheck(run:run) }
        let arguments = ["bootstrap-check","--manifest","/signed/m","--release","/signed/r","--readback","/signed/b"]
        #expect(try HostDispatch.parse(arguments) == .bootstrapCheck)
        let invocation = try #require(try HostDispatch.bootstrapInvocation(arguments))
        #expect(invocation == BootstrapInvocation(manifest:"/signed/m",release:"/signed/r",readback:"/signed/b"))
        for relative in [["bootstrap-check","--manifest","m","--release","/signed/r","--readback","/signed/b"],
                         ["bootstrap-check","--manifest","/signed/m","--release","","--readback","/signed/b"]] {
            #expect(throws:VMFailure.usage) { _ = try HostDispatch.bootstrapInvocation(relative) }
        }
        let probes = NativeCallCount()
        var effects = NativeHostEffects.system
        effects.platform = { ("Linux","aarch64") }
        effects.entitlement = { probes.add() }
        #expect(throws:VMFailure.unavailable) { _ = try VMHost.bootstrapCheck(invocation:invocation,effects:effects) }
        #expect(probes.value == 0)
    }

    @Test func literal_wire_authority_does_not_claim_executable_provenance() throws {
        let run = try BootstrapRunFixture().run, authority = try executableAuthority(run)
        #expect(authority.manifestIdentity == nil)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try VMHost.bootstrapCheck(run:run) }
    }

    // compA M-4: BootstrapExecutableAuthority has a private init. Only offlineLiteral (manifestIdentity nil, never
    // native) and qualify(manifest:inventory:) mint one, and no offline path can supply the native inventory that
    // qualify needs. The source scan binds the private init and that no code constructs the type directly.
    @Test func v1_offline_executable_authority_never_native() throws {
        let run = try BootstrapRunFixture().run
        #expect(try BootstrapExecutableAuthority.offlineLiteral(pins:pythonProgramPins).manifestIdentity == nil)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try unapprovedExecutableAuthority(run) }
        let sources = URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Sources/AcceptanceCore")
        var constructions:[String] = [], privateInits = 0, files = 0
        for name in try FileManager.default.contentsOfDirectory(atPath:sources.path).sorted() where name.hasSuffix(".swift") {
            let text = try String(contentsOf:sources.appendingPathComponent(name),encoding:.utf8); files += 1
            constructions += text.components(separatedBy:"\n").filter { $0.contains("BootstrapExecutableAuthority(") }
                .map { name + ": " + $0.trimmingCharacters(in:.whitespaces) }
            privateInits += text.components(separatedBy:"private init(pins:[String:String],manifestIdentity:String?)").count - 1
        }
        #expect(files > 0)
        #expect(constructions.isEmpty, "direct constructions: \(constructions)")
        #expect(privateInits == 1)
    }

    // T8-10: FD0..4's physical peer is the bootstrap parent for every role. The Python producer exports exactly
    // that, the host admits it, and a CONTROLLER (old rule) or PROXY peer on any role's descriptor is refused.
    @Test func v1_descriptor_peer_is_bootstrap_for_every_role() throws {
        let roles = try #require(try pythonFixture()["roles"] as? [[String:Any]])
        #expect(roles.count == 4)
        for row in roles {
            let fds = try #require(row["fds"] as? [[String:Any]])
            #expect(fds.count == 5 && fds.allSatisfy { $0["peer"] as? String == "BOOTSTRAP" }, "\(row["role"] ?? "")")
        }
        let run = try BootstrapRunFixture().run
        #expect(throws:Never.self) {
            _ = try OfflineVMHost.bootstrapCheck(run:run,probe:BootstrapProbeFake([try handoff(run)]),
                lifecycle:BootstrapLifecycleFake(),executables:try executableAuthority(run),clock:BootstrapTestClock()) }
        for (role,fd,peer) in [(0,3,"CONTROLLER"),(1,3,"CONTROLLER"),(2,4,"CONTROLLER"),(3,3,"CONTROLLER"),(1,0,"PROXY")] {
            let run = try BootstrapRunFixture().run  // one sequence-1 handoff per run
            let bad = try handoff(run,mutate:{ value in
                var x=value; var r=x["roles"] as! [[String:Any]]; var f=r[role]["fds"] as! [[String:Any]]
                f[fd]["peer"]=peer; r[role]["fds"]=f; x["roles"]=r; return x })
            #expect(throws:VMFailure.admissionUnavailable, "role \(role) fd \(fd) peer \(peer)") {
                _ = try OfflineVMHost.bootstrapCheck(run:run,probe:BootstrapProbeFake([bad]),lifecycle:BootstrapLifecycleFake(),
                    executables:try executableAuthority(run),clock:BootstrapTestClock()) }
        }
    }

    @Test func fixed_probe_and_full_inventory_handoff_admit() throws {
        let run = try BootstrapRunFixture().run, probe = BootstrapProbeFake([try handoff(run)])
        let lifecycle = BootstrapLifecycleFake(), clock = BootstrapTestClock()
        let qualification = try OfflineVMHost.bootstrapCheck(run:run,probe:probe,lifecycle:lifecycle,
                                                              executables:try executableAuthority(run),clock:clock)
        #expect(probe.requested == [BootstrapProbeID.allCases]); #expect(lifecycle.starts == 1)
        let proof = try qualification.currentProofWithoutActivation()
        #expect(proof.runID == run.binding.runID); #expect(proof.manifestIdentity == run.appliance.manifest.digest)
    }

    @Test func valid_mac_inventory_filter_fd_route_dns_listener_substitutions_reject() throws {
        let mutations:[([String:Any]) -> [String:Any]] = [
            { value in var x=value; var d=x["devices"] as! [String:Any]; d["routes"]=["default-v4"]; x["devices"]=d; return x },
            { value in var x=value; var d=x["devices"] as! [String:Any]; d["dnsServers"]=["127.0.0.53"]; x["devices"]=d; return x },
            { value in var x=value; var d=x["devices"] as! [String:Any]; var l=d["listeners"] as! [[String:Any]]; l.append(l[0]); d["listeners"]=l; x["devices"]=d; return x },
            { value in var x=value; var r=x["roles"] as! [[String:Any]]; r[1]["filterDigest"]=String(repeating:"0",count:64); x["roles"]=r; return x },
            { value in var x=value; var r=x["roles"] as! [[String:Any]]; var f=r[1]["fds"] as! [[String:Any]]; f[3]["purpose"]="donor"; r[1]["fds"]=f; x["roles"]=r; return x },
            { value in var x=value; var r=x["roles"] as! [[String:Any]]; var p=r[1]["programs"] as! [[String:Any]]; p[0]["sha256"]=String(repeating:"f",count:64); r[1]["programs"]=p; x["roles"]=r; return x },
            { value in var x=value; var r=x["roles"] as! [[String:Any]]; r[1]["waiting"]=1; x["roles"]=r; return x },
        ]
        for mutation in mutations {
            let run = try BootstrapRunFixture().run  // one sequence-1 legacy handoff per run
            let bad = try handoff(run,mutate:mutation)
            #expect(throws:VMFailure.admissionUnavailable) {
                _ = try OfflineVMHost.bootstrapCheck(run:run,probe:BootstrapProbeFake([bad]),lifecycle:BootstrapLifecycleFake(),executables:try executableAuthority(run),clock:BootstrapTestClock()) }
        }
    }

    @Test func current_use_resamples_clock_observation_and_one_use_activation() throws {
        let run = try BootstrapRunFixture().run
        let clock = BootstrapTestClock([.init(wall:100,monotonic:10),.init(wall:100,monotonic:10),
                                        .init(wall:100,monotonic:10),.init(wall:101,monotonic:11),.init(wall:101,monotonic:11)])
        let (qualification,probe) = try activationQualification(run,lifecycle:BootstrapLifecycleFake(),clock:clock)
        let activation = BootstrapActivationFake(); try qualification.activateBrowser(activation)
        #expect(activation.handle.calls == 1); #expect(probe.requested.count == 2)
        #expect(throws:VMFailure.terminal) { try qualification.activateBrowser(activation) }
    }

    @Test func reentrant_activation_runs_once_and_compensates_owned_handle() throws {
        let run = try BootstrapRunFixture().run
        let clock = BootstrapTestClock(Array(repeating:.init(wall:100,monotonic:10),count:20))
        let qualification = try activationQualification(run,handoffs:3,lifecycle:BootstrapLifecycleFake(),clock:clock).q
        let activation = BootstrapActivationFake()
        activation.handle.callback = { #expect(throws:BootstrapCleanupFailure.self) { try qualification.activateBrowser(activation) } }
        #expect(throws:VMFailure.self) { try qualification.activateBrowser(activation) }
        #expect(activation.handle.calls == 0); #expect(activation.handle.stops == 2)
        #expect(throws:VMFailure.terminal) { _ = try qualification.requireBrowserAdmission() }
    }

    @Test func delayed_authorize_and_ordinary_failure_cleanup_all_owned_handles() throws {
        let run = try BootstrapRunFixture().run
        let lifecycle = BootstrapLifecycleFake()
        let clock = BootstrapTestClock(Array(repeating:.init(wall:100,monotonic:10),count:30))
        let qualification = try activationQualification(run,lifecycle:lifecycle,clock:clock).q
        let activation = BootstrapActivationFake()
        activation.handle.callback = { clock.replace([.init(wall:190,monotonic:10010)]) }
        #expect(throws:VMFailure.self) { try qualification.activateBrowser(activation) }
        #expect(activation.handle.calls == 0)
        #expect(activation.handle.stops == 1)
        #expect(lifecycle.stops == 1)

        let lifecycle2 = BootstrapLifecycleFake(), run2 = try BootstrapRunFixture().run
        let originals2 = runtimeRows()
        var malformed = try compositionHandoff(run2,originals:originals2,sequence:2); malformed.append(0)
        let q2 = try OfflineVMHost.bootstrapCheck(run:run2,composition:offlineComposition(run2,
            probe:BootstrapProbeFake([try compositionHandoff(run2,originals:originals2),malformed]),lifecycle:lifecycle2,
            clock:BootstrapTestClock(),originals:originals2))
        #expect(throws:VMFailure.self) { try q2.activateBrowser(BootstrapActivationFake()) }
        #expect(lifecycle2.stops == 1)
    }

    @Test func rollback_expiry_malformed_and_lifecycle_drift_latch_terminal() throws {
        let run = try BootstrapRunFixture().run, lifecycle = BootstrapLifecycleFake()
        let q = try OfflineVMHost.bootstrapCheck(run:run,probe:BootstrapProbeFake([try handoff(run)]),lifecycle:lifecycle,executables:try executableAuthority(run),clock:BootstrapTestClock())
        lifecycle.triggerDrift()
        #expect(lifecycle.stops == 1)
        #expect(throws:VMFailure.terminal) { _ = try q.currentProofWithoutActivation() }
        #expect(throws:VMFailure.terminal) { _ = try q.currentProofWithoutActivation() }

        // One sequence-1 legacy handoff per run (T10-13): each check has its own run.
        let rollback = BootstrapTestClock([.init(wall:100,monotonic:10),.init(wall:99,monotonic:11)])
        let rollbackRun = try BootstrapRunFixture().run
        #expect(throws:VMFailure.admissionUnavailable) {
            _ = try OfflineVMHost.bootstrapCheck(run:rollbackRun,probe:BootstrapProbeFake([try handoff(rollbackRun)]),lifecycle:BootstrapLifecycleFake(),executables:try executableAuthority(rollbackRun),clock:rollback) }
        let malformedRun = try BootstrapRunFixture().run
        var malformed = try handoff(malformedRun); malformed.append(0)
        #expect(throws:VMFailure.admissionUnavailable) {
            _ = try OfflineVMHost.bootstrapCheck(run:malformedRun,probe:BootstrapProbeFake([malformed]),lifecycle:BootstrapLifecycleFake(),executables:try executableAuthority(malformedRun),clock:BootstrapTestClock()) }

        let expiryClock = BootstrapTestClock(Array(repeating:.init(wall:100,monotonic:10),count:4)
                                              + [.init(wall:100,monotonic:10),.init(wall:190,monotonic:11)])
        let expiryRun = try BootstrapRunFixture().run
        let expiring = try activationQualification(expiryRun,handoffs:1,lifecycle:BootstrapLifecycleFake(),clock:expiryClock).q
        #expect(throws:VMFailure.expired) { try expiring.activateBrowser(BootstrapActivationFake()) }
        #expect(throws:VMFailure.terminal) { try expiring.activateBrowser(BootstrapActivationFake()) }

        let duringBegin = BootstrapLifecycleFake(); duringBegin.driftOnBegin = true
        let beginRun = try BootstrapRunFixture().run
        #expect(throws:VMFailure.terminal) {
            _ = try OfflineVMHost.bootstrapCheck(run:beginRun,probe:BootstrapProbeFake([try handoff(beginRun)]),
                lifecycle:duringBegin,executables:try executableAuthority(beginRun),clock:BootstrapTestClock())
        }
        #expect(duringBegin.stops == 1)
    }

    @Test func initial_expiry_after_begin_and_post_success_drift_cleanup_once() throws {
        let run = try BootstrapRunFixture().run
        let clock = BootstrapTestClock(), lifecycle = BootstrapLifecycleFake()
        lifecycle.onBegin = { clock.replace([.init(wall:190,monotonic:10010)]) }
        #expect(throws:VMFailure.admissionUnavailable) {
            _ = try OfflineVMHost.bootstrapCheck(run:run,probe:BootstrapProbeFake([try handoff(run)]),
                lifecycle:lifecycle,executables:try executableAuthority(run),clock:clock)
        }
        #expect(lifecycle.stops == 1)

        let live = BootstrapLifecycleFake(), liveRun = try BootstrapRunFixture().run
        let q = try activationQualification(liveRun,lifecycle:live,clock:BootstrapTestClock()).q
        let activation = BootstrapActivationFake(); try q.activateBrowser(activation)
        live.triggerDrift(); live.triggerDrift()
        #expect(activation.handle.calls == 1); #expect(activation.handle.stops == 1)
        #expect(live.stops == 1)
        #expect(throws:VMFailure.terminal) { _ = try q.currentProofWithoutActivation() }
    }

    @Test func partial_activation_error_and_uncertain_cleanup_remain_terminal() throws {
        let run = try BootstrapRunFixture().run, lifecycle = BootstrapLifecycleFake()
        let q = try activationQualification(run,lifecycle:lifecycle,clock:BootstrapTestClock()).q
        let activation = BootstrapActivationFake()
        activation.handle.uncertain = true
        activation.handle.afterEffect = { throw VMFailure.admissionUnavailable }
        #expect(throws:BootstrapCleanupFailure.self) { try q.activateBrowser(activation) }
        #expect(activation.handle.calls == 1); #expect(activation.handle.stops == 1)
        #expect(lifecycle.stops == 1); #expect(q.cleanupUncertain)
        lifecycle.triggerDrift()
        #expect(activation.handle.stops == 1); #expect(q.cleanupUncertain)
    }

    // MARK: Task 3 (E2, E3 part 1; T10-1, T10-7, T10-10, T10-13)

    private func nonce(_ first:Int) -> Data { Data((first..<(first+16)).map { UInt8($0) }) }
    private func retainedPins(_ run:RunConfiguration) throws -> [String:String] {
        let inventory=try OfflineInstalledExecutableInventory.decode(try ApplianceFixture().inventoryBytes(),appliance:run.appliance)
        return Dictionary(uniqueKeysWithValues:inventory.records.map { ($0.installedPath,$0.memberSHA256) })
    }
    private func verifyComposition(_ run:RunConfiguration,_ data:Data,originals:[[String:Any]],
                                   challenge:BootstrapChallenge?) throws -> AdmissionProof {
        let expectation=BootstrapCompositionExpectation(rolePolicyDigest:String(repeating:"d",count:64),
            epoch:1,generation:1,probeEpochDigest:String(repeating:"e",count:64),
            fixtureInventoryDigest:String(repeating:"f",count:64),eventSourceID:String(repeating:"a",count:32),
            proxyRuntimeID:String(repeating:"b",count:32),originalRoleRuntime:originals,profile:.networklessV1)
        return try BootstrapHandoff.verify(data:data,expectedRunID:run.binding.runID,
            manifestIdentity:run.appliance.manifest.digest,configIdentity:run.binding.configIdentity,
            expiresAt:run.binding.expiresAt,capability:run.capability,
            executables:try BootstrapExecutableAuthority.offlineLiteral(pins:try retainedPins(run)),
            composition:expectation,challenge:challenge)
    }
    private func resigned(_ data:Data,key:Data) throws -> Data {
        var envelope=try #require(try JSONSerialization.jsonObject(with:data) as? [String:Any])
        let payload=try #require(envelope["payload"] as? [String:Any]), version=try #require(envelope["version"] as? Int)
        let domain=version == 2 ? Data("acceptance:bootstrap-composition:v1\0".utf8):Data(), body=try canonical(payload)
        envelope["mac"]=HMAC<SHA256>.authenticationCode(for:domain + body,using:SymmetricKey(data:key))
            .map { String(format:"%02x",$0) }.joined()
        return try canonical(envelope)
    }

    @Test func v1_channel_key_derivation_matches_python_vectors() throws {
        // C3 vectors from the plan (Python hmac); never edited to match.
        let capability=Data(repeating:7,count:32)
        func hex(_ value:Data) -> String { value.map { String(format:"%02x",$0) }.joined() }
        #expect(hex(try ChannelKeys.derive(capability:capability,label:"vsock-stream"))
            == "5814c7147c97464dd6833b65cfd337b5d6f8277a080522efe9c3f7f498d54d00")
        #expect(hex(try ChannelKeys.derive(capability:capability,label:"topology-admission"))
            == "49206226671c56e90e00b0198cbeca8b32acb63e5e5c714b12989d3172cf0e49")
        for label in ["vsock","topology-admission\0","TOPOLOGY-ADMISSION","","bootstrap-composition"] {
            #expect(throws:VMFailure.admissionUnavailable) { _=try ChannelKeys.derive(capability:capability,label:label) }
        }
        for bad in [Data(count:31),Data(count:33),Data()] {
            #expect(throws:VMFailure.admissionUnavailable) { _=try ChannelKeys.derive(capability:bad,label:"vsock-stream") }
        }
    }

    @Test func v1_host_challenge_is_one_use_and_host_deadline_bound() throws {
        #expect(BOOTSTRAP_CHALLENGE_INITIAL_MS == 120000); #expect(BOOTSTRAP_CHALLENGE_CURRENT_MS == 2000)
        let start=ClockSample(wall:100,monotonic:10)
        // Issuer: nonce bytes 00..0f; the answering handoff is consumed once.
        do {
            let issuer=BootstrapChallengeIssuer(nonces:BootstrapNonceFake())
            let challenge=try issuer.issue(kind:.initial,at:start)
            #expect(challenge.value == testHostChallenge); #expect(challenge.kind == .initial)
            #expect(throws:Never.self) { try issuer.consume(challenge,handoffChallenge:testHostChallenge,at:start) }
            #expect(throws:VMFailure.admissionUnavailable) {
                try issuer.consume(challenge,handoffChallenge:testHostChallenge,at:start) }
        }
        // Deadlines on host monotonic time only: exactly at the deadline admits, +1 ms denies.
        for (kind,limit) in [(BootstrapChallengeKind.initial,120000),(.current,2000)] {
            for (elapsed,admits) in [(limit,true),(limit+1,false)] {
                let issuer=BootstrapChallengeIssuer(nonces:BootstrapNonceFake([nonce(0),nonce(16)]))
                if kind == .current {
                    let initial=try issuer.issue(kind:.initial,at:start)
                    try issuer.consume(initial,handoffChallenge:initial.value,at:start)
                }
                let challenge=try issuer.issue(kind:kind,at:start)
                // Guest-local wall time is irrelevant: the host wall sample never moves here.
                let at=ClockSample(wall:100,monotonic:10+elapsed)
                if admits {
                    #expect(throws:Never.self) { try issuer.consume(challenge,handoffChallenge:challenge.value,at:at) }
                } else {
                    #expect(throws:VMFailure.admissionUnavailable) {
                        try issuer.consume(challenge,handoffChallenge:challenge.value,at:at) }
                }
            }
        }
        // A different answer, or a host clock behind the issue sample, is denied.
        do {
            let issuer=BootstrapChallengeIssuer(nonces:BootstrapNonceFake())
            let challenge=try issuer.issue(kind:.initial,at:start)
            #expect(throws:VMFailure.admissionUnavailable) {
                try issuer.consume(challenge,handoffChallenge:"101112131415161718191a1b1c1d1e1f",at:start) }
            let other=BootstrapChallengeIssuer(nonces:BootstrapNonceFake())
            let late=try other.issue(kind:.initial,at:start)
            #expect(throws:VMFailure.admissionUnavailable) {
                try other.consume(late,handoffChallenge:late.value,at:ClockSample(wall:100,monotonic:9)) }
        }
        // Full path: the composition issues 00..0f and the answering handoff admits;
        // a current check whose handoff arrives 2001 host-ms after issue is denied.
        let originals=runtimeRows()
        for (elapsed,admits) in [(2000,true),(2001,false)] {
            let run=try BootstrapRunFixture(durationMs:10000).run, lifecycle=BootstrapLifecycleFake()
            let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals),
                                          try compositionHandoff(run,originals:originals,sequence:2)])
            let clock=BootstrapTestClock(Array(repeating:.init(wall:100,monotonic:10),count:6)
                                         + [.init(wall:100,monotonic:10+elapsed)])
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:probe,lifecycle:lifecycle,clock:clock,originals:originals))
            #expect(probe.challenges == [testHostChallenge])
            if admits {
                #expect(throws:Never.self) { _=try q.requireBrowserAdmission() }
            } else {
                #expect(throws:VMFailure.admissionUnavailable) { _=try q.requireBrowserAdmission() }
                #expect(lifecycle.stops == 1)
            }
            #expect(probe.challenges == [testHostChallenge,countingChallenge(sequence:2)])
        }
        // Guest observedWall/observedMonotonic are guest-local: 0 and 2^53-1 both
        // admit on the composition (initial and current) and the literal-wire (initial) paths;
        // a literal-wire qualification has no current check since C10-60 (Stage 2 Task 14a).
        for observed in [0,9007199254740991] {
            let run=try BootstrapRunFixture().run
            let probe=BootstrapProbeFake([
                try compositionHandoff(run,originals:originals,wall:observed,monotonic:observed),
                try compositionHandoff(run,originals:originals,sequence:2,wall:observed,monotonic:observed)])
            #expect(throws:Never.self) {
                let q=try OfflineVMHost.bootstrapCheck(run:run,composition:self.offlineComposition(run,
                    probe:probe,lifecycle:BootstrapLifecycleFake(),clock:BootstrapTestClock(),originals:originals))
                let proof=try q.requireBrowserAdmission()
                #expect(proof.observedWall == observed); #expect(proof.observedMonotonic == observed)
            }
            let legacy=try BootstrapRunFixture().run
            #expect(throws:Never.self) {
                let q=try OfflineVMHost.bootstrapCheck(run:legacy,probe:BootstrapProbeFake([
                    try handoff(legacy,wall:observed,monotonic:observed)]),
                    lifecycle:BootstrapLifecycleFake(),executables:try executableAuthority(legacy),
                    clock:BootstrapTestClock())
                let proof=try q.currentProofWithoutActivation()
                #expect(proof.observedWall == observed); #expect(proof.observedMonotonic == observed)
            }
        }
    }

    @Test func v1_internal_current_handoff_without_challenge_denied() throws {
        // R3: a guest-internal current (require_current) carries no hostChallenge.
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        do {
            let lifecycle=BootstrapLifecycleFake()
            let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals),
                try compositionHandoff(run,originals:originals,sequence:2,challenge:nil)])
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:probe,lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals))
            #expect(throws:VMFailure.admissionUnavailable) { _=try q.requireBrowserAdmission() }
            #expect(lifecycle.stops == 1)
            #expect(probe.challenges == [testHostChallenge,countingChallenge(sequence:2)])
        }
        do {
            let lifecycle=BootstrapLifecycleFake()
            let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals,challenge:nil)])
            #expect(throws:VMFailure.admissionUnavailable) {
                _=try OfflineVMHost.bootstrapCheck(run:run,composition:self.offlineComposition(run,
                    probe:probe,lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals)) }
            #expect(lifecycle.starts == 0)
        }
        do {  // The verifier itself requires the answer, not only the issuer's later value check.
            let challenge=try BootstrapChallengeIssuer(nonces:BootstrapNonceFake())
                .issue(kind:.initial,at:ClockSample(wall:100,monotonic:10))
            #expect(throws:VMFailure.admissionUnavailable) {
                _=try self.verifyComposition(run,try self.compositionHandoff(run,originals:originals,challenge:nil),
                                             originals:originals,challenge:challenge) }
            // Nor is a composition handoff ever accepted without a held host challenge.
            #expect(throws:VMFailure.admissionUnavailable) {
                _=try self.verifyComposition(run,try self.compositionHandoff(run,originals:originals,challenge:nil),
                                             originals:originals,challenge:nil) }
            #expect(throws:Never.self) {
                _=try self.verifyComposition(run,try self.compositionHandoff(run,originals:originals),
                                             originals:originals,challenge:challenge) }
        }
        do {  // Control: the same current answering the host challenge admits.
            let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals),
                try compositionHandoff(run,originals:originals,sequence:2)])
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:probe,lifecycle:BootstrapLifecycleFake(),clock:BootstrapTestClock(),originals:originals))
            #expect(throws:Never.self) { _=try q.requireBrowserAdmission() }
        }
    }

    @Test func v1_initial_challenge_cannot_satisfy_current_check() throws {
        let start=ClockSample(wall:100,monotonic:10)
        let issuer=BootstrapChallengeIssuer(nonces:BootstrapNonceFake([nonce(0),nonce(16),nonce(32)]))
        let initial=try issuer.issue(kind:.initial,at:start)
        // No current challenge exists before the initial one is consumed.
        #expect(throws:VMFailure.admissionUnavailable) { _=try issuer.issue(kind:.current,at:start) }
        try issuer.consume(initial,handoffChallenge:initial.value,at:start)
        // A consumed initial challenge never answers again, and no second initial is issued.
        #expect(throws:VMFailure.admissionUnavailable) { try issuer.consume(initial,handoffChallenge:initial.value,at:start) }
        #expect(throws:VMFailure.admissionUnavailable) { _=try issuer.issue(kind:.initial,at:start) }
        let current=try issuer.issue(kind:.current,at:start)
        #expect(current.kind == .current)
        #expect(throws:VMFailure.admissionUnavailable) {
            try issuer.consume(current,handoffChallenge:initial.value,at:start) }
        // Full path: nonces 00..0f then 10..1f. A current handoff that answers the
        // initial challenge is denied; the one answering the current challenge admits.
        let run=try BootstrapRunFixture().run, originals=runtimeRows()
        let second="101112131415161718191a1b1c1d1e1f"
        for (answer,admits) in [(testHostChallenge,false),(second,true)] {
            let lifecycle=BootstrapLifecycleFake()
            let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals),
                try compositionHandoff(run,originals:originals,sequence:2,challenge:answer)])
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:probe,lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals,
                nonces:BootstrapNonceFake([nonce(0),nonce(16)])))
            if admits {
                #expect(throws:Never.self) { _=try q.requireBrowserAdmission() }
            } else {
                #expect(throws:VMFailure.admissionUnavailable) { _=try q.requireBrowserAdmission() }
                #expect(lifecycle.stops == 1)
            }
            #expect(probe.challenges == [testHostChallenge,second])
        }
    }

    @Test func v1_handoff_mac_with_raw_capability_denied() throws {
        let originals=runtimeRows()
        let vsock=try ChannelKeys.derive(capability:Data(repeating:7,count:32),label:"vsock-stream")
        do {  // Composition, initial check.
            let run=try BootstrapRunFixture().run
            for (data,admits) in [(try compositionHandoff(run,originals:originals,rawKey:true),false),
                                  (try resigned(try compositionHandoff(run,originals:originals),key:vsock),false),
                                  (try compositionHandoff(run,originals:originals),true)] {
                let lifecycle=BootstrapLifecycleFake()
                let composition=try offlineComposition(run,probe:BootstrapProbeFake([data]),
                    lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals)
                if admits {
                    #expect(throws:Never.self) { _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
                } else {
                    #expect(throws:VMFailure.admissionUnavailable) {
                        _=try OfflineVMHost.bootstrapCheck(run:run,composition:composition) }
                    #expect(lifecycle.starts == 0)
                }
            }
        }
        do {  // Composition, current check.
            let run=try BootstrapRunFixture().run, lifecycle=BootstrapLifecycleFake()
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:BootstrapProbeFake([try compositionHandoff(run,originals:originals),
                    try compositionHandoff(run,originals:originals,sequence:2,rawKey:true)]),
                lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals))
            #expect(throws:VMFailure.admissionUnavailable) { _=try q.requireBrowserAdmission() }
            #expect(lifecycle.stops == 1)
        }
        // Literal wire (v1).
        let raw=try BootstrapRunFixture().run
        #expect(throws:VMFailure.admissionUnavailable) {
            _=try OfflineVMHost.bootstrapCheck(run:raw,probe:BootstrapProbeFake([try handoff(raw,rawKey:true)]),
                lifecycle:BootstrapLifecycleFake(),executables:try executableAuthority(raw),clock:BootstrapTestClock()) }
        let control=try BootstrapRunFixture().run
        #expect(throws:Never.self) {
            _=try OfflineVMHost.bootstrapCheck(run:control,probe:BootstrapProbeFake([try handoff(control)]),
                lifecycle:BootstrapLifecycleFake(),executables:try executableAuthority(control),clock:BootstrapTestClock()) }
    }

    @Test func v1_host_challenge_excluded_from_stable_digest_but_macd() throws {
        // P6: hostChallenge is MAC-covered but excluded from the stable digest.
        let run=try BootstrapRunFixture().run, originals=runtimeRows(), start=ClockSample(wall:100,monotonic:10)
        let first=try BootstrapChallengeIssuer(nonces:BootstrapNonceFake([nonce(0)])).issue(kind:.initial,at:start)
        let second=try BootstrapChallengeIssuer(nonces:BootstrapNonceFake([nonce(16)])).issue(kind:.initial,at:start)
        let a=try verifyComposition(run,try compositionHandoff(run,originals:originals,challenge:first.value),
                                    originals:originals,challenge:first)
        let b=try verifyComposition(run,try compositionHandoff(run,originals:originals,challenge:second.value),
                                    originals:originals,challenge:second)
        #expect(a.hostChallenge == first.value); #expect(b.hostChallenge == second.value)
        #expect(a.topologyDigest == b.topologyDigest)
        #expect(a.roleInventoryDigest == b.roleInventoryDigest)
        #expect(a.deviceInventoryDigest == b.deviceInventoryDigest)
        // Tampering the answered value without the key fails the MAC, even when
        // the tampered value matches the challenge the host now holds.
        var envelope=try #require(try JSONSerialization.jsonObject(with:
            try compositionHandoff(run,originals:originals,challenge:first.value)) as? [String:Any])
        var payload=try #require(envelope["payload"] as? [String:Any])
        payload["hostChallenge"]=second.value; envelope["payload"]=payload
        let tampered=try canonical(envelope)
        #expect(throws:VMFailure.admissionUnavailable) {
            _=try self.verifyComposition(run,tampered,originals:originals,challenge:second) }
        // The host challenge it holds must be the one answered.
        #expect(throws:VMFailure.admissionUnavailable) {
            _=try self.verifyComposition(run,try self.compositionHandoff(run,originals:originals,challenge:first.value),
                                         originals:originals,challenge:second) }
        #expect(throws:VMFailure.admissionUnavailable) {
            _=try self.verifyComposition(run,try self.compositionHandoff(run,originals:originals,challenge:first.value),
                                         originals:originals,challenge:nil) }
    }

    @Test func v1_legacy_handoff_one_use_per_run_and_never_operational() throws {
        // T10-13: one sequence-1 literal-wire handoff per run.
        let run=try BootstrapRunFixture().run
        let first=BootstrapProbeFake([try handoff(run)]), second=BootstrapProbeFake([try handoff(run)])
        #expect(throws:Never.self) {
            _=try OfflineVMHost.bootstrapCheck(run:run,probe:first,lifecycle:BootstrapLifecycleFake(),
                executables:try executableAuthority(run),clock:BootstrapTestClock()) }
        let lifecycle=BootstrapLifecycleFake()
        #expect(throws:VMFailure.admissionUnavailable) {
            _=try OfflineVMHost.bootstrapCheck(run:run,probe:second,lifecycle:lifecycle,
                executables:try executableAuthority(run),clock:BootstrapTestClock()) }
        #expect(second.requested.isEmpty); #expect(lifecycle.starts == 0)
        // A failed check also spends the run's one claim.
        let failed=try BootstrapRunFixture().run
        var malformed=try handoff(failed); malformed.append(0)
        #expect(throws:VMFailure.admissionUnavailable) {
            _=try OfflineVMHost.bootstrapCheck(run:failed,probe:BootstrapProbeFake([malformed]),
                lifecycle:BootstrapLifecycleFake(),executables:try executableAuthority(failed),clock:BootstrapTestClock()) }
        let retry=BootstrapProbeFake([try handoff(failed)])
        #expect(throws:VMFailure.admissionUnavailable) {
            _=try OfflineVMHost.bootstrapCheck(run:failed,probe:retry,lifecycle:BootstrapLifecycleFake(),
                executables:try executableAuthority(failed),clock:BootstrapTestClock()) }
        #expect(retry.requested.isEmpty)
        // Never operational: browser admission requires a composition (P7).
        let live=try BootstrapRunFixture().run, liveLifecycle=BootstrapLifecycleFake()
        let probe=BootstrapProbeFake([try handoff(live),try handoff(live,sequence:2)])
        let q=try OfflineVMHost.bootstrapCheck(run:live,probe:probe,lifecycle:liveLifecycle,
            executables:try executableAuthority(live),clock:BootstrapTestClock())
        #expect(throws:VMFailure.admissionUnavailable) { _=try q.requireBrowserAdmission() }
        #expect(probe.requested.count == 1); #expect(liveLifecycle.stops == 1)
        #expect(throws:VMFailure.terminal) { _=try q.currentProofWithoutActivation() }
    }

    @Test func v1_issuer_refuses_repeated_challenge_value() throws {
        // Controller ruling (Task 3 fix round 1): a value issued twice in a run is
        // refused, and the issuer then refuses everything (fail closed, terminal).
        let start=ClockSample(wall:100,monotonic:10)
        let issuer=BootstrapChallengeIssuer(nonces:BootstrapNonceFake([nonce(0),nonce(16),nonce(0),nonce(32)]))
        let initial=try issuer.issue(kind:.initial,at:start)
        try issuer.consume(initial,handoffChallenge:initial.value,at:start)
        let outstanding=try issuer.issue(kind:.current,at:start)
        #expect(outstanding.value == countingChallenge(sequence:2))
        #expect(throws:VMFailure.admissionUnavailable) { _=try issuer.issue(kind:.current,at:start) }  // 00..0f again
        #expect(throws:VMFailure.admissionUnavailable) { _=try issuer.issue(kind:.current,at:start) }  // fresh 20..2f
        #expect(throws:VMFailure.admissionUnavailable) {
            try issuer.consume(outstanding,handoffChallenge:outstanding.value,at:start) }
        // Full path: the brief's constant 00..0f source admits the one initial check;
        // the next check would reissue 00..0f, so it is refused before capture and
        // the qualification is terminal, although that handoff answers 00..0f.
        let originals=runtimeRows()
        for counting in [false,true] {
            let run=try BootstrapRunFixture().run, lifecycle=BootstrapLifecycleFake()
            let answer=counting ? countingChallenge(sequence:2):testHostChallenge
            let probe=BootstrapProbeFake([try compositionHandoff(run,originals:originals),
                try compositionHandoff(run,originals:originals,sequence:2,challenge:answer)])
            let q=try OfflineVMHost.bootstrapCheck(run:run,composition:offlineComposition(run,
                probe:probe,lifecycle:lifecycle,clock:BootstrapTestClock(),originals:originals,
                nonces:counting ? BootstrapCountingNonceFake():BootstrapNonceFake()))
            if counting {  // Control: distinct values admit the same current check.
                #expect(throws:Never.self) { _=try q.requireBrowserAdmission() }
                #expect(probe.challenges == [testHostChallenge,answer])
            } else {
                #expect(throws:VMFailure.admissionUnavailable) { _=try q.requireBrowserAdmission() }
                #expect(probe.challenges == [testHostChallenge]); #expect(lifecycle.stops == 1)
                #expect(throws:VMFailure.terminal) { _=try q.requireBrowserAdmission() }
            }
        }
    }

    // MARK: Stage 2 Task 13 (contract S7, S13; S2-D21 A): supervision over the serial port

    private struct SupervisedRun {
        let supervisor:BootstrapSupervisor, port:SerialBootstrapPort, guest:ScriptedSerialGuest, stop:GuestStopFake
        let qualification:BootstrapQualification, result:Result<SupervisionOutcome,any Error>, anchor:Int
    }
    // A composition (v2) qualification whose probe and lifecycle port is the serial port over a scripted guest: the
    // full probe epoch, the initial HANDOFF and PROBE_RESULTS, then the supervisor. The current check FAILINGAT (1..15)
    // answers a challenge it was not given.
    // BEFORESUPERVISION runs on the admitted qualification first; SUPERVISEDPORT replaces the port the supervisor is
    // given; SUPERVISORCLOCK replaces the supervisor's own clock (the run keeps the test clock).
    private func supervisedRun(failingAt:Int? = nil, beforeSupervision:((BootstrapQualification) -> Void)? = nil,
                               supervisedPort:SerialBootstrapPort? = nil,
                               supervisorClock:((SerialTestClock) -> any BrokerClock)? = nil,
                               pause:((SerialTestClock) -> any SupervisionPause)? = nil) throws -> SupervisedRun {
        let run=try BootstrapRunFixture(durationMs:60000).run, originals=runtimeRows()
        let clock=SerialTestClock(monotonic:10,wall:100)
        let guest=ScriptedSerialGuest(clock:clock) { challenge,sequence in
            try self.compositionHandoff(run,originals:originals,sequence:sequence,
                                        challenge:sequence == (failingAt ?? -1) + 1 ? String(repeating:"f",count:32):challenge)
        }
        let port=try openedSerialPort(guest)
        let composition=try OfflineVMHost.composeBootstrapV1(run:run,probe:port,lifecycle:port,
            population:try BootstrapPopulationFixture(run).authority,
            eventOwner:try OfflineVMHost.installBootstrapEvents(run:run,rolePolicyDigest:String(repeating:"d",count:64),
                epoch:1,generation:1,sourceID:String(repeating:"a",count:32),lostCount:0),
            clock:clock,originalRoleRuntime:originals,rolePolicyDigest:String(repeating:"d",count:64),epoch:1,generation:1,
            probeEpochDigest:String(repeating:"e",count:64),fixtureInventoryDigest:String(repeating:"f",count:64),
            proxyRuntimeID:String(repeating:"b",count:32),nonces:BootstrapCountingNonceFake())
        let q=try OfflineVMHost.bootstrapCheck(run:run,composition:composition)
        let anchor=try #require(port.lastGuestRecordAt)
        let stop=GuestStopFake()
        beforeSupervision?(q)
        let supervisor=BootstrapSupervisor(port:supervisedPort ?? port,clock:supervisorClock?(clock) ?? clock,
                                           pause:pause?(clock) ?? SerialClockPause(clock:clock),guest:stop)
        let result=Result { try supervisor.supervise(qualification:q) }
        return SupervisedRun(supervisor:supervisor,port:port,guest:guest,stop:stop,qualification:q,result:result,anchor:anchor)
    }
    private func supervise(failingAt:Int) throws -> SupervisionOutcome { try supervisedRun(failingAt:failingAt).result.get() }

    @Test func supervision_issues_15_checks_2000ms_apart_then_stop() throws {
        #expect(SupervisionSchedule.standard == SupervisionSchedule(checks:15,intervalMs:2000,windowMs:30000))
        let r=try supervisedRun()
        let outcome=try r.result.get()
        let log=r.supervisor.log
        let expectedSchedule=(1...15).map { SupervisionEvent.check($0,atMs:r.anchor + 2000*$0) } + [.stop(atMs:r.anchor + 30000)]
        #expect(log == expectedSchedule)
        // The CHALLENGE records leave at those instants (after the initial one), and STOP follows the fifteenth HANDOFF.
        let sent=r.port.events.filter { $0.direction == .host && ($0.kind == .challenge || $0.kind == .stop) }.dropFirst()
        #expect(sent.map(\.atMs) == (1...15).map { r.anchor + 2000*$0 } + [r.anchor + 30000])
        #expect(sent.map(\.kind) == Array(repeating:.challenge,count:15) + [.stop])
        #expect(outcome == SupervisionOutcome(currentChecks:15,verified:15,windowMs:30000,
            terminal:SerialTerminal(code:"STOPPED",generation:1,lostCount:0,cleanupStatus:"PROVEN",currentChecks:15),
            cleanupProven:true,guestStop:.poweredOff))
        #expect(r.supervisor.outcome == outcome)
        #expect(r.stop.waits == [PostTerminalStop.boundMs] && r.stop.hostStops == 0)
        // Each check was a fresh resample: sixteen distinct challenges in issue order, each answered once.
        let challenges=r.guest.hostRecords.filter { $0.kind == .challenge }.compactMap { try? SerialJSON.parseCanonical($0.body)["challenge"]?.stringValue }
        #expect(challenges == (1...16).map { countingChallenge(sequence:$0) })
        #expect(r.port.events.filter { $0.direction == .guest && $0.kind == .handoff }.count == 16)
        // A supervisor runs once.
        #expect(throws:VMFailure.terminal) { _=try r.supervisor.supervise(qualification:r.qualification) }
    }

    @Test func one_failed_current_check_fails_supervision() throws {
        #expect(throws:VMFailure.admissionUnavailable) { try supervise(failingAt:7) }
        let r=try supervisedRun(failingAt:7)
        #expect(r.supervisor.log == (1...7).map { SupervisionEvent.check($0,atMs:r.anchor + 2000*$0) })
        let outcome=try #require(r.supervisor.outcome)
        #expect(outcome.currentChecks == 7 && outcome.verified == 6 && outcome.windowMs == 30000)
        // The qualification's own terminal path stopped the port once (STOP, then the TERMINAL kept for diagnostics),
        // and the guest stop was still bounded.
        #expect(r.guest.hostKinds.filter { $0 == .stop }.count == 1)
        #expect(outcome.terminal?.code == "STOPPED" && outcome.terminal?.currentChecks == 7)
        #expect(outcome.guestStop == .poweredOff && r.stop.waits == [PostTerminalStop.boundMs])
        for check in [1,15] { #expect(throws:VMFailure.admissionUnavailable) { try supervise(failingAt:check) } }
    }

    // S2-R41 M8: a check is counted once its CHALLENGE is written. A qualification already terminal (here stopped
    // before supervision) refuses the first check before any CHALLENGE: nothing is counted.
    @Test func a_check_counts_only_once_its_challenge_is_written() throws {
        let r=try supervisedRun(beforeSupervision:{ _=$0.stopSupervised() })
        #expect(throws:VMFailure.terminal) { _=try r.result.get() }
        let outcome=try #require(r.supervisor.outcome)
        #expect(outcome.currentChecks == 0 && outcome.verified == 0)
        #expect(r.supervisor.log == [.check(1,atMs:r.anchor + 2000)])
        #expect(r.guest.hostKinds.filter { $0 == .challenge }.count == 1)   // the initial one only
    }

    // S2-R41 M9: the supervisor supervises only the qualification's own port.
    @Test func supervisor_refuses_a_port_that_is_not_the_qualifications() throws {
        let other=ScriptedSerialGuest(clock:SerialTestClock())
        let otherPort=try openedSerialPort(other)
        let r=try supervisedRun(supervisedPort:otherPort)
        #expect(throws:VMFailure.admissionUnavailable) { _=try r.result.get() }
        #expect(r.supervisor.log.isEmpty && r.supervisor.outcome?.currentChecks == 0)
        #expect(!other.hostKinds.contains(.challenge) && !other.hostKinds.contains(.stop))
        // The refused run still ends in the qualification's terminal decision: its own port was stopped.
        #expect(r.guest.hostKinds.filter { $0 == .stop }.count == 1 && r.port.terminal?.code == "STOPPED")
    }

    // S2-R41 M7: a clock failure where the stop is logged is the run's failure, never an instant of 0; the stop still
    // runs.
    @Test func a_clock_failure_at_the_supervised_stop_fails_supervision() throws {
        // The supervisor samples its clock twice per check (30), then once for the stop; the 31st sample fails.
        let r=try supervisedRun(supervisorClock:{ FailingAfterClock(base:$0,samples:30) })
        #expect(throws:VMFailure.clock) { _=try r.result.get() }
        #expect(r.supervisor.log == (1...15).map { SupervisionEvent.check($0,atMs:r.anchor + 2000*$0) })
        let outcome=try #require(r.supervisor.outcome)
        #expect(outcome.currentChecks == 15 && outcome.verified == 15)
        #expect(r.guest.hostKinds.filter { $0 == .stop }.count == 1 && outcome.terminal?.code == "STOPPED")
    }

    @Test func every_host_record_arrives_within_the_guest_wait() throws {  // Task 12 C7
        let wait=try #require(try serialHostVector()["hostRecordWaitMs"] as? Int)
        #expect(wait == SerialBootstrapPort.guestHostRecordWaitMs && wait == 10000)
        #expect(SupervisionSchedule.standard.intervalMs < wait)
        let r=try supervisedRun()
        _=try r.result.get()
        // After the guest's last record before each INIT, CHALLENGE and STOP, the host record follows within one
        // supervision interval, so far below the guest's wait.
        let events=r.port.events
        var gaps:[Int]=[]
        for (index,event) in events.enumerated() where event.direction == .host && [.hostInit,.challenge,.stop].contains(event.kind) {
            let previous=try #require(events[..<index].last { $0.direction == .guest })
            gaps.append(event.atMs - previous.atMs)
        }
        #expect(gaps.count == 18)
        #expect(gaps.allSatisfy { $0 >= 0 && $0 <= SupervisionSchedule.standard.intervalMs })
        #expect((gaps.max() ?? wait) < wait)
    }

    @Test func init_maps_the_run_binding_limits_and_manifest_composition() throws {
        let run=try BootstrapRunFixture(durationMs:60000,nativeComposition:true).run
        // The pins are the literal test table's: the offline member sidecar is bound to the unmodified manifest.
        let pins=pythonProgramPins, inventory=try serialVectorInventory()
        let runtime=BootstrapInit.RuntimeIdentity(libcPath:"/usr/lib/aarch64-linux-gnu/libc.so.6",
            libcSHA256:String(repeating:"d",count:64),imageSHA256:String(repeating:"e",count:64))
        func build(_ run:RunConfiguration) throws -> BootstrapInit {
            try BootstrapInit.build(run:run,mode:.gate,rolePolicyDigest:String(repeating:"c",count:64),epoch:7,
                runtimeIdentity:runtime,inventory:inventory,programPins:pins,hostWallMs:1764086400000,buildEpochMs:1764000000000)
        }
        let built=try build(run)
        let value=try SerialJSON.parseCanonical(built.serialBody), b=run.binding
        #expect(value["proxyPolicy"] == .record(["origins":.record(["FRONTEND":.string(b.origins[.frontend]!),
            "BACKEND":.string(b.origins[.backend]!)]),"firstSequence":.integer(b.firstSequence),
            "aggregateBytes":.integer(b.manifest.limits.bytes),"idleTimeoutMs":.integer(b.manifest.limits.idleMs),
            "runTimeoutMs":.integer(b.manifest.durationMs)]))
        #expect(value["binding"] == .record(["version":.integer(1),"runId":.string(b.runID),
            "manifestDigest":.string(run.appliance.manifest.digest),"configIdentity":.string(b.configIdentity),
            "rolePolicyDigest":.string(String(repeating:"c",count:64)),"epoch":.integer(7),"expiresAtMs":.integer(b.expiresAt)]))
        #expect(built.binding.record == value["binding"])
        #expect(value["capabilityHex"]?.stringValue == run.capability.map { String(format:"%02x",$0) }.joined())
        let manifest=try #require(try JSONSerialization.jsonObject(with:run.appliance.manifest.canonicalBytes()) as? [String:Any])
        let record=try #require((manifest["policy"] as? [String:Any])?["bootstrapComposition"])
        #expect(value["bootstrapComposition"] == (try SerialJSON.from(foundation:record)))
        #expect(value["bootstrapComposition"]?["version"]?.integerValue == 2)
        #expect(value["programPins"] == .record(pins.mapValues { .string($0) }))
        #expect(value["runtimeIdentity"] == .record(["libcPath":.string(runtime.libcPath),"libcSHA256":.string(runtime.libcSHA256),
                                                     "imageSHA256":.string(runtime.imageSHA256)]))
        #expect(value["receiverInventory"] == inventory.record)
        #expect(value["mode"]?.stringValue == "GATE" && value["profile"]?.stringValue == "NETWORKLESS_V1" && value["version"] == .integer(1))
        #expect(value["hostWallMs"] == .integer(1764086400000))
        // A v1 composition never builds a native INIT.
        #expect(throws:VMFailure.admissionUnavailable) { _=try build(try BootstrapRunFixture(durationMs:60000).run) }
    }
}

// MARK: - Stage 2 Task 14a (contract S14; scan X2, X26; rulings S2-R2, S2-R50, S2-R51; C10-60)
extension BootstrapGateTests {
    fileprivate struct NativeRun {
        let run:RunConfiguration, population:NativeBootstrapPopulationAuthority, readBack:URL
        let guest:ScriptedSerialGuest, port:SerialBootstrapPort, clock:SerialTestClock, rolePolicyDigest:String
        let originals:[[String:Any]]
        // Stage 2 Task 14b: the composition made before INIT (COMPOSEFIRST, the native CLI's order, ruling S2-R55).
        var composition:NativeBootstrapComposition? = nil
    }
    // A native run over the native export (NATIVE_SIDECARS_INPUT): the population from the members sidecar and the
    // read-back; INIT built by BootstrapInit.build(run:…) from the run, the host-fixed rolePolicyDigest and epoch, the
    // receiver-catalogue and runtime-identity sidecars and the population's pins (the call Task 14b's bootstrap-check
    // makes); and the port over a scripted guest whose HANDOFF answers each CHALLENGE (CHANGE edits a HANDOFF's
    // payload at a sequence). The port's device attestation is the run configuration's.
    fileprivate func nativeRun(initial:Int = 1, rawKey:Bool = false,
                               change:((Int,[String:Any]) -> [String:Any])? = nil,
                               handoffRolePolicy:String? = nil, handoffEpoch:Int = 1, handoffGeneration:Int = 1,
                               onHandoff:((Int) -> Void)? = nil, composeFirst:Bool = false,
                               onInit:((RunConfiguration,NativeBootstrapPopulationAuthority) -> Void)? = nil) throws -> NativeRun {
        let n = try NativeApplianceFixture(), appliance = try n.verified(), m = appliance.manifest
        let run = try BootstrapRunFixture(appliance:appliance,durationMs:60000).run
        let members = try ValidatedExecutableMembers.native(manifest:m,records:try n.records(),bytes:try n.readBackBytes())
        let readBack = try n.readBack()
        let population = try NativeVMHost.qualifyBootstrapPopulation(run:run,members:members,readBack:readBack)
        let rolePolicyDigest = try NativeBootstrapComposition.rolePolicyDigest(for:m)
        let inventory = try NativeSidecar.receiverInventory(try n.sidecar("receiver-catalogue.json"),manifest:m)
        let identity = try NativeSidecar.runtimeIdentity(try n.sidecar("runtime-identity.json"),manifest:m)
        let clock = SerialTestClock(monotonic:10,wall:100), originals = runtimeRows()
        // The guest pins what INIT carries; the test double takes them from the members sidecar itself.
        let rows = try #require(try n.document("executable-members.json")["members"] as? [[String:Any]])
        let pins = Dictionary(uniqueKeysWithValues:rows.map { ($0["installedPath"] as! String,$0["memberSHA256"] as! String) })
        let guest = ScriptedSerialGuest(clock:clock) { challenge,sequence in
            onHandoff?(sequence)
            return try self.compositionHandoff(run,originals:originals,sequence:sequence,epoch:sequence == initial ? handoffEpoch:1,
                generation:sequence == initial ? handoffGeneration:1,challenge:challenge,rawKey:rawKey && sequence == initial,
                rolePolicyDigest:sequence == initial ? (handoffRolePolicy ?? rolePolicyDigest):rolePolicyDigest,programPins:pins,
                mutate:change.map { edit in { edit(sequence,$0) } })
        }
        let receiver = Port4050Receiver(); guest.receiver = receiver; guest.start()
        let configuration = try appliance.runConfiguration()
        let port = SerialBootstrapPort(io:guest,clock:clock,receiver:receiver,devices:BootstrapDeviceAttestation(configuration:configuration.configuration))
        if let onInit { guest.onInit = { onInit(run,population) } }
        let early = composeFirst ? try NativeVMHost.composeBootstrap(run:run,port:port,population:population,clock:clock,
                                                                      nonces:BootstrapCountingNonceFake()) : nil
        try port.open(initial:try BootstrapInit.build(run:run,mode:.gate,rolePolicyDigest:rolePolicyDigest,epoch:NativeBootstrapComposition.epoch,
            runtimeIdentity:identity.runtime,inventory:inventory,programPins:population.programPins,
            hostWallMs:identity.buildEpochMs,buildEpochMs:identity.buildEpochMs))
        return NativeRun(run:run,population:population,readBack:readBack,guest:guest,port:port,clock:clock,
                         rolePolicyDigest:rolePolicyDigest,originals:originals,composition:early)
    }
    fileprivate func compose(_ r:NativeRun) throws -> NativeBootstrapComposition {
        try NativeVMHost.composeBootstrap(run:r.run,port:r.port,population:r.population,clock:r.clock,nonces:BootstrapCountingNonceFake())
    }

    // C10-60 (brief): activation needs a composition. A literal-wire qualification's activateBrowser is refused before any
    // capture or preparation, and the qualification is then terminal; the same handoffs would otherwise activate.
    @Test func activate_browser_rejected_without_composition_or_native_constructor() throws {
        let run = try BootstrapRunFixture().run
        let probe = BootstrapProbeFake([try handoff(run),try handoff(run,sequence:2)])
        let qualificationWithoutComposition = try OfflineVMHost.bootstrapCheck(run:run,probe:probe,lifecycle:BootstrapLifecycleFake(),
            executables:try executableAuthority(run),clock:BootstrapTestClock())
        let port = BootstrapActivationFake()
        #expect(throws:VMFailure.admissionUnavailable) { try qualificationWithoutComposition.activateBrowser(port) }
        #expect(port.preparations == 0 && port.handle.calls == 0 && probe.requested.count == 1)
        #expect(throws:VMFailure.terminal) { _ = try qualificationWithoutComposition.currentProofWithoutActivation() }
        // A qualification from the native constructor activates (its composition answers the current challenge).
        let r = try nativeRun()
        let q = try NativeVMHost.bootstrapCheck(run:r.run,composition:try compose(r))
        let native = BootstrapActivationFake()
        #expect(throws:Never.self) { try q.activateBrowser(native) }
        #expect(native.preparations == 1 && native.handle.calls == 1)
    }

    // X2 / S2-R2: the native composition adopts the guest-minted expectations from the first MAC-verified HANDOFF, with
    // the host-fixed rolePolicyDigest (the manifest's rolePolicy component) and epoch 1, and then supervises 15 checks.
    @Test func native_composition_adopts_the_first_handoff_and_supervises_15_checks() throws {
        let r = try nativeRun()
        let n = try NativeApplianceFixture()
        let component = try #require((n.object["components"] as? [[String:Any]])?.first { $0["id"] as? String == "rolePolicy" }?["sha256"] as? String)
        #expect(r.rolePolicyDigest == component && NativeBootstrapComposition.epoch == 1)
        let composition = try compose(r)
        #expect(composition.adoption == nil)   // nothing is adopted before the first HANDOFF is verified
        let q = try NativeVMHost.bootstrapCheck(run:r.run,composition:composition)
        let adopted = composition.adoption?.expectation
        #expect(adopted?.probeEpochDigest == String(repeating:"e",count:64) && adopted?.fixtureInventoryDigest == String(repeating:"f",count:64))
        #expect(adopted?.proxyRuntimeID == String(repeating:"b",count:32) && adopted?.eventSourceID == String(repeating:"a",count:32))
        #expect(adopted?.rolePolicyDigest == component && adopted?.epoch == 1 && adopted?.generation == 1 && adopted?.profile == .networklessV1)
        #expect((try? canonical(adopted?.originalRoleRuntime ?? [])) == (try canonical(r.originals)))
        #expect(composition.adoption?.lostCount == 0)
        #expect(q.usesPort(r.port))
        let stop = GuestStopFake()
        let supervisor = BootstrapSupervisor(port:r.port,clock:r.clock,pause:SerialClockPause(clock:r.clock),guest:stop)
        let outcome = try? supervisor.supervise(qualification:q)
        #expect(outcome == SupervisionOutcome(currentChecks:15,verified:15,windowMs:30000,
            terminal:SerialTerminal(code:"STOPPED",generation:1,lostCount:0,cleanupStatus:"PROVEN",currentChecks:15),
            cleanupProven:true,guestStop:.poweredOff))
        #expect(r.port.events.filter { $0.direction == .guest && $0.kind == .handoff }.count == 16)
        #expect(r.port.probeResults?.count == 94 && r.port.observations.count == 94)
    }

    // X2 / S2-R2: every later current check requires equality with the adopted values and the host-fixed ones; the
    // population (the native inventory) is re-checked at each check too.
    @Test func native_current_checks_require_equality_with_the_adopted_values() throws {
        func setting(_ path:[Any], _ value:Any) -> (Int,[String:Any]) -> [String:Any] {
            { sequence,payload in sequence == 2 ? (try! jsonSetting(payload,at:path,to:value)) as! [String:Any] : payload }
        }
        let control = try nativeRun()
        let admitted = try NativeVMHost.bootstrapCheck(run:control.run,composition:try compose(control))
        #expect(throws:Never.self) { _ = try admitted.requireBrowserAdmission() }
        let changes:[(String,(Int,[String:Any]) -> [String:Any])] = [
            ("probeEpochDigest",setting(["composition","probeEpochDigest"],String(repeating:"1",count:64))),
            ("fixtureInventoryDigest",setting(["composition","fixtureInventoryDigest"],String(repeating:"2",count:64))),
            ("proxyRuntimeId",setting(["composition","proxyRuntimeId"],String(repeating:"3",count:32))),
            ("eventSourceId",setting(["composition","eventCheckpoint","sourceIdentity"],String(repeating:"4",count:32))),
            ("originalRoleRuntime",setting(["composition","roleRuntime",NSNumber(value:1),"pipeId"],String(repeating:"5",count:32))),
            ("rolePolicyDigest",{ sequence,payload in
                guard sequence == 2 else { return payload }
                let other = String(repeating:"6",count:64)
                return (try! jsonSetting(try! jsonSetting(payload,at:["composition","binding","rolePolicyDigest"],to:other),
                                         at:["composition","eventCheckpoint","binding","rolePolicyDigest"],to:other)) as! [String:Any] }),
            ("epoch",{ sequence,payload in
                guard sequence == 2 else { return payload }
                return (try! jsonSetting(try! jsonSetting(payload,at:["composition","binding","epoch"],to:2),
                                         at:["composition","eventCheckpoint","binding","epoch"],to:2)) as! [String:Any] }),
        ]
        for (name,change) in changes {
            let r = try nativeRun(change:change)
            let q = try NativeVMHost.bootstrapCheck(run:r.run,composition:try compose(r))
            #expect(throws:VMFailure.admissionUnavailable,"\(name)") { _ = try q.requireBrowserAdmission() }
            #expect(r.guest.hostKinds.filter { $0 == .stop }.count == 1,"\(name)")   // the refused check is terminal
        }
        // A read-back program that changes after admission fails the next check.
        let drift = try nativeRun()
        let q = try NativeVMHost.bootstrapCheck(run:drift.run,composition:try compose(drift))
        var bytes = try Data(contentsOf:drift.readBack.appendingPathComponent("python3")); bytes[0] ^= 1
        try bytes.write(to:drift.readBack.appendingPathComponent("python3"))
        #expect(throws:VMFailure.admissionUnavailable) { _ = try q.requireBrowserAdmission() }
    }

    // X2 / S2-R2: adoption needs a MAC-verified HANDOFF, and the host-fixed values (rolePolicyDigest, epoch 1,
    // generation 1) are never adopted.
    @Test func native_admission_adopts_nothing_unauthenticated_and_fixes_host_values() throws {
        let control = try nativeRun()
        let admitted = try compose(control)
        #expect(throws:Never.self) { _ = try NativeVMHost.bootstrapCheck(run:control.run,composition:admitted) }
        #expect(admitted.adoption != nil)
        let refused:[(String,() throws -> NativeRun)] = [
            ("raw-capability MAC",{ try self.nativeRun(rawKey:true) }),
            ("guest-chosen rolePolicyDigest",{ try self.nativeRun(handoffRolePolicy:String(repeating:"d",count:64)) }),
            ("epoch 2",{ try self.nativeRun(handoffEpoch:2) }),
            ("generation 2",{ try self.nativeRun(handoffGeneration:2) }),
        ]
        for (name,make) in refused {
            let r = try make()
            let composition = try compose(r)
            #expect(throws:VMFailure.admissionUnavailable,"\(name)") { _ = try NativeVMHost.bootstrapCheck(run:r.run,composition:composition) }
            #expect(composition.adoption == nil,"\(name)")
            #expect(throws:VMFailure.admissionUnavailable,"\(name) once") { _ = try NativeVMHost.bootstrapCheck(run:r.run,composition:composition) }
        }
        // Adoption itself needs the MAC: a HANDOFF MAC'd with the raw capability adopts nothing; a verified one adopts the
        // guest-minted values and keeps the host's rolePolicyDigest and epoch, whatever the HANDOFF says.
        let originals = runtimeRows(), run = control.run, pins = control.population.programPins, any = String(repeating:"0",count:32)
        let forged = try compositionHandoff(run,originals:originals,challenge:any,rawKey:true,rolePolicyDigest:control.rolePolicyDigest,programPins:pins)
        #expect(throws:VMFailure.admissionUnavailable) {
            _ = try BootstrapHandoff.adoptNativeExpectation(data:forged,capability:run.capability,rolePolicyDigest:control.rolePolicyDigest,epoch:1) }
        let good = try compositionHandoff(run,originals:originals,challenge:any,rolePolicyDigest:control.rolePolicyDigest,programPins:pins)
        let adopted = try? BootstrapHandoff.adoptNativeExpectation(data:good,capability:run.capability,rolePolicyDigest:String(repeating:"7",count:64),epoch:3)
        #expect(adopted?.expectation.rolePolicyDigest == String(repeating:"7",count:64) && adopted?.expectation.epoch == 3)
        #expect(adopted?.expectation.probeEpochDigest == String(repeating:"e",count:64) && adopted?.lostCount == 0)
    }

    // X26 and Task 2 m1: requireNativeComposition is called on the native path; a v1 composition is refused there, while
    // the shared requireComposition() still admits it for the offline paths.
    @Test func native_composition_refuses_a_v1_composition() throws {
        let n = try NativeApplianceFixture()
        let r = try nativeRun()
        let v1 = try n.verified(try n.v1Composition())
        let v1Run = try BootstrapRunFixture(appliance:v1,durationMs:60000).run
        #expect(throws:Never.self) { try v1.manifest.requireComposition() }
        #expect(throws:ApplianceFailure.qualificationUnavailable) {
            _ = try NativeVMHost.composeBootstrap(run:v1Run,port:r.port,population:r.population,clock:r.clock) }
        let members = try ValidatedExecutableMembers.native(manifest:v1.manifest,records:try n.records(),bytes:try n.readBackBytes())
        #expect(throws:ApplianceFailure.qualificationUnavailable) {
            _ = try NativeVMHost.qualifyBootstrapPopulation(run:v1Run,members:members,readBack:try n.readBack()) }
        // Control: the v2 run composes with the same port and population.
        #expect(throws:Never.self) { _ = try NativeVMHost.composeBootstrap(run:r.run,port:r.port,population:r.population,clock:r.clock) }
    }
}

// MARK: - Stage 2 Task 14a fix round 1 (rulings S2-R52, S2-R53 M1)
extension BootstrapGateTests {
    // S2-R53 M1: the adoption is committed only when admission completes. Here the initial HANDOFF is MAC-verified,
    // verified in full and its checkpoint accepted, the port's lifecycle begins, and then a later step fails (the
    // composition's clock fails at admission's third sample, `final`): admission fails and nothing is adopted.
    @Test func native_adoption_is_committed_only_when_admission_completes() throws {
        let r = try nativeRun()
        let composition = try NativeVMHost.composeBootstrap(run:r.run,port:r.port,population:r.population,
            clock:FailingAfterClock(base:r.clock,samples:2),nonces:BootstrapCountingNonceFake())
        #expect(throws:(any Error).self) { _ = try NativeVMHost.bootstrapCheck(run:r.run,composition:composition) }
        #expect(r.port.events.contains { $0.direction == .guest && $0.kind == .handoff })   // it got that far
        #expect(composition.adoption == nil)
        // Control: a completed admission commits it.
        let admitted = try nativeRun(), completed = try compose(admitted)
        _ = try NativeVMHost.bootstrapCheck(run:admitted.run,composition:completed)
        #expect(completed.adoption != nil)
    }

    // S2-R52: each recheck point hashes each artifact at most once. The host's full-file hashes of the base, kernel and
    // initramfs, of each read-back program and of the member bytes ("members") are counted in each gap the guest waits
    // through (contract S7's hash budget). Stage 2 Task 14b (ruling S2-R55): the native CLI composes before INIT, so
    // composeBootstrap's recheck lies before the INIT gap, as it does here (composeFirst):
    // - INIT to the initial CHALLENGE: admission's entry, RunAuthority's and its pre-challenge rechecks: 3 of each artifact,
    //   2 of each program (RunAuthority's covers the appliance only);
    // - the initial HANDOFF to the first current CHALLENGE: admission's after-arrival, final and current-proof rechecks
    //   and the first check's before-issue recheck: 4 of each (the worst gap);
    // - between consecutive current CHALLENGEs: one after-arrival and one before-issue recheck: 2 of each;
    // - one native admission as a whole (compose excluded): 6 of each artifact, 5 of each program.
    @Test func native_rechecks_hash_each_artifact_once_per_point() throws {
        final class Marks: @unchecked Sendable {
            let lock = NSLock(); var counts:(@Sendable () -> [String:Int])?; var at:[Int:[String:Int]] = [:]
        }
        let marks = Marks()
        // The counts as INIT arrives at the guest (Task 14b): the gap's start is INIT's write, wherever the harness composed.
        let r = try nativeRun(onHandoff:{ sequence in marks.lock.withLock { if let counts = marks.counts { marks.at[sequence] = counts() } } },
                              composeFirst:true,onInit:{ run,population in
                                  marks.lock.withLock { marks.at[0] = run.appliance.hashCounts.merging(population.hashCounts) { $1 } } })
        let run = r.run, population = r.population
        let counts:@Sendable () -> [String:Int] = { run.appliance.hashCounts.merging(population.hashCounts) { $1 } }
        marks.lock.withLock { marks.counts = counts }
        let artifacts = ["base","kernel","initramfs"], programs = BootstrapExecutableAuthority.requiredPaths + ["members"]
        let atInit = try #require(marks.lock.withLock { marks.at[0] })
        #expect(Set(atInit.keys) == Set(artifacts + programs))
        let q = try NativeVMHost.bootstrapCheck(run:r.run,composition:try #require(r.composition))
        let admitted = counts()
        _ = try q.requireBrowserAdmission(); _ = try q.requireBrowserAdmission()
        let at = marks.lock.withLock { marks.at }
        func gap(_ from:[String:Int]?, _ to:[String:Int]?) -> (artifacts:[Int],programs:[Int]) {
            let delta = { (key:String) in (to?[key] ?? -1000) - (from?[key] ?? 0) }
            return (artifacts.map(delta),programs.map(delta))
        }
        func expectGap(_ g:(artifacts:[Int],programs:[Int]), artifacts a:Int, programs p:Int, _ name:String) {
            #expect(g.artifacts == Array(repeating:a,count:3),"\(name)")
            #expect(g.programs == Array(repeating:p,count:8),"\(name)")
        }
        expectGap(gap(atInit,at[1]),artifacts:3,programs:2,"INIT to the initial CHALLENGE")
        expectGap(gap(at[1],at[2]),artifacts:4,programs:4,"the initial HANDOFF to the first current CHALLENGE")
        expectGap(gap(at[2],at[3]),artifacts:2,programs:2,"between consecutive current CHALLENGEs")
        expectGap(gap(atInit,admitted),artifacts:6,programs:5,"one native admission")
    }
}

// MARK: - Stage 2 Task 14b (contract S8, S9, S11, S12, S13; scan X21, X32; rulings S2-R42, S2-R44, S2-R48, S2-R49, S2-R50, S2-R51, S2-R55)
//
// The native CLI path offline: every VM here is FakeNativeVM behind the VM-factory seam, over the scripted guest. No
// VZVirtualMachine is created, nothing is signed, and nothing reaches a network. The scripted guest learns the run's
// capability from INIT, as a real guest does. Every receipt is offline evidence, never gate evidence.

final class NativeCallCount: @unchecked Sendable {
    private let lock = NSLock(); private var count = 0
    func add() { lock.withLock { count += 1 } }
    var value:Int { lock.withLock { count } }
}

// The VM behind the factory seam: its serial IO is the scripted guest; listen hands the run's receiver to the guest (whose
// positive control then reaches it); start sends READY. GUESTSTOPS says whether the guest powers off when waited for.
private final class FakeNativeVM: NativeVirtualMachine, @unchecked Sendable {
    let guest:ScriptedSerialGuest
    private let lock = NSLock()
    private var running = false, _starts = 0, _hostStops = 0, _waits:[Int] = [], _ports:[UInt32] = [], _guestStops = true
    init(guest:ScriptedSerialGuest) { self.guest = guest }
    var guestStops:Bool { get { lock.withLock { _guestStops } } set { lock.withLock { _guestStops = newValue } } }
    var starts:Int { lock.withLock { _starts } }
    var hostStops:Int { lock.withLock { _hostStops } }
    var guestWaits:[Int] { lock.withLock { _waits } }
    var listenedPorts:[UInt32] { lock.withLock { _ports } }
    // Called as the bounded guest stop begins waiting (fix round 1: a signal during that wait).
    var onGuestWait:(@Sendable () -> Void)?
    // Fix round 2 (S2-R57): when set, serialIO() hands out what this makes instead of the guest, and keeps only a weak
    // reference to it, so a test can see whether anything still holds the IO after the run.
    var serialIOSource:(@Sendable () throws -> any SerialIO)?
    private weak var _issued:AnyObject?
    private var _issues = 0
    var issued:AnyObject? { lock.withLock { _issued } }
    var issues:Int { lock.withLock { _issues } }
    func serialIO() throws -> any SerialIO {
        guard let serialIOSource else { return guest }
        let io = try serialIOSource()
        lock.withLock { _issued = io as AnyObject; _issues += 1 }
        return io
    }
    func listen(receiver:Port4050Receiver, port:UInt32) throws { lock.withLock { _ports.append(port) }; guest.receiver = receiver }
    func start() throws { lock.withLock { _starts += 1; running = true }; guest.start() }
    var stopped:Bool { lock.withLock { !running } }
    func guestStopped(withinMs bound:Int) -> Bool {
        onGuestWait?()
        return lock.withLock { _waits.append(bound); if _guestStops { running = false }; return !running }
    }
    func hostStop() -> Bool { lock.withLock { _hostStops += 1; running = false }; return true }
}
private final class FakeVMFactory: NativeVMFactory, @unchecked Sendable {
    let vm:FakeNativeVM
    private let lock = NSLock(); private var _made:[VMRunConfiguration] = []
    init(_ vm:FakeNativeVM) { self.vm = vm }
    var made:[VMRunConfiguration] { lock.withLock { _made } }
    func make(configuration:VMRunConfiguration) throws -> any NativeVirtualMachine { lock.withLock { _made.append(configuration) }; return vm }
}
private final class FakeRunSignals: NativeRunSignals, @unchecked Sendable {
    private let lock = NSLock(); private var handler:(@Sendable (Int32) -> Void)?; private var _installs = 0, _removals = 0
    var installs:Int { lock.withLock { _installs } }
    var removals:Int { lock.withLock { _removals } }
    func install(_ handler:@escaping @Sendable (Int32) -> Void) -> any NativeSignalInstallation {
        lock.withLock { self.handler = handler; _installs += 1 }
        return FakeSignalInstallation { [self] in lock.withLock { self.handler = nil; _removals += 1 } }
    }
    func fire(_ signal:Int32) { lock.withLock { handler }?(signal) }
}
private struct FakeSignalInstallation: NativeSignalInstallation {
    let onRemove:@Sendable () -> Void
    func remove() { onRemove() }
}
private final class RecordingBrokerSpawner: NativeBrokerSpawner, @unchecked Sendable {
    private let lock = NSLock(); private var _calls:[Int] = []
    var calls:[Int] { lock.withLock { _calls } }
    func spawnBroker(channels:VMChannelSet) throws { lock.withLock { _calls.append(channels.broker.count) } }
}
// A guest stop control that keeps the port's TERMINAL as it is when the bounded guest stop begins.
private final class TerminalAtGuestStop: GuestStopControl, @unchecked Sendable {
    private let port:SerialBootstrapPort, lock = NSLock(); private var first:SerialTerminal??
    init(port:SerialBootstrapPort) { self.port = port }
    var terminalAtFirstWait:SerialTerminal? { lock.withLock { first ?? nil } }
    func guestStopped(withinMs bound:Int) -> Bool {
        let terminal = port.terminal
        lock.withLock { if first == nil { first = .some(terminal) } }
        return true
    }
    func hostStop() -> Bool { true }
}

// The test run's own TMPDIR (under the evidence root, never a transient system directory): the only place these tests
// write releases, receipts and records (contract S12 evidence rules).
private func nativeEvidenceDirectory() throws -> URL {
    URL(fileURLWithPath:try #require(ProcessInfo.processInfo.environment["TMPDIR"]),isDirectory:true)
}

// One native CLI run's world (test values only): the native export as the manifest's directory, a read-back copy with a
// build.json, a synthetic release from a known key in a fresh run directory under the test TMPDIR (the evidence root),
// the scripted guest behind FakeVMFactory, and recording seams. CONFIGURE adjusts the guest before the run.
private final class NativeCLIWorld: @unchecked Sendable {
    static let wallMs = 1764086400000
    static let commit = String(repeating:"c",count:40), buildRecords = [String(repeating:"a",count:64),String(repeating:"b",count:64)]
    static let host = GateReceiptHost(osBuild:"26B131",launcherSHA256:String(repeating:"1",count:64),
                                      launcherCDHash:String(repeating:"2",count:40),entitlements:["com.apple.security.virtualization"])
    let fixture:NativeApplianceFixture, directory:URL, readBack:URL, release:URL, key:Curve25519.Signing.PrivateKey
    let clock = SerialTestClock(monotonic:10,wall:NativeCLIWorld.wallMs)
    let guest:ScriptedSerialGuest, vm:FakeNativeVM, factory:FakeVMFactory
    let signals = FakeRunSignals(), spawner = RecordingBrokerSpawner(), inertMade = NativeCallCount(), hostReads = NativeCallCount()
    private let lock = NSLock(); private var _inert:InertBrokerChannels?, _onInert:((InertBrokerChannels) -> Void)?
    var effects:NativeHostEffects!
    // The HANDOFF of this sequence is MAC'd with the raw capability (refused at admission).
    var rawKeySequence:Int?
    var inert:InertBrokerChannels? { lock.withLock { _inert } }
    var onInert:((InertBrokerChannels) -> Void)? { get { lock.withLock { _onInert } } set { lock.withLock { _onInert = newValue } } }
    // S2-R56 m10: a world removes its run directory and its read-back copy.
    deinit {
        try? FileManager.default.removeItem(at:directory)
        try? FileManager.default.removeItem(at:readBack)
    }
    init() throws {
        fixture = try NativeApplianceFixture()
        directory = try nativeEvidenceDirectory().appendingPathComponent("native-run-" + UUID().uuidString)
        readBack = try fixture.readBack()
        try SerialJSON.record(["version":.integer(1),"commit":.string(Self.commit),
                               "buildRecordSHA256s":.array(Self.buildRecords.map { .string($0) })]).canonical()
            .write(to:readBack.appendingPathComponent("build.json"))
        key = Curve25519.Signing.PrivateKey()
        release = try SyntheticRelease.generate(directory:directory,key:key,wallMs:Self.wallMs)
        guest = ScriptedSerialGuest(clock:clock)
        vm = FakeNativeVM(guest:guest); factory = FakeVMFactory(vm)
        let clock = clock, inertMade = inertMade, hostReads = hostReads
        effects = NativeHostEffects(platform:{ ("Darwin","arm64") },entitlement:{},
            host:{ hostReads.add(); return NativeCLIWorld.host },factory:factory,clock:clock,nonces:SerialCountingNonces(),
            signals:signals,brokers:spawner,
            // S2-R57 (m10(c)): weak, so this closure (kept in the world's own effects) never keeps the world alive.
            inertChannels:{ [weak self] uid in
                guard let self else { throw VMFailure.unavailable }
                inertMade.add()
                let set = try InertBrokerChannels.make(uid:uid)
                let hook = lock.withLock { _inert = set; return _onInert }
                hook?(set)
                return set },
            pause:{ _ in SerialClockPause(clock:clock) })
    }
    func arguments(_ command:String) -> [String] {
        [command,"--manifest",fixture.directory.appendingPathComponent("appliance.json").path,"--release",release.path,
         "--readback",readBack.path]
    }
    var invocation:BootstrapInvocation {
        BootstrapInvocation(manifest:fixture.directory.appendingPathComponent("appliance.json").path,release:release.path,readback:readBack.path)
    }
    var receiptURL:URL { directory.appendingPathComponent("gate-receipt.json") }
    var measurementURL:URL { directory.appendingPathComponent("measurement-record.json") }
    func cli(_ command:String = "bootstrap-check") -> HostCLIResult { HostCLI.run(arguments(command),effects:effects) }
    func written(_ url:URL) -> [String:Any]? {
        (try? Data(contentsOf:url)).flatMap { try? JSONSerialization.jsonObject(with:$0) as? [String:Any] }
    }
    // The INIT the guest received, if any.
    var initBody:SerialJSON? { guest.hostRecords.first { $0.kind == .hostInit }.flatMap { try? SerialJSON.parseCanonical($0.body) } }
}
// The bytes of any file under DIRECTORY that contain NEEDLE (raw), or its lowercase hex.
private func directoryContains(_ directory:URL, bytes needle:Data) -> Bool {
    let hex = Data(needle.map { String(format:"%02x",$0) }.joined().utf8)
    let files = FileManager.default.enumerator(at:directory,includingPropertiesForKeys:nil)?.compactMap { $0 as? URL } ?? []
    return files.contains { url in (try? Data(contentsOf:url)).map { $0.range(of:needle) != nil || $0.range(of:hex) != nil } ?? false }
}

extension BootstrapGateTests {
    // The native CLI world, its scripted guest answering each CHALLENGE with a HANDOFF built from the INIT it received.
    fileprivate func nativeCLIWorld(_ configure:(ScriptedSerialGuest,NativeCLIWorld) -> Void = { _,_ in }) throws -> NativeCLIWorld {
        let world = try NativeCLIWorld(), originals = runtimeRows()
        let guest = world.guest
        guest.handoff = { [unowned guest, unowned world] challenge,sequence in
            let body = try SerialJSON.parseCanonical(try #require(guest.hostRecords.first { $0.kind == .hostInit }?.body))
            let binding = try #require(body["binding"])
            guard case .object(let pins)? = body["programPins"] else { throw VMFailure.admissionUnavailable }
            let run = HandoffRun(runID:try #require(binding["runId"]?.stringValue),manifestDigest:try #require(binding["manifestDigest"]?.stringValue),
                                 configIdentity:try #require(binding["configIdentity"]?.stringValue),
                                 expiresAt:try #require(binding["expiresAtMs"]?.integerValue),
                                 capability:serialBytes(try #require(body["capabilityHex"]?.stringValue)))
            return try self.compositionHandoff(run,originals:originals,sequence:sequence,epoch:1,generation:1,wall:100,monotonic:10,
                challenge:challenge,rawKey:world.rawKeySequence == sequence,rolePolicyDigest:try #require(binding["rolePolicyDigest"]?.stringValue),
                programPins:Dictionary(uniqueKeysWithValues:pins.compactMap { key,value in key.string.flatMap { k in value.stringValue.map { (k,$0) } } }),
                mutate:nil)
        }
        configure(guest,world)
        return world
    }

    // Brief (scan X21, X32): the entitlement is checked first. The test runner is unentitled, so its own check refuses with
    // .entitlementMissing; and an injected probe that refuses stops the native start before any VZ object (or anything
    // else: inputs, host block, inert channels, run configuration, VM) exists.
    @Test func native_constructor_refuses_without_entitlement_before_any_vz_object() throws {
        #expect(throws:VMFailure.entitlementMissing) { try VMHost.requireOwnEntitlement() }   // the test runner is unentitled
        let world = try nativeCLIWorld()
        world.effects.entitlement = { throw VMFailure.entitlementMissing }
        #expect(throws:VMFailure.entitlementMissing) { _ = try VMHost.bootstrapCheck(invocation:world.invocation,effects:world.effects) }
        #expect(world.factory.made.isEmpty && world.vm.starts == 0)
        #expect(world.inertMade.value == 0 && world.hostReads.value == 0 && world.guest.hostRecords.isEmpty)
        #expect(!FileManager.default.fileExists(atPath:world.receiptURL.path))   // no identity, no receipt
        #expect(world.cli().stderr == "entitlementMissing\n")
        // Control: the same world with the probe passing reaches the factory and the VM.
        let control = try nativeCLIWorld()
        _ = control.cli()
        #expect(control.factory.made.count == 1 && control.vm.starts == 1)
    }

    // Brief (S2-D9 A): the native start spawns no broker process: the run never asks its spawner for one.
    @Test func native_start_spawns_no_broker_process() throws {
        let world = try nativeCLIWorld(), spawner = world.spawner
        let result = world.cli()
        #expect(spawner.calls.isEmpty)
        #expect(world.vm.starts == 1 && world.factory.made.count == 1 && result.status == 0)   // the native start ran
    }

    // Brief (contract S12; Task 15 concern 1; S2-R48, S2-R49, Q5): a QUALIFIED run prints exactly the verdict and the
    // receipt's SHA-256 on stdout and exits 0; stderr names the receipt and the verifier it still needs. The receipt's
    // identity and admission come from their bound sources; the capability appears in no output and no file.
    @Test func cli_success_prints_verdict_and_receipt_digest_only() throws {
        let world = try nativeCLIWorld()
        let result = world.cli(), stdout = result.stdout, exitCode = result.status
        let receiptBytes = (try? Data(contentsOf:world.receiptURL)) ?? Data()
        let receiptSHA256 = applianceHash(receiptBytes)
        #expect(stdout == "BOOTSTRAP_CONFINEMENT_QUALIFIED " + receiptSHA256 + "\n"); #expect(exitCode == 0)
        #expect(result.stderr.contains("receipt " + world.receiptURL.path + "\n") && result.stderr.contains("appliance/verify_gate_receipt.py"))
        let receipt = world.written(world.receiptURL), appliance = receipt?["appliance"] as? [String:Any]
        let manifestBytes = try Data(contentsOf:world.fixture.directory.appendingPathComponent("appliance.json"))
        #expect(receipt?["verdict"] as? String == "BOOTSTRAP_CONFINEMENT_QUALIFIED" && receipt?["failureCode"] is NSNull)
        #expect(appliance?["manifestDigest"] as? String == applianceHash(manifestBytes))   // S2-R49: manifest.digest = the file's
        #expect(appliance?["manifestDigest"] as? String == (try world.fixture.manifest().digest))
        let coverage = URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("appliance/abi-coverage-v2.json")
        #expect(appliance?["coverageDigest"] as? String == applianceHash(try Data(contentsOf:coverage)))   // Q5
        let reference = ((world.fixture.object["policy"] as? [String:Any])?["bootstrapComposition"] as? [String:Any])?["referenceDigest"] as? String
        #expect(appliance?["eventReferenceDigest"] as? String == reference)   // Q5
        let outputs = (world.fixture.object["outputs"] as? [[String:Any]]) ?? []
        for id in ["base","kernel","initramfs"] {
            #expect(appliance?[id + "SHA256"] as? String == outputs.first { $0["id"] as? String == id }?["sha256"] as? String,"\(id)")
        }
        #expect(appliance?["buildRecordSHA256s"] as? [String] == NativeCLIWorld.buildRecords)
        #expect((receipt?["repository"] as? [String:Any])?["commit"] as? String == NativeCLIWorld.commit)
        let release = (try? Data(contentsOf:world.release)).flatMap { try? JSONSerialization.jsonObject(with:$0) as? [String:Any] }
        #expect((receipt?["run"] as? [String:Any])?["runId"] as? String == (release?["candidateRelease"] as? [String:Any])?["runId"] as? String)
        #expect((receipt?["run"] as? [String:Any])?["hostStartedAtMs"] as? Int == NativeCLIWorld.wallMs)
        // S2-R48: the admission's digests and lostCount are the adopted HANDOFF's (the scripted guest's "e", "f" and 0).
        let admission = receipt?["admission"] as? [String:Any]
        #expect(admission?["probeEpochDigest"] as? String == String(repeating:"e",count:64))
        #expect(admission?["fixtureInventoryDigest"] as? String == String(repeating:"f",count:64))
        #expect(admission?["lostCount"] as? Int == 0 && admission?["eventCheckpointSequence"] as? Int == 1)
        #expect(((receipt?["probes"] as? [String:Any])?["projection"] as? [Any])?.count == 12)
        // The capability reached the guest in INIT only: not in stdout, stderr, the receipt or any file of the run.
        let capability = try #require(world.initBody?["capabilityHex"]?.stringValue)
        #expect(!stdout.contains(capability) && !result.stderr.contains(capability))
        #expect(!directoryContains(world.directory,bytes:serialBytes(capability)) && !directoryContains(world.readBack,bytes:serialBytes(capability)))
        #expect(world.initBody?["mode"]?.stringValue == "GATE" && world.vm.listenedPorts == [4050])
        #expect(world.signals.installs == 1 && world.signals.removals == 1)
    }

    // Brief (contract S11): measure-boot runs the same start in MEASURE mode and never prints a verdict. Its record (every
    // item UNAVAILABLE until Task 16) is written beside the release; no CHALLENGE is ever sent and no gate receipt exists.
    @Test func measure_boot_never_prints_a_verdict() throws {
        let world = try nativeCLIWorld()
        let result = world.cli("measure-boot"), measureStdout = result.stdout
        #expect(!measureStdout.contains("BOOTSTRAP_CONFINEMENT")); #expect(!result.stderr.contains("BOOTSTRAP_CONFINEMENT"))
        let recordBytes = (try? Data(contentsOf:world.measurementURL)) ?? Data()
        #expect(measureStdout == "MEASUREMENT_RECORD " + applianceHash(recordBytes) + "\n" && result.status == 0)
        let record = world.written(world.measurementURL)
        #expect(record?["kind"] as? String == "MEASUREMENT_RECORD" && record?["mode"] as? String == "MEASURE")
        #expect((record?["items"] as? [[String:Any]])?.map { $0["status"] as? String } == Array(repeating:"UNAVAILABLE",count:28))
        #expect(world.initBody?["mode"]?.stringValue == "MEASURE")
        #expect(world.guest.hostKinds == [.hostInit,.stop])   // no CHALLENGE: no admission path
        #expect(!FileManager.default.fileExists(atPath:world.receiptURL.path))
        #expect(world.vm.starts == 1 && world.vm.guestWaits == [PostTerminalStop.boundMs])
    }

    // Brief: a synthetic release carries synthetic origins only, verifies, and its private key is never on disk.
    @Test func synthetic_release_has_synthetic_origins_and_no_private_key_on_disk() throws {
        let key = Curve25519.Signing.PrivateKey(), privateKeyRaw = key.rawRepresentation
        let directory = try nativeEvidenceDirectory().appendingPathComponent("synthetic-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:directory) }
        let url = try? SyntheticRelease.generate(directory:directory,key:key,wallMs:NativeCLIWorld.wallMs)
        let release = url.flatMap { try? NativeRelease.read($0) }
        #expect(release?.origins == ["https://frontend.acceptance.invalid","https://backend.acceptance.invalid"])
        #expect(!directoryContains(directory,bytes:privateKeyRaw))
        #expect(release?.publicKey == key.publicKey.rawRepresentation)
        // It verifies against its own expected release and key at its issue time, within its window, and not after it.
        let verified = release.flatMap { r in try? ReleaseAuthority(expectedRelease:r.expectedRelease,publicKey:r.publicKey,
            maxAgeMs:r.maxAgeMs,notBefore:r.notBefore,deadline:r.releaseDeadline) }
        #expect(verified.map { authority in (try? ReceiptVerifier.verifyRelease(release!.candidateRelease,authority:authority,
                                                                               atWallTime:NativeCLIWorld.wallMs)) != nil } == true)
        #expect(release.map { $0.releaseDeadline - NativeCLIWorld.wallMs } == SyntheticRelease.validityMs)
        // release.json is canonical with exactly its seven keys; a changed signature no longer verifies.
        let document = url.flatMap { try? JSONSerialization.jsonObject(with:Data(contentsOf:$0)) as? [String:Any] }
        #expect(Set(document?.keys.map { $0 } ?? []) == ["version","expectedRelease","candidateRelease","publicKey","maxAgeMs","notBefore","releaseDeadline"])
        // The CLI command writes one into --out, which then exists once.
        let out = try nativeEvidenceDirectory().appendingPathComponent("synthetic-cli-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:out) }
        let made = HostCLI.run(["synthetic-release","--out",out.path],effects:.system)
        #expect(made.status == 0 && made.stdout == "SYNTHETIC_RELEASE " + out.appendingPathComponent("release.json").path + "\n")
        #expect((try? NativeRelease.read(out.appendingPathComponent("release.json")))?.origins == SyntheticRelease.origins)
        #expect(HostCLI.run(["synthetic-release","--out",out.path],effects:.system).stderr == "RECEIPT_WRITE_DENIED\n")
        // S2-R56 m10: --out is created only once its parent is a durable place; a transient one is refused and left untouched.
        let transient = perUserTemporaryDirectory().appendingPathComponent("synthetic-transient-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:transient) }
        #expect(HostCLI.run(["synthetic-release","--out",transient.path],effects:.system).stderr == "RECEIPT_WRITE_DENIED\n")
        #expect(!FileManager.default.fileExists(atPath:transient.path))
    }

    // Contract S12, Review Focus 4: SIGINT or SIGTERM during the probe epoch stops the VM and writes a FAILED receipt.
    @Test func sigint_during_probe_epoch_stops_vm_and_writes_failed_receipt() throws {
        for signal in [SIGINT,SIGTERM,SIGHUP] {   // S2-R56 m8: SIGHUP exactly as SIGTERM
            let world = try nativeCLIWorld { guest,world in
                let signals = world.signals   // S2-R57: the world's own closures never hold the world
                guest.mutateRequest = { number,request in if number == 21 { signals.fire(signal) }; return request }
            }
            let result = world.cli(), effects = world.vm
            let receipt = world.written(world.receiptURL)
            #expect(receipt?["verdict"] as? String == "BOOTSTRAP_CONFINEMENT_FAILED","\(signal)")
            #expect(receipt?["failureCode"] as? String == "CANCELLED","\(signal)")
            #expect(effects.stopped && effects.hostStops == 1 && effects.guestWaits.isEmpty,"\(signal)")   // no wait for the guest
            #expect(result.status == 78 && result.stdout.isEmpty && result.stderr.hasPrefix("CANCELLED\n"),"\(signal)")
            #expect(world.guest.hostKinds.filter { $0 == .challenge }.count == 1,"\(signal)")   // the probe epoch's only
            #expect(world.guest.hostKinds.filter { $0 == .receiverReply }.count == 20,"\(signal)")   // it ended at request 21
            #expect(world.signals.removals == 1,"\(signal)")
        }
    }

    // S2-R42 (contract S13): the bounded guest stop runs on every terminal path, also where supervise never ran (an
    // admission failure, a READY timeout), and the FAILED receipt is still written, its code on stderr, exit 78.
    @Test func admission_failure_runs_the_bounded_guest_stop_and_writes_a_failed_receipt() throws {
        let cases:[(String,String,(ScriptedSerialGuest,NativeCLIWorld) -> Void,String?)] = [
            ("initial HANDOFF MAC'd with the raw capability","ADMISSION_UNAVAILABLE",{ _,world in world.rawKeySequence = 1 },"STOPPED"),
            ("no READY","READY_TIMEOUT",{ guest,_ in guest.readyAfterMs = nil },nil),
        ]
        for (name,code,configure,terminal) in cases {
            let world = try nativeCLIWorld(configure)
            let result = world.cli()
            let receipt = world.written(world.receiptURL), supervision = receipt?["supervision"] as? [String:Any]
            #expect(receipt?["verdict"] as? String == "BOOTSTRAP_CONFINEMENT_FAILED" && receipt?["failureCode"] as? String == code,"\(name)")
            #expect(world.vm.guestWaits == [PostTerminalStop.boundMs],"\(name)")   // PostTerminalStop.finish ran
            #expect(supervision?["currentChecks"] as? Int == 0 && supervision?["terminalCode"] as? String == terminal,"\(name)")
            #expect(result.status == 78 && result.stdout.isEmpty && result.stderr.hasPrefix(code + "\n"),"\(name)")
            #expect(world.vm.stopped,"\(name)")
        }
    }

    // S2-R42 (contract S8): a byte left unread in an inert channel at the run's stop fails the run.
    @Test func unread_inert_channel_fails_the_run_at_stop() throws {
        let world = try nativeCLIWorld { _,world in
            world.onInert = { set in
                let end = set.pipeDescriptors[1].write
                _ = Data([0x42]).withUnsafeBytes { Darwin.write(end,$0.baseAddress,1) }
            }
        }
        let result = world.cli()
        let receipt = world.written(world.receiptURL)
        #expect(receipt?["verdict"] as? String == "BOOTSTRAP_CONFINEMENT_FAILED" && receipt?["failureCode"] as? String == "INERT_CHANNEL_UNREAD")
        #expect(world.inert?.unreadAtClose == 1 && world.inert?.retiredPipes == 34)
        #expect(result.status == 78 && result.stderr.hasPrefix("INERT_CHANNEL_UNREAD\n"))
        // Everything else held: the supervision completed.
        #expect((receipt?["supervision"] as? [String:Any])?["verified"] as? Int == 15)
    }

    // S2-R44 (Task 13 re-review N1): on the drift path the supervisor waits for the port's stop, which another thread's
    // latch is making, before the bounded guest stop begins: TERMINAL has been read when the guest stop starts.
    @Test func supervisor_waits_for_the_drift_stop_before_the_bounded_guest_stop() throws {
        let run = try BootstrapRunFixture(durationMs:60000).run, originals = runtimeRows()
        let clock = SerialTestClock(monotonic:10,wall:100)
        let guest = ScriptedSerialGuest(clock:clock) { challenge,sequence in
            try self.compositionHandoff(run,originals:originals,sequence:sequence,challenge:challenge)
        }
        let port = try openedSerialPort(guest)
        let composition = try OfflineVMHost.composeBootstrapV1(run:run,probe:port,lifecycle:port,
            population:try BootstrapPopulationFixture(run).authority,
            eventOwner:try OfflineVMHost.installBootstrapEvents(run:run,rolePolicyDigest:String(repeating:"d",count:64),
                epoch:1,generation:1,sourceID:String(repeating:"a",count:32),lostCount:0),
            clock:clock,originalRoleRuntime:originals,rolePolicyDigest:String(repeating:"d",count:64),epoch:1,generation:1,
            probeEpochDigest:String(repeating:"e",count:64),fixtureInventoryDigest:String(repeating:"f",count:64),
            proxyRuntimeID:String(repeating:"b",count:32),nonces:BootstrapCountingNonceFake())
        let q = try OfflineVMHost.bootstrapCheck(run:run,composition:composition)
        // A delivery after the probe epoch is drift: the drift thread's latch stops the port (STOP, then TERMINAL), and its
        // TERMINAL read is held, as a slow guest's would be, until 300 ms after it began.
        let entered = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0)
        guest.gateNextRead(entered:entered,release:release)
        try #require(guest.receiver).handle(stream:PayloadStream(Data()))
        try #require(entered.wait(timeout:.now() + 10) == .success)
        DispatchQueue.global().asyncAfter(deadline:.now() + .milliseconds(300)) { release.signal() }
        let stop = TerminalAtGuestStop(port:port)
        let supervisor = BootstrapSupervisor(port:port,clock:clock,pause:SerialClockPause(clock:clock),guest:stop)
        #expect(throws:(any Error).self) { _ = try supervisor.supervise(qualification:q) }
        #expect(stop.terminalAtFirstWait?.code == "STOPPED")   // TERMINAL was read before the guest stop began
        #expect(supervisor.outcome?.terminal?.code == "STOPPED" && supervisor.outcome?.currentChecks == 0)
        #expect(port.failure == .receiverForbidden)
    }

    // S2-R40 (contract S8): the port-4050 accept is attributed synchronously, inside the delegate, and its read runs off
    // the delegate's queue; an accept outside the positive window is refused there.
    @Test func port_4050_attributes_in_the_delegate_and_reads_off_its_queue() throws {
        final class GatedStream: ReceiverStream, @unchecked Sendable {
            let payload:Data, reading = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0)
            let key:DispatchSpecificKey<Int>, lock = NSLock(); var onReadQueue:Bool?, closed = 0
            init(_ payload:Data, key:DispatchSpecificKey<Int>) { self.payload = payload; self.key = key }
            func read(max:Int, deadline:ContinuousClock.Instant) throws -> Data {
                lock.withLock { onReadQueue = DispatchQueue.getSpecific(key:key) == 7 }
                reading.signal(); release.wait()
                return payload.prefix(max)
            }
            func close() { lock.withLock { closed += 1 } }
        }
        let key = DispatchSpecificKey<Int>(), readQueue = DispatchQueue(label:"test.port4050.read")
        readQueue.setSpecific(key:key,value:7)
        let receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:Data(repeating:3,count:16),positive:true)
        try receiver.open(window:window)
        let stream = GatedStream(receiverPayload(window.nonce),key:key)
        // The delegate returns at once, the accept already counted, while the read waits on the read queue.
        let accepted = onAnotherThread(within:2) { Port4050Wiring.accept(stream:stream,receiver:receiver,readQueue:readQueue) }
        #expect(accepted == true)
        #expect(receiver.acceptsTotal == 1 && receiver.positiveAccepts == 0)
        #expect(stream.reading.wait(timeout:.now() + 2) == .success)
        #expect(stream.lock.withLock { stream.onReadQueue } == true)
        stream.release.signal()
        #expect((try? receiver.close(window)) == 1)
        #expect(receiver.positiveAccepts == 1 && receiver.healthy && stream.lock.withLock { stream.closed } == 1)
        // Outside any window: refused in the delegate, counted outside, closed unread, forbidden.
        let outside = PayloadStream(receiverPayload(window.nonce))
        #expect(!Port4050Wiring.accept(stream:outside,receiver:receiver,readQueue:readQueue))
        #expect(receiver.acceptsOutsideWindows == 1 && outside.closed == 1 && outside.requested.isEmpty && !receiver.healthy)
    }

    // The VZ connection's stream: reads within the deadline, end of file as empty data, a late read throws, close once.
    @Test func descriptor_stream_reads_within_its_deadline_and_closes_once() throws {
        var ends:[Int32] = [-1,-1]
        try #require(socketpair(AF_UNIX,SOCK_STREAM,0,&ends) == 0)
        defer { Darwin.close(ends[1]) }
        let closes = NativeCallCount(), peer = ends[1], own = ends[0]
        let stream = DescriptorReceiverStream(fileDescriptor:own,close:{ closes.add(); Darwin.close(own) })
        let payload = Data("BC1".utf8) + Data(repeating:9,count:16)
        _ = payload.withUnsafeBytes { Darwin.write(peer,$0.baseAddress,$0.count) }
        #expect((try? stream.read(max:19,deadline:.now + .seconds(2))) == payload)
        #expect(throws:(any Error).self) { _ = try stream.read(max:19,deadline:.now + .milliseconds(100)) }
        Darwin.shutdown(peer,SHUT_WR)
        #expect((try? stream.read(max:19,deadline:.now + .seconds(2))) == Data())
        stream.close(); stream.close()
        #expect(closes.value == 1)
        #expect(throws:(any Error).self) { _ = try stream.read(max:19,deadline:.now + .seconds(1)) }
    }

    // Contract S12, Review Focus 4; S2-R56 m8: the production signal handlers ignore SIGINT, SIGTERM and SIGHUP as process
    // actions while installed, make one source per signal that delivers it to the run, and on removal cancel the sources and
    // restore the previous actions. The sources are injected: no real signal is sent to the shared test process. Setting
    // and restoring the three dispositions is real (it only ever moves them to "ignore" and back).
    @Test func production_signals_reach_the_run_and_are_restored() throws {
        // A disposition as a number: 0 is SIG_DFL, 1 is SIG_IGN.
        func action(_ number:Int32) -> Int { var old = sigaction(); sigaction(number,nil,&old); return unsafeBitCast(old.__sigaction_u.__sa_handler,to:Int.self) }
        final class Source: NativeSignalSource, @unchecked Sendable {
            let number:Int32, deliver:@Sendable () -> Void, lock = NSLock(); var cancelled = false
            init(_ number:Int32, _ deliver:@escaping @Sendable () -> Void) { self.number = number; self.deliver = deliver }
            func cancel() { lock.withLock { cancelled = true } }
        }
        final class Made: @unchecked Sendable { let lock = NSLock(); var sources:[Source] = [], seen:[Int32] = [] }
        let made = Made()
        let signals = SystemRunSignals(makeSource:{ number,_,deliver in
            let source = Source(number,deliver); made.lock.withLock { made.sources.append(source) }; return source })
        #expect(SystemRunSignals.handled == [SIGINT,SIGTERM,SIGHUP])
        let before = [SIGINT,SIGTERM,SIGHUP].map(action)
        let installation = signals.install { number in made.lock.withLock { made.seen.append(number) } }
        let sources = made.lock.withLock { made.sources }
        #expect(sources.map(\.number) == [SIGINT,SIGTERM,SIGHUP])
        #expect([SIGINT,SIGTERM,SIGHUP].allSatisfy { action($0) == unsafeBitCast(SIG_IGN,to:Int.self) })
        sources.forEach { $0.deliver() }
        #expect(made.lock.withLock { made.seen } == [SIGINT,SIGTERM,SIGHUP])
        installation.remove()
        #expect(sources.allSatisfy { source in source.lock.withLock { source.cancelled } })
        #expect([SIGINT,SIGTERM,SIGHUP].map(action) == before)
    }

    // Contract S9, S12: the receipt's host block is this process's own: its macOS build, executable digest, code directory
    // hash and entitlement keys. The test runner is not the signed launcher, so its block is never valid.
    @Test func host_identity_reads_this_process_signature() throws {
        let host = try NativeHostIdentity.current()
        let shaped = GateReceiptHost(osBuild:host.osBuild,launcherSHA256:host.launcherSHA256,launcherCDHash:host.launcherCDHash,
                                     entitlements:GateReceiptHost.entitlements)
        #expect(shaped.valid)   // a macOS build, 64 and 40 lowercase hex
        #expect(host.entitlements != GateReceiptHost.entitlements && !host.valid)
    }

    // Scan X32: exactly the three absolute inputs for bootstrap-check and measure-boot, and --out for synthetic-release; any
    // other shape is usage. A failure before the run's identity prints its code and writes nothing.
    @Test func cli_takes_exactly_its_absolute_inputs() throws {
        let good = ["--manifest","/m/appliance.json","--release","/r/release.json","--readback","/b"]
        #expect(try HostDispatch.measureInvocation(["measure-boot"] + good) == BootstrapInvocation(manifest:"/m/appliance.json",
                                                                                               release:"/r/release.json",readback:"/b"))
        #expect(try HostDispatch.parse(["measure-boot"] + good) == .measureBoot)
        #expect(try HostDispatch.syntheticReleaseDirectory(["synthetic-release","--out","/r"]) == "/r")
        #expect(try HostDispatch.parse(["synthetic-release","--out","/r"]) == .syntheticRelease)
        #expect(try HostDispatch.bootstrapInvocation(["bootstrap-check"]) == nil && HostDispatch.parse(["bootstrap-check"]) == .bootstrapCheck)
        let shapes:[[String]] = [
            ["bootstrap-check"] + good.dropLast(2), ["bootstrap-check"] + good + ["--extra"], ["measure-boot"],
            ["bootstrap-check","--release","/r","--manifest","/m","--readback","/b"], ["measure-boot"] + good.dropLast() + ["b"],
            ["synthetic-release"], ["synthetic-release","--out","r"], ["synthetic-release","--out","/r","--force"],
        ]
        for shape in shapes {
            #expect(throws:VMFailure.usage,"\(shape)") { _ = try HostDispatch.parse(shape) }
            #expect(HostCLI.run(shape,effects:.system) == HostCLIResult(stdout:"",stderr:"usage\n",status:78),"\(shape)")
        }
        let world = try nativeCLIWorld()
        var missing = world.arguments("bootstrap-check"); missing[2] = world.directory.appendingPathComponent("absent.json").path
        #expect(HostCLI.run(missing,effects:world.effects) == HostCLIResult(stdout:"",stderr:"INVALID_MANIFEST\n",status:78))
        #expect(world.factory.made.isEmpty && !FileManager.default.fileExists(atPath:world.receiptURL.path))
        // A release in a transient directory (the per-user system temporary area macOS purges) has nowhere durable for its
        // receipt: refused before any VM (contract S12 evidence rules).
        let transient = perUserTemporaryDirectory().appendingPathComponent("native-release-" + UUID().uuidString)
        try FileManager.default.createDirectory(at:transient,withIntermediateDirectories:true)
        defer { try? FileManager.default.removeItem(at:transient) }
        try Data(contentsOf:world.release).write(to:transient.appendingPathComponent("release.json"))
        var elsewhere = world.arguments("bootstrap-check"); elsewhere[4] = transient.appendingPathComponent("release.json").path
        #expect(HostCLI.run(elsewhere,effects:world.effects) == HostCLIResult(stdout:"",stderr:"RECEIPT_WRITE_DENIED\n",status:78))
        #expect(world.factory.made.isEmpty && !FileManager.default.fileExists(atPath:transient.appendingPathComponent("gate-receipt.json").path))
        // One run per release: a second run with the same release is refused before any VM.
        _ = world.cli()
        let again = try nativeCLIWorld()
        again.effects.factory = world.factory
        #expect(HostCLI.run(world.arguments("bootstrap-check"),effects:again.effects).stderr == "RECEIPT_WRITE_DENIED\n")
        #expect(world.factory.made.count == 1)
    }

    // S2-R49: the receipt's manifestDigest is manifest.digest and the verifier hashes the file, so a manifest file that is not
    // the canonical encoding is refused before any VM, though it decodes to the same manifest.
    @Test func a_manifest_file_that_is_not_canonical_is_refused_before_any_vm() throws {
        let world = try nativeCLIWorld()
        let copy = try nativeEvidenceDirectory().appendingPathComponent("manifest-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:copy) }
        try FileManager.default.copyItem(at:world.fixture.directory,to:copy)
        let spaced = try JSONSerialization.data(withJSONObject:world.fixture.object,options:[.prettyPrinted,.sortedKeys,.withoutEscapingSlashes])
        try FileManager.default.removeItem(at:copy.appendingPathComponent("appliance.json"))
        try spaced.write(to:copy.appendingPathComponent("appliance.json"))
        #expect((try? ApplianceManifest.decode(spaced))?.digest == (try world.fixture.manifest().digest))   // the same manifest
        var arguments = world.arguments("bootstrap-check"); arguments[2] = copy.appendingPathComponent("appliance.json").path
        #expect(HostCLI.run(arguments,effects:world.effects) == HostCLIResult(stdout:"",stderr:"IDENTITY_MISMATCH\n",status:78))
        #expect(world.factory.made.isEmpty && !FileManager.default.fileExists(atPath:world.receiptURL.path))
        // Control: the canonical file in the same copied directory runs.
        try FileManager.default.removeItem(at:copy.appendingPathComponent("appliance.json"))
        try world.fixture.bytes.write(to:copy.appendingPathComponent("appliance.json"))
        #expect(HostCLI.run(arguments,effects:world.effects).status == 0 && world.factory.made.count == 1)
    }

    // S2-R51 Q4: release.json is read strictly, and its candidate must verify against its expected release and key at the
    // run's start, before any VM; otherwise INVALID_SIGNATURE and no receipt.
    @Test func release_json_is_read_strictly_and_must_verify() throws {
        let world = try nativeCLIWorld()
        let raw = try Data(contentsOf:world.release)
        let document = try #require(try JSONSerialization.jsonObject(with:raw) as? [String:Any])
        #expect((try? NativeRelease.decode(raw))?.origins == SyntheticRelease.origins)
        let malformed:[(String,(inout [String:Any]) -> Void)] = [
            ("version",{ $0["version"] = 2 }), ("extra key",{ $0["extra"] = 0 }), ("missing key",{ $0.removeValue(forKey:"notBefore") }),
            ("short key",{ $0["publicKey"] = String(repeating:"0",count:63) }), ("zero age",{ $0["maxAgeMs"] = 0 }),
            ("deadline before notBefore",{ $0["releaseDeadline"] = 1 }), ("candidate not a release",{ $0["candidateRelease"] = ["version":1] }),
        ]
        for (name,change) in malformed {
            #expect(throws:VMFailure.invalidSignature,"\(name)") { _ = try NativeRelease.decode(try nativeCanonical(nativeChanged(document,change))) }
        }
        let spacedText = String(decoding:raw,as:UTF8.self).replacingOccurrences(of:"\"version\":1}",with:"\"version\": 1}")
        #expect(spacedText != String(decoding:raw,as:UTF8.self))
        #expect(throws:VMFailure.invalidSignature) { _ = try NativeRelease.decode(Data(spacedText.utf8)) }
        // Another key's signature: well formed, but it does not verify.
        var forged = document
        forged["publicKey"] = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.map { String(format:"%02x",$0) }.joined()
        try FileManager.default.removeItem(at:world.release)
        try nativeCanonical(forged).write(to:world.release)
        #expect((try? NativeRelease.read(world.release)) != nil)
        #expect(world.cli() == HostCLIResult(stdout:"",stderr:"invalidSignature\n",status:78))
        #expect(world.factory.made.isEmpty && !FileManager.default.fileExists(atPath:world.receiptURL.path))
    }
}

// MARK: - Stage 2 Task 14b fix round 1 (ruling S2-R56: review minors m1–m10)

// A pause cut short, as by a forward wall-clock step: it advances the clock by half what was asked (at least 1 ms).
private struct ShortPause: SupervisionPause {
    let clock:SerialTestClock
    func pause(milliseconds:Int) { clock.advance(by:max(1,milliseconds / 2)) }
}
// A pause that is interrupted once it has paused AFTER times; each pause advances the clock in full.
private final class InterruptedAfterPause: SupervisionPause, @unchecked Sendable {
    let clock:SerialTestClock, after:Int
    private let lock = NSLock(); private var pauses = 0
    init(clock:SerialTestClock, after:Int) { self.clock = clock; self.after = after }
    func pause(milliseconds:Int) { lock.withLock { pauses += 1 }; clock.advance(by:milliseconds) }
    var interrupted:Bool { lock.withLock { pauses >= after } }
}
// The CLI world's pause, honouring the run's cancellation: interrupted once it is cancelled; the clock still advances.
private struct CancellationClockPause: SupervisionPause {
    let clock:SerialTestClock, cancellation:NativeRunCancellation
    func pause(milliseconds:Int) { clock.advance(by:milliseconds) }
    var interrupted:Bool { cancellation.cancelled }
}
// The per-user system temporary area macOS purges (never a durable record's home).
func perUserTemporaryDirectory() -> URL {
    var buffer = [CChar](repeating:0,count:Int(PATH_MAX))
    let path = confstr(_CS_DARWIN_USER_TEMP_DIR,&buffer,buffer.count) > 0
        ? String(decoding:buffer.prefix { $0 != 0 }.map { UInt8(bitPattern:$0) },as:UTF8.self) : "/private/var/folders/"
    return URL(fileURLWithPath:path)
}

extension BootstrapGateTests {
    // m1 (S2-R55, contract S7): the native CLI run composes before INIT, so INIT's gap to the initial CHALLENGE holds
    // admission's entry, RunAuthority's and its pre-challenge rechecks only: 3 full hashes of the base.
    @Test func native_run_composes_before_init() throws {
        final class Base: @unchecked Sendable { let lock = NSLock(); var atInit:Int?, atChallenge:Int? }
        let base = Base()
        let world = try nativeCLIWorld { guest,world in
            let factory = world.factory
            let hashes = { [weak factory] in factory?.made.first?.appliance.hashCounts["base"] }   // the guest never holds its factory
            guest.onInit = { let value = hashes(); base.lock.withLock { base.atInit = value } }
            guest.mutateRequest = { number,request in
                if number == 1 { let value = hashes(); base.lock.withLock { base.atChallenge = value } }   // at the initial CHALLENGE
                return request
            }
        }
        let result = world.cli()
        let (atInit,atChallenge) = base.lock.withLock { (base.atInit,base.atChallenge) }
        #expect(result.status == 0 && atInit != nil)
        #expect(atChallenge.flatMap { challenge in atInit.map { challenge - $0 } } == 3)
    }

    // m2 (contract S13): check k is issued at anchor + k × 2000 ms of host monotonic time, never earlier, even when the
    // pause returns early (a wall-clock step cutting a wall-bounded wait short).
    @Test func supervisor_waits_for_its_monotonic_target_when_the_pause_returns_early() throws {
        let r = try supervisedRun(pause:{ ShortPause(clock:$0) })
        #expect(throws:Never.self) { _ = try r.result.get() }
        #expect(r.supervisor.log == (1...15).map { SupervisionEvent.check($0,atMs:r.anchor + 2000*$0) } + [.stop(atMs:r.anchor + 30000)])
    }

    // m8(a): an interrupted pause (the run was cancelled) ends supervision at once: no further check is logged or issued.
    @Test func supervision_ends_at_once_when_its_pause_is_interrupted() throws {
        let r = try supervisedRun(pause:{ InterruptedAfterPause(clock:$0,after:3) })
        #expect(throws:VMFailure.cancelled) { _ = try r.result.get() }
        #expect(r.supervisor.log == (1...2).map { SupervisionEvent.check($0,atMs:r.anchor + 2000*$0) })
        #expect(r.supervisor.outcome?.currentChecks == 2 && r.supervisor.outcome?.verified == 2)
    }

    // m2, m8(a): the production pause waits its time on the monotonic clock, returns at once when the run is cancelled, and
    // then reports itself interrupted.
    @Test func cancellation_pause_returns_at_once_once_cancelled() throws {
        let cancellation = NativeRunCancellation(), pause = CancellableSupervisionPause(cancellation:cancellation)
        let start = ContinuousClock.now
        pause.pause(milliseconds:30)
        #expect(ContinuousClock.now - start >= .milliseconds(30) && !pause.interrupted)
        DispatchQueue.global().asyncAfter(deadline:.now() + .milliseconds(50)) { cancellation.cancel(signal:SIGTERM) }
        #expect(onAnotherThread(within:3) { pause.pause(milliseconds:10000); return true } == true)
        #expect(pause.interrupted && cancellation.signal == SIGTERM)
        cancellation.cancel(signal:SIGINT)
        #expect(cancellation.signal == SIGTERM)   // the first signal is the run's
    }

    // m3: measure-boot still writes its record, but exits 78 with the run's code when no TERMINAL was read.
    @Test func measure_boot_without_a_terminal_exits_78_with_the_run_code() throws {
        let cases:[(String,String,(ScriptedSerialGuest,NativeCLIWorld) -> Void)] = [
            ("no READY","READY_TIMEOUT",{ guest,_ in guest.readyAfterMs = nil }),
            ("a signal at INIT","CANCELLED",{ guest,world in let signals = world.signals; guest.onInit = { signals.fire(SIGTERM) } }),
        ]
        for (name,code,configure) in cases {
            let world = try nativeCLIWorld(configure)
            let result = world.cli("measure-boot")
            #expect(result.status == 78 && result.stdout.isEmpty && result.stderr.hasPrefix(code + "\n"),"\(name)")
            #expect(result.stderr.contains("measurement record " + world.measurementURL.path),"\(name)")
            #expect(world.written(world.measurementURL)?["kind"] as? String == "MEASUREMENT_RECORD","\(name)")   // still written
            #expect(!result.stderr.contains("BOOTSTRAP_CONFINEMENT"),"\(name)")
        }
    }

    // m4: a failure the port recorded before the signal keeps its code; the signal is only the run's failure when nothing
    // failed before it.
    @Test func a_failure_recorded_before_the_signal_keeps_its_code() throws {
        let world = try nativeCLIWorld { guest,world in
            let signals = world.signals
            guest.mutateRequest = { [unowned guest] number,request in
                if number == 21 {
                    guest.receiver?.handle(stream:PayloadStream(Data()))   // outside any window: RECEIVER_FORBIDDEN
                    signals.fire(SIGTERM)
                }
                return request
            }
        }
        let result = world.cli()
        let receipt = world.written(world.receiptURL)
        #expect(receipt?["failureCode"] as? String == "RECEIVER_FORBIDDEN")
        #expect(result.stderr.hasPrefix("RECEIVER_FORBIDDEN\n") && world.vm.hostStops == 1 && world.vm.guestWaits.isEmpty)
        // A host-side refusal caught before the signal (here a HANDOFF MAC'd with the raw capability; the signal arrives
        // during the bounded guest stop that follows) also keeps its code.
        let refused = try nativeCLIWorld { _,world in
            world.rawKeySequence = 1
            let signals = world.signals
            world.vm.onGuestWait = { signals.fire(SIGTERM) }
        }
        let refusedResult = refused.cli()
        #expect(refused.written(refused.receiptURL)?["failureCode"] as? String == "ADMISSION_UNAVAILABLE")
        #expect(refusedResult.stderr.hasPrefix("ADMISSION_UNAVAILABLE\n") && refused.vm.guestWaits == [PostTerminalStop.boundMs])
    }

    // m8(a): a signal during supervision cancels the run there: FAILED CANCELLED, no wait for the guest, fewer than 15 checks.
    @Test func cancel_during_supervision_ends_the_run_cancelled() throws {
        let world = try nativeCLIWorld { guest,world in
            let signals = world.signals
            guest.afterHandoff = { sequence in if sequence == 3 { signals.fire(SIGINT) } }
        }
        let clock = world.clock
        world.effects.pause = { CancellationClockPause(clock:clock,cancellation:$0) }
        let result = world.cli()
        let receipt = world.written(world.receiptURL), supervision = receipt?["supervision"] as? [String:Any]
        #expect(receipt?["verdict"] as? String == "BOOTSTRAP_CONFINEMENT_FAILED" && receipt?["failureCode"] as? String == "CANCELLED")
        #expect((supervision?["currentChecks"] as? Int).map { $0 >= 1 && $0 < 15 } == true)
        #expect(world.vm.hostStops == 1 && world.vm.guestWaits.isEmpty && result.status == 78)
    }
}

// MARK: - Stage 2 Task 14b fix round 2 (ruling S2-R57)

// The scripted guest's serial IO, holding the run configuration's own host IO (and with it the private pipes' loan) for as
// long as it exists: the loan comes back only once nothing holds this IO.
private final class LoanHoldingSerialIO: SerialIO, @unchecked Sendable {
    private let guest:ScriptedSerialGuest, loan:any SerialIO
    init(guest:ScriptedSerialGuest, loan:any SerialIO) { self.guest = guest; self.loan = loan }
    func wait(writable:Bool, timeoutMs:Int) throws -> Bool { try guest.wait(writable:writable,timeoutMs:timeoutMs) }
    func read(max:Int) throws -> Data { try guest.read(max:max) }
    func write(_ data:Data) throws -> Int { try guest.write(data) }
}

extension BootstrapGateTests {
    // S2-R57 (m10(c)): a native CLI world is released when its test lets go of it (nothing the world owns holds it), and its
    // release removes its run directory and its read-back copy. Here the world's guest fires a signal from a closure, as
    // several CLI tests do.
    @Test func a_native_cli_world_is_released_and_removes_its_directories() throws {
        weak var released:NativeCLIWorld?
        var paths:[String] = [], ran = false
        do {
            let world = try nativeCLIWorld { guest,world in
                let signals = world.signals
                guest.afterHandoff = { sequence in if sequence == 3 { signals.fire(SIGINT) } }
            }
            ran = world.cli().status == 78 && FileManager.default.fileExists(atPath:world.receiptURL.path)
            paths = [world.directory.path,world.readBack.path]
            released = world
        }
        #expect(ran)
        #expect(released == nil)
        #expect(paths.count == 2 && paths.allSatisfy { !FileManager.default.fileExists(atPath:$0) })
    }

    // S2-R57 (contract S7): once a run ends nothing holds its port, so the IO the port read through is released and the run
    // configuration's pipes have their loan back: close() closes them. On a PASSED gate run (its port began the admitted
    // lifecycle), a cancelled one (its cancellation read the port's failure) and a measurement run.
    @Test func the_port_and_its_serial_io_are_released_after_a_run() throws {
        let cases:[(String,String,Int32,(ScriptedSerialGuest,NativeCLIWorld) -> Void)] = [
            ("passed","bootstrap-check",0,{ _,_ in }),
            ("cancelled in supervision","bootstrap-check",78,{ guest,world in
                let signals = world.signals
                guest.afterHandoff = { sequence in if sequence == 3 { signals.fire(SIGINT) } } }),
            ("measurement","measure-boot",0,{ _,_ in }),
        ]
        for (name,command,status,configure) in cases {
            let world = try nativeCLIWorld { guest,world in
                configure(guest,world)
                let factory = world.factory
                world.vm.serialIOSource = { [unowned guest, weak factory] in
                    guard let configuration = factory?.made.last else { throw VMFailure.descriptor }
                    return LoanHoldingSerialIO(guest:guest,loan:try configuration.serialIO())
                }
            }
            let result = world.cli(command)
            let configuration = try #require(world.factory.made.first,"\(name)")
            #expect(result.status == status && world.vm.issues == 1,"\(name)")
            #expect(world.vm.issued == nil,"\(name)")   // the port, its CancellableSerialIO and this IO are gone
            #expect(configuration.serial.close(),"\(name)")   // so the loan is back, and the pipes close
        }
    }
}
