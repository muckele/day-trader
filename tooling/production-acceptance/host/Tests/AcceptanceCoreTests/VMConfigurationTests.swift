import Foundation
import Testing
import Virtualization
@testable import AcceptanceCore

struct ApplianceFixture {
    let object:[String:Any], expected:String, locations:[String:URL]
    init() throws {
        let path = try #require(ProcessInfo.processInfo.environment["M3_APPLIANCE_INPUT"])
        let url = URL(fileURLWithPath:path), bytes = try Data(contentsOf:url)
        try #require(bytes.count <= 131072)
        let bundle = try #require(JSONSerialization.jsonObject(with:bytes) as? [String:Any])
        try #require(Set(bundle.keys) == Set(["bundleVersion","manifest","expectedManifestDigest","files"]))
        try #require(bundle["bundleVersion"] as? Int == 1)
        try #require(bundle["files"] as? [String:String] == ["base":"base.synthetic","kernel":"kernel.synthetic","initramfs":"initramfs.synthetic"])
        object = try #require(bundle["manifest"] as? [String:Any]); expected = try #require(bundle["expectedManifestDigest"] as? String)
        locations = ["base","kernel","initramfs"].reduce(into:[:]) { $0[$1] = url.deletingLastPathComponent().appendingPathComponent($1+".synthetic") }
    }
    func wire(_ value:[String:Any]? = nil) throws -> Data { try JSONSerialization.data(withJSONObject:value ?? object,options:[.sortedKeys,.withoutEscapingSlashes]) }
    func manifest() throws -> ApplianceManifest { try ApplianceManifest.decode(wire()) }
    func legacyObject() -> [String:Any] {
        var x = object, policy = x["policy"] as! [String:Any], layout = policy["layout"] as! [String:Any]
        layout.removeValue(forKey:"browserWorker"); policy["layout"] = layout; policy.removeValue(forKey:"bootstrapComposition")
        policy["kernelFeatures"] = (policy["kernelFeatures"] as! [String]).filter { !["CONFIG_AUDIT","CONFIG_AUDITSYSCALL","CONFIG_INOTIFY_USER","CONFIG_IPC_NS","CONFIG_PROC_CHILDREN"].contains($0) }
        x["policy"] = policy; x["manifestVersion"] = 1
        x["components"] = (x["components"] as! [[String:Any]]).filter { $0["id"] as? String != "browserWorker" }
        return x
    }
    func verified() throws -> ArtifactVerifiedAppliance { try manifest().verifyArtifacts(locations:locations,expectedManifestDigest:expected) }
    func inventoryBytes() throws -> Data {
        let path = try #require(ProcessInfo.processInfo.environment["M3_APPLIANCE_INPUT"])
        return try Data(contentsOf:URL(fileURLWithPath:path).deletingLastPathComponent().appendingPathComponent("executable-members.json"))
    }
    func memberBytes() -> [String:Data] {
        let literals = [("browserWorker","/opt/acceptance/guest/browser-worker.cjs"),("controller","/opt/acceptance/guest/controller.cjs"),
                        ("proxy","/opt/acceptance/guest/proxy.py"),("verifier","/opt/acceptance/guest/verifier.cjs"),
                        ("node","/opt/acceptance/runtime/node/bin/node"),("python","/opt/acceptance/runtime/python/bin/python3"),
                        ("chromium","/opt/acceptance/runtime/chromium/chrome")]
        return Dictionary(uniqueKeysWithValues:literals.map { id,path in
            (path,Data(((["node","python","chromium"].contains(id) ? "SYNTHETIC NONBOOTABLE ":"SYNTHETIC ")+id+"\n").utf8))
        })
    }
    func policy(_ section:String,_ key:String,_ value:Any) -> [String:Any] {
        var result = object, p = result["policy"] as! [String:Any], row = p[section] as! [String:Any]
        row[key] = value; p[section] = row; result["policy"] = p; return result
    }
}
@Suite(.serialized) struct VMConfigurationTests {
    @Test func v1_manifest_payload_and_reference_match_python() throws {
        let f = try ApplianceFixture()
        #expect((try? ApplianceManifest.decode(f.wire()).digest) == f.expected)
        let m = try f.manifest(); #expect(try m.canonicalBytes() == f.wire())
        let p = f.object["policy"] as! [String:Any], composition = p["bootstrapComposition"] as! [String:Any]
        #expect(composition["referenceDigest"] as? String == "a2e1be5762976e07f270c6646ce5e4d94c48efcc2c78dacaf29ed3e32471be7d")
        var x = f.object, policy = p, changed = composition
        changed["referenceDigest"] = String(repeating:"0",count:64); policy["bootstrapComposition"] = changed; x["policy"] = policy
        #expect(throws:ApplianceFailure.policy) { _ = try ApplianceManifest.decode(f.wire(x)) }
    }
    @Test func v1_proc_children_required_for_composition_only() throws {
        let f = try ApplianceFixture(), p = f.object["policy"] as! [String:Any], features = p["kernelFeatures"] as! [String]
        #expect(features.contains("CONFIG_PROC_CHILDREN")); #expect(features == features.sorted())
        var x = f.object, policy = p; policy["kernelFeatures"] = features.filter { $0 != "CONFIG_PROC_CHILDREN" }; x["policy"] = policy
        #expect(throws:ApplianceFailure.kernelFeature) { _ = try ApplianceManifest.decode(f.wire(x)) }
        let legacy = f.legacyObject(), lf = (legacy["policy"] as! [String:Any])["kernelFeatures"] as! [String]
        #expect(!lf.contains("CONFIG_PROC_CHILDREN")); #expect(lf.count == 11)
        #expect(throws:Never.self) { _ = try ApplianceManifest.decode(f.wire(legacy)) }
    }
    // Stage 2 Task 18a (contract S5): CONFIG_IPC_NS joins the v2 feature list only.
    @Test func v2_feature_list_includes_ipc_ns() throws {
        let f = try ApplianceFixture(), p = f.object["policy"] as! [String:Any], features = p["kernelFeatures"] as! [String]
        #expect(features.contains("CONFIG_IPC_NS")); #expect(features == features.sorted()); #expect(features.count == 16)
        #expect(throws:Never.self) { _ = try ApplianceManifest.decode(f.wire()) }
        var x = f.object, policy = p; policy["kernelFeatures"] = features.filter { $0 != "CONFIG_IPC_NS" }; x["policy"] = policy
        #expect(throws:ApplianceFailure.kernelFeature) { _ = try ApplianceManifest.decode(f.wire(x)) }
        let lf = (f.legacyObject()["policy"] as! [String:Any])["kernelFeatures"] as! [String]
        #expect(!lf.contains("CONFIG_IPC_NS")); #expect(lf.count == 11)
    }
    @Test func v1_legacy_manifest_cannot_admit_bootstrap() throws {
        let f = try ApplianceFixture(), raw = try f.wire(f.legacyObject()), legacy = try ApplianceManifest.decode(raw)
        #expect(try legacy.canonicalBytes() == raw)
        #expect(throws:ApplianceFailure.qualificationUnavailable) { try legacy.requireComposition() }
        var missing = f.object
        missing["components"] = (missing["components"] as! [[String:Any]]).filter { $0["id"] as? String != "browserWorker" }
        missing["missingPayload"] = ["browserWorker"]; missing["payloadState"] = "INCOMPLETE"
        let incomplete = try ApplianceManifest.decode(f.wire(missing))
        #expect(throws:ApplianceFailure.payloadIncomplete) { try incomplete.requireComposition() }
    }
    @Test func v1_worker_direct_mapping_and_member_bytes_required() throws {
        let f = try ApplianceFixture(), appliance = try f.verified()
        #expect(throws:Never.self) {
            let inventory = try OfflineInstalledExecutableInventory.decode(f.inventoryBytes(),appliance:appliance)
            _ = try inventory.validateMemberBytes(f.memberBytes())
            for row in inventory.records where !row.memberPath.isEmpty { #expect(row.memberSHA256 != row.artifactSHA256) }
        }
        let original = try JSONSerialization.jsonObject(with:f.inventoryBytes()) as! [String:Any]
        for key in ["componentId","memberPath","installedPath","memberSHA256","artifactSHA256","sizeBytes"] {
            var document = original, rows = document["members"] as! [[String:Any]]
            rows[0][key] = key == "sizeBytes" ? 123 as Any : key.contains("SHA256") ? String(repeating:"0",count:64) : "guestProbes"
            document["members"] = rows
            #expect(throws:ApplianceFailure.artifactMismatch) { _ = try OfflineInstalledExecutableInventory.decode(f.wire(document),appliance:appliance) }
        }
        let inventory = try OfflineInstalledExecutableInventory.decode(f.inventoryBytes(),appliance:appliance)
        for row in inventory.records {
            var bytes = f.memberBytes(); bytes[row.installedPath] = Data("archive hash is not member bytes".utf8)
            #expect(throws:ApplianceFailure.artifactMismatch) { _ = try inventory.validateMemberBytes(bytes) }
        }
    }
    @Test func v1_population_and_original_base_owner_required() throws {
        let f = try ApplianceFixture(), appliance = try f.verified()
        #expect(throws:Never.self) {
            let inventory = try OfflineInstalledExecutableInventory.decode(f.inventoryBytes(),appliance:appliance)
            let bytes = f.memberBytes(), members = try inventory.validateMemberBytes(bytes)
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false)
            defer { try? FileManager.default.removeItem(at:dir) }
            var paths:[String:URL] = [:]
            for (index,path) in bytes.keys.sorted().enumerated() {
                let url = dir.appendingPathComponent(String(index)); try bytes[path]!.write(to:url)
                try FileManager.default.setAttributes([.posixPermissions:0o400],ofItemAtPath:url.path); paths[path] = url
            }
            let observed = try inventory.observeOfflinePopulation(members:members,originalBase:appliance,installedLocations:paths)
            try observed.recheck()
            #expect(throws:ApplianceFailure.qualificationUnavailable) { _ = try InstalledExecutableInventory.requireNative(observed) }
            #expect(throws:ApplianceFailure.identityMismatch) { _ = try inventory.observeOfflinePopulation(members:members,originalBase:f.verified(),installedLocations:paths) }
            #expect(throws:ApplianceFailure.artifactMismatch) { _ = try inventory.observeOfflinePopulation(members:members,originalBase:appliance,installedLocations:[:]) }
            let path = paths.keys.sorted()[0], url = paths[path]!
            try FileManager.default.setAttributes([.posixPermissions:0o666],ofItemAtPath:url.path)
            #expect(throws:ApplianceFailure.artifactMismatch) { _ = try inventory.observeOfflinePopulation(members:members,originalBase:appliance,installedLocations:paths) }
            #expect(throws:ApplianceFailure.inputChanged) { try observed.recheck() }
        }
    }
    @Test func v1_offline_inventory_cannot_mint_native_authority() throws {
        let f = try ApplianceFixture(), appliance = try f.verified()
        #expect(throws:Never.self) {
            let offline = try OfflineInstalledExecutableInventory.decode(f.inventoryBytes(),appliance:appliance)
            #expect(throws:ApplianceFailure.qualificationUnavailable) { _ = try InstalledExecutableInventory.requireNative(offline) }
            #expect(throws:ApplianceFailure.qualificationUnavailable) { _ = try InstalledExecutableInventory.requireNative(offline.records) }
        }
        var document = try JSONSerialization.jsonObject(with:f.inventoryBytes()) as! [String:Any]
        document["populationState"] = "VERIFIED"
        #expect(throws:ApplianceFailure.invalidManifest) { _ = try OfflineInstalledExecutableInventory.decode(f.wire(document),appliance:appliance) }
        document = try JSONSerialization.jsonObject(with:f.inventoryBytes()) as! [String:Any]
        for key in ["inputsDigest","manifestDigest"] {
            var changed = document; changed[key] = String(repeating:"0",count:64)
            #expect(throws:ApplianceFailure.identityMismatch) { _ = try OfflineInstalledExecutableInventory.decode(f.wire(changed),appliance:appliance) }
        }
        var base = document["baseIdentity"] as! [String:Any]; base["sha256"] = String(repeating:"0",count:64); document["baseIdentity"] = base
        #expect(throws:ApplianceFailure.identityMismatch) { _ = try OfflineInstalledExecutableInventory.decode(f.wire(document),appliance:appliance) }
    }
    @Test func v1_strict_manifest_and_inventory_wire_rejects_ambiguous_values() throws {
        let f = try ApplianceFixture(), raw = String(decoding:try f.wire(),as:UTF8.self), appliance = try f.verified()
        for value in ["true","2.0","2e0","-0","3","2,\"manifestVersion\":2"] {
            #expect(throws:ApplianceFailure.invalidManifest) { _ = try ApplianceManifest.decode(Data(raw.replacingOccurrences(of:"\"manifestVersion\":2",with:"\"manifestVersion\":"+value).utf8)) }
        }
        let inventory = String(decoding:try f.inventoryBytes(),as:UTF8.self)
        for value in ["true","1.0","1e0","1,\"inventoryVersion\":1"] {
            #expect(throws:ApplianceFailure.invalidManifest) { _ = try OfflineInstalledExecutableInventory.decode(Data(inventory.replacingOccurrences(of:"\"inventoryVersion\":1",with:"\"inventoryVersion\":"+value).utf8),appliance:appliance) }
        }
        let original = try JSONSerialization.jsonObject(with:f.inventoryBytes()) as! [String:Any]
        for variant in 0...4 {
            var document = original, rows = document["members"] as! [[String:Any]]
            switch variant {
            case 0: rows.removeLast()
            case 1: rows.append(rows[0])
            case 2: rows[0]["extra"] = 0
            case 3: rows[0]["sizeBytes"] = true
            default: document["extra"] = 0
            }
            document["members"] = rows
            #expect(throws:ApplianceFailure.invalidManifest) { _ = try OfflineInstalledExecutableInventory.decode(f.wire(document),appliance:appliance) }
        }
    }
    @Test func python_composition_identity_and_artifact_bytes() throws {
        let f = try ApplianceFixture(), m = try f.manifest(), a = try f.verified()
        #expect(m.digest == f.expected)
        for id in ["base","kernel","initramfs"] { #expect(try a.artifactBytes(id) == Data(contentsOf:f.locations[id]!)) }
        #expect(!m.runtimeBlockers.contains(.payloadIncomplete)); #expect(m.runtimeBlockers.contains(.syntheticOnly))
        #expect(m.runtimeBlockers.contains(.signingUnavailable)); #expect(m.runtimeBlockers.contains(.qualificationUnavailable))
    }
    @Test func zero_network_and_no_forbidden_objects() throws {
        let a = try ApplianceFixture().verified(), c = try a.inspectionConfiguration()
        #expect(c.networkDevices.isEmpty); #expect(c.directorySharingDevices.isEmpty); #expect(c.consoleDevices.isEmpty)
        #expect(c.audioDevices.isEmpty); #expect(c.graphicsDevices.isEmpty); #expect(c.keyboards.isEmpty); #expect(c.pointingDevices.isEmpty); #expect(c.memoryBalloonDevices.isEmpty)
        if #available(macOS 15,*) { #expect(c.usbControllers.isEmpty) }
        if #available(macOS 27,*) { #expect(c.customVirtioDevices.isEmpty) }
        #expect(c.serialPorts.count == 1); #expect(c.serialPorts.first is VZVirtioConsoleDeviceSerialPortConfiguration)
        #expect(c.socketDevices.count == 1); #expect(c.socketDevices.first is VZVirtioSocketDeviceConfiguration)
        #expect(c.entropyDevices.count == 1); #expect(c.bootLoader is VZLinuxBootLoader)
        #expect(c.storageDevices.isEmpty); #expect(c.serialPorts.first?.attachment == nil) // Deliberately unattached inspection shell.
        #expect(c.cpuCount == 2); #expect(c.memorySize == 2147483648)
        try a.inspect(c)
    }
    @Test func implicit_device_and_resource_drift_denied() throws {
        let a = try ApplianceFixture().verified(), c = try a.inspectionConfiguration()
        c.networkDevices = [VZVirtioNetworkDeviceConfiguration()]
        #expect(throws:ApplianceFailure.policy) { try a.inspect(c) }
        c.networkDevices = []; c.consoleDevices = [VZVirtioConsoleDeviceConfiguration()]
        #expect(throws:ApplianceFailure.policy) { try a.inspect(c) }
        c.consoleDevices = []; c.cpuCount = 8
        #expect(throws:ApplianceFailure.policy) { try a.inspect(c) }
    }
    @Test func architecture_runtime_identity_and_payload_denied() throws {
        let f = try ApplianceFixture(); var x = f.object; x["architecture"] = "x86_64"
        #expect(throws:ApplianceFailure.architecture) { _ = try ApplianceManifest.decode(f.wire(x)) }
        x = f.object; x["components"] = (x["components"] as! [[String:Any]]).filter { $0["id"] as? String != "chromium" }
        #expect(throws:ApplianceFailure.missingRuntime) { _ = try ApplianceManifest.decode(f.wire(x)) }
        x = f.object; x["missingPayload"] = ["browserWorker"]
        #expect(throws:ApplianceFailure.payloadIncomplete) { _ = try ApplianceManifest.decode(f.wire(x)) }
        x = f.object; var outputs = x["outputs"] as! [[String:Any]]; outputs[1]["sha256"] = String(repeating:"0",count:64); x["outputs"] = outputs
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try ApplianceManifest.decode(f.wire(x)) }
    }
    @Test func network_writable_storage_save_restore_and_policy_mutation_denied() throws {
        let f = try ApplianceFixture()
        for (section,key,value) in [("devices","network",1 as Any),("devices","networkAttachments",1),("devices","hostTCPAdmin",1),("devices","serial",2),("devices","vsockPort",4051),("storage","baseReadOnly",false),("storage","writableDisks",1),("storage","saveRestore",true),("storage","hibernation",true),("storage","hostShares",true),("resources","memoryBytes",1),("roles","browser",0),("layout","browserRoot","/tmp")] {
            #expect(throws:ApplianceFailure.policy) { _ = try ApplianceManifest.decode(f.wire(f.policy(section,key,value))) }
        }
    }
    @Test func strict_unknown_duplicate_numeric_and_oversize_wire_denied() throws {
        let f = try ApplianceFixture(), raw = String(decoding:try f.wire(f.legacyObject()),as:UTF8.self)
        for changed in [raw.replacingOccurrences(of:"\"manifestVersion\":1",with:"\"manifestVersion\":1,\"manifestVersion\":1"),raw.replacingOccurrences(of:"\"manifestVersion\":1",with:"\"manifestVersion\":1e0"),raw.replacingOccurrences(of:"\"manifestVersion\":1",with:"\"manifestVersion\":true"),raw.replacingOccurrences(of:"\"network\":0",with:"\"network\":-0"),raw.dropLast()+",\"extra\":1}",String(repeating:" ",count:65537)+raw] {
            #expect(throws:ApplianceFailure.invalidManifest) { _ = try ApplianceManifest.decode(Data(changed.utf8)) }
        }
    }
    @Test func expected_identity_location_and_bytes_are_required() throws {
        let f = try ApplianceFixture(), m = try f.manifest()
        #expect(throws:ApplianceFailure.identityMismatch) { _ = try m.verifyArtifacts(locations:f.locations,expectedManifestDigest:String(repeating:"0",count:64)) }
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try m.verifyArtifacts(locations:[:],expectedManifestDigest:f.expected) }
        var wrong = f.locations; wrong["base"] = wrong["kernel"]
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try m.verifyArtifacts(locations:wrong,expectedManifestDigest:f.expected) }
    }
    @Test func substitution_after_verification_rejected() throws {
        let f = try ApplianceFixture(), dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false); defer { try? FileManager.default.removeItem(at:dir) }
        var paths:[String:URL] = [:]
        for (id,url) in f.locations { let target = dir.appendingPathComponent(id); try FileManager.default.copyItem(at:url,to:target); paths[id] = target }
        let a = try f.manifest().verifyArtifacts(locations:paths,expectedManifestDigest:f.expected)
        try Data("changed".utf8).write(to:paths["base"]!)
        #expect(throws:ApplianceFailure.inputChanged) { try a.recheck() }
    }
}

private final class VMEvent: @unchecked Sendable {
    private let lock = NSLock(); private var fired = false; private var waiters:[CheckedContinuation<Void,Never>] = []
    func signal() { let cs = lock.withLock { fired = true; let cs = waiters; waiters = []; return cs }; cs.forEach { $0.resume() } }
    func wait() async { await withCheckedContinuation { c in let now = lock.withLock { if fired { return true }; waiters.append(c); return false }; if now { c.resume() } } }
}
private final class VMCount: @unchecked Sendable { private let lock = NSLock(); private var n = 0; var value:Int { lock.withLock { n } }; func add() { lock.withLock { n += 1 } } }
private actor VMGate<T:Sendable> {
    private var continuation:CheckedContinuation<T,any Error>?
    let entered = VMEvent()
    func get() async throws -> T { try await withCheckedThrowingContinuation { continuation = $0; entered.signal() } }
    func finish(_ value:T) { continuation?.resume(returning:value); continuation = nil }
}
private final class VMTestClock: BrokerClock, @unchecked Sendable {
    private let lock = NSLock(); private var wall = 160, mono = 10
    private var waits:[UUID:CheckedContinuation<Void,any Error>] = [:]
    let waiting = VMEvent()
    func sample() throws -> ClockSample { lock.withLock { ClockSample(wall:wall,monotonic:mono) } }
    func advance(wall:Int,mono:Int) { let cs = lock.withLock { self.wall = wall; self.mono = mono; let cs = Array(waits.values); waits = [:]; return cs }; cs.forEach { $0.resume() } }
    func wait(milliseconds:Int) async throws {
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c:CheckedContinuation<Void,any Error>) in
                lock.withLock { if Task.isCancelled { c.resume(throwing:CancellationError()) } else { waits[id] = c } }; waiting.signal()
            }
        } onCancel: { self.lock.withLock { self.waits.removeValue(forKey:id) }?.resume(throwing:CancellationError()) }
    }
}
private final class VMFakeInstance: OfflineVMInstance, @unchecked Sendable {
    let stops = VMCount(), disposals = VMCount(), disposed = VMEvent(), stopping = VMEvent()
    let gate:VMGate<Void>?
    let beforeStopReturn:(@Sendable () async -> Void)?
    init(gate:VMGate<Void>? = nil,beforeStopReturn:(@Sendable () async -> Void)? = nil) { self.gate = gate; self.beforeStopReturn = beforeStopReturn }
    func stop() async throws { stops.add(); stopping.signal(); if let gate { try await gate.get() }; await beforeStopReturn?() }
    func dispose() { disposals.add(); disposed.signal() }
}

// Completion changes the sampled time without waking either clock waiter. Thus the
// completion publisher, not timer scheduling, must enforce the absolute deadline.
private final class VMCompletionClock: BrokerClock, @unchecked Sendable {
    private let lock = NSLock()
    private var current:Result<ClockSample,VMFailure> = .success(ClockSample(wall:160,monotonic:10))
    private var waits:[UUID:(Int,CheckedContinuation<Void,any Error>)] = [:]
    let stopTimerWaiting = VMEvent(), stopTimerProgressed = VMEvent()
    func sample() throws -> ClockSample { try lock.withLock { try current.get() } }
    func set(_ value:Result<ClockSample,VMFailure>) { lock.withLock { current = value } }
    func wakeStopTimer() {
        let ready = lock.withLock {
            let ids = waits.filter { $0.value.0 == 10 }.map(\.key)
            return ids.compactMap { waits.removeValue(forKey:$0)?.1 }
        }
        ready.forEach { $0.resume() }
    }
    func wait(milliseconds:Int) async throws {
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c:CheckedContinuation<Void,any Error>) in
                lock.withLock { if Task.isCancelled { c.resume(throwing:CancellationError()) } else { waits[id] = (milliseconds,c) } }
                if milliseconds == 10 { stopTimerWaiting.signal() }
                if milliseconds == 5 { stopTimerProgressed.signal() }
            }
        } onCancel: { self.lock.withLock { self.waits.removeValue(forKey:id)?.1 }?.resume(throwing:CancellationError()) }
    }
}

extension VMConfigurationTests {
    @Test func timer_clock_failure_remains_failed_after_clock_recovers_and_stop_returns() async throws {
        let cases:[Result<ClockSample,VMFailure>] = [
            .failure(.clock),
            .success(ClockSample(wall:160,monotonic:9)),
            .success(ClockSample(wall:159,monotonic:11)),
            .success(ClockSample(wall:160,monotonic:Int.max))
        ]
        for sample in cases {
            let h = try VMHarness(), clock = VMCompletionClock(), gate = VMGate<Void>(), returning = VMEvent()
            let instance = VMFakeInstance(gate:gate,beforeStopReturn:{ returning.signal() })
            let handle = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:VMFakeEffects(instance:instance),clock:clock)
            let stop = Task { await handle.stop(deadline:20) }
            await gate.entered.wait(); await clock.stopTimerWaiting.wait()
            clock.set(sample); clock.wakeStopTimer()
            // Await the timer's published failure before releasing completion. This
            // tests outcome preservation, not scheduler reproduction of the old gap.
            #expect(await stop.value == .failed)
            #expect(instance.disposals.value == 1); #expect(h.counts.allSatisfy { $0.value == 1 })
            clock.set(.success(ClockSample(wall:160,monotonic:15)))
            await gate.finish(()); await returning.wait()
            #expect(await handle.stop(deadline:100) == .failed)
            #expect(instance.stops.value == 1); #expect(instance.disposals.value == 1)
        }
    }
    @Test func stop_completion_rechecks_deadline_and_clock_before_publishing_success() async throws {
        let cases:[(Result<ClockSample,VMFailure>,StopOutcome)] = [
            (.success(ClockSample(wall:160,monotonic:21)),.deadlineExceeded),
            (.success(ClockSample(wall:160,monotonic:20)),.deadlineExceeded),
            (.success(ClockSample(wall:160,monotonic:9)),.failed),
            (.success(ClockSample(wall:160,monotonic:-1)),.failed),
            (.success(ClockSample(wall:160,monotonic:Int.max)),.failed),
            (.failure(.clock),.failed)
        ]
        for (sample,expected) in cases {
            let h = try VMHarness(), clock = VMCompletionClock()
            let instance = VMFakeInstance(beforeStopReturn:{ await clock.stopTimerWaiting.wait(); clock.set(sample) })
            let handle = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:VMFakeEffects(instance:instance),clock:clock)
            #expect(await handle.stop(deadline:20) == expected)
            #expect(instance.stops.value == 1); #expect(instance.disposals.value == 1)
            #expect(h.counts.allSatisfy { $0.value == 1 })
            #expect(await handle.stop(deadline:100) == expected)
            #expect(instance.disposals.value == 1)
        }
    }
    @Test func stop_completion_rejects_rollback_after_timer_observed_progress() async throws {
        let h = try VMHarness(), clock = VMCompletionClock()
        let instance = VMFakeInstance(beforeStopReturn:{
            await clock.stopTimerWaiting.wait()
            clock.set(.success(ClockSample(wall:160,monotonic:15))); clock.wakeStopTimer()
            await clock.stopTimerProgressed.wait()
            clock.set(.success(ClockSample(wall:160,monotonic:14)))
        })
        let handle = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:VMFakeEffects(instance:instance),clock:clock)
        #expect(await handle.stop(deadline:20) == .failed)
        #expect(instance.stops.value == 1); #expect(instance.disposals.value == 1)
        #expect(h.counts.allSatisfy { $0.value == 1 })
    }
}
private final class VMFakeEffects: OfflineVMEffects, @unchecked Sendable {
    let starts = VMCount(), instance:VMFakeInstance, gate:VMGate<any OfflineVMInstance>?
    private let lock = NSLock(); private var consumed:VMConfigurationPlan?
    var plan:VMConfigurationPlan? { lock.withLock { consumed } }
    init(instance:VMFakeInstance = VMFakeInstance(),gate:VMGate<any OfflineVMInstance>? = nil) { self.instance = instance; self.gate = gate }
    func start(plan:VMConfigurationPlan) async throws -> any OfflineVMInstance { starts.add(); lock.withLock { consumed = plan }; if let gate { return try await gate.get() }; return instance }
}
private struct VMHarness {
    let run:RunConfiguration, counts:[VMCount]
    init(manifestDigest:String? = nil, capability:Data = Data(repeating:7,count:32), signatureTampered:Bool = false, appliance supplied:ArtifactVerifiedAppliance? = nil) throws {
        let appliance = try supplied ?? ApplianceFixture().verified(), fixture = try BrokerTests.fixture()
        let options = fixture["options"] as! [String:Any], expected = options["expected"] as! [String:[String:Any]], keys = options["publicKeys"] as! [String:String]
        var template = expected["RELEASE_RECEIPT"]!, payload = template["payload"] as! [String:Any]
        payload["issuedAt"] = 0; payload["expiresAt"] = 1; payload["keyId"] = String(repeating:"0",count:64); payload["signature"] = String(repeating:"0",count:128); template["payload"] = payload
        var candidate = try BrokerTests.candidate(fixture)
        if signatureTampered { var obj = try JSONSerialization.jsonObject(with:candidate) as! [String:Any], p = obj["payload"] as! [String:Any]; p["signature"] = String(repeating:"0",count:128); obj["payload"] = p; candidate = try JSONSerialization.data(withJSONObject:obj) }
        func record(_ data:Data) -> Data { Data([UInt8(data.count >> 8),UInt8(data.count & 255)]) + data }
        var bytes = Data("ABR1".utf8) + record(try JSONSerialization.data(withJSONObject:template)) + record(candidate)
        bytes += BrokerTests.hex(keys["RELEASE_RECEIPT"]!); bytes += Data(repeating:0x11,count:16); bytes += Data(repeating:7,count:32)
        bytes += BrokerTests.hex(manifestDigest ?? appliance.manifest.digest); bytes += Data(repeating:0xaa,count:32)
        for value in [100,0,300,190,10000,20,30,1] { let n = UInt64(value).bigEndian; bytes.append(withUnsafeBytes(of:n) { Data($0) }) }
        let facts:[DescriptorFacts] = (0...35).map { n in
            let kind:DescriptorFacts.Kind = n < 3 ? .null:.pipe
            let direction:Int32 = n == 3 || n % 2 == 0 ? 0:1
            return DescriptorFacts(fd:Int32(n),kind:kind,direction:direction,uid:501,device:1,inode:UInt64(n),tty:false)
        }
        var owned:[OwnedVMChannel] = [], counters:[VMCount] = []
        for n in 3...35 { let count = VMCount(); counters.append(count); owned.append(OwnedVMChannel(purpose:n == 3 ? .bootstrap:.relay((n-4)/2,n % 2 == 0),facts:facts[n],dispose:{ count.add() })) }
        let purposes:[OwnedVMChannel.Purpose] = [.serialInput,.serialOutput,.terminal]
        var console:[OwnedVMChannel] = []
        for (i,purpose) in purposes.enumerated() { let count = VMCount(); counters.append(count); console.append(OwnedVMChannel(purpose:purpose,facts:DescriptorFacts(fd:Int32(100+i),kind:.pipe,direction:i == 1 ? 1:0,uid:501,device:1,inode:UInt64(100+i),tty:false),dispose:{ count.add() })) }
        counts = counters
        run = RunConfiguration(appliance:appliance,bootstrap:try BootstrapConfiguration.decode(bytes),channels:VMChannelSet(brokerFacts:facts,broker:owned,console:console,uid:501),capability:capability)
    }
}

extension VMConfigurationTests {
    @Test func manifest_plan_has_readonly_base_private_serial_and_no_admin_or_state_export() throws {
        let p = try ApplianceFixture().verified().plan
        #expect(p.readOnlyBase); #expect(p.privateSerial); #expect(p.socketPort == 4050); #expect(p.hostCID == 2)
        #expect(p.writableDisks == 0); #expect(p.networkDevices == 0); #expect(p.hostTCPListeners == 0); #expect(!p.saveRestore)
    }
    @Test func missing_invalid_proofs_block_before_effects() async throws {
        for proof in [OfflineProof.missing,.invalid] {
            for which in 0...2 {
                let h = try VMHarness(), e = VMFakeEffects(), c = VMTestClock()
                let admission = OfflineAdmission(signature:which == 0 ? proof:.accepted,entitlement:which == 1 ? proof:.accepted,qualification:which == 2 ? proof:.accepted)
                do { let result = try await OfflineVMHost.start(run:h.run,admission:admission,effects:e,clock:c); Issue.record("Missing/invalid proof admitted"); _ = await result.stop(deadline:20) } catch {}
                #expect(e.starts.value == 0); #expect(h.counts.allSatisfy { $0.value == 1 })
            }
        }
    }
    @Test func native_start_is_closed_even_for_offline_integrity() async throws {
        let h = try VMHarness()
        do { _ = try await VMHost.start(run:h.run); Issue.record("Native start admitted") }
        catch { #expect(error as? VMFailure == .signatureUnavailable) }
        #expect(h.counts.allSatisfy { $0.value == 1 })
    }
    @Test func real_release_manifest_capability_binding_denied() async throws {
        for h in [try VMHarness(manifestDigest:String(repeating:"0",count:64)),try VMHarness(capability:Data(repeating:8,count:32)),try VMHarness(signatureTampered:true)] {
            let e = VMFakeEffects()
            do { let result = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:VMTestClock()); Issue.record("Invalid run binding admitted"); _ = await result.stop(deadline:20) } catch {}
            #expect(e.starts.value == 0); #expect(h.counts.allSatisfy { $0.value == 1 })
        }
    }
    @Test func descriptor_inventory_and_purpose_provenance_rejected() throws {
        let h = try VMHarness(), c = h.run.channels
        try c.validate()
        #expect(throws:VMFailure.descriptor) { try VMChannelSet(brokerFacts:Array(c.brokerFacts.dropLast()),broker:c.broker,console:c.console,uid:c.uid).validate() }
        var wrong = c.broker; wrong[0] = c.console[0]
        #expect(throws:VMFailure.descriptor) { try VMChannelSet(brokerFacts:c.brokerFacts,broker:wrong,console:c.console,uid:c.uid).validate() }
        let original = c.broker[0]
        wrong = c.broker; wrong[0] = OwnedVMChannel(purpose:.serialInput,facts:original.facts,dispose:{})
        #expect(throws:VMFailure.descriptor) { try VMChannelSet(brokerFacts:c.brokerFacts,broker:wrong,console:c.console,uid:c.uid).validate() }
        c.close(); c.close(); #expect(h.counts.allSatisfy { $0.value == 1 })
    }
    @Test func terminal_channel_loss_only_stops_owned_once() async throws {
        let h = try VMHarness(), e = VMFakeEffects(), foreign = VMFakeInstance()
        let result = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:VMTestClock())
        #expect(e.plan == h.run.appliance.plan)
        await result.terminalLost(); await result.channelLost(); _ = await result.stop(deadline:20)
        #expect(e.instance.stops.value == 1); #expect(e.instance.disposals.value == 1); #expect(h.counts.allSatisfy { $0.value == 1 })
        #expect(foreign.stops.value == 0); #expect(foreign.disposals.value == 0)
    }
    @Test func cancellation_before_late_start_cannot_publish_handle() async throws {
        let h = try VMHarness(), gate = VMGate<any OfflineVMInstance>(), e = VMFakeEffects(gate:gate), c = VMTestClock()
        let task = Task { try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:c) }
        await gate.entered.wait(); task.cancel(); await gate.finish(e.instance)
        do { let handle = try await task.value; Issue.record("Cancelled start published a handle"); _ = await handle.stop(deadline:20) }
        catch { #expect(error as? VMFailure == .cancelled) }
        await e.instance.disposed.wait(); await e.instance.stopping.wait(); #expect(h.counts.allSatisfy { $0.value == 1 }); #expect(e.instance.stops.value == 1)
    }
    @Test func expiry_during_late_start_cannot_publish_handle() async throws {
        let h = try VMHarness(), gate = VMGate<any OfflineVMInstance>(), e = VMFakeEffects(gate:gate), c = VMTestClock()
        let task = Task { try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:c) }
        await gate.entered.wait(); c.advance(wall:190,mono:40); await gate.finish(e.instance)
        do { let handle = try await task.value; Issue.record("Expired start published a handle"); _ = await handle.stop(deadline:50) } catch { #expect(error as? VMFailure == .expired) }
        await e.instance.disposed.wait(); #expect(h.counts.allSatisfy { $0.value == 1 })
    }
    @Test func stop_deadline_is_not_stopped_proof() async throws {
        let h = try VMHarness(), e = VMFakeEffects(), c = VMTestClock()
        let handle = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:c)
        #expect(await handle.stop(deadline:10) == .deadlineExceeded)
        await e.instance.disposed.wait(); #expect(h.counts.allSatisfy { $0.value == 1 })
    }
    @Test func finite_cli_and_unavailable_modes_have_no_validation_effect() throws {
        #expect(try HostDispatch.parse(["bootstrap-check"]) == .bootstrapCheck)
        #expect(try HostDispatch.parse(["run-synthetic"]) == .runSynthetic)
        for args in [[String](),["run"],["real-session"],["qualify","--force"],["restore","state"]] { #expect(throws:VMFailure.usage) { _ = try HostDispatch.parse(args) } }
        let calls = VMCount()
        for command in [HostCommand.bootstrapCheck,.qualify,.runSynthetic] { #expect(throws:VMFailure.unavailable) { _ = try HostDispatch.execute(command) { _,_,_,_,_ in calls.add(); return [] } } }
        #expect(calls.value == 0)
        let parsed = try HostDispatch.parse(["validate-appliance","--manifest","M","--expected-digest","D","--base","B","--kernel","K","--initramfs","I"])
        #expect(parsed == .validateAppliance(manifest:"M",expected:"D",base:"B",kernel:"K",initramfs:"I"))
        let blockers = try HostDispatch.execute(parsed) { m,d,b,k,i in #expect([m,d,b,k,i] == ["M","D","B","K","I"]); return [.signingUnavailable,.qualificationUnavailable] }
        #expect(blockers == [.signingUnavailable,.qualificationUnavailable])
    }
    @Test func late_cancelled_result_disposes_even_when_stop_ignores_cancellation() async throws {
        let h = try VMHarness(), startGate = VMGate<any OfflineVMInstance>(), stopGate = VMGate<Void>()
        let instance = VMFakeInstance(gate:stopGate), effects = VMFakeEffects(instance:instance,gate:startGate), clock = VMTestClock()
        let task = Task { try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:effects,clock:clock) }
        await startGate.entered.wait(); task.cancel()
        do { _ = try await task.value; Issue.record("Cancelled waiter retained") } catch { #expect(error as? VMFailure == .cancelled) }
        #expect(h.counts.allSatisfy { $0.value == 1 })
        await startGate.finish(instance); await stopGate.entered.wait()
        #expect(instance.disposals.value == 1)
        await stopGate.finish(()); await instance.disposed.wait()
    }
    @Test func invalid_sdk_memory_alignment_blocks_before_fake_effect() async throws {
        let f = try ApplianceFixture(), m = try ApplianceManifest.decode(f.wire(f.policy("resources","memoryBytes",2147483649)))
        let appliance = try m.verifyArtifacts(locations:f.locations,expectedManifestDigest:m.digest), h = try VMHarness(appliance:appliance), e = VMFakeEffects()
        #expect(throws:ApplianceFailure.policy) { _ = try appliance.inspectionConfiguration() }
        do { let handle = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:VMTestClock()); Issue.record("Invalid resource plan reached lifecycle"); _ = await handle.stop(deadline:20) } catch {}
        #expect(e.starts.value == 0)
    }
}

extension VMConfigurationTests {
    @Test func document_helper_bounds_recursion_and_receipt_domain_are_separate() throws {
        let rule:[String:Any] = ["type":"object","fields":["n":["type":"integer","min":Int64(0),"max":Int64(2)]]]
        #expect(try Contracts.decodeDocument(Data("{\"n\":1}".utf8),rule:rule,definitions:[:],maxBytes:65536)["n"] as? Int == 1)
        for limit in [0,-1,65537] {
            #expect(throws:(any Error).self) { _ = try Contracts.decodeDocument(Data("{\"n\":1}".utf8),rule:rule,definitions:[:],maxBytes:limit) }
            #expect(throws:(any Error).self) { _ = try Contracts.canonicalDocument(["n":1],rule:rule,definitions:[:],maxBytes:limit) }
        }
        #expect(throws:(any Error).self) { _ = try Contracts.decodeDocument(Data("{}".utf8),rule:["ref":"cycle"],definitions:["cycle":["ref":"cycle"]],maxBytes:10) }
        for raw in ["{\"n\":true}","{\"n\":1.0}","{\"n\":1e0}","{\"n\":-0}","{\"n\":1,\"\\u006e\":1}","{\"n\":9007199254740992}"] {
            #expect(throws:(any Error).self) { _ = try Contracts.decodeDocument(Data(raw.utf8),rule:rule,definitions:[:],maxBytes:65536) }
        }
        #expect(throws:ContractError.invalidFrame) { _ = try Contracts.decode(try ApplianceFixture().wire(),kind:.releaseReceipt) }
    }
    @Test func every_permitted_object_shape_is_checked_for_drift() throws {
        let a = try ApplianceFixture().verified()
        let mutations:[(VZVirtualMachineConfiguration)->Void] = [
            { $0.entropyDevices = [] }, { $0.entropyDevices.append(VZVirtioEntropyDeviceConfiguration()) },
            { $0.serialPorts = [] }, { $0.socketDevices.append(VZVirtioSocketDeviceConfiguration()) },
            { $0.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()] },
            { ($0.bootLoader as? VZLinuxBootLoader)?.commandLine = "rw" },
            { ($0.bootLoader as? VZLinuxBootLoader)?.initialRamdiskURL = URL(fileURLWithPath:"/unverified") },
            { $0.memorySize *= 2 }
        ]
        for mutate in mutations { let c = try a.inspectionConfiguration(); mutate(c); #expect(throws:ApplianceFailure.policy) { try a.inspect(c) } }
        if #available(macOS 15,*) { let c = try a.inspectionConfiguration(); c.usbControllers = [VZXHCIControllerConfiguration()]; #expect(throws:ApplianceFailure.policy) { try a.inspect(c) } }
        if #available(macOS 27,*) { let c = try a.inspectionConfiguration(); c.label = "drift"; #expect(throws:ApplianceFailure.policy) { try a.inspect(c) } }
    }
    @Test func synthetic_complete_and_declared_native_do_not_acquire_runtime_proof() throws {
        let f = try ApplianceFixture(); var x = f.object, rows = x["components"] as! [[String:Any]]
        for id in x["missingPayload"] as! [String] { let bytes = Data(("synthetic:"+id).utf8); rows.append(["id":id,"sizeBytes":bytes.count,"sha256":applianceHash(bytes),"version":"synthetic","sourceId":"synthetic"]) }
        x["components"] = rows.sorted { ($0["id"] as! String) < ($1["id"] as! String) }; x["missingPayload"] = []; x["payloadState"] = "COMPLETE"
        let complete = try ApplianceManifest.decode(f.wire(x))
        #expect(!complete.runtimeBlockers.contains(.payloadIncomplete)); #expect(complete.runtimeBlockers.contains(.syntheticOnly)); #expect(complete.runtimeBlockers.contains(.signingUnavailable))
        var p = x["provenance"] as! [String:Any]; p["assemblyMode"] = "NATIVE_ARM64_LINUX"; x["provenance"] = p
        let claimed = try ApplianceManifest.decode(f.wire(x)); #expect(claimed.runtimeBlockers == [.signingUnavailable,.qualificationUnavailable])
        x["manifestSigning"] = "PERFORMED"; #expect(throws:ApplianceFailure.invalidManifest) { _ = try ApplianceManifest.decode(f.wire(x)) }
    }
    @Test func symlink_hardlink_and_path_replacement_artifacts_denied() throws {
        let f = try ApplianceFixture(), directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false); defer { try? FileManager.default.removeItem(at:directory) }
        let original = directory.appendingPathComponent("original"), link = directory.appendingPathComponent("link")
        try FileManager.default.copyItem(at:f.locations["base"]!,to:original)
        try FileManager.default.createSymbolicLink(at:link,withDestinationURL:original)
        var paths = f.locations; paths["base"] = link
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try f.manifest().verifyArtifacts(locations:paths,expectedManifestDigest:f.expected) }
        try FileManager.default.removeItem(at:link); try FileManager.default.linkItem(at:original,to:link); paths["base"] = original
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try f.manifest().verifyArtifacts(locations:paths,expectedManifestDigest:f.expected) }
        try FileManager.default.removeItem(at:link)
        let a = try f.manifest().verifyArtifacts(locations:paths,expectedManifestDigest:f.expected)
        try FileManager.default.moveItem(at:original,to:link); try FileManager.default.copyItem(at:f.locations["base"]!,to:original)
        #expect(throws:ApplianceFailure.inputChanged) { _ = try a.artifactBytes("base") }
    }
    @Test func automatic_expiry_and_clock_rollback_dispose_owned_resources() async throws {
        for (wall,mono) in [(190,40),(159,11),(161,9)] {
            let h = try VMHarness(), c = VMTestClock(), e = VMFakeEffects()
            let handle = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:c)
            await c.waiting.wait(); c.advance(wall:wall,mono:mono)
            await e.instance.disposed.wait(); #expect(e.instance.stops.value == 1); #expect(h.counts.allSatisfy { $0.value == 1 })
            _ = await handle.stop(deadline:50); #expect(e.instance.disposals.value == 1)
        }
    }
    @Test func pending_stop_deadline_cannot_be_replaced_by_late_success() async throws {
        let h = try VMHarness(), c = VMCompletionClock(), gate = VMGate<Void>(), instance = VMFakeInstance(gate:gate), e = VMFakeEffects(instance:instance)
        let handle = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:c)
        let stop = Task { await handle.stop(deadline:20) }
        await gate.entered.wait(); await c.stopTimerWaiting.wait()
        c.set(.success(ClockSample(wall:170,monotonic:20))); c.wakeStopTimer()
        #expect(await stop.value == .deadlineExceeded); #expect(instance.disposals.value == 1); #expect(h.counts.allSatisfy { $0.value == 1 })
        await gate.finish(()); #expect(await handle.stop(deadline:100) == .deadlineExceeded)
    }
    @Test func pre_cancelled_start_has_no_effect_and_disposes_once() async throws {
        let h = try VMHarness(), c = VMTestClock(), e = VMFakeEffects(), ready = VMGate<Void>()
        let task = Task { try await ready.get(); return try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:c) }
        await ready.entered.wait(); task.cancel(); await ready.finish(())
        do { _ = try await task.value; Issue.record("Precancelled start succeeded") } catch { #expect(error as? VMFailure == .cancelled) }
        #expect(e.starts.value == 0); #expect(h.counts.allSatisfy { $0.value == 1 })
    }
    @Test func empty_injected_cli_validation_cannot_qualify_runtime() throws {
        let result = try HostDispatch.execute(.validateAppliance(manifest:"m",expected:"d",base:"b",kernel:"k",initramfs:"i")) { _,_,_,_,_ in [] }
        #expect(result == [.signingUnavailable,.qualificationUnavailable])
    }
}

extension VMConfigurationTests {
    @Test func stop_rejects_out_of_safe_range_deadline() async throws {
        for deadline in [Int.max,Int.min,120011] {
            let h = try VMHarness(), e = VMFakeEffects(), handle = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:VMTestClock())
            #expect(await handle.stop(deadline:deadline) == .failed)
            await e.instance.stopping.wait(); #expect(h.counts.allSatisfy { $0.value == 1 })
        }
    }
    @Test func precancelled_stop_still_closes_channels_and_requests_owned_stop() async throws {
        let h = try VMHarness(), e = VMFakeEffects(), handle = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:e,clock:VMTestClock()), gate = VMGate<Void>()
        let task = Task { try await gate.get(); return await handle.stop(deadline:20) }
        await gate.entered.wait(); task.cancel(); await gate.finish(())
        #expect(try await task.value == .failed)
        #expect(h.counts.allSatisfy { $0.value == 1 })
        await e.instance.stopping.wait(); #expect(e.instance.stops.value == 1)
        await handle.terminalLost(); #expect(e.instance.disposals.value == 1)
    }
}

extension VMConfigurationTests {
    @Test func concurrent_duplicate_and_completed_run_cannot_reclaim_channels() async throws {
        let h = try VMHarness(), clock = VMTestClock(), first = VMFakeEffects(), duplicate = VMFakeEffects()
        let active = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:first,clock:clock)
        do { let other = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:duplicate,clock:clock); Issue.record("Concurrent duplicate run admitted"); _ = await other.stop(deadline:20) } catch { #expect(error as? VMFailure == .terminal) }
        #expect(duplicate.starts.value == 0); #expect(first.instance.stops.value == 0); #expect(h.counts.allSatisfy { $0.value == 0 })
        _ = await active.stop(deadline:20)
        let replay = VMFakeEffects()
        do { let other = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:replay,clock:clock); Issue.record("Completed run admitted again"); _ = await other.stop(deadline:20) } catch { #expect(error as? VMFailure == .terminal) }
        #expect(replay.starts.value == 0); #expect(h.counts.allSatisfy { $0.value == 1 }); #expect(first.instance.stops.value == 1)
    }
    @Test func rewrapped_owner_objects_cannot_bypass_single_use_claim() async throws {
        let h = try VMHarness(), clock = VMTestClock(), first = VMFakeEffects(), duplicate = VMFakeEffects(), c = h.run.channels
        let active = try await OfflineVMHost.start(run:h.run,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:first,clock:clock)
        let rewrapped = VMChannelSet(brokerFacts:c.brokerFacts,broker:c.broker,console:c.console,uid:c.uid)
        let alias = RunConfiguration(appliance:h.run.appliance,bootstrap:h.run.bootstrap,channels:rewrapped,capability:h.run.capability)
        do { let other = try await OfflineVMHost.start(run:alias,admission:.init(signature:.accepted,entitlement:.accepted,qualification:.accepted),effects:duplicate,clock:clock); Issue.record("Rewrapped owners admitted"); _ = await other.stop(deadline:20) } catch { #expect(error as? VMFailure == .terminal) }
        #expect(duplicate.starts.value == 0); #expect(h.counts.allSatisfy { $0.value == 0 }); #expect(first.instance.stops.value == 0)
        _ = await active.stop(deadline:20); #expect(h.counts.allSatisfy { $0.value == 1 })
    }
}

// Stage 2 Task 2 (contract S3; scan X9, X26): composition version 2 by extended enums, the v1/v2 correlation enforced
// in decode as .policy, and a v1 composition kept away from native admission. The v2 digest is one of its five pins.
let eventReferenceV2Digest = "b2afa2eb4239d275e6a310167057ecb26dceb1d22daa4a3baf014fb0513fed6d"
extension ApplianceFixture {
    func composition(_ changes:[String:Any]) -> [String:Any] {
        var x = object, policy = x["policy"] as! [String:Any], record = policy["bootstrapComposition"] as! [String:Any]
        for (key,value) in changes { record[key] = value }
        policy["bootstrapComposition"] = record; x["policy"] = policy; return x
    }
}
extension VMConfigurationTests {
    @Test func v2_composition_record_requires_v2_digest() throws {
        let f = try ApplianceFixture()
        let v1Digest = try #require(((f.object["policy"] as? [String:Any])?["bootstrapComposition"] as? [String:Any])?["referenceDigest"] as? String)
        let v2:[String:Any] = ["version":2,"eventSource":"LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2","referenceDigest":eventReferenceV2Digest]
        let decoded = try ApplianceManifest.decode(f.wire(f.composition(v2)))
        #expect(try decoded.canonicalBytes() == f.wire(f.composition(v2)))
        for changes:[String:Any] in [["referenceDigest":v1Digest],["eventSource":"LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V1"],["version":1],
                                     ["version":1,"referenceDigest":v1Digest],["version":1,"eventSource":"LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V1"],["version":3]] {
            var record = v2; for (key,value) in changes { record[key] = value }
            #expect(throws:ApplianceFailure.policy) { _ = try ApplianceManifest.decode(f.wire(f.composition(record))) }
        }
        #expect(throws:Never.self) { _ = try ApplianceManifest.decode(f.wire()) }
    }
    @Test func v1_composition_record_cannot_reach_native_admission() throws {
        let f = try ApplianceFixture(), v1 = try f.manifest()
        // The shared offline check is unchanged: a v1 composition still passes it and the offline inventory decodes.
        #expect(throws:Never.self) { try v1.requireComposition() }
        #expect(throws:Never.self) { _ = try OfflineInstalledExecutableInventory.decode(f.inventoryBytes(),appliance:f.verified()) }
        #expect(throws:ApplianceFailure.qualificationUnavailable) { try v1.requireNativeComposition() }
        let legacy = try ApplianceManifest.decode(f.wire(f.legacyObject()))
        #expect(throws:ApplianceFailure.qualificationUnavailable) { try legacy.requireNativeComposition() }
        let v2 = try ApplianceManifest.decode(f.wire(f.composition(["version":2,"eventSource":"LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2","referenceDigest":eventReferenceV2Digest])))
        #expect(throws:Never.self) { try v2.requireNativeComposition() }
    }
}
// Stage 2 Task 11 (contract S6, S2-D7 A): the kernel mounts the read-only ext4 root and runs the appliance init as PID 1;
// boot audit=1 (compA D-2, C10-01) with no audit_backlog_limit=; loglevel=4 keeps only KERN_ERR and more severe.
extension VMConfigurationTests {
    @Test func boot_line_exact_with_audit_and_loglevel() throws {
        #expect(VMConfigurationPlan.bootCommandLine == "console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/acceptance/guest/init.py audit=1 loglevel=4")
        let c = try ApplianceFixture().verified().inspectionConfiguration()
        #expect((c.bootLoader as? VZLinuxBootLoader)?.commandLine == "console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/acceptance/guest/init.py audit=1 loglevel=4")
    }
}

// MARK: - Stage 2 Task 14a (contract S6, S7, S14; scan X17, X18, X26; rulings S2-R46, S2-R50, S2-R51)

// Task 16 carry (14b re-review): every read-back copy this test process makes lies in one directory under its own TMPDIR
// (the evidence root), never the per-user temporary folder; the directory is removed when the process exits. A copy
// outlives the fixture that made it (the native-run harness keeps only its URL), so the process, not a fixture, owns it.
private let readBackRoot:URL = {
    let root = URL(fileURLWithPath:ProcessInfo.processInfo.environment["TMPDIR"] ?? "/nonexistent",isDirectory:true)
        .appendingPathComponent("readback-" + UUID().uuidString,isDirectory:true)
    try? FileManager.default.createDirectory(at:root,withIntermediateDirectories:false)
    atexit { try? FileManager.default.removeItem(at:readBackRoot) }
    return root
}()

// The native export (NATIVE_SIDECARS_INPUT, written by appliance_test.py test_native_sidecars_export): the manifest's
// directory as finalize lays it out (S2-R51 Q2) — appliance.json, base, kernel, initramfs, the three sidecars — and the
// read-back directory. A NATIVE_ARM64_LINUX twin of the synthetic fixture with the v2 composition record. Test values
// only, never a receipt.
struct NativeApplianceFixture {
    let directory:URL, bytes:Data, object:[String:Any]
    init() throws {
        let path = try #require(ProcessInfo.processInfo.environment["NATIVE_SIDECARS_INPUT"])
        directory = URL(fileURLWithPath:path)
        bytes = try Data(contentsOf:directory.appendingPathComponent("appliance.json"))
        object = try #require(try JSONSerialization.jsonObject(with:bytes) as? [String:Any])
    }
    var locations:[String:URL] { ["base","kernel","initramfs"].reduce(into:[:]) { $0[$1] = directory.appendingPathComponent($1) } }
    func manifest(_ value:[String:Any]? = nil) throws -> ApplianceManifest {
        guard let value else { return try ApplianceManifest.decode(bytes) }
        return try ApplianceManifest.decode(try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys,.withoutEscapingSlashes]))
    }
    func verified(_ value:[String:Any]? = nil) throws -> ArtifactVerifiedAppliance {
        let m = try manifest(value)
        return try m.verifyArtifacts(locations:locations,expectedManifestDigest:m.digest)
    }
    func sidecar(_ name:String) throws -> Data { try Data(contentsOf:directory.appendingPathComponent(name)) }
    func document(_ name:String) throws -> [String:Any] { try #require(try JSONSerialization.jsonObject(with:sidecar(name)) as? [String:Any]) }
    func records() throws -> [ExecutableMemberRecord] {
        try NativeSidecar.executableMembers(sidecar("executable-members.json"),manifest:manifest())
    }
    // A fresh copy of the read-back directory, for tests that change it, under readBackRoot (Task 16 carry).
    func readBack() throws -> URL {
        _ = try #require(ProcessInfo.processInfo.environment["TMPDIR"])
        let copy = readBackRoot.appendingPathComponent(UUID().uuidString)
        try FileManager.default.copyItem(at:directory.appendingPathComponent("readback"),to:copy)
        return copy
    }
    // Each read-back file's bytes by installed path, named by the path's last component (read independently here).
    func readBackBytes() throws -> [String:Data] {
        let record = try #require(try JSONSerialization.jsonObject(with:Data(contentsOf:directory.appendingPathComponent("readback/readback.json"))) as? [String:Any])
        let files = try #require(record["files"] as? [String:Any])
        var result:[String:Data] = [:]
        for path in files.keys {
            result[path] = try Data(contentsOf:directory.appendingPathComponent("readback").appendingPathComponent((path as NSString).lastPathComponent))
        }
        return result
    }
    // The manifest object with CHANGE applied to one of its sections.
    func object(_ section:String, _ change:(inout [String:Any]) -> Void) -> [String:Any] {
        var value = object, part = value[section] as! [String:Any]; change(&part); value[section] = part; return value
    }
    // The manifest with the synthetic fixture's v1 composition record (taken from the M3 bundle, no digest literal here).
    func v1Composition() throws -> [String:Any] {
        let record = try #require((try ApplianceFixture().object["policy"] as? [String:Any])?["bootstrapComposition"])
        return object("policy") { $0["bootstrapComposition"] = record }
    }
}
// The host's canonical body rule (SerialJSON), applied to a Foundation value: the strict readers' accepted form.
func nativeCanonical(_ value:Any) throws -> Data { try SerialJSON.from(foundation:value).canonical() }
// A JSON copy of VALUE with CHANGE applied.
func nativeChanged(_ value:[String:Any], _ change:(inout [String:Any]) -> Void) -> [String:Any] { var copy = value; change(&copy); return copy }

extension VMConfigurationTests {
    // X17: runConfiguration() and inspectRun(_:) beside the unchanged inspection shell and inspect(_:).
    @Test func run_configuration_has_one_read_only_base_and_private_serial_pipe() throws {
        let n = try NativeApplianceFixture(), a = try n.verified()
        let run = try a.runConfiguration(), c = run.configuration
        #expect(c.storageDevices.count == 1)
        #expect(c.storageDevices.first.map { type(of:$0) == VZVirtioBlockDeviceConfiguration.self } == true)
        let disk = c.storageDevices.first?.attachment as? VZDiskImageStorageDeviceAttachment
        #expect(disk?.isReadOnly == true); #expect(disk?.url == n.locations["base"])
        #expect(c.serialPorts.count == 1)
        let serial = c.serialPorts.first?.attachment as? VZFileHandleSerialPortAttachment
        #expect(serial.map { type(of:$0) == VZFileHandleSerialPortAttachment.self } == true)
        #expect(serial?.fileHandleForReading === run.serial.vmRead); #expect(serial?.fileHandleForWriting === run.serial.vmWrite)
        #expect(run.serial.intact)
        #expect(c.networkDevices.isEmpty && c.directorySharingDevices.isEmpty && c.socketDevices.count == 1 && c.entropyDevices.count == 1)
        #expect(BootstrapDeviceAttestation(configuration:c).networkDevices == 0)
        #expect(throws:Never.self) { try a.inspectRun(run) }
        // inspect is unchanged: a run configuration is not the inspection shell.
        #expect(throws:ApplianceFailure.policy) { try a.inspect(c) }
        #expect(throws:Never.self) { try a.inspect(try a.inspectionConfiguration()) }
        // Each run configuration has its own private pipes.
        let other = try a.runConfiguration()
        #expect(other.serial.vmRead !== run.serial.vmRead && other.serial.hostGuestOutputRead != run.serial.hostGuestOutputRead)
    }
    // X17: the inspection shell's drift mutations (implicit_device_and_resource_drift_denied), duplicated for the run
    // variant, plus the run variant's own: its disk and its serial attachment.
    @Test func run_configuration_drift_denied() throws {
        let n = try NativeApplianceFixture(), a = try n.verified()
        let logFile = FileManager.default.temporaryDirectory.appendingPathComponent("serial-" + UUID().uuidString)
        let otherImage = FileManager.default.temporaryDirectory.appendingPathComponent("image-" + UUID().uuidString)
        try Data(repeating:0,count:512).write(to:otherImage)   // a raw image of one sector, not the base
        let mutations:[(String,(VMRunConfiguration) throws -> Void)] = [
            ("network",{ $0.configuration.networkDevices = [VZVirtioNetworkDeviceConfiguration()] }),
            ("console",{ $0.configuration.consoleDevices = [VZVirtioConsoleDeviceConfiguration()] }),
            ("cpu",{ $0.configuration.cpuCount = 8 }),
            ("no disk",{ $0.configuration.storageDevices = [] }),
            ("writable base",{ $0.configuration.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment:
                try VZDiskImageStorageDeviceAttachment(url:n.locations["base"]!,readOnly:false))] }),
            ("second disk",{ $0.configuration.storageDevices += [VZVirtioBlockDeviceConfiguration(attachment:
                try VZDiskImageStorageDeviceAttachment(url:n.locations["base"]!,readOnly:true))] }),
            ("other image",{ $0.configuration.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment:
                try VZDiskImageStorageDeviceAttachment(url:otherImage,readOnly:true))] }),
            ("unattached serial",{ $0.configuration.serialPorts[0].attachment = nil }),
            ("another run's pipes",{ $0.configuration.serialPorts[0].attachment = try a.runConfiguration().configuration.serialPorts[0].attachment }),
            ("second serial port",{ $0.configuration.serialPorts += [VZVirtioConsoleDeviceSerialPortConfiguration()] }),
            ("file serial",{ $0.configuration.serialPorts[0].attachment = try VZFileSerialPortAttachment(url:logFile,append:false) }),
            ("closed pipes",{ $0.serial.close() }),
        ]
        for (name,mutate) in mutations {
            let run = try a.runConfiguration()
            #expect(throws:Never.self,"control before \(name)") { try a.inspectRun(run) }
            try mutate(run)
            #expect(throws:ApplianceFailure.policy,"\(name)") { try a.inspectRun(run) }
        }
    }
    // Brief: the native inventory's pins are executed and equal the member records (S14: tests execute pins(manifest:)).
    @Test func native_inventory_pins_execute_and_match_members() throws {
        let n = try NativeApplianceFixture(), a = try n.verified(), m = a.manifest
        let rows = try #require(try n.document("executable-members.json")["members"] as? [[String:Any]])
        let expectedPins = Dictionary(uniqueKeysWithValues:rows.map { ($0["installedPath"] as! String,$0["memberSHA256"] as! String) })
        #expect(Set(expectedPins.keys) == Set(BootstrapExecutableAuthority.requiredPaths))
        let records = try n.records()
        #expect(records.count == 7)
        let members = Result { try ValidatedExecutableMembers.native(manifest:m,records:records,bytes:try n.readBackBytes()) }
        let inventory = Result { try InstalledExecutableInventory.native(members:try members.get(),appliance:a,readBack:try n.readBack()) }
        let pins = Result { try inventory.get().pins(manifest:m) }
        #expect((try? pins.get()) == expectedPins)
        #expect((try? inventory.get().pins(manifest:m)) == expectedPins)   // pins re-checks on each call
        // The native inventory is what BootstrapExecutableAuthority.qualify needs: its pins, bound to this manifest.
        let authority = try? BootstrapExecutableAuthority.qualify(manifest:m,inventory:try inventory.get())
        #expect(authority?.pins == expectedPins); #expect(authority?.manifestIdentity == m.digest)
    }
    // Brief: a read-back byte that differs from its member record, or a read-back of another base, is refused.
    @Test func native_inventory_rejects_readback_byte_mismatch_or_wrong_base() throws {
        let n = try NativeApplianceFixture(), a = try n.verified(), m = a.manifest
        let members = try ValidatedExecutableMembers.native(manifest:m,records:try n.records(),bytes:try n.readBackBytes())
        func nativeInventory(_ change:(URL) throws -> Void) throws -> InstalledExecutableInventory {
            let directory = try n.readBack(); try change(directory)
            return try InstalledExecutableInventory.native(members:members,appliance:a,readBack:directory)
        }
        func flip(_ url:URL) throws { var data = try Data(contentsOf:url); data[0] ^= 1; try data.write(to:url) }
        func record(_ directory:URL, _ change:(inout [String:Any]) -> Void) throws {
            let url = directory.appendingPathComponent("readback.json")
            var value = try #require(try JSONSerialization.jsonObject(with:Data(contentsOf:url)) as? [String:Any])
            change(&value); try nativeCanonical(value).write(to:url)
        }
        let proxy = "/opt/acceptance/guest/proxy.py"
        #expect(throws:Never.self) { _ = try nativeInventory { _ in } }   // control
        // A flipped byte, the record unchanged: the file is not its member record.
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try nativeInventory { try flip($0.appendingPathComponent("proxy.py")) } }
        // The record restated for the flipped file: the record is not the member record either.
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try nativeInventory { directory in
            let file = directory.appendingPathComponent("proxy.py"); try flip(file); let data = try Data(contentsOf:file)
            try record(directory) { value in
                var files = value["files"] as! [String:Any]; files[proxy] = ["sha256":applianceHash(data),"size":data.count]; value["files"] = files }
        } }
        // Another base's read-back.
        #expect(throws:ApplianceFailure.identityMismatch) { _ = try nativeInventory { try record($0) { $0["baseSHA256"] = String(repeating:"0",count:64) } } }
        // A missing file, a link, a writable file and a second link to the file are not retained.
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try nativeInventory { try FileManager.default.removeItem(at:$0.appendingPathComponent("proxy.py")) } }
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try nativeInventory { directory in
            let file = directory.appendingPathComponent("proxy.py"), moved = directory.appendingPathComponent("moved")
            try FileManager.default.moveItem(at:file,to:moved); try FileManager.default.createSymbolicLink(at:file,withDestinationURL:moved) } }
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try nativeInventory {
            try FileManager.default.setAttributes([.posixPermissions:0o666],ofItemAtPath:$0.appendingPathComponent("proxy.py").path) } }
        #expect(throws:ApplianceFailure.artifactMismatch) { _ = try nativeInventory {
            try FileManager.default.linkItem(at:$0.appendingPathComponent("proxy.py"),to:$0.appendingPathComponent("second")) } }
        // A record without one program is not a read-back record.
        #expect(throws:ApplianceFailure.invalidManifest) { _ = try nativeInventory { try record($0) { value in
            var files = value["files"] as! [String:Any]; files.removeValue(forKey:proxy); value["files"] = files } } }
        // A changed read-back after construction is seen by pins.
        let directory = try n.readBack()
        let inventory = try InstalledExecutableInventory.native(members:members,appliance:a,readBack:directory)
        try flip(directory.appendingPathComponent("node"))
        #expect(throws:ApplianceFailure.inputChanged) { _ = try inventory.pins(manifest:m) }
    }
    // Brief: members of the offline origin never reach the native inventory, whatever their bytes.
    @Test func native_inventory_refuses_offline_origin_members() throws {
        let n = try NativeApplianceFixture(), a = try n.verified()
        let f = try ApplianceFixture(), synthetic = try f.verified()
        let offlineMembers = try OfflineInstalledExecutableInventory.decode(f.inventoryBytes(),appliance:synthetic).validateMemberBytes(f.memberBytes())
        #expect(throws:ApplianceFailure.qualificationUnavailable) {
            _ = try InstalledExecutableInventory.native(members:offlineMembers,appliance:a,readBack:try n.readBack()) }
        // Control: native-origin members with the same rows are accepted.
        let records = try n.records(), bytes = try n.readBackBytes()
        #expect(throws:Never.self) {
            _ = try InstalledExecutableInventory.native(members:try ValidatedExecutableMembers.native(manifest:a.manifest,records:records,bytes:bytes),
                                                        appliance:a,readBack:try n.readBack()) }
        // Native members validated against another manifest are refused.
        let foreign = try ValidatedExecutableMembers.native(manifest:synthetic.manifest,records:records,bytes:bytes)
        #expect(throws:ApplianceFailure.identityMismatch) {
            _ = try InstalledExecutableInventory.native(members:foreign,appliance:a,readBack:try n.readBack()) }
    }
    // Brief: each member row must be its manifest component's artifact and the fixed mapping's installed path; its bytes
    // the row's.
    @Test func native_members_reject_row_not_matching_manifest_component() throws {
        let n = try NativeApplianceFixture(), m = try n.manifest(), records = try n.records(), bytes = try n.readBackBytes()
        try #require(records.count == 7)
        #expect(throws:Never.self) { _ = try ValidatedExecutableMembers.native(manifest:m,records:records,bytes:bytes) }
        func row(_ index:Int, componentID:String? = nil, artifact:String? = nil, member:String? = nil, memberSHA256:String? = nil,
                 size:Int? = nil, installed:String? = nil) -> [ExecutableMemberRecord] {
            var rows = records; let r = rows[index]
            rows[index] = ExecutableMemberRecord(componentID:componentID ?? r.componentID,artifactSHA256:artifact ?? r.artifactSHA256,
                memberPath:member ?? r.memberPath,memberSHA256:memberSHA256 ?? r.memberSHA256,sizeBytes:size ?? r.sizeBytes,
                installedPath:installed ?? r.installedPath)
            return rows
        }
        let zero = String(repeating:"0",count:64), other = Data("another program\n".utf8)
        let chromium = try #require(records.firstIndex { $0.componentID == "chromium" })
        let worker = try #require(records.firstIndex { $0.componentID == "browserWorker" })
        var swapped = records; swapped.swapAt(0,2)
        var otherBytes = bytes; otherBytes[records[worker].installedPath] = other
        let cases:[(String,[ExecutableMemberRecord],[String:Data])] = [
            ("archive artifact",row(chromium,artifact:zero),bytes),
            ("direct artifact",row(worker,artifact:zero),bytes),
            ("component",row(chromium,componentID:"node"),bytes),
            ("member path",row(chromium,member:"chrome-sandbox"),bytes),
            ("installed path",row(chromium,installed:"/opt/acceptance/runtime/chromium/chrome-sandbox"),bytes),
            ("order",swapped,bytes),
            ("missing row",Array(records.dropLast()),bytes),
            ("direct member not its artifact",row(worker,memberSHA256:applianceHash(other),size:other.count),otherBytes),
            ("size",row(chromium,size:records[chromium].sizeBytes + 1),bytes),
            ("bytes",records,otherBytes),
            ("extra bytes",records,bytes.merging(["/opt/acceptance/guest/extra":other]) { $1 }),
        ]
        for (name,rows,data) in cases {
            #expect(throws:ApplianceFailure.artifactMismatch,"\(name)") { _ = try ValidatedExecutableMembers.native(manifest:m,records:rows,bytes:data) }
        }
    }
    // X26 (Task 2 m1): the v1-never-native check is in the native inventory, never in the shared requireComposition().
    @Test func native_inventory_refuses_v1_composition_and_synthetic_assembly() throws {
        let n = try NativeApplianceFixture(), records = try n.records(), bytes = try n.readBackBytes()
        let v1 = try n.verified(try n.v1Composition())
        #expect(throws:Never.self) { try v1.manifest.requireComposition() }   // the shared offline check is unchanged
        let v1Members = try ValidatedExecutableMembers.native(manifest:v1.manifest,records:records,bytes:bytes)
        #expect(throws:ApplianceFailure.qualificationUnavailable) {
            _ = try InstalledExecutableInventory.native(members:v1Members,appliance:v1,readBack:try n.readBack()) }
        let synthetic = try n.verified(n.object("provenance") { $0["assemblyMode"] = "SYNTHETIC" })
        let syntheticMembers = try ValidatedExecutableMembers.native(manifest:synthetic.manifest,records:records,bytes:bytes)
        #expect(throws:ApplianceFailure.identityMismatch) {
            _ = try InstalledExecutableInventory.native(members:syntheticMembers,appliance:synthetic,readBack:try n.readBack()) }
        let a = try n.verified()
        #expect(throws:Never.self) {
            _ = try InstalledExecutableInventory.native(members:try ValidatedExecutableMembers.native(manifest:a.manifest,records:records,bytes:bytes),
                                                        appliance:a,readBack:try n.readBack()) }
    }
    // X18: executable-members.json, one shared vector with the Python producer (assemble.executable_members_sidecar).
    @Test func executable_members_sidecar_matches_python_vector() throws {
        let n = try NativeApplianceFixture(), m = try n.manifest(), document = try n.document("executable-members.json")
        let rows = try #require(document["members"] as? [[String:Any]])
        #expect(Set(document.keys) == ["version","manifestDigest","inputsDigest","baseIdentity","members"])
        #expect(document["manifestDigest"] as? String == m.digest)
        let expected = rows.map { ExecutableMemberRecord(componentID:$0["componentId"] as! String,artifactSHA256:$0["artifactSHA256"] as! String,
            memberPath:$0["memberPath"] as! String,memberSHA256:$0["memberSHA256"] as! String,sizeBytes:$0["sizeBytes"] as! Int,
            installedPath:$0["installedPath"] as! String) }
        let decoded = try? NativeSidecar.executableMembers(try n.sidecar("executable-members.json"),manifest:m)
        #expect(decoded == expected)
        #expect(decoded?.map { [$0.componentID,$0.memberPath,$0.installedPath] } == OfflineInstalledExecutableInventory.mapping.map { [$0.0,$0.1,$0.2] })
        func decode(_ value:[String:Any], _ manifest:ApplianceManifest? = nil) throws {
            _ = try NativeSidecar.executableMembers(try nativeCanonical(value),manifest:manifest ?? m)
        }
        #expect(throws:Never.self) { try decode(document) }   // control: the canonical re-encoding
        for (name,change) in [("manifestDigest",{ (v:inout [String:Any]) in v["manifestDigest"] = String(repeating:"0",count:64) }),
                              ("inputsDigest",{ $0["inputsDigest"] = String(repeating:"0",count:64) }),
                              ("baseIdentity",{ var b = $0["baseIdentity"] as! [String:Any]; b["sha256"] = String(repeating:"0",count:64); $0["baseIdentity"] = b })] {
            #expect(throws:ApplianceFailure.identityMismatch,"\(name)") { try decode(nativeChanged(document,change)) }
        }
        #expect(throws:ApplianceFailure.identityMismatch) { try decode(document,try ApplianceFixture().manifest()) }   // another manifest
        let malformed:[(String,(inout [String:Any]) -> Void)] = [
            ("version",{ $0["version"] = 2 }), ("extra key",{ $0["extra"] = 0 }), ("missing key",{ $0.removeValue(forKey:"inputsDigest") }),
            ("six members",{ $0["members"] = Array(rows.dropLast()) }),
            ("member extra key",{ var r = rows; r[0]["extra"] = 0; $0["members"] = r }),
            ("size zero",{ var r = rows; r[0]["sizeBytes"] = 0; $0["members"] = r }),
            ("uppercase digest",{ var r = rows; r[0]["memberSHA256"] = (r[0]["memberSHA256"] as! String).uppercased(); $0["members"] = r }),
        ]
        for (name,change) in malformed {
            #expect(throws:ApplianceFailure.invalidManifest,"\(name)") { try decode(nativeChanged(document,change)) }
        }
        #expect(throws:ApplianceFailure.invalidManifest) { _ = try NativeSidecar.executableMembers(Data("{\"version\":1,\"version\":1}".utf8),manifest:m) }
    }
    // S2-R46: receiver-catalogue.json, one shared vector with the Python producer (assemble.receiver_catalogue_sidecar).
    // Its inventory is the one the guest's INIT reader accepted (SERIAL_FRAMES), apart from the sample digests.
    @Test func receiver_catalogue_sidecar_matches_python_vector() throws {
        let n = try NativeApplianceFixture(), m = try n.manifest(), document = try n.document("receiver-catalogue.json")
        let catalogue = try #require(document["catalogue"] as? [[String:Any]]), samples = try #require(document["sampleDigests"] as? [String:String])
        #expect(Set(document.keys) == ["version","manifestDigest","catalogue","sampleDigests"])
        #expect(catalogue.count == 94 && samples.count == 16)
        let inventory = try? NativeSidecar.receiverInventory(try n.sidecar("receiver-catalogue.json"),manifest:m)
        let vector = try serialVectorInventory()
        func shape(_ row:ReceiverInventoryRow) -> [String] { [row.probeId,row.operationId,row.family,row.transport,String(row.port),row.numericEndpoint] }
        #expect(inventory?.rows.map(shape) == vector.rows.map(shape))
        #expect(inventory?.rows.map { $0.sampleDigest == ReceiverInventory.noSampleDigest } == vector.rows.map { $0.sampleDigest == ReceiverInventory.noSampleDigest })
        #expect(inventory?.rows.map(\.sampleDigest) == catalogue.map { ($0["helperSample"] as? String).map { samples[$0]! } ?? ReceiverInventory.noSampleDigest })
        func decode(_ value:[String:Any], _ manifest:ApplianceManifest? = nil) throws {
            _ = try NativeSidecar.receiverInventory(try nativeCanonical(value),manifest:manifest ?? m)
        }
        #expect(throws:Never.self) { try decode(document) }
        #expect(throws:ApplianceFailure.identityMismatch) { try decode(nativeChanged(document) { $0["manifestDigest"] = String(repeating:"0",count:64) }) }
        let positive = try #require(catalogue.firstIndex { $0["operationId"] as? String == ReceiverInventory.positiveOperation })
        let helper = try #require(catalogue.firstIndex { $0["helperSample"] is String })
        let malformed:[(String,(inout [String:Any]) -> Void)] = [
            ("version",{ $0["version"] = 2 }), ("extra key",{ $0["extra"] = 0 }),
            ("93 rows",{ $0["catalogue"] = Array(catalogue.dropLast()) }),
            ("duplicate row",{ var c = catalogue; c[1] = c[0]; $0["catalogue"] = c }),
            ("row extra key",{ var c = catalogue; c[0]["family"] = "VSOCK"; $0["catalogue"] = c }),
            ("no positive control",{ var c = catalogue; c[positive]["operationId"] = "PROXY.another"; $0["catalogue"] = c }),
            ("helper sample type",{ var c = catalogue; c[helper]["helperSample"] = 7; $0["catalogue"] = c }),
            ("sample missing",{ var s = samples; s.removeValue(forKey:s.keys.sorted()[0]); $0["sampleDigests"] = s }),
            ("sample unused",{ var s = samples; s["unused-sample"] = samples.values.sorted()[0]; $0["sampleDigests"] = s }),
            ("sample digest zero",{ var s = samples; s[s.keys.sorted()[0]] = ReceiverInventory.noSampleDigest; $0["sampleDigests"] = s }),
        ]
        for (name,change) in malformed {
            #expect(throws:ApplianceFailure.invalidManifest,"\(name)") { try decode(nativeChanged(document,change)) }
        }
        let spaced = Data(String(decoding:try n.sidecar("receiver-catalogue.json"),as:UTF8.self).replacingOccurrences(of:"\"version\":1",with:"\"version\": 1").utf8)
        #expect(throws:ApplianceFailure.invalidManifest) { _ = try NativeSidecar.receiverInventory(spaced,manifest:m) }
    }
    // S2-R51 Q1: runtime-identity.json, one shared vector with the Python producer (assemble.runtime_identity_sidecar);
    // INIT's imageSHA256 is the verified manifest's base output.
    @Test func runtime_identity_sidecar_matches_python_vector() throws {
        let n = try NativeApplianceFixture(), m = try n.manifest(), document = try n.document("runtime-identity.json")
        #expect(Set(document.keys) == ["version","manifestDigest","libcPath","libcSHA256","buildEpochMs"])
        let base = try #require((n.object["outputs"] as? [[String:Any]])?.first?["sha256"] as? String)
        let identity = try? NativeSidecar.runtimeIdentity(try n.sidecar("runtime-identity.json"),manifest:m)
        #expect(identity == NativeRuntimeIdentity(runtime:.init(libcPath:document["libcPath"] as! String,libcSHA256:document["libcSHA256"] as! String,
                                                                imageSHA256:base),buildEpochMs:document["buildEpochMs"] as! Int))
        func decode(_ value:[String:Any]) throws { _ = try NativeSidecar.runtimeIdentity(try nativeCanonical(value),manifest:m) }
        #expect(throws:Never.self) { try decode(document) }
        #expect(throws:ApplianceFailure.identityMismatch) { try decode(nativeChanged(document) { $0["manifestDigest"] = String(repeating:"0",count:64) }) }
        #expect(throws:ApplianceFailure.identityMismatch) {
            _ = try NativeSidecar.runtimeIdentity(try n.sidecar("runtime-identity.json"),manifest:try ApplianceFixture().manifest()) }
        let malformed:[(String,(inout [String:Any]) -> Void)] = [
            ("version",{ $0["version"] = 2 }), ("extra key",{ $0["extra"] = 0 }), ("missing key",{ $0.removeValue(forKey:"buildEpochMs") }),
            ("relative libc",{ $0["libcPath"] = "lib/libc.so.6" }), ("libc with a space",{ $0["libcPath"] = "/lib/libc .so.6" }),
            ("short digest",{ $0["libcSHA256"] = String(repeating:"0",count:63) }),
            ("uppercase digest",{ $0["libcSHA256"] = (document["libcSHA256"] as! String).uppercased() }),
            ("epoch zero",{ $0["buildEpochMs"] = 0 }), ("epoch boolean",{ $0["buildEpochMs"] = true }),
        ]
        for (name,change) in malformed {
            #expect(throws:ApplianceFailure.invalidManifest,"\(name)") { try decode(nativeChanged(document,change)) }
        }
        // An epoch beyond 2^53 - 1 has no canonical form here; its bytes are written directly.
        let epoch = String(document["buildEpochMs"] as! Int)
        let beyond = Data(String(decoding:try n.sidecar("runtime-identity.json"),as:UTF8.self)
            .replacingOccurrences(of:"\"buildEpochMs\":" + epoch,with:"\"buildEpochMs\":9007199254740992").utf8)
        #expect(beyond != (try n.sidecar("runtime-identity.json")))
        #expect(throws:ApplianceFailure.invalidManifest) { _ = try NativeSidecar.runtimeIdentity(beyond,manifest:m) }
    }
    // The readers' file rule (regular file, never a link, bounded) and readback.json's exact record.
    @Test func sidecar_and_readback_files_are_read_strictly() throws {
        let n = try NativeApplianceFixture()
        #expect((try? NativeSidecar.read("executable-members.json",in:n.directory)) == (try n.sidecar("executable-members.json")))
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("sidecars-" + UUID().uuidString)
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false)
        try FileManager.default.createSymbolicLink(at:directory.appendingPathComponent("link.json"),withDestinationURL:n.directory.appendingPathComponent("executable-members.json"))
        try Data(repeating:0x20,count:NativeSidecar.maxBytes + 1).write(to:directory.appendingPathComponent("large.json"))
        try FileManager.default.createDirectory(at:directory.appendingPathComponent("folder.json"),withIntermediateDirectories:false)
        for name in ["link.json","large.json","folder.json","missing.json"] {
            #expect(throws:ApplianceFailure.invalidManifest,"\(name)") { _ = try NativeSidecar.read(name,in:directory) }
        }
        // readback.json: {baseSHA256, files:{installedPath:{sha256,size}}} for exactly the seven programs.
        let raw = try Data(contentsOf:n.directory.appendingPathComponent("readback/readback.json"))
        let document = try #require(try JSONSerialization.jsonObject(with:raw) as? [String:Any])
        let files = try #require(document["files"] as? [String:[String:Any]])
        let expected = ReadBackRecord(baseSHA256:document["baseSHA256"] as! String,
            files:files.mapValues { ReadBackRecord.File(sha256:$0["sha256"] as! String,size:$0["size"] as! Int) })
        #expect((try? NativeSidecar.readBackRecord(raw)) == expected)
        #expect(Set(files.keys) == Set(BootstrapExecutableAuthority.requiredPaths))
        for path in BootstrapExecutableAuthority.requiredPaths { #expect(NativeSidecar.readBackName(path) == (path as NSString).lastPathComponent) }
        let path = files.keys.sorted()[0]
        let malformed:[(String,(inout [String:Any]) -> Void)] = [
            ("extra key",{ $0["version"] = 1 }), ("missing base",{ $0.removeValue(forKey:"baseSHA256") }),
            ("six files",{ var f = files; f.removeValue(forKey:path); $0["files"] = f }),
            ("another path",{ var f = files; f["/opt/acceptance/guest/extra.py"] = f.removeValue(forKey:path); $0["files"] = f }),
            ("size zero",{ var f = files; f[path]!["size"] = 0; $0["files"] = f }),
            ("file extra key",{ var f = files; f[path]!["mode"] = 420; $0["files"] = f }),
            ("short base",{ $0["baseSHA256"] = String(repeating:"0",count:63) }),
        ]
        for (name,change) in malformed {
            #expect(throws:ApplianceFailure.invalidManifest,"\(name)") { _ = try NativeSidecar.readBackRecord(try nativeCanonical(nativeChanged(document,change))) }
        }
    }
}

// MARK: - Stage 2 Task 14a fix round 1 (ruling S2-R53 M2): the private pipes' ownership
extension VMConfigurationTests {
    // Only PrivateSerialPipes closes the four ends. serialIO() is the host's end of the run's pipes, and it holds them
    // open: here it outlives the VMRunConfiguration it came from and still carries bytes both ways. Before each raw
    // write or read the end is checked to still be the same FIFO, so a closed (and reused) descriptor is never touched.
    @Test func run_configuration_serial_io_keeps_the_private_pipes_open() throws {
        let a = try NativeApplianceFixture().verified()
        func identity(_ fd:Int32) -> String? {
            var facts = stat()
            guard fstat(fd,&facts) == 0, facts.st_mode & S_IFMT == S_IFIFO else { return nil }
            return "\(facts.st_dev):\(facts.st_ino)"
        }
        let made = try { () throws -> (io:any SerialIO, output:Int32, outputID:String?, input:Int32, inputID:String?) in
            let run = try a.runConfiguration()
            let output = run.serial.vmWrite.fileDescriptor, input = run.serial.vmRead.fileDescriptor
            return (try run.serialIO(),output,identity(output),input,identity(input))
        }()
        // The run configuration is gone; the IO keeps its pipes.
        #expect(made.outputID != nil && identity(made.output) == made.outputID)
        #expect(made.inputID != nil && identity(made.input) == made.inputID)
        guard identity(made.output) == made.outputID, identity(made.input) == made.inputID else { return }
        let guestOutput = Data("guest".utf8)
        #expect(guestOutput.withUnsafeBytes { Darwin.write(made.output,$0.baseAddress,$0.count) } == guestOutput.count)
        #expect((try? made.io.wait(writable:false,timeoutMs:1000)) == true)
        #expect((try? made.io.read(max:16)) == guestOutput)
        #expect((try? made.io.write(Data("host".utf8))) == 4)
        var buffer = [UInt8](repeating:0,count:8)
        #expect(Darwin.read(made.input,&buffer,8) == 4 && Data(buffer[0..<4]) == Data("host".utf8))
    }
}

// MARK: - Stage 2 Task 14b (ruling S2-R55, 14a re-review N2; contract S7, S8, S9)
extension VMConfigurationTests {
    // S2-R55: a run configuration gives out one serial IO, ever: not only while the first lives (the pipes' loan refuses a
    // second IO then too), but also after it is released.
    @Test func run_configuration_serial_io_is_one_use() throws {
        let run = try NativeApplianceFixture().verified().runConfiguration()
        do {
            let first = try? run.serialIO()
            #expect(first != nil)
            #expect(throws:VMFailure.descriptor) { _ = try run.serialIO() }
            _ = first
        }
        #expect(throws:VMFailure.descriptor) { _ = try run.serialIO() }   // the first is gone; still one use
        #expect(run.serial.intact)   // the refusal touched nothing
    }
    // S2-R55: while a serial IO is outstanding, the private pipes refuse to close and the IO still works; once it is
    // released they close.
    @Test func private_pipes_refuse_to_close_under_a_live_serial_io() throws {
        let run = try NativeApplianceFixture().verified().runConfiguration(), pipes = run.serial
        let output = pipes.vmWrite.fileDescriptor, input = pipes.vmRead.fileDescriptor
        do {
            let io = try run.serialIO()
            #expect(pipes.close() == false)
            #expect(pipes.intact)
            #expect(Data("guest".utf8).withUnsafeBytes { Darwin.write(output,$0.baseAddress,$0.count) } == 5)
            #expect((try? io.wait(writable:false,timeoutMs:1000)) == true && (try? io.read(max:16)) == Data("guest".utf8))
            #expect((try? io.write(Data("host".utf8))) == 4)
            var buffer = [UInt8](repeating:0,count:8)
            #expect(Darwin.read(input,&buffer,8) == 4)
        }
        #expect(pipes.close() == true)
        #expect(!pipes.intact)
    }
    // T10-14 (contract S1, S8): the native run's device attestation is of the configuration the VM is made from, and needs
    // zero network devices.
    @Test func device_attestation_requires_zero_network_devices() throws {
        let run = try NativeApplianceFixture().verified().runConfiguration()
        #expect((try? NativeGateRun.attest(run))?.networkDevices == 0)
        run.configuration.networkDevices = [VZVirtioNetworkDeviceConfiguration()]
        #expect(throws:VMFailure.descriptor) { _ = try NativeGateRun.attest(run) }
    }
    // Contract S9: host/virtualization.entitlements holds exactly one key, com.apple.security.virtualization = true, the
    // one the receipt's host block names and the self-check reads.
    @Test func entitlements_file_holds_exactly_the_virtualization_key() throws {
        let url = URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("virtualization.entitlements")
        let plist = try PropertyListSerialization.propertyList(from:Data(contentsOf:url),format:nil) as? [String:Any]
        #expect(plist?.keys.sorted() == ["com.apple.security.virtualization"])
        #expect((plist?["com.apple.security.virtualization"] as? NSNumber).map { CFGetTypeID($0) == CFBooleanGetTypeID() && $0.boolValue } == true)
        #expect(GateReceiptHost.entitlements == plist?.keys.sorted() && VMHost.virtualizationEntitlement == "com.apple.security.virtualization")
    }
}

// MARK: - Stage 2 Task 14b fix round 1 (ruling S2-R56 m6)
extension VMConfigurationTests {
    // m6 (contract S14, T10-14): the production VM factory checks the configuration again right before it would create the
    // VM: a network device (the device attestation) or any drift from the inspected run configuration (inspectRun) is
    // refused there. Both cases are refused before validate() or any VZVirtualMachine, which this test never reaches.
    @Test func production_factory_checks_the_configuration_before_any_vm() throws {
        let n = try NativeApplianceFixture(), a = try n.verified()
        let withNetwork = try a.runConfiguration()
        withNetwork.configuration.networkDevices = [VZVirtioNetworkDeviceConfiguration()]
        #expect(throws:VMFailure.descriptor) { _ = try VZNativeVMFactory().make(configuration:withNetwork) }
        let writable = try a.runConfiguration()
        writable.configuration.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment:
            try VZDiskImageStorageDeviceAttachment(url:n.locations["base"]!,readOnly:false))]
        #expect(throws:ApplianceFailure.policy) { _ = try VZNativeVMFactory().make(configuration:writable) }
        // The configuration it checks is the run's own: its appliance is the one it was made from.
        #expect(writable.appliance === a)
    }
}
