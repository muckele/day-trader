import CryptoKit
import Foundation
import Testing
@testable import AcceptanceCore

// Stage 2 Task 16 carry (Task 14b): the Task 14a and 14b native-run tests, split from BootstrapGateTests.swift unchanged.
// The shared fixtures they use stay in BootstrapGateTests.swift, now internal instead of file-private.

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
        let probe = BootstrapProbeFake([try BootstrapGateFixtures.handoff(run),try BootstrapGateFixtures.handoff(run,sequence:2)])
        let qualificationWithoutComposition = try OfflineVMHost.bootstrapCheck(run:run,probe:probe,lifecycle:BootstrapLifecycleFake(),
            executables:try BootstrapGateFixtures.executableAuthority(run),clock:BootstrapTestClock())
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
        #expect((try? BootstrapGateFixtures.canonical(adopted?.originalRoleRuntime ?? [])) == (try BootstrapGateFixtures.canonical(r.originals)))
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
            { sequence,payload in sequence == 2 ? (try! BootstrapGateFixtures.jsonSetting(payload,at:path,to:value)) as! [String:Any] : payload }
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
                return (try! BootstrapGateFixtures.jsonSetting(try! BootstrapGateFixtures.jsonSetting(payload,at:["composition","binding","rolePolicyDigest"],to:other),
                                         at:["composition","eventCheckpoint","binding","rolePolicyDigest"],to:other)) as! [String:Any] }),
            ("epoch",{ sequence,payload in
                guard sequence == 2 else { return payload }
                return (try! BootstrapGateFixtures.jsonSetting(try! BootstrapGateFixtures.jsonSetting(payload,at:["composition","binding","epoch"],to:2),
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
    // Task 16a: called as the start begins, before the guest boots (the VZ start latency M28 records).
    var onStart:(@Sendable () -> Void)?
    func start() throws { onStart?(); lock.withLock { _starts += 1; running = true }; guest.start() }
    var stopped:Bool { lock.withLock { !running } }
    func guestStopped(withinMs bound:Int) -> Bool {
        onGuestWait?()
        return lock.withLock { _waits.append(bound); if _guestStops { running = false }; return !running }
    }
    // Task 16b-1: called as a host stop begins (a test holds the stop path there).
    var onHostStop:(@Sendable () -> Void)?
    func hostStop() -> Bool { onHostStop?(); lock.withLock { _hostStops += 1; running = false }; return true }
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
    private var _hashStep:(@Sendable (String) -> Void)?
    // Runs at the start of each timed hashing step, on the thread that runs it (Task 16a fix round 1, S2-R61).
    var hashStep:(@Sendable (String) -> Void)? { get { lock.withLock { _hashStep } } set { lock.withLock { _hashStep = newValue } } }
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
            pause:{ _ in SerialClockPause(clock:clock) },
            // Task 16a fix round 1 (S2-R63 m2): each timed hashing step of measure-boot takes host monotonic time on the
            // world clock (COMPOSE 40 ms, each recheck point 25 ms), after the world's hash-step hook (if any) has run.
            measurementHashStep:{ [weak self] name,step in
                self?.hashStep?(name)
                clock.advance(by:name == "COMPOSE" ? 40:25)
                try step() })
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

    // Brief (contract S11): measure-boot runs the same start in MEASURE mode and never prints a verdict. Its record is written
    // beside the release: here the guest has nothing to measure (every guest item UNAVAILABLE), so only the host's own M24,
    // M27 (Task 16b-1) and M28 are OBSERVED (Task 16a). No CHALLENGE and no STOP is ever sent (the guest's TERMINAL ends the phase), and no
    // gate receipt exists.
    @Test func measure_boot_never_prints_a_verdict() throws {
        let world = try nativeCLIWorld()
        let result = world.cli("measure-boot"), measureStdout = result.stdout
        #expect(!measureStdout.contains("BOOTSTRAP_CONFINEMENT")); #expect(!result.stderr.contains("BOOTSTRAP_CONFINEMENT"))
        let recordBytes = (try? Data(contentsOf:world.measurementURL)) ?? Data()
        #expect(measureStdout == "MEASUREMENT_RECORD " + applianceHash(recordBytes) + "\n" && result.status == 0)
        let record = world.written(world.measurementURL)
        #expect(record?["kind"] as? String == "MEASUREMENT_RECORD" && record?["mode"] as? String == "MEASURE")
        #expect((record?["items"] as? [[String:Any]])?.map { $0["status"] as? String }
                == measurementTestIds.map { ["M24","M27","M28"].contains($0) ? "OBSERVED":"UNAVAILABLE" })
        #expect(world.initBody?["mode"]?.stringValue == "MEASURE")
        #expect(world.guest.hostKinds == [.hostInit])   // no CHALLENGE: no admission path
        #expect(!FileManager.default.fileExists(atPath:world.receiptURL.path))
        #expect(world.vm.starts == 1 && world.vm.guestWaits == [PostTerminalStop.boundMs])
    }

    // Task 17 checkpoint review m5 (ruling S2-R74; S2-R60 Q2; contract S11, S12): measure-boot sends its guest no
    // capability: its INIT has no capabilityHex. The capability scan the gate run gets (cli_success_prints_…) covers
    // measure-boot's outputs too. The guest here echoes any capability its INIT carries into M02's value, a guest defect
    // the record's sanitizer lets through, and no capability the run sent is in stdout, stderr, the record, the host log or
    // any other file of the run (raw or as hex).
    @Test func measure_boot_sends_no_capability_and_its_outputs_carry_none() throws {
        let world = try nativeCLIWorld { guest,_ in
            guest.onInit = { [unowned guest] in
                let body = guest.hostRecords.first { $0.kind == .hostInit }.flatMap { try? SerialJSON.parseCanonical($0.body) }
                if let echoed = body?["capabilityHex"] {
                    guest.measurements[1] = guestMeasurement("M02",status:"OBSERVED",value:.record(["echo":echoed]))
                }
            }
        }
        let result = world.cli("measure-boot")
        #expect(result.status == 0 && world.initBody?["mode"]?.stringValue == "MEASURE")
        #expect(world.initBody?.keys == ["version","mode","profile","binding","bootstrapComposition","runtimeIdentity",
                                         "proxyPolicy","receiverInventory","programPins","hostWallMs"])
        // Every capability the run sent its guest, in any host record: none.
        let sent = world.guest.hostRecords.compactMap { try? SerialJSON.parseCanonical($0.body) }
            .compactMap { $0["capabilityHex"]?.stringValue }
        #expect(sent.isEmpty)
        // The scan covers the record, the host log beside it and every other file of the run and of the read-back copy.
        let log = world.directory.appendingPathComponent(MeasurementHostLog.fileName)
        #expect(FileManager.default.fileExists(atPath:world.measurementURL.path) && FileManager.default.fileExists(atPath:log.path))
        for capability in sent {
            #expect(!result.stdout.contains(capability) && !result.stderr.contains(capability))
            #expect(!directoryContains(world.directory,bytes:serialBytes(capability)))
            #expect(!directoryContains(world.readBack,bytes:serialBytes(capability)))
        }
    }

    // Task 17 checkpoint review m5 (ruling S2-R74): measure-boot mints no capability. Its run's binding holds zero bytes,
    // while a gate run's start mints 32, which its binding holds.
    @Test func measure_boot_mints_no_capability() throws {
        let world = try nativeCLIWorld()
        let measure = try NativeGateRun.prepare(world.invocation,effects:world.effects,record:NativeGateRun.measurementName,
                                                beside:[MeasurementHostLog.fileName],mode:.measure)
        #expect(measure.capability.isEmpty && measure.bootstrap.binding.capability.isEmpty)
        let gate = try NativeGateRun.prepare(world.invocation,effects:world.effects,record:NativeGateRun.receiptName,mode:.gate)
        #expect(gate.capability.count == 32 && gate.bootstrap.binding.capability == gate.capability)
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

// MARK: - Stage 2 Task 16a (contract S11, S7; rulings S2-R59, S2-R60 Q3, Q4, Q5, Q6; 14b concerns 1, 3, 4)

extension BootstrapGateTests {
    // Brief (contract S11): a measurement record is never a gate verdict. measure-boot, even with every guest item OBSERVED,
    // prints only MEASUREMENT_RECORD and writes no gate receipt; its record names no verdict. And in a gate run, a
    // MEASUREMENT where the initial HANDOFF is due ends the run FAILED with RECORD_DENIED: a measurement never stands in for
    // a HANDOFF.
    @Test func measurement_record_never_accepted_as_gate_verdict() throws {
        let world = try nativeCLIWorld { guest,_ in
            guest.measurements = measurementTestIds.map {
                ["M24","M27","M28"].contains($0) ? guestMeasurement($0) : guestMeasurement($0,status:"OBSERVED",value:.integer(1))
            }
        }
        let result = world.cli("measure-boot")
        #expect(result.status == 0 && result.stdout.hasPrefix("MEASUREMENT_RECORD "))
        #expect(!result.stdout.contains("BOOTSTRAP_CONFINEMENT") && !result.stderr.contains("BOOTSTRAP_CONFINEMENT"))
        #expect(!FileManager.default.fileExists(atPath:world.receiptURL.path))
        let record = try #require(world.written(world.measurementURL))
        #expect(record["kind"] as? String == "MEASUREMENT_RECORD" && record["verdict"] == nil && record["failureCode"] == nil)
        let items = try #require(record["items"] as? [[String:Any]])
        #expect(items.filter { $0["status"] as? String == "OBSERVED" }.count == 28)   // M27 too: the host's own (Task 16b-1)
        // The guest sends nothing after that MEASUREMENT (no PROBE_RESULTS), so only the MEASUREMENT itself can be refused:
        // a port that skipped it would wait out the challenge instead (CHALLENGE_EXPIRED).
        let gate = try nativeCLIWorld { guest,_ in
            guest.withholdProbeResults = true
            guest.handoffOverride = { _ in (.measurement,try guestMeasurement("M01",status:"OBSERVED",value:.integer(1)).canonical()) }
        }
        let gated = gate.cli()
        #expect(gated.status == 78 && gated.stdout.isEmpty && gated.stderr.hasPrefix("RECORD_DENIED\n"))
        #expect(gate.written(gate.receiptURL)?["verdict"] as? String == GateVerdict.failed.rawValue)
    }

    // 14b concern 1 and S2-R60 Q4, Q6: the record holds the guest's items as sent, each with the host's own Appendix A c10
    // ids, except the host's: M24 (stray console bytes, a count), M27 (UNAVAILABLE until Task 16b) and M28 (whether the VM
    // started, its start latency, READY after the start, INIT's hostWallMs lag behind its write, and the stop reason).
    @Test func measure_boot_record_holds_the_guest_items_and_the_host_items() throws {
        let seccomp = SerialJSON.record(["seccomp":.integer(0),"seccompFilters":.integer(0)])
        let world = try nativeCLIWorld { guest,world in
            guest.readyAfterMs = 700; guest.initWriteMs = 15
            let clock = world.clock
            world.vm.onStart = { clock.advance(by:30) }
            guest.measurements[1] = guestMeasurement("M02",status:"OBSERVED",value:seccomp)
            guest.measurements[15] = guestMeasurement("M16",status:"FAILED",value:.record(["errno":.integer(24),"kind":.string("OSError")]))
        }
        let result = world.cli("measure-boot")
        #expect(result.status == 0)
        let items = try #require(world.written(world.measurementURL)?["items"] as? [[String:Any]])
        #expect(items.map { $0["id"] as? String } == measurementTestIds)
        #expect(items[1]["status"] as? String == "OBSERVED" && items[1]["c10"] as? [String] == ["C10-42"])
        #expect((items[1]["value"] as? [String:Any])?["seccompFilters"] as? Int == 0)
        #expect(items[15]["status"] as? String == "FAILED" && items[15]["c10"] as? [String] == ["C10-57"])
        #expect((items[15]["value"] as? [String:Any])?["errno"] as? Int == 24)
        #expect(items[2]["status"] as? String == "UNAVAILABLE" && items[2]["c10"] as? [String] == ["C10-07","C10-40","C10-64"])
        #expect(items[23]["status"] as? String == "OBSERVED" && items[23]["value"] as? [String:Int] == ["strayBytes":0])
        // Task 16b-1: M27 is the receiver's own; this guest ran no probe epoch, so no window was opened.
        #expect(items[26]["status"] as? String == "OBSERVED" && (items[26]["value"] as? [String:Any])?["windows"] as? [Any] != nil)
        #expect(((items[26]["value"] as? [String:Any])?["windows"] as? [Any])?.isEmpty == true)
        #expect(items[27]["status"] as? String == "OBSERVED")
        let m28 = try #require(items[27]["value"] as? [String:Any])
        #expect(Set(m28.keys) == ["started","startLatencyMs","readyAfterStartMs","initWallLagMs","stopReason"])
        #expect(m28["started"] as? Bool == true && m28["stopReason"] as? String == "POWERED_OFF")
        #expect(m28["startLatencyMs"] as? Int == 30 && m28["readyAfterStartMs"] as? Int == 700 && m28["initWallLagMs"] as? Int == 715)
    }

    // S2-R56 m3, tightened (contract S11): measure-boot exits 0 only when the measurement completed: all 28 records, then a
    // MEASURED TERMINAL. Otherwise it exits 78 with the run's own code, a guest TERMINAL's other code, or
    // MEASUREMENT_INCOMPLETE; the record is written either way, with the items that arrived (S2-R60 Q5: a record past the
    // phase's deadline is MEASUREMENT_TIMEOUT).
    @Test func measure_boot_exits_78_unless_the_measurement_completed() throws {
        let observed = guestMeasurement("M01",status:"OBSERVED",value:.integer(1))
        let cases:[(String,String,Int,(ScriptedSerialGuest) -> Void)] = [
            ("a guest TERMINAL with its own code","WRITE_TIMEOUT",5,{ guest in
                guest.measurements = [observed] + measurementTestIds[1..<5].map { guestMeasurement($0) }
                guest.measureTerminal = .record(["cleanupStatus":.string("UNCERTAIN"),"code":.string("WRITE_TIMEOUT"),
                    "currentChecks":.integer(0),"generation":.null,"lostCount":.null,"version":.integer(1)]) }),
            ("a MEASURED TERMINAL that came early","MEASUREMENT_INCOMPLETE",5,{ guest in
                guest.measurements = [observed] + measurementTestIds[1..<5].map { guestMeasurement($0) } }),
            ("a refused record","RECORD_DENIED",5,{ guest in guest.measurements[0] = observed; guest.measurements[5] = guestMeasurement("M07") }),
            ("a record past the deadline","MEASUREMENT_TIMEOUT",5,{ guest in
                guest.measurements[0] = observed; guest.measurementDelays = [6:100_000_000] }),
        ]
        for (name,code,count,configure) in cases {
            let world = try nativeCLIWorld { guest,_ in configure(guest) }
            let result = world.cli("measure-boot")
            #expect(result.status == 78 && result.stdout.isEmpty && result.stderr.hasPrefix(code + "\n"),"\(name)")
            let items = (world.written(world.measurementURL)?["items"] as? [[String:Any]]) ?? []
            #expect(items.count == 28 && items[0]["status"] as? String == "OBSERVED","\(name)")   // what arrived is kept
            #expect(items.indices.filter { $0 >= count && !["M24","M27","M28"].contains(measurementTestIds[$0]) }
                .allSatisfy { items[$0]["status"] as? String == "UNAVAILABLE" },"\(name)")
        }
        let complete = try nativeCLIWorld()
        #expect(complete.cli("measure-boot").status == 0)
    }

    // S2-R61 (contract S7, the hash budget): measure-boot composes before INIT (timed, COMPOSE), then times the gate's own
    // per-gap recheck sequence once while the VM runs: the INIT gap's three points (one appliance-only), the worst gap's
    // four and one between-CHALLENGE gap's two. measurement-host-log.json names the run and the record, each point's ms,
    // FAILED kind and vmRunning, and each gap's total. A failed recheck is only logged (exit 0), and the stderr note counts
    // it (S2-R63 m1, m4). Since S2-R64 the stop path runs beside the sequence, so each world here orders the two: the
    // guest wait is held until a named point has begun, and (first world) the last point until the VM has stopped.
    @Test func measure_boot_logs_the_gates_per_gap_recheck_sequence() throws {
        let last = "BETWEEN_CURRENT_CHALLENGES/BEFORE_ISSUE"
        let world = try nativeCLIWorld { _,world in
            let names = NativeStepNames(), vm = world.vm
            world.hashStep = { name in names.add(name); if name == last { _ = heldUntil { vm.stopped } } }
            vm.onGuestWait = { _ = heldUntil { names.value.contains(last) } }
        }
        let result = world.cli("measure-boot")
        #expect(result.status == 0)
        #expect(result.stderr.contains("measurement host: rechecks failed 0 of 9, stop POWERED_OFF, inert unread 0\n"))
        let log = try #require(world.written(world.directory.appendingPathComponent("measurement-host-log.json")))
        let recordBytes = try Data(contentsOf:world.measurementURL)
        #expect(log["kind"] as? String == "MEASUREMENT_HOST_LOG" && log["version"] as? Int == 1 && log["mode"] as? String == "MEASURE")
        #expect(log["runId"] as? String == world.initBody?["binding"]?["runId"]?.stringValue && log["runId"] != nil)
        #expect(log["recordSHA256"] as? String == applianceHash(recordBytes))
        #expect(log["composeMs"] as? Int == 40)
        let gaps = try #require(log["gaps"] as? [[String:Any]])
        let shape = gaps.map { gap in
            ((gap["gap"] as? String) ?? "",(gap["totalMs"] as? Int) ?? -1,
             ((gap["points"] as? [[String:Any]]) ?? []).map { "\($0["point"] ?? "")/\($0["scope"] ?? "")" }) }
        #expect(shape.map(\.0) == ["INIT_TO_INITIAL_CHALLENGE","INITIAL_HANDOFF_TO_FIRST_CURRENT_CHALLENGE","BETWEEN_CURRENT_CHALLENGES"])
        #expect(shape.map(\.1) == [75,100,50])
        #expect(shape.map(\.2) == [["ADMISSION_ENTRY/FULL","RUN_AUTHORITY/APPLIANCE","PRE_CHALLENGE/FULL"],
                                   ["AFTER_ARRIVAL/FULL","FINAL/FULL","CURRENT_PROOF/FULL","BEFORE_ISSUE/FULL"],
                                   ["AFTER_ARRIVAL/FULL","BEFORE_ISSUE/FULL"]])
        let points = gaps.flatMap { ($0["points"] as? [[String:Any]]) ?? [] }
        #expect(points.count == 9 && points.allSatisfy { $0["status"] as? String == "OBSERVED" && $0["failureKind"] is NSNull
                                                         && $0["ms"] as? Int == 25 })
        #expect(points.map { $0["vmRunning"] as? Bool } == Array(repeating:true,count:8) + [false])
        // A read-back program changed in place when INIT arrives: every full point fails with its kind, the appliance-only
        // point still holds, and the measurement goes on to exit 0. The VM stopped by the host during FINAL shows in the
        // points from FINAL on (the guest wait is held until FINAL has begun).
        let failing = try nativeCLIWorld { guest,world in
            let readBack = world.readBack, vm = world.vm, names = NativeStepNames()
            world.hashStep = { name in names.add(name); if name.hasSuffix("/FINAL") { _ = vm.hostStop() } }
            vm.onGuestWait = { _ = heldUntil { names.value.contains { $0.hasSuffix("/FINAL") } } }
            guest.onInit = {
                let files = FileManager.default
                guard let name = try? files.contentsOfDirectory(atPath:readBack.path).sorted().first(where:{ !$0.hasSuffix(".json") })
                      else { return }
                let path = readBack.appendingPathComponent(name).path
                let mode = (try? files.attributesOfItem(atPath:path)[.posixPermissions]) ?? 0o444
                try? files.setAttributes([.posixPermissions:0o600],ofItemAtPath:path)
                if let handle = FileHandle(forUpdatingAtPath:path) {
                    let first = (try? handle.read(upToCount:1))?.first ?? 0
                    try? handle.seek(toOffset:0); try? handle.write(contentsOf:Data([first ^ 0x01])); try? handle.close()
                }
                try? files.setAttributes([.posixPermissions:mode],ofItemAtPath:path)
            }
        }
        let failed = failing.cli("measure-boot")
        #expect(failed.status == 0 && failed.stdout.hasPrefix("MEASUREMENT_RECORD "))
        #expect(failed.stderr.contains("measurement host: rechecks failed 8 of 9, stop "))
        let failedLog = try #require(failing.written(failing.directory.appendingPathComponent("measurement-host-log.json")))
        let failedPoints = ((failedLog["gaps"] as? [[String:Any]]) ?? []).flatMap { ($0["points"] as? [[String:Any]]) ?? [] }
        #expect(failedPoints.map { $0["status"] as? String } == ["FAILED","OBSERVED"] + Array(repeating:"FAILED",count:7))
        #expect(failedPoints.allSatisfy { ($0["status"] as? String == "FAILED") == (($0["failureKind"] as? String)?.isEmpty == false) })
        #expect(failedPoints.map { $0["vmRunning"] as? Bool } == [true,true,true,true,false,false,false,false,false])
        #expect((failing.written(failing.measurementURL)?["items"] as? [[String:Any]])?.count == 28)
    }

    // S2-R61: the recheck sequence never runs on the serial reader's thread. Its first point is made slow (it waits, in real
    // time, until the guest's 28 records and TERMINAL have all been read); the reader still reads every record on time, so
    // the wait ends at once and the measurement completes.
    @Test func measure_boot_reader_is_never_blocked_by_a_slow_recheck() throws {
        let drained = NativeCallCount(), waited = NativeCallCount()
        let world = try nativeCLIWorld { guest,world in
            world.hashStep = { [unowned guest] name in
                guard name == "INIT_TO_INITIAL_CHALLENGE/ADMISSION_ENTRY" else { return }
                waited.add()
                let deadline = Date().addingTimeInterval(5)
                while Date() < deadline {
                    if guest.unreadGuestBytes == 0 { drained.add(); return }
                    Thread.sleep(forTimeInterval:0.001)
                }
            }
        }
        let result = world.cli("measure-boot")
        #expect(waited.value == 1)
        #expect(drained.value == 1)   // every record was read while the first recheck point was still running
        #expect(result.status == 0 && result.stdout.hasPrefix("MEASUREMENT_RECORD "))
        #expect((world.written(world.measurementURL)?["items"] as? [[String:Any]])?.count == 28)
    }

    // S2-R63 m2: stray console bytes are counted in M24; the run fails CONSOLE_NOISE and the record is still written.
    @Test func measure_boot_counts_stray_console_bytes_in_m24() throws {
        let world = try nativeCLIWorld { guest,_ in
            guest.onInit = { [unowned guest] in guest.sendRaw(Array(repeating:0x58,count:12)) }
        }
        let result = world.cli("measure-boot")
        #expect(result.status == 78 && result.stderr.hasPrefix("CONSOLE_NOISE\n"))
        let items = try #require(world.written(world.measurementURL)?["items"] as? [[String:Any]])
        #expect(items[23]["status"] as? String == "OBSERVED" && items[23]["value"] as? [String:Int] == ["strayBytes":9])
    }

    // S2-R63 m1: the host log is written before the record, so a log that cannot be written leaves no record behind (the
    // release directory stays reusable once the obstacle is gone).
    @Test func measure_boot_writes_no_record_when_its_log_cannot_be_written() throws {
        let world = try nativeCLIWorld { guest,world in
            let log = world.directory.appendingPathComponent("measurement-host-log.json")
            guest.onInit = { FileManager.default.createFile(atPath:log.path,contents:Data("taken".utf8)) }
        }
        let result = world.cli("measure-boot")
        #expect(result.status == 78 && result.stdout.isEmpty && result.stderr.hasPrefix("RECEIPT_WRITE_DENIED\n"))
        #expect(!FileManager.default.fileExists(atPath:world.measurementURL.path))
    }

    // S2-R63 m1, the other order: a record that cannot be written takes its log with it, so no log names a record that
    // was never written; the obstacle in the record's place is left as it was.
    @Test func measure_boot_removes_its_log_when_the_record_cannot_be_written() throws {
        let world = try nativeCLIWorld { guest,world in
            let record = world.measurementURL
            guest.onInit = { FileManager.default.createFile(atPath:record.path,contents:Data("taken".utf8)) }
        }
        let result = world.cli("measure-boot")
        #expect(result.status == 78 && result.stdout.isEmpty && result.stderr.hasPrefix("RECEIPT_WRITE_DENIED\n"))
        #expect(!FileManager.default.fileExists(atPath:world.directory.appendingPathComponent("measurement-host-log.json").path))
        #expect((try? Data(contentsOf:world.measurementURL)) == Data("taken".utf8))
    }

    // MARK: Task 16a fix round 2 (ruling S2-R64): the stop path never waits for the recheck sequence

    // The log's gaps and their points, as written.
    fileprivate func measurementLogGaps(_ world:NativeCLIWorld) -> [[String:Any]] {
        (world.written(world.directory.appendingPathComponent("measurement-host-log.json"))?["gaps"] as? [[String:Any]]) ?? []
    }

    // N1: once the phase ends, the post-TERMINAL guest wait starts at once. The first point is held (real time, at most
    // 5 s) until that wait has begun; it begins while the point is still held, and the run completes.
    @Test func measure_boot_post_terminal_guest_wait_is_not_delayed_by_a_slow_recheck() throws {
        let held = NativeCallCount(), waitBegan = NativeCallCount()
        let world = try nativeCLIWorld { _,world in
            let vm = world.vm
            world.hashStep = { name in
                guard name == "INIT_TO_INITIAL_CHALLENGE/ADMISSION_ENTRY" else { return }
                held.add()
                if heldUntil({ !vm.guestWaits.isEmpty }) { waitBegan.add() }
            }
        }
        let result = world.cli("measure-boot")
        #expect(held.value == 1)
        #expect(waitBegan.value == 1)   // the bounded guest wait began while the first point was running
        #expect(result.status == 0 && world.vm.guestWaits == [PostTerminalStop.boundMs])
    }

    // N1: a signal during a slow point reaches the host stop at once. The reader is held at its first read after INIT until
    // the signal has come, so the phase cannot end first. The point fires SIGTERM, releases the reader, then is held (real
    // time, at most 5 s) until the VM is host-stopped; that happens while it is held, and the guest is never waited for.
    // Task 16b-1 (N6): the join no longer waits for the held point after a signal, so the test waits (at most 5 s) for the
    // point to end before it reads what the point saw.
    @Test func measure_boot_cancellation_stop_is_not_delayed_by_a_slow_recheck() throws {
        let stoppedWhileHeld = NativeCallCount(), stepEnded = NativeCallCount()
        let world = try nativeCLIWorld { guest,world in
            let vm = world.vm, signals = world.signals
            let entered = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0)
            guest.onInit = { [unowned guest] in guest.gateNextRead(entered:entered,release:release) }
            world.hashStep = { name in
                guard name == "INIT_TO_INITIAL_CHALLENGE/ADMISSION_ENTRY" else { return }
                signals.fire(SIGTERM); release.signal()
                if heldUntil({ vm.hostStops > 0 }) { stoppedWhileHeld.add() }
                stepEnded.add()
            }
        }
        let result = world.cli("measure-boot")
        #expect(heldUntil { stepEnded.value == 1 })
        #expect(stoppedWhileHeld.value == 1)
        #expect(world.vm.hostStops == 1 && world.vm.guestWaits.isEmpty)
        #expect(result.status == 78 && result.stderr.hasPrefix("CANCELLED\n"))
    }

    // N4: a cancelled run starts no further point. The signal comes during the first point (the reader held until then, as
    // above): that point is logged, no other point starts, and its gap, now partial, has no total. Task 16b-1 (N6): the
    // join no longer waits after a signal, so the host stop is held (real time, at most 1 s) until a second point starts;
    // none does, and the first point has ended long before the join.
    @Test func measure_boot_cancelled_run_starts_no_further_recheck() throws {
        let names = NativeStepNames()
        let world = try nativeCLIWorld { guest,world in
            let signals = world.signals
            let entered = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0)
            guest.onInit = { [unowned guest] in guest.gateNextRead(entered:entered,release:release) }
            world.hashStep = { name in
                names.add(name)
                if name == "INIT_TO_INITIAL_CHALLENGE/ADMISSION_ENTRY" { signals.fire(SIGTERM); release.signal() }
            }
            world.vm.onHostStop = {
                let deadline = Date().addingTimeInterval(1)
                while Date() < deadline, names.value.count < 3 { Thread.sleep(forTimeInterval:0.001) }
            }
        }
        let result = world.cli("measure-boot")
        #expect(names.value == ["COMPOSE","INIT_TO_INITIAL_CHALLENGE/ADMISSION_ENTRY"])
        let gaps = measurementLogGaps(world)
        #expect(gaps.map { $0["gap"] as? String } == ["INIT_TO_INITIAL_CHALLENGE"])
        #expect(gaps.first?["totalMs"] is NSNull)
        let points = gaps.flatMap { ($0["points"] as? [[String:Any]]) ?? [] }
        #expect(points.map { $0["point"] as? String } == ["ADMISSION_ENTRY"] && points.first?["ms"] as? Int == 25)
        #expect(result.status == 78 && result.stderr.contains("measurement host: rechecks failed 0 of 1, stop HOST_STOPPED"))
    }

    // Task 16b-1 (S2-R65 N6): after a signal the join closes at once instead of waiting out the 60000 ms budget. The
    // signal comes during the first point, which is then held (real time, at most 5 s) until the CLI has returned: the
    // CLI returns while it is held, the point is logged FAILED RECHECK_UNFINISHED with no time, and its gap has no total.
    @Test func measure_boot_cancellation_closes_the_recheck_join_at_once() throws {
        let release = NativeCallCount(), stepEnded = NativeCallCount()
        let world = try nativeCLIWorld { guest,world in
            let signals = world.signals
            let entered = DispatchSemaphore(value:0), reader = DispatchSemaphore(value:0)
            guest.onInit = { [unowned guest] in guest.gateNextRead(entered:entered,release:reader) }
            world.hashStep = { name in
                guard name == "INIT_TO_INITIAL_CHALLENGE/ADMISSION_ENTRY" else { return }
                signals.fire(SIGTERM); reader.signal()
                let deadline = Date().addingTimeInterval(5)
                while Date() < deadline, release.value == 0 { Thread.sleep(forTimeInterval:0.001) }
                stepEnded.add()
            }
        }
        let result = world.cli("measure-boot")
        let heldAtReturn = stepEnded.value == 0
        release.add()
        #expect(heldAtReturn)
        #expect(result.status == 78 && result.stderr.hasPrefix("CANCELLED\n"))
        #expect(result.stderr.contains("measurement host: rechecks failed 1 of 1, stop HOST_STOPPED"))
        let gaps = measurementLogGaps(world)
        #expect(gaps.map { $0["gap"] as? String } == ["INIT_TO_INITIAL_CHALLENGE"] && gaps.first?["totalMs"] is NSNull)
        let points = gaps.flatMap { ($0["points"] as? [[String:Any]]) ?? [] }
        #expect(points.map { "\($0["point"] ?? "")/\($0["status"] ?? "")/\(($0["failureKind"] as? String) ?? "-")" }
                == ["ADMISSION_ENTRY/FAILED/RECHECK_UNFINISHED"])
        #expect(points.first?["ms"] is NSNull)
        // Task 17 checkpoint review F3 (ruling S2-R74): the join comes after the stop path, so the unfinished point is logged
        // with the VM already host-stopped. A join before the stop (recipe r02) logs it with vmRunning true.
        #expect(points.first?["vmRunning"] as? Bool == false)
    }

    // Task 16b-1 fix round 1 (review m3, S2-R69): the phase ends normally (28 records and a MEASURED TERMINAL) while the
    // first point is held (real time, at most 5 s); a signal fired 250 ms after the post-TERMINAL guest wait, which comes
    // just before the join, arrives while the join waits. The join closes at once: the CLI returns while the point is
    // still held, and the point is logged FAILED RECHECK_UNFINISHED with no time.
    @Test func measure_boot_signal_during_the_join_closes_it_at_once() throws {
        let release = NativeCallCount(), stepEnded = NativeCallCount()
        let world = try nativeCLIWorld { _,world in
            let signals = world.signals
            world.hashStep = { name in
                guard name == "INIT_TO_INITIAL_CHALLENGE/ADMISSION_ENTRY" else { return }
                let deadline = Date().addingTimeInterval(5)
                while Date() < deadline, release.value == 0 { Thread.sleep(forTimeInterval:0.001) }
                stepEnded.add()
            }
            world.vm.onGuestWait = {
                DispatchQueue.global().asyncAfter(deadline:.now() + .milliseconds(250)) { signals.fire(SIGTERM) }
            }
        }
        let result = world.cli("measure-boot")
        let heldAtReturn = stepEnded.value == 0
        release.add()
        #expect(heldAtReturn)
        let items = try #require(world.written(world.measurementURL)?["items"] as? [[String:Any]])
        #expect(items.count == 28)
        #expect(result.stderr.contains("measurement host: rechecks failed 1 of 1"))
        let points = measurementLogGaps(world).flatMap { ($0["points"] as? [[String:Any]]) ?? [] }
        #expect(points.map { "\($0["point"] ?? "")/\($0["status"] ?? "")/\(($0["failureKind"] as? String) ?? "-")" }
                == ["ADMISSION_ENTRY/FAILED/RECHECK_UNFINISHED"])
        #expect(points.first?["ms"] is NSNull)
    }

    // Task 16b-1 (M27; S2-D9): measure-boot's M27 is the run's own receiver: each window the guest's probe epoch opened (one
    // per VSOCK row, in order) with its accepts and deliveries, and the receiver's totals and health. Here the positive
    // window took its one delivery and no other window saw an accept.
    @Test func measure_boot_m27_counts_port_4050_accepts_per_window() throws {
        let world = try nativeCLIWorld { guest,_ in guest.measureEpoch = 188 }
        let result = world.cli("measure-boot")
        #expect(result.status == 0)
        let items = try #require(world.written(world.measurementURL)?["items"] as? [[String:Any]])
        try #require(items.count == 28)
        #expect(items[26]["id"] as? String == "M27" && items[26]["status"] as? String == "OBSERVED")
        let value = try #require(items[26]["value"] as? [String:Any])
        #expect(Set(value.keys) == ["windows","acceptsTotal","acceptsOutsideWindows","positiveAccepts","healthy"])
        let windows = try #require(value["windows"] as? [[String:Any]])
        #expect(windows.count > 1 && windows.allSatisfy { Set($0.keys) == ["positive","accepts","deliveries"] })
        #expect(windows.filter { $0["positive"] as? Bool == true }.map { [$0["accepts"] as? Int,$0["deliveries"] as? Int] } == [[1,1]])
        #expect(windows.filter { $0["positive"] as? Bool == false }.allSatisfy { $0["accepts"] as? Int == 0 })
        #expect(value["acceptsTotal"] as? Int == 1 && value["positiveAccepts"] as? Int == 1)
        #expect(value["acceptsOutsideWindows"] as? Int == 0 && value["healthy"] as? Bool == true)
    }

    // N1: the log waits for the sequence only until its budget (300 ms here). A point still running then is logged FAILED
    // RECHECK_UNFINISHED with no time, no later point is kept, its gap has no total, and the run returns while the point
    // is still held (real time, at most 5 s).
    @Test func measure_boot_logs_a_point_still_running_at_the_budget_as_unfinished() throws {
        let release = NativeCallCount(), stepEnded = NativeCallCount()
        let world = try nativeCLIWorld { _,world in
            world.effects.measurementRecheckBudgetMs = 300
            world.hashStep = { name in
                guard name == "INITIAL_HANDOFF_TO_FIRST_CURRENT_CHALLENGE/FINAL" else { return }
                let deadline = Date().addingTimeInterval(5)
                while Date() < deadline, release.value == 0 { Thread.sleep(forTimeInterval:0.001) }
                stepEnded.add()
            }
        }
        let result = world.cli("measure-boot")
        let heldAtReturn = stepEnded.value == 0
        release.add()
        #expect(heldAtReturn)
        #expect(result.status == 0 && result.stderr.contains("measurement host: rechecks failed 1 of 5, stop POWERED_OFF"))
        let gaps = measurementLogGaps(world)
        #expect(gaps.map { $0["gap"] as? String } == ["INIT_TO_INITIAL_CHALLENGE","INITIAL_HANDOFF_TO_FIRST_CURRENT_CHALLENGE"])
        #expect(gaps.first?["totalMs"] as? Int == 75 && gaps.last?["totalMs"] is NSNull)
        let points = gaps.flatMap { ($0["points"] as? [[String:Any]]) ?? [] }
        #expect(points.map { "\($0["point"] ?? "")/\($0["status"] ?? "")/\(($0["failureKind"] as? String) ?? "-")" }
                == ["ADMISSION_ENTRY/OBSERVED/-","RUN_AUTHORITY/OBSERVED/-","PRE_CHALLENGE/OBSERVED/-","AFTER_ARRIVAL/OBSERVED/-",
                    "FINAL/FAILED/RECHECK_UNFINISHED"])
        #expect(points.last?["ms"] is NSNull)
    }
}

// Polls CONDITION (real time, every 1 ms) for at most 5 s; true once it holds (Task 16a fix round 2: holding a hash step
// or the guest wait until the other side has reached a named place).
func heldUntil(_ condition:() -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(5)
    while Date() < deadline {
        if condition() { return true }
        Thread.sleep(forTimeInterval:0.001)
    }
    return condition()
}

// The names a measure-boot run's hash steps ran under, in order (Task 16a fix round 2).
final class NativeStepNames: @unchecked Sendable {
    private let lock = NSLock(); private var names:[String] = []
    func add(_ name:String) { lock.withLock { names.append(name) } }
    var value:[String] { lock.withLock { names } }
}
