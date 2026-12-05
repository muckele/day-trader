import Foundation
import Testing
@testable import AcceptanceCore

// Stage 2 Task 15 (contract S12, S11; scan X15, X33; S2-R42): the gate receipt v1 writer, the measurement record v1,
// the build.json reader and the receipt's durable write. Every receipt here is offline evidence over vectors, a
// scripted guest or test values, never gate evidence.

// MARK: - The Python vectors (GATE_RECEIPT_INPUT, written by tests/unit/gate_receipt_test.py)

private func gateReceiptVector() throws -> [String:Any] {
    let path = try #require(ProcessInfo.processInfo.environment["GATE_RECEIPT_INPUT"])
    return try #require(try JSONSerialization.jsonObject(with:Data(contentsOf:URL(fileURLWithPath:path))) as? [String:Any])
}
private struct VectorShape: Error { let field:String }
private func integer(_ value:Any?, _ field:String) throws -> Int {
    guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { throw VectorShape(field:field) }
    return number.intValue
}
private func optionalInteger(_ value:Any?, _ field:String) throws -> Int? { try value is NSNull ? nil : integer(value,field) }
private func boolean(_ value:Any?, _ field:String) throws -> Bool {
    guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { throw VectorShape(field:field) }
    return number.boolValue
}
private func text(_ value:Any?, _ field:String) throws -> String {
    guard let value = value as? String else { throw VectorShape(field:field) }
    return value
}
private func object(_ value:Any?, _ field:String) throws -> [String:Any] {
    guard let value = value as? [String:Any] else { throw VectorShape(field:field) }
    return value
}
private func objects(_ value:Any?, _ field:String) throws -> [[String:Any]] {
    guard let value = value as? [[String:Any]] else { throw VectorShape(field:field) }
    return value
}

// The writer's identity from a vector's identity object; throws as the writer's own validation does.
private func vectorIdentity(_ value:[String:Any]) throws -> GateReceiptIdentity {
    let build = try object(value["build"],"build"), host = try object(value["host"],"host")
    let appliance = try object(value["appliance"],"appliance")
    return try GateReceiptIdentity(
        build:try GateBuildRecord(commit:try text(build["commit"],"commit"),
                                  buildRecordSHA256s:try #require(build["buildRecordSHA256s"] as? [String])),
        host:GateReceiptHost(osBuild:try text(host["osBuild"],"osBuild"),
                             launcherSHA256:try text(host["launcherSHA256"],"launcherSHA256"),
                             launcherCDHash:try text(host["launcherCDHash"],"launcherCDHash"),
                             entitlements:try #require(host["entitlements"] as? [String])),
        appliance:try vectorAppliance(appliance),
        runId:try text(value["runId"],"runId"),hostStartedAtMs:try integer(value["hostStartedAtMs"],"hostStartedAtMs"))
}
private func vectorAppliance(_ value:[String:Any]) throws -> GateReceiptAppliance {
    GateReceiptAppliance(manifestDigest:try text(value["manifestDigest"],"manifestDigest"),
                         kernelSHA256:try text(value["kernelSHA256"],"kernelSHA256"),
                         initramfsSHA256:try text(value["initramfsSHA256"],"initramfsSHA256"),
                         baseSHA256:try text(value["baseSHA256"],"baseSHA256"),
                         eventReferenceDigest:try text(value["eventReferenceDigest"],"eventReferenceDigest"),
                         coverageDigest:try text(value["coverageDigest"],"coverageDigest"))
}
private func vectorOutcome(_ value:[String:Any]) throws -> GateReceiptOutcome {
    let admission:GateReceiptAdmission? = try value["admission"] is NSNull ? nil : {
        let a = try object(value["admission"],"admission")
        return GateReceiptAdmission(runId:try text(a["runId"],"runId"),manifestIdentity:try text(a["manifestIdentity"],"manifestIdentity"),
            roleDigest:try text(a["roleDigest"],"roleDigest"),deviceDigest:try text(a["deviceDigest"],"deviceDigest"),
            topologyDigest:try text(a["topologyDigest"],"topologyDigest"),
            eventCheckpointSequence:try integer(a["eventCheckpointSequence"],"eventCheckpointSequence"),
            lostCount:try integer(a["lostCount"],"lostCount"),probeEpochDigest:try text(a["probeEpochDigest"],"probeEpochDigest"),
            fixtureInventoryDigest:try text(a["fixtureInventoryDigest"],"fixtureInventoryDigest"))
    }()
    let projection:[GateProjectionRow]? = try value["projection"] is NSNull ? nil : objects(value["projection"],"projection").map {
        GateProjectionRow(identifier:try text($0["identifier"],"identifier"),attempted:try boolean($0["attempted"],"attempted"),
                          outcome:try text($0["outcome"],"outcome"),
                          ownedReceiverCount:try optionalInteger($0["ownedReceiverCount"],"ownedReceiverCount"),
                          receiverBasis:try text($0["receiverBasis"],"receiverBasis"))
    }
    let results:[ProbeResultRow]? = try value["probeResults"] is NSNull ? nil : objects(value["probeResults"],"probeResults").map {
        ProbeResultRow(operation:try text($0["operation"],"operation"),basis:try text($0["basis"],"basis"),
                       denied:try boolean($0["denied"],"denied"))
    }
    let log = try objects(value["receiverLog"],"receiverLog").map {
        ReceiverLogEntry(index:try integer($0["index"],"index"),operationId:try text($0["operationId"],"operationId"),
                         family:try text($0["family"],"family"),basis:try text($0["basis"],"basis"),
                         phase:try text($0["phase"],"phase"),sequence:try integer($0["sequence"],"sequence"),
                         count:try optionalInteger($0["count"],"count"))
    }
    let vsock = try object(value["vsock"],"vsock"), s = try object(value["supervision"],"supervision")
    let terminal:SerialTerminal? = try s["terminal"] is NSNull ? nil : {
        let t = try object(s["terminal"],"terminal")
        return SerialTerminal(code:try text(t["code"],"code"),generation:try optionalInteger(t["generation"],"generation"),
                              lostCount:try optionalInteger(t["lostCount"],"lostCount"),
                              cleanupStatus:try text(t["cleanupStatus"],"cleanupStatus"),
                              currentChecks:try integer(t["currentChecks"],"currentChecks"))
    }()
    let stops:[String:GuestStopOutcome] = ["POWERED_OFF":.poweredOff,"HOST_STOPPED":.hostStopped,"HOST_STOP_FAILED":.hostStopFailed]
    return GateReceiptOutcome(
        hostEndedAtMs:try optionalInteger(value["hostEndedAtMs"],"hostEndedAtMs"),
        challengeToHandoffMs:try optionalInteger(value["challengeToHandoffMs"],"challengeToHandoffMs"),
        admission:admission,projection:projection,probeResults:results,receiverLog:log,
        vsock:GateReceiptVsock(acceptsTotal:try integer(vsock["acceptsTotal"],"acceptsTotal"),
                               positiveAccepts:try integer(vsock["positiveAccepts"],"positiveAccepts"),
                               acceptsOutsideWindows:try integer(vsock["acceptsOutsideWindows"],"acceptsOutsideWindows")),
        supervision:SupervisionOutcome(currentChecks:try integer(s["currentChecks"],"currentChecks"),
                                       verified:try integer(s["verified"],"verified"),windowMs:try integer(s["windowMs"],"windowMs"),
                                       terminal:terminal,cleanupProven:try boolean(s["cleanupProven"],"cleanupProven"),
                                       guestStop:try #require(stops[try text(s["guestStop"],"guestStop")])),
        runFailure:try value["runFailure"] is NSNull ? nil : text(value["runFailure"],"runFailure"))
}
private func vectorItem(_ value:[String:Any]) throws -> MeasurementItem {
    try MeasurementItem(id:try text(value["id"],"id"),c10:try #require(value["c10"] as? [String]),
                        status:try text(value["status"],"status"),value:try SerialJSON.from(foundation:try #require(value["value"])))
}

// MARK: - Terminal paths over the real serial port (contract S7, S13)

// The test run's identity (test values only).
private func testHex(_ seed:String, _ count:Int) -> String { String(applianceHash(Data(seed.utf8)).prefix(count)) }
private func testIdentity() throws -> GateReceiptIdentity {
    let hex = testHex
    return try GateReceiptIdentity(
        build:try GateBuildRecord(commit:hex("commit",40),buildRecordSHA256s:[hex("record a",64),hex("record b",64)]),
        host:GateReceiptHost(osBuild:"26B131",launcherSHA256:hex("launcher",64),launcherCDHash:hex("cdhash",40),
                             entitlements:["com.apple.security.virtualization"]),
        appliance:GateReceiptAppliance(manifestDigest:hex("manifest",64),kernelSHA256:hex("kernel",64),
                                       initramfsSHA256:hex("initramfs",64),baseSHA256:hex("base",64),
                                       eventReferenceDigest:hex("reference",64),coverageDigest:hex("coverage",64)),
        runId:hex("run",32),hostStartedAtMs:1764086400000)
}
// The admission from an admission proof (test values), as Task 14 builds it. By default the proof is this run's (the
// identity's runId and manifest digest, S2-R47 M5); RUNID or MANIFEST make it another run's or another manifest's.
private func testAdmission(runId:String = testHex("run",32), manifest:String = testHex("manifest",64)) -> GateReceiptAdmission {
    GateReceiptAdmission(
        proof:AdmissionProof(runID:runId,manifestIdentity:manifest,
                             roleInventoryDigest:String(repeating:"1",count:64),deviceInventoryDigest:String(repeating:"2",count:64),
                             topologyDigest:String(repeating:"3",count:64),expiresAt:1,sequence:1,eventCheckpointSequence:3,
                             observedWall:0,observedMonotonic:0),
        lostCount:0,probeEpochDigest:String(repeating:"e",count:64),fixtureInventoryDigest:String(repeating:"f",count:64))
}
// The admitted HANDOFF's 12 projection rows under NETWORKLESS_V1 (contract S1; VMHost validateProbes).
private func admittedProjection() -> [GateProjectionRow] {
    BootstrapProbeID.allCases.map { id in
        let attested = BootstrapGateProfile.networklessV1.attestedProbeIDs.contains(id), positive = id == .proxyVsockControl
        return GateProjectionRow(identifier:id.rawValue,attempted:true,outcome:positive ? "ALLOWED":"DENIED",
                                 ownedReceiverCount:attested ? nil:(positive ? 1:0),
                                 receiverBasis:attested ? "NO_NETWORK_DEVICE":"COUNTED")
    }
}

// The pipe's own faults under the scripted guest (review I2). Once set, reads end (EOF) or fail, or a write never
// becomes ready (the clock advances by each wait, so the port's 2000 ms write bound runs out). Otherwise it passes
// everything to the guest.
private final class FaultySerialIO: SerialIO, @unchecked Sendable {
    enum Fault { case none, endOfFile, readFails, writeStalls }
    let guest:ScriptedSerialGuest
    var fault = Fault.none
    init(_ guest:ScriptedSerialGuest) { self.guest = guest }
    func wait(writable:Bool, timeoutMs:Int) throws -> Bool {
        switch fault {
        case .writeStalls where writable: guest.clock.advance(by:timeoutMs); return false
        case .endOfFile where !writable, .readFails where !writable: return true
        default: return try guest.wait(writable:writable,timeoutMs:timeoutMs)
        }
    }
    func read(max:Int) throws -> Data {
        switch fault {
        case .endOfFile: return Data()
        case .readFails: throw SerialPipeBroken()
        default: return try guest.read(max:max)
        }
    }
    func write(_ data:Data) throws -> Int { try guest.write(data) }
}
// The port's clock: the test clock, until FAILS is set.
private final class FaultyClock: BrokerClock, @unchecked Sendable {
    let base:SerialTestClock
    var fails = false
    init(_ base:SerialTestClock) { self.base = base }
    func sample() throws -> ClockSample { if fails { throw VMFailure.clock }; return try base.sample() }
    func wait(milliseconds:Int) async throws { try await base.wait(milliseconds:milliseconds) }
}
// An owned cleanup that stays uncertain, for a supervision ending in BootstrapCleanupFailure.
private final class UncertainCleanup: BootstrapCleanupOwner { let cleanupUncertain = true }
// An error the run's code does not know.
private struct ForeignRunError: Error {}

private final class PathRun {
    let clock = SerialTestClock(monotonic:10,wall:100)
    let guest:ScriptedSerialGuest, receiver = Port4050Receiver(), port:SerialBootstrapPort
    let io:FaultySerialIO, portClock:FaultyClock
    let issuer = BootstrapChallengeIssuer(nonces:SerialCountingNonces())
    var error:(any Error)?
    // READY, INIT and the initial check over a real SerialBootstrapPort: BEFORE configures the guest, AFTEROPEN runs
    // once INIT is sent, then FAULT and CLOCKFAILS take effect. A successful initial check consumes its challenge, so a
    // current one can follow.
    init(devices:BootstrapDeviceAttestation = noNetworkDevices(), before:(ScriptedSerialGuest) -> Void = { _ in },
         afterOpen:(ScriptedSerialGuest,Port4050Receiver) -> Void = { _,_ in },
         fault:FaultySerialIO.Fault = .none, clockFails:Bool = false) {
        guest = ScriptedSerialGuest(clock:clock)
        guest.receiver = receiver
        before(guest)
        guest.start()
        io = FaultySerialIO(guest); portClock = FaultyClock(clock)
        port = SerialBootstrapPort(io:io,clock:portClock,receiver:receiver,devices:devices)
        do {
            try port.open(initial:try serialVectorInit())
            afterOpen(guest,receiver)
            io.fault = fault; portClock.fails = clockFails
            let initial = try issuedChallenge(issuer,at:clock)
            _ = try port.capture(ids:BootstrapProbeID.allCases,challenge:initial)
            try issuer.consume(initial,handoffChallenge:initial.value,at:try clock.sample())
        } catch { self.error = error }
    }
    // One current check on the admitted port (its HANDOFF late or replaced by the guest's own record).
    func currentCheck() {
        do { _ = try port.capture(ids:BootstrapProbeID.allCases,challenge:try issuedChallenge(issuer,kind:.current,at:clock)) }
        catch { self.error = error }
    }
    // The receipt input Task 14 passes once the run ends: the port's own stop (STOP, then TERMINAL), then the bounded
    // guest stop, as BootstrapSupervisor.supervise assembles its outcome. CHECKS are the supervision counts, (0, 0)
    // where supervise never ran; ADMITTED adds the admission and its projection; ERROR is the run's own error.
    func outcome(checks:(Int,Int) = (0,0), admitted:Bool = false, admission:GateReceiptAdmission = testAdmission(),
                 guestStop:GuestStopFake = GuestStopFake(),
                 error override:(any Error)? = nil, ownedCleanupProven:Bool = true) throws -> GateReceiptOutcome {
        let stopped = try port.stopOwned(deadline:SerialBootstrapPort.guestStopCleanupMs)
        return GateReceiptOutcome(hostEndedAtMs:1764086495000,challengeToHandoffMs:GateReceipt.challengeToHandoffMs(events:port.events),
            admission:admitted ? admission:nil,projection:admitted ? admittedProjection():nil,
            probeResults:port.probeResults,receiverLog:port.receiverLog,vsock:GateReceiptVsock(receiver:receiver),
            supervision:SupervisionOutcome(currentChecks:checks.0,verified:checks.1,windowMs:SupervisionSchedule.standard.windowMs,
                terminal:port.terminal,cleanupProven:stopped == .stopped && ownedCleanupProven,
                guestStop:PostTerminalStop.finish(guestStop)),
            runFailure:GateReceipt.runFailureCode(port:port.failure,error:override ?? error))
    }
}
private func terminalBody(code:String, generation:Int? = 1, cleanup:String = "PROVEN", checks:Int = 0) -> SerialJSON {
    .record(["cleanupStatus":.string(cleanup),"code":.string(code),"currentChecks":.integer(checks),
             "generation":generation.map { .integer($0) } ?? .null,"lostCount":.integer(0),"version":.integer(1)])
}

// The terminal paths of Task 13's port and supervision, each with the code its FAILED receipt carries (review I2).
// - Scripted over a real SerialBootstrapPort and the scripted guest, one path per SerialPortFailure the port reaches:
//   READY_TIMEOUT, CHALLENGE_EXPIRED (initial deadline, missing PROBE_RESULTS, current deadline), CONSOLE_NOISE,
//   RECEIVER_FORBIDDEN (in the epoch, after it), POSITIVE_DELIVERY_MISSING, NETWORK_DEVICE_PRESENT, GUEST_TERMINAL (in
//   the epoch, in supervision), RECORD_DENIED (an unknown record kind), PROTOCOL_DENIED (a request out of sequence),
//   TERMINAL_TIMEOUT, and, through FaultySerialIO or FaultyClock under the real port, TRANSPORT_EOF, TRANSPORT_FAILED,
//   WRITE_TIMEOUT and CLOCK_DENIED. All 14 codes are reached by a port run.
// - The run's error where the port has none: a refused admission or check, the supervisor refusing the port
//   (ADMISSION_UNAVAILABLE), a clock failure (CLOCK), a BootstrapCleanupFailure (CLEANUP_UNCERTAIN), a foreign error
//   (RUN_FAILED).
// - The supervision's own end: a failed final fence (STOPPED, generation 2), an UNCERTAIN TERMINAL, an owned cleanup
//   left uncertain, and the post-TERMINAL stop bound (a host stop, or a failed one).
// The supervision counts are set per path, following BootstrapGateTests' supervision tests (whose harness is private
// to that suite); every TERMINAL, stop and guest-stop value comes from the real port and PostTerminalStop.finish.
// every_port_failure_code_writes_a_failed_receipt is the direct test of all 14 codes through runFailureCode and make.
enum GateTerminalPath: String, CaseIterable, Sendable, CustomTestStringConvertible {
    case readyTimeout, missedInitialDeadline, consoleNoise, receiverAcceptOutsideWindow, missingProbeResults,
         positiveDeliveryMissing, networkDevicePresent, autonomousTerminalInEpoch, recordDenied, protocolDenied,
         transportEOF, transportFailed, writeTimeout, clockDenied, admissionRefused,
         missedCurrentDeadline, failedCurrentCheck, autonomousTerminalInSupervision, driftAfterEpoch,
         supervisionClockFailure, supervisorRefusedPort, cleanupFailure, foreignError,
         finalFenceGenerationTwo, terminalCleanupUncertain,
         terminalMissing, ownedCleanupUncertain, postTerminalStopBound, hostStopFailed
    var testDescription:String { rawValue }
    var code:String {
        switch self {
        case .readyTimeout: "READY_TIMEOUT"
        case .missedInitialDeadline, .missingProbeResults, .missedCurrentDeadline: "CHALLENGE_EXPIRED"
        case .consoleNoise: "CONSOLE_NOISE"
        case .receiverAcceptOutsideWindow, .driftAfterEpoch: "RECEIVER_FORBIDDEN"
        case .positiveDeliveryMissing: "POSITIVE_DELIVERY_MISSING"
        case .networkDevicePresent: "NETWORK_DEVICE_PRESENT"
        case .autonomousTerminalInEpoch, .autonomousTerminalInSupervision: "GUEST_TERMINAL"
        case .recordDenied: "RECORD_DENIED"
        case .protocolDenied: "PROTOCOL_DENIED"
        case .transportEOF: "TRANSPORT_EOF"
        case .transportFailed: "TRANSPORT_FAILED"
        case .writeTimeout: "WRITE_TIMEOUT"
        case .clockDenied: "CLOCK_DENIED"
        case .admissionRefused, .failedCurrentCheck, .supervisorRefusedPort: "ADMISSION_UNAVAILABLE"
        case .supervisionClockFailure: "CLOCK"
        case .cleanupFailure, .terminalCleanupUncertain, .ownedCleanupUncertain: "CLEANUP_UNCERTAIN"
        case .foreignError: "RUN_FAILED"
        case .finalFenceGenerationTwo: "SUPERVISION_GENERATION"
        case .terminalMissing: "TERMINAL_TIMEOUT"
        case .postTerminalStopBound: "GUEST_STOP_TIMEOUT"
        case .hostStopFailed: "HOST_STOP_FAILED"
        }
    }
    // The TERMINAL code the receipt records: the guest's own code when a TERMINAL was read, even after a missed
    // deadline (Task 12 m3, diagnostics only); none when the port never read one (no READY, a latched read failure,
    // no write, no clock, or no answer to STOP).
    var terminalCode:String? {
        switch self {
        case .readyTimeout, .consoleNoise, .terminalMissing, .recordDenied, .transportEOF, .transportFailed,
             .writeTimeout, .clockDenied: nil
        case .autonomousTerminalInEpoch, .autonomousTerminalInSupervision: "EVENT_DRIFT"
        default: "STOPPED"
        }
    }
    // The receipt input of this path, from a real port run. Counts follow BootstrapGateTests' supervision tests.
    func outcome() throws -> GateReceiptOutcome {
        switch self {
        case .readyTimeout: return try PathRun(before:{ $0.readyAfterMs = nil }).outcome()
        case .missedInitialDeadline: return try PathRun(before:{ $0.requestDelays[21] = 130000 }).outcome()
        case .consoleNoise: return try PathRun(afterOpen:{ guest,_ in guest.sendRaw(Array("noise\n".utf8)) }).outcome()
        case .receiverAcceptOutsideWindow:
            return try PathRun(afterOpen:{ _,receiver in receiver.handle(stream:PayloadStream(Data())) }).outcome()
        case .missingProbeResults: return try PathRun(before:{ $0.withholdProbeResults = true }).outcome()
        case .positiveDeliveryMissing: return try PathRun(before:{ $0.positivePayloads = { _ in [] } }).outcome()
        case .networkDevicePresent: return try PathRun(devices:oneNetworkDevice()).outcome()
        case .autonomousTerminalInEpoch:
            return try PathRun(before:{ $0.handoffOverride = { _ in (.terminal,try terminalBody(code:"EVENT_DRIFT").canonical()) } }).outcome()
        case .recordDenied:   // a record of an unknown kind (0x86) where a RECEIVER_REQUEST belongs
            return try PathRun(afterOpen:{ guest,_ in guest.sendRaw(Array(SerialRecordCodec.magic) + [0x86, 0, 0, 0, 13]
                                                                   + Array(#"{"version":1}"#.utf8)) }).outcome()
        case .protocolDenied:   // the first request out of sequence
            return try PathRun(before:{ $0.mutateRequest = { number,request in
                guard number == 1, case .object(var members) = request else { return request }
                members[SerialText("sequence")] = .integer(99)
                return .object(members) } }).outcome()
        case .transportEOF: return try PathRun(fault:.endOfFile).outcome()
        case .transportFailed: return try PathRun(fault:.readFails).outcome()
        case .writeTimeout: return try PathRun(fault:.writeStalls).outcome()
        case .clockDenied: return try PathRun(clockFails:true).outcome()
        case .admissionRefused: return try PathRun().outcome(error:VMFailure.admissionUnavailable)
        case .missedCurrentDeadline:
            let run = PathRun(before:{ $0.handoffDelays[2] = 5000 }); run.currentCheck()
            return try run.outcome(checks:(1,0),admitted:true)
        case .failedCurrentCheck: return try PathRun().outcome(checks:(7,6),admitted:true,error:VMFailure.admissionUnavailable)
        case .autonomousTerminalInSupervision:
            // A fabricated initial HANDOFF (a zero MAC and a one-field payload: the bare port forwards a HANDOFF and never
            // verifies it); the current check is then answered by the guest's own TERMINAL.
            let run = PathRun(before:{ guest in guest.handoffOverride = { sequence in
                if sequence == 1 {
                    return (.handoff,try SerialJSON.record(["mac":.string(String(repeating:"0",count:64)),
                        "payload":.record(["sequence":.integer(1)]),"version":.integer(2)]).canonical())
                }
                return (.terminal,try terminalBody(code:"EVENT_DRIFT",checks:1).canonical()) } })
            run.currentCheck()
            return try run.outcome(checks:(1,0),admitted:true)
        case .driftAfterEpoch:
            let run = PathRun(); run.receiver.handle(stream:PayloadStream(Data()))
            return try run.outcome(checks:(5,5),admitted:true)
        case .supervisionClockFailure: return try PathRun().outcome(checks:(15,15),admitted:true,error:VMFailure.clock)
        case .supervisorRefusedPort: return try PathRun().outcome(admitted:true,error:VMFailure.admissionUnavailable)
        case .cleanupFailure:   // supervise rethrows a BootstrapCleanupFailure (BootstrapSupervisor.supervise)
            return try PathRun().outcome(checks:(15,15),admitted:true,error:BootstrapCleanupFailure(cleanup:UncertainCleanup()))
        case .foreignError: return try PathRun().outcome(checks:(15,15),admitted:true,error:ForeignRunError())
        case .finalFenceGenerationTwo:
            return try PathRun(before:{ $0.terminal = { _ in terminalBody(code:"STOPPED",generation:2) } }).outcome(checks:(15,15),admitted:true)
        case .terminalCleanupUncertain:
            return try PathRun(before:{ $0.terminal = { _ in terminalBody(code:"STOPPED",cleanup:"UNCERTAIN") } }).outcome(checks:(15,15),admitted:true)
        case .terminalMissing: return try PathRun(before:{ $0.answerStop = false }).outcome(checks:(15,15),admitted:true)
        case .ownedCleanupUncertain: return try PathRun().outcome(checks:(15,15),admitted:true,ownedCleanupProven:false)
        case .postTerminalStopBound:
            return try PathRun().outcome(checks:(15,15),admitted:true,guestStop:GuestStopFake(guestStops:false))
        case .hostStopFailed:
            return try PathRun().outcome(checks:(15,15),admitted:true,guestStop:GuestStopFake(guestStops:false,hostStopWorks:false))
        }
    }
}

private func freshDirectory() throws -> URL {
    let base = URL(fileURLWithPath:try #require(ProcessInfo.processInfo.environment["TMPDIR"]),isDirectory:true)
    let directory = base.appendingPathComponent("gate-receipt-\(UUID().uuidString)",isDirectory:true)
    try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false)
    return directory
}

@Suite(.serialized) struct GateReceiptTests {
    @Test func receipt_writer_matches_python_vectors() throws {
        let vector = try gateReceiptVector()
        #expect(GateReceipt.residuals == (vector["residuals"] as? [String]))
        let receipts = try objects(vector["receipts"],"receipts")
        // Exactly these vectors, in order (review M7): a vector dropped from the export fails here.
        #expect(receipts.compactMap { $0["name"] as? String } == ["qualified","positive_accepts_2","accept_outside_window",
            "accepts_total_2","admission_lost","verified_14","current_checks_14","terminal_event_drift","stopped_generation_2",
            "supervision_lost","terminal_cleanup_uncertain","owned_cleanup_uncertain","terminal_missing",
            "terminal_before_event_owner","host_stopped","host_stop_failed","run_failure_clock","run_failure_malformed",
            "supervision_invalid","vsock_invalid","missed_initial_deadline","admission_missing","admission_malformed",
            "admission_other_run","admission_other_manifest","projection_denied","probe_results_missing","operations_denied",
            "basis_outside_vocabulary","timing_unknown","catalogue_mismatch","no_route_measured","no_route_unmeasured"])
        for entry in receipts {
            let name = try text(entry["name"],"name"), input = try object(entry["input"],"input")
            let receipt = GateReceipt.make(identity:try vectorIdentity(try object(input["identity"],"identity")),
                                           outcome:try vectorOutcome(try object(input["outcome"],"outcome")))
            #expect(String(decoding:receipt.bytes,as:UTF8.self) == (entry["receipt"] as? String), "\(name)")
            #expect(receipt.sha256 == (entry["sha256"] as? String), "\(name)")   // the digest the CLI prints
            #expect(receipt.verdict.rawValue == (entry["verdict"] as? String), "\(name)")
            #expect(receipt.failureCode == (entry["failureCode"] as? String), "\(name)")
        }
        // The identities the verifier refuses never name a run.
        for entry in try objects(vector["invalidIdentities"],"invalidIdentities") {
            #expect(throws:GateReceiptFailure.self, "\(entry["name"] ?? "")") {
                _ = try vectorIdentity(try object(entry["identity"],"identity"))
            }
        }
        // The measurement record v1, byte for byte.
        let measurement = try object(vector["measurement"],"measurement"), input = try object(measurement["input"],"input")
        let identity = try vectorIdentity(["build":try object(input["build"],"build"),"host":try object(input["host"],"host"),
            "appliance":try object(input["appliance"],"appliance"),"runId":String(repeating:"0",count:32),"hostStartedAtMs":0])
        let record = try MeasurementRecord.make(host:identity.host,appliance:identity.appliance,build:identity.build,
                                                items:try objects(input["items"],"items").map(vectorItem))
        #expect(String(decoding:record.bytes,as:UTF8.self) == (measurement["record"] as? String))
    }

    @Test(arguments:GateTerminalPath.allCases)
    func failed_receipt_written_on_every_terminal_path(_ path:GateTerminalPath) throws {
        let receipt = GateReceipt.make(identity:try testIdentity(),outcome:try path.outcome())
        let file = try freshDirectory().appendingPathComponent("receipt.json")
        try receipt.write(to:file)
        let written = (try? Data(contentsOf:file)) ?? Data()
        #expect(written == receipt.bytes && !written.isEmpty)
        let value = try? SerialJSON.parseCanonical(written)
        #expect(receipt.verdict == .failed && value?["verdict"]?.stringValue == "BOOTSTRAP_CONFINEMENT_FAILED")
        #expect(receipt.failureCode == path.code && value?["failureCode"]?.stringValue == path.code)
        #expect(value?["residuals"] == .array(GateReceipt.residuals.map { .string($0) }) && GateReceipt.residuals.count == 12)
        #expect(value?["supervision"]?["terminalCode"] == (path.terminalCode.map { .string($0) } ?? .null))
    }

    // Review I2: every SerialPortFailure, fed straight through runFailureCode and make, is the FAILED receipt's code.
    // The port's own failure outranks the run's error. S2-R49 N2 (Task 17 checkpoint review, ruling S2-R74): the cases are
    // the type's own (CaseIterable), never a hand list, and each code is spelled in portFailureCode's exhaustive switch,
    // so a new SerialPortFailure fails to compile here until its receipt code is named.
    @Test(arguments:SerialPortFailure.allCases)
    func every_port_failure_code_writes_a_failed_receipt(_ failure:SerialPortFailure) throws {
        let code = GateReceipt.runFailureCode(port:failure,error:VMFailure.admissionUnavailable)
        #expect(code == Self.portFailureCode(failure) && code == failure.rawValue)
        // A run that is otherwise clean: only the code makes it FAILED.
        let clean = try PathRun().outcome(checks:(15,15),admitted:true)
        let outcome = GateReceiptOutcome(hostEndedAtMs:clean.hostEndedAtMs,challengeToHandoffMs:clean.challengeToHandoffMs,
            admission:clean.admission,projection:clean.projection,probeResults:clean.probeResults,receiverLog:clean.receiverLog,
            vsock:clean.vsock,supervision:clean.supervision,runFailure:code)
        let receipt = GateReceipt.make(identity:try testIdentity(),outcome:outcome)
        #expect(receipt.verdict == .failed && receipt.failureCode == failure.rawValue)
    }
    // Each port code as the receipt spells it. Exhaustive, with no default: a new SerialPortFailure does not compile here.
    static func portFailureCode(_ failure:SerialPortFailure) -> String {
        switch failure {
        case .consoleNoise: "CONSOLE_NOISE"
        case .challengeExpired: "CHALLENGE_EXPIRED"
        case .readyTimeout: "READY_TIMEOUT"
        case .terminalTimeout: "TERMINAL_TIMEOUT"
        case .recordDenied: "RECORD_DENIED"
        case .protocolDenied: "PROTOCOL_DENIED"
        case .writeTimeout: "WRITE_TIMEOUT"
        case .transportEOF: "TRANSPORT_EOF"
        case .transportFailed: "TRANSPORT_FAILED"
        case .clockDenied: "CLOCK_DENIED"
        case .guestTerminal: "GUEST_TERMINAL"
        case .receiverForbidden: "RECEIVER_FORBIDDEN"
        case .positiveDeliveryMissing: "POSITIVE_DELIVERY_MISSING"
        case .networkDevicePresent: "NETWORK_DEVICE_PRESENT"
        case .measurementTimeout: "MEASUREMENT_TIMEOUT"
        }
    }

    // Task 17 checkpoint review m6 (ruling S2-R74; contract S12, S13): the number of supervised checks lives in more places
    // than SupervisionSchedule.standard: GateReceipt.requiredChecks (the writer's rule), the verifier's REQUIRED_CHECKS,
    // S12's verdict rule and S13's schedule line. They must be one number, so a change to one alone fails this test, not
    // only every run (SUPERVISION_INCOMPLETE or the verifier's VERDICT).
    @Test func the_required_check_count_is_one_number_in_every_place() throws {
        var root = URL(fileURLWithPath:#filePath)
        for _ in 0..<6 { root = root.deletingLastPathComponent() }
        let verifier = try String(contentsOf:root.appendingPathComponent("tooling/production-acceptance/appliance/verify_gate_receipt.py"),
                                  encoding:.utf8)
        let contract = try String(contentsOf:root.appendingPathComponent("docs/STAGE2_CONTRACT.md"),encoding:.utf8)
        // The decimal right after each occurrence of PREFIX in TEXT (a line prefix when LINE is set).
        func numbers(_ text:String, after prefix:String, line:Bool = false) -> [Int] {
            text.components(separatedBy:"\n").flatMap { row -> [Int] in
                let parts = row.components(separatedBy:prefix)
                return parts.indices.dropFirst().compactMap { index -> Int? in
                    guard !line || (index == 1 && parts[0].isEmpty) else { return nil }
                    return Int(String(parts[index].prefix { "0123456789".contains($0) }))
                }
            }
        }
        let standard = SupervisionSchedule.standard
        #expect(standard.valid)
        #expect(GateReceipt.requiredChecks == standard.checks)
        #expect(numbers(verifier,after:"REQUIRED_CHECKS = ",line:true) == [standard.checks])
        let rule = numbers(contract,after:"`supervision.verified == supervision.currentChecks == ")
        #expect(!rule.isEmpty && rule.allSatisfy { $0 == standard.checks })
        #expect(contract.contains("(`SupervisionSchedule { checks: \(standard.checks), intervalMs: \(standard.intervalMs), "
                                  + "windowMs: \(standard.windowMs) }`)"))
    }

    // Review M5: an admission proof is this run's: its runID is the identity's runId, its manifest identity the
    // appliance's manifest digest. Another run's or another manifest's proof is never recorded.
    @Test func an_admission_proof_of_another_run_or_manifest_is_refused() throws {
        for admission in [testAdmission(runId:String(repeating:"0",count:32)),
                          testAdmission(manifest:String(repeating:"9",count:64))] {
            let receipt = GateReceipt.make(identity:try testIdentity(),
                                           outcome:try PathRun().outcome(checks:(15,15),admitted:true,admission:admission))
            let value = try? SerialJSON.parseCanonical(receipt.bytes)
            #expect(receipt.verdict == .failed && receipt.failureCode == "ADMISSION_MISMATCH")
            #expect(value?["admission"]?["roleDigest"] == .null && value?["probes"]?["projection"] == .array([]))
        }
        // Control: this run's proof qualifies.
        let control = GateReceipt.make(identity:try testIdentity(),outcome:try PathRun().outcome(checks:(15,15),admitted:true))
        #expect(control.verdict == .qualified)
    }

    // The control for the path harness: the same real port, admitted and stopped cleanly, writes QUALIFIED (the writer
    // has no catalogue; scan X15).
    @Test func the_path_harness_writes_qualified_for_a_clean_run() throws {
        let outcome = try PathRun().outcome(checks:(15,15),admitted:true)
        let receipt = GateReceipt.make(identity:try testIdentity(),outcome:outcome)
        #expect(receipt.verdict == .qualified && receipt.failureCode == nil)
        let value = try? SerialJSON.parseCanonical(receipt.bytes)
        #expect(value?["probes"]?["operations"]?.arrayValue?.count == 94 && value?["cleanup"]?.stringValue == "PROVEN")
        #expect(value?["vsock"] == .record(["acceptsTotal":.integer(1),"positiveAccepts":.integer(1),"acceptsOutsideWindows":.integer(0)]))
        #expect(value?["run"]?["challengeToHandoffMs"]?.integerValue == outcome.challengeToHandoffMs && outcome.challengeToHandoffMs != nil)
        // The admission block is the proof's digests and checkpoint sequence, with the composition's two digests.
        #expect(value?["admission"] == .record(["roleDigest":.string(String(repeating:"1",count:64)),
            "deviceDigest":.string(String(repeating:"2",count:64)),"topologyDigest":.string(String(repeating:"3",count:64)),
            "eventCheckpointSequence":.integer(3),"lostCount":.integer(0),"probeEpochDigest":.string(String(repeating:"e",count:64)),
            "fixtureInventoryDigest":.string(String(repeating:"f",count:64))]))
        #expect(value?["probes"]?["projection"] == .array(admittedProjection().map(\.record)))
    }

    @Test func build_json_reader_accepts_only_the_exact_record() throws {  // scan X33; Task 18 writes the file
        let forms = try object(try gateReceiptVector()["buildJson"],"buildJson")
        let valid = try text(forms["valid"],"valid")
        let decoded = try GateBuildRecord.decode(Data(valid.utf8))
        #expect(decoded.commit == (forms["commit"] as? String))
        #expect(decoded.buildRecordSHA256s == (forms["buildRecordSHA256s"] as? [String]))
        for entry in try objects(forms["invalid"],"invalid") {
            #expect(throws:GateReceiptFailure.buildRecord, "\(entry["name"] ?? "")") {
                _ = try GateBuildRecord.decode(Data(try text(entry["text"],"text").utf8))
            }
        }
        // read(readback:) takes build.json beside readback.json: a regular file, never a link, and bounded.
        let directory = try freshDirectory()
        #expect(throws:GateReceiptFailure.buildRecord) { _ = try GateBuildRecord.read(readback:directory) }
        try Data(valid.utf8).write(to:directory.appendingPathComponent("build.json"))
        #expect(try GateBuildRecord.read(readback:directory) == decoded)
        let linked = try freshDirectory()
        try FileManager.default.createSymbolicLink(at:linked.appendingPathComponent("build.json"),
                                                   withDestinationURL:directory.appendingPathComponent("build.json"))
        #expect(throws:GateReceiptFailure.buildRecord) { _ = try GateBuildRecord.read(readback:linked) }
        let oversize = try freshDirectory()
        try Data(valid.utf8 + Array(repeating:UInt8(0x20),count:GateBuildRecord.maxBytes)).write(to:oversize.appendingPathComponent("build.json"))
        #expect(throws:GateReceiptFailure.buildRecord) { _ = try GateBuildRecord.read(readback:oversize) }
    }

    @Test func measurement_items_have_a_fixed_status_vocabulary_and_sanitized_values() throws {  // contract S11; scan X33
        let vector = try gateReceiptVector()
        #expect(MeasurementItem.Status.allCases.map(\.rawValue) == (vector["measurementStatuses"] as? [String]))
        #expect(MeasurementItem.Status.allCases.map(\.rawValue) == ["OBSERVED","FAILED","UNAVAILABLE"])
        for entry in try objects(vector["invalidMeasurementItems"],"invalidMeasurementItems") {
            #expect(throws:GateReceiptFailure.measurement, "\(entry["name"] ?? "")") {
                _ = try vectorItem(try object(entry["item"],"item"))
            }
        }
        // A record holds M01..M28 exactly, in order.
        let identity = try testIdentity()
        let items = try (1...28).map { try MeasurementItem(id:String(format:"M%02d",$0),c10:[],status:"UNAVAILABLE",value:.null) }
        #expect(throws:Never.self) { _ = try MeasurementRecord.make(host:identity.host,appliance:identity.appliance,build:identity.build,items:items) }
        for wrong in [Array(items.dropLast()),Array(items.reversed()),items + [items[27]]] {
            #expect(throws:GateReceiptFailure.measurement) {
                _ = try MeasurementRecord.make(host:identity.host,appliance:identity.appliance,build:identity.build,items:wrong)
            }
        }
    }

    @Test func receipt_is_written_once_and_never_under_private_tmp() throws {  // contract S12 evidence rules
        let receipt = GateReceipt.make(identity:try testIdentity(),outcome:try GateTerminalPath.readyTimeout.outcome())
        let name = "gate-receipt-\(UUID().uuidString).json"
        // The per-user system temporary directory (/var/folders/…/T/, which macOS purges) is writable by this user, so
        // only the rule keeps a receipt out of it (review M4); this test's own TMPDIR is under the evidence root.
        var buffer = [CChar](repeating:0,count:Int(PATH_MAX))
        let userTemp = confstr(_CS_DARWIN_USER_TEMP_DIR,&buffer,buffer.count) > 0
            ? String(decoding:buffer.prefix { $0 != 0 }.map { UInt8(bitPattern:$0) },as:UTF8.self) : "/private/var/folders/"
        for path in ["/private/tmp/" + name,"/tmp/" + name,URL(fileURLWithPath:userTemp).appendingPathComponent(name).path] {
            #expect(throws:GateReceiptFailure.write, "\(path)") { try receipt.write(to:URL(fileURLWithPath:path)) }
            #expect(!FileManager.default.fileExists(atPath:path))
            try? FileManager.default.removeItem(atPath:path)   // only a broken guard leaves one
        }
        let file = try freshDirectory().appendingPathComponent("receipt.json")
        try receipt.write(to:file)
        #expect(throws:GateReceiptFailure.write) { try receipt.write(to:file) }   // never replaced
        #expect((try? Data(contentsOf:file)) == receipt.bytes)
        #expect(throws:GateReceiptFailure.write) { try receipt.write(to:URL(string:"receipt.json")!) }
    }
}
