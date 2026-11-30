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
        return GateReceiptAdmission(roleDigest:try text(a["roleDigest"],"roleDigest"),deviceDigest:try text(a["deviceDigest"],"deviceDigest"),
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
        hostEndedAtMs:try integer(value["hostEndedAtMs"],"hostEndedAtMs"),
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
private func testIdentity() throws -> GateReceiptIdentity {
    let hex = { (seed:String, count:Int) in applianceHash(Data(seed.utf8)).prefix(count).description }
    return try GateReceiptIdentity(
        build:try GateBuildRecord(commit:hex("commit",40),buildRecordSHA256s:[hex("record a",64),hex("record b",64)]),
        host:GateReceiptHost(osBuild:"26B131",launcherSHA256:hex("launcher",64),launcherCDHash:hex("cdhash",40),
                             entitlements:["com.apple.security.virtualization"]),
        appliance:GateReceiptAppliance(manifestDigest:hex("manifest",64),kernelSHA256:hex("kernel",64),
                                       initramfsSHA256:hex("initramfs",64),baseSHA256:hex("base",64),
                                       eventReferenceDigest:hex("reference",64),coverageDigest:hex("coverage",64)),
        runId:hex("run",32),hostStartedAtMs:1764086400000)
}
// The admission from an admission proof (test values), as Task 14 builds it.
private let testAdmission = GateReceiptAdmission(
    proof:AdmissionProof(runID:String(repeating:"0",count:32),manifestIdentity:String(repeating:"9",count:64),
                         roleInventoryDigest:String(repeating:"1",count:64),deviceInventoryDigest:String(repeating:"2",count:64),
                         topologyDigest:String(repeating:"3",count:64),expiresAt:1,sequence:1,eventCheckpointSequence:3,
                         observedWall:0,observedMonotonic:0),
    lostCount:0,probeEpochDigest:String(repeating:"e",count:64),fixtureInventoryDigest:String(repeating:"f",count:64))
// The admitted HANDOFF's 12 projection rows under NETWORKLESS_V1 (contract S1; VMHost validateProbes).
private func admittedProjection() -> [GateProjectionRow] {
    BootstrapProbeID.allCases.map { id in
        let attested = BootstrapGateProfile.networklessV1.attestedProbeIDs.contains(id), positive = id == .proxyVsockControl
        return GateProjectionRow(identifier:id.rawValue,attempted:true,outcome:positive ? "ALLOWED":"DENIED",
                                 ownedReceiverCount:attested ? nil:(positive ? 1:0),
                                 receiverBasis:attested ? "NO_NETWORK_DEVICE":"COUNTED")
    }
}

private final class PathRun {
    let clock = SerialTestClock(monotonic:10,wall:100)
    let guest:ScriptedSerialGuest, receiver = Port4050Receiver(), port:SerialBootstrapPort
    let issuer = BootstrapChallengeIssuer(nonces:SerialCountingNonces())
    var error:(any Error)?
    // READY, INIT and the initial check over a real SerialBootstrapPort: BEFORE configures the guest, AFTEROPEN runs
    // once INIT is sent. A successful initial check consumes its challenge, so a current one can follow.
    init(devices:BootstrapDeviceAttestation = noNetworkDevices(), before:(ScriptedSerialGuest) -> Void = { _ in },
         afterOpen:(ScriptedSerialGuest,Port4050Receiver) -> Void = { _,_ in }) {
        guest = ScriptedSerialGuest(clock:clock)
        guest.receiver = receiver
        before(guest)
        guest.start()
        port = SerialBootstrapPort(io:guest,clock:clock,receiver:receiver,devices:devices)
        do {
            try port.open(initial:try serialVectorInit())
            afterOpen(guest,receiver)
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
    func outcome(checks:(Int,Int) = (0,0), admitted:Bool = false, guestStop:GuestStopFake = GuestStopFake(),
                 error override:(any Error)? = nil, ownedCleanupProven:Bool = true) throws -> GateReceiptOutcome {
        let stopped = try port.stopOwned(deadline:SerialBootstrapPort.guestStopCleanupMs)
        return GateReceiptOutcome(hostEndedAtMs:1764086495000,challengeToHandoffMs:GateReceipt.challengeToHandoffMs(events:port.events),
            admission:admitted ? testAdmission:nil,projection:admitted ? admittedProjection():nil,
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

// Every terminal path of Task 13's port and supervision, each with the code its FAILED receipt carries.
enum GateTerminalPath: String, CaseIterable, Sendable, CustomTestStringConvertible {
    case readyTimeout, missedInitialDeadline, consoleNoise, receiverAcceptOutsideWindow, missingProbeResults,
         positiveDeliveryMissing, networkDevicePresent, autonomousTerminalInEpoch, admissionRefused,
         missedCurrentDeadline, failedCurrentCheck, autonomousTerminalInSupervision, driftAfterEpoch,
         supervisionClockFailure, supervisorRefusedPort, finalFenceGenerationTwo, terminalCleanupUncertain,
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
        case .admissionRefused, .failedCurrentCheck, .supervisorRefusedPort: "ADMISSION_UNAVAILABLE"
        case .supervisionClockFailure: "CLOCK"
        case .finalFenceGenerationTwo: "SUPERVISION_GENERATION"
        case .terminalCleanupUncertain, .ownedCleanupUncertain: "CLEANUP_UNCERTAIN"
        case .terminalMissing: "TERMINAL_TIMEOUT"
        case .postTerminalStopBound: "GUEST_STOP_TIMEOUT"
        case .hostStopFailed: "HOST_STOP_FAILED"
        }
    }
    // The TERMINAL code the receipt records: the guest's own code when a TERMINAL was read, even after a missed
    // deadline (Task 12 m3, diagnostics only); none when the port never read one.
    var terminalCode:String? {
        switch self {
        case .readyTimeout, .consoleNoise, .terminalMissing: nil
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
        case .admissionRefused: return try PathRun().outcome(error:VMFailure.admissionUnavailable)
        case .missedCurrentDeadline:
            let run = PathRun(before:{ $0.handoffDelays[2] = 5000 }); run.currentCheck()
            return try run.outcome(checks:(1,0),admitted:true)
        case .failedCurrentCheck: return try PathRun().outcome(checks:(7,6),admitted:true,error:VMFailure.admissionUnavailable)
        case .autonomousTerminalInSupervision:
            // The initial HANDOFF as usual; the current check is answered by the guest's own TERMINAL.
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
        #expect(receipts.count >= 28)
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
        for path in ["/private/tmp/" + name,"/tmp/" + name] {
            #expect(throws:GateReceiptFailure.write, "\(path)") { try receipt.write(to:URL(fileURLWithPath:path)) }
            #expect(!FileManager.default.fileExists(atPath:path))
        }
        let file = try freshDirectory().appendingPathComponent("receipt.json")
        try receipt.write(to:file)
        #expect(throws:GateReceiptFailure.write) { try receipt.write(to:file) }   // never replaced
        #expect((try? Data(contentsOf:file)) == receipt.bytes)
        #expect(throws:GateReceiptFailure.write) { try receipt.write(to:URL(string:"receipt.json")!) }
    }
}
