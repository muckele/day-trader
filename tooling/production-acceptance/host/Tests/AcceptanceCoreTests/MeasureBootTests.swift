import Foundation
import Testing
@testable import AcceptanceCore

// Stage 2 Task 16a (contract S11, S7; rulings S2-R59, S2-R60 Q5, Q6): the host's measurement phase on the serial bootstrap
// port, over the scripted guest. Offline only: a measurement record is never gate evidence. The CLI-level measure-boot
// tests sit with the native run's other CLI tests (BootstrapNativeRunTests.swift).

// One MEASUREMENT body as the guest sends it (measure.py): {version:1, id, status, value}; test values only.
func guestMeasurement(_ id:String, status:String = "UNAVAILABLE", value:SerialJSON = .null) -> SerialJSON {
    .record(["id":.string(id),"status":.string(status),"value":value,"version":.integer(1)])
}
// The items M01..M28, spelled here (not taken from the host) so the tests check the host's own list.
let measurementTestIds = (1...28).map { String(format:"M%02d",$0) }

@Suite(.serialized) struct MeasurePhaseTests {
    // A port opened in MEASURE mode over a started scripted guest (READY read, the vector INIT in MEASURE mode written).
    private func measurePort(_ configure:(ScriptedSerialGuest) -> Void = { _ in }) throws -> (SerialBootstrapPort,ScriptedSerialGuest) {
        let guest = ScriptedSerialGuest(clock:SerialTestClock())
        configure(guest)
        guest.receiver = Port4050Receiver()
        guest.start()
        let port = SerialBootstrapPort(io:guest,clock:guest.clock,receiver:guest.receiver!,devices:noNetworkDevices())
        try port.open(initial:try serialVectorInit(mode:.measure))
        return (port,guest)
    }
    // The phase as the run drives it: M01..M28 in order, then TERMINAL; stops at a TERMINAL or the first error.
    private func readAll(_ port:SerialBootstrapPort, until end:Int) -> (items:[MeasurementItem], error:(any Error)?, terminal:Bool) {
        var items:[MeasurementItem] = []
        do {
            for id in measurementTestIds {
                guard let item = try port.readMeasurement(id,until:end) else { return (items,nil,true) }
                items.append(item)
            }
            return (items,nil,try port.readMeasurement(nil,until:end) == nil)
        } catch { return (items,error,false) }
    }

    // The phase reads exactly the 28 records in order, each with the host's own Appendix A c10 ids, then the TERMINAL; once
    // TERMINAL is read the port sends no STOP, and a measurement port never sends a CHALLENGE.
    @Test func measurement_phase_reads_the_28_records_in_order_then_terminal() throws {
        let pidMax = SerialJSON.record(["pidMax":.integer(4194304)])
        let failed = SerialJSON.record(["errno":.integer(2),"kind":.string("FileNotFoundError")])
        let (port,guest) = try measurePort {
            $0.measurements[3] = guestMeasurement("M04",status:"OBSERVED",value:pidMax)
            $0.measurements[1] = guestMeasurement("M02",status:"FAILED",value:failed)
        }
        let read = readAll(port,until:guest.clock.now + 60000)
        #expect(read.error == nil && read.terminal)
        try #require(read.items.map(\.id) == measurementTestIds)
        #expect(read.items[3] == (try MeasurementItem(id:"M04",c10:["C10-30"],status:"OBSERVED",value:pidMax)))
        #expect(read.items[1] == (try MeasurementItem(id:"M02",c10:["C10-42"],status:"FAILED",value:failed)))
        #expect(read.items[2].c10 == ["C10-07","C10-40","C10-64"] && read.items[2].status == .unavailable)
        #expect(read.items[0].c10.isEmpty && read.items[13].c10 == ["C10-08","C10-49","C10-50","C10-51","C10-52","C10-53"])
        #expect(port.measurements == read.items)
        #expect(port.terminal?.code == "MEASURED" && port.failure == nil)
        #expect(try port.stopOwned(deadline:1000) == .uncertain)   // a MEASURED TERMINAL proves no cleanup
        #expect(guest.hostKinds == [.hostInit])                    // no STOP after TERMINAL, never a CHALLENGE
    }

    // Each refusal is RECORD_DENIED and ends the phase at that record: out of order, an unknown id, a key besides the four
    // (the guest never sends c10: the host fills it), another version, another status, a value outside the record v1 rule,
    // a host item (M24, M27, M28) the guest claims, and an UNAVAILABLE item with a value.
    @Test func measurement_phase_refuses_a_record_out_of_order_or_outside_the_rule() throws {
        let cases:[(String,Int,SerialJSON)] = [
            ("out of order",0,guestMeasurement("M02")),
            ("a repeated id",5,guestMeasurement("M05")),
            ("an unknown id",27,guestMeasurement("M29")),
            ("a c10 key",4,.record(["c10":.array([]),"id":.string("M05"),"status":.string("UNAVAILABLE"),"value":.null,
                                    "version":.integer(1)])),
            ("no version",4,.record(["id":.string("M05"),"status":.string("UNAVAILABLE"),"value":.null])),
            ("version 2",4,.record(["id":.string("M05"),"status":.string("UNAVAILABLE"),"value":.null,"version":.integer(2)])),
            ("another status",4,guestMeasurement("M05",status:"OK")),
            ("raw audit text",4,guestMeasurement("M05",status:"OBSERVED",value:.string("audit(1.0:1): pid=7"))),
            ("a pid key",4,guestMeasurement("M05",status:"OBSERVED",value:.record(["pid":.integer(7)]))),
            ("a /proc/<pid> path",4,guestMeasurement("M05",status:"OBSERVED",value:.string("/proc/7/status"))),
            ("a host item claimed",23,guestMeasurement("M24",status:"OBSERVED",value:.integer(0))),
            ("a host item failed",26,guestMeasurement("M27",status:"FAILED",value:.null)),
            ("unavailable with a value",4,guestMeasurement("M05",status:"UNAVAILABLE",value:.integer(1))),
        ]
        for (name,index,body) in cases {
            let (port,guest) = try measurePort { $0.measurements[index] = body }
            let read = readAll(port,until:guest.clock.now + 60000)
            #expect(read.items.count == index && !read.terminal,"\(name)")
            #expect(port.failure == .recordDenied && port.measurements.count == index,"\(name)")
        }
    }

    // S2-R60 Q5: each record must arrive by the deadline the run gives; a record past it is MEASUREMENT_TIMEOUT.
    @Test func measurement_phase_times_out_at_its_deadline() throws {
        let (late,lateGuest) = try measurePort { $0.measurementDelays = [10:5000] }
        let missed = readAll(late,until:lateGuest.clock.now + 4999)
        #expect(missed.items.count == 9 && !missed.terminal && late.failure == .measurementTimeout)
        let (onTime,onTimeGuest) = try measurePort { $0.measurementDelays = [10:5000] }
        let read = readAll(onTime,until:onTimeGuest.clock.now + 5000)
        #expect(read.items.count == 28 && read.terminal && onTime.failure == nil)
    }

    // The guest's own bodies (MEASUREMENT_INPUT, written by tests/unit/measure_test.py from a measure.main run): the host's
    // phase accepts all 28 and keeps each status and value as sent, so measure.py's body and the host's parser agree.
    @Test func measurement_phase_accepts_the_guest_measure_vectors() throws {
        let path = try #require(ProcessInfo.processInfo.environment["MEASUREMENT_INPUT"])
        let data = try Data(contentsOf:URL(fileURLWithPath:path).appendingPathComponent("measurement.json"))
        let vector = try #require(try JSONSerialization.jsonObject(with:data) as? [String:Any])
        let bodies = try #require(vector["records"] as? [String]).map { try SerialJSON.parseCanonical(Data($0.utf8)) }
        try #require(bodies.count == 28)
        let (port,guest) = try measurePort { $0.measurements = bodies }
        let read = readAll(port,until:guest.clock.now + 60000)
        #expect(read.error == nil && read.terminal && port.failure == nil)
        try #require(read.items.map(\.id) == measurementTestIds)
        #expect(zip(read.items,bodies).allSatisfy { $0.status.rawValue == $1["status"]?.stringValue && $0.value == $1["value"] })
        // Task 16b-1 and 16b-2: the composition's items (the event owner's included) and M20 come from the canned
        // ports, so 24 are OBSERVED.
        #expect(read.items.filter { $0.status == .observed }.count == 24 && read.items[15].status == .failed)
    }

    // Contract S11 (no path to admission): a port opened in MEASURE mode never captures, so it never sends a CHALLENGE or
    // takes a HANDOFF; a port opened in GATE mode never reads a measurement.
    @Test func a_measure_port_never_captures_and_a_gate_port_never_reads_measurements() throws {
        let (port,guest) = try measurePort()
        let issuer = BootstrapChallengeIssuer(nonces:SerialCountingNonces())
        #expect(throws:VMFailure.admissionUnavailable) {
            _ = try port.capture(ids:BootstrapProbeID.allCases,challenge:try issuedChallenge(issuer,at:guest.clock))
        }
        #expect(port.failure == .protocolDenied && !guest.hostKinds.contains(.challenge))
        let gate = ScriptedSerialGuest(clock:SerialTestClock())
        let gatePort = try openedSerialPort(gate)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try gatePort.readMeasurement("M01",until:gate.clock.now + 1000) }
        #expect(gatePort.failure == .protocolDenied)
    }

    // S2-R60 Q6: the host's c10 table is the contract's Appendix A "C10 ids" column, row by row.
    @Test func measurement_c10_table_is_the_contract_appendix_a() throws {
        var url = URL(fileURLWithPath:#filePath)
        for _ in 0..<6 { url = url.deletingLastPathComponent() }
        let text = try String(contentsOf:url.appendingPathComponent("docs/STAGE2_CONTRACT.md"),encoding:.utf8)
        let section = try #require(text.components(separatedBy:"\n## Appendix A").dropFirst().first?
            .components(separatedBy:"\n## ").first)
        var table:[String:[String]] = [:]
        for line in section.components(separatedBy:"\n") where line.hasPrefix("| M") {
            let cells = line.components(separatedBy:"|").map { $0.trimmingCharacters(in:.whitespaces) }
            let bytes = Array(cells[3].utf8), prefix = Array("C10-".utf8)
            table[cells[1]] = bytes.indices.compactMap { start -> String? in
                guard start + 6 <= bytes.count, Array(bytes[start..<(start + 4)]) == prefix,
                      bytes[(start + 4)..<(start + 6)].allSatisfy({ (0x30...0x39).contains($0) }) else { return nil }
                return String(decoding:bytes[start..<(start + 6)],as:UTF8.self)
            }
        }
        #expect(table.keys.sorted() == measurementTestIds)
        #expect(table == MeasurementItem.c10ByID)
        #expect(MeasurementItem.hostItems == ["M24","M27","M28"])
    }

    // S2-R60 Q5: the phase's deadline is the earlier of the binding's expiry (as host monotonic time, from INIT's sample)
    // and the run's runTimeoutMs after INIT; an expiry already passed leaves none.
    @Test func measurement_deadline_is_the_run_timeout_from_init_and_the_expiry() {
        let sample = ClockSample(wall:1_000_000,monotonic:5000)
        #expect(NativeGateRun.measurementDeadline(initSample:sample,expiresAt:1_300_000,runTimeoutMs:600000) == 305000)
        #expect(NativeGateRun.measurementDeadline(initSample:sample,expiresAt:2_000_000,runTimeoutMs:600000) == 605000)
        #expect(NativeGateRun.measurementDeadline(initSample:sample,expiresAt:999_000,runTimeoutMs:600000) == 5000)
    }

    // Task 16b-1 (contract S7; S2-R67 R8): the guest's measurement composition runs between M05's record and M06's. While
    // the host waits for M06 it answers each RECEIVER_REQUEST at once with the gate's own responder (BEFORE and AFTER for
    // every row, its own log kept), the positive window's one delivery is counted, and port 4050's epoch ends at M06's
    // arrival: a later accept is outside every window and forbidden.
    @Test func measurement_phase_answers_the_composition_receiver_requests_before_m06() throws {
        let (port,guest) = try measurePort { $0.measureEpoch = 188 }
        let read = readAll(port,until:guest.clock.now + 60000)
        #expect(read.error == nil && read.terminal && port.failure == nil)
        #expect(read.items.map(\.id) == measurementTestIds)
        #expect(guest.hostKinds == [.hostInit] + Array(repeating:SerialRecordKind.receiverReply,count:188))
        #expect(port.receiverLog.map(\.sequence) == Array(1...188))
        let receiver = try #require(guest.receiver)
        let vsock = port.receiverLog.filter { $0.family == "VSOCK" }.count / 2
        #expect(vsock > 1 && receiver.windows.count == vsock)
        #expect(receiver.windows.filter(\.positive).map { [$0.accepts,$0.deliveries] } == [[1,1]])
        #expect(receiver.windows.filter { !$0.positive }.allSatisfy { $0.accepts == 0 && $0.deliveries == 0 })
        #expect(receiver.healthy && receiver.acceptsOutsideWindows == 0)
        _ = receiver.accept(stream:PayloadStream(Data()))
        #expect(receiver.acceptsOutsideWindows == 1 && !receiver.healthy)
    }

    // Task 16b-1 (S2-R67 R8): a RECEIVER_REQUEST anywhere but before M06 is RECORD_DENIED and ends the phase there, and
    // is never answered.
    @Test func measurement_phase_refuses_a_receiver_request_outside_the_composition() throws {
        let (port,guest) = try measurePort { $0.measureEpoch = 2; $0.measureEpochAfter = 2 }
        let read = readAll(port,until:guest.clock.now + 60000)
        #expect(read.items.count == 2 && !read.terminal && port.failure == .recordDenied)
        #expect(guest.hostKinds == [.hostInit] && port.receiverLog.isEmpty)
    }

    // Task 16b-1 fix round 1 (review m5, S2-R69): a RECEIVER_REQUEST that comes after M06's record, while the host waits
    // for M07, is RECORD_DENIED and never answered: the phase answers requests only while it waits for M06.
    @Test func measurement_phase_refuses_a_receiver_request_after_m06() throws {
        let (port,guest) = try measurePort { $0.measureEpoch = 2; $0.measureEpochAfter = 6 }
        let read = readAll(port,until:guest.clock.now + 60000)
        #expect(read.items.map(\.id) == Array(measurementTestIds.prefix(6)) && !read.terminal && port.failure == .recordDenied)
        #expect(guest.hostKinds == [.hostInit] && port.receiverLog.isEmpty)
    }

    // Task 16b-1 fix round 1 (review m5, S2-R69): port 4050's epoch is sealed when M06 arrives, not later. Between M06 and
    // TERMINAL no window opens (as a late composition request would open one), and an accept then is outside every
    // window: forbidden, and the phase fails RECEIVER_FORBIDDEN.
    @Test func measurement_phase_seals_port_4050_when_m06_arrives() throws {
        let (port,guest) = try measurePort { $0.measureEpoch = 188 }
        let end = guest.clock.now + 60000
        for id in measurementTestIds.prefix(6) { _ = try port.readMeasurement(id,until:end) }
        let receiver = try #require(guest.receiver)
        #expect(receiver.healthy && receiver.acceptsOutsideWindows == 0)
        #expect(throws:VMFailure.terminal) { try receiver.open(window:try ReceiverWindow(nonce:Data(repeating:7,count:16),positive:true)) }
        _ = receiver.accept(stream:PayloadStream(Data()))
        #expect(receiver.acceptsOutsideWindows == 1 && !receiver.healthy && port.failure == .receiverForbidden)
        #expect(port.terminal == nil)
    }

    // S2-R63 m1, S2-R64 (N4): the host log is never written as empty bytes. A value canonical JSON refuses (here an integer
    // above 2^53-1) throws GateReceiptFailure.measurement when encoded; measure-boot encodes the log before it writes
    // anything (contract S7, write order). A log the run builds encodes to bytes.
    @Test func measurement_host_log_refuses_a_value_it_cannot_encode() throws {
        let refused = SerialJSON.record(["version":.integer(1),"composeMs":.integer(SerialJSON.safeInteger + 1)])
        #expect(throws:GateReceiptFailure.measurement) { try MeasurementHostLog.encode(refused) }
        let built = MeasurementHostLog.value(runId:"run",recordSHA256:String(repeating:"0",count:64),composeMs:40,results:[])
        #expect(try !MeasurementHostLog.encode(built).bytes.isEmpty)
    }
}
