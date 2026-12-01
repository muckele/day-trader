import Foundation

// Stage 2 Task 15 (contract S11; scan X33): the measurement record v1, split from GateReceipt.swift unchanged (Task 16
// carry; Task 15 review M10). gateStrings is GateReceipt.swift's file-private helper, repeated here verbatim.
private func gateStrings(_ values:[String]) -> SerialJSON { .array(values.map { .string($0) }) }

// MARK: - The measurement record v1 (contract S11; scan X33)

// One fixed item M01..M28. Its status is OBSERVED, FAILED or UNAVAILABLE; its c10 ids are sorted; its value is
// sanitized: integers, booleans, null, literals of [A-Za-z0-9_.:/+-] (at most 256 bytes, no /proc/<digit> path),
// and arrays (256) or objects (64 keys [A-Za-z][A-Za-z0-9_]*, never pid, ppid or tid) of them, nested at most 4
// deep. A space, '=', '(' or quote cannot appear, so no raw audit text can.
struct MeasurementItem: Equatable, Sendable {
    enum Status: String, CaseIterable, Sendable { case observed = "OBSERVED", failed = "FAILED", unavailable = "UNAVAILABLE" }
    static let ids = (1...28).map { String(format:"M%02d",$0) }
    let id:String, c10:[String], status:Status, value:SerialJSON
    init(id:String, c10:[String], status:String, value:SerialJSON) throws {
        guard Self.ids.contains(id), let status = Status(rawValue:status),
              c10.allSatisfy(Self.c10Id), zip(c10,c10.dropFirst()).allSatisfy({ $0 < $1 }),
              Self.sanitized(value,depth:0) else { throw GateReceiptFailure.measurement }
        self.id = id; self.c10 = c10; self.status = status; self.value = value
    }
    var record:SerialJSON { .record(["id":.string(id),"c10":gateStrings(c10),"status":.string(status.rawValue),"value":value]) }
    private static func c10Id(_ value:String) -> Bool {
        let bytes = Array(value.utf8)
        return bytes.count == 6 && Array(bytes[0..<4]) == Array("C10-".utf8) && bytes[4...].allSatisfy { (0x30...0x39).contains($0) }
    }
    private static func literal(_ value:String) -> Bool {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:/+-".utf8), bytes = Array(value.utf8)
        guard bytes.count <= 256, bytes.allSatisfy(allowed.contains) else { return false }
        let proc = Array("/proc/".utf8)
        return !bytes.indices.contains { start in
            start + proc.count < bytes.count && Array(bytes[start..<(start + proc.count)]) == proc
                && (0x30...0x39).contains(bytes[start + proc.count])
        }
    }
    private static func key(_ value:String) -> Bool {
        let bytes = Array(value.utf8)
        guard (1...64).contains(bytes.count), (0x41...0x5A).contains(bytes[0]) || (0x61...0x7A).contains(bytes[0]),
              !["pid","ppid","tid"].contains(value) else { return false }
        return bytes.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x5F }
    }
    private static func sanitized(_ value:SerialJSON, depth:Int) -> Bool {
        switch value {
        case .null, .bool: return true
        case .integer(let number): return number >= -SerialJSON.safeInteger && number <= SerialJSON.safeInteger
        case .text(let text): return text.string.map(literal) ?? false
        case .array(let items): return depth < 4 && items.count <= 256 && items.allSatisfy { sanitized($0,depth:depth + 1) }
        case .object(let members):
            return depth < 4 && members.count <= 64
                && members.allSatisfy { ($0.key.string.map(key) ?? false) && sanitized($0.value,depth:depth + 1) }
        }
    }
}
// MARK: - The guest's MEASUREMENT records (Stage 2 Task 16a; contract S11; rulings S2-R59, S2-R60 Q6)

extension MeasurementItem {
    // Contract Appendix A's "C10 ids" column: the host fills each item's c10 from here, so a guest never chooses them.
    static let c10ByID:[String:[String]] = [
        "M01":[], "M02":["C10-42"], "M03":["C10-07","C10-40","C10-64"], "M04":["C10-30"], "M05":["C10-20"],
        "M06":["C10-22","C10-23"], "M07":["C10-18","C10-24"], "M08":["C10-26"], "M09":["C10-28"], "M10":["C10-34"],
        "M11":["C10-33"], "M12":["C10-03"], "M13":["C10-45"],
        "M14":["C10-08","C10-49","C10-50","C10-51","C10-52","C10-53"], "M15":[], "M16":["C10-57"], "M17":["C10-58"],
        "M18":["C10-59"], "M19":["C10-61"], "M20":[], "M21":["C10-04"], "M22":["C10-46"], "M23":[], "M24":[], "M25":[],
        "M26":[], "M27":[], "M28":[],
    ]
    // The host's own items (S2-R60 Q6): the guest sends each UNAVAILABLE with a null value, and the record holds the
    // host's observation instead.
    static let hostItems:Set<String> = ["M24","M27","M28"]

    // ID with the host's c10 ids, as STATUS with VALUE.
    static func host(_ id:String, status:Status, value:SerialJSON) throws -> MeasurementItem {
        guard let c10 = c10ByID[id] else { throw GateReceiptFailure.measurement }
        return try MeasurementItem(id:id,c10:c10,status:status.rawValue,value:value)
    }
    static func unavailable(_ id:String) throws -> MeasurementItem { try host(id,status:.unavailable,value:.null) }

    // One guest MEASUREMENT body (guest/measure.py): exactly {version:1, id, status, value}, its id EXPECTED, its value
    // under the record v1 rule; an UNAVAILABLE item and a host item (sent UNAVAILABLE) carry a null value. Anything else is
    // refused.
    static func guest(_ value:SerialJSON, expected id:String) throws -> MeasurementItem {
        guard value.keys == ["id","status","value","version"], value["version"] == .integer(1), value["id"]?.stringValue == id,
              let text = value["status"]?.stringValue, let status = Status(rawValue:text), let item = value["value"],
              status != .unavailable || item.isNull, !hostItems.contains(id) || status == .unavailable
              else { throw GateReceiptFailure.measurement }
        return try host(id,status:status,value:item)
    }
}

// The host log beside a measurement record (rulings S2-R60 Q3, S2-R61, S2-R63 m1; contract S7, the hash budget). It times
// the composition before INIT, then the gate's own per-gap recheck sequence once while the VM runs (schedule, below), on a
// host thread apart from the serial reader. Not a receipt field, not one of M01..M28, never gate evidence:
//   {version:1, kind:"MEASUREMENT_HOST_LOG", mode:"MEASURE", runId, recordSHA256, composeMs,
//    gaps:[{gap, totalMs, points:[{point, scope, status, failureKind, ms, vmRunning}]}]}
// runId names the run and recordSHA256 the record beside it. status is OBSERVED or FAILED; a FAILED point carries a fixed
// failureKind (null otherwise). ms is the point's host monotonic duration, and totalMs the gap's sum (null when a point of
// the gap has none). vmRunning says whether the VM was still running when the point finished. A gap is listed once one of
// its points ran.
struct MeasurementHostLog: Sendable {
    static let fileName = "measurement-host-log.json"
    // A full point is the composition's recheck; an appliance point is RunAuthority's appliance-only recheck.
    enum Scope: String, Sendable { case full = "FULL", appliance = "APPLIANCE" }
    struct Point: Equatable, Sendable { let gap:String, name:String, scope:Scope }
    // The gate's recheck points per guest wait (contract S7, "Points per gap"): the INIT gap (admission's entry,
    // RunAuthority's, admission's pre-challenge recheck), the worst gap, the initial HANDOFF to the first current CHALLENGE
    // (admission's after-arrival, final and current-proof rechecks, then the first check's before-issue), and one gap
    // between consecutive current CHALLENGEs (the after-arrival and the next before-issue recheck).
    static let schedule:[Point] = [
        Point(gap:"INIT_TO_INITIAL_CHALLENGE",name:"ADMISSION_ENTRY",scope:.full),
        Point(gap:"INIT_TO_INITIAL_CHALLENGE",name:"RUN_AUTHORITY",scope:.appliance),
        Point(gap:"INIT_TO_INITIAL_CHALLENGE",name:"PRE_CHALLENGE",scope:.full),
        Point(gap:"INITIAL_HANDOFF_TO_FIRST_CURRENT_CHALLENGE",name:"AFTER_ARRIVAL",scope:.full),
        Point(gap:"INITIAL_HANDOFF_TO_FIRST_CURRENT_CHALLENGE",name:"FINAL",scope:.full),
        Point(gap:"INITIAL_HANDOFF_TO_FIRST_CURRENT_CHALLENGE",name:"CURRENT_PROOF",scope:.full),
        Point(gap:"INITIAL_HANDOFF_TO_FIRST_CURRENT_CHALLENGE",name:"BEFORE_ISSUE",scope:.full),
        Point(gap:"BETWEEN_CURRENT_CHALLENGES",name:"AFTER_ARRIVAL",scope:.full),
        Point(gap:"BETWEEN_CURRENT_CHALLENGES",name:"BEFORE_ISSUE",scope:.full),
    ]
    struct Result: Equatable, Sendable { let point:Point, ms:Int?, failureKind:String?, vmRunning:Bool }
    let bytes:Data

    // A failed recheck's fixed kind: an ApplianceFailure's or GateReceiptFailure's raw value, a VMFailure in upper snake
    // case, RECHECK_FAILED for anything else.
    static func failureKind(_ error:any Error) -> String {
        if let failure = error as? ApplianceFailure { return failure.rawValue }
        if let failure = error as? GateReceiptFailure { return failure.rawValue }
        if error is VMFailure { return GateReceipt.runFailureCode(port:nil,error:error) ?? "RECHECK_FAILED" }
        return "RECHECK_FAILED"
    }
    // Throws (GateReceiptFailure.measurement) when the log cannot be encoded: never empty bytes (S2-R63 m1).
    static func make(runId:String, recordSHA256:String, composeMs:Int?, results:[Result]) throws -> MeasurementHostLog {
        try encode(value(runId:runId,recordSHA256:recordSHA256,composeMs:composeMs,results:results))
    }
    // The log's canonical bytes; a value canonical JSON refuses (or empty bytes) is GateReceiptFailure.measurement.
    static func encode(_ value:SerialJSON) throws -> MeasurementHostLog {
        guard let bytes = try? value.canonical(), !bytes.isEmpty else { throw GateReceiptFailure.measurement }
        return MeasurementHostLog(bytes:bytes)
    }
    // A gap's totalMs is the sum of its points' ms only when every one of its scheduled points is logged with a time
    // (S2-R64: a cancelled or unfinished sequence leaves a gap partial, and a partial sum would understate it); else null.
    static func value(runId:String, recordSHA256:String, composeMs:Int?, results:[Result]) -> SerialJSON {
        func duration(_ value:Int?) -> SerialJSON { value.map { $0 >= 0 && $0 <= SerialJSON.safeInteger ? .integer($0):.null } ?? .null }
        var gaps:[SerialJSON] = [], order:[String] = []
        for result in results where !order.contains(result.point.gap) { order.append(result.point.gap) }
        for gap in order {
            let points = results.filter { $0.point.gap == gap }
            let complete = points.map(\.point) == schedule.filter { $0.gap == gap } && points.allSatisfy { $0.ms != nil }
            let total = complete ? points.reduce(0) { $0 + ($1.ms ?? 0) } : nil
            gaps.append(.record(["gap":.string(gap),"totalMs":duration(total),"points":.array(points.map {
                .record(["point":.string($0.point.name),"scope":.string($0.point.scope.rawValue),
                         "status":.string($0.failureKind == nil ? "OBSERVED":"FAILED"),
                         "failureKind":$0.failureKind.map { .string($0) } ?? .null,"ms":duration($0.ms),"vmRunning":.bool($0.vmRunning)])
            })]))
        }
        return SerialJSON.record(["version":.integer(1),"kind":.string("MEASUREMENT_HOST_LOG"),"mode":.string("MEASURE"),
            "runId":.string(runId),"recordSHA256":.string(recordSHA256),"composeMs":duration(composeMs),"gaps":.array(gaps)])
    }
}
// {version:1, kind:"MEASUREMENT_RECORD", mode:"MEASURE", host, appliance, items:[M01..M28]}. Never gate evidence: the
// receipt verifier refuses every measurement record, and measure-boot prints no verdict.
struct MeasurementRecord: Sendable {
    let bytes:Data
    static func make(host:GateReceiptHost, appliance:GateReceiptAppliance, build:GateBuildRecord,
                     items:[MeasurementItem]) throws -> MeasurementRecord {
        guard host.valid, appliance.valid, items.map(\.id) == MeasurementItem.ids else { throw GateReceiptFailure.measurement }
        let value = SerialJSON.record(["version":.integer(1),"kind":.string("MEASUREMENT_RECORD"),"mode":.string("MEASURE"),
            "host":host.record,"appliance":appliance.record(build:build),"items":.array(items.map(\.record))])
        guard let bytes = try? value.canonical() else { throw GateReceiptFailure.measurement }
        return MeasurementRecord(bytes:bytes)
    }
}
