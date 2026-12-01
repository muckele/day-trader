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
