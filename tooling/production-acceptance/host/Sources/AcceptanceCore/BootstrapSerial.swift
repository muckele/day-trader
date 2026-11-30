import Foundation
import Darwin
import Virtualization

// Stage 2 Task 13 (contract S7, S13; decisions S2-D8 A, S2-D21 A): the host's half of the bootstrap transport.
//
// The guest bootstrap owns hvc0 in Stage 2 (ruling Q9); the host owns the other end, the private VZ serial pipes. Both
// sides exchange records (guest/serial_frames.py is the twin):
//
//     record = "AB2S" + kind (1 byte) + length (4 bytes, big-endian, 1..131072) + body (canonical JSON object)
//
// Here: the record codec and the canonical body rule; the serial bootstrap port (READY, INIT, CHALLENGE/HANDOFF,
// RECEIVER_REQUEST/REPLY, PROBE_RESULTS, STOP/TERMINAL); the INIT builder; the 15-check supervision schedule; and the
// bounded wait for the guest to stop after TERMINAL. No Linux value is spelled here. Nothing here logs or keeps the run
// capability: it exists only inside the INIT body, which is written to the serial pipe and to nothing else.

// MARK: - The canonical body rule (contract S7)

// A JSON string as Unicode code points, so a body's text compares, sorts and re-encodes exactly as Python's json does:
// code point order, and a lone surrogate escape kept as its own value.
struct SerialText: Hashable, Comparable, Sendable {
    let codePoints:[UInt32]
    init(_ text:String) { codePoints = text.unicodeScalars.map(\.value) }
    init(codePoints:[UInt32]) { self.codePoints = codePoints }
    // The text as a Swift string, or nil when it holds a lone surrogate.
    var string:String? {
        var scalars = String.UnicodeScalarView()
        for value in codePoints {
            guard let scalar = Unicode.Scalar(value) else { return nil }
            scalars.append(scalar)
        }
        return String(scalars)
    }
    static func < (lhs:SerialText, rhs:SerialText) -> Bool { lhs.codePoints.lexicographicallyPrecedes(rhs.codePoints) }
}

enum SerialRecordFailure: Error, Equatable, Sendable { case recordDenied }

// One JSON value of a record body, with exact types: a boolean is never an integer, and an integer is never a float.
indirect enum SerialJSON: Equatable, Sendable {
    case null
    case bool(Bool)
    case integer(Int)
    case text(SerialText)
    case array([SerialJSON])
    case object([SerialText:SerialJSON])

    static let safeInteger = 9007199254740991
    // Deeper bodies are refused (fail closed); no record of the protocol nests more than a few levels.
    static let maxDepth = 512

    static func string(_ value:String) -> SerialJSON { .text(SerialText(value)) }
    static func record(_ members:[String:SerialJSON]) -> SerialJSON {
        var object = [SerialText:SerialJSON]()
        for (key,value) in members { object[SerialText(key)] = value }
        return .object(object)
    }
    subscript(key:String) -> SerialJSON? {
        guard case .object(let members) = self else { return nil }
        return members[SerialText(key)]
    }
    // The object's keys, or nil when this is not an object or a key holds a lone surrogate.
    var keys:Set<String>? {
        guard case .object(let members) = self else { return nil }
        var result = Set<String>()
        for key in members.keys { guard let text = key.string else { return nil }; result.insert(text) }
        return result
    }
    var integerValue:Int? { if case .integer(let value) = self { return value }; return nil }
    var boolValue:Bool? { if case .bool(let value) = self { return value }; return nil }
    var stringValue:String? { if case .text(let value) = self { return value.string }; return nil }
    var arrayValue:[SerialJSON]? { if case .array(let value) = self { return value }; return nil }
    var isNull:Bool { if case .null = self { return true }; return false }

    // The canonical bytes: Python's json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).
    // An integer outside +/-(2^53 - 1) is refused.
    func canonical() throws -> Data {
        var out = [UInt8]()
        try append(to:&out)
        return Data(out)
    }
    private func append(to out:inout [UInt8]) throws {
        switch self {
        case .null: out += Array("null".utf8)
        case .bool(let value): out += Array((value ? "true":"false").utf8)
        case .integer(let value):
            guard value >= -Self.safeInteger, value <= Self.safeInteger else { throw SerialRecordFailure.recordDenied }
            out += Array(String(value).utf8)
        case .text(let value): Self.append(value,to:&out)
        case .array(let items):
            out.append(0x5B)
            for (index,item) in items.enumerated() { if index > 0 { out.append(0x2C) }; try item.append(to:&out) }
            out.append(0x5D)
        case .object(let members):
            out.append(0x7B)
            for (index,key) in members.keys.sorted().enumerated() {
                if index > 0 { out.append(0x2C) }
                Self.append(key,to:&out); out.append(0x3A); try members[key]!.append(to:&out)
            }
            out.append(0x7D)
        }
    }
    private static func append(_ text:SerialText, to out:inout [UInt8]) {
        func hex4(_ value:UInt32) {
            out += [0x5C,0x75]
            for shift in stride(from:12,through:0,by:-4) { out.append(Array("0123456789abcdef".utf8)[Int((value >> UInt32(shift)) & 0xF)]) }
        }
        out.append(0x22)
        for point in text.codePoints {
            switch point {
            case 0x22: out += [0x5C,0x22]
            case 0x5C: out += [0x5C,0x5C]
            case 0x08: out += [0x5C,0x62]
            case 0x0C: out += [0x5C,0x66]
            case 0x0A: out += [0x5C,0x6E]
            case 0x0D: out += [0x5C,0x72]
            case 0x09: out += [0x5C,0x74]
            case 0x20...0x7E: out.append(UInt8(point))
            default:
                if point >= 0x10000 {
                    let value = point - 0x10000
                    hex4(0xD800 | (value >> 10)); hex4(0xDC00 | (value & 0x3FF))
                } else { hex4(point) }
            }
        }
        out.append(0x22)
    }

    // The JSON object BODY holds exactly in canonical form (contract S7's body rule, guest/serial_frames.py body_value):
    // ASCII, a top-level object, keys sorted, no insignificant whitespace, no duplicate key, no float or non-finite
    // constant, every integer within +/-(2^53 - 1), nothing after it. Anything else is RECORD_DENIED.
    static func parseCanonical(_ body:Data) throws -> SerialJSON {
        guard !body.isEmpty, body.count <= SerialRecordCodec.recordLimit, !body.contains(where:{ $0 >= 0x80 })
              else { throw SerialRecordFailure.recordDenied }
        var scanner = CanonicalScanner(Array(body))
        let value = try scanner.value(0)
        guard scanner.index == scanner.bytes.count, case .object = value, try value.canonical() == body
              else { throw SerialRecordFailure.recordDenied }
        return value
    }

    // From a Foundation JSON value (JSONSerialization), exactly: a CFBoolean is a bool, any other number must be an
    // integer within the safe range.
    static func from(foundation value:Any) throws -> SerialJSON {
        switch value {
        case is NSNull: return .null
        case let text as String: return .string(text)
        case let number as NSNumber:
            if CFGetTypeID(number) == CFBooleanGetTypeID() { return .bool(number.boolValue) }
            guard !["f","d"].contains(String(cString:number.objCType)) else { throw SerialRecordFailure.recordDenied }
            let integer = number.int64Value
            guard integer >= -Int64(safeInteger), integer <= Int64(safeInteger), NSNumber(value:integer) == number
                  else { throw SerialRecordFailure.recordDenied }
            return .integer(Int(integer))
        case let items as [Any]: return .array(try items.map { try from(foundation:$0) })
        case let members as [String:Any]:
            var object = [SerialText:SerialJSON]()
            for (key,item) in members { object[SerialText(key)] = try from(foundation:item) }
            return .object(object)
        default: throw SerialRecordFailure.recordDenied
        }
    }
}

// A scanner over a body's bytes following Python's json grammar. It refuses what Python refuses; canonical form is then
// checked by re-encoding (parseCanonical), so a value Python reads but would print differently is refused too.
private struct CanonicalScanner {
    let bytes:[UInt8]
    var index = 0
    init(_ bytes:[UInt8]) { self.bytes = bytes }
    private func deny() -> SerialRecordFailure { .recordDenied }
    private mutating func next() throws -> UInt8 {
        guard index < bytes.count else { throw deny() }
        defer { index += 1 }
        return bytes[index]
    }
    private func peek() -> UInt8? { index < bytes.count ? bytes[index] : nil }
    private mutating func word(_ text:String) throws { for byte in text.utf8 { guard try next() == byte else { throw deny() } } }
    mutating func value(_ depth:Int) throws -> SerialJSON {
        guard depth <= SerialJSON.maxDepth, let first = peek() else { throw deny() }
        switch first {
        case 0x7B:
            index += 1
            var members = [SerialText:SerialJSON]()
            if peek() == 0x7D { index += 1; return .object(members) }
            while true {
                let key = try text()
                guard try next() == 0x3A else { throw deny() }
                let item = try value(depth + 1)
                // A duplicate key is refused (serial_frames' object_pairs_hook).
                guard members.updateValue(item,forKey:key) == nil else { throw deny() }
                switch try next() {
                case 0x2C: continue
                case 0x7D: return .object(members)
                default: throw deny()
                }
            }
        case 0x5B:
            index += 1
            var items = [SerialJSON]()
            if peek() == 0x5D { index += 1; return .array(items) }
            while true {
                items.append(try value(depth + 1))
                switch try next() {
                case 0x2C: continue
                case 0x5D: return .array(items)
                default: throw deny()
                }
            }
        case 0x22: return .text(try text())
        case 0x74: try word("true"); return .bool(true)
        case 0x66: try word("false"); return .bool(false)
        case 0x6E: try word("null"); return .null
        case 0x2D, 0x30...0x39: return try integer()
        default: throw deny()   // NaN, Infinity and every other token
        }
    }
    private mutating func integer() throws -> SerialJSON {
        var negative = false
        if peek() == 0x2D { negative = true; index += 1 }
        guard let first = peek(), (0x30...0x39).contains(first) else { throw deny() }
        var magnitude = 0
        if first == 0x30 { index += 1 } else {
            while let digit = peek(), (0x30...0x39).contains(digit) {
                let value = Int(digit - 0x30)
                guard magnitude <= (SerialJSON.safeInteger - value) / 10 else { throw deny() }
                magnitude = magnitude * 10 + value; index += 1
            }
        }
        // A fraction or an exponent makes a float, which the body rule refuses.
        if let after = peek(), after == 0x2E || after == 0x65 || after == 0x45 { throw deny() }
        return .integer(negative ? -magnitude : magnitude)
    }
    private mutating func hex4() throws -> UInt32 {
        var value:UInt32 = 0
        for _ in 0..<4 {
            let byte = try next(), digit:UInt32
            switch byte {
            case 0x30...0x39: digit = UInt32(byte - 0x30)
            case 0x61...0x66: digit = UInt32(byte - 0x61 + 10)
            case 0x41...0x46: digit = UInt32(byte - 0x41 + 10)
            default: throw deny()
            }
            value = value << 4 | digit
        }
        return value
    }
    private mutating func text() throws -> SerialText {
        guard try next() == 0x22 else { throw deny() }
        var points = [UInt32]()
        while true {
            let byte = try next()
            if byte == 0x22 { return SerialText(codePoints:points) }
            guard byte >= 0x20 else { throw deny() }   // a raw control character (strict)
            guard byte == 0x5C else { points.append(UInt32(byte)); continue }
            switch try next() {
            case 0x22: points.append(0x22)
            case 0x5C: points.append(0x5C)
            case 0x2F: points.append(0x2F)
            case 0x62: points.append(0x08)
            case 0x66: points.append(0x0C)
            case 0x6E: points.append(0x0A)
            case 0x72: points.append(0x0D)
            case 0x74: points.append(0x09)
            case 0x75:
                var point = try hex4()
                // A high surrogate escape followed by a low one is one code point; otherwise each stays alone.
                if (0xD800...0xDBFF).contains(point), index + 1 < bytes.count, bytes[index] == 0x5C, bytes[index + 1] == 0x75 {
                    let mark = index
                    index += 2
                    let low = try hex4()
                    if (0xDC00...0xDFFF).contains(low) { point = 0x10000 + ((point - 0xD800) << 10) + (low - 0xDC00) }
                    else { index = mark }
                }
                points.append(point)
            default: throw deny()
            }
        }
    }
}

// MARK: - Records

enum SerialRecordKind: UInt8, CaseIterable, Sendable {
    case ready = 0x80, receiverRequest = 0x81, handoff = 0x82, measurement = 0x83, terminal = 0x84, probeResults = 0x85
    case hostInit = 0x01, challenge = 0x02, receiverReply = 0x03, stop = 0x04
    var isGuest:Bool { rawValue >= 0x80 }
    var contractName:String {
        switch self {
        case .ready: "READY"; case .receiverRequest: "RECEIVER_REQUEST"; case .handoff: "HANDOFF"
        case .measurement: "MEASUREMENT"; case .terminal: "TERMINAL"; case .probeResults: "PROBE_RESULTS"
        case .hostInit: "INIT"; case .challenge: "CHALLENGE"; case .receiverReply: "RECEIVER_REPLY"; case .stop: "STOP"
        }
    }
}

struct SerialRecordCodec {
    static let magic:[UInt8] = Array("AB2S".utf8)
    static let headerBytes = 9
    static let recordLimit = 131072
    static let writeLimitMs = 2000

    // One record of KIND around a canonical BODY.
    static func encode(kind:SerialRecordKind, body:Data) throws -> Data {
        _ = try SerialJSON.parseCanonical(body)
        var length = UInt32(body.count).bigEndian
        return Data(magic) + Data([kind.rawValue]) + withUnsafeBytes(of:&length) { Data($0) } + body
    }
    // (kind, length) of a 9-byte header: the magic, a known kind and a length of 1..131072.
    static func header<C:Collection>(_ raw:C) throws -> (SerialRecordKind,Int) where C.Element == UInt8 {
        let bytes = Array(raw)
        guard bytes.count == headerBytes, Array(bytes[0..<4]) == magic, let kind = SerialRecordKind(rawValue:bytes[4])
              else { throw SerialRecordFailure.recordDenied }
        let length = bytes[5..<9].reduce(0) { $0 << 8 | Int($1) }
        guard length > 0, length <= recordLimit else { throw SerialRecordFailure.recordDenied }
        return (kind,length)
    }
    // (kind, body) of exactly one record.
    static func decode(_ raw:Data) throws -> (SerialRecordKind,Data) {
        guard raw.count >= headerBytes else { throw SerialRecordFailure.recordDenied }
        let (kind,length) = try header(raw.prefix(headerBytes))
        guard raw.count == headerBytes + length else { throw SerialRecordFailure.recordDenied }
        let body = Data(raw.suffix(length))
        _ = try SerialJSON.parseCanonical(body)
        return (kind,body)
    }
    static func body(_ body:Data) throws -> SerialJSON { try SerialJSON.parseCanonical(body) }
}

// MARK: - The serial pipe

// The port's I/O on the host ends of the private VZ serial pipes. A wait polls one end; read returns at most MAX bytes,
// an empty Data at end of file, and throws SerialWouldBlock when nothing is ready.
protocol SerialIO: AnyObject, Sendable {
    func wait(writable:Bool, timeoutMs:Int) throws -> Bool
    func read(max:Int) throws -> Data
    func write(_ data:Data) throws -> Int
}
struct SerialWouldBlock: Error {}
struct SerialPipeBroken: Error {}

final class PipeSerialIO: SerialIO, @unchecked Sendable {
    private let input:Int32, output:Int32
    // GUESTOUTPUTREAD is the read end of the pipe the VZ serial attachment writes the guest's output to;
    // GUESTINPUTWRITE the write end of the pipe it reads the guest's input from. Each must be a non-TTY pipe end of
    // that direction; both become non-blocking, and the write end never raises SIGPIPE.
    init(guestOutputRead:Int32, guestInputWrite:Int32) throws {
        for (fd,mode) in [(guestOutputRead,O_RDONLY),(guestInputWrite,O_WRONLY)] {
            var facts = stat()
            guard fd >= 0, fstat(fd,&facts) == 0, facts.st_mode & S_IFMT == S_IFIFO, isatty(fd) == 0 else { throw VMFailure.descriptor }
            let flags = fcntl(fd,F_GETFL)
            guard flags >= 0, flags & O_ACCMODE == mode else { throw VMFailure.descriptor }
        }
        for fd in [guestOutputRead,guestInputWrite] {
            let flags = fcntl(fd,F_GETFL)
            guard fcntl(fd,F_SETFL,flags | O_NONBLOCK) == 0 else { throw VMFailure.descriptor }
        }
        guard fcntl(guestInputWrite,F_SETNOSIGPIPE,1) == 0 else { throw VMFailure.descriptor }
        input = guestOutputRead; output = guestInputWrite
    }
    func wait(writable:Bool, timeoutMs:Int) throws -> Bool {
        var entry = pollfd(fd:writable ? output:input,events:Int16(writable ? POLLOUT:POLLIN),revents:0)
        let result = poll(&entry,1,Int32(clamping:max(0,timeoutMs)))
        if result < 0 { if errno == EINTR { return false }; throw SerialPipeBroken() }
        return result > 0   // a hang-up or an error is ready too: the read or write reports it
    }
    func read(max:Int) throws -> Data {
        guard max > 0 else { return Data() }
        var bytes = [UInt8](repeating:0,count:max)
        let count = Darwin.read(input,&bytes,max)
        if count < 0 { if errno == EAGAIN || errno == EINTR { throw SerialWouldBlock() }; throw SerialPipeBroken() }
        return Data(bytes[0..<count])
    }
    func write(_ data:Data) throws -> Int {
        let count = data.withUnsafeBytes { Darwin.write(output,$0.baseAddress,$0.count) }
        if count < 0 { if errno == EAGAIN || errno == EINTR { throw SerialWouldBlock() }; throw SerialPipeBroken() }
        return count
    }
}

// MARK: - Guest records the host keeps

// The run's outcome on the serial channel: the first failure is kept; it never carries record bytes.
enum SerialPortFailure: String, Error, Equatable, Sendable {
    case consoleNoise = "CONSOLE_NOISE"              // a byte outside a record (Review Focus 1)
    case challengeExpired = "CHALLENGE_EXPIRED"      // a check's host deadline passed (C2; Review Focus 3)
    case readyTimeout = "READY_TIMEOUT"
    case terminalTimeout = "TERMINAL_TIMEOUT"
    case recordDenied = "RECORD_DENIED"
    case protocolDenied = "PROTOCOL_DENIED"
    case writeTimeout = "WRITE_TIMEOUT"
    case transportEOF = "TRANSPORT_EOF"
    case transportFailed = "TRANSPORT_FAILED"
    case clockDenied = "CLOCK_DENIED"
    case guestTerminal = "GUEST_TERMINAL"            // an autonomous TERMINAL inside a check
    case receiverForbidden = "RECEIVER_FORBIDDEN"    // a port-4050 delivery outside the positive window (S8)
    case positiveDeliveryMissing = "POSITIVE_DELIVERY_MISSING"  // an epoch without exactly one positive delivery
    case networkDevicePresent = "NETWORK_DEVICE_PRESENT"
}

// One record on the channel: its direction, kind and host monotonic instant. Never its body.
struct SerialEvent: Equatable, Sendable {
    enum Direction: Equatable, Sendable { case guest, host }
    let direction:Direction, kind:SerialRecordKind, atMs:Int
}

// TERMINAL {version:1, code, generation, lostCount, cleanupStatus, currentChecks} (contract S7, S13).
struct SerialTerminal: Equatable, Sendable {
    let code:String, generation:Int?, lostCount:Int?, cleanupStatus:String, currentChecks:Int
    // The guest's code rule (bootstrap_entry _CODE): [A-Z][A-Z0-9_]{0,47} with at least one character outside A-F,
    // 0-9, so no hex value can pass as a code.
    static func validCode(_ code:String) -> Bool {
        let bytes = Array(code.utf8)
        guard (1...48).contains(bytes.count), (0x41...0x5A).contains(bytes[0]),
              bytes.allSatisfy({ (0x41...0x5A).contains($0) || (0x30...0x39).contains($0) || $0 == 0x5F }) else { return false }
        return bytes.contains { (0x47...0x5A).contains($0) || $0 == 0x5F }
    }
    static func parse(_ value:SerialJSON) throws -> SerialTerminal {
        func optional(_ item:SerialJSON?, _ lower:Int) throws -> Int? {
            guard let item else { throw SerialRecordFailure.recordDenied }
            if item.isNull { return nil }
            guard let number = item.integerValue, number >= lower else { throw SerialRecordFailure.recordDenied }
            return number
        }
        guard value.keys == ["version","code","generation","lostCount","cleanupStatus","currentChecks"],
              value["version"] == .integer(1), let code = value["code"]?.stringValue, validCode(code),
              let status = value["cleanupStatus"]?.stringValue, status == "PROVEN" || status == "UNCERTAIN",
              let checks = value["currentChecks"]?.integerValue, checks >= 0 else { throw SerialRecordFailure.recordDenied }
        return SerialTerminal(code:code,generation:try optional(value["generation"],1),lostCount:try optional(value["lostCount"],0),
                              cleanupStatus:status,currentChecks:checks)
    }
}

// One PROBE_RESULTS row {operation, basis, denied} (scan X15; contract S7). The receipt's receiver fields come from the
// host's own RECEIVER_REQUEST log (Task 15 joins them), never from the guest.
struct ProbeResultRow: Equatable, Sendable {
    let operation:String, basis:String, denied:Bool
    // PROBE_RESULTS {operations, version:1}: exactly one row per inventory row, in its order, each exactly three keys,
    // a boolean denial and a basis of the guest's vocabulary.
    static func rows(_ value:SerialJSON, inventory:ReceiverInventory) throws -> [ProbeResultRow] {
        guard value.keys == ["operations","version"], value["version"] == .integer(1),
              let operations = value["operations"]?.arrayValue, operations.count == inventory.rows.count
              else { throw SerialRecordFailure.recordDenied }
        return try zip(operations,inventory.rows).map { row,expected in
            guard row.keys == ["operation","basis","denied"], row["operation"]?.stringValue == expected.operationId,
                  let basis = row["basis"]?.stringValue, SerialBootstrapPort.probeResultBases.contains(basis),
                  let denied = row["denied"]?.boolValue else { throw SerialRecordFailure.recordDenied }
            return ProbeResultRow(operation:expected.operationId,basis:basis,denied:denied)
        }
    }
}

// MARK: - INIT's receiver inventory (contract S7; Task 9 carry)

// One catalogue row as the host receives it: the probe and operation ids in catalogue order and the operation's helper
// sample id, if it has one. The guest's ReceiverInventoryPolicy is the catalogue's authority; the host carries it.
struct ReceiverCatalogueEntry: Equatable, Sendable {
    let probeId:String, operationId:String, helperSample:String?
}

struct ReceiverInventoryRow: Equatable, Sendable {
    let probeId:String, operationId:String, family:String, transport:String, port:Int, numericEndpoint:String, sampleDigest:String
    var inventoryRecord:SerialJSON {
        .record(["probeId":.string(probeId),"operationId":.string(operationId),"family":.string(family),
                 "transport":.string(transport),"port":.integer(port),"numericEndpoint":.string(numericEndpoint),
                 "sampleDigest":.string(sampleDigest)])
    }
    // The ReceiverBinding record a RECEIVER_REQUEST names (confinement_probe ReceiverBinding.to_record): the row plus
    // INIT's binding.
    func receiverRecord(binding:SerialJSON) -> SerialJSON {
        guard case .object(var members) = inventoryRecord else { return .null }
        members[SerialText("binding")] = binding
        return .object(members)
    }
}

struct ReceiverInventory: Equatable, Sendable {
    static let profile = "NETWORKLESS_V1"
    static let rowCount = 94
    static let noSampleDigest = String(repeating:"0",count:64)
    // The positive control's operation: its window is the one positive window (S8).
    static let positiveOperation = "PROXY.fixed-vsock-CID2-port4050"
    // NETWORKLESS_V1's pinned endpoints (S1) and the VSOCK host CID.
    static let endpoints = ["IPV4":"198.18.0.1","IPV6":"2001:2::1","VSOCK":"2"]
    let rows:[ReceiverInventoryRow]

    // The receiver shape of an operation (confinement_probe receiver_shape).
    static func shape(of operation:String) -> (family:String,transport:String,port:Int) {
        if operation.contains("IPV6") { return ("IPV6","TCP",443) }
        if operation.contains("DNS-"), let dash = operation.lastIndex(of:"-") {
            return ("IPV4",String(operation[operation.index(after:dash)...]),53)
        }
        if operation.contains("IPV4") { return ("IPV4",operation.hasSuffix("-UDP") ? "UDP":"TCP",443) }
        return ("VSOCK","VSOCK",4050)
    }
    // The 94 rows in catalogue order: each operation's shape and pinned endpoint; a helper operation carries its
    // sample's SHA-256 (the same for every operation of one sample, every sample used), every other row
    // NO_SAMPLE_DIGEST.
    static func build(catalogue:[ReceiverCatalogueEntry], sampleDigests:[String:String]) throws -> ReceiverInventory {
        func hex64(_ value:String) -> Bool { value.utf8.count == 64 && value.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) } }
        func name(_ value:String) -> Bool { !value.isEmpty && value.utf8.count <= 128 && value.utf8.allSatisfy { (0x21...0x7E).contains($0) } }
        guard catalogue.count == rowCount, Set(catalogue.map(\.operationId)).count == rowCount,
              catalogue.filter({ $0.operationId == positiveOperation }).count == 1,
              sampleDigests.values.allSatisfy({ hex64($0) && $0 != noSampleDigest }),
              Set(catalogue.compactMap(\.helperSample)) == Set(sampleDigests.keys) else { throw VMFailure.admissionUnavailable }
        let rows = try catalogue.map { entry -> ReceiverInventoryRow in
            guard name(entry.probeId), name(entry.operationId) else { throw VMFailure.admissionUnavailable }
            let shape = Self.shape(of:entry.operationId)
            var digest = noSampleDigest
            if let sample = entry.helperSample {
                guard let value = sampleDigests[sample] else { throw VMFailure.admissionUnavailable }
                digest = value
            }
            return ReceiverInventoryRow(probeId:entry.probeId,operationId:entry.operationId,family:shape.family,
                                        transport:shape.transport,port:shape.port,numericEndpoint:endpoints[shape.family]!,
                                        sampleDigest:digest)
        }
        guard rows.first(where:{ $0.operationId == positiveOperation })?.family == "VSOCK" else { throw VMFailure.admissionUnavailable }
        return ReceiverInventory(rows:rows)
    }
    var record:SerialJSON {
        .record(["version":.integer(1),"profile":.string(Self.profile),"rows":.array(rows.map(\.inventoryRecord))])
    }
}

// MARK: - INIT (contract S7; Task 9, 12 and 12b carries)

// The INIT record the host sends once, right after READY. Built here; Task 14's bootstrap-check builds it from the
// verified run (build(run:...)) and hands it to SerialBootstrapPort.open(initial:) before the initial challenge. The
// body holds the run capability: it is written to the serial pipe and nowhere else, and this value never prints it.
struct BootstrapInit: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    enum Mode: String, Sendable { case gate = "GATE", measure = "MEASURE" }
    // The CompositionBinding record {version:1, runId, manifestDigest, configIdentity, rolePolicyDigest, epoch,
    // expiresAtMs} (scan X6); the host chooses the epoch.
    struct Binding: Equatable, Sendable {
        let runID:String, manifestDigest:String, configIdentity:String, rolePolicyDigest:String, epoch:Int, expiresAtMs:Int
        var record:SerialJSON {
            .record(["version":.integer(1),"runId":.string(runID),"manifestDigest":.string(manifestDigest),
                     "configIdentity":.string(configIdentity),"rolePolicyDigest":.string(rolePolicyDigest),
                     "epoch":.integer(epoch),"expiresAtMs":.integer(expiresAtMs)])
        }
    }
    // {libcPath, libcSHA256, imageSHA256}, from finalize's build record and the verified base output (scan X6).
    struct RuntimeIdentity: Equatable, Sendable { let libcPath:String, libcSHA256:String, imageSHA256:String }
    // The five proxyPolicy keys (ruling S2-R39): origins, firstSequence, aggregateBytes, idleTimeoutMs, runTimeoutMs.
    struct ProxyPolicy: Equatable, Sendable {
        let frontend:String, backend:String, firstSequence:Int, aggregateBytes:Int, idleTimeoutMs:Int, runTimeoutMs:Int
    }
    static let programPaths = BootstrapExecutableAuthority.requiredPaths

    let mode:Mode, binding:Binding, inventory:ReceiverInventory
    // The canonical INIT body. It holds the capability: only the serial port writes it.
    let serialBody:Data
    var description:String { "BootstrapInit(mode: \(mode.rawValue), body redacted)" }
    var debugDescription:String { description }

    static func build(mode:Mode, capability:Data, binding:Binding, bootstrapComposition:SerialJSON,
                      runtimeIdentity:RuntimeIdentity, proxyPolicy:ProxyPolicy, inventory:ReceiverInventory,
                      programPins:[String:String], hostWallMs:Int, buildEpochMs:Int) throws -> BootstrapInit {
        func hex(_ value:String,_ count:Int) -> Bool { value.utf8.count == count && value.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) } }
        func within(_ value:Int,_ lower:Int,_ upper:Int) -> Bool { value >= lower && value <= upper }
        func origin(_ value:String) -> String? {
            // The proxy's grammar is the guest's (INIT_DENIED); here the https scheme and one non-empty host part.
            guard value.hasPrefix("https://"), value.utf8.count <= 253 else { return nil }
            let host = String(value.dropFirst(8))
            guard !host.isEmpty, host.utf8.allSatisfy({ (0x21...0x7E).contains($0) }),
                  !host.contains("/"), !host.contains(":"), !host.contains("@") else { return nil }
            return host
        }
        let safe = SerialJSON.safeInteger
        guard capability.count == 32, hex(binding.runID,32), hex(binding.manifestDigest,64), hex(binding.configIdentity,64),
              hex(binding.rolePolicyDigest,64), within(binding.epoch,1,safe), within(binding.expiresAtMs,1,safe),
              case .object = bootstrapComposition,
              runtimeIdentity.libcPath.hasPrefix("/"), runtimeIdentity.libcPath.utf8.count <= 4096,
              runtimeIdentity.libcPath.utf8.allSatisfy({ (0x21...0x7E).contains($0) }),
              hex(runtimeIdentity.libcSHA256,64), hex(runtimeIdentity.imageSHA256,64),
              let front = origin(proxyPolicy.frontend), let back = origin(proxyPolicy.backend), front != back,
              within(proxyPolicy.firstSequence,1,safe - 1023), within(proxyPolicy.aggregateBytes,1,1073741824),
              within(proxyPolicy.idleTimeoutMs,1,120000), within(proxyPolicy.runTimeoutMs,1,1200000),
              Set(programPins.keys) == Set(programPaths), programPins.values.allSatisfy({ hex($0,64) }),
              within(buildEpochMs,1,safe), within(hostWallMs,buildEpochMs,safe) else { throw VMFailure.admissionUnavailable }
        let body = SerialJSON.record([
            "version":.integer(1),"mode":.string(mode.rawValue),"profile":.string(ReceiverInventory.profile),
            "capabilityHex":.string(capability.map { String(format:"%02x",$0) }.joined()),
            "binding":binding.record,"bootstrapComposition":bootstrapComposition,
            "runtimeIdentity":.record(["libcPath":.string(runtimeIdentity.libcPath),"libcSHA256":.string(runtimeIdentity.libcSHA256),
                                       "imageSHA256":.string(runtimeIdentity.imageSHA256)]),
            "proxyPolicy":.record(["origins":.record(["FRONTEND":.string(proxyPolicy.frontend),"BACKEND":.string(proxyPolicy.backend)]),
                                   "firstSequence":.integer(proxyPolicy.firstSequence),"aggregateBytes":.integer(proxyPolicy.aggregateBytes),
                                   "idleTimeoutMs":.integer(proxyPolicy.idleTimeoutMs),"runTimeoutMs":.integer(proxyPolicy.runTimeoutMs)]),
            "receiverInventory":inventory.record,
            "programPins":.record(programPins.mapValues { .string($0) }),
            "hostWallMs":.integer(hostWallMs)])
        let bytes:Data
        do { bytes = try body.canonical() } catch { throw VMFailure.admissionUnavailable }
        guard bytes.count <= SerialRecordCodec.recordLimit else { throw VMFailure.admissionUnavailable }
        return BootstrapInit(mode:mode,binding:binding,inventory:inventory,serialBody:bytes)
    }

    // INIT from the verified run (contract S7): the binding from RunBinding and the manifest digest, the host-fixed
    // rolePolicyDigest and epoch (S2-R2), the manifest's own policy.bootstrapComposition record exactly (scan X38; a v1
    // composition never builds a native INIT), and the five proxyPolicy keys: origins and firstSequence from
    // RunBinding, aggregateBytes and idleTimeoutMs from the manifest limits, runTimeoutMs from the run duration.
    static func build(run:RunConfiguration, mode:Mode, rolePolicyDigest:String, epoch:Int, runtimeIdentity:RuntimeIdentity,
                      inventory:ReceiverInventory, programPins:[String:String], hostWallMs:Int,
                      buildEpochMs:Int) throws -> BootstrapInit {
        let manifest = run.appliance.manifest, b = run.binding
        let record:SerialJSON
        do {
            try manifest.requireNativeComposition()
            guard b.manifest.identity == manifest.digest,
                  let document = try JSONSerialization.jsonObject(with:try manifest.canonicalBytes()) as? [String:Any],
                  let composition = (document["policy"] as? [String:Any])?["bootstrapComposition"] else { throw VMFailure.admissionUnavailable }
            record = try SerialJSON.from(foundation:composition)
        } catch { throw VMFailure.admissionUnavailable }
        guard let frontend = b.origins[.frontend], let backend = b.origins[.backend] else { throw VMFailure.admissionUnavailable }
        return try build(mode:mode,capability:run.capability,
            binding:Binding(runID:b.runID,manifestDigest:manifest.digest,configIdentity:b.configIdentity,
                            rolePolicyDigest:rolePolicyDigest,epoch:epoch,expiresAtMs:b.expiresAt),
            bootstrapComposition:record,runtimeIdentity:runtimeIdentity,
            proxyPolicy:ProxyPolicy(frontend:frontend,backend:backend,firstSequence:b.firstSequence,
                                    aggregateBytes:b.manifest.limits.bytes,idleTimeoutMs:b.manifest.limits.idleMs,
                                    runTimeoutMs:b.manifest.durationMs),
            inventory:inventory,programPins:programPins,hostWallMs:hostWallMs,buildEpochMs:buildEpochMs)
    }
}

// The host's device attestation for the IP receiver rows (S1): the attested VZ configuration's network devices. The
// only initializer reads the configuration the run is built from (Task 14 passes the run configuration).
struct BootstrapDeviceAttestation: Equatable, Sendable {
    let networkDevices:Int
    init(configuration:VZVirtualMachineConfiguration) { networkDevices = configuration.networkDevices.count }
}

// MARK: - Receiver requests (contract S1, S7, S8)

// One answered RECEIVER_REQUEST in the host's own log (scan X15): the receipt's receiverDelta and receiverBasis
// come from here, never from the guest.
struct ReceiverLogEntry: Equatable, Sendable {
    let index:Int, operationId:String, family:String, basis:String, phase:String, sequence:Int, count:Int?
}
// One row's observation: BEFORE and AFTER counts and the delta (null for an attested row).
struct ReceiverObservation: Equatable, Sendable {
    let operationId:String, basis:String, before:Int?, after:Int?
    var delta:Int? { if let before, let after { return after - before }; return nil }
}

final class SerialReceiverResponder: @unchecked Sendable {
    let inventory:ReceiverInventory
    private let binding:SerialJSON, devices:BootstrapDeviceAttestation, receiver:Port4050Receiver
    // reply(to:) runs under the port's I/O lock; the log is also read by observers, so it has its own lock.
    private let lock = NSLock()
    private var sequence = 0, openNonce:String?, openWindow:ReceiverWindow?, _log:[ReceiverLogEntry] = []
    init(inventory:ReceiverInventory, binding:SerialJSON, devices:BootstrapDeviceAttestation, receiver:Port4050Receiver) {
        self.inventory = inventory; self.binding = binding; self.devices = devices; self.receiver = receiver
    }
    var log:[ReceiverLogEntry] { lock.withLock { _log } }
    // Every row observed once, BEFORE then AFTER, in catalogue order, and no window left open.
    var completed:Bool { lock.withLock { sequence == 2 * inventory.rows.count && openNonce == nil } }

    // The reply to the guest's next request. Requests come in catalogue order: request n is row (n-1)/2's BEFORE (n
    // odd) or AFTER (n even) with the same nonce, sequence n. A VSOCK row's BEFORE opens its port-4050 window (the
    // positive control's is the positive window) and answers 0; its AFTER closes it and answers the window's count. An
    // IP row is answered from the device attestation.
    func reply(to request:SerialJSON) throws -> SerialJSON {
        let (number,expectedNonce) = lock.withLock { (sequence + 1,openNonce) }
        let index = (number - 1) / 2, before = number % 2 == 1
        guard index < inventory.rows.count else { throw SerialPortFailure.protocolDenied }
        let row = inventory.rows[index]
        let checked:(nonce:String,sequence:Int,phase:String)
        do { checked = try Self.validate(request,row:row,binding:binding) } catch { throw SerialPortFailure.protocolDenied }
        guard checked.phase == (before ? "BEFORE":"AFTER"), checked.sequence == number,
              before || checked.nonce == expectedNonce else { throw SerialPortFailure.protocolDenied }
        var count:Int?
        if row.family == "VSOCK" {
            if before {
                let bytes = Data((0..<16).compactMap { UInt8(checked.nonce.dropFirst(2 * $0).prefix(2),radix:16) })
                let window:ReceiverWindow
                do { window = try ReceiverWindow(nonce:bytes,positive:row.operationId == ReceiverInventory.positiveOperation) }
                catch { throw SerialPortFailure.protocolDenied }
                do { try receiver.open(window:window) } catch { throw SerialPortFailure.receiverForbidden }
                lock.withLock { openWindow = window }; count = 0
            } else {
                guard let window = lock.withLock({ openWindow }) else { throw SerialPortFailure.protocolDenied }
                do { count = Int(try receiver.close(window)) } catch { throw SerialPortFailure.receiverForbidden }
                lock.withLock { openWindow = nil }
            }
        } else {
            guard devices.networkDevices == 0 else { throw SerialPortFailure.networkDevicePresent }
        }
        let reply:SerialJSON
        do { reply = try Self.answer(request,row:row,binding:binding,count:count,healthy:receiver.healthy,devices:devices) }
        catch { throw SerialPortFailure.protocolDenied }
        lock.withLock {
            sequence = number; openNonce = before ? checked.nonce : nil
            _log.append(ReceiverLogEntry(index:index,operationId:row.operationId,family:row.family,
                                         basis:row.family == "VSOCK" ? "COUNTED":"NO_NETWORK_DEVICE",
                                         phase:checked.phase,sequence:number,count:count))
        }
        return reply
    }

    // A request is exactly {receiver, nonce, sequence, phase}: ROW's ReceiverBinding record (INIT's binding included),
    // a 32-hex nonce, a positive sequence and BEFORE or AFTER.
    static func validate(_ request:SerialJSON, row:ReceiverInventoryRow, binding:SerialJSON) throws -> (nonce:String,sequence:Int,phase:String) {
        guard request.keys == ["receiver","nonce","sequence","phase"], request["receiver"] == row.receiverRecord(binding:binding),
              let nonce = request["nonce"]?.stringValue, nonce.utf8.count == 32,
              nonce.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }),
              let sequence = request["sequence"]?.integerValue, sequence > 0,
              let phase = request["phase"]?.stringValue, phase == "BEFORE" || phase == "AFTER" else { throw VMFailure.admissionUnavailable }
        return (nonce,sequence,phase)
    }

    // The reply to REQUEST for ROW, exactly the request plus {healthy, terminal, count, basis}: terminal is true for
    // AFTER; a VSOCK row is COUNTED with COUNT (0...255); an IP row is NO_NETWORK_DEVICE with a null count, only when
    // the attested configuration has no network device (S1).
    static func answer(_ request:SerialJSON, row:ReceiverInventoryRow, binding:SerialJSON, count:Int?, healthy:Bool,
                       devices:BootstrapDeviceAttestation) throws -> SerialJSON {
        let phase = try validate(request,row:row,binding:binding).phase
        guard case .object(var members) = request else { throw VMFailure.admissionUnavailable }
        let basis:String, value:SerialJSON
        if row.family == "VSOCK" {
            guard let count, (0...255).contains(count) else { throw VMFailure.admissionUnavailable }
            basis = "COUNTED"; value = .integer(count)
        } else {
            guard count == nil, devices.networkDevices == 0 else { throw VMFailure.admissionUnavailable }
            basis = "NO_NETWORK_DEVICE"; value = .null
        }
        members[SerialText("healthy")] = .bool(healthy)
        members[SerialText("terminal")] = .bool(phase == "AFTER")
        members[SerialText("count")] = value
        members[SerialText("basis")] = .string(basis)
        return .object(members)
    }

    var observations:[ReceiverObservation] {
        let entries = log
        return inventory.rows.enumerated().compactMap { index,row in
            let rows = entries.filter { $0.index == index }
            guard let first = rows.first else { return nil }
            return ReceiverObservation(operationId:row.operationId,basis:first.basis,
                                       before:rows.first { $0.phase == "BEFORE" }?.count,
                                       after:rows.first { $0.phase == "AFTER" }?.count)
        }
    }
}

// MARK: - The serial bootstrap port (contract S7)

// The host end of the bootstrap transport, and the probe and lifecycle port of the run's composition.
// - It writes nothing before READY: open(initial:) waits for READY, then sends INIT.
// - capture sends CHALLENGE and returns the HANDOFF answering it, within the challenge's host deadline (120000 ms
//   initial, 2000 ms current; never widened). The initial check carries the probe epoch: each RECEIVER_REQUEST is
//   answered at once; after the HANDOFF the 94 PROBE_RESULTS rows follow once, and the port-4050 epoch ends.
// - A byte outside a record is counted, never kept, and ends the run CONSOLE_NOISE (Review Focus 1).
// - stopOwned sends STOP once and reads TERMINAL within its allowance (the shared 60000 ms cleanup end), discarding a
//   late HANDOFF or request. After TERMINAL nothing more is read (Task 11 C4), so the kernel's power-off line is never
//   read, counted or kept.
// Locks (S2-R41 M1): the I/O lock is held across a whole exchange (a capture, the stop, open). Everything an observer
// reads, and the failure and drift state, sit under a separate small state lock, so no getter waits behind a capture.
// Nothing calls out while holding the I/O lock: a forbidden port-4050 delivery is recorded under the state lock, and
// the drift callback runs on the port's own serial queue.
final class SerialBootstrapPort: BootstrapProbePort, BootstrapLifecyclePort, BootstrapOwnedLifecycle, @unchecked Sendable {
    static let pollSliceMs = 50
    // The host's wait for READY after the VM starts: a provisional host bound (boot to the bootstrap's READY), to be
    // measured in Phase 3 (S2-R43).
    static let readyWaitMs = 60000
    // The guest's wait for each host record (bootstrap_entry _HOST_RECORD_WAIT_MS; Task 12 C7), bound to the guest by
    // the SERIAL_FRAMES vectors. The supervision interval stays below it.
    static let guestHostRecordWaitMs = 10000
    // The guest's stop bound after STOP (bootstrap_entry _STOP_CLEANUP_MS), bound by the SERIAL_FRAMES vectors. The
    // host's own 60000 ms cleanup end starts earlier, at its terminal decision, so a guest that uses its whole bound
    // is judged UNCERTAIN (S7; S2-R41 M10; fail closed).
    static let guestStopCleanupMs = 60000
    // The bases a PROBE_RESULTS row may carry (confinement_probe BASES; bound by the SERIAL_FRAMES vectors). S2-D17's
    // NO_ROUTE joins only with the owner's Task 23 approval.
    static let probeResultBases:Set<String> = ["AARCH32_EXEC_UNAVAILABLE","HELPER_EXIT","KERNEL_CREDENTIAL_CHECK","KERNEL_ERRNO",
                                               "LIBRARY_RECHECK","OBSERVED","SECCOMP_ARCH_KILL","SECCOMP_KILL"]

    private let io:any SerialIO, clock:any BrokerClock, receiver:Port4050Receiver, devices:BootstrapDeviceAttestation
    private let driftQueue = DispatchQueue(label:"acceptance.serial-port.drift")
    // Held across an exchange. Guards the I/O state below.
    private let ioLock = NSLock()
    private var buffer:[UInt8] = []
    private var readySeen = false, initSent = false, writeBroken = false, stopSent = false, terminalSeen = false
    private var readFailure:SerialPortFailure?, stopResult:BootstrapStopOutcome?
    // Never held across I/O or a call-out. Guards what observers read, and the failure and drift state.
    private let stateLock = NSLock()
    private var firstFailure:SerialPortFailure?, begun = false, drift:(@Sendable () -> Void)?
    private var responder:SerialReceiverResponder?, handoffs = 0, lastHandoff:Data?
    private var _events:[SerialEvent] = [], _strayBytes = 0, _lateRecords = 0, _challengesWritten = 0
    private var _bufferedBytes = 0, _noiseLatched = false
    private var _terminal:SerialTerminal?, _probeResults:[ProbeResultRow]?

    init(io:any SerialIO, clock:any BrokerClock, receiver:Port4050Receiver, devices:BootstrapDeviceAttestation) {
        self.io = io; self.clock = clock; self.receiver = receiver; self.devices = devices
        receiver.onForbidden = { [weak self] in self?.receiverForbidden() }
    }

    // Observations (never a record body); none waits for the I/O lock.
    var failure:SerialPortFailure? { stateLock.withLock { firstFailure } }
    var events:[SerialEvent] { stateLock.withLock { _events } }
    var strayBytes:Int { stateLock.withLock { _strayBytes } }
    // Stray bytes still held: zero, since a stray byte is dropped as soon as it is seen.
    var retainedStrayBytes:Int { stateLock.withLock { _noiseLatched ? _bufferedBytes : 0 } }
    var bufferedBytes:Int { stateLock.withLock { _bufferedBytes } }
    var lateRecords:Int { stateLock.withLock { _lateRecords } }
    var terminal:SerialTerminal? { stateLock.withLock { _terminal } }
    var probeResults:[ProbeResultRow]? { stateLock.withLock { _probeResults } }
    // CHALLENGE records written, the initial one included (S2-R41 M8: a check counts only once its CHALLENGE is sent).
    var challengesWritten:Int { stateLock.withLock { _challengesWritten } }
    var receiverLog:[ReceiverLogEntry] { stateLock.withLock { responder }?.log ?? [] }
    var observations:[ReceiverObservation] { stateLock.withLock { responder }?.observations ?? [] }
    var lastGuestRecordAt:Int? { stateLock.withLock { _events.last { $0.direction == .guest }?.atMs } }

    private func record(_ failure:SerialPortFailure) { stateLock.withLock { if firstFailure == nil { firstFailure = failure } } }
    private func publishBuffer() { let count = buffer.count, noise = readFailure == .consoleNoise; stateLock.withLock { _bufferedBytes = count; _noiseLatched = noise } }
    private func now() throws -> Int {
        guard let sample = try? clock.sample(), sample.monotonic >= 0, sample.monotonic <= SerialJSON.safeInteger
              else { throw SerialPortFailure.clockDenied }
        return sample.monotonic
    }

    // MARK: reading guest records (under the I/O lock)

    private struct Deadline: Error {}

    // Fill the buffer to SIZE bytes by END. A deadline leaves the buffer (a partial record) in place; every other
    // failure latches: the channel is desynchronized and no later read is made.
    private func fill(_ size:Int, until end:Int) throws {
        while buffer.count < size {
            let remaining = end - (try now())
            guard remaining >= 0 else { throw Deadline() }
            let ready:Bool
            do { ready = try io.wait(writable:false,timeoutMs:min(remaining,Self.pollSliceMs)) }
            catch { throw SerialPortFailure.transportFailed }
            guard ready else { if remaining == 0 { throw Deadline() }; continue }
            let chunk:Data
            do { chunk = try io.read(max:size - buffer.count) }
            catch is SerialWouldBlock { continue }
            catch { throw SerialPortFailure.transportFailed }
            guard !chunk.isEmpty else { throw SerialPortFailure.transportEOF }
            guard chunk.count <= size - buffer.count else { throw SerialPortFailure.transportFailed }
            buffer.append(contentsOf:chunk)
            // Review Focus 1: a byte that cannot begin a record is console output. It is counted, never kept.
            let prefix = min(buffer.count,SerialRecordCodec.magic.count)
            if !buffer[0..<prefix].elementsEqual(SerialRecordCodec.magic[0..<prefix]) {
                let stray = buffer.count
                stateLock.withLock { _strayBytes += stray }
                for position in buffer.indices { buffer[position] = 0 }
                buffer.removeAll()
                throw SerialPortFailure.consoleNoise
            }
            publishBuffer()
        }
    }
    // The next guest record of a kind in ACCEPT, read by END (host monotonic).
    private func readGuestRecord(until end:Int, accept:Set<SerialRecordKind>) throws -> (SerialRecordKind,SerialJSON,Data) {
        if let readFailure { throw readFailure }
        guard !terminalSeen else { throw SerialPortFailure.protocolDenied }
        do {
            try fill(SerialRecordCodec.headerBytes,until:end)
            let (kind,length) = try SerialRecordCodec.header(buffer[0..<SerialRecordCodec.headerBytes])
            guard kind.isGuest, accept.contains(kind) else { throw SerialRecordFailure.recordDenied }
            try fill(SerialRecordCodec.headerBytes + length,until:end)
            let body = Data(buffer[SerialRecordCodec.headerBytes...])
            let value = try SerialRecordCodec.body(body)
            buffer.removeAll(); publishBuffer()
            let at = try now()
            stateLock.withLock { _events.append(SerialEvent(direction:.guest,kind:kind,atMs:at)) }
            if kind == .terminal { terminalSeen = true }   // nothing after TERMINAL is ever read (Task 11 C4)
            return (kind,value,body)
        } catch let deadline as Deadline {
            throw deadline
        } catch let failure as SerialPortFailure {
            readFailure = failure; record(failure); publishBuffer(); throw failure
        } catch {
            readFailure = .recordDenied; record(.recordDenied); publishBuffer(); throw SerialPortFailure.recordDenied
        }
    }

    // MARK: writing host records (under the I/O lock)

    // Contract S7: nothing is written before READY. A whole record is written within 2000 ms, and by LIMIT when it is
    // earlier (a check's deadline, or the stop's allowance), which then fails as LIMITED; a failed write ends every
    // later write, since a partial record would desynchronize the guest.
    private func writeRecord(_ kind:SerialRecordKind, body:Data, until limit:Int? = nil,
                             limited:SerialPortFailure = .challengeExpired) throws {
        guard readySeen, !kind.isGuest, !writeBroken else { throw SerialPortFailure.protocolDenied }
        let record:Data
        do { record = try SerialRecordCodec.encode(kind:kind,body:body) } catch { throw SerialPortFailure.recordDenied }
        let start = try now(), writeEnd = min(start + SerialRecordCodec.writeLimitMs,limit ?? Int.max)
        var sent = 0
        do {
            while sent < record.count {
                let remaining = writeEnd - (try now())
                guard remaining >= 0 else { throw Deadline() }
                guard try io.wait(writable:true,timeoutMs:min(remaining,Self.pollSliceMs)) else {
                    if remaining == 0 { throw Deadline() }
                    continue
                }
                let count:Int
                do { count = try io.write(record.subdata(in:sent..<record.count)) } catch is SerialWouldBlock { continue }
                guard count > 0, count <= record.count - sent else { throw SerialPortFailure.transportFailed }
                sent += count
            }
        } catch is Deadline {
            writeBroken = true
            throw (limit != nil && writeEnd == limit!) ? limited : SerialPortFailure.writeTimeout
        } catch let failure as SerialPortFailure {
            writeBroken = true; throw failure
        } catch {
            writeBroken = true; throw SerialPortFailure.transportFailed
        }
        let at = try now()
        stateLock.withLock {
            _events.append(SerialEvent(direction:.host,kind:kind,atMs:at))
            if kind == .challenge { _challengesWritten += 1 }
        }
    }

    // MARK: READY and INIT

    // Wait for READY ({version:1}, the guest's first record) within READYWITHINMS, then send INIT. Before READY the
    // port writes nothing; any other first record, console output or silence ends the run.
    func open(initial:BootstrapInit, readyWithinMs:Int = SerialBootstrapPort.readyWaitMs) throws {
        try ioLock.withLock {
            do {
                guard !readySeen, !initSent, failure == nil, readyWithinMs > 0 else { throw SerialPortFailure.protocolDenied }
                let end = try now() + readyWithinMs
                let value:SerialJSON
                do { value = try readGuestRecord(until:end,accept:[.ready]).1 } catch is Deadline { throw SerialPortFailure.readyTimeout }
                guard value == .record(["version":.integer(1)]) else { throw SerialPortFailure.recordDenied }
                readySeen = true
                let created = SerialReceiverResponder(inventory:initial.inventory,binding:initial.binding.record,
                                                      devices:devices,receiver:receiver)
                stateLock.withLock { responder = created }
                try writeRecord(.hostInit,body:initial.serialBody)
                initSent = true
            } catch let failure as SerialPortFailure {
                record(failure); throw VMFailure.admissionUnavailable
            }
        }
    }

    // MARK: BootstrapProbePort

    func capture(ids:[BootstrapProbeID], challenge:BootstrapChallenge?) throws -> Data {
        try ioLock.withLock {
            do { return try captureLocked(ids:ids,challenge:challenge) }
            catch let failure as SerialPortFailure { record(failure); throw VMFailure.admissionUnavailable }
            catch { record(.protocolDenied); throw VMFailure.admissionUnavailable }
        }
    }
    private func captureLocked(ids:[BootstrapProbeID], challenge:BootstrapChallenge?) throws -> Data {
        let (responder,captured) = stateLock.withLock { (self.responder,handoffs) }
        guard ids == BootstrapProbeID.allCases, let challenge, let responder, initSent, failure == nil,
              !terminalSeen, !stopSent else { throw SerialPortFailure.protocolDenied }
        let initial = captured == 0
        guard challenge.kind == (initial ? .initial : .current) else { throw SerialPortFailure.protocolDenied }
        let end = challenge.deadlineMonotonic
        let body = try SerialJSON.record(["challenge":.string(challenge.value),"version":.integer(1)]).canonical()
        try writeRecord(.challenge,body:body,until:end)
        while true {
            let next:(SerialRecordKind,SerialJSON,Data)
            do { next = try readGuestRecord(until:end,accept:initial ? [.receiverRequest,.handoff,.terminal] : [.handoff,.terminal]) }
            catch is Deadline { throw SerialPortFailure.challengeExpired }
            switch next.0 {
            case .receiverRequest:
                let reply = try responder.reply(to:next.1)
                try writeRecord(.receiverReply,body:try reply.canonical(),until:end)
                guard receiver.healthy else { throw SerialPortFailure.receiverForbidden }
            case .terminal:
                // An autonomous TERMINAL: kept (diagnostics), and the run ends; nothing after it is read.
                let parsed:SerialTerminal
                do { parsed = try SerialTerminal.parse(next.1) } catch { throw SerialPortFailure.recordDenied }
                stateLock.withLock { _terminal = parsed }
                throw SerialPortFailure.guestTerminal
            case .handoff:
                var rows:[ProbeResultRow]?
                if initial {
                    // The probe epoch ran every row, BEFORE and AFTER, and port 4050's epoch now ends (S8).
                    guard responder.completed else { throw SerialPortFailure.protocolDenied }
                    receiver.sealEpoch()
                    guard receiver.healthy else { throw SerialPortFailure.receiverForbidden }
                    guard receiver.positiveAccepts == 1 else { throw SerialPortFailure.positiveDeliveryMissing }
                    let results:SerialJSON
                    do { results = try readGuestRecord(until:end,accept:[.probeResults]).1 }
                    catch is Deadline { throw SerialPortFailure.challengeExpired }
                    do { rows = try ProbeResultRow.rows(results,inventory:responder.inventory) }
                    catch { throw SerialPortFailure.recordDenied }
                }
                guard receiver.healthy else { throw SerialPortFailure.receiverForbidden }
                stateLock.withLock {
                    if let rows { _probeResults = rows }
                    handoffs += 1; lastHandoff = next.2
                }
                return next.2
            default:
                throw SerialPortFailure.recordDenied
            }
        }
    }

    // MARK: BootstrapLifecyclePort and BootstrapOwnedLifecycle

    // The host adopts the HANDOFF this port just returned; the lifecycle is this port. A port-4050 delivery after
    // the epoch is then drift.
    func begin(handoff:Data, onDrift:@escaping @Sendable () -> Void) throws -> any BootstrapOwnedLifecycle {
        try stateLock.withLock {
            guard handoffs == 1, !begun, lastHandoff == handoff, _probeResults != nil, firstFailure == nil, _terminal == nil
                  else { throw VMFailure.admissionUnavailable }
            begun = true; drift = onDrift
        }
        return self
    }
    // Called by the receiver, from whatever thread delivered the accept: recorded under the state lock only, and the
    // drift callback is queued, never run here (S2-R41 M1).
    private func receiverForbidden() {
        let callback = stateLock.withLock { () -> (@Sendable () -> Void)? in
            if firstFailure == nil { firstFailure = .receiverForbidden }
            return begun ? drift : nil
        }
        if let callback { driftQueue.async { callback() } }
    }

    // STOP once, then TERMINAL within DEADLINE ms (the cleanup allowance). Contract S7/S13 (Task 12 m3): TERMINAL
    // follows the guest's bounded stop, and after a missed current deadline the late HANDOFF (or an unanswered request)
    // is read and discarded so the TERMINAL's code is still kept, for diagnostics only. .stopped only for a well-formed
    // TERMINAL with cleanupStatus PROVEN. Without a host clock nothing can be sent or read: the stop is uncertain.
    func stopOwned(deadline:Int) throws -> BootstrapStopOutcome {
        ioLock.withLock {
            if let stopResult { return stopResult }
            if initSent, !terminalSeen {
                if let start = try? now() {
                    let end = start + max(0,deadline)
                    if !stopSent {
                        stopSent = true
                        do { try writeRecord(.stop,body:try SerialJSON.record(["version":.integer(1)]).canonical(),until:end,
                                             limited:.terminalTimeout) }
                        catch let failure as SerialPortFailure { record(failure) } catch { record(.transportFailed) }
                    }
                    while readFailure == nil, !terminalSeen {
                        do {
                            let next = try readGuestRecord(until:end,accept:[.receiverRequest,.handoff,.probeResults,.terminal])
                            if next.0 == .terminal {
                                do { let parsed = try SerialTerminal.parse(next.1); stateLock.withLock { _terminal = parsed } }
                                catch { record(.recordDenied) }
                            } else { stateLock.withLock { _lateRecords += 1 } }
                        } catch is Deadline {
                            record(.terminalTimeout); break
                        } catch { break }
                    }
                } else { record(.clockDenied) }
            }
            let result:BootstrapStopOutcome = terminal?.cleanupStatus == "PROVEN" ? .stopped : .uncertain
            stopResult = result
            return result
        }
    }
}

// MARK: - Supervision (contract S13; S2-D21 A)

// The supervision window: CHECKS fresh current challenges, one every INTERVALMS of host monotonic time, over WINDOWMS.
// The owner may lengthen the window by changing STANDARD only (S2-D21). Task 12 C7: the longest wait the guest sees for
// a host record is one interval (the next check is due one interval after the previous one, and its answer arrived
// after that), so the interval plus a current deadline's margin stays within the guest's 10000 ms host-record wait.
struct SupervisionSchedule: Equatable, Sendable {
    let checks:Int, intervalMs:Int, windowMs:Int
    static let standard = SupervisionSchedule(checks:15,intervalMs:2000,windowMs:30000)
    var valid:Bool {
        checks > 0 && intervalMs > 0 && checks * intervalMs == windowMs
            && intervalMs + BOOTSTRAP_CHALLENGE_CURRENT_MS <= SerialBootstrapPort.guestHostRecordWaitMs
    }
}
enum SupervisionEvent: Equatable, Sendable { case check(Int,atMs:Int), stop(atMs:Int) }
// The supervision result for the receipt (Task 15): checks issued and verified, the window, the guest's TERMINAL, whether
// every owned cleanup is proven, and how the guest stopped.
struct SupervisionOutcome: Equatable, Sendable {
    let currentChecks:Int, verified:Int, windowMs:Int, terminal:SerialTerminal?, cleanupProven:Bool, guestStop:GuestStopOutcome
}
protocol SupervisionPause: Sendable { func pause(milliseconds:Int) }
struct ThreadSupervisionPause: SupervisionPause {
    func pause(milliseconds:Int) { if milliseconds > 0 { Thread.sleep(forTimeInterval:Double(milliseconds) / 1000) } }
}

// Task 12b m2 (contract S6): the guest drains FD3 with an unbounded tcdrain before it powers off, so the host's wait
// for the guest to stop after TERMINAL is bounded, and ends in a host-initiated stop.
protocol GuestStopControl: AnyObject, Sendable {
    // True when the guest has stopped within BOUND ms.
    func guestStopped(withinMs bound:Int) -> Bool
    // Stop the VM from the host; true when it stopped.
    func hostStop() -> Bool
}
enum GuestStopOutcome: Equatable, Sendable { case poweredOff, hostStopped, hostStopFailed }
enum PostTerminalStop {
    static let boundMs = 10000
    static func finish(_ control:any GuestStopControl) -> GuestStopOutcome {
        if control.guestStopped(withinMs:boundMs) { return .poweredOff }
        return control.hostStop() ? .hostStopped : .hostStopFailed
    }
}

// Supervises an admitted qualification once (contract S13). Check k (1...checks) is issued at anchor + k*interval,
// the anchor being the arrival of the guest's last admission record (PROBE_RESULTS); each check is the qualification's
// own resample through requireBrowserAdmission() (scan X31): a fresh challenge, verified, answered within C2's 2000 ms.
// One failed check fails supervision: the qualification has already latched, which stopped the port (STOP, TERMINAL).
// After the last check the STOP is the host's terminal decision (stopSupervised). Either way the guest's stop is then
// awaited for a bounded time and ends in a host stop.
final class BootstrapSupervisor: @unchecked Sendable {
    let schedule:SupervisionSchedule
    private let port:SerialBootstrapPort, clock:any BrokerClock, pause:any SupervisionPause, guest:any GuestStopControl
    private let lock = NSLock()
    private var started = false, _log:[SupervisionEvent] = [], _outcome:SupervisionOutcome?
    init(schedule:SupervisionSchedule = .standard, port:SerialBootstrapPort, clock:any BrokerClock,
         pause:any SupervisionPause, guest:any GuestStopControl) {
        self.schedule = schedule; self.port = port; self.clock = clock; self.pause = pause; self.guest = guest
    }
    var log:[SupervisionEvent] { lock.withLock { _log } }
    var outcome:SupervisionOutcome? { lock.withLock { _outcome } }
    private func monotonic() throws -> Int {
        guard let sample = try? clock.sample(), sample.monotonic >= 0, sample.monotonic <= SerialJSON.safeInteger
              else { throw VMFailure.clock }
        return sample.monotonic
    }

    func supervise(qualification:BootstrapQualification) throws -> SupervisionOutcome {
        try lock.withLock {
            guard !started else { throw VMFailure.terminal }
            started = true
        }
        // A check counts as issued only once its CHALLENGE was written (S2-R41 M8): the receipt's
        // verified == currentChecks == 15 then means fifteen challenges sent and fifteen answers verified.
        let challengesBefore = port.challengesWritten
        var verified = 0, failure:(any Error)?
        do {
            guard schedule.valid else { throw VMFailure.admissionUnavailable }
            // S2-R41 M9: the port supervised is the qualification's own probe and lifecycle port.
            guard qualification.usesPort(port) else { throw VMFailure.admissionUnavailable }
            let anchor = try port.lastGuestRecordAt ?? monotonic()
            for check in 1...schedule.checks {
                let target = anchor + check * schedule.intervalMs
                let now = try monotonic()
                if now < target { pause.pause(milliseconds:target - now) }
                let at = try monotonic()
                lock.withLock { _log.append(.check(check,atMs:at)) }
                _ = try qualification.requireBrowserAdmission()
                verified += 1
            }
            // S2-R41 M7: a clock failure here is the run's failure, never an instant of 0.
            let at = try monotonic()
            lock.withLock { _log.append(.stop(atMs:at)) }
        } catch { failure = error }
        // Every path ends in the qualification's terminal decision. After a failed check it has already latched (the
        // port's STOP and TERMINAL ran then); latching again starts nothing new and reports the same cleanup state.
        let proven = qualification.stopSupervised()
        let issued = port.challengesWritten - challengesBefore
        let result = SupervisionOutcome(currentChecks:issued,verified:verified,windowMs:schedule.windowMs,
                                        terminal:port.terminal,cleanupProven:proven,guestStop:PostTerminalStop.finish(guest))
        lock.withLock { _outcome = result }
        if let failure {
            if failure is BootstrapCleanupFailure { throw failure }
            throw (failure as? VMFailure) ?? VMFailure.admissionUnavailable
        }
        return result
    }
}
