import Foundation

// Stage 2 Task 13 (contract S7): the canonical JSON body rule of the serial records, split from BootstrapSerial.swift
// unchanged (S2-R41 M5).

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
