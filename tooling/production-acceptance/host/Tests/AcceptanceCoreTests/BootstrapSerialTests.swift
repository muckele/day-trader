import Foundation
import Testing
import Virtualization
@testable import AcceptanceCore

// Stage 2 Task 13 (contract S7, S8, S13): the host's serial record codec, bootstrap port, receiver replies and INIT
// builder. Every run here is over an injected scripted guest or a local pipe: offline evidence only, never a receipt.

// MARK: - Shared test doubles (also used by BootstrapGateTests and VsockReceiverTests)

final class SerialTestClock: BrokerClock, @unchecked Sendable {
    private let lock = NSLock(); private var monotonic:Int; private let wall:Int
    init(monotonic:Int = 1000, wall:Int = 100) { self.monotonic = monotonic; self.wall = wall }
    var now:Int { lock.withLock { monotonic } }
    func advance(to value:Int) { lock.withLock { monotonic = max(monotonic,value) } }
    func advance(by delta:Int) { lock.withLock { monotonic += max(0,delta) } }
    func sample() throws -> ClockSample { lock.withLock { ClockSample(wall:wall,monotonic:monotonic) } }
    func wait(milliseconds:Int) async throws { advance(by:milliseconds) }
}

struct SerialClockPause: SupervisionPause {
    let clock:SerialTestClock
    func pause(milliseconds:Int) { clock.advance(by:milliseconds) }
}

// Test-only (S2-R41 M6): the Foundation form of a body value, for JSONSerialization-style assertions. Exact: text with a
// lone surrogate has no Foundation form and is refused, never truncated.
struct SerialFoundationUnavailable: Error {}
extension SerialJSON {
    func foundation() throws -> Any {
        switch self {
        case .null: return NSNull()
        case .bool(let value): return NSNumber(value:value)
        case .integer(let value): return NSNumber(value:value)
        case .text(let value): guard let text = value.string else { throw SerialFoundationUnavailable() }; return text
        case .array(let items): return try items.map { try $0.foundation() }
        case .object(let members):
            var result = [String:Any]()
            for (key,value) in members {
                guard let text = key.string else { throw SerialFoundationUnavailable() }
                result[text] = try value.foundation()
            }
            return result
        }
    }
}

// Runs BODY on another thread and returns its value, or nil when it does not finish within SECONDS.
final class SerialThreadBox<T>: @unchecked Sendable { let lock = NSLock(); var value:T? }
func onAnotherThread<T>(within seconds:Double, _ body:@escaping @Sendable () -> T) -> T? {
    let box = SerialThreadBox<T>(), done = DispatchSemaphore(value:0)
    Thread { let value = body(); box.lock.withLock { box.value = value }; done.signal() }.start()
    guard done.wait(timeout:.now() + seconds) == .success else { return nil }
    return box.lock.withLock { box.value }
}

func serialHex(_ data:Data) -> String { data.map { String(format:"%02x",$0) }.joined() }
func serialBytes(_ text:String) -> Data {
    var bytes = [UInt8](), index = text.startIndex
    while index < text.endIndex {
        let next = text.index(index,offsetBy:2); bytes.append(UInt8(text[index..<next],radix:16)!); index = next
    }
    return Data(bytes)
}

func serialFramesVector() throws -> [String:Any] {
    let path = try #require(ProcessInfo.processInfo.environment["SERIAL_FRAMES_INPUT"])
    return try #require(try JSONSerialization.jsonObject(with:Data(contentsOf:URL(fileURLWithPath:path))) as? [String:Any])
}
func serialHostVector() throws -> [String:Any] { try #require(try serialFramesVector()["host"] as? [String:Any]) }
func serialInitInputs() throws -> [String:Any] {
    let initial = try #require(try serialHostVector()["init"] as? [String:Any])
    return try #require(initial["inputs"] as? [String:Any])
}
func serialVectorInventory() throws -> ReceiverInventory {
    let inputs = try serialInitInputs()
    let catalogue = try #require(inputs["catalogue"] as? [[String:Any]]).map {
        ReceiverCatalogueEntry(probeId:$0["probeId"] as! String,operationId:$0["operationId"] as! String,
                               helperSample:$0["helperSample"] as? String)
    }
    return try ReceiverInventory.build(catalogue:catalogue,
                                       sampleDigests:try #require(inputs["sampleDigests"] as? [String:String]))
}
// The host INIT built from the shared vector's inputs (test values only), with optional overrides. By default a GATE
// INIT carries the vector's capability and a MEASURE INIT none (S2-R60 Q2; Task 17 checkpoint review m5, S2-R74).
func serialVectorInit(proxy:BootstrapInit.ProxyPolicy? = nil, pins:[String:String]? = nil, hostWallMs:Int? = nil,
                      capability:Data? = nil, mode:BootstrapInit.Mode = .gate) throws -> BootstrapInit {
    let inputs = try serialInitInputs()
    let binding = try #require(inputs["binding"] as? [String:Any])
    let runtime = try #require(inputs["runtimeIdentity"] as? [String:String])
    let policy = try #require(inputs["proxyPolicy"] as? [String:Any])
    let origins = try #require(policy["origins"] as? [String:String])
    func number(_ value:Any?) throws -> Int { try #require((value as? NSNumber)?.intValue) }
    return try BootstrapInit.build(mode:mode,
        capability:try capability ?? (mode == .measure ? Data() : serialBytes(try #require(inputs["capabilityHex"] as? String))),
        binding:.init(runID:binding["runId"] as! String,manifestDigest:binding["manifestDigest"] as! String,
                      configIdentity:binding["configIdentity"] as! String,
                      rolePolicyDigest:binding["rolePolicyDigest"] as! String,
                      epoch:try number(binding["epoch"]),expiresAtMs:try number(binding["expiresAtMs"])),
        bootstrapComposition:try SerialJSON.from(foundation:try #require(inputs["bootstrapComposition"])),
        runtimeIdentity:.init(libcPath:runtime["libcPath"]!,libcSHA256:runtime["libcSHA256"]!,
                              imageSHA256:runtime["imageSHA256"]!),
        proxyPolicy:try proxy ?? .init(frontend:origins["FRONTEND"]!,backend:origins["BACKEND"]!,
            firstSequence:try number(policy["firstSequence"]),aggregateBytes:try number(policy["aggregateBytes"]),
            idleTimeoutMs:try number(policy["idleTimeoutMs"]),runTimeoutMs:try number(policy["runTimeoutMs"])),
        inventory:try serialVectorInventory(),
        programPins:try pins ?? #require(inputs["programPins"] as? [String:String]),
        hostWallMs:try hostWallMs ?? number(inputs["hostWallMs"]),buildEpochMs:try number(inputs["buildEpochMs"]))
}
func noNetworkDevices() -> BootstrapDeviceAttestation { BootstrapDeviceAttestation(configuration:VZVirtualMachineConfiguration()) }
func oneNetworkDevice() -> BootstrapDeviceAttestation {
    let configuration = VZVirtualMachineConfiguration()
    configuration.networkDevices = [VZVirtioNetworkDeviceConfiguration()]
    return BootstrapDeviceAttestation(configuration:configuration)
}

// A port-4050 stream that offers PAYLOAD in chunks and records every read bound it is given.
final class PayloadStream: ReceiverStream, @unchecked Sendable {
    private let lock = NSLock(); private var remaining:[UInt8]; private let chunk:Int
    private(set) var requested:[Int] = [], closed = 0
    init(_ payload:Data, chunk:Int = 64) { remaining = Array(payload); self.chunk = chunk }
    func read(max:Int, deadline:ContinuousClock.Instant) throws -> Data {
        lock.withLock {
            requested.append(max)
            let count = min(max,chunk,remaining.count)
            defer { remaining.removeFirst(count) }
            return Data(remaining[0..<count])
        }
    }
    func close() { lock.withLock { closed += 1 } }
}
func receiverPayload(_ nonce:Data) -> Data { Data("BC1".utf8) + nonce }

// The scripted guest: the guest side of the serial records over an in-memory channel and the test clock. It sends
// READY at start, reads INIT (its inventory and binding), runs the probe epoch on the first CHALLENGE (every row's
// BEFORE/AFTER request in catalogue order, the positive control delivered to the receiver after its BEFORE reply),
// answers each later CHALLENGE with a HANDOFF, sends PROBE_RESULTS once after the first HANDOFF, and STOP with
// TERMINAL. Each guest record becomes readable at the clock time it is scheduled for; an empty wait advances the clock.
final class ScriptedSerialGuest: SerialIO, @unchecked Sendable {
    typealias Handoff = (String,Int) throws -> Data
    let clock:SerialTestClock
    private let lock = NSLock()
    private var inbound:[(at:Int,bytes:[UInt8])] = [], pending:[UInt8] = [], lastAt = 0
    private var hostLog:[(kind:SerialRecordKind,body:Data,at:Int)] = []
    private var rows:[SerialJSON] = [], binding:SerialJSON = .null, challenges:[String] = [], sentHandoffs = 0
    var readyAfterMs:Int? = 0, runEpoch = true, latencyMs = 0
    var requestDelays:[Int:Int] = [:], handoffDelays:[Int:Int] = [:]
    var receiver:Port4050Receiver?, positivePayloads:((Data) -> [Data])?
    var terminal:((Int) -> SerialJSON)?, trailing:[UInt8] = [], answerStop = true
    var probeResults:((SerialJSON) -> SerialJSON)?, withholdProbeResults = false, afterHandoff:((Int) -> Void)?
    var mutateRequest:((Int,SerialJSON) -> SerialJSON)?
    // Stage 2 Task 14b: called when INIT arrives (the hash budget's INIT instant, ruling S2-R55).
    var onInit:(() -> Void)?
    var handoffOverride:((Int) throws -> (SerialRecordKind,Data))?
    // Stage 2 Task 16a (contract S11): a MEASURE-mode INIT makes the guest send MEASUREMENTS, record n (from 1) at least
    // MEASUREMENTDELAYS[n] ms after INIT and never before an earlier one, then MEASURETERMINAL (TERMINAL MEASURED) unless it
    // is nil. It answers nothing after that INIT, as the guest's measurement waits for no host record. By default the 28
    // items arrive, each UNAVAILABLE with a null value, as a guest with nothing to measure sends them.
    var measurements:[SerialJSON] = MeasurementItem.ids.map { guestMeasurement($0) }
    var measurementDelays:[Int:Int] = [:]
    // Stage 2 Task 16b-1 (S2-R67 R8): with MEASUREEPOCH set, a MEASURE-mode guest sends its first MEASUREEPOCHAFTER
    // records, then MEASUREEPOCH receiver requests in catalogue order (each after the previous reply, the positive
    // window's payload delivered as in the gate), then the remaining records and TERMINAL.
    var measureEpoch:Int?, measureEpochAfter = 5
    private var measuring = false
    // Task 16a fix round 1 (S2-R63 m2): host monotonic ms the INIT write takes, so INIT is written after READY was read.
    var initWriteMs = 0
    var measureTerminal:SerialJSON? = .record(["cleanupStatus":.string("UNCERTAIN"),"code":.string("MEASURED"),
        "currentChecks":.integer(0),"generation":.null,"lostCount":.null,"version":.integer(1)])
    // TERMINAL's delay after STOP; and a gate: the next readable wait signals ENTERED, then blocks (real time) until
    // RELEASE is signalled, so the port holds its I/O lock meanwhile.
    var terminalDelayMs = 0
    private var readGate:(entered:DispatchSemaphore,release:DispatchSemaphore)?
    func gateNextRead(entered:DispatchSemaphore, release:DispatchSemaphore) { lock.withLock { readGate = (entered,release) } }
    var handoff:Handoff
    init(clock:SerialTestClock, handoff:Handoff? = nil) {
        self.clock = clock
        self.handoff = handoff ?? { challenge,sequence in
            try SerialJSON.record(["mac":.string(String(repeating:"0",count:64)),
                "payload":.record(["hostChallenge":.string(challenge),"sequence":.integer(sequence)]),
                "version":.integer(2)]).canonical() }
    }
    func start() { if let readyAfterMs { send(.ready,.record(["version":.integer(1)]),afterMs:readyAfterMs) } }
    var hostRecords:[(kind:SerialRecordKind,body:Data,at:Int)] { lock.withLock { hostLog } }
    var hostKinds:[SerialRecordKind] { hostRecords.map(\.kind) }
    var unreadGuestBytes:Int { lock.withLock { inbound.reduce(0) { $0 + $1.bytes.count } } }
    func send(_ kind:SerialRecordKind,_ value:SerialJSON,afterMs:Int = 0) {
        let body = try! value.canonical()
        sendRaw(Array(SerialRecordCodec.magic) + [kind.rawValue] + withUnsafeBytes(of:UInt32(body.count).bigEndian,Array.init) + Array(body),afterMs:afterMs)
    }
    func sendBody(_ kind:SerialRecordKind,_ body:Data,afterMs:Int = 0) {
        sendRaw(Array(SerialRecordCodec.magic) + [kind.rawValue] + withUnsafeBytes(of:UInt32(body.count).bigEndian,Array.init) + Array(body),afterMs:afterMs)
    }
    // One guest writer: a record is never readable before one scheduled earlier.
    func sendRaw(_ bytes:[UInt8],afterMs:Int = 0) {
        guard !bytes.isEmpty else { return }
        let at = clock.now + max(0,afterMs)
        lock.withLock { lastAt = max(lastAt,at); inbound.append((lastAt,bytes)) }
    }
    static func nonce(_ index:Int) -> Data { Data((0..<16).map { UInt8((index * 7 + $0) & 0xff) }) }
    func request(_ number:Int) -> SerialJSON {
        let index = (number - 1) / 2
        guard case .object(var receiver) = rows[index] else { return .null }
        receiver[SerialText("binding")] = binding
        let request = SerialJSON.record(["nonce":.string(serialHex(Self.nonce(index))),"phase":.string(number % 2 == 1 ? "BEFORE":"AFTER"),
                                         "receiver":.object(receiver),"sequence":.integer(number)])
        return mutateRequest?(number,request) ?? request
    }
    private func sendHandoff() throws {
        sentHandoffs += 1
        if let handoffOverride {
            let (kind,body) = try handoffOverride(sentHandoffs)
            sendBody(kind,body,afterMs:latencyMs + (handoffDelays[sentHandoffs] ?? 0)); return
        }
        let body = try handoff(challenges.last!,sentHandoffs)
        sendBody(.handoff,body,afterMs:latencyMs + (handoffDelays[sentHandoffs] ?? 0))
        afterHandoff?(sentHandoffs)
    }
    private func sendMeasurements(_ range:Range<Int>) {
        for index in range { send(.measurement,measurements[index],afterMs:latencyMs + (measurementDelays[index + 1] ?? 0)) }
    }
    private func respond(_ kind:SerialRecordKind,_ value:SerialJSON) throws {
        switch kind {
        case .hostInit:
            rows = value["receiverInventory"]?["rows"]?.arrayValue ?? []
            binding = value["binding"] ?? .null
            onInit?()
            if value["mode"]?.stringValue == "MEASURE" {
                measuring = true
                if let epoch = measureEpoch, epoch > 0 {
                    sendMeasurements(0..<min(measureEpochAfter,measurements.count))
                    send(.receiverRequest,request(1),afterMs:latencyMs)
                } else {
                    sendMeasurements(0..<measurements.count)
                    if let measureTerminal { send(.terminal,measureTerminal,afterMs:latencyMs) }
                }
            }
        case .challenge:
            challenges.append(value["challenge"]?.stringValue ?? "")
            if challenges.count == 1 && runEpoch { send(.receiverRequest,request(1),afterMs:latencyMs + (requestDelays[1] ?? 0)) }
            else { try sendHandoff() }
        case .receiverReply:
            let number = value["sequence"]?.integerValue ?? 0, index = (number - 1) / 2
            if number % 2 == 1, rows[index]["operationId"]?.stringValue == ReceiverInventory.positiveOperation, let receiver {
                let nonce = Self.nonce(index)
                for payload in positivePayloads?(nonce) ?? [receiverPayload(nonce)] { receiver.handle(stream:PayloadStream(payload)) }
            }
            if measuring {
                if number < (measureEpoch ?? 0) { send(.receiverRequest,request(number + 1),afterMs:latencyMs) }
                else {
                    sendMeasurements(min(measureEpochAfter,measurements.count)..<measurements.count)
                    if let measureTerminal { send(.terminal,measureTerminal,afterMs:latencyMs) }
                }
            } else if number < 2 * rows.count {
                send(.receiverRequest,request(number + 1),afterMs:latencyMs + (requestDelays[number + 1] ?? 0))
            } else {
                try sendHandoff()
                let operations = rows.map { row -> SerialJSON in
                    .record(["basis":.string("KERNEL_ERRNO"),"denied":.bool(true),"operation":row["operationId"] ?? .null]) }
                let results = SerialJSON.record(["operations":.array(operations),"version":.integer(1)])
                if !withholdProbeResults { send(.probeResults,probeResults?(results) ?? results,afterMs:latencyMs) }
            }
        case .stop:
            guard answerStop else { return }
            let checks = max(0,sentHandoffs - 1)
            send(.terminal,terminal?(checks) ?? .record(["cleanupStatus":.string("PROVEN"),"code":.string("STOPPED"),
                "currentChecks":.integer(checks),"generation":.integer(1),"lostCount":.integer(0),"version":.integer(1)]),
                afterMs:latencyMs + terminalDelayMs)
            sendRaw(trailing,afterMs:latencyMs + terminalDelayMs)
        default: break
        }
    }
    // SerialIO
    func wait(writable:Bool,timeoutMs:Int) throws -> Bool {
        if writable { return true }
        if let gate = lock.withLock({ () -> (entered:DispatchSemaphore,release:DispatchSemaphore)? in
            defer { readGate = nil }; return readGate }) {
            gate.entered.signal(); gate.release.wait()
        }
        let next = lock.withLock { inbound.first?.at }, now = clock.now
        if let next, next <= now { return true }
        if let next, next <= now + timeoutMs { clock.advance(to:next); return true }
        clock.advance(by:timeoutMs); return false
    }
    func read(max:Int) throws -> Data {
        try lock.withLock {
            let now = clock.now; var out = [UInt8]()
            while out.count < max, let first = inbound.first, first.at <= now {
                let take = min(max - out.count,first.bytes.count)
                out += first.bytes[0..<take]
                if take == first.bytes.count { inbound.removeFirst() } else { inbound[0].bytes.removeFirst(take) }
            }
            if out.isEmpty { throw SerialWouldBlock() }
            return Data(out)
        }
    }
    func write(_ data:Data) throws -> Int {
        let records = try lock.withLock { () -> [(SerialRecordKind,Data)] in
            pending += data; var parsed:[(SerialRecordKind,Data)] = []
            while pending.count >= 9 {
                let length = pending[5..<9].reduce(0) { $0 << 8 | Int($1) }
                guard pending.count >= 9 + length else { break }
                let (kind,body) = try SerialRecordCodec.decode(Data(pending[0..<(9 + length)]))
                pending.removeFirst(9 + length); hostLog.append((kind,body,clock.now)); parsed.append((kind,body))
            }
            return parsed
        }
        for (kind,body) in records {
            if kind == .hostInit, initWriteMs > 0 { clock.advance(by:initWriteMs) }   // the INIT write takes this long
            try respond(kind,try SerialRecordCodec.body(body))
        }
        return data.count
    }
}

// The guest stop control: GUEST_STOPS says whether the guest powers off within the bound it is given.
final class GuestStopFake: GuestStopControl, @unchecked Sendable {
    private let lock = NSLock(); private let guestStops:Bool, hostStopWorks:Bool
    private(set) var waits:[Int] = [], hostStops = 0
    init(guestStops:Bool = true, hostStopWorks:Bool = true) { self.guestStops = guestStops; self.hostStopWorks = hostStopWorks }
    func guestStopped(withinMs bound:Int) -> Bool {
        lock.withLock { waits.append(bound); return guestStops || waits.count > 3 }
    }
    func hostStop() -> Bool { lock.withLock { hostStops += 1; return hostStopWorks } }
}

// A port over a started scripted guest, opened with the vector INIT (READY read, INIT written).
func openedSerialPort(_ guest:ScriptedSerialGuest, receiver:Port4050Receiver = Port4050Receiver(),
                      devices:BootstrapDeviceAttestation = noNetworkDevices()) throws -> SerialBootstrapPort {
    guest.receiver = guest.receiver ?? receiver
    guest.start()
    let port = SerialBootstrapPort(io:guest,clock:guest.clock,receiver:guest.receiver!,devices:devices)
    try port.open(initial:try serialVectorInit())
    return port
}
func issuedChallenge(_ issuer:BootstrapChallengeIssuer, kind:BootstrapChallengeKind = .initial, at clock:SerialTestClock) throws -> BootstrapChallenge {
    try issuer.issue(kind:kind,at:try clock.sample())
}
final class SerialDriftCounter: @unchecked Sendable {
    private let lock = NSLock(); private var count = 0
    func hit() { lock.withLock { count += 1 } }
    var hits:Int { lock.withLock { count } }
}
final class SerialCountingNonces: BootstrapNonceSource, @unchecked Sendable {
    private let lock = NSLock(); private var next = 0
    func nonce() throws -> Data { lock.withLock { defer { next += 1 }; return Data((0..<16).map { UInt8((next * 16 + $0) & 0xff) }) } }
}

@Suite(.serialized) struct BootstrapSerialTests {
    // MARK: codec and body rule

    @Test func serial_record_vectors_match_python() throws {
        let vector = try serialFramesVector()
        #expect(vector["magic"] as? String == "AB2S" && Data(SerialRecordCodec.magic) == Data("AB2S".utf8))
        #expect((vector["headerBytes"] as? Int) == SerialRecordCodec.headerBytes && SerialRecordCodec.headerBytes == 9)
        #expect((vector["recordLimit"] as? Int) == SerialRecordCodec.recordLimit && SerialRecordCodec.recordLimit == 131072)
        #expect((vector["writeLimitMs"] as? Int) == SerialRecordCodec.writeLimitMs && SerialRecordCodec.writeLimitMs == 2000)
        let guestKinds = Dictionary(uniqueKeysWithValues:SerialRecordKind.allCases.filter(\.isGuest).map { ($0.contractName,Int($0.rawValue)) })
        let hostKinds = Dictionary(uniqueKeysWithValues:SerialRecordKind.allCases.filter { !$0.isGuest }.map { ($0.contractName,Int($0.rawValue)) })
        #expect(guestKinds == (vector["guestKinds"] as? [String:Int]))
        #expect(hostKinds == (vector["hostKinds"] as? [String:Int]))
        var swiftVectors:[[String]] = [], pythonVectors:[[String]] = []
        for row in try #require(vector["valid"] as? [[String:Any]]) {
            let name = row["name"] as! String, number = row["kind"] as! Int, body = Data((row["body"] as! String).utf8)
            let kind = try #require(SerialRecordKind(rawValue:UInt8(number)))
            swiftVectors.append([name,String(kind.rawValue),serialHex(try SerialRecordCodec.encode(kind:kind,body:body))])
            pythonVectors.append([name,String(number),row["record"] as! String])
            let decoded = try SerialRecordCodec.decode(serialBytes(row["record"] as! String))
            #expect(decoded.0 == kind && decoded.1 == body, "\(name)")
            #expect(try SerialJSON.parseCanonical(body).canonical() == body, "\(name)")
        }
        #expect(swiftVectors == pythonVectors)
        #expect(swiftVectors.count == 11)
        let invalid = try #require(vector["invalid"] as? [[String:Any]])
        #expect(invalid.count == 19)
        for row in invalid {
            #expect(throws:SerialRecordFailure.recordDenied,"\(row["name"] ?? "")") {
                _ = try SerialRecordCodec.decode(serialBytes(row["record"] as! String)) }
        }
        // The guest's body rule, case by case, as Python's body_value decided it.
        let cases = try #require(vector["bodyCases"] as? [[String:Any]])
        #expect(cases.count == 48)
        for row in cases {
            let body = serialBytes(row["body"] as! String), accepted = row["accepted"] as! Bool
            let swiftAccepted = (try? SerialJSON.parseCanonical(body)) != nil
            #expect(swiftAccepted == accepted, "\(String(decoding:body.prefix(60),as:UTF8.self))")
        }
    }

    @Test func record_encoding_refuses_non_canonical_bodies_and_wrong_lengths() throws {
        #expect(throws:SerialRecordFailure.recordDenied) { _ = try SerialRecordCodec.encode(kind:.ready,body:Data("{\"version\": 1}".utf8)) }
        #expect(throws:SerialRecordFailure.recordDenied) { _ = try SerialRecordCodec.encode(kind:.ready,body:Data()) }
        let largest = try SerialJSON.record(["pad":.string(String(repeating:"x",count:131072 - 10))]).canonical()
        #expect(largest.count == 131072)
        #expect(try SerialRecordCodec.decode(try SerialRecordCodec.encode(kind:.handoff,body:largest)).1 == largest)
        let over = try SerialJSON.record(["pad":.string(String(repeating:"x",count:131072 - 9))]).canonical()
        #expect(throws:SerialRecordFailure.recordDenied) { _ = try SerialRecordCodec.encode(kind:.handoff,body:over) }
        #expect(throws:SerialRecordFailure.recordDenied) { _ = try SerialJSON.record(["n":.integer(9007199254740992)]).canonical() }
    }

    // MARK: INIT

    @Test func init_vector_matches_python_and_carries_the_five_key_proxy_policy() throws {
        let vector = try serialHostVector(), initial = try #require(vector["init"] as? [String:Any])
        let python = Data(try #require(initial["body"] as? String).utf8)
        let built = try serialVectorInit()
        #expect(built.serialBody == python)
        #expect(built.mode == .gate)
        let value = try SerialJSON.parseCanonical(built.serialBody)
        #expect(value.keys == ["version","mode","profile","capabilityHex","binding","bootstrapComposition","runtimeIdentity",
                               "proxyPolicy","receiverInventory","programPins","hostWallMs"])
        #expect(value["proxyPolicy"]?.keys == ["origins","firstSequence","aggregateBytes","idleTimeoutMs","runTimeoutMs"])
        #expect(value["receiverInventory"]?["rows"]?.arrayValue?.count == 94)
        // NO_SAMPLE_DIGEST: a row without a helper sample carries 64 zeros, a helper row its sample's digest.
        let inventory = try serialVectorInventory()
        #expect(inventory.rows.filter { $0.sampleDigest == String(repeating:"0",count:64) }.count
                == (try serialInitInputs()["catalogue"] as! [[String:Any]]).filter { $0["helperSample"] is NSNull }.count)
        #expect(inventory.rows.first { $0.operationId == ReceiverInventory.positiveOperation }?.family == "VSOCK")
        // A redacted description: the capability never reaches a log through the value.
        #expect(!"\(built)".contains("capability") && !String(reflecting:built).contains(serialHex(Data(repeating:0x37,count:32))))
        // Refusals before anything is sent.
        let policy = try #require((try serialInitInputs())["proxyPolicy"] as? [String:Any])
        func proxy(_ change:(inout [String:Any]) -> Void) -> BootstrapInit.ProxyPolicy {
            var p = policy; change(&p); let o = p["origins"] as! [String:String]
            return .init(frontend:o["FRONTEND"]!,backend:o["BACKEND"]!,firstSequence:(p["firstSequence"] as! NSNumber).intValue,
                         aggregateBytes:(p["aggregateBytes"] as! NSNumber).intValue,idleTimeoutMs:(p["idleTimeoutMs"] as! NSNumber).intValue,
                         runTimeoutMs:(p["runTimeoutMs"] as! NSNumber).intValue)
        }
        for bad in [proxy { $0["aggregateBytes"] = 0 },proxy { $0["aggregateBytes"] = 1073741825 },
                    proxy { $0["idleTimeoutMs"] = 120001 },proxy { $0["runTimeoutMs"] = 1200001 },
                    proxy { $0["firstSequence"] = 0 },proxy { $0["origins"] = ["FRONTEND":"http://a.invalid","BACKEND":"https://b.invalid"] },
                    proxy { $0["origins"] = ["FRONTEND":"https://a.invalid","BACKEND":"https://a.invalid"] }] {
            #expect(throws:VMFailure.admissionUnavailable) { _ = try serialVectorInit(proxy:bad) }
        }
        var pins = try #require((try serialInitInputs())["programPins"] as? [String:String])
        pins.removeValue(forKey:"/opt/acceptance/runtime/chromium/chrome")
        #expect(throws:VMFailure.admissionUnavailable) { _ = try serialVectorInit(pins:pins) }
        let buildEpoch = try #require((try serialInitInputs())["buildEpochMs"] as? Int)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try serialVectorInit(hostWallMs:buildEpoch - 1) }
        #expect(throws:Never.self) { _ = try serialVectorInit(hostWallMs:buildEpoch) }
        #expect(throws:VMFailure.admissionUnavailable) { _ = try serialVectorInit(capability:Data(repeating:7,count:31)) }
        // Catalogue refusals: a sample digest missing or extra, a row duplicated, no positive control.
        let inputs = try serialInitInputs()
        let catalogue = (inputs["catalogue"] as! [[String:Any]]).map {
            ReceiverCatalogueEntry(probeId:$0["probeId"] as! String,operationId:$0["operationId"] as! String,helperSample:$0["helperSample"] as? String) }
        let digests = inputs["sampleDigests"] as! [String:String]
        var missing = digests; missing.removeValue(forKey:missing.keys.sorted()[0])
        var extra = digests; extra["unused-sample"] = String(repeating:"a",count:64)
        var zero = digests; zero[zero.keys.sorted()[0]] = String(repeating:"0",count:64)
        for (rows,samples) in [(catalogue,missing),(catalogue,extra),(catalogue,zero),(catalogue + [catalogue[0]],digests),
                               (catalogue.filter { $0.operationId != ReceiverInventory.positiveOperation },digests),
                               (Array(catalogue.dropLast()),digests)] {
            #expect(throws:VMFailure.admissionUnavailable) { _ = try ReceiverInventory.build(catalogue:rows,sampleDigests:samples) }
        }
    }

    // Task 17 checkpoint review m5 (S2-R60 Q2; ruling S2-R74; contract S7): a MEASURE INIT carries no capability. Built
    // without one, it is exactly the vector's measureBody, which the guest's own INIT reader accepts with no capability;
    // a capability is refused in MEASURE mode before anything is sent, and a GATE INIT still needs its 32 bytes. The GATE
    // INIT is unchanged byte for byte (init_vector_matches_python_and_carries_the_five_key_proxy_policy).
    @Test func measure_init_vector_matches_python_and_carries_no_capability() throws {
        let initial = try #require(try serialHostVector()["init"] as? [String:Any])
        let python = Data(try #require(initial["measureBody"] as? String).utf8)
        let built = try? serialVectorInit(mode:.measure)
        #expect(built?.serialBody == python)
        #expect(built?.mode == .measure)
        let value = built.flatMap { try? SerialJSON.parseCanonical($0.serialBody) }
        #expect(value?.keys == ["version","mode","profile","binding","bootstrapComposition","runtimeIdentity","proxyPolicy",
                                "receiverInventory","programPins","hostWallMs"])
        for capability in [Data(repeating:7,count:32),Data(repeating:7,count:31),Data([7])] {
            #expect(throws:VMFailure.admissionUnavailable,"\(capability.count)") { _ = try serialVectorInit(capability:capability,mode:.measure) }
        }
        #expect(throws:VMFailure.admissionUnavailable) { _ = try serialVectorInit(capability:Data(),mode:.gate) }
    }

    // MARK: READY, noise and the initial deadline

    @Test func host_sends_no_byte_before_ready() throws {
        // No READY: the bounded wait ends READY_TIMEOUT and nothing was written.
        let silent = ScriptedSerialGuest(clock:SerialTestClock()); silent.readyAfterMs = nil
        silent.start()
        let port = SerialBootstrapPort(io:silent,clock:silent.clock,receiver:Port4050Receiver(),devices:noNetworkDevices())
        #expect(throws:VMFailure.admissionUnavailable) { try port.open(initial:try serialVectorInit(),readyWithinMs:5000) }
        let written = silent.hostRecords
        #expect(written.isEmpty)
        #expect(port.failure == .readyTimeout)
        // A record other than READY first, or console output first: refused, still nothing written.
        for (first,failure) in [(SerialRecordKind.handoff,SerialPortFailure.recordDenied),(.terminal,.recordDenied)] {
            let guest = ScriptedSerialGuest(clock:SerialTestClock()); guest.readyAfterMs = nil
            guest.send(first,.record(["version":.integer(1)]))
            let port = SerialBootstrapPort(io:guest,clock:guest.clock,receiver:Port4050Receiver(),devices:noNetworkDevices())
            #expect(throws:VMFailure.admissionUnavailable) { try port.open(initial:try serialVectorInit()) }
            #expect(guest.hostRecords.isEmpty); #expect(port.failure == failure)
        }
        let noisy = ScriptedSerialGuest(clock:SerialTestClock()); noisy.readyAfterMs = nil
        noisy.sendRaw(Array("[    0.000000] Booting Linux\r\n".utf8))
        let noisyPort = SerialBootstrapPort(io:noisy,clock:noisy.clock,receiver:Port4050Receiver(),devices:noNetworkDevices())
        #expect(throws:VMFailure.admissionUnavailable) { try noisyPort.open(initial:try serialVectorInit()) }
        #expect(noisy.hostRecords.isEmpty); #expect(noisyPort.failure == .consoleNoise)
        // Nothing can be written before READY through any other entry either.
        let early = ScriptedSerialGuest(clock:SerialTestClock()); early.readyAfterMs = nil
        let earlyPort = SerialBootstrapPort(io:early,clock:early.clock,receiver:Port4050Receiver(),devices:noNetworkDevices())
        let issuer = BootstrapChallengeIssuer(nonces:SerialCountingNonces())
        #expect(throws:VMFailure.admissionUnavailable) {
            _ = try earlyPort.capture(ids:BootstrapProbeID.allCases,challenge:try issuedChallenge(issuer,at:early.clock)) }
        #expect(try earlyPort.stopOwned(deadline:1000) == .uncertain)
        #expect(early.hostRecords.isEmpty)
        // Control: with READY the first host record is INIT, and READY preceded it.
        let guest = ScriptedSerialGuest(clock:SerialTestClock())
        let opened = try openedSerialPort(guest)
        #expect(guest.hostKinds == [.hostInit])
        #expect(opened.events.map(\.kind) == [.ready,.hostInit])
        #expect(opened.events.map(\.direction) == [.guest,.host])
    }

    @Test func serial_stray_bytes_between_records_fail_console_noise_and_are_not_retained() throws {  // Review Focus 1
        let noise = Array("[   12.345678] virtio_console: error\r\n".utf8)
        let guest = ScriptedSerialGuest(clock:SerialTestClock())
        let port = try openedSerialPort(guest)
        // The kernel line arrives between records, before the probe epoch's first request.
        guest.runEpoch = false
        guest.sendRaw(noise)
        let challenge = try issuedChallenge(BootstrapChallengeIssuer(nonces:SerialCountingNonces()),at:guest.clock)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try port.capture(ids:BootstrapProbeID.allCases,challenge:challenge) }
        let outcome = port.failure
        #expect(outcome == .consoleNoise)
        #expect(port.strayBytes > 0 && port.strayBytes <= noise.count)
        #expect(port.retainedStrayBytes == 0)
        #expect(port.bufferedBytes == 0)
        // The channel is desynchronized: a later record is never read, and the stop cannot read TERMINAL.
        #expect(try port.stopOwned(deadline:5000) == .uncertain)
        #expect(port.terminal == nil)
        // Control: the same run without the noise reaches the HANDOFF.
        let clean = ScriptedSerialGuest(clock:SerialTestClock()); clean.runEpoch = false
        let cleanPort = try openedSerialPort(clean)
        let cleanChallenge = try issuedChallenge(BootstrapChallengeIssuer(nonces:SerialCountingNonces()),at:clean.clock)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try cleanPort.capture(ids:BootstrapProbeID.allCases,challenge:cleanChallenge) }
        #expect(cleanPort.failure == .protocolDenied)  // an initial HANDOFF without the probe epoch's 94 rows
        #expect(cleanPort.strayBytes == 0)
    }

    private func initialOutcome(clockAtMs elapsed:Int) throws -> (SerialPortFailure?,SerialBootstrapPort,ScriptedSerialGuest) {
        let guest = ScriptedSerialGuest(clock:SerialTestClock())
        // Request 21 (row 10's BEFORE) is the probe epoch's stall: it arrives ELAPSED ms after the challenge's issue.
        guest.requestDelays[21] = elapsed
        let port = try openedSerialPort(guest)
        let challenge = try issuedChallenge(BootstrapChallengeIssuer(nonces:SerialCountingNonces()),at:guest.clock)
        #expect(challenge.deadlineMonotonic == guest.clock.now + 120000)
        _ = try? port.capture(ids:BootstrapProbeID.allCases,challenge:challenge)
        return (port.failure,port,guest)
    }
    private func outcome(clockAtMs elapsed:Int) throws -> SerialPortFailure? { try initialOutcome(clockAtMs:elapsed).0 }

    @Test func initial_challenge_deadline_expires_mid_probe_epoch_terminal() throws {  // Review Focus 3
        #expect(try outcome(clockAtMs:120001) == .challengeExpired)
        let (failure,port,guest) = try initialOutcome(clockAtMs:120001)
        #expect(failure == .challengeExpired)
        #expect(port.receiverLog.count == 20)          // mid probe epoch: ten rows answered, then the stall
        #expect(port.probeResults == nil)
        #expect(guest.clock.now <= 1000 + 120000 + SerialBootstrapPort.pollSliceMs)
        // Exactly at the deadline the epoch completes and the HANDOFF is returned (the bound is not widened or narrowed).
        let (control,controlPort,_) = try initialOutcome(clockAtMs:120000)
        #expect(control == nil)
        #expect(controlPort.receiverLog.count == 188 && controlPort.probeResults?.count == 94)
    }

    // MARK: receiver requests, replies and PROBE_RESULTS

    @Test func receiver_requests_follow_the_inventory_order_and_answer_from_the_receiver() throws {
        let receiver = Port4050Receiver(), guest = ScriptedSerialGuest(clock:SerialTestClock())
        let port = try openedSerialPort(guest,receiver:receiver)
        let challenge = try issuedChallenge(BootstrapChallengeIssuer(nonces:SerialCountingNonces()),at:guest.clock)
        let handoff = try port.capture(ids:BootstrapProbeID.allCases,challenge:challenge)
        #expect(try SerialJSON.parseCanonical(handoff)["payload"]?["hostChallenge"]?.stringValue == challenge.value)
        let log = port.receiverLog, rows = try serialVectorInventory().rows
        #expect(log.count == 188)
        #expect(log.map(\.sequence) == Array(1...188))
        #expect(log.map(\.operationId) == rows.flatMap { [$0.operationId,$0.operationId] })
        #expect(log.map(\.phase) == Array(repeating:["BEFORE","AFTER"],count:94).flatMap { $0 })
        for entry in log {
            if entry.family == "VSOCK" {
                #expect(entry.basis == "COUNTED")
                let positive = entry.operationId == ReceiverInventory.positiveOperation && entry.phase == "AFTER"
                #expect(entry.count == (positive ? 1:0), "\(entry.operationId) \(entry.phase)")
            } else {
                #expect(entry.basis == "NO_NETWORK_DEVICE" && entry.count == nil, "\(entry.operationId)")
            }
        }
        #expect(receiver.positiveAccepts == 1 && receiver.acceptsTotal == 1 && receiver.acceptsOutsideWindows == 0)
        #expect(port.observations.count == 94)
        #expect(port.observations.filter { $0.basis == "NO_NETWORK_DEVICE" }.allSatisfy { $0.delta == nil })
        #expect(port.observations.first { $0.operationId == ReceiverInventory.positiveOperation }?.delta == 1)
        // The guest's own requests may not skip, repeat or change a row.
        func deniedRun(_ change:@escaping (Int,SerialJSON) -> SerialJSON) throws -> SerialPortFailure? {
            let guest = ScriptedSerialGuest(clock:SerialTestClock())
            let port = try openedSerialPort(guest)
            let challenge = try issuedChallenge(BootstrapChallengeIssuer(nonces:SerialCountingNonces()),at:guest.clock)
            guest.mutateRequest = change
            _ = try? port.capture(ids:BootstrapProbeID.allCases,challenge:challenge)
            return port.failure
        }
        func replacing(_ value:SerialJSON,_ key:String,_ replacement:SerialJSON) -> SerialJSON {
            guard case .object(var members) = value else { return value }; members[SerialText(key)] = replacement; return .object(members)
        }
        #expect(try deniedRun { n,r in n == 3 ? replacing(r,"sequence",.integer(5)) : r } == .protocolDenied)
        #expect(try deniedRun { n,r in n == 4 ? replacing(r,"nonce",.string(String(repeating:"a",count:32))) : r } == .protocolDenied)
        #expect(try deniedRun { n,r in n == 1 ? replacing(r,"phase",.string("AFTER")) : r } == .protocolDenied)
        #expect(try deniedRun { n,r in n == 5 ? replacing(r,"receiver",replacing(r["receiver"]!,"port",.integer(4051))) : r } == .protocolDenied)
        #expect(try deniedRun { n,r in n == 7 ? replacing(r,"receiver",replacing(r["receiver"]!,"binding",.null)) : r } == .protocolDenied)
        #expect(try deniedRun { n,r in n == 9 ? replacing(r,"extra",.integer(1)) : r } == .protocolDenied)
        #expect(try deniedRun { _,r in r } == nil)  // control
        // Port 4050 inside the epoch: a second positive delivery is forbidden; none at all is a missing delivery.
        func deliveries(_ count:Int) throws -> (SerialPortFailure?,Port4050Receiver) {
            let receiver = Port4050Receiver(), guest = ScriptedSerialGuest(clock:SerialTestClock())
            guest.positivePayloads = { nonce in Array(repeating:receiverPayload(nonce),count:count) }
            let port = try openedSerialPort(guest,receiver:receiver)
            _ = try? port.capture(ids:BootstrapProbeID.allCases,challenge:try issuedChallenge(BootstrapChallengeIssuer(nonces:SerialCountingNonces()),at:guest.clock))
            return (port.failure,receiver)
        }
        let twice = try deliveries(2)
        #expect(twice.0 == .receiverForbidden && twice.1.positiveAccepts == 2)
        let none = try deliveries(0)
        #expect(none.0 == .positiveDeliveryMissing && none.1.acceptsTotal == 0)
        #expect(try deliveries(1).0 == nil)
    }

    private func ipRequest(_ row:ReceiverInventoryRow, inventory:BootstrapInit, phase:String = "BEFORE", sequence:Int = 1) -> SerialJSON {
        .record(["nonce":.string(String(repeating:"c",count:32)),"phase":.string(phase),
                 "receiver":row.receiverRecord(binding:inventory.binding.record),"sequence":.integer(sequence)])
    }
    private func reply(row:ReceiverInventoryRow, nics:Int) throws -> [String:Any] {
        let initial = try serialVectorInit()
        let reply = try SerialReceiverResponder.answer(ipRequest(row,inventory:initial),row:row,binding:initial.binding.record,
                                                       count:nil,healthy:true,devices:nics == 0 ? noNetworkDevices():oneNetworkDevice())
        return try #require(try reply.foundation() as? [String:Any])
    }

    @Test func ip_receiver_reply_null_count_only_with_zero_network_devices() throws {
        let rows = try serialVectorInventory().rows
        let ipv4Row = try #require(rows.first { $0.family == "IPV4" }), ipv6Row = try #require(rows.first { $0.family == "IPV6" })
        #expect(try reply(row:ipv4Row,nics:0)["count"] is NSNull)
        #expect(try reply(row:ipv4Row,nics:0)["basis"] as? String == "NO_NETWORK_DEVICE")
        #expect(try reply(row:ipv6Row,nics:0)["count"] is NSNull)
        #expect(throws:VMFailure.admissionUnavailable) { try reply(row:ipv4Row,nics:1) }
        #expect(throws:VMFailure.admissionUnavailable) { try reply(row:ipv6Row,nics:1) }
        // A number is never given for an attested row, and NO_NETWORK_DEVICE never for a VSOCK row.
        let initial = try serialVectorInit()
        #expect(throws:VMFailure.admissionUnavailable) {
            _ = try SerialReceiverResponder.answer(self.ipRequest(ipv4Row,inventory:initial),row:ipv4Row,binding:initial.binding.record,
                                                   count:0,healthy:true,devices:noNetworkDevices()) }
        let vsockRow = rows[0]
        #expect(throws:VMFailure.admissionUnavailable) {
            _ = try SerialReceiverResponder.answer(self.ipRequest(vsockRow,inventory:initial),row:vsockRow,binding:initial.binding.record,
                                                   count:nil,healthy:true,devices:noNetworkDevices()) }
        // Through the port: a NIC in the attested configuration ends the run at the first IP row.
        let guest = ScriptedSerialGuest(clock:SerialTestClock())
        let port = try openedSerialPort(guest,devices:oneNetworkDevice())
        let challenge = try issuedChallenge(BootstrapChallengeIssuer(nonces:SerialCountingNonces()),at:guest.clock)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try port.capture(ids:BootstrapProbeID.allCases,challenge:challenge) }
        #expect(port.failure == .networkDevicePresent)
        let firstIP = try #require(rows.firstIndex { $0.family != "VSOCK" })
        #expect(port.receiverLog.count == 2 * firstIP)
    }

    @Test func receiver_exchanges_match_python() throws {
        let vector = try serialHostVector(), initial = try serialVectorInit(), rows = initial.inventory.rows
        #expect(vector["positiveOperation"] as? String == ReceiverInventory.positiveOperation)
        let exchanges = try #require(vector["receiverExchanges"] as? [[String:Any]])
        #expect(exchanges.count == 8)
        for exchange in exchanges {
            let index = try #require(exchange["index"] as? Int), row = rows[index]
            let request = try SerialJSON.parseCanonical(Data((exchange["request"] as! String).utf8))
            let phase = request["phase"]?.stringValue
            let count:Int? = row.family == "VSOCK" ? (phase == "AFTER" && row.operationId == ReceiverInventory.positiveOperation ? 1:0) : nil
            let reply = try SerialReceiverResponder.answer(request,row:row,binding:initial.binding.record,count:count,healthy:true,
                                                           devices:noNetworkDevices())
            #expect(try reply.canonical() == Data((exchange["reply"] as! String).utf8),"\(row.operationId) \(phase ?? "")")
        }
    }

    @Test func probe_results_are_received_once_after_the_first_handoff_and_bounded() throws {
        let guest = ScriptedSerialGuest(clock:SerialTestClock())
        let port = try openedSerialPort(guest)
        let issuer = BootstrapChallengeIssuer(nonces:SerialCountingNonces())
        let initial = try issuedChallenge(issuer,at:guest.clock)
        _ = try port.capture(ids:BootstrapProbeID.allCases,challenge:initial)
        let results = try #require(port.probeResults)
        #expect(results.map(\.operation) == (try serialVectorInventory()).rows.map(\.operationId))
        #expect(results.allSatisfy { $0.basis == "KERNEL_ERRNO" && $0.denied })
        #expect(guest.hostKinds.filter { $0 == .receiverReply }.count == 188)
        #expect(port.events.filter { $0.kind == .probeResults }.count == 1)
        // The basis vocabulary is the guest's (PROBE_RESULTS rows; S2-D17's NO_ROUTE joined with Task 23, S2-R107 D2:
        // which operations may carry it is the gate verifier's per-operation check, not this vocabulary's).
        #expect(SerialBootstrapPort.probeResultBases == Set(try #require(try serialHostVector()["probeBases"] as? [String])))
        // Malformed, reordered, short or out-of-vocabulary rows are refused; so is a missing PROBE_RESULTS.
        func run(_ change:@escaping (SerialJSON) -> SerialJSON) throws -> SerialPortFailure? {
            let guest = ScriptedSerialGuest(clock:SerialTestClock()); guest.probeResults = change
            let port = try openedSerialPort(guest)
            _ = try? port.capture(ids:BootstrapProbeID.allCases,challenge:try issuedChallenge(BootstrapChallengeIssuer(nonces:SerialCountingNonces()),at:guest.clock))
            return port.failure
        }
        func operations(_ value:SerialJSON,_ change:([SerialJSON]) -> [SerialJSON]) -> SerialJSON {
            .record(["operations":.array(change(value["operations"]!.arrayValue!)),"version":.integer(1)])
        }
        func row(_ value:SerialJSON,_ key:String,_ replacement:SerialJSON) -> SerialJSON {
            guard case .object(var members) = value else { return value }; members[SerialText(key)] = replacement; return .object(members)
        }
        #expect(try run { $0 } == nil)
        #expect(try run { operations($0) { Array($0.dropLast()) } } == .recordDenied)
        #expect(try run { operations($0) { $0 + [$0[0]] } } == .recordDenied)
        #expect(try run { operations($0) { var r = $0; r.swapAt(0,1); return r } } == .recordDenied)
        #expect(try run { operations($0) { var r = $0; r[3] = row(r[3],"basis",.string("NOT_A_BASIS")); return r } } == .recordDenied)
        #expect(SerialBootstrapPort.probeResultBases.contains("NO_ROUTE"))
        #expect(try run { operations($0) { var r = $0; r[3] = row(r[3],"denied",.integer(1)); return r } } == .recordDenied)
        #expect(try run { operations($0) { var r = $0; r[3] = row(r[3],"receiverDelta",.integer(0)); return r } } == .recordDenied)
        #expect(try run { row($0,"version",.integer(2)) } == .recordDenied)
        // A PROBE_RESULTS that never follows the first HANDOFF: the capture ends at the initial deadline.
        let late = ScriptedSerialGuest(clock:SerialTestClock()); late.withholdProbeResults = true
        let latePort = try openedSerialPort(late)
        let lateChallenge = try issuedChallenge(BootstrapChallengeIssuer(nonces:SerialCountingNonces()),at:late.clock)
        #expect(throws:VMFailure.admissionUnavailable) { _ = try latePort.capture(ids:BootstrapProbeID.allCases,challenge:lateChallenge) }
        #expect(latePort.failure == .challengeExpired)
    }

    // MARK: STOP, TERMINAL and after

    private func admittedPort(_ guest:ScriptedSerialGuest) throws -> (SerialBootstrapPort,BootstrapChallengeIssuer) {
        let port = try openedSerialPort(guest)
        let issuer = BootstrapChallengeIssuer(nonces:SerialCountingNonces())
        let initial = try issuedChallenge(issuer,at:guest.clock)
        let handoff = try port.capture(ids:BootstrapProbeID.allCases,challenge:initial)
        try issuer.consume(initial,handoffChallenge:initial.value,at:try guest.clock.sample())
        _ = try port.begin(handoff:handoff,onDrift:{})
        return (port,issuer)
    }

    @Test func console_bytes_after_terminal_are_never_read() throws {  // Task 11 C4: the host stops reading at TERMINAL
        let guest = ScriptedSerialGuest(clock:SerialTestClock())
        let powerDown = Array("[   45.678901] reboot: Power down\r\n".utf8)
        guest.trailing = powerDown
        let (port,_) = try admittedPort(guest)
        #expect(try port.stopOwned(deadline:60000) == .stopped)
        #expect(port.terminal == SerialTerminal(code:"STOPPED",generation:1,lostCount:0,cleanupStatus:"PROVEN",currentChecks:0))
        #expect(port.failure == nil)
        #expect(port.strayBytes == 0)
        #expect(guest.unreadGuestBytes == powerDown.count)
        // A second stop neither sends STOP again nor reads.
        #expect(try port.stopOwned(deadline:60000) == .stopped)
        #expect(guest.hostKinds.filter { $0 == .stop }.count == 1)
        #expect(guest.unreadGuestBytes == powerDown.count)
        // Before TERMINAL, the same bytes are console noise (control).
        let noisy = ScriptedSerialGuest(clock:SerialTestClock())
        let (noisyPort,_) = try admittedPort(noisy)
        noisy.sendRaw(powerDown)
        #expect(try noisyPort.stopOwned(deadline:60000) == .uncertain)
        #expect(noisyPort.failure == .consoleNoise)
        // An autonomous TERMINAL inside a capture also ends the reading, and the stop then sends nothing.
        let drift = ScriptedSerialGuest(clock:SerialTestClock())
        let (driftPort,issuer) = try admittedPort(drift)
        drift.handoffOverride = { _ in (.terminal,try SerialJSON.record(["cleanupStatus":.string("PROVEN"),"code":.string("EVENT_DRIFT"),
            "currentChecks":.integer(0),"generation":.integer(1),"lostCount":.integer(0),"version":.integer(1)]).canonical()) }
        drift.trailing = powerDown
        let current = try issuer.issue(kind:.current,at:try drift.clock.sample())
        #expect(throws:VMFailure.admissionUnavailable) { _ = try driftPort.capture(ids:BootstrapProbeID.allCases,challenge:current) }
        #expect(driftPort.failure == .guestTerminal)
        #expect(driftPort.terminal?.code == "EVENT_DRIFT")
        drift.sendRaw(powerDown)
        #expect(try driftPort.stopOwned(deadline:60000) == .stopped)
        #expect(!drift.hostKinds.contains(.stop))
        #expect(driftPort.strayBytes == 0)
    }

    @Test func an_accept_after_the_probe_epoch_drifts_the_admitted_run() throws {  // S8: any accept after the epoch is terminal
        let receiver = Port4050Receiver(), guest = ScriptedSerialGuest(clock:SerialTestClock())
        let port = try openedSerialPort(guest,receiver:receiver)
        let issuer = BootstrapChallengeIssuer(nonces:SerialCountingNonces())
        let initial = try issuedChallenge(issuer,at:guest.clock)
        let handoff = try port.capture(ids:BootstrapProbeID.allCases,challenge:initial)
        try issuer.consume(initial,handoffChallenge:initial.value,at:try guest.clock.sample())
        let drifts = SerialDriftCounter(), drifted = DispatchSemaphore(value:0)
        _ = try port.begin(handoff:handoff,onDrift:{ drifts.hit(); drifted.signal() })
        #expect(receiver.healthy && port.failure == nil && drifts.hits == 0)
        // The positive control's own payload again, after the epoch. The drift is queued, not run in the accept.
        let positive = try #require(try serialVectorInventory().rows.firstIndex { $0.operationId == ReceiverInventory.positiveOperation })
        receiver.handle(stream:PayloadStream(receiverPayload(ScriptedSerialGuest.nonce(positive))))
        #expect(port.failure == .receiverForbidden && receiver.acceptsOutsideWindows == 1)
        #expect(drifted.wait(timeout:.now() + 5) == .success)
        #expect(drifts.hits == 1)
        // The next current check is refused before anything is written.
        let current = try issuer.issue(kind:.current,at:try guest.clock.sample())
        #expect(throws:VMFailure.admissionUnavailable) { _ = try port.capture(ids:BootstrapProbeID.allCases,challenge:current) }
        #expect(guest.hostKinds.filter { $0 == .challenge }.count == 1)
        // The lifecycle begins once.
        #expect(throws:VMFailure.admissionUnavailable) { _ = try port.begin(handoff:handoff,onDrift:{}) }
    }

    // S2-R41 M1/M2: a forbidden accept arriving on another thread while a capture holds the port's I/O lock returns at
    // once, its failure is readable at once, and the drift runs (on the port's queue) while the capture still waits.
    @Test func a_forbidden_accept_on_another_thread_never_waits_for_the_capture() throws {
        let receiver = Port4050Receiver(), guest = ScriptedSerialGuest(clock:SerialTestClock())
        let port = try openedSerialPort(guest,receiver:receiver)
        let issuer = BootstrapChallengeIssuer(nonces:SerialCountingNonces())
        let initial = try issuedChallenge(issuer,at:guest.clock)
        let handoff = try port.capture(ids:BootstrapProbeID.allCases,challenge:initial)
        try issuer.consume(initial,handoffChallenge:initial.value,at:try guest.clock.sample())
        let drifted = DispatchSemaphore(value:0)
        _ = try port.begin(handoff:handoff,onDrift:{ drifted.signal() })
        // The next capture blocks on its read, holding the I/O lock, until released.
        let entered = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), captured = DispatchSemaphore(value:0)
        guest.gateNextRead(entered:entered,release:release)
        let current = try issuer.issue(kind:.current,at:try guest.clock.sample())
        Thread { _ = try? port.capture(ids:BootstrapProbeID.allCases,challenge:current); captured.signal() }.start()
        #expect(entered.wait(timeout:.now() + 5) == .success)
        let accepted = onAnotherThread(within:2) { () -> Bool in
            receiver.handle(stream:PayloadStream(receiverPayload(ScriptedSerialGuest.nonce(0)))); return true }
        #expect(accepted == true)
        #expect(onAnotherThread(within:2) { port.failure } == .some(.receiverForbidden))
        #expect(onAnotherThread(within:2) { port.events.count }.map { $0 > 0 } == true)
        #expect(drifted.wait(timeout:.now() + 2) == .success)
        #expect(captured.wait(timeout:.now() + 0.1) == .timedOut)   // the capture is still waiting
        release.signal()
        #expect(captured.wait(timeout:.now() + 10) == .success)
    }

    // S2-R41 M10: the guest's stop bound is bound to the guest; the host's allowance is inclusive, and a TERMINAL after
    // it is UNCERTAIN (the host's end starts at its terminal decision, before the guest's; fail closed).
    @Test func guest_stop_budget_matches_python_and_a_terminal_after_the_host_end_is_uncertain() throws {
        let bound = try #require(try serialHostVector()["stopCleanupMs"] as? Int)
        #expect(bound == SerialBootstrapPort.guestStopCleanupMs && bound == 60000)
        for (delay,expected) in [(60000,BootstrapStopOutcome.stopped),(60001,.uncertain)] {
            let guest = ScriptedSerialGuest(clock:SerialTestClock()); guest.terminalDelayMs = delay
            let (port,_) = try admittedPort(guest)
            #expect(try port.stopOwned(deadline:60000) == expected,"\(delay)")
            #expect(port.failure == (expected == .stopped ? nil : .terminalTimeout),"\(delay)")
        }
    }

    @Test func stop_keeps_reading_for_terminal_after_a_missed_current_deadline() throws {  // Task 12 m3
        let guest = ScriptedSerialGuest(clock:SerialTestClock())
        let (port,issuer) = try admittedPort(guest)
        guest.handoffDelays[2] = 2500   // the first current HANDOFF arrives 500 ms after its 2000 ms deadline
        let current = try issuer.issue(kind:.current,at:try guest.clock.sample())
        #expect(throws:VMFailure.admissionUnavailable) { _ = try port.capture(ids:BootstrapProbeID.allCases,challenge:current) }
        #expect(port.failure == .challengeExpired)
        // The guest's late HANDOFF is read and discarded, then the TERMINAL with its code is kept (diagnostics only).
        guest.terminal = { _ in .record(["cleanupStatus":.string("PROVEN"),"code":.string("HOST_TIMEOUT"),"currentChecks":.integer(0),
                                         "generation":.integer(1),"lostCount":.integer(0),"version":.integer(1)]) }
        #expect(try port.stopOwned(deadline:60000) == .stopped)
        #expect(port.terminal?.code == "HOST_TIMEOUT")
        #expect(port.lateRecords == 1)
        #expect(port.failure == .challengeExpired)      // the first failure stays the run's
        // TERMINAL that never comes: the read is bounded by the stop's allowance and the outcome is uncertain.
        let mute = ScriptedSerialGuest(clock:SerialTestClock()); mute.answerStop = false
        let (mutePort,_) = try admittedPort(mute)
        let before = mute.clock.now
        #expect(try mutePort.stopOwned(deadline:7000) == .uncertain)
        #expect(mute.clock.now - before <= 7000 + SerialBootstrapPort.pollSliceMs)
        #expect(mutePort.failure == .terminalTimeout)
        // A malformed TERMINAL is refused and the stop is uncertain.
        let bad = ScriptedSerialGuest(clock:SerialTestClock())
        bad.terminal = { _ in .record(["cleanupStatus":.string("PROVEN"),"code":.string("ABCDEF0123"),"currentChecks":.integer(0),
                                       "generation":.integer(1),"lostCount":.integer(0),"version":.integer(1)]) }
        let (badPort,_) = try admittedPort(bad)
        #expect(try badPort.stopOwned(deadline:60000) == .uncertain)
        #expect(badPort.terminal == nil && badPort.failure == .recordDenied)
        // UNCERTAIN cleanup is never .stopped.
        let uncertain = ScriptedSerialGuest(clock:SerialTestClock())
        uncertain.terminal = { checks in .record(["cleanupStatus":.string("UNCERTAIN"),"code":.string("STOPPED"),"currentChecks":.integer(checks),
                                                  "generation":.integer(1),"lostCount":.integer(0),"version":.integer(1)]) }
        let (uncertainPort,_) = try admittedPort(uncertain)
        #expect(try uncertainPort.stopOwned(deadline:60000) == .uncertain)
        #expect(uncertainPort.terminal?.cleanupStatus == "UNCERTAIN")
    }

    @Test func post_terminal_wait_is_bounded_and_ends_in_a_host_stop() throws {  // Task 12b m2
        #expect(PostTerminalStop.boundMs == 10000)
        let stuck = GuestStopFake(guestStops:false)
        #expect(PostTerminalStop.finish(stuck) == .hostStopped)
        #expect(stuck.waits == [PostTerminalStop.boundMs])
        #expect(stuck.hostStops == 1)
        let clean = GuestStopFake(guestStops:true)
        #expect(PostTerminalStop.finish(clean) == .poweredOff)
        #expect(clean.waits == [PostTerminalStop.boundMs] && clean.hostStops == 0)
        let failing = GuestStopFake(guestStops:false,hostStopWorks:false)
        #expect(PostTerminalStop.finish(failing) == .hostStopFailed)
        #expect(failing.waits == [PostTerminalStop.boundMs] && failing.hostStops == 1)
    }

    // MARK: transport, privacy

    @Test func pipe_serial_io_moves_records_over_real_pipes() throws {
        var toHost:[Int32] = [0,0], toGuest:[Int32] = [0,0]
        #expect(pipe(&toHost) == 0 && pipe(&toGuest) == 0)
        defer { for fd in toHost + toGuest { close(fd) } }
        let io = try PipeSerialIO(guestOutputRead:toHost[0],guestInputWrite:toGuest[1])
        let ready = try SerialRecordCodec.encode(kind:.ready,body:Data("{\"version\":1}".utf8))
        #expect(ready.withUnsafeBytes { write(toHost[1],$0.baseAddress,$0.count) } == ready.count)
        #expect(try io.wait(writable:false,timeoutMs:1000))
        #expect(try io.read(max:64) == ready)
        #expect(throws:SerialWouldBlock.self) { _ = try io.read(max:64) }
        #expect(try io.wait(writable:false,timeoutMs:10) == false)
        let stop = try SerialRecordCodec.encode(kind:.stop,body:Data("{\"version\":1}".utf8))
        #expect(try io.write(stop) == stop.count)
        var buffer = [UInt8](repeating:0,count:64)
        #expect(read(toGuest[0],&buffer,64) == stop.count && Data(buffer[0..<stop.count]) == stop)
        // Only a non-TTY pipe end of the right direction is accepted.
        #expect(throws:VMFailure.descriptor) { _ = try PipeSerialIO(guestOutputRead:toHost[1],guestInputWrite:toGuest[1]) }
        #expect(throws:VMFailure.descriptor) { _ = try PipeSerialIO(guestOutputRead:toHost[0],guestInputWrite:toGuest[0]) }
        // End of file is reported as an empty read.
        close(toHost[1]); toHost[1] = -1
        #expect(try io.read(max:8).isEmpty)
    }

    @Test func capability_is_written_only_in_init() throws {
        let guest = ScriptedSerialGuest(clock:SerialTestClock())
        let (port,_) = try admittedPort(guest)
        _ = try port.stopOwned(deadline:60000)
        let capability = serialHex(serialBytes((try serialInitInputs())["capabilityHex"] as! String))
        let records = guest.hostRecords
        #expect(records.filter { String(decoding:$0.body,as:UTF8.self).contains(capability) }.map(\.kind) == [.hostInit])
        #expect(!"\(port.events)".contains(capability) && !"\(port.receiverLog)".contains(capability))
    }
}
