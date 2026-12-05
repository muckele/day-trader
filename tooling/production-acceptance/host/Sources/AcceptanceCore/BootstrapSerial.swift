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

// The run's outcome on the serial channel: the first failure is kept; it never carries record bytes. CaseIterable so the
// receipt's port-code test covers every code (S2-R49 N2; Task 17 checkpoint review, ruling S2-R74).
enum SerialPortFailure: String, Error, Equatable, Sendable, CaseIterable {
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
    case measurementTimeout = "MEASUREMENT_TIMEOUT"  // a measurement record missed its deadline (S11; S2-R60 Q5)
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
    // Task 16b-1 (S2-R67 R8): the measurement record the guest's measurement composition runs before (measure.py
    // _COMPOSED_FROM); its RECEIVER_REQUESTs come while the host waits for it.
    static let measurementComposedFrom = "M06"
    // The bases a PROBE_RESULTS row may carry (confinement_probe BASES; bound by the SERIAL_FRAMES vectors). S2-D17's
    // NO_ROUTE joined with the owner's Task 23 approval (ruling S2-R107 D2); which of the 94 operations may carry it is
    // the gate verifier's per-operation check (allowed_bases), not this vocabulary's.
    static let probeResultBases:Set<String> = ["AARCH32_EXEC_UNAVAILABLE","HELPER_EXIT","KERNEL_CREDENTIAL_CHECK","KERNEL_ERRNO",
                                               "LIBRARY_RECHECK","NO_ROUTE","OBSERVED","SECCOMP_ARCH_KILL","SECCOMP_KILL"]

    private let io:any SerialIO, clock:any BrokerClock, receiver:Port4050Receiver, devices:BootstrapDeviceAttestation
    private let driftQueue = DispatchQueue(label:"acceptance.serial-port.drift")
    // Held across an exchange. Guards the I/O state below.
    private let ioLock = NSLock()
    private var buffer:[UInt8] = []
    private var readySeen = false, initSent = false, writeBroken = false, stopSent = false, terminalSeen = false
    // The mode INIT carried (Task 16a): a MEASURE port never captures, and only a MEASURE port reads measurements.
    private var mode:BootstrapInit.Mode?
    private var readFailure:SerialPortFailure?, stopResult:BootstrapStopOutcome?
    // Never held across I/O or a call-out. Guards what observers read, and the failure and drift state.
    private let stateLock = NSLock()
    private var firstFailure:SerialPortFailure?, begun = false, drift:(@Sendable () -> Void)?
    private var responder:SerialReceiverResponder?, handoffs = 0, lastHandoff:Data?
    private var _events:[SerialEvent] = [], _strayBytes = 0, _lateRecords = 0, _challengesWritten = 0
    private var _bufferedBytes = 0, _noiseLatched = false
    private var _terminal:SerialTerminal?, _probeResults:[ProbeResultRow]?, _measurements:[MeasurementItem] = []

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
    // The measurement phase's items so far, each host-checked, in order (Task 16a).
    var measurements:[MeasurementItem] { stateLock.withLock { _measurements } }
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
                readySeen = true; mode = initial.mode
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
        guard ids == BootstrapProbeID.allCases, let challenge, let responder, initSent, mode == .gate, failure == nil,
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

    // MARK: The measurement phase (Task 16a; contract S11; rulings S2-R59, S2-R60 Q5, Q6)

    // After INIT in MEASURE mode the guest sends the 28 MEASUREMENT records M01..M28 in order, then TERMINAL, and reads
    // nothing. One call reads one record by END (host monotonic): the item EXPECTED, host-checked (MeasurementItem.guest,
    // which also gives it the host's c10 ids) and kept; or, with EXPECTED nil, the TERMINAL that follows the 28th. A
    // TERMINAL before then ends the phase early: it is kept, and the call returns nil. A record out of order or outside
    // the rule is RECORD_DENIED, and a missed END is MEASUREMENT_TIMEOUT; after either the phase reads nothing more. Only a
    // port opened in MEASURE mode reads here (a GATE port's call is PROTOCOL_DENIED), and that port never captures.
    // Task 16b-1 (contract S7; S2-R67 R8): the guest's measurement composition runs between M05's record and M06's, so
    // while EXPECTED is M06, and only then, a RECEIVER_REQUEST is answered at once by the gate's own responder (S1, S8),
    // by END; port 4050's epoch then ends at M06's arrival, as the gate's does at its initial HANDOFF. A request at any
    // other point is RECORD_DENIED; a forbidden delivery is RECEIVER_FORBIDDEN, as in the gate.
    func readMeasurement(_ expected:String?, until end:Int) throws -> MeasurementItem? {
        try ioLock.withLock {
            do {
                guard initSent, mode == .measure, failure == nil, !terminalSeen, !stopSent else { throw SerialPortFailure.protocolDenied }
                let composing = expected == Self.measurementComposedFrom
                var next:(SerialRecordKind,SerialJSON,Data)
                while true {
                    do { next = try readGuestRecord(until:end,accept:expected == nil ? [.terminal]
                                                    : composing ? [.measurement,.terminal,.receiverRequest] : [.measurement,.terminal]) }
                    catch is Deadline { throw SerialPortFailure.measurementTimeout }
                    guard next.0 == .receiverRequest else { break }
                    guard let responder = stateLock.withLock({ self.responder }) else { throw SerialPortFailure.protocolDenied }
                    let reply = try responder.reply(to:next.1)
                    try writeRecord(.receiverReply,body:try reply.canonical(),until:end,limited:.measurementTimeout)
                    guard receiver.healthy else { throw SerialPortFailure.receiverForbidden }
                }
                if composing { receiver.sealEpoch() }
                if next.0 == .terminal {
                    let parsed:SerialTerminal
                    do { parsed = try SerialTerminal.parse(next.1) } catch { throw SerialPortFailure.recordDenied }
                    stateLock.withLock { _terminal = parsed }
                    return nil
                }
                guard let expected else { throw SerialPortFailure.recordDenied }
                let item:MeasurementItem
                do { item = try MeasurementItem.guest(next.1,expected:expected) } catch { throw SerialPortFailure.recordDenied }
                stateLock.withLock { _measurements.append(item) }
                return item
            } catch let failure as SerialPortFailure {
                record(failure); throw VMFailure.admissionUnavailable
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
                            // Task 16a: a MEASURE port discards late MEASUREMENT records as it discards late HANDOFFs.
                            let late:Set<SerialRecordKind> = mode == .measure ? [.receiverRequest,.measurement,.terminal]
                                : [.receiverRequest,.handoff,.probeResults,.terminal]
                            let next = try readGuestRecord(until:end,accept:late)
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
