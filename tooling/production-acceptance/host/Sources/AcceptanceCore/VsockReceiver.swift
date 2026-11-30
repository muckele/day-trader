import Foundation

// Stage 2 Task 13 (contract S8; decision S2-D9 A; ruling S2-R40): the port-4050 receiver. In Stage 2 no broker runs:
// the host's listener on CID 2, port 4050 only counts accepts and reads the probe epoch's positive control.
//
// - A receiver window is one VSOCK row's BEFORE..AFTER observation (S1). The positive control's window is the one
//   positive window; every other VSOCK window expects no delivery.
// - accept(stream:) never blocks: it counts the accept and attributes it to the window open at that instant. Task 14
//   calls it synchronously in the VZ accept delegate, and calls read(_:) off the VZ queue (S2-R40): inside the delegate
//   the guest cannot yet send, and attributing later would race the guest's AFTER. handle(stream:) is the two in turn.
// - read(_:) reads at most 19 bytes, "BC1" plus the window's 16-byte nonce, within 2000 ms, then closes the stream. A
//   byte after the 19th is never read, so a longer payload whose first 19 bytes match counts as the delivery (S8).
//   Exactly one match per positive window is the delivery; a second, or a wrong or short payload, is forbidden.
// - An accept outside the positive window (none open, a non-positive window, or after the probe epoch) is forbidden
//   and its stream closed unread.
// - close(_:) waits, on the monotonic clock, up to 2000 ms for the window's attributed accepts still being read; one
//   still in flight then is forbidden.
// - A forbidden delivery is terminal for the run: healthy turns false, requireHealthy throws, and onForbidden is called
//   once, outside the receiver's lock (the serial port reports it as drift once the run is admitted).
// - acceptsTotal, positiveAccepts and acceptsOutsideWindows are the receipt's vsock fields (scan X31).

// One accepted port-4050 connection.
protocol ReceiverStream {
    func read(max:Int, deadline:ContinuousClock.Instant) throws -> Data
    func close()
}

struct ReceiverWindow: Equatable, Hashable, Sendable {
    let nonce:Data, positive:Bool
    init(nonce:Data, positive:Bool) throws {
        guard nonce.count == 16 else { throw VMFailure.admissionUnavailable }
        self.nonce = nonce; self.positive = positive
    }
}

// One accept as attributed at the instant it was accepted: the positive window it belongs to, or none (then it was
// already counted as forbidden and its stream closed). read(_:) consumes it once.
final class ReceiverAttribution: @unchecked Sendable {
    fileprivate let stream:any ReceiverStream, window:ReceiverWindow?
    fileprivate var consumed = false
    fileprivate init(stream:any ReceiverStream, window:ReceiverWindow?) { self.stream = stream; self.window = window }
    var attributed:Bool { window != nil }
}

final class Port4050Receiver: @unchecked Sendable {
    static let payloadPrefix = Data("BC1".utf8)
    static let payloadBytes = 19
    // The positive control writes at once after its connect; its 19 bytes must arrive within this bound.
    static let readBoundMs = 2000
    // A window closes only after every accept attributed to it has been read, within this bound (monotonic).
    static let closeWaitMs = 2000
    private static let waitSliceMs = 10

    private let condition = NSCondition()
    private var window:ReceiverWindow?, windowMatches = 0, inFlight = 0, sealed = false, forbidden = false, reported = false
    private var _acceptsTotal = 0, _positiveAccepts = 0, _acceptsOutsideWindows = 0
    private var _onForbidden:(@Sendable () -> Void)?

    var acceptsTotal:Int { condition.withLock { _acceptsTotal } }
    var positiveAccepts:Int { condition.withLock { _positiveAccepts } }
    var acceptsOutsideWindows:Int { condition.withLock { _acceptsOutsideWindows } }
    var healthy:Bool { condition.withLock { !forbidden } }
    var onForbidden:(@Sendable () -> Void)? {
        get { condition.withLock { _onForbidden } }
        set { condition.withLock { _onForbidden = newValue } }
    }
    func requireHealthy() throws { guard healthy else { throw VMFailure.terminal } }

    func open(window next:ReceiverWindow) throws {
        try condition.withLock {
            guard window == nil, !sealed, !forbidden else { throw VMFailure.terminal }
            window = next; windowMatches = 0
        }
    }
    // The count of accepts in WINDOW whose payload was exactly "BC1" plus its nonce.
    func close(_ closing:ReceiverWindow) throws -> UInt8 {
        let (count,newlyForbidden) = try condition.withLock { () throws -> (UInt8,Bool) in
            guard window == closing else { throw VMFailure.terminal }
            let end = ContinuousClock.now + .milliseconds(Self.closeWaitMs)
            while inFlight > 0 {
                let remaining = ContinuousClock.now.duration(to:end)
                guard remaining > .zero else { break }
                // Wall-clock slices of at most 10 ms; the bound itself is the monotonic END (S2-R41 M11).
                let slice = min(remaining,.milliseconds(Self.waitSliceMs))
                _ = condition.wait(until:Date(timeIntervalSinceNow:Double(slice.components.attoseconds) / 1e18 + Double(slice.components.seconds)))
            }
            var newly = false
            if inFlight > 0 { newly = markForbidden() }
            let count = UInt8(min(windowMatches,Int(UInt8.max)))
            window = nil; windowMatches = 0
            return (count,newly)
        }
        if newlyForbidden { notify() }
        return count
    }
    // The probe epoch has ended (the initial HANDOFF): every later accept is forbidden.
    func sealEpoch() { condition.withLock { sealed = true } }

    // Never blocks: counts the accept and attributes it to the positive window open now. Outside it, the accept is
    // forbidden and its stream closed unread.
    func accept(stream:any ReceiverStream) -> ReceiverAttribution {
        let current = condition.withLock { () -> ReceiverWindow? in
            _acceptsTotal += 1
            guard let current = window, current.positive, !sealed else {
                _acceptsOutsideWindows += 1
                return nil
            }
            inFlight += 1
            return current
        }
        let attribution = ReceiverAttribution(stream:stream,window:current)
        if current == nil {
            attribution.consumed = true
            stream.close()
            if condition.withLock({ markForbidden() }) { notify() }
        }
        return attribution
    }
    // Blocks up to 2000 ms: reads at most 19 bytes of an attributed accept, closes its stream and records the outcome.
    func read(_ attribution:ReceiverAttribution) {
        let first = condition.withLock { () -> Bool in
            guard !attribution.consumed else { return false }
            attribution.consumed = true
            return true
        }
        guard first, let current = attribution.window else { return }
        let stream = attribution.stream
        var payload = Data(), complete = true
        let deadline = ContinuousClock.now + .milliseconds(Self.readBoundMs)
        do {
            while payload.count < Self.payloadBytes {
                let missing = Self.payloadBytes - payload.count
                let chunk = try stream.read(max:missing,deadline:deadline)
                if chunk.isEmpty { break }
                guard chunk.count <= missing else { complete = false; break }
                payload.append(chunk)
            }
        } catch { complete = false }
        stream.close()
        let matched = complete && payload == Self.payloadPrefix + current.nonce
        let newlyForbidden = condition.withLock { () -> Bool in
            inFlight -= 1
            var newly = false
            if matched, window == current {
                windowMatches += 1; _positiveAccepts += 1
                // Exactly one delivery per positive window: a second is forbidden (it is still counted).
                if windowMatches > 1 { newly = markForbidden() }
            } else {
                newly = markForbidden()
            }
            condition.broadcast()
            return newly
        }
        if newlyForbidden { notify() }
    }
    // One accepted connection: accept(stream:), then read(_:).
    func handle(stream:any ReceiverStream) { read(accept(stream:stream)) }

    // Under the lock: latch the forbidden state; true only the first time, so onForbidden is called once.
    private func markForbidden() -> Bool {
        forbidden = true
        guard !reported else { return false }
        reported = true
        return true
    }
    private func notify() { onForbidden?() }
}
