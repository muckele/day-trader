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
// - Stage 2 Task 14a (ruling S2-R44, Task 13 re-review N2): an attribution records the receiver that made it. Another
//   receiver's read(_:) refuses it: it reads, counts and closes nothing of it and is itself forbidden (a run has one
//   receiver; a foreign attribution is a wiring fault). At close's timeout, an attribution never handed to a reader is
//   taken back: its stream is closed by the receiver and it is no longer in flight, so a later read of it does nothing.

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

// Stage 2 Task 16b-1 (measurement M27; S2-D9): one closed window's counts, in close order: whether it was the positive
// window, every accept made while it was open (attributed or forbidden), and the matching deliveries counted at close.
struct ReceiverWindowCount: Equatable, Sendable { let positive:Bool, accepts:Int, deliveries:Int }

// One accept as attributed at the instant it was accepted: the positive window it belongs to, or none (then it was
// already counted as forbidden and its stream closed). Only its own receiver's read(_:) consumes it, once (N2).
final class ReceiverAttribution: @unchecked Sendable {
    fileprivate let stream:any ReceiverStream, window:ReceiverWindow?
    fileprivate weak var owner:Port4050Receiver?
    fileprivate var consumed = false
    fileprivate init(stream:any ReceiverStream, window:ReceiverWindow?, owner:Port4050Receiver) {
        self.stream = stream; self.window = window; self.owner = owner
    }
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
    // The open window's attributions not yet taken by a reader (N2).
    private var unread:[ObjectIdentifier:ReceiverAttribution] = [:]
    private var _onForbidden:(@Sendable () -> Void)?
    // Task 16b-1 (M27): the accepts made while the open window was open, and every closed window's counts.
    private var windowAccepts = 0, _windows:[ReceiverWindowCount] = []

    // M27 (Task 16b-1): each closed window's counts, in close order; read-only, never part of a gate decision.
    var windows:[ReceiverWindowCount] { condition.withLock { _windows } }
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
            window = next; windowMatches = 0; windowAccepts = 0
        }
    }
    // The count of accepts in WINDOW whose payload was exactly "BC1" plus its nonce.
    func close(_ closing:ReceiverWindow) throws -> UInt8 {
        let (count,newlyForbidden,abandoned) = try condition.withLock { () throws -> (UInt8,Bool,[ReceiverAttribution]) in
            guard window == closing else { throw VMFailure.terminal }
            let end = ContinuousClock.now + .milliseconds(Self.closeWaitMs)
            while inFlight > 0 {
                let remaining = ContinuousClock.now.duration(to:end)
                guard remaining > .zero else { break }
                // Wall-clock slices of at most 10 ms; the bound itself is the monotonic END (S2-R41 M11).
                let slice = min(remaining,.milliseconds(Self.waitSliceMs))
                _ = condition.wait(until:Date(timeIntervalSinceNow:Double(slice.components.attoseconds) / 1e18 + Double(slice.components.seconds)))
            }
            var newly = false, abandoned:[ReceiverAttribution] = []
            if inFlight > 0 {
                newly = markForbidden()
                // N2: an attribution never handed to a reader is taken back; its stream is closed below.
                abandoned = Array(unread.values); unread.removeAll()
                for attribution in abandoned { attribution.consumed = true; inFlight -= 1 }
            }
            let count = UInt8(min(windowMatches,Int(UInt8.max)))
            _windows.append(ReceiverWindowCount(positive:closing.positive,accepts:windowAccepts,deliveries:Int(count)))
            window = nil; windowMatches = 0; windowAccepts = 0
            return (count,newly,abandoned)
        }
        abandoned.forEach { $0.stream.close() }
        if newlyForbidden { notify() }
        return count
    }
    // The probe epoch has ended (the initial HANDOFF): every later accept is forbidden.
    func sealEpoch() { condition.withLock { sealed = true } }

    // Never blocks: counts the accept and attributes it to the positive window open now. Outside it, the accept is
    // forbidden and its stream closed unread.
    func accept(stream:any ReceiverStream) -> ReceiverAttribution {
        let attribution = condition.withLock { () -> ReceiverAttribution in
            _acceptsTotal += 1
            if window != nil { windowAccepts += 1 }
            guard let current = window, current.positive, !sealed else {
                _acceptsOutsideWindows += 1
                let refused = ReceiverAttribution(stream:stream,window:nil,owner:self)
                refused.consumed = true
                return refused
            }
            inFlight += 1
            let accepted = ReceiverAttribution(stream:stream,window:current,owner:self)
            unread[ObjectIdentifier(accepted)] = accepted
            return accepted
        }
        if !attribution.attributed {
            stream.close()
            if condition.withLock({ markForbidden() }) { notify() }
        }
        return attribution
    }
    // Blocks up to 2000 ms: reads at most 19 bytes of an attributed accept, closes its stream and records the outcome.
    func read(_ attribution:ReceiverAttribution) {
        // nil: another receiver's attribution (N2), refused without touching it.
        let first = condition.withLock { () -> Bool? in
            guard attribution.owner === self else { return nil }
            guard !attribution.consumed else { return false }
            attribution.consumed = true
            unread.removeValue(forKey:ObjectIdentifier(attribution))
            return true
        }
        guard let first else {
            if condition.withLock({ markForbidden() }) { notify() }
            return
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
