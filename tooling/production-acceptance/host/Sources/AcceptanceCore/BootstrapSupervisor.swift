import Foundation

// Stage 2 Task 13 (contract S13, S6): the supervision schedule, the supervisor and the bounded wait for the guest to stop,
// split from BootstrapSerial.swift unchanged (S2-R41 M5).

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
protocol SupervisionPause: Sendable {
    func pause(milliseconds:Int)
    // Stage 2 Task 14b fix round 1 (S2-R56 m2, m8): true once the run is cancelled; supervision then ends at once.
    var interrupted:Bool { get }
}
extension SupervisionPause { var interrupted:Bool { false } }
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
                // Stage 2 Task 14b fix round 1 (S2-R56 m2): never before the target on host monotonic time, however early a
                // pause returns. An interrupted pause (the run was cancelled, m8) ends supervision at once.
                var at = try monotonic()
                while at < target {
                    if pause.interrupted { throw VMFailure.cancelled }
                    pause.pause(milliseconds:target - at)
                    at = try monotonic()
                }
                if pause.interrupted { throw VMFailure.cancelled }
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
        _ = qualification.stopSupervised()
        // Stage 2 Task 14b (ruling S2-R44, Task 13 re-review N1): on the drift path another thread's latch may still be
        // inside the port's stop, waiting for TERMINAL. The port's own stop, within what is left of the shared cleanup
        // allowance, waits for it (or makes it), so TERMINAL is read and the cleanup state settled before the bounded
        // guest stop starts. Only the qualification's own port (S2-R41 M9): another run's port is never touched.
        if qualification.usesPort(port) { _ = try? port.stopOwned(deadline:cleanupAllowance(qualification)) }
        let proven = !qualification.cleanupUncertain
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
    // What is left of the qualification's shared cleanup allowance (E7: it ends 60000 ms after the terminal decision), on
    // this supervisor's clock; 0 without a clock or a terminal decision.
    private func cleanupAllowance(_ qualification:BootstrapQualification) -> Int {
        guard let end = qualification.cleanupEnd, let now = try? monotonic() else { return 0 }
        return max(0,end - now)
    }
}
