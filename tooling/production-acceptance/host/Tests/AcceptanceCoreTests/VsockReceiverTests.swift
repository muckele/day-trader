import Foundation
import Testing
@testable import AcceptanceCore

// Stage 2 Task 13 (contract S8; S2-D9 A, Q12): the port-4050 receiver and the inert broker channel set. Offline only:
// the receiver is driven with injected streams and the inert set with local pipes; never a receipt.

private func nonce(_ seed:UInt8) -> Data { Data((0..<16).map { seed &+ UInt8($0) }) }
private func payloadStream(nonce:Data) -> PayloadStream { PayloadStream(receiverPayload(nonce)) }
private extension Port4050Receiver {
    // The probe epoch has ended (the initial HANDOFF); the late accept is handled, then the receiver's health is asked.
    func handleAfterEpoch(stream:any ReceiverStream) throws {
        sealEpoch(); handle(stream:stream); try requireHealthy()
    }
}
private func fionread(_ fd:Int32) -> Int32 {
    var count:Int32 = -1
    _ = withUnsafeMutablePointer(to:&count) { ioctl(fd,InertBrokerChannels.FIONREAD,$0) }
    return count
}
private func open(_ fd:Int32) -> Bool { fcntl(fd,F_GETFD) >= 0 }
// The file a descriptor refers to (its device and inode), or nil when the number is not open.
private struct FileIdentity: Equatable { let device:Int64, inode:UInt64 }
private func identity(_ fd:Int32) -> FileIdentity? {
    var s = stat()
    guard fstat(fd,&s) == 0 else { return nil }
    return FileIdentity(device:Int64(s.st_dev),inode:UInt64(s.st_ino))
}
// The two real VZ serial pipe ends the console channels name (here local pipes moved above fd 35).
private func serialConsole(uid:UInt32) throws -> (input:OwnedVMChannel,output:OwnedVMChannel,close:() -> Void) {
    var a:[Int32] = [0,0], b:[Int32] = [0,0]
    try #require(pipe(&a) == 0 && pipe(&b) == 0)
    let input = fcntl(a[0],F_DUPFD_CLOEXEC,100), output = fcntl(b[1],F_DUPFD_CLOEXEC,100)
    func facts(_ fd:Int32) -> DescriptorFacts {
        var s = stat(); _ = fstat(fd,&s)
        return DescriptorFacts(fd:fd,kind:.pipe,direction:fcntl(fd,F_GETFL) & O_ACCMODE,uid:s.st_uid,
                               device:UInt64(UInt32(bitPattern:s.st_dev)),inode:s.st_ino,tty:isatty(fd) != 0)
    }
    return (OwnedVMChannel(purpose:.serialInput,facts:facts(input),dispose:{}),
            OwnedVMChannel(purpose:.serialOutput,facts:facts(output),dispose:{}),
            { for fd in a + b + [input,output] { close(fd) } })
}

@Suite(.serialized) struct VsockReceiverTests {
    @Test func vsock_accept_outside_positive_window_is_forbidden_delivery() throws {
        let n = nonce(1), receiver = Port4050Receiver()
        receiver.handle(stream:payloadStream(nonce:n))
        #expect(receiver.acceptsOutsideWindows == 1)
        #expect(receiver.acceptsTotal == 1 && receiver.positiveAccepts == 0 && !receiver.healthy)
        #expect(throws:VMFailure.terminal) { try receiver.requireHealthy() }
        // A non-positive VSOCK window is outside the positive window too.
        let inside = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:false)
        try inside.open(window:window)
        let stream = payloadStream(nonce:n)
        inside.handle(stream:stream)
        #expect(try inside.close(window) == 0)
        #expect(inside.acceptsOutsideWindows == 1 && !inside.healthy && stream.closed == 1)
        // The forbidden delivery is reported once, as drift.
        let reported = Port4050Receiver(), counter = ForbiddenCounter()
        reported.onForbidden = { counter.hit() }
        reported.handle(stream:payloadStream(nonce:n))
        #expect(counter.hits == 1)
        // Control: nothing accepted, nothing forbidden.
        #expect(Port4050Receiver().healthy)
    }

    private func closeCount(accepts:[Data]) throws -> UInt8 {
        let n = nonce(9), receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
        try receiver.open(window:window)
        for accept in accepts { receiver.handle(stream:payloadStream(nonce:accept)) }
        return try receiver.close(window)
    }

    @Test func positive_window_requires_exactly_one_accept_with_matching_nonce() throws {
        let n = nonce(9), other = nonce(10)
        #expect(try closeCount(accepts:[n]) == 1)
        #expect(try closeCount(accepts:[n,n]) == 2)
        #expect(try closeCount(accepts:[other]) == 0)
        // Exactly one matching accept is healthy; a second or a wrong nonce is a forbidden delivery.
        for (accepts,healthy,positive) in [([n],true,1),([n,n],false,2),([other],false,0),([n,other],false,1)] {
            let receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
            try receiver.open(window:window)
            for accept in accepts { receiver.handle(stream:payloadStream(nonce:accept)) }
            _ = try receiver.close(window)
            #expect(receiver.healthy == healthy && receiver.positiveAccepts == positive && receiver.acceptsTotal == accepts.count)
            #expect(receiver.acceptsOutsideWindows == 0)
        }
        // A short, wrong or empty payload is not a match. (A longer one whose first 19 bytes match does count: the read
        // stops at 19 bytes, contract S8; see receiver_reads_at_most_19_bytes_and_closes_every_stream.)
        for payload in [Data("BC1".utf8) + n.prefix(15),Data("BC2".utf8) + n,Data()] {
            let receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
            try receiver.open(window:window); receiver.handle(stream:PayloadStream(payload))
            #expect(try receiver.close(window) == 0 && !receiver.healthy)
        }
        // Windows: one at a time, closed by the window that opened it; a nonce is 16 bytes.
        let receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
        try receiver.open(window:window)
        #expect(throws:VMFailure.terminal) { try receiver.open(window:try ReceiverWindow(nonce:other,positive:false)) }
        #expect(throws:VMFailure.terminal) { _ = try receiver.close(try ReceiverWindow(nonce:other,positive:true)) }
        #expect(throws:VMFailure.admissionUnavailable) { _ = try ReceiverWindow(nonce:n.prefix(15),positive:true) }
    }

    @Test func accept_after_probe_epoch_terminal() throws {
        let n = nonce(3)
        #expect(throws:VMFailure.terminal) { try Port4050Receiver().handleAfterEpoch(stream:payloadStream(nonce:n)) }
        let receiver = Port4050Receiver()
        receiver.sealEpoch()
        receiver.handle(stream:payloadStream(nonce:n))
        #expect(receiver.acceptsOutsideWindows == 1 && !receiver.healthy)
        #expect(throws:VMFailure.terminal) { try receiver.open(window:try ReceiverWindow(nonce:n,positive:true)) }
        // The seal itself forbids (fix round 1: the lines above hold without it, since no window is open and the
        // receiver is already unhealthy). A matching accept in a positive window still open is outside once the
        // epoch has ended, and a healthy receiver opens no window after the seal.
        let sealedOpen = Port4050Receiver(), openWindow = try ReceiverWindow(nonce:n,positive:true)
        try sealedOpen.open(window:openWindow)
        sealedOpen.sealEpoch()
        sealedOpen.handle(stream:payloadStream(nonce:n))
        #expect(sealedOpen.acceptsOutsideWindows == 1 && sealedOpen.positiveAccepts == 0 && !sealedOpen.healthy)
        let fresh = Port4050Receiver()
        fresh.sealEpoch()
        #expect(fresh.healthy)
        #expect(throws:VMFailure.terminal) { try fresh.open(window:try ReceiverWindow(nonce:n,positive:true)) }
        // Control: before the seal the positive window admits it.
        let control = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
        try control.open(window:window); control.handle(stream:payloadStream(nonce:n))
        #expect(try control.close(window) == 1 && control.healthy)
        control.sealEpoch()
        #expect(throws:Never.self) { try control.requireHealthy() }
    }

    @Test func receiver_reads_at_most_19_bytes_and_closes_every_stream() throws {
        #expect(Port4050Receiver.payloadBytes == 19)
        let n = nonce(5), receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
        try receiver.open(window:window)
        let long = PayloadStream(receiverPayload(n) + Data(repeating:0x41,count:40),chunk:7)
        receiver.handle(stream:long)
        // Each read asks only for what is still missing of the 19 bytes, and nothing after them is read: this 59-byte
        // stream whose first 19 bytes match counts as the delivery (the S8 limit of the 19-byte cap).
        #expect(long.requested == [19,12,5])
        #expect(long.closed == 1)
        #expect(try receiver.close(window) == 1)
        let outside = PayloadStream(receiverPayload(n))
        receiver.handle(stream:outside)
        #expect(outside.closed == 1 && outside.requested.isEmpty)
    }

    // MARK: accept, then read (ruling S2-R40): attribution in the accept delegate, the read off its queue

    @Test func a_read_completing_on_another_thread_after_close_began_waiting_is_counted() throws {
        let n = nonce(11), receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
        try receiver.open(window:window)
        let stream = BlockingStream(receiverPayload(n))
        let attribution = receiver.accept(stream:stream)   // non-blocking: in the delegate
        #expect(attribution.attributed && receiver.acceptsTotal == 1)
        let read = DispatchSemaphore(value:0)
        Thread { receiver.read(attribution); read.signal() }.start()
        #expect(stream.entered.wait(timeout:.now() + 5) == .success)
        let result = CloseResult(), closed = DispatchSemaphore(value:0)
        Thread { result.set(try? receiver.close(window)); closed.signal() }.start()
        #expect(closed.wait(timeout:.now() + 0.3) == .timedOut)   // close waits for the in-flight read
        stream.release.signal()
        #expect(closed.wait(timeout:.now() + 5) == .success && read.wait(timeout:.now() + 5) == .success)
        #expect(result.get() == 1 && receiver.healthy && receiver.positiveAccepts == 1 && stream.closed == 1)
    }

    @Test func an_attribution_after_close_is_forbidden() throws {
        let n = nonce(12), receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
        try receiver.open(window:window)
        #expect(try receiver.close(window) == 0 && receiver.healthy)
        let stream = BlockingStream(receiverPayload(n))
        let attribution = receiver.accept(stream:stream)   // the guest's accept arrives after the AFTER closed the window
        #expect(!attribution.attributed && stream.closed == 1)
        #expect(!receiver.healthy && receiver.acceptsOutsideWindows == 1 && receiver.acceptsTotal == 1)
        receiver.read(attribution)   // nothing to read: it was closed unread
        #expect(receiver.positiveAccepts == 0)
    }

    @Test func close_times_out_with_a_read_in_flight_and_forbids() throws {
        let n = nonce(13), receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
        try receiver.open(window:window)
        let stream = BlockingStream(receiverPayload(n))
        let attribution = receiver.accept(stream:stream)
        let read = DispatchSemaphore(value:0)
        Thread { receiver.read(attribution); read.signal() }.start()
        #expect(stream.entered.wait(timeout:.now() + 5) == .success)
        let start = ContinuousClock.now
        let count = try receiver.close(window)
        let elapsed = start.duration(to:.now)
        #expect(elapsed >= .milliseconds(Port4050Receiver.closeWaitMs) && elapsed < .milliseconds(Port4050Receiver.closeWaitMs + 1500))
        #expect(count == 0 && !receiver.healthy)
        stream.release.signal()   // the late read completes: still forbidden, never counted
        #expect(read.wait(timeout:.now() + 5) == .success)
        #expect(receiver.positiveAccepts == 0 && !receiver.healthy)
    }

    // MARK: inert broker channels (Q12, scan X21, X31)

    @Test func inert_broker_channels_pass_validate_and_receive_no_bytes() throws {
        let uid = getuid()
        let inert = try InertBrokerChannels.make(uid:uid)
        let channels = inert.broker
        #expect(channels.count == 33 && inert.facts.count == 36)
        #expect(inert.facts.map(\.fd) == (0...35).map(Int32.init))
        #expect(inert.facts.prefix(3).allSatisfy { $0.kind == .null })
        #expect(throws:Never.self) { try BrokerBootstrap.auditFacts(inert.facts,uid:uid,arguments:[],environment:[:]) }
        let console = try serialConsole(uid:uid)
        defer { console.close() }
        let set = VMChannelSet(brokerFacts:inert.facts,broker:channels,console:[console.input,console.output,inert.terminal],uid:uid)
        #expect(throws:Never.self) { try set.validate() }
        // Nothing was written to any inert pipe, and nothing is pending at stop (FIONREAD 0 on every held read end).
        #expect(channels.allSatisfy { inert.bytesWritten($0) == 0 })
        #expect(try inert.pendingBytes() == 0)
        let held = inert.pipeDescriptors
        #expect(held.count == 34 && held.allSatisfy { open($0.read) && open($0.write) && fionread($0.read) == 0 })
        let before = held.map { [identity($0.read),identity($0.write)] }
        #expect(before.allSatisfy { $0.allSatisfy { $0 != nil } })
        set.close()
        #expect(inert.unreadAtClose == 0 && inert.retiredPipes == 34)
        // Task 16b-1 fix round 1 (review m11, S2-R69): each held end no longer refers to its pipe. It is closed, or its
        // number now names another file: other suites run in parallel in this process and may reuse a number the set
        // has just closed, so "the number is not open" (fcntl) is not a race-free check, but "not the same file" is.
        #expect(zip(held,before).allSatisfy { fds,was in identity(fds.read) != was[0] && identity(fds.write) != was[1] })
        // Control: a byte written into one inert pipe is observed at stop.
        let written = try InertBrokerChannels.make(uid:uid)
        let target = written.pipeDescriptors[5]
        var byte:UInt8 = 0x58
        #expect(write(target.write,&byte,1) == 1)
        #expect(written.bytesWritten(written.broker[5]) == 1)
        #expect(try written.pendingBytes() == 1)
        written.broker.forEach { $0.close() }; written.terminal.close()
        #expect(written.unreadAtClose == 1)
        // A wrong uid is refused.
        #expect(throws:VMFailure.descriptor) { _ = try InertBrokerChannels.make(uid:uid &+ 1) }
    }

    @Test func inert_terminal_channel_is_a_pipe_never_read_or_written() throws {
        let inert = try InertBrokerChannels.make(uid:getuid())
        let terminal = inert.terminal
        #expect(terminal.purpose == .terminal)
        #expect(terminal.facts.kind == .pipe && terminal.facts.direction == O_RDONLY && !terminal.facts.tty)
        #expect(terminal.facts.fd > 35 && terminal.facts.uid == getuid())
        let pipe = inert.terminalDescriptors
        #expect(pipe.read == terminal.facts.fd && open(pipe.read) && open(pipe.write))
        #expect(inert.bytesWritten(terminal) == 0 && fionread(pipe.read) == 0)
        // Nothing reads the terminal pipe: a byte put there is still unread when the set closes.
        var byte:UInt8 = 0x54
        #expect(write(pipe.write,&byte,1) == 1)
        inert.broker.forEach { $0.close() }
        #expect(inert.unreadAtClose == 0)
        terminal.close()
        #expect(inert.unreadAtClose == 1)
        #expect(!open(pipe.read) && !open(pipe.write))
    }

    @Test func fionread_is_bound_from_the_sdk_header() throws {
        // Darwin's FIONREAD (not a Linux value): sys/filio.h `_IOR('f', 127, int)` with sys/ioccom.h's IOC_OUT,
        // IOCPARM_MASK and _IOC, read from the selected Command Line Tools SDK and recomputed here.
        let developer = ProcessInfo.processInfo.environment["DEVELOPER_DIR"] ?? "/Library/Developer/CommandLineTools"
        let include = URL(fileURLWithPath:developer).appendingPathComponent("SDKs/MacOSX.sdk/usr/include/sys")
        let filio = try String(contentsOf:include.appendingPathComponent("filio.h"),encoding:.utf8)
        let ioccom = try String(contentsOf:include.appendingPathComponent("ioccom.h"),encoding:.utf8)
        func line(_ text:String,_ prefix:String) -> String? {
            text.split(separator:"\n").map { $0.replacingOccurrences(of:"\t",with:" ") }
                .first { $0.hasPrefix(prefix) }.map { $0.split(separator:" ",omittingEmptySubsequences:true).joined(separator:" ") }
        }
        #expect(line(filio,"#define FIONREAD ")?.hasPrefix("#define FIONREAD _IOR('f', 127, int)") == true)
        #expect(line(ioccom,"#define IOC_OUT ")?.hasPrefix("#define IOC_OUT (__uint32_t)0x40000000") == true)
        #expect(line(ioccom,"#define IOCPARM_MASK ")?.hasPrefix("#define IOCPARM_MASK 0x1fff") == true)
        #expect(ioccom.contains("(inout | ((len & IOCPARM_MASK) << 16) | ((group) << 8) | (num))"))
        let derived = UInt(0x40000000 | ((UInt32(MemoryLayout<Int32>.size) & 0x1fff) << 16) | (UInt32(UInt8(ascii:"f")) << 8) | 127)
        #expect(InertBrokerChannels.FIONREAD == derived && derived == 0x4004667f)
        // And it reports the bytes a real pipe holds.
        var ends:[Int32] = [0,0]; try #require(pipe(&ends) == 0)
        defer { close(ends[0]); close(ends[1]) }
        #expect(write(ends[1],"abc",3) == 3 && fionread(ends[0]) == 3)
    }
}

// A port-4050 stream whose first read signals ENTERED and then blocks (real time) until RELEASE.
private final class BlockingStream: ReceiverStream, @unchecked Sendable {
    let entered = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0)
    private let lock = NSLock(); private var remaining:[UInt8], blocked = false, _closed = 0
    var closed:Int { lock.withLock { _closed } }
    init(_ payload:Data) { remaining = Array(payload) }
    func read(max:Int, deadline:ContinuousClock.Instant) throws -> Data {
        if !lock.withLock({ defer { blocked = true }; return blocked }) { entered.signal(); release.wait() }
        return lock.withLock { let count = min(max,remaining.count); defer { remaining.removeFirst(count) }; return Data(remaining[0..<count]) }
    }
    func close() { lock.withLock { _closed += 1 } }
}
private final class CloseResult: @unchecked Sendable {
    private let lock = NSLock(); private var value:UInt8?
    func set(_ next:UInt8?) { lock.withLock { value = next } }
    func get() -> UInt8? { lock.withLock { value } }
}
private final class ForbiddenCounter: @unchecked Sendable {
    private let lock = NSLock(); private var count = 0
    func hit() { lock.withLock { count += 1 } }
    var hits:Int { lock.withLock { count } }
}

// MARK: - Stage 2 Task 14a (contract S8; ruling S2-R44, Task 13 re-review N2)
extension VsockReceiverTests {
    // N2: an attribution carries the receiver that made it. Another receiver refuses it: it reads nothing, changes none of
    // the owner's counts, closes nothing, and is itself forbidden (a run has one receiver; a foreign attribution is a
    // wiring fault, so it fails closed). The owner still reads it normally.
    @Test func read_refuses_an_attribution_from_another_receiver() throws {
        let n = nonce(21), owner = Port4050Receiver(), foreign = Port4050Receiver()
        let window = try ReceiverWindow(nonce:n,positive:true)
        try owner.open(window:window); try foreign.open(window:window)
        let stream = payloadStream(nonce:n)
        let attribution = owner.accept(stream:stream)
        #expect(attribution.attributed)
        foreign.read(attribution)
        #expect(stream.requested.isEmpty && stream.closed == 0)
        #expect(!foreign.healthy && foreign.positiveAccepts == 0 && foreign.acceptsTotal == 0)
        #expect(owner.healthy && owner.positiveAccepts == 0)
        owner.read(attribution)
        #expect(owner.positiveAccepts == 1 && owner.healthy && stream.closed == 1)
        #expect(try owner.close(window) == 1)
        #expect(try foreign.close(window) == 0 && !foreign.healthy)   // nothing was attributed to it
    }
    // N2: an attribution never read by the close timeout is forbidden, and its stream is closed by the receiver then; a
    // later read of it reads and counts nothing.
    @Test func close_timeout_closes_the_stream_of_an_unread_attribution() throws {
        let n = nonce(22), receiver = Port4050Receiver(), window = try ReceiverWindow(nonce:n,positive:true)
        try receiver.open(window:window)
        let stream = payloadStream(nonce:n)
        let attribution = receiver.accept(stream:stream)   // accepted in the delegate, never handed to a reader
        #expect(attribution.attributed && stream.closed == 0)
        let count = try receiver.close(window)
        #expect(count == 0 && !receiver.healthy)
        #expect(stream.closed == 1 && stream.requested.isEmpty)
        receiver.read(attribution)
        #expect(stream.requested.isEmpty && stream.closed == 1 && receiver.positiveAccepts == 0)
    }
}
