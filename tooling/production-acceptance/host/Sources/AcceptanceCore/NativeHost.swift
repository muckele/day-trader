import Foundation
import Darwin
import CryptoKit
import Security
import Virtualization

// Stage 2 Task 14b (contract S8, S9, S12, S14; scan X21, X32; rulings S2-R40, S2-R42, S2-R44, S2-R50): the host's native
// VM path, behind seams. Nothing here starts a VM by itself: NativeGateRun (NativeRun.swift) drives it.
//
// - The entitlement self-check (S9): VMHost.requireOwnEntitlement() reads this process's own signature. The native run
//   calls its entitlement probe before any VZ object exists (X21); a missing entitlement is .entitlementMissing (X32).
// - The VM-factory seam: NativeVMFactory makes one NativeVirtualMachine from the run configuration. The production factory
//   builds a VZVirtualMachine on a private serial queue; tests inject their own, and no test ever makes a VZVirtualMachine
//   (creating one needs the entitlement, VZVirtualMachine.h:71).
// - Port 4050 (S8; S2-R40): the VZ listener delegate attributes each accept at once, on the VM's queue, and the read runs
//   off that queue.
// - Signals (S12; Review Focus 4): SIGINT and SIGTERM cancel the run; the run then stops the VM and writes a FAILED receipt.
// - No broker (S2-D9 A): the run holds a broker spawner only so that a spawn is observable; it never calls it, and the
//   production spawner refuses.

// MARK: - The entitlement (contract S9; scan X21, X32)

extension VMHost {
    static let virtualizationEntitlement = "com.apple.security.virtualization"
    // This process's own com.apple.security.virtualization entitlement, read from its signature (SecTaskCreateFromSelf,
    // SecTaskCopyValueForEntitlement). Missing: .entitlementMissing; present but not the boolean true: .invalidEntitlement.
    public static func requireOwnEntitlement() throws {
        guard let task = SecTaskCreateFromSelf(nil),
              let value = SecTaskCopyValueForEntitlement(task,virtualizationEntitlement as CFString,nil) else { throw VMFailure.entitlementMissing }
        guard CFGetTypeID(value) == CFBooleanGetTypeID(), CFBooleanGetValue((value as! CFBoolean)) else { throw VMFailure.invalidEntitlement }
    }
}

// MARK: - The receipt's host block (contract S9, S12)

enum NativeHostIdentity {
    // This process: the macOS build (kern.osversion), the SHA-256 of its main executable's bytes, its code directory hash and
    // the keys of the entitlements in its signature. GateReceiptHost.valid then requires the entitlements to be exactly the
    // virtualization one; anything else makes the run's identity IDENTITY_DENIED.
    static func current() throws -> GateReceiptHost {
        var code:SecCode?, staticCode:SecStaticCode?, information:CFDictionary?
        guard SecCodeCopySelf([],&code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code,[],&staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&information) == errSecSuccess,
              let info = information as? [String:Any], let unique = info[kSecCodeInfoUnique as String] as? Data, unique.count == 20,
              let executable = info[kSecCodeInfoMainExecutable as String] as? URL else { throw VMFailure.signatureUnavailable }
        let entitlements = (info[kSecCodeInfoEntitlementsDict as String] as? [String:Any])?.keys.sorted() ?? []
        return GateReceiptHost(osBuild:try osBuild(),launcherSHA256:try fileSHA256(executable),
                               launcherCDHash:NativeSidecar.lowercaseHex(unique),entitlements:entitlements)
    }
    static func osBuild() throws -> String {
        var size = 0
        guard sysctlbyname("kern.osversion",nil,&size,nil,0) == 0, size > 1, size <= 64 else { throw VMFailure.signatureUnavailable }
        var bytes = [UInt8](repeating:0,count:size)
        guard sysctlbyname("kern.osversion",&bytes,&size,nil,0) == 0 else { throw VMFailure.signatureUnavailable }
        return String(decoding:bytes.prefix { $0 != 0 },as:UTF8.self)
    }
    private static func fileSHA256(_ url:URL) throws -> String {
        guard let handle = try? FileHandle(forReadingFrom:url) else { throw VMFailure.signatureUnavailable }
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk:Data?
            do { chunk = try handle.read(upToCount:1048576) } catch { throw VMFailure.signatureUnavailable }
            guard let chunk, !chunk.isEmpty else { break }   // nil or empty: end of file
            hasher.update(data:chunk)
        }
        return NativeSidecar.lowercaseHex(hasher.finalize())
    }
}

// MARK: - The VM-factory seam

// One run's VM, as the run sees it. The run calls each method from its own thread, in this order: serialIO, listen, start,
// then the stop methods. Nothing here is called before the entitlement probe passed.
protocol NativeVirtualMachine: AnyObject, Sendable {
    // The host's serial IO over the run's private pipes (VMRunConfiguration.serialIO(), one use).
    func serialIO() throws -> any SerialIO
    // The port-4050 listener feeding RECEIVER (contract S8), set before the VM starts.
    func listen(receiver:Port4050Receiver, port:UInt32) throws
    func start() throws
    // True before a start, and once the VM has stopped.
    var stopped:Bool { get }
    // PostTerminalStop's two halves (contract S6, S13): the guest's own stop within BOUND ms, then the host's.
    func guestStopped(withinMs bound:Int) -> Bool
    func hostStop() -> Bool
}
protocol NativeVMFactory: Sendable {
    func make(configuration:VMRunConfiguration) throws -> any NativeVirtualMachine
}

// The production factory: a VZVirtualMachine on its own private serial queue, from the inspected run configuration.
struct VZNativeVMFactory: NativeVMFactory {
    func make(configuration:VMRunConfiguration) throws -> any NativeVirtualMachine { try VZNativeVirtualMachine(run:configuration) }
}

final class VZNativeVirtualMachine: NSObject, NativeVirtualMachine, VZVirtualMachineDelegate, @unchecked Sendable {
    // Provisional host bounds for the VM's own start and the host stop (Phase 3, M28, measures them).
    static let startBoundMs = 60000, stopBoundMs = 10000
    // The run configuration owns the private pipes; it is kept for as long as this VM exists (contract S7).
    private let run:VMRunConfiguration
    private let queue = DispatchQueue(label:"acceptance.native-vm")
    private var machine:VZVirtualMachine?, listener:Port4050Listener?, socketListener:VZVirtioSocketListener?
    private let state = NSLock()
    private var started = false, ended = false
    // S2-R56 m6 (T10-14, contract S14): the configuration is a mutable object, so the factory checks it again right before the
    // VM is made from it: no network device (the device attestation, DESCRIPTOR) and exactly the inspected run configuration
    // (inspectRun: one read-only base, the run's own intact serial pipes, the inspection shell; POLICY). Then validate().
    static func admit(_ run:VMRunConfiguration) throws {
        _ = try NativeGateRun.attest(run)
        try run.appliance.inspectRun(run)
    }
    init(run:VMRunConfiguration) throws {
        self.run = run
        super.init()
        try Self.admit(run)
        do { try run.configuration.validate() } catch { throw VMFailure.start }
        queue.sync {
            let machine = VZVirtualMachine(configuration:run.configuration,queue:queue)
            machine.delegate = self
            self.machine = machine
        }
    }
    func serialIO() throws -> any SerialIO { try run.serialIO() }
    func listen(receiver:Port4050Receiver, port:UInt32) throws {
        try queue.sync {
            guard listener == nil, let device = machine?.socketDevices.first as? VZVirtioSocketDevice else { throw VMFailure.start }
            let delegate = Port4050Listener(receiver:receiver), socket = VZVirtioSocketListener()
            socket.delegate = delegate
            device.setSocketListener(socket,forPort:port)
            listener = delegate; socketListener = socket
        }
    }
    func start() throws {
        let done = DispatchSemaphore(value:0), box = NativeFlag()
        queue.async { [self] in
            guard let machine else { done.signal(); return }
            machine.start { result in
                if case .success = result { box.set() }
                done.signal()
            }
        }
        let finished = done.wait(timeout:.now() + .milliseconds(Self.startBoundMs)) == .success
        // A start that did not answer within its bound may still come up: it counts as started, so the run stops it.
        if box.value || !finished { state.withLock { started = true } }
        guard finished, box.value else { throw VMFailure.start }
    }
    var stopped:Bool { state.withLock { !started || ended } }
    // S2-R56 m2: bounded on the monotonic clock, in relative slices.
    func guestStopped(withinMs bound:Int) -> Bool {
        let end = ContinuousClock.now + .milliseconds(max(0,bound))
        while !stopped {
            let remaining = ContinuousClock.now.duration(to:end)
            guard remaining > .zero else { break }
            Thread.sleep(forTimeInterval:min(Double(NativeRunCancellation.sliceMs) / 1000,NativeRunCancellation.seconds(remaining)))
        }
        return stopped
    }
    func hostStop() -> Bool {
        if stopped { return true }
        let done = DispatchSemaphore(value:0)
        queue.async { [self] in
            guard let machine, machine.canStop else { done.signal(); return }
            machine.stop { error in
                if error == nil { self.markEnded() }
                done.signal()
            }
        }
        _ = done.wait(timeout:.now() + .milliseconds(Self.stopBoundMs))
        return stopped
    }
    private func markEnded() { state.withLock { ended = true } }
    // VZVirtualMachineDelegate, on the VM's queue (VZVirtualMachine.h:97-99).
    func guestDidStop(_ virtualMachine:VZVirtualMachine) { markEnded() }
    func virtualMachine(_ virtualMachine:VZVirtualMachine, didStopWithError error:any Error) { markEnded() }
}
private final class NativeFlag: @unchecked Sendable {
    private let lock = NSLock(); private var flag = false
    var value:Bool { lock.withLock { flag } }
    func set() { lock.withLock { flag = true } }
}

// MARK: - Port 4050 (contract S8; rulings S2-R40, S2-R42)

// The VZ listener delegate for port 4050. VZ calls it on the VM's serial queue, and the connection is established only
// once it returns YES (VZVirtioSocketListener.h:56), so the guest's connect cannot complete, and the guest cannot send,
// before then: an inference from the headers that M27 observes (S2-R40).
final class Port4050Listener: NSObject, VZVirtioSocketListenerDelegate, @unchecked Sendable {
    let receiver:Port4050Receiver, readQueue:DispatchQueue
    init(receiver:Port4050Receiver, readQueue:DispatchQueue = DispatchQueue(label:"acceptance.port4050.read",attributes:.concurrent)) {
        self.receiver = receiver; self.readQueue = readQueue
    }
    func listener(_ listener:VZVirtioSocketListener, shouldAcceptNewConnection connection:VZVirtioSocketConnection,
                  from socketDevice:VZVirtioSocketDevice) -> Bool {
        Port4050Wiring.accept(stream:DescriptorReceiverStream(connection:connection),receiver:receiver,readQueue:readQueue)
    }
}
enum Port4050Wiring {
    // S2-R40: the accept is attributed here, synchronously, inside the delegate; its read (at most 19 bytes within 2000 ms)
    // runs on READQUEUE, never on the VM's queue. An unattributed accept was already counted, made forbidden and closed by
    // the receiver, and is refused.
    static func accept(stream:any ReceiverStream, receiver:Port4050Receiver, readQueue:DispatchQueue) -> Bool {
        let attribution = receiver.accept(stream:stream)
        guard attribution.attributed else { return false }
        readQueue.async { receiver.read(attribution) }
        return true
    }
}
// A port-4050 stream over a connected descriptor: each read polls until the deadline, then reads at most MAX bytes (empty
// at end of file); a read past the deadline throws. CLOSE runs once.
final class DescriptorReceiverStream: ReceiverStream, @unchecked Sendable {
    private let fd:Int32, onClose:@Sendable () -> Void
    private let lock = NSLock(); private var closed = false
    init(fileDescriptor:Int32, close:@escaping @Sendable () -> Void) { fd = fileDescriptor; onClose = close }
    convenience init(connection:VZVirtioSocketConnection) {
        let owned = NativeSocketConnection(connection)
        self.init(fileDescriptor:connection.fileDescriptor,close:{ owned.close() })
    }
    func read(max:Int, deadline:ContinuousClock.Instant) throws -> Data {
        guard max > 0 else { return Data() }
        while true {
            guard !lock.withLock({ closed }) else { throw SerialPipeBroken() }
            let remaining = ContinuousClock.now.duration(to:deadline)
            guard remaining > .zero else { throw SerialWouldBlock() }
            let milliseconds = Swift.max(1,Int(remaining.components.seconds * 1000 + remaining.components.attoseconds / 1_000_000_000_000_000))
            var entry = pollfd(fd:fd,events:Int16(POLLIN),revents:0)
            let ready = poll(&entry,1,Int32(clamping:Swift.min(milliseconds,50)))
            if ready < 0 { if errno == EINTR { continue }; throw SerialPipeBroken() }
            if ready == 0 { continue }
            var bytes = [UInt8](repeating:0,count:max)
            let count = Darwin.read(fd,&bytes,max)
            if count < 0 { if errno == EINTR || errno == EAGAIN { continue }; throw SerialPipeBroken() }
            return Data(bytes[0..<count])
        }
    }
    func close() {
        guard lock.withLock({ () -> Bool in if closed { return false }; closed = true; return true }) else { return }
        onClose()
    }
}
// The connection object keeps its descriptor open until it is closed or released (VZVirtioSocketConnection.h).
private final class NativeSocketConnection: @unchecked Sendable {
    private let connection:VZVirtioSocketConnection
    init(_ connection:VZVirtioSocketConnection) { self.connection = connection }
    func close() { connection.close() }
}

// MARK: - Signals and cancellation (contract S12; Review Focus 4)

// One run's cancellation: the first SIGINT, SIGTERM or SIGHUP. Once cancelled, the run's serial IO fails at its next call,
// so a pending READY, capture or stop returns within one poll slice, and a supervision pause returns at once and reports
// itself interrupted.
final class NativeRunCancellation: @unchecked Sendable {
    // The longest relative wait between two looks at the cancellation and the monotonic deadline.
    static let sliceMs = 10
    private let lock = NSLock()
    private var _signal:Int32?, _failureAtCancel:String?, snapshot:(@Sendable () -> String?)?
    var cancelled:Bool { lock.withLock { _signal != nil } }
    var signal:Int32? { lock.withLock { _signal } }
    // S2-R56 m4: the run's failure as it stood when the cancellation landed (nil when it had none). SNAPSHOT is read
    // before the cancellation becomes visible, so no failure the cancellation itself causes can be taken for an earlier one.
    var failureAtCancel:String? { lock.withLock { _failureAtCancel } }
    func observeFailure(_ snapshot:@escaping @Sendable () -> String?) { lock.withLock { self.snapshot = snapshot } }
    func cancel(signal:Int32) {
        let read = lock.withLock { _signal == nil ? snapshot : nil }
        let failure = read?()
        lock.withLock { if _signal == nil { _signal = signal; _failureAtCancel = failure } }
    }
    // Waits MILLISECONDS on the monotonic clock (S2-R56 m2), in relative slices of at most sliceMs, and returns as soon as
    // the run is cancelled.
    func pause(milliseconds:Int) {
        let end = ContinuousClock.now + .milliseconds(max(0,milliseconds))
        while !cancelled {
            let remaining = ContinuousClock.now.duration(to:end)
            guard remaining > .zero else { return }
            Thread.sleep(forTimeInterval:min(Double(Self.sliceMs) / 1000,Self.seconds(remaining)))
        }
    }
    static func seconds(_ duration:Duration) -> Double {
        Double(duration.components.seconds) + Double(duration.components.attoseconds) / 1e18
    }
}
struct CancellableSupervisionPause: SupervisionPause {
    let cancellation:NativeRunCancellation
    func pause(milliseconds:Int) { cancellation.pause(milliseconds:milliseconds) }
    var interrupted:Bool { cancellation.cancelled }
}
// The run's serial IO: the VM's, failing (as a broken pipe) once the run is cancelled.
final class CancellableSerialIO: SerialIO, @unchecked Sendable {
    private let io:any SerialIO, cancellation:NativeRunCancellation
    init(_ io:any SerialIO, cancellation:NativeRunCancellation) { self.io = io; self.cancellation = cancellation }
    private func live() throws { if cancellation.cancelled { throw SerialPipeBroken() } }
    func wait(writable:Bool, timeoutMs:Int) throws -> Bool { try live(); return try io.wait(writable:writable,timeoutMs:timeoutMs) }
    func read(max:Int) throws -> Data { try live(); return try io.read(max:max) }
    func write(_ data:Data) throws -> Int { try live(); return try io.write(data) }
}
protocol NativeRunSignals: Sendable {
    // Calls HANDLER with the signal number for each SIGINT, SIGTERM or SIGHUP until the installation is removed.
    func install(_ handler:@escaping @Sendable (Int32) -> Void) -> any NativeSignalInstallation
}
protocol NativeSignalInstallation: Sendable { func remove() }
// One delivery source for one signal; the production one is a dispatch signal source.
protocol NativeSignalSource: AnyObject, Sendable { func cancel() }
// Makes the source for NUMBER that calls DELIVER on QUEUE for each such signal.
typealias NativeSignalSourceMaker = @Sendable (Int32, DispatchQueue, @escaping @Sendable () -> Void) -> any NativeSignalSource
// SIGINT, SIGTERM and SIGHUP (S2-R56 m8: a dropped session is a stop too) through signal sources. Each signal is ignored as a
// process action while installed (a kqueue still sees an ignored signal), so none ends the process before the receipt is
// written; removal cancels the sources and restores the previous actions. MAKESOURCE is the source seam (tests inject it).
struct SystemRunSignals: NativeRunSignals {
    static let handled:[Int32] = [SIGINT,SIGTERM,SIGHUP]
    let makeSource:NativeSignalSourceMaker
    init(makeSource:@escaping NativeSignalSourceMaker = SystemRunSignals.dispatchSource) { self.makeSource = makeSource }
    func install(_ handler:@escaping @Sendable (Int32) -> Void) -> any NativeSignalInstallation {
        let queue = DispatchQueue(label:"acceptance.native-run.signals")
        var previous:[(Int32,sigaction)] = [], sources:[any NativeSignalSource] = []
        for number in Self.handled {
            var old = sigaction(), ignore = sigaction()
            ignore.__sigaction_u.__sa_handler = SIG_IGN
            sigemptyset(&ignore.sa_mask)
            sigaction(number,&ignore,&old)
            previous.append((number,old))
            sources.append(makeSource(number,queue) { handler(number) })
        }
        return SystemSignalInstallation(sources:sources,previous:previous)
    }
    static let dispatchSource:NativeSignalSourceMaker = { number,queue,deliver in
        let source = DispatchSource.makeSignalSource(signal:number,queue:queue)
        source.setEventHandler { deliver() }
        source.resume()
        return DispatchSignalSource(source)
    }
}
private final class DispatchSignalSource: NativeSignalSource, @unchecked Sendable {
    private let source:any DispatchSourceSignal
    init(_ source:any DispatchSourceSignal) { self.source = source }
    func cancel() { source.cancel() }
}
private final class SystemSignalInstallation: NativeSignalInstallation, @unchecked Sendable {
    private let lock = NSLock(); private var sources:[any NativeSignalSource], previous:[(Int32,sigaction)]
    init(sources:[any NativeSignalSource], previous:[(Int32,sigaction)]) { self.sources = sources; self.previous = previous }
    func remove() {
        let (taken,actions) = lock.withLock { () -> ([any NativeSignalSource],[(Int32,sigaction)]) in
            defer { sources = []; previous = [] }; return (sources,previous)
        }
        taken.forEach { $0.cancel() }
        for (number,old) in actions { var action = old; sigaction(number,&action,nil) }
    }
}

// MARK: - No broker (decision S2-D9 A; ruling Q12)

protocol NativeBrokerSpawner: Sendable { func spawnBroker(channels:VMChannelSet) throws }
// Stage 2 runs no broker: the native run never asks for one, and this spawner refuses if anything did.
struct NoBrokerSpawner: NativeBrokerSpawner {
    func spawnBroker(channels:VMChannelSet) throws { throw VMFailure.unavailable }
}

// MARK: - The native run's effects

// Everything the native run takes from outside. `system` is the CLI's; tests replace the VM factory, the clock, the
// signals and the host block, never the run's own logic. The capability is never an effect: the run mints it.
struct NativeHostEffects: Sendable {
    var platform:@Sendable () -> (sysname:String, machine:String)
    var entitlement:@Sendable () throws -> Void
    var host:@Sendable () throws -> GateReceiptHost
    var factory:any NativeVMFactory
    var clock:any BrokerClock
    var nonces:any BootstrapNonceSource
    var signals:any NativeRunSignals
    var brokers:any NativeBrokerSpawner
    var inertChannels:@Sendable (UInt32) throws -> InertBrokerChannels
    var pause:@Sendable (NativeRunCancellation) -> any SupervisionPause
    // Task 16a (S2-R61): wraps each timed hashing step of measure-boot (COMPOSE, then each point of the gate's per-gap
    // recheck sequence by name). Production runs the step as is; tests use it to make a step take time or to watch it.
    var measurementHashStep:@Sendable (String, () throws -> Void) throws -> Void = { _, step in try step() }
    // Task 16a fix round 2 (S2-R64): the recheck sequence's budget, host uptime ms from its start; the log's join waits at
    // most until then. Tests shorten it.
    var measurementRecheckBudgetMs:Int = NativeMeasureRechecks.budgetMs
    static let system = NativeHostEffects(
        platform:{ NativeHostEffects.uname() },
        entitlement:{ try VMHost.requireOwnEntitlement() },
        host:{ try NativeHostIdentity.current() },
        factory:VZNativeVMFactory(),clock:SystemBrokerClock(),nonces:SystemBootstrapNonceSource(),
        signals:SystemRunSignals(),brokers:NoBrokerSpawner(),
        inertChannels:{ try InertBrokerChannels.make(uid:$0) },
        pause:{ CancellableSupervisionPause(cancellation:$0) })
    static func uname() -> (sysname:String, machine:String) {
        var name = utsname()
        guard Darwin.uname(&name) == 0 else { return ("","") }
        func text<T>(_ value:T) -> String {
            withUnsafeBytes(of:value) { String(decoding:$0.prefix { $0 != 0 },as:UTF8.self) }
        }
        return (text(name.sysname),text(name.machine))
    }
}
