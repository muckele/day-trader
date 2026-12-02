import Foundation
import Darwin
import CryptoKit
import Security

// Stage 2 Task 14b (contract S7, S8, S9, S12, S13, S14; rulings S2-R42, S2-R44, S2-R48, S2-R49, S2-R50, S2-R51, S2-R55): the
// CLI's native run. bootstrap-check reads its inputs, establishes the run's identity, then runs the VM through the
// NativeHostEffects seams and writes the receipt on every terminal path. measure-boot runs the same start in MEASURE mode.
//
// Order of one gate run (no VZ object exists before step 2):
//  1. the host is Darwin arm64; the entitlement probe (S9; scan X21, X32);
//  2. the inputs (S2-R51 Q2): the manifest, byte-canonical (S2-R49), and beside it base, kernel, initramfs and the three
//     sidecars; release.json; the read-back directory with build.json; the receipt's host block; the verified release;
//     the capability, minted in memory (a gate run only: measure-boot mints none, S2-R74); then the run's identity. A
//     failure here writes no receipt: no receipt can name it;
//  3. from here every path writes the receipt (S12): the signal handlers (SIGINT, SIGTERM); the inert broker channels
//     (S8); the run configuration and its device attestation (zero network devices); the channel set; the native
//     population; the VM from the factory (not started); the port over its serial IO; the native composition, before INIT
//     (S2-R55: the INIT gap then holds three base hashes, not four); the port-4050 listener; the VM's start; INIT (the
//     call site of BootstrapInit.build(run:…), contract S7); admission; supervision (S13);
//  4. the terminal handling: where supervise never ran, the port's own stop and the bounded guest stop
//     (PostTerminalStop.finish, S2-R42); the VM's host stop if it still runs; the channels closed and unreadAtClose == 0
//     enforced (S8, S2-R42); the run's failure code (S2-R48); the receipt.

// MARK: - The inputs (ruling S2-R51)

struct NativeRunInputs: Sendable {
    let appliance:ArtifactVerifiedAppliance, members:ValidatedExecutableMembers, readBack:URL
    let inventory:ReceiverInventory, runtime:NativeRuntimeIdentity
    let release:NativeRelease, releaseDirectory:URL, build:GateBuildRecord, digests:GateReceiptAppliance

    static func read(_ invocation:BootstrapInvocation) throws -> NativeRunInputs {
        let manifestURL = URL(fileURLWithPath:invocation.manifest), directory = manifestURL.deletingLastPathComponent()
        let bytes = try NativeSidecar.read(manifestURL.lastPathComponent,in:directory)
        let manifest = try ApplianceManifest.decode(bytes)
        // S2-R49: the receipt's manifestDigest is the host's canonical re-encoding, and the verifier hashes the file's
        // bytes, so the file must be that encoding.
        guard applianceHash(bytes) == manifest.digest else { throw ApplianceFailure.identityMismatch }
        try manifest.requireNativeComposition()
        let appliance = try manifest.verifyArtifacts(locations:["base","kernel","initramfs"].reduce(into:[:]) { $0[$1] = directory.appendingPathComponent($1) },
                                                     expectedManifestDigest:manifest.digest)
        let records = try NativeSidecar.executableMembers(try NativeSidecar.read(NativeSidecar.executableMembersName,in:directory),manifest:manifest)
        let readBack = URL(fileURLWithPath:invocation.readback)
        let members = try ValidatedExecutableMembers.native(manifest:manifest,records:records,bytes:try readBackBytes(records,in:readBack))
        let inventory = try NativeSidecar.receiverInventory(try NativeSidecar.read(NativeSidecar.receiverCatalogueName,in:directory),manifest:manifest)
        let runtime = try NativeSidecar.runtimeIdentity(try NativeSidecar.read(NativeSidecar.runtimeIdentityName,in:directory),manifest:manifest)
        let releaseURL = URL(fileURLWithPath:invocation.release)
        let release = try NativeRelease.read(releaseURL)
        let build = try GateBuildRecord.read(readback:readBack)
        return NativeRunInputs(appliance:appliance,members:members,readBack:readBack,inventory:inventory,runtime:runtime,
                               release:release,releaseDirectory:releaseURL.deletingLastPathComponent(),build:build,
                               digests:try digests(manifest))
    }
    // The receipt's appliance digests (S2-R49; S2-R51 Q5): the manifest's digest, its three outputs, its v2 composition
    // record's referenceDigest, and the SHA-256 of appliance/abi-coverage-v2.json, read beside the schema as ApplianceSchema
    // reads it (the file the verifier reads beside itself).
    static func digests(_ manifest:ApplianceManifest) throws -> GateReceiptAppliance {
        guard let document = try JSONSerialization.jsonObject(with:try manifest.canonicalBytes()) as? [String:Any],
              let outputs = document["outputs"] as? [[String:Any]],
              let reference = ((document["policy"] as? [String:Any])?["bootstrapComposition"] as? [String:Any])?["referenceDigest"] as? String
              else { throw ApplianceFailure.invalidManifest }
        func output(_ id:String) throws -> String {
            guard let digest = outputs.first(where:{ $0["id"] as? String == id })?["sha256"] as? String else { throw ApplianceFailure.invalidManifest }
            return digest
        }
        return GateReceiptAppliance(manifestDigest:manifest.digest,kernelSHA256:try output("kernel"),initramfsSHA256:try output("initramfs"),
                                    baseSHA256:try output("base"),eventReferenceDigest:reference,coverageDigest:try coverageDigest())
    }
    static func coverageDigest() throws -> String {
        let url = URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("appliance/abi-coverage-v2.json")
        guard let data = try? Data(contentsOf:url) else { throw ApplianceFailure.invalidManifest }
        return applianceHash(data)
    }
    // Each read-back program's bytes by installed path (its file is the path's last component): regular files only. The
    // native inventory then retains each file strictly (single link, no write or set-id bit, never a link).
    private static func readBackBytes(_ records:[ExecutableMemberRecord], in directory:URL) throws -> [String:Data] {
        var result:[String:Data] = [:]
        for row in records {
            let url = directory.appendingPathComponent(NativeSidecar.readBackName(row.installedPath))
            var facts = stat()
            guard lstat(url.path,&facts) == 0, facts.st_mode & S_IFMT == S_IFREG, let data = try? Data(contentsOf:url)
                  else { throw ApplianceFailure.artifactMismatch }
            result[row.installedPath] = data
        }
        return result
    }
}

// MARK: - The run's start (the parts it makes, in order)

final class NativeRunParts: @unchecked Sendable {
    let receiver = Port4050Receiver(), cancellation:NativeRunCancellation
    var inert:InertBrokerChannels?, configuration:VMRunConfiguration?, channels:VMChannelSet?, run:RunConfiguration?
    var population:NativeBootstrapPopulationAuthority?, machine:(any NativeVirtualMachine)?, port:SerialBootstrapPort?
    // Task 16a (S2-R60 Q4; measurement item M28): the clock sample INIT's hostWallMs came from, and the VM start's host
    // monotonic span; nil until each happened.
    var initSample:ClockSample?, startBegan:Int?, startEnded:Int?, started = false, clock:(any BrokerClock)?
    init(cancellation:NativeRunCancellation) { self.cancellation = cancellation }

    // Step 3, up to the VM made but not started. The inert set comes first, so the run's own pipes land above fd 35.
    func make(_ inputs:NativeRunInputs, bootstrap:BootstrapConfiguration, capability:Data, effects:NativeHostEffects) throws {
        let uid = getuid()
        let inert = try effects.inertChannels(uid); self.inert = inert
        clock = effects.clock
        let configuration = try inputs.appliance.runConfiguration(); self.configuration = configuration
        let devices = try NativeGateRun.attest(configuration)
        let channels = VMChannelSet(brokerFacts:inert.facts,broker:inert.broker,
            console:[try Self.serialChannel(configuration.serial.vmRead,.serialInput),
                     try Self.serialChannel(configuration.serial.vmWrite,.serialOutput),inert.terminal],uid:uid)
        self.channels = channels
        try channels.validate()
        let run = RunConfiguration(appliance:inputs.appliance,bootstrap:bootstrap,channels:channels,capability:capability)
        self.run = run
        population = try NativeVMHost.qualifyBootstrapPopulation(run:run,members:inputs.members,readBack:inputs.readBack)
        let machine = try effects.factory.make(configuration:configuration); self.machine = machine
        let made = SerialBootstrapPort(io:CancellableSerialIO(try machine.serialIO(),cancellation:cancellation),clock:effects.clock,
                                       receiver:receiver,devices:devices)
        port = made
        // S2-R56 m4: a signal keeps a failure the port had already recorded. S2-R57: the port is held weakly here, since the
        // port holds its CancellableSerialIO, which holds this cancellation; once the run lets go of the port it is released,
        // and its serial IO with it (contract S7: the IO then returns the pipes' loan).
        cancellation.observeFailure { [weak made] in made?.failure?.rawValue }
    }
    // The run's failure code (S2-R48, S2-R56 m4): without a signal, the port's first failure, else the run's error. After a
    // signal, a failure recorded before it keeps its code (the port's at that instant, else an error caught before it);
    // only a run that had not failed is CANCELLED.
    func runFailure(error:(any Error)?, errorBeforeCancel:Bool) -> String? {
        guard cancellation.cancelled else { return GateReceipt.runFailureCode(port:port?.failure,error:error) }
        if let earlier = cancellation.failureAtCancel { return earlier }
        if errorBeforeCancel, let error { return GateReceipt.runFailureCode(port:nil,error:error) }
        return GateReceipt.runFailureCode(port:nil,error:VMFailure.cancelled)
    }
    // One VM-side serial channel owner for the channel set (S8): the run's own pipe end, its facts as observed now. The
    // pipes belong to PrivateSerialPipes, so disposing the owner closes nothing (contract S7).
    static func serialChannel(_ handle:FileHandle, _ purpose:OwnedVMChannel.Purpose) throws -> OwnedVMChannel {
        let fd = handle.fileDescriptor
        var facts = stat()
        let flags = fcntl(fd,F_GETFL)
        guard fstat(fd,&facts) == 0, flags >= 0, facts.st_mode & S_IFMT == S_IFIFO else { throw VMFailure.descriptor }
        return OwnedVMChannel(purpose:purpose,facts:DescriptorFacts(fd:fd,kind:.pipe,direction:flags & O_ACCMODE,uid:facts.st_uid,
            device:UInt64(UInt32(bitPattern:facts.st_dev)),inode:facts.st_ino,tty:isatty(fd) != 0),dispose:{})
    }
    // The run's INIT (contract S7): the INIT builder's one native call site.
    func initial(_ inputs:NativeRunInputs, mode:BootstrapInit.Mode, rolePolicyDigest:String, clock:any BrokerClock) throws -> BootstrapInit {
        guard let run, let population else { throw VMFailure.admissionUnavailable }
        let sample = try clock.sample()
        initSample = sample
        return try BootstrapInit.build(run:run,mode:mode,rolePolicyDigest:rolePolicyDigest,epoch:NativeBootstrapComposition.epoch,
            runtimeIdentity:inputs.runtime.runtime,inventory:inputs.inventory,programPins:population.programPins,
            hostWallMs:sample.wall,buildEpochMs:inputs.runtime.buildEpochMs)
    }
    // The listener, then the VM's start; never once the run is cancelled. The start's span is kept for M28 (Task 16a).
    func start(_ inputs:NativeRunInputs) throws {
        guard let machine, !cancellation.cancelled else { throw VMFailure.cancelled }
        try machine.listen(receiver:receiver,port:inputs.appliance.plan.socketPort)
        startBegan = try? clock?.sample().monotonic
        defer { startEnded = try? clock?.sample().monotonic }
        try machine.start()
        started = true
    }
    // Step 4's end: the VM's host stop if it still runs, then the channels closed. Returns the inert set's unread count
    // (S8, S2-R42: a run's stop requires 0).
    func finish() -> Int {
        if let machine, !machine.stopped { _ = machine.hostStop() }
        if let channels { channels.close() } else if let inert { (inert.broker + [inert.terminal]).forEach { $0.close() } }
        return inert?.unreadAtClose ?? 0
    }
}

// PostTerminalStop's control over the run's VM. Once the run is cancelled the guest is not waited for: the host stops it.
final class NativeGuestStop: GuestStopControl, @unchecked Sendable {
    private let machine:(any NativeVirtualMachine)?, cancellation:NativeRunCancellation
    init(_ machine:(any NativeVirtualMachine)?, cancellation:NativeRunCancellation) { self.machine = machine; self.cancellation = cancellation }
    func guestStopped(withinMs bound:Int) -> Bool {
        guard let machine else { return true }
        return cancellation.cancelled ? machine.stopped : machine.guestStopped(withinMs:bound)
    }
    func hostStop() -> Bool { machine?.hostStop() ?? true }
}

// MARK: - bootstrap-check and measure-boot

struct NativeGateResult: Sendable { let receipt:GateReceipt, url:URL }
// A measurement run's record, the guest's TERMINAL if one was read, and the run's own failure code when the measurement did
// not complete (S2-R56 m3; Task 16a): the CLI then exits 78 with it. The host log lies beside the record (S2-R61). The
// note's counts (S2-R63 m4): the failed rechecks among those logged, how the VM stopped and the inert channels' unread
// bytes; they never change the exit status.
struct NativeMeasureResult: Sendable {
    let record:MeasurementRecord, url:URL, hostLog:URL, terminal:SerialTerminal?, runFailure:String?
    let failedRechecks:Int, rechecks:Int, stopReason:String, inertUnread:Int
}

extension VMHost {
    // bootstrap-check (contract S12): the receipt of one native gate run, written at <release directory>/gate-receipt.json.
    // Throws only before the run's identity is known (then no receipt can name the run) or when the receipt cannot be
    // written.
    // From the run's start until its receipt is written, SIGINT, SIGTERM and SIGHUP cancel the run instead of ending the process.
    static func bootstrapCheck(invocation:BootstrapInvocation, effects:NativeHostEffects) throws -> NativeGateResult {
        let start = try NativeGateRun.prepare(invocation,effects:effects,record:NativeGateRun.receiptName,mode:.gate)
        let cancellation = NativeRunCancellation()
        let signals = effects.signals.install { cancellation.cancel(signal:$0) }
        defer { signals.remove() }
        let receipt = GateReceipt.make(identity:start.identity,outcome:NativeGateRun.gate(start,effects:effects,cancellation:cancellation))
        try receipt.write(to:start.url)
        return NativeGateResult(receipt:receipt,url:start.url)
    }
    // measure-boot (contract S11; Task 16a, rulings S2-R59, S2-R60, S2-R61): the same start in MEASURE mode; never an
    // admission or a verdict. The record at <release directory>/measurement-record.json holds the guest's MEASUREMENT items as
    // it sent them (any item it did not send is UNAVAILABLE), each with the host's own c10 ids, and the host's own M24, M27
    // and M28; the host log (measurement-host-log.json) lies beside it. A measurement record is never gate evidence.
    static func measureBoot(invocation:BootstrapInvocation, effects:NativeHostEffects) throws -> NativeMeasureResult {
        let start = try NativeGateRun.prepare(invocation,effects:effects,record:NativeGateRun.measurementName,
                                              beside:[MeasurementHostLog.fileName],mode:.measure)
        let cancellation = NativeRunCancellation()
        let signals = effects.signals.install { cancellation.cancel(signal:$0) }
        defer { signals.remove() }
        let run = NativeGateRun.measure(start,effects:effects,cancellation:cancellation)
        // S2-R63 m3: a repeated id keeps its first item; it never traps.
        let guest = Dictionary(run.items.map { ($0.id,$0) },uniquingKeysWith:{ first,_ in first })
        let items = try MeasurementItem.ids.map { id in try run.host[id] ?? guest[id] ?? MeasurementItem.unavailable(id) }
        let record = try MeasurementRecord.make(host:start.identity.host,appliance:start.identity.appliance,build:start.identity.build,items:items)
        // S2-R63 m1: the log names the run and the record. It is encoded and written first, so a log that cannot be encoded or
        // written leaves no record behind; a record that cannot be written takes its log with it.
        let log = try MeasurementHostLog.make(runId:start.identity.runId,recordSHA256:applianceHash(record.bytes),
                                              composeMs:run.composeMs,results:run.rechecks)
        let logURL = start.url.deletingLastPathComponent().appendingPathComponent(MeasurementHostLog.fileName)
        try GateReceipt.writeDurable(log.bytes,to:logURL)
        do { try GateReceipt.writeDurable(record.bytes,to:start.url) } catch { unlink(logURL.path); throw error }
        return NativeMeasureResult(record:record,url:start.url,hostLog:logURL,terminal:run.terminal,runFailure:run.failure,
            failedRechecks:run.rechecks.filter { $0.failureKind != nil }.count,rechecks:run.rechecks.count,
            stopReason:run.stopReason,inertUnread:run.inertUnread)
    }
}

// MARK: - The measurement run (Task 16a; contract S11, S7; rulings S2-R59, S2-R60 Q4, Q5, Q6, S2-R61)

// What one measurement run observed: the guest's items as read, the host's own items, the compose time and the timed
// recheck points for the host log, the guest's TERMINAL, the run's failure code when the measurement did not complete, how
// the VM stopped and the inert channels' unread count.
struct NativeMeasureRun: Sendable {
    let items:[MeasurementItem], host:[String:MeasurementItem], composeMs:Int?, rechecks:[MeasurementHostLog.Result]
    let terminal:SerialTerminal?, failure:String?, stopReason:String, inertUnread:Int
}

// S2-R61 (contract S7): the gate's per-gap recheck sequence (MeasurementHostLog.schedule), run once on its own host thread,
// never the serial reader's, so no record read (and in Task 16b no RECEIVER reply) ever waits on hashing. Each point goes
// through the measurement hash step and is timed on the host monotonic clock; a failed point is kept with its fixed kind
// and the next point runs; vmRunning is read as the point finishes. The thread reaches the composition (and so the run's
// port) and the VM only through this owner, which lets go of both once the sequence ends: nothing keeps the port after
// the run (contract S7, S2-R57).
// S2-R64: the run never waits for the sequence before its stop path. It joins the sequence only to write the log, and
// only until the sequence's budget (host uptime from its start) has passed. A cancelled run, or a sequence whose join has
// closed, starts no further point; a point still running when the join closes is logged FAILED RECHECK_UNFINISHED.
final class NativeMeasureRechecks: @unchecked Sendable {
    // The sequence's provisional budget: about three times the nine points at S7's assumed floor (about 19 s). Phase 3
    // measures it.
    static let budgetMs = 60000
    static let unfinishedKind = "RECHECK_UNFINISHED"
    private let lock = NSLock(), done = DispatchSemaphore(value:0), deadline:DispatchTime
    private var results:[MeasurementHostLog.Result] = [], running:MeasurementHostLog.Point?, closed = false
    private var composition:NativeBootstrapComposition?, machine:(any NativeVirtualMachine)?
    private init(composition:NativeBootstrapComposition, machine:(any NativeVirtualMachine)?, budgetMs:Int) {
        self.composition = composition; self.machine = machine
        deadline = .now() + .milliseconds(max(0,budgetMs))
    }
    static func start(composition:NativeBootstrapComposition, machine:(any NativeVirtualMachine)?, clock:any BrokerClock,
                      step:@escaping @Sendable (String, () throws -> Void) throws -> Void,
                      cancellation:NativeRunCancellation, budgetMs:Int = NativeMeasureRechecks.budgetMs) -> NativeMeasureRechecks {
        let owner = NativeMeasureRechecks(composition:composition,machine:machine,budgetMs:budgetMs)
        let thread = Thread {
            for point in MeasurementHostLog.schedule where !cancellation.cancelled {
                guard let composition = owner.begin(point) else { break }
                let begin = try? clock.sample().monotonic
                var kind:String?
                do {
                    try step(point.gap + "/" + point.name) {
                        if point.scope == .full { try composition.measurementRecheck() } else { try composition.measurementApplianceRecheck() }
                    }
                } catch { kind = MeasurementHostLog.failureKind(error) }
                let end = try? clock.sample().monotonic
                owner.end(point,ms:begin.flatMap { from in end.map { $0 - from } },failureKind:kind)
            }
            owner.lock.withLock { owner.composition = nil; owner.machine = nil; owner.running = nil }
            owner.done.signal()
        }
        thread.name = "acceptance.measure.rechecks"
        thread.start()
        return owner
    }
    // The next point's composition, unless the join has closed.
    private func begin(_ point:MeasurementHostLog.Point) -> NativeBootstrapComposition? {
        lock.withLock {
            guard !closed, let composition else { return nil }
            running = point
            return composition
        }
    }
    private func end(_ point:MeasurementHostLog.Point, ms:Int?, failureKind:String?) {
        lock.withLock {
            guard !closed else { return }
            results.append(MeasurementHostLog.Result(point:point,ms:ms,failureKind:failureKind,vmRunning:machine.map { !$0.stopped } ?? false))
            running = nil
        }
    }
    // The points for the log (S2-R64): once the sequence has ended or its budget has passed, whichever is first. The join
    // then closes, so a point still running is logged FAILED RECHECK_UNFINISHED (no time; vmRunning as of now) and no
    // further point starts or is kept. Task 16b-1 (S2-R65 N6), completed by fix round 1 (review m3, S2-R69): a
    // cancellation closes the join at once, whether it came before the join or arrives while the join waits: the wait
    // looks at CANCELLATION every NativeRunCancellation.sliceMs (10 ms), so it never waits out the budget after a
    // signal. A point still running is then logged RECHECK_UNFINISHED the same way.
    func join(cancellation:NativeRunCancellation? = nil) -> [MeasurementHostLog.Result] {
        while cancellation?.cancelled != true {
            let slice = DispatchTime.now() + .milliseconds(NativeRunCancellation.sliceMs)
            if done.wait(timeout:min(slice,deadline)) == .success || DispatchTime.now() >= deadline { break }
        }
        return lock.withLock {
            closed = true
            guard let running else { return results }
            return results + [MeasurementHostLog.Result(point:running,ms:nil,failureKind:Self.unfinishedKind,
                                                         vmRunning:machine.map { !$0.stopped } ?? false)]
        }
    }
}

extension NativeGateRun {
    // S2-R60 Q5 (contract S7, S11): the measurement phase's one deadline, host monotonic. Every record must arrive by the
    // binding's expiry, read on the monotonic clock from INIT's sample, and the whole phase within runTimeoutMs of that
    // sample: the earlier of the two. An expiry already passed leaves none. A provisional host bound; Phase 3 measures it.
    static func measurementDeadline(initSample:ClockSample, expiresAt:Int, runTimeoutMs:Int) -> Int {
        initSample.monotonic + max(0,min(expiresAt - initSample.wall,runTimeoutMs))
    }

    // A measurement run: the gate's start in MEASURE mode. The composition comes before INIT, as the gate's does, timed
    // through the measurement hash step (COMPOSE), and is never admitted. Once INIT is written the gate's per-gap recheck
    // sequence runs on its own thread (S2-R61) while this thread reads the 28 records and the guest's TERMINAL by the
    // phase's deadline. Once the phase ends (or the run is cancelled) the stop path starts at once, whatever the sequence
    // is doing (S2-R64): the port's own stop (a no-op once TERMINAL was read), the bounded guest stop and the VM's host stop.
    // The sequence goes on meanwhile, and its vmRunning flags show the stop; it is joined, bounded, only for the log.
    static func measure(_ start:Start, effects:NativeHostEffects, cancellation:NativeRunCancellation) -> NativeMeasureRun {
        let parts = NativeRunParts(cancellation:cancellation), clock = effects.clock
        var error:(any Error)?, errorBeforeCancel = false, composeMs:Int?, rechecks:NativeMeasureRechecks?
        do {
            try parts.make(start.inputs,bootstrap:start.bootstrap,capability:start.capability,effects:effects)
            guard let run = parts.run, let port = parts.port, let population = parts.population else { throw VMFailure.admissionUnavailable }
            var composed:NativeBootstrapComposition?
            let began = try? clock.sample().monotonic
            try effects.measurementHashStep("COMPOSE") {
                composed = try NativeVMHost.composeBootstrap(run:run,port:port,population:population,clock:clock,nonces:effects.nonces)
            }
            composeMs = began.flatMap { from in (try? clock.sample().monotonic).map { $0 - from } }
            guard let composition = composed else { throw VMFailure.admissionUnavailable }
            try parts.start(start.inputs)
            try port.open(initial:try parts.initial(start.inputs,mode:.measure,rolePolicyDigest:composition.rolePolicyDigest,clock:clock))
            guard let sample = parts.initSample else { throw VMFailure.admissionUnavailable }
            let end = measurementDeadline(initSample:sample,expiresAt:start.bootstrap.binding.expiresAt,
                                          runTimeoutMs:start.bootstrap.binding.manifest.durationMs)
            rechecks = NativeMeasureRechecks.start(composition:composition,machine:parts.machine,clock:clock,
                                                   step:effects.measurementHashStep,cancellation:cancellation,
                                                   budgetMs:effects.measurementRecheckBudgetMs)
            var ended = false
            for id in MeasurementItem.ids where !ended {
                if try port.readMeasurement(id,until:end) == nil { ended = true }
            }
            if !ended { _ = try port.readMeasurement(nil,until:end) }
        } catch let failure { error = failure; errorBeforeCancel = !cancellation.cancelled }
        let guestStop = unsupervised(parts,error:error).guestStop
        let inertUnread = parts.finish()
        let results = rechecks?.join(cancellation:cancellation) ?? []
        let port = parts.port, terminal = port?.terminal
        // S2-R56 m3, tightened by Task 16a (adopted by S2-R61): a code unless the measurement completed (all 28 records, then
        // a MEASURED TERMINAL, with no failure): the run's own code first; else a guest TERMINAL's other code; else
        // MEASUREMENT_INCOMPLETE after a MEASURED TERMINAL that came early; else RUN_FAILED when no TERMINAL was read.
        var failure = parts.runFailure(error:error,errorBeforeCancel:errorBeforeCancel)
        let complete = port?.measurements.count == MeasurementItem.ids.count && terminal?.code == "MEASURED"
        if failure == nil, !complete {
            failure = terminal.map { $0.code == "MEASURED" ? "MEASUREMENT_INCOMPLETE" : $0.code } ?? "RUN_FAILED"
        }
        let stop = stopReason(parts,guestStop:guestStop)
        var host:[String:MeasurementItem] = [:]
        host["M24"] = try? MeasurementItem.host("M24",status:port == nil ? .unavailable:.observed,
                                                value:port.map { .record(["strayBytes":.integer($0.strayBytes)]) } ?? .null)
        host["M27"] = try? m27(parts)
        host["M28"] = try? m28(parts,port:port,stop:stop)
        return NativeMeasureRun(items:port?.measurements ?? [],host:host,composeMs:composeMs,rechecks:results,terminal:terminal,
                                failure:failure,stopReason:stop,inertUnread:inertUnread)
    }
    // How the VM stopped: POWERED_OFF (the guest), HOST_STOPPED or HOST_STOP_FAILED, or NOT_STARTED.
    private static func stopReason(_ parts:NativeRunParts, guestStop:GuestStopOutcome) -> String {
        switch (parts.started,guestStop) {
        case (false,_): return "NOT_STARTED"
        case (true,.poweredOff): return "POWERED_OFF"
        case (true,.hostStopped): return "HOST_STOPPED"
        case (true,.hostStopFailed): return "HOST_STOP_FAILED"
        }
    }
    // M27 (S2-D9; Task 16b-1): port 4050's accepts per window, from the run's own receiver: each closed window in close
    // order {positive, accepts, deliveries}, and the receiver's totals and health. UNAVAILABLE when the VM never started
    // (no listener ran).
    private static func m27(_ parts:NativeRunParts) throws -> MeasurementItem {
        guard parts.started else { return try MeasurementItem.unavailable("M27") }
        let receiver = parts.receiver
        let windows = receiver.windows.map { window -> SerialJSON in
            .record(["positive":.bool(window.positive),"accepts":.integer(window.accepts),"deliveries":.integer(window.deliveries)])
        }
        return try MeasurementItem.host("M27",status:.observed,value:.record([
            "windows":.array(windows),"acceptsTotal":.integer(receiver.acceptsTotal),
            "acceptsOutsideWindows":.integer(receiver.acceptsOutsideWindows),
            "positiveAccepts":.integer(receiver.positiveAccepts),"healthy":.bool(receiver.healthy)]))
    }
    // M28 (S2-D10; S2-R60 Q4): whether the VM started, its start latency, READY's arrival after the start, the lag of INIT's
    // hostWallMs behind INIT's write (host monotonic, from the sample hostWallMs came from), and how the VM stopped (STOP).
    // UNAVAILABLE when no VM was made.
    private static func m28(_ parts:NativeRunParts, port:SerialBootstrapPort?, stop:String) throws -> MeasurementItem {
        guard parts.machine != nil else { return try MeasurementItem.unavailable("M28") }
        let events = port?.events ?? []
        let ready = events.first { $0.direction == .guest && $0.kind == .ready }?.atMs
        let written = events.first { $0.direction == .host && $0.kind == .hostInit }?.atMs
        func span(_ from:Int?, _ to:Int?) -> SerialJSON { if let from, let to, to >= from { return .integer(to - from) }; return .null }
        return try MeasurementItem.host("M28",status:.observed,value:.record([
            "started":.bool(parts.started),"startLatencyMs":span(parts.startBegan,parts.startEnded),
            "readyAfterStartMs":span(parts.started ? parts.startEnded:nil,ready),
            "initWallLagMs":span(parts.initSample?.monotonic,written),"stopReason":.string(stop)]))
    }
}

enum NativeGateRun {
    static let receiptName = "gate-receipt.json", measurementName = "measurement-record.json"
    // A run's code when a byte was written into, or never read from, an inert channel (S8, S2-R42).
    static let inertUnreadCode = "INERT_CHANNEL_UNREAD"
    // The supervision schedule (S13); its window is also the receipt's windowMs where supervise never ran.
    static let schedule = SupervisionSchedule.standard

    // CAPABILITY is the gate run's 32 bytes, and empty for a measurement run, which mints none (S2-R60 Q2; S2-R74).
    struct Start: Sendable {
        let inputs:NativeRunInputs, bootstrap:BootstrapConfiguration, capability:Data, identity:GateReceiptIdentity, url:URL
    }
    // Steps 1 and 2. Nothing here makes a VZ object. BESIDE names the files written next to the record (Task 16a: the
    // measurement host log); each must be free too. MODE says whether a capability is minted: GATE only.
    static func prepare(_ invocation:BootstrapInvocation, effects:NativeHostEffects, record name:String,
                        beside:[String] = [], mode:BootstrapInit.Mode) throws -> Start {
        let platform = effects.platform()
        guard platform.sysname == "Darwin", platform.machine == "arm64" else { throw VMFailure.unavailable }
        try effects.entitlement()
        let inputs = try NativeRunInputs.read(invocation)
        let host = try effects.host()
        let sample = try effects.clock.sample()
        let (bootstrap,capability) = try configuration(inputs,at:sample,mode:mode)
        let identity = try GateReceiptIdentity(build:inputs.build,host:host,appliance:inputs.digests,runId:bootstrap.binding.runID,
                                               hostStartedAtMs:sample.wall)
        // Somewhere durable to write the record (contract S12), and one record per release, both before any VM.
        let url = inputs.releaseDirectory.appendingPathComponent(name)
        _ = try GateReceipt.durableDirectory(of:url)
        for path in [url] + beside.map({ url.deletingLastPathComponent().appendingPathComponent($0) }) {
            var facts = stat()
            guard lstat(path.path,&facts) != 0, errno == ENOENT else { throw GateReceiptFailure.write }
        }
        return Start(inputs:inputs,bootstrap:bootstrap,capability:capability,identity:identity,url:url)
    }
    // The run's BootstrapConfiguration from the verified release (S2-R51 Q4): runId, configIdentity and origins from the
    // candidate release, verified at the start sample; a GATE run's capability minted here, in memory only, and none for a
    // MEASURE run (its binding holds zero bytes; S2-R60 Q2, Task 17 checkpoint review m5, S2-R74); the limits, the duration
    // (runTimeoutMs) and so the expiry (start + duration) from the manifest's resources; the first tunnel sequence 1.
    static func configuration(_ inputs:NativeRunInputs, at sample:ClockSample,
                              mode:BootstrapInit.Mode) throws -> (BootstrapConfiguration,Data) {
        let release = inputs.release, resources = inputs.appliance.manifest.resources
        let payload:[String:Any]
        do {
            let authority = try ReleaseAuthority(expectedRelease:release.expectedRelease,publicKey:release.publicKey,
                maxAgeMs:release.maxAgeMs,notBefore:release.notBefore,deadline:release.releaseDeadline)
            let verified = try ReceiptVerifier.verifyRelease(release.candidateRelease,authority:authority,atWallTime:sample.wall)
            guard let inspected = ReceiptVerifier.inspectRelease(verified,authority:authority,atWallTime:sample.wall)
                  else { throw VMFailure.invalidSignature }
            payload = inspected
        } catch { throw VMFailure.invalidSignature }
        guard let runID = payload["runId"] as? String, let config = payload["configIdentity"] as? String,
              let origins = payload["origins"] as? [String:String], let frontend = origins["FRONTEND"], let backend = origins["BACKEND"],
              let bytes = resources["aggregateTunnelBytes"], let idle = resources["idleTimeoutMs"], let duration = resources["runTimeoutMs"],
              sample.wall <= SerialJSON.safeInteger - duration else { throw VMFailure.binding }
        var capability = Data()
        if mode == .gate {
            capability = Data(count:32)
            guard capability.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault,32,$0.baseAddress!) }) == errSecSuccess
                  else { throw VMFailure.binding }
        }
        let limits = BrokerLimits(bytes:bytes,idleMs:idle)
        let binding = RunBinding(runID:runID,capability:capability,expiresAt:sample.wall + duration,firstSequence:1,
            manifest:BrokerManifest(identity:inputs.appliance.manifest.digest,limits:limits,durationMs:duration),
            configIdentity:config,origins:[.frontend:frontend,.backend:backend])
        return (BootstrapConfiguration(expectedRelease:release.expectedRelease,candidateRelease:release.candidateRelease,
            publicKey:release.publicKey,binding:binding,limits:limits,maxAgeMs:release.maxAgeMs,notBefore:release.notBefore,
            releaseDeadline:release.releaseDeadline),capability)
    }
    // The device attestation (T10-14; contract S1, S8): the configuration the VM is made from has no network device, so
    // every IP receiver row is answered NO_NETWORK_DEVICE; otherwise the run stops before the VM exists.
    static func attest(_ configuration:VMRunConfiguration) throws -> BootstrapDeviceAttestation {
        let devices = BootstrapDeviceAttestation(configuration:configuration.configuration)
        guard devices.networkDevices == 0 else { throw VMFailure.descriptor }
        return devices
    }

    // Steps 3 and 4 of a gate run. Never throws: every path ends in the receipt's outcome.
    static func gate(_ start:Start, effects:NativeHostEffects, cancellation:NativeRunCancellation) -> GateReceiptOutcome {
        let parts = NativeRunParts(cancellation:cancellation)
        var error:(any Error)?, errorBeforeCancel = false, composition:NativeBootstrapComposition?
        var qualification:BootstrapQualification?, supervisor:BootstrapSupervisor?
        do {
            try parts.make(start.inputs,bootstrap:start.bootstrap,capability:start.capability,effects:effects)
            guard let run = parts.run, let port = parts.port, let population = parts.population, let machine = parts.machine
                  else { throw VMFailure.admissionUnavailable }
            let composed = try NativeVMHost.composeBootstrap(run:run,port:port,population:population,clock:effects.clock,nonces:effects.nonces)
            composition = composed
            try parts.start(start.inputs)
            try port.open(initial:try parts.initial(start.inputs,mode:.gate,rolePolicyDigest:composed.rolePolicyDigest,clock:effects.clock))
            let admitted = try NativeVMHost.bootstrapCheck(run:run,composition:composed)
            qualification = admitted
            let watcher = BootstrapSupervisor(schedule:schedule,port:port,clock:effects.clock,pause:effects.pause(cancellation),
                                              guest:NativeGuestStop(machine,cancellation:cancellation))
            supervisor = watcher
            _ = try watcher.supervise(qualification:admitted)
        } catch let failure { error = failure; errorBeforeCancel = !cancellation.cancelled }
        let port = parts.port
        let supervision = supervisor?.outcome ?? unsupervised(parts,error:error)
        let unread = parts.finish()
        let runFailure = parts.runFailure(error:error,errorBeforeCancel:errorBeforeCancel) ?? (unread != 0 ? inertUnreadCode:nil)
        // S2-R48: the admission's fields come from the admitted HANDOFF (the qualification's own proof) and the S2-R2 adoption.
        let adoption = qualification == nil ? nil : composition?.adoption
        let admission = qualification.flatMap { q in adoption.map {
            GateReceiptAdmission(proof:q.admittedProof,lostCount:$0.lostCount,probeEpochDigest:$0.expectation.probeEpochDigest,
                                 fixtureInventoryDigest:$0.expectation.fixtureInventoryDigest) } }
        return GateReceiptOutcome(hostEndedAtMs:(try? effects.clock.sample())?.wall,
            challengeToHandoffMs:port.flatMap { GateReceipt.challengeToHandoffMs(events:$0.events) },
            admission:admission,projection:adoption?.projection,probeResults:port?.probeResults,receiverLog:port?.receiverLog ?? [],
            vsock:GateReceiptVsock(receiver:parts.receiver),supervision:supervision,runFailure:runFailure)
    }
    // Where supervise never ran (an admission failure, or a failure before it): the port's own stop within the cleanup
    // allowance (a no-op when admission's latch already stopped it), then the bounded guest stop (S2-R42).
    private static func unsupervised(_ parts:NativeRunParts, error:(any Error)?) -> SupervisionOutcome {
        let stopped = parts.port.map { (try? $0.stopOwned(deadline:SerialBootstrapPort.guestStopCleanupMs)) ?? .uncertain } ?? .uncertain
        let guestStop = PostTerminalStop.finish(NativeGuestStop(parts.machine,cancellation:parts.cancellation))
        return SupervisionOutcome(currentChecks:0,verified:0,windowMs:schedule.windowMs,terminal:parts.port?.terminal,
                                  cleanupProven:stopped == .stopped && !(error is BootstrapCleanupFailure),guestStop:guestStop)
    }
}
