import Foundation
import Darwin

// Stage 2 Task 15 (contract S12, S11; decisions S2-D1, S2-D12, S2-D18 A, S2-D21; scan X15, X33; S2-R42): the gate
// receipt v1 and its writer, the build.json reader and the measurement record v1.
//
// - The writer is total: every run whose identity is known gets a receipt. QUALIFIED only when every condition the
//   writer can see holds; any other run is FAILED, with the first failing reason as its failureCode.
// - The writer has no copy of the probe catalogue (scan X15). It checks the 94 operation rows' count, uniqueness, basis
//   vocabulary and receiver fields; whether each row matches the catalogue is the independent Python verifier's check
//   (appliance/verify_gate_receipt.py), which Task 25 runs on the gate receipt.
// - Canonical JSON is SerialJSON.canonical(), Python's json.dumps(sort_keys=True, separators=(',', ':'),
//   ensure_ascii=True): the handoff digest's rule (guest/topology.py _canonical).
// - A receipt never holds a pid, a path, raw audit text or the capability: every value is a digest, a count, a fixed
//   literal, a checked code or an operation id of the INIT inventory.

enum GateVerdict: String, Sendable { case qualified = "BOOTSTRAP_CONFINEMENT_QUALIFIED", failed = "BOOTSTRAP_CONFINEMENT_FAILED" }
enum GateReceiptFailure: String, Error, Sendable {
    case identity = "IDENTITY_DENIED"          // the run's identity is malformed: no receipt can name the run
    case buildRecord = "BUILD_RECORD_DENIED"   // build.json is missing, a link, too large or not exactly the v1 record
    case write = "RECEIPT_WRITE_DENIED"        // not a durable new file (contract S12 evidence rules), or the write failed
    case measurement = "MEASUREMENT_DENIED"    // an item or record outside the measurement record v1
}

private func gateHex(_ value:String, _ count:Int) -> Bool {
    value.utf8.count == count && value.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
}
private func gateSafe(_ value:Int, from lower:Int = 0) -> Bool { value >= lower && value <= SerialJSON.safeInteger }
private func gateStrings(_ values:[String]) -> SerialJSON { .array(values.map { .string($0) }) }

// MARK: - build.json (scan X33)

// build.json lies beside readback.json; construction's finalize step writes it (Task 18). Exactly the canonical
// {buildRecordSHA256s:[a, b], commit, version:1}: the two construction jobs' build-record.json SHA-256 in replica order
// (a, b) and the reviewed commit, 40 lowercase hex. They give the receipt's appliance.buildRecordSHA256s and
// repository.commit.
struct GateBuildRecord: Equatable, Sendable {
    static let fileName = "build.json"
    static let maxBytes = 4096
    static let recordCount = 2
    let commit:String, buildRecordSHA256s:[String]
    init(commit:String, buildRecordSHA256s:[String]) throws {
        guard gateHex(commit,40), buildRecordSHA256s.count == Self.recordCount,
              buildRecordSHA256s.allSatisfy({ gateHex($0,64) }) else { throw GateReceiptFailure.buildRecord }
        self.commit = commit; self.buildRecordSHA256s = buildRecordSHA256s
    }
    static func decode(_ data:Data) throws -> GateBuildRecord {
        do {
            let value = try SerialJSON.parseCanonical(data)
            guard value.keys == ["version","commit","buildRecordSHA256s"], value["version"] == .integer(1),
                  let commit = value["commit"]?.stringValue, let items = value["buildRecordSHA256s"]?.arrayValue
                  else { throw GateReceiptFailure.buildRecord }
            let records = items.compactMap(\.stringValue)
            guard records.count == items.count else { throw GateReceiptFailure.buildRecord }
            return try GateBuildRecord(commit:commit,buildRecordSHA256s:records)
        } catch { throw GateReceiptFailure.buildRecord }
    }
    // DIRECTORY/build.json: a regular file, never a link, at most maxBytes.
    static func read(readback directory:URL) throws -> GateBuildRecord {
        let path = directory.appendingPathComponent(fileName).path
        var facts = stat()
        guard directory.isFileURL, lstat(path,&facts) == 0, facts.st_mode & S_IFMT == S_IFREG, facts.st_size <= maxBytes
              else { throw GateReceiptFailure.buildRecord }
        let fd = open(path,O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw GateReceiptFailure.buildRecord }
        defer { close(fd) }
        var bytes = [UInt8](repeating:0,count:maxBytes + 1), filled = 0
        while filled < bytes.count {
            let count = bytes.withUnsafeMutableBytes { Darwin.read(fd,$0.baseAddress! + filled,$0.count - filled) }
            if count < 0, errno == EINTR { continue }
            guard count >= 0 else { throw GateReceiptFailure.buildRecord }
            if count == 0 { break }
            filled += count
        }
        guard filled <= maxBytes else { throw GateReceiptFailure.buildRecord }
        return try decode(Data(bytes[0..<filled]))
    }
}

// MARK: - The run's identity (known before the VM starts; Task 14's CLI and Task 18's build.json supply it)

struct GateReceiptHost: Equatable, Sendable {
    // host/virtualization.entitlements holds exactly this key (contract S9).
    static let entitlements = ["com.apple.security.virtualization"]
    let osBuild:String, launcherSHA256:String, launcherCDHash:String, entitlements:[String]
    // A macOS build such as 26B131: two digits, a capital, 1 to 5 digits, an optional lower-case letter.
    var valid:Bool {
        let bytes = Array(osBuild.utf8), digit = { (byte:UInt8) in (0x30...0x39).contains(byte) }
        guard bytes.count >= 4, digit(bytes[0]), digit(bytes[1]), (0x41...0x5A).contains(bytes[2]) else { return false }
        var number = bytes[3...]
        if let last = number.last, (0x61...0x7A).contains(last) { number = number.dropLast() }
        return (1...5).contains(number.count) && number.allSatisfy(digit)
            && gateHex(launcherSHA256,64) && gateHex(launcherCDHash,40) && entitlements == Self.entitlements
    }
    var record:SerialJSON {
        .record(["osBuild":.string(osBuild),"launcherSHA256":.string(launcherSHA256),"launcherCDHash":.string(launcherCDHash),
                 "entitlements":gateStrings(entitlements)])
    }
}
struct GateReceiptAppliance: Equatable, Sendable {
    let manifestDigest:String, kernelSHA256:String, initramfsSHA256:String, baseSHA256:String
    let eventReferenceDigest:String, coverageDigest:String
    private var digests:[String:String] {
        ["manifestDigest":manifestDigest,"kernelSHA256":kernelSHA256,"initramfsSHA256":initramfsSHA256,"baseSHA256":baseSHA256,
         "eventReferenceDigest":eventReferenceDigest,"coverageDigest":coverageDigest]
    }
    var valid:Bool { digests.values.allSatisfy { gateHex($0,64) } }
    func record(build:GateBuildRecord) -> SerialJSON {
        var members = digests.mapValues { SerialJSON.string($0) }
        members["buildRecordSHA256s"] = gateStrings(build.buildRecordSHA256s)
        return .record(members)
    }
}
struct GateReceiptIdentity: Sendable {
    let build:GateBuildRecord, host:GateReceiptHost, appliance:GateReceiptAppliance, runId:String, hostStartedAtMs:Int
    init(build:GateBuildRecord, host:GateReceiptHost, appliance:GateReceiptAppliance, runId:String, hostStartedAtMs:Int) throws {
        guard host.valid, appliance.valid, gateHex(runId,32), gateSafe(hostStartedAtMs) else { throw GateReceiptFailure.identity }
        self.build = build; self.host = host; self.appliance = appliance; self.runId = runId; self.hostStartedAtMs = hostStartedAtMs
    }
}

// MARK: - The run's outcome (Task 13's port, receiver and supervisor; never throws in the writer)

// The admission: the proof's run and manifest (never recorded; they bind the admission to this run, S2-R47 M5), then
// the receipt's seven admission fields.
struct GateReceiptAdmission: Equatable, Sendable {
    let runId:String, manifestIdentity:String
    let roleDigest:String, deviceDigest:String, topologyDigest:String, eventCheckpointSequence:Int, lostCount:Int
    let probeEpochDigest:String, fixtureInventoryDigest:String
}
extension GateReceiptAdmission {
    // From the admission proof, with the admitted HANDOFF's checkpoint lostCount and the composition's probe-epoch and
    // fixture-inventory digests (the S2-R2 adopted expectation; Task 14 takes them from the admitted HANDOFF, S2-R48).
    init(proof:AdmissionProof, lostCount:Int, probeEpochDigest:String, fixtureInventoryDigest:String) {
        self.init(runId:proof.runID,manifestIdentity:proof.manifestIdentity,
                  roleDigest:proof.roleInventoryDigest,deviceDigest:proof.deviceInventoryDigest,topologyDigest:proof.topologyDigest,
                  eventCheckpointSequence:proof.eventCheckpointSequence,lostCount:lostCount,probeEpochDigest:probeEpochDigest,
                  fixtureInventoryDigest:fixtureInventoryDigest)
    }
    var valid:Bool {
        gateHex(runId,32) && gateHex(manifestIdentity,64)
            && [roleDigest,deviceDigest,topologyDigest,probeEpochDigest,fixtureInventoryDigest].allSatisfy { gateHex($0,64) }
            && gateSafe(eventCheckpointSequence,from:1) && gateSafe(lostCount)
    }
    var record:SerialJSON {
        .record(["roleDigest":.string(roleDigest),"deviceDigest":.string(deviceDigest),"topologyDigest":.string(topologyDigest),
                 "eventCheckpointSequence":.integer(eventCheckpointSequence),"lostCount":.integer(lostCount),
                 "probeEpochDigest":.string(probeEpochDigest),"fixtureInventoryDigest":.string(fixtureInventoryDigest)])
    }
    static let absent = SerialJSON.record(["roleDigest":.null,"deviceDigest":.null,"topologyDigest":.null,
        "eventCheckpointSequence":.null,"lostCount":.null,"probeEpochDigest":.null,"fixtureInventoryDigest":.null])
}
// One of the admitted HANDOFF's 12 projection rows.
struct GateProjectionRow: Equatable, Sendable {
    let identifier:String, attempted:Bool, outcome:String, ownedReceiverCount:Int?, receiverBasis:String
    // The 12 rows exactly as admission requires them under NETWORKLESS_V1 (VMHost validateProbes, the same rule).
    static func admitted(_ rows:[GateProjectionRow]) -> Bool {
        let foundation:[[String:Any]] = rows.map {
            ["identifier":$0.identifier,"attempted":NSNumber(value:$0.attempted),"outcome":$0.outcome,
             "ownedReceiverCount":$0.ownedReceiverCount.map { NSNumber(value:$0) } ?? NSNull(),"receiverBasis":$0.receiverBasis]
        }
        return (try? BootstrapHandoff.validateProbes(foundation,profile:.networklessV1)) != nil
    }
    var record:SerialJSON {
        .record(["identifier":.string(identifier),"attempted":.bool(attempted),"outcome":.string(outcome),
                 "ownedReceiverCount":ownedReceiverCount.map { .integer($0) } ?? .null,"receiverBasis":.string(receiverBasis)])
    }
}
struct GateReceiptVsock: Equatable, Sendable { let acceptsTotal:Int, positiveAccepts:Int, acceptsOutsideWindows:Int }
extension GateReceiptVsock {
    // The receiver's counts once the run has ended (scan X31). The total is read last: every accept enters it first,
    // so the positive and outside counts read before it never exceed it.
    init(receiver:Port4050Receiver) {
        let positive = receiver.positiveAccepts, outside = receiver.acceptsOutsideWindows, total = receiver.acceptsTotal
        self.init(acceptsTotal:total,positiveAccepts:positive,acceptsOutsideWindows:outside)
    }
    var valid:Bool {
        gateSafe(acceptsTotal) && gateSafe(positiveAccepts) && gateSafe(acceptsOutsideWindows)
            && positiveAccepts + acceptsOutsideWindows <= acceptsTotal
    }
}
// Everything the run produced. On a path where supervise never ran (an admission failure), Task 14 passes a
// SupervisionOutcome with no checks, the port's TERMINAL after its stop and the bounded guest stop.
struct GateReceiptOutcome: Sendable {
    let hostEndedAtMs:Int?, challengeToHandoffMs:Int?, admission:GateReceiptAdmission?, projection:[GateProjectionRow]?
    let probeResults:[ProbeResultRow]?, receiverLog:[ReceiverLogEntry], vsock:GateReceiptVsock, supervision:SupervisionOutcome
    let runFailure:String?
}

// MARK: - The receipt

struct GateReceipt: Sendable {
    static let kind = "BOOTSTRAP_GATE_RECEIPT", mode = "GATE"
    // supervision.verified == supervision.currentChecks == 15 (contract S12; SupervisionSchedule.standard).
    static let requiredChecks = 15
    // Contract Appendix B, in order, on every receipt (bound to the contract through the Python vectors).
    static let residuals = ["R-IP-RECEIVERS-ATTESTED","R-HELPER-SELF-REPORT","R-INFLIGHT-PRODUCER","R-UEVENT-PRE-SEQNUM-DROP",
                            "R-RULE-ENUMERATION-NOT-EXHAUSTIVE","R-FILTER-DIGEST-INTENDED","R-WAITING-MEANS-ONE-FILTER",
                            "R-KILL-IN-SYSCALL-UNPARSEABLE","R-ADHOC-SIGNATURE","R-REMOTE-CONSTRUCTION",
                            "R-POPULATION-BY-BUILD-READBACK","R-NODE-PROFILE-BUILD-SPECIFIC"]
    let verdict:GateVerdict, failureCode:String?, bytes:Data
    var sha256:String { applianceHash(bytes) }

    // The receipt of a run. The reasons are checked in this order and the first is the failureCode: the run's own
    // failure; admission (this run's proof: its runId and manifest identity) and its projection; the PROBE_RESULTS rows
    // joined with the receiver log; the port-4050 counts (positiveAccepts == 1, acceptsOutsideWindows == 0,
    // acceptsTotal == 1, S2-R42); admission lostCount == 0; verified == currentChecks == 15; TERMINAL code STOPPED,
    // generation 1 and lostCount 0 (never stop_owned's status; Task 4 M3); cleanup PROVEN (TERMINAL's cleanupStatus and
    // every owned cleanup); the guest's own power-off. Counts that cannot be represented (VSOCK_INVALID,
    // SUPERVISION_INVALID) are recorded as zeros so a FAILED receipt stays schema-valid.
    static func make(identity:GateReceiptIdentity, outcome:GateReceiptOutcome) -> GateReceipt {
        var reasons:[String] = []
        if let failure = outcome.runFailure { reasons.append(SerialTerminal.validCode(failure) ? failure:"RUN_FAILED") }
        var admission = outcome.admission.flatMap { $0.valid ? $0:nil }
        var projection:[GateProjectionRow] = []
        if let proof = admission, proof.runId != identity.runId || proof.manifestIdentity != identity.appliance.manifestDigest {
            reasons.append("ADMISSION_MISMATCH")   // another run's or another manifest's proof is never recorded (M5)
            admission = nil
        } else if admission == nil { reasons.append("ADMISSION_MISSING") }
        else if let rows = outcome.projection, GateProjectionRow.admitted(rows) { projection = rows }
        else { reasons.append("PROJECTION_DENIED") }
        var operations:[SerialJSON] = []
        if let results = outcome.probeResults {
            if let rows = joined(results,outcome.receiverLog) { operations = rows } else { reasons.append("OPERATIONS_DENIED") }
        } else { reasons.append("PROBE_RESULTS_MISSING") }
        var vsock = outcome.vsock
        if !vsock.valid { reasons.append("VSOCK_INVALID"); vsock = GateReceiptVsock(acceptsTotal:0,positiveAccepts:0,acceptsOutsideWindows:0) }
        if vsock.positiveAccepts != 1 { reasons.append("VSOCK_POSITIVE_ACCEPTS") }
        if vsock.acceptsOutsideWindows != 0 { reasons.append("VSOCK_OUTSIDE_WINDOWS") }
        if vsock.acceptsTotal != 1 { reasons.append("VSOCK_ACCEPTS_TOTAL") }
        if let admission, admission.lostCount != 0 { reasons.append("ADMISSION_LOST") }
        let supervision = outcome.supervision
        var checks = (supervision.currentChecks,supervision.verified,supervision.windowMs)
        if !(gateSafe(checks.0) && gateSafe(checks.1) && gateSafe(checks.2)) { reasons.append("SUPERVISION_INVALID"); checks = (0,0,0) }
        if !(checks.0 == requiredChecks && checks.1 == requiredChecks) { reasons.append("SUPERVISION_INCOMPLETE") }
        let terminal = supervision.terminal.flatMap { valid($0) ? $0:nil }
        if terminal?.code != "STOPPED" { reasons.append("TERMINAL_NOT_STOPPED") }
        if terminal?.generation != 1 { reasons.append("SUPERVISION_GENERATION") }
        if terminal?.lostCount != 0 { reasons.append("SUPERVISION_LOST") }
        let proven = terminal?.cleanupStatus == "PROVEN" && supervision.cleanupProven
        if !proven { reasons.append("CLEANUP_UNCERTAIN") }
        switch supervision.guestStop {
        case .poweredOff: break
        case .hostStopped: reasons.append("GUEST_STOP_TIMEOUT")
        case .hostStopFailed: reasons.append("HOST_STOP_FAILED")
        }
        let timing = { (value:Int?) -> SerialJSON in value.flatMap { gateSafe($0) ? SerialJSON.integer($0):nil } ?? .null }
        let verdict:GateVerdict = reasons.isEmpty ? .qualified:.failed
        let value = SerialJSON.record([
            "version":.integer(1),"kind":.string(kind),"verdict":.string(verdict.rawValue),
            "failureCode":reasons.first.map { .string($0) } ?? .null,
            "profile":.string(ReceiverInventory.profile),"mode":.string(mode),
            "repository":.record(["commit":.string(identity.build.commit)]),
            "host":identity.host.record,"appliance":identity.appliance.record(build:identity.build),
            "run":.record(["runId":.string(identity.runId),"hostStartedAtMs":.integer(identity.hostStartedAtMs),
                           "hostEndedAtMs":timing(outcome.hostEndedAtMs),"challengeToHandoffMs":timing(outcome.challengeToHandoffMs)]),
            "admission":admission?.record ?? GateReceiptAdmission.absent,
            "probes":.record(["projection":.array(projection.map(\.record)),"operations":.array(operations)]),
            "vsock":.record(["acceptsTotal":.integer(vsock.acceptsTotal),"positiveAccepts":.integer(vsock.positiveAccepts),
                             "acceptsOutsideWindows":.integer(vsock.acceptsOutsideWindows)]),
            "supervision":.record(["currentChecks":.integer(checks.0),"verified":.integer(checks.1),"windowMs":.integer(checks.2),
                                   "terminalCode":terminal.map { .string($0.code) } ?? .null,
                                   "generation":(terminal?.generation).map { .integer($0) } ?? .null,
                                   "lostCount":(terminal?.lostCount).map { .integer($0) } ?? .null]),
            "residuals":gateStrings(residuals),"cleanup":.string(proven ? "PROVEN":"UNCERTAIN")])
        // Every integer above is within +/-(2^53 - 1) (identity, timing, counts and TERMINAL fields are checked), the
        // only case canonical() refuses, so encoding cannot fail.
        return GateReceipt(verdict:verdict,failureCode:reasons.first,bytes:try! value.canonical())
    }

    // A TERMINAL the receipt can carry: the guest's code rule, generation >= 1 or null, lostCount >= 0 or null.
    private static func valid(_ terminal:SerialTerminal) -> Bool {
        SerialTerminal.validCode(terminal.code) && (terminal.generation.map { gateSafe($0,from:1) } ?? true)
            && (terminal.lostCount.map { gateSafe($0) } ?? true) && ["PROVEN","UNCERTAIN"].contains(terminal.cleanupStatus)
            && gateSafe(terminal.currentChecks)
    }
    // The 94 operation rows {operation, basis, denied, receiverDelta, receiverBasis}: the guest's PROBE_RESULTS rows
    // joined with the host's own RECEIVER_REQUEST log (scan X15). Row i's BEFORE and AFTER are log entries 2i and 2i+1,
    // sequences 2i+1 and 2i+2, of its operation. A VSOCK row is COUNTED (BEFORE 0, AFTER 0...255; the delta is their
    // difference); an IP row is NO_NETWORK_DEVICE with no count and a null delta. Anything else: nil.
    static func joined(_ results:[ProbeResultRow], _ log:[ReceiverLogEntry]) -> [SerialJSON]? {
        let name = { (value:String) in (1...128).contains(value.utf8.count) && value.utf8.allSatisfy { (0x21...0x7E).contains($0) } }
        guard results.count == ReceiverInventory.rowCount, Set(results.map(\.operation)).count == results.count,
              results.allSatisfy({ name($0.operation) && SerialBootstrapPort.probeResultBases.contains($0.basis) }),
              log.count == 2 * results.count else { return nil }
        var rows:[SerialJSON] = []
        for (index,result) in results.enumerated() {
            let before = log[2 * index], after = log[2 * index + 1], counted = before.family == "VSOCK"
            guard before.index == index, after.index == index, before.phase == "BEFORE", after.phase == "AFTER",
                  before.sequence == 2 * index + 1, after.sequence == 2 * index + 2,
                  before.operationId == result.operation, after.operationId == result.operation,
                  before.family == after.family, before.basis == after.basis, ["VSOCK","IPV4","IPV6"].contains(before.family),
                  before.basis == (counted ? "COUNTED":"NO_NETWORK_DEVICE") else { return nil }
            let delta:SerialJSON
            if counted {
                guard before.count == 0, let count = after.count, (0...255).contains(count) else { return nil }
                delta = .integer(count)
            } else {
                guard before.count == nil, after.count == nil else { return nil }
                delta = .null
            }
            rows.append(.record(["operation":.string(result.operation),"basis":.string(result.basis),"denied":.bool(result.denied),
                                 "receiverDelta":delta,"receiverBasis":.string(before.basis)]))
        }
        return rows
    }

    // The system temporary areas macOS clears: never a receipt's home (contract S12 evidence rules: never /private/tmp;
    // durable paths under the evidence root). The per-user /private/var/folders tree is purged too, so it is refused;
    // the tests' own TMPDIR lies under the evidence root.
    static let transientDirectories = ["/private/tmp","/private/var/folders"]

    // URL's existing parent directory, resolved, when it may hold a run record: outside the transient directories. Task 14b's
    // CLI checks this before any VM, so a run always has somewhere to write its receipt.
    static func durableDirectory(of url:URL) throws -> String {
        guard url.isFileURL, url.path.hasPrefix("/"), !url.lastPathComponent.isEmpty,
              let resolved = realpath(url.deletingLastPathComponent().path,nil) else { throw GateReceiptFailure.write }
        let directory = String(cString:resolved)
        free(resolved)
        guard !transientDirectories.contains(where:{ directory == $0 || directory.hasPrefix($0 + "/") })
              else { throw GateReceiptFailure.write }
        return directory
    }

    // Writes the receipt as a new file at URL: an absolute path outside the transient directories, created exclusively
    // and never through a link, then synced with its directory. A failed write or sync removes the partial file, so the
    // path stays free and nothing truncated is left behind (review M4).
    func write(to url:URL) throws { try Self.writeDurable(bytes,to:url) }
    // The same rule for any run record (Stage 2 Task 14b: the measurement record and the synthetic release use it too).
    static func writeDurable(_ bytes:Data, to url:URL) throws {
        let directory = try durableDirectory(of:url)
        let path = directory + "/" + url.lastPathComponent
        let fd = open(path,O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,0o600)
        guard fd >= 0 else { throw GateReceiptFailure.write }
        let synced = bytes.withUnsafeBytes { buffer -> Bool in
            var written = 0
            while written < buffer.count {
                let count = Darwin.write(fd,buffer.baseAddress! + written,buffer.count - written)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { return false }
                written += count
            }
            return fsync(fd) == 0
        }
        close(fd)
        let parent = open(directory,O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        let parentSynced = parent >= 0 && fsync(parent) == 0
        if parent >= 0 { close(parent) }
        guard synced, parentSynced else { unlink(path); throw GateReceiptFailure.write }
    }

    // The run's own failure code: the serial port's first failure, else the run's error (a VMFailure in upper snake
    // case, a cleanup failure CLEANUP_UNCERTAIN, anything else RUN_FAILED), else none.
    static func runFailureCode(port:SerialPortFailure?, error:(any Error)?) -> String? {
        if let port { return port.rawValue }
        guard let error else { return nil }
        if error is BootstrapCleanupFailure { return "CLEANUP_UNCERTAIN" }
        guard let failure = error as? VMFailure else { return "RUN_FAILED" }
        return failure.rawValue.unicodeScalars.map { (0x41...0x5A).contains($0.value) ? "_" + String($0) : String($0).uppercased() }.joined()
    }
    // The initial CHALLENGE's write to its HANDOFF's arrival, host monotonic ms; nil without a HANDOFF.
    static func challengeToHandoffMs(events:[SerialEvent]) -> Int? {
        guard let start = events.firstIndex(where:{ $0.direction == .host && $0.kind == .challenge }),
              let handoff = events[start...].first(where:{ $0.direction == .guest && $0.kind == .handoff }),
              handoff.atMs >= events[start].atMs else { return nil }
        return handoff.atMs - events[start].atMs
    }
}

// MARK: - The measurement record v1 (contract S11; scan X33)

// One fixed item M01..M28. Its status is OBSERVED, FAILED or UNAVAILABLE; its c10 ids are sorted; its value is
// sanitized: integers, booleans, null, literals of [A-Za-z0-9_.:/+-] (at most 256 bytes, no /proc/<digit> path),
// and arrays (256) or objects (64 keys [A-Za-z][A-Za-z0-9_]*, never pid, ppid or tid) of them, nested at most 4
// deep. A space, '=', '(' or quote cannot appear, so no raw audit text can.
struct MeasurementItem: Equatable, Sendable {
    enum Status: String, CaseIterable, Sendable { case observed = "OBSERVED", failed = "FAILED", unavailable = "UNAVAILABLE" }
    static let ids = (1...28).map { String(format:"M%02d",$0) }
    let id:String, c10:[String], status:Status, value:SerialJSON
    init(id:String, c10:[String], status:String, value:SerialJSON) throws {
        guard Self.ids.contains(id), let status = Status(rawValue:status),
              c10.allSatisfy(Self.c10Id), zip(c10,c10.dropFirst()).allSatisfy({ $0 < $1 }),
              Self.sanitized(value,depth:0) else { throw GateReceiptFailure.measurement }
        self.id = id; self.c10 = c10; self.status = status; self.value = value
    }
    var record:SerialJSON { .record(["id":.string(id),"c10":gateStrings(c10),"status":.string(status.rawValue),"value":value]) }
    private static func c10Id(_ value:String) -> Bool {
        let bytes = Array(value.utf8)
        return bytes.count == 6 && Array(bytes[0..<4]) == Array("C10-".utf8) && bytes[4...].allSatisfy { (0x30...0x39).contains($0) }
    }
    private static func literal(_ value:String) -> Bool {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:/+-".utf8), bytes = Array(value.utf8)
        guard bytes.count <= 256, bytes.allSatisfy(allowed.contains) else { return false }
        let proc = Array("/proc/".utf8)
        return !bytes.indices.contains { start in
            start + proc.count < bytes.count && Array(bytes[start..<(start + proc.count)]) == proc
                && (0x30...0x39).contains(bytes[start + proc.count])
        }
    }
    private static func key(_ value:String) -> Bool {
        let bytes = Array(value.utf8)
        guard (1...64).contains(bytes.count), (0x41...0x5A).contains(bytes[0]) || (0x61...0x7A).contains(bytes[0]),
              !["pid","ppid","tid"].contains(value) else { return false }
        return bytes.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x5F }
    }
    private static func sanitized(_ value:SerialJSON, depth:Int) -> Bool {
        switch value {
        case .null, .bool: return true
        case .integer(let number): return number >= -SerialJSON.safeInteger && number <= SerialJSON.safeInteger
        case .text(let text): return text.string.map(literal) ?? false
        case .array(let items): return depth < 4 && items.count <= 256 && items.allSatisfy { sanitized($0,depth:depth + 1) }
        case .object(let members):
            return depth < 4 && members.count <= 64
                && members.allSatisfy { ($0.key.string.map(key) ?? false) && sanitized($0.value,depth:depth + 1) }
        }
    }
}
// {version:1, kind:"MEASUREMENT_RECORD", mode:"MEASURE", host, appliance, items:[M01..M28]}. Never gate evidence: the
// receipt verifier refuses every measurement record, and measure-boot prints no verdict.
struct MeasurementRecord: Sendable {
    let bytes:Data
    static func make(host:GateReceiptHost, appliance:GateReceiptAppliance, build:GateBuildRecord,
                     items:[MeasurementItem]) throws -> MeasurementRecord {
        guard host.valid, appliance.valid, items.map(\.id) == MeasurementItem.ids else { throw GateReceiptFailure.measurement }
        let value = SerialJSON.record(["version":.integer(1),"kind":.string("MEASUREMENT_RECORD"),"mode":.string("MEASURE"),
            "host":host.record,"appliance":appliance.record(build:build),"items":.array(items.map(\.record))])
        guard let bytes = try? value.canonical() else { throw GateReceiptFailure.measurement }
        return MeasurementRecord(bytes:bytes)
    }
}
