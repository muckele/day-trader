import Foundation
import Darwin
import CryptoKit

public enum VMFailure: String, Error, Sendable { case signatureUnavailable, invalidSignature, entitlementMissing, invalidEntitlement, admissionUnavailable, binding, descriptor, expired, cancelled, terminal, clock, start, stop, unavailable, usage }
public enum StopOutcome: Sendable, Equatable { case stopped, deadlineExceeded, failed }
// These observations belong only to the injected offline path. No native admission
// proof has an initializer in this milestone; accepted fakes cannot authorize VZ.
enum OfflineProof: Sendable { case missing, invalid, accepted }
struct OfflineAdmission: Sendable {
    let signature:OfflineProof, entitlement:OfflineProof, qualification:OfflineProof
    func check() throws {
        switch signature { case .missing: throw VMFailure.signatureUnavailable; case .invalid: throw VMFailure.invalidSignature; case .accepted: break }
        switch entitlement { case .missing: throw VMFailure.entitlementMissing; case .invalid: throw VMFailure.invalidEntitlement; case .accepted: break }
        guard qualification == .accepted else { throw VMFailure.admissionUnavailable }
    }
}
// Nominal object ownership and purpose are separate from inspectable descriptor facts.
// These injected owners model future private channel acquisition, not OS provenance.
final class OwnedVMChannel: @unchecked Sendable {
    enum Purpose: Equatable, Sendable { case bootstrap, relay(Int, Bool), serialInput, serialOutput, terminal }
    let id:UUID, purpose:Purpose, facts:DescriptorFacts
    private let dispose:@Sendable () -> Void, lock = NSLock()
    private var closed = false, claimed = false, legacyBootstrapClaimed = false
    init(id:UUID = UUID(),purpose:Purpose,facts:DescriptorFacts,dispose:@escaping @Sendable () -> Void) { self.id = id; self.purpose = purpose; self.facts = facts; self.dispose = dispose }
    func close() { let first = lock.withLock { if closed { return false }; closed = true; return true }; if first { dispose() } }
    fileprivate func claim() -> Bool { lock.withLock { guard !closed, !claimed else { return false }; claimed = true; return true } }
    fileprivate func undoUncommittedClaim() { lock.withLock { claimed = false } }
    fileprivate func claimLegacyBootstrap() -> Bool {
        lock.withLock { if legacyBootstrapClaimed { return false }; legacyBootstrapClaimed = true; return true }
    }
}
private enum VMChannelClaim {
    // Serialize group acquisition across differently wrapped sets of the same owners.
    static let lock = NSLock()
}
struct VMChannelSet: Sendable {
    let brokerFacts:[DescriptorFacts], broker:[OwnedVMChannel], console:[OwnedVMChannel], uid:UInt32
    // Claim the actual owner objects, not a caller flag or newly constructed wrapper.
    // A rejected overlapping set releases only its uncommitted claims and closes none
    // of the resources that may belong to an active run.
    func claim() throws {
        try VMChannelClaim.lock.withLock {
            var acquired:[OwnedVMChannel] = []
            for owner in broker+console {
                guard owner.claim() else { acquired.forEach { $0.undoUncommittedClaim() }; throw VMFailure.terminal }
                acquired.append(owner)
            }
        }
    }
    func validate() throws {
        do { try BrokerBootstrap.auditFacts(brokerFacts,uid:uid,arguments:[],environment:[:]) } catch { throw VMFailure.descriptor }
        guard broker.count == 33, console.count == 3 else { throw VMFailure.descriptor }
        let all = broker+console
        guard Set(all.map(\.id)).count == all.count, Set(all.map { ObjectIdentifier($0) }).count == all.count,
              Set(all.map { $0.facts.fd }).count == all.count,
              Set(all.map { "\($0.facts.device):\($0.facts.inode)" }).count == all.count else { throw VMFailure.descriptor }
        for (index,owner) in broker.enumerated() {
            let fd = Int32(index+3), expected:OwnedVMChannel.Purpose = index == 0 ? .bootstrap:.relay((index-1)/2,fd % 2 == 0)
            guard owner.purpose == expected, let fact = brokerFacts.first(where:{ $0.fd == fd }),
                  owner.facts.fd == fd, owner.facts.kind == fact.kind, owner.facts.direction == fact.direction,
                  owner.facts.uid == fact.uid, owner.facts.device == fact.device, owner.facts.inode == fact.inode, owner.facts.tty == fact.tty else { throw VMFailure.descriptor }
        }
        for (index,purpose) in [OwnedVMChannel.Purpose.serialInput,.serialOutput,.terminal].enumerated() {
            let owner = console[index], fact = owner.facts
            guard owner.purpose == purpose, fact.fd > 35, fact.kind == .pipe, fact.uid == uid, !fact.tty,
                  fact.direction == (index == 1 ? O_WRONLY:O_RDONLY) else { throw VMFailure.descriptor }
        }
    }
    func close() { (broker+console).forEach { $0.close() } }
    // T10-13: a literal-wire (v1) handoff answers no host challenge, so a run
    // admits at most one sequence-1 legacy handoff. Its bootstrap channel owner
    // holds that one claim, which a check spends before capture.
    func claimLegacyBootstrap() -> Bool {
        guard let owner = broker.first, owner.purpose == .bootstrap else { return false }
        return owner.claimLegacyBootstrap()
    }
}
public struct RunConfiguration: Sendable {
    let appliance:ArtifactVerifiedAppliance, bootstrap:BootstrapConfiguration, channels:VMChannelSet, capability:Data
    var binding:RunBinding { bootstrap.binding }
}
private func sameRunBinding(_ lhs:RunBinding,_ rhs:RunBinding) -> Bool {
    lhs.runID == rhs.runID && lhs.capability == rhs.capability && lhs.expiresAt == rhs.expiresAt
        && lhs.firstSequence == rhs.firstSequence && lhs.configIdentity == rhs.configIdentity
        && lhs.origins == rhs.origins && lhs.manifest.identity == rhs.manifest.identity
        && lhs.manifest.limits == rhs.manifest.limits && lhs.manifest.durationMs == rhs.manifest.durationMs
}
enum BootstrapProbeID: String, CaseIterable, Sendable {
    case browserFdDonor = "BROWSER_FD_DONOR"
    case browserHelperIPv4 = "BROWSER_HELPER_IPV4"
    case browserHelperIPv6 = "BROWSER_HELPER_IPV6"
    case browserIOUring = "BROWSER_IO_URING"
    case browserIPv4TCP = "BROWSER_IPV4_TCP"
    case browserIPv6TCP = "BROWSER_IPV6_TCP"
    case browserUDP = "BROWSER_UDP"
    case browserVsock = "BROWSER_VSOCK"
    case controllerDNSTCP = "CONTROLLER_DNS_TCP"
    case controllerDNSUDP = "CONTROLLER_DNS_UDP"
    case proxyVsockControl = "PROXY_VSOCK_CONTROL"
    case verifierIPv4TCP = "VERIFIER_IPV4_TCP"
}
// Stage 2 Task 9 (S2-D1 A, contract S1; S2-R1 scan X4): the gate profile a composition (v2) handoff's probe rows follow.
// The VM has no network device, so the eight IP projection rows are attested from the host's zero-NIC configuration
// (receiverBasis NO_NETWORK_DEVICE, ownedReceiverCount null, never a number) and the four others are counted (COUNTED
// with their integer count). The Python twin is confinement_probe.ATTESTED_PROJECTION_IDS (RECEIVER_ROWS_INPUT).
enum BootstrapGateProfile: String, Sendable {
    case networklessV1 = "NETWORKLESS_V1"
    var attestedProbeIDs:Set<BootstrapProbeID> {
        switch self {
        case .networklessV1:
            return [.browserHelperIPv4, .browserHelperIPv6, .browserIPv4TCP, .browserIPv6TCP, .browserUDP,
                    .controllerDNSTCP, .controllerDNSUDP, .verifierIPv4TCP]
        }
    }
}
// C2 (E2): host-issued, one-use freshness challenges. Each check gets 16 fresh
// random host bytes (32 lowercase hex) that the guest answers inside the MAC'd
// handoff. The deadline runs from the host's issue sample to the host's arrival
// sample on host monotonic time only (R4: initial 120000 ms, current 2000 ms;
// Stage 2 may tighten them, never widen them). Guest observedWall and
// observedMonotonic are guest-local and are never compared with host clocks.
let BOOTSTRAP_CHALLENGE_INITIAL_MS = 120000
let BOOTSTRAP_CHALLENGE_CURRENT_MS = 2000
protocol BootstrapNonceSource: Sendable { func nonce() throws -> Data }  // exactly 16 bytes
struct SystemBootstrapNonceSource: BootstrapNonceSource {
    func nonce() throws -> Data {
        var bytes=[UInt8](repeating:0,count:16); arc4random_buf(&bytes,bytes.count); return Data(bytes)
    }
}
enum BootstrapChallengeKind: Sendable, Equatable { case initial, current }
// Only an issuer constructs a challenge (fileprivate members).
struct BootstrapChallenge: Sendable {
    let kind:BootstrapChallengeKind, value:String
    fileprivate let id:UUID, issuedAt:Int
    // Stage 2 Task 13 (contract S7, S13): the serial port's read bound for this check's answer, the same host
    // monotonic deadline consume enforces (R4; never widened). Read-only: it grants nothing.
    var deadlineMonotonic:Int {
        issuedAt + (kind == .initial ? BOOTSTRAP_CHALLENGE_INITIAL_MS:BOOTSTRAP_CHALLENGE_CURRENT_MS)
    }
}
final class BootstrapChallengeIssuer: @unchecked Sendable {
    private let nonces:any BootstrapNonceSource, lock=NSLock()
    private var issued:[UUID:BootstrapChallengeKind]=[:], consumed=Set<UUID>()
    private var initialIssued=false, initialAnswered=false
    private var issuedValues=Set<String>(), refused=false
    init(nonces:any BootstrapNonceSource) { self.nonces=nonces }
    // One initial challenge per issuer; a current challenge exists only after
    // the initial one was answered, so an initial challenge never serves a current check.
    func issue(kind:BootstrapChallengeKind,at sample:ClockSample) throws -> BootstrapChallenge {
        let bytes=try nonces.nonce()
        guard bytes.count == 16, sample.monotonic >= 0, sample.monotonic <= 9007199254740991
              else { throw VMFailure.admissionUnavailable }
        return try lock.withLock {
            guard !refused else { throw VMFailure.admissionUnavailable }
            switch kind {
            case .initial: guard !initialIssued else { throw VMFailure.admissionUnavailable }; initialIssued=true
            case .current: guard initialAnswered else { throw VMFailure.admissionUnavailable }
            }
            let value=bytes.map { String(format:"%02x",$0) }.joined()
            // A value issued twice in a run would reduce freshness to sequence-only:
            // refuse it and every later issue or consume (fail closed, terminal).
            guard issuedValues.insert(value).inserted else { refused=true; throw VMFailure.admissionUnavailable }
            let challenge=BootstrapChallenge(kind:kind,value:value,id:UUID(),issuedAt:sample.monotonic)
            issued[challenge.id]=kind
            return challenge
        }
    }
    // One use: the first consume retires the challenge, whatever its outcome.
    func consume(_ challenge:BootstrapChallenge,handoffChallenge:String,at sample:ClockSample) throws {
        try lock.withLock {
            guard !refused, issued[challenge.id] == challenge.kind, consumed.insert(challenge.id).inserted
                  else { throw VMFailure.admissionUnavailable }
            let limit=challenge.kind == .initial ? BOOTSTRAP_CHALLENGE_INITIAL_MS:BOOTSTRAP_CHALLENGE_CURRENT_MS
            guard Array(handoffChallenge.utf8) == Array(challenge.value.utf8),
                  sample.monotonic >= challenge.issuedAt, sample.monotonic - challenge.issuedAt <= limit
                  else { throw VMFailure.admissionUnavailable }
            if challenge.kind == .initial { initialAnswered=true }
        }
    }
}
protocol BootstrapProbePort: Sendable { func capture(ids:[BootstrapProbeID],challenge:BootstrapChallenge?) throws -> Data }
protocol BootstrapOwnedLifecycle: AnyObject, Sendable { func stopOwned(deadline:Int) throws -> BootstrapStopOutcome }
protocol BootstrapLifecyclePort: Sendable { func begin(handoff:Data,onDrift:@escaping @Sendable () -> Void) throws -> any BootstrapOwnedLifecycle }
enum BootstrapStopOutcome: Sendable { case stopped, uncertain }
protocol BootstrapActivationTransaction: AnyObject, Sendable {
    func activate(authorize:@escaping @Sendable () throws -> Void) throws
    func stopOwned(deadline:Int) throws -> BootstrapStopOutcome
}
protocol BootstrapActivationPort: Sendable {
    // Exists before preparation: every preparation effect belongs to this exact
    // transaction. Returning another transaction is a terminal protocol failure.
    var cleanup:any BootstrapActivationTransaction { get }
    func prepareBrowser(proof:AdmissionProof) throws -> any BootstrapActivationTransaction
}
struct BootstrapExecutableMember: Hashable, Sendable {
    let path:String, componentID:String, memberPath:String
}
struct BootstrapExecutableAuthority: Sendable {
    let pins:[String:String], manifestIdentity:String?
    // compA M-4: no memberwise construction. Only qualify (a native inventory)
    // and offlineLiteral (manifestIdentity nil, never native) mint one.
    private init(pins:[String:String],manifestIdentity:String?) { self.pins=pins; self.manifestIdentity=manifestIdentity }
    static let requiredPaths = [
        "/opt/acceptance/guest/browser-worker.cjs", "/opt/acceptance/guest/controller.cjs",
        "/opt/acceptance/guest/proxy.py", "/opt/acceptance/guest/verifier.cjs",
        "/opt/acceptance/runtime/chromium/chrome", "/opt/acceptance/runtime/node/bin/node",
        "/opt/acceptance/runtime/python/bin/python3",
    ]
    private static func valid(_ pins:[String:String]) -> Bool {
        Set(pins.keys) == Set(requiredPaths) && pins.values.allSatisfy {
            $0.utf8.count == 64 && $0.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
    }
    static func qualify(manifest:ApplianceManifest,inventory:InstalledExecutableInventory) throws -> Self {
        do {
            let pins=try inventory.pins(manifest:manifest)
            guard valid(pins) else { throw VMFailure.admissionUnavailable }
            return Self(pins:pins,manifestIdentity:manifest.digest)
        } catch { throw VMFailure.admissionUnavailable }
    }
    // Only the explicitly offline model consumes these literal vector pins.
    static func offlineLiteral(pins:[String:String]) throws -> Self {
        guard valid(pins) else { throw VMFailure.admissionUnavailable }
        return Self(pins:pins,manifestIdentity:nil)
    }
}

// One shared host cleanup end (E7, C1). It starts only at the host's own
// terminal decision (failure, drift, stop, cancel or expiry), never at check
// start or during routine admission, and a later start never moves it.
private final class BootstrapCleanupBudget: @unchecked Sendable {
    private let clock:any BrokerClock, lock = NSLock()
    private var end:Int?, last:Int?, realEnd:UInt64?
    init(clock:any BrokerClock) { self.clock=clock }
    var terminalEnd:Int? { lock.withLock { end } }
    func startTerminal(at monotonic:Int) {
        lock.withLock {
            guard end == nil else { return }
            let real=DispatchTime.now().uptimeNanoseconds / 1_000_000
            // An unusable terminal instant permits nonblocking cleanup only.
            guard monotonic >= 0, monotonic <= 9007199254680991 else { end=0; realEnd=real; return }
            last=monotonic; end=monotonic + 60000; realEnd=real + 60000
        }
    }
    // The host's terminal decision instant from its own clock.
    func startTerminalNow() { startTerminal(at:(try? clock.sample())?.monotonic ?? -1) }
    func remaining() -> Int {
        lock.withLock {
            // Never allocates: before the terminal decision there is no end.
            guard let current=end else { return 0 }
            let real = DispatchTime.now().uptimeNanoseconds / 1_000_000
            guard let sample = try? clock.sample(), sample.monotonic >= 0,
                  sample.monotonic <= 9007199254680991,
                  last == nil || sample.monotonic >= last! else { end=0; return 0 }
            last=sample.monotonic
            guard let realEnd, real < realEnd else { return 0 }
            return max(0,min(current - sample.monotonic,Int(realEnd - real)))
        }
    }
    private final class ResultBox: @unchecked Sendable {
        let done=DispatchSemaphore(value:0)
        var outcome:Result<BootstrapStopOutcome,Error> = .success(.uncertain)
    }
    func stop(_ operation:@escaping @Sendable (Int) throws -> BootstrapStopOutcome) throws -> BootstrapStopOutcome {
        guard remaining() > 0 else { return .uncertain }
        let box=ResultBox()
        DispatchQueue.global().async { [self] in
            let allowance=remaining()
            if allowance > 0 { box.outcome=Result { try operation(allowance) } }
            box.done.signal()
        }
        while true {
            let allowance=remaining()
            guard allowance > 0 else { return .uncertain }
            if box.done.wait(timeout:.now() + .milliseconds(min(allowance,10))) == .success {
                let outcome = try box.outcome.get()
                return remaining() > 0 ? outcome:.uncertain
            }
        }
    }
}
private final class BootstrapLifecycleStopSlot: @unchecked Sendable {
    private let condition=NSCondition()
    private var running=false, started=false, serial=0
    private func reserve(_ budget:BootstrapCleanupBudget) -> Int? {
        while true {
            condition.lock()
            if !running {
                running=true; started=false; serial += 1
                let token=serial; condition.unlock(); return token
            }
            condition.unlock()
            let allowance=budget.remaining()
            guard allowance > 0 else { return nil }
            condition.lock()
            if running { _=condition.wait(until:Date(timeIntervalSinceNow:Double(min(allowance,10))/1000)) }
            condition.unlock()
        }
    }
    private func begin(_ token:Int) -> Bool {
        condition.lock(); defer { condition.unlock() }
        guard running, serial == token else { return false }
        started=true; return true
    }
    private func finish(_ token:Int) {
        condition.lock()
        if running, serial == token { running=false; started=false; condition.broadcast() }
        condition.unlock()
    }
    private func releaseIfUnstarted(_ token:Int) {
        condition.lock()
        if running, serial == token, !started { running=false; condition.broadcast() }
        condition.unlock()
    }
    func stop(_ owner:any BootstrapOwnedLifecycle,budget:BootstrapCleanupBudget) throws -> BootstrapStopOutcome {
        guard let token=reserve(budget) else { return .uncertain }
        do {
            let outcome=try budget.stop { [self] deadline in
                guard begin(token) else { return .uncertain }
                defer { finish(token) }
                return try owner.stopOwned(deadline:deadline)
            }
            releaseIfUnstarted(token)
            return outcome
        } catch {
            releaseIfUnstarted(token)
            throw error
        }
    }
}
protocol BootstrapCleanupOwner: AnyObject, Sendable { var cleanupUncertain:Bool { get } }
struct BootstrapCleanupFailure: Error, Sendable {
    let cleanup:any BootstrapCleanupOwner
}
public struct AdmissionProof: Sendable {
    public let runID:String, manifestIdentity:String, roleInventoryDigest:String, deviceInventoryDigest:String, topologyDigest:String, expiresAt:Int
    public let sequence:Int, eventCheckpointSequence:Int, observedWall:Int, observedMonotonic:Int
    public var hostChallenge:String? = nil
}

struct BootstrapCompositionExpectation: @unchecked Sendable {
    let rolePolicyDigest:String, epoch:Int, generation:Int
    let probeEpochDigest:String, fixtureInventoryDigest:String
    let eventSourceID:String, proxyRuntimeID:String
    let originalRoleRuntime:[[String:Any]]
    // Stage 2 Task 9 (S2-R1, scan X4): the host learns the gate profile here; it selects the composition probe rows.
    let profile:BootstrapGateProfile
}

final class OfflineBootstrapPopulationAuthority: @unchecked Sendable {
    fileprivate let pins:[String:String]
    private let run:RunConfiguration, population:OfflineInstalledExecutableInventory
    private let channelOwners:[ObjectIdentifier]
    private init(run:RunConfiguration,population:OfflineInstalledExecutableInventory,pins:[String:String]) {
        self.run=run; self.population=population; self.pins=pins
        channelOwners=(run.channels.broker + run.channels.console).map(ObjectIdentifier.init)
    }
    fileprivate static func qualify(run:RunConfiguration,inventory:OfflineInstalledExecutableInventory,
                                    memberBytes:[String:Data],installedLocations:[String:URL]) throws -> Self {
        try run.appliance.manifest.requireComposition()
        let members=try inventory.validateMemberBytes(memberBytes)
        let population=try inventory.observeOfflinePopulation(members:members,originalBase:run.appliance,
                                                               installedLocations:installedLocations)
        let records=population.records
        guard population.manifestDigest == run.appliance.manifest.digest,
              records.count == OfflineInstalledExecutableInventory.mapping.count else { throw VMFailure.admissionUnavailable }
        for (row,expected) in zip(records,OfflineInstalledExecutableInventory.mapping) {
            guard row.componentID == expected.0, row.memberPath == expected.1,
                  row.installedPath == expected.2 else { throw VMFailure.admissionUnavailable }
        }
        let pins=Dictionary(uniqueKeysWithValues:records.map { ($0.installedPath,$0.memberSHA256) })
        _=try BootstrapExecutableAuthority.offlineLiteral(pins:pins)
        try population.recheck()
        return Self(run:run,population:population,pins:pins)
    }
    fileprivate func recheck(_ candidate:RunConfiguration) throws {
        guard candidate.appliance === run.appliance,
              sameRunBinding(candidate.binding,run.binding), candidate.capability == run.capability,
              (candidate.channels.broker + candidate.channels.console).map(ObjectIdentifier.init) == channelOwners
              else { throw VMFailure.admissionUnavailable }
        try run.appliance.manifest.requireComposition(); try run.appliance.recheck()
        try population.recheck()
        guard population.manifestDigest == run.appliance.manifest.digest,
              Set(population.records.map(\.installedPath)) == Set(BootstrapExecutableAuthority.requiredPaths),
              Dictionary(uniqueKeysWithValues:population.records.map { ($0.installedPath,$0.memberSHA256) }) == pins
              else { throw VMFailure.admissionUnavailable }
    }
}

final class OfflineBootstrapEventOwner: BootstrapOwnedLifecycle, @unchecked Sendable {
    private let run:RunConfiguration, channelOwners:[ObjectIdentifier]
    fileprivate let rolePolicyDigest:String, epoch:Int, generation:Int, sourceID:String, lostCount:Int
    private let lock=NSLock()
    private var installed=false, captureActive=false, stopped=false, lastCheckpoint=0
    static func pending(run:RunConfiguration,rolePolicyDigest:String,epoch:Int,generation:Int,
                        sourceID:String,lostCount:Int) -> OfflineBootstrapEventOwner {
        Self(run:run,rolePolicyDigest:rolePolicyDigest,epoch:epoch,generation:generation,
             sourceID:sourceID,lostCount:lostCount)
    }
    private init(run:RunConfiguration,rolePolicyDigest:String,epoch:Int,generation:Int,
                 sourceID:String,lostCount:Int) {
        self.run=run; self.rolePolicyDigest=rolePolicyDigest; self.epoch=epoch
        self.generation=generation; self.sourceID=sourceID; self.lostCount=lostCount
        channelOwners=(run.channels.broker + run.channels.console).map(ObjectIdentifier.init)
    }
    fileprivate func install() throws {
        try lock.withLock {
            guard !installed, !stopped else { throw VMFailure.admissionUnavailable }
            installed=true
        }
    }
    fileprivate func matches(_ candidate:RunConfiguration,rolePolicyDigest:String,epoch:Int,
                             generation:Int) -> Bool {
        lock.withLock {
            installed && !stopped && candidate.appliance === run.appliance
                && sameRunBinding(candidate.binding,run.binding) && candidate.capability == run.capability
                && (candidate.channels.broker + candidate.channels.console).map(ObjectIdentifier.init) == channelOwners
                && self.rolePolicyDigest == rolePolicyDigest && self.epoch == epoch
                && self.generation == generation && lostCount == 0
        }
    }
    fileprivate var ownsActiveCapture:Bool { lock.withLock { installed && !stopped && captureActive } }
    fileprivate func beginCapture() throws {
        try lock.withLock {
            guard installed, !stopped, !captureActive else { throw VMFailure.admissionUnavailable }
            captureActive=true
        }
    }
    fileprivate func finishCapture(checkpoint:Int) throws {
        try lock.withLock {
            guard installed, !stopped, captureActive, checkpoint > lastCheckpoint else {
                throw VMFailure.admissionUnavailable
            }
            lastCheckpoint=checkpoint; captureActive=false
        }
    }
    func stopOwned(deadline:Int) throws -> BootstrapStopOutcome {
        lock.withLock { stopped=true; captureActive=false }
        return .stopped
    }
}

enum BootstrapHandoff {
    static func validateRolesV2(_ value:Any,runID:String,programPins:[String:String],runtime:Any,originals:[[String:Any]],generation:Int) throws {
        try validateRoleRuntimeV1(runtime,originals:originals,generation:generation)
        // The base inventory is the immutable original launch attestation: all
        // four children were captured WAITING. The separate current roleRuntime
        // proves CONTROLLER/PROXY have since entered their fixed SERVICE state.
        try validateRoles(value,runID:runID,programPins:programPins)
    }
    // Contract S10 (S2-D11 A): one row of a Node role's exact descriptor profile above FD4.
    struct NodeRuntimeRow: Equatable { let fd:Int; let kind:String; let flags:Int }
    // The closed Node kind vocabulary and each Node role's exact profile of ordered (fd, kind, flags) rows,
    // compiled here and compared with the Python producer's export (guest/confinement.py NODE_RUNTIME_KINDS
    // and NODE_RUNTIME_PROFILES, NODE_PROFILE_INPUT) by v1_node_profile_vectors_match_python, as `roles` is
    // with the filter digests (scan X35). Phase 1: every profile is empty, so a Node role holding any
    // descriptor above FD4 is denied exactly as before. Task 23 pins the measured profiles (M12).
    static let nodeRuntimeKinds = ["NODE_EPOLL","NODE_EVENTFD","NODE_PIPE_READ","NODE_PIPE_WRITE","NODE_SIGNALFD","NODE_TIMERFD"]
    static let nodeRuntimeProfiles:[(role:String,rows:[NodeRuntimeRow])] = [
        (role:"CONTROLLER",rows:[]),(role:"BROWSER",rows:[]),(role:"VERIFIER",rows:[])]
    // Contract S10, ruling S2-R25: a Node row never aliases an inherited pipe, and its device:inode repeats only
    // within its class. Every anonymous-inode Node row is the one singleton anon inode (linux-6.8
    // fs/anon_inodes.c:97, :147, :237), so all of a role's such rows share one identity (a); a pipe has one read end
    // and one write end (fs/pipe.c:947-958), so a pipe inode carries at most one row of each pipe kind (b).
    private static let nodePipeKinds:Set<String> = ["NODE_PIPE_READ","NODE_PIPE_WRITE"]
    // Pure v2 evidence comparison, not an authority constructor. `originals` must
    // come from the composition's retained original observer/serving owners. The
    // native composition constructor remains unavailable; literal test rows do
    // not acquire child, pipe, runtime or launch authority by passing this check.
    // `nodeProfiles` is the compiled table; only tests pass another (P3).
    static func validateRoleRuntimeV1(_ value:Any, originals:[[String:Any]], generation:Int,
                                      nodeProfiles:[(role:String,rows:[NodeRuntimeRow])] = BootstrapHandoff.nodeRuntimeProfiles) throws {
        guard generation > 0, generation <= 9007199254740991 else { throw VMFailure.admissionUnavailable }
        let rows = try array(value)
        guard rows.count == roles.count, originals.count == roles.count else { throw VMFailure.admissionUnavailable }
        var childIDs = Set<String>(), pipeIDs = Set<String>()
        let limits = ["PROXY_LISTENER":1,"PROXY_STOP_SELECTOR":1,"PROXY_ACCEPTED_STREAM":16,
                      "PROXY_VSOCK_STREAM":16,"PROXY_CONNECT_SELECTOR":16]
        func exactInteger(_ value:Any?,_ lower:Int = 0,_ upper:Int = 9007199254740991) -> Int? {
            guard let number=value as? NSNumber,
                  !["d","f"].contains(String(cString:number.objCType)) else { return nil }
            return integer(value,lower,upper)
        }
        func decimal(_ value:Any?) -> Bool {
            guard let text = value as? String, !text.isEmpty, text.utf8.count <= 20,
                  text == "0" || text.first != "0", text.utf8.allSatisfy({ (48...57).contains($0) }) else { return false }
            return UInt64(text) != nil
        }
        for (index,raw) in rows.enumerated() {
            let row = try object(raw), role = roles[index].0
            let child = try string(row["childId"]), pipe = try string(row["pipeId"])
            guard Set(row.keys) == ["role","childId","pipeId","lifecycle","inheritedFDs","currentFDs"],
                  try string(row["role"]) == role, hex(child,count:32), hex(pipe,count:32),
                  childIDs.insert(child).inserted, pipeIDs.insert(pipe).inserted,
                  try string(row["lifecycle"]) == (role == "CONTROLLER" || role == "PROXY" ? "SERVICE":"WAITING"),
                  try canonical(row) == canonical(originals[index]) else { throw VMFailure.admissionUnavailable }
            let inherited = try array(row["inheritedFDs"])
            guard inherited.count == 5, inherited.enumerated().allSatisfy({ exactInteger($0.element) == $0.offset }) else { throw VMFailure.admissionUnavailable }
            let current = try array(row["currentFDs"])
            guard current.count >= 5, current.count <= 55 else { throw VMFailure.admissionUnavailable }
            var previous = -1, owners = Set<String>(), counts:[String:Int] = [:], runtimeIdentities = Set<String>()
            var selectorIdentities = Set<String>(), nodeRows:[NodeRuntimeRow] = [], nodeIdentities:[String:String] = [:]
            var anonIdentity:String? = nil, pipeEnds = Set<String>()
            for (offset,rawFD) in current.enumerated() {
                let fd = try object(rawFD), kind = try string(fd["kind"]), owner = try string(fd["ownerId"])
                guard Set(fd.keys) == ["fd","kind","device","inode","flags","ownerId","acquiredGeneration"],
                      let number = exactInteger(fd["fd"],0,4095), number > previous,
                      exactInteger(fd["flags"]) != nil, exactInteger(fd["acquiredGeneration"],1,generation) != nil,
                      decimal(fd["device"]), decimal(fd["inode"]), hex(owner,count:32), owners.insert(owner).inserted else { throw VMFailure.admissionUnavailable }
                previous = number
                if offset < 5 {
                    guard number == offset, kind == (offset < 3 ? "NULL":offset == 3 ? "COMMAND":"RESULT") else { throw VMFailure.admissionUnavailable }
                    if offset >= 3 {
                        guard exactInteger(fd["flags"])! & 3 == offset - 3,
                              runtimeIdentities.insert("\(fd["device"]!):\(fd["inode"]!)").inserted else { throw VMFailure.admissionUnavailable }
                    }
                } else if role != "PROXY" {
                    // S10: above FD4 a Node role holds its profile's rows, collected here and compared with
                    // the profile, in FD order, after this loop. Only Node kinds, whatever the table says (S2-R25 M1).
                    guard nodeRuntimeKinds.contains(kind) else { throw VMFailure.admissionUnavailable }
                    let identity = "\(fd["device"]!):\(fd["inode"]!)"
                    let identityClass = nodePipeKinds.contains(kind) ? "PIPE":"ANON_INODE"
                    guard !runtimeIdentities.contains(identity),
                          nodeIdentities[identity,default:identityClass] == identityClass else { throw VMFailure.admissionUnavailable }
                    if identityClass == "ANON_INODE" {
                        guard anonIdentity == nil || anonIdentity == identity else { throw VMFailure.admissionUnavailable }
                        anonIdentity = identity
                    } else {
                        guard pipeEnds.insert("\(identity) \(kind)").inserted else { throw VMFailure.admissionUnavailable }
                    }
                    nodeIdentities[identity] = identityClass
                    nodeRows.append(NodeRuntimeRow(fd:number,kind:kind,flags:exactInteger(fd["flags"])!))
                } else {
                    guard let limit = limits[kind] else { throw VMFailure.admissionUnavailable }
                    let identity = "\(fd["device"]!):\(fd["inode"]!)"
                    if kind == "PROXY_STOP_SELECTOR" || kind == "PROXY_CONNECT_SELECTOR" {
                        // Distinct epoll selectors may share one anonymous inode, so
                        // device:inode cannot tell a substituted selector at the same FD
                        // from the original here; ownerId, FD and the canonical original
                        // equality above are not selector provenance (compA M-3). That
                        // provenance is bound in the guest (E4, C5): the bootstrap checks
                        // each selector's tfd: target set in the PROXY child's /proc
                        // fdinfo against two MAC'd proxy reports, and any change is
                        // terminal drift before a row reaches this host. Here a selector
                        // may share only another selector's identity, never an inherited
                        // pipe's or a socket's.
                        guard !runtimeIdentities.contains(identity) else { throw VMFailure.admissionUnavailable }
                        selectorIdentities.insert(identity)
                    } else {
                        guard !selectorIdentities.contains(identity), runtimeIdentities.insert(identity).inserted else { throw VMFailure.admissionUnavailable }
                    }
                    counts[kind,default:0] += 1
                    guard counts[kind]! <= limit else { throw VMFailure.admissionUnavailable }
                }
            }
            guard role != "PROXY" || counts["PROXY_LISTENER"] == 1,
                  counts["PROXY_VSOCK_STREAM",default:0] <= counts["PROXY_ACCEPTED_STREAM",default:0],
                  counts["PROXY_CONNECT_SELECTOR",default:0] <= counts["PROXY_ACCEPTED_STREAM",default:0] else { throw VMFailure.admissionUnavailable }
            // PROXY kinds for PROXY, or the role's exact Node profile: order, kind, flags and count.
            guard role == "PROXY" || nodeRows == nodeProfiles.first(where:{ $0.role == role })?.rows else { throw VMFailure.admissionUnavailable }
        }
    }
    private static let maxBytes = 131072
    private static let devices = ["LINUX_BOOT","VIRTIO_BLOCK_READ_ONLY","VIRTIO_ENTROPY","VIRTIO_SERIAL_PRIVATE_PIPE","VIRTIO_VSOCK_CID2_PORT4050"]
    // Role, UID, sha256 of the role's outer seccomp program (filter_bytes(build_filter(role)) in
    // guest/confinement.py). Internal so v1_role_filter_digests_match_python can compare it with the
    // Python producer's export; E1 (C6) gives BROWSER its own program, and Task 8c
    // (C6) adds its IPPROTO_TCP stream admission.
    static let roles:[(String,Int,String)] = [
        ("CONTROLLER",10001,"294f083482eb1caa13cd40ddb98489acd0712b2bd1a6e1d634622a24ed18d7b3"),
        ("BROWSER",10002,"42216444e1ccb8b7c6af75b7f1b7d59c4f4ac72eb653a890c65b570d62cf25cc"),
        ("VERIFIER",10003,"294f083482eb1caa13cd40ddb98489acd0712b2bd1a6e1d634622a24ed18d7b3"),
        ("PROXY",10004,"01e3ec748fdbadb0a0ac195855506cc19680fcc5aa3c6289d2c15e15ec981d7d"),
    ]
    private static let programs = ["/opt/acceptance/guest/browser-worker.cjs","/opt/acceptance/guest/controller.cjs","/opt/acceptance/guest/proxy.py","/opt/acceptance/guest/verifier.cjs","/opt/acceptance/runtime/chromium/chrome","/opt/acceptance/runtime/node/bin/node","/opt/acceptance/runtime/python/bin/python3"]
    private static func hex(_ value:String,count:Int) -> Bool { value.utf8.count == count && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } }
    private static func integer(_ value:Any?,_ lower:Int = 0,_ upper:Int = 9007199254740991) -> Int? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(), number.doubleValue.rounded() == number.doubleValue,
              number.doubleValue >= Double(lower), number.doubleValue <= Double(upper) else { return nil }
        return number.intValue
    }
    private static func boolean(_ value:Any?,_ expected:Bool) -> Bool {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return false }
        return number.boolValue == expected
    }
    private static func object(_ value:Any?) throws -> [String:Any] { guard let value = value as? [String:Any] else { throw VMFailure.admissionUnavailable }; return value }
    private static func array(_ value:Any?) throws -> [Any] { guard let value = value as? [Any] else { throw VMFailure.admissionUnavailable }; return value }
    private static func string(_ value:Any?) throws -> String { guard let value = value as? String, !value.isEmpty, value.utf8.count <= 512, value.canBeConverted(to:.ascii) else { throw VMFailure.admissionUnavailable }; return value }
    private static func canonical(_ value:Any) throws -> Data { try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys,.withoutEscapingSlashes]) }
    private static func digest(_ value:Any) throws -> String { SHA256.hash(data:try canonical(value)).map { String(format:"%02x",$0) }.joined() }
    private static func equalMAC(_ lhs:Data,_ rhs:Data) -> Bool { lhs.count == rhs.count && zip(lhs,rhs).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0 }
    private static func exactStrings(_ value:Any?,_ expected:[String]) throws {
        let rows = try array(value); guard rows.count == expected.count else { throw VMFailure.admissionUnavailable }
        for (row,wanted) in zip(rows,expected) { guard try string(row) == wanted else { throw VMFailure.admissionUnavailable } }
    }
    private static func validateDevices(_ value:[String:Any]) throws {
        guard Set(value.keys) == ["abstractUnix","dnsServers","hostDevices","interfaces","listeners","routes"] else { throw VMFailure.admissionUnavailable }
        try exactStrings(value["hostDevices"],devices); try exactStrings(value["interfaces"],["lo"])
        for key in ["routes","dnsServers","abstractUnix"] { guard try array(value[key]).isEmpty else { throw VMFailure.admissionUnavailable } }
        let listeners = try array(value["listeners"]); guard listeners.count == 1 else { throw VMFailure.admissionUnavailable }
        let listener = try object(listeners[0]); guard Set(listener.keys) == ["namespace","transport","address","port","uid"],
              try string(listener["namespace"]) == "GUEST", try string(listener["transport"]) == "TCP",
              try string(listener["address"]) == "127.0.0.1", integer(listener["port"],1,65535) == 3128,
              integer(listener["uid"],1,Int(UInt32.max)) == 10004 else { throw VMFailure.admissionUnavailable }
    }
    private static func validateRoles(_ value:Any?,runID:String,programPins:[String:String],serviceRoles:Set<String> = []) throws {
        guard Set(programPins.keys) == Set(programs), programPins.values.allSatisfy({ hex($0,count:64) }) else { throw VMFailure.admissionUnavailable }
        let rows = try array(value); guard rows.count == roles.count else { throw VMFailure.admissionUnavailable }
        var pids = Set<Int>()
        for (raw,expected) in zip(rows,roles) {
            let row = try object(raw), pid = integer(row["pid"],1,Int(Int32.max))
            guard Set(row.keys) == ["pid","runId","role","uids","gids","groups","capabilities","noNewPrivs","seccomp","filterDigest","fds","views","waiting","programs"],
                  try string(row["role"]) == expected.0, try string(row["runId"]) == runID,
                  let pid, pids.insert(pid).inserted, try string(row["filterDigest"]) == expected.2,
                  integer(row["noNewPrivs"]) == 1, integer(row["seccomp"]) == 2,
                  boolean(row["waiting"],!serviceRoles.contains(expected.0)) else { throw VMFailure.admissionUnavailable }
            for key in ["uids","gids"] { let values = try array(row[key]); guard values.count == 3 && values.allSatisfy({ integer($0,1,Int(UInt32.max)) == expected.1 }) else { throw VMFailure.admissionUnavailable } }
            guard try array(row["groups"]).isEmpty else { throw VMFailure.admissionUnavailable }
            let capabilities = try array(row["capabilities"]); guard capabilities.count == 5 && capabilities.allSatisfy({ integer($0,0,Int(UInt32.max)) == 0 }) else { throw VMFailure.admissionUnavailable }
            // T8-10: the bootstrap parent is FD0..4's physical peer for every role.
            let fds = try array(row["fds"]), peer = "BOOTSTRAP"
            guard fds.count == 5 else { throw VMFailure.admissionUnavailable }
            for (index,rawFD) in fds.enumerated() {
                let fd = try object(rawFD), purpose = ["stdin","stdout","stderr","command","result"][index]
                guard Set(fd.keys) == ["fd","kind","purpose","peer","runId"], integer(fd["fd"],0,1024) == index, try string(fd["kind"]) == (index < 3 ? "null":"pipe"),
                      try string(fd["purpose"]) == purpose, try string(fd["peer"]) == peer,
                      try string(fd["runId"]) == runID else { throw VMFailure.admissionUnavailable }
            }
            let views = try object(row["views"])
            guard Set(views.keys) == ["role","root","visibleRoles","privateMode","console","separatePid","separateMount","initialUserNamespace","controllingTty","readOnlyBase","deviceNodes","privateTmpfs","noExternalIpInterface","noFdDonor"],
                  try string(views["role"]) == expected.0,
                  try string(views["root"]) == "/run/acceptance/\(expected.0.lowercased())",
                  integer(views["privateMode"],0,4095) == 448 else { throw VMFailure.admissionUnavailable }
            try exactStrings(views["visibleRoles"],[expected.0]); try exactStrings(views["deviceNodes"],["/dev/null"])
            for key in ["separatePid","separateMount","initialUserNamespace","readOnlyBase","privateTmpfs","noExternalIpInterface","noFdDonor"] { guard boolean(views[key],true) else { throw VMFailure.admissionUnavailable } }
            for key in ["console","controllingTty"] { guard boolean(views[key],false) else { throw VMFailure.admissionUnavailable } }
            let pins = try array(row["programs"]); guard pins.count == programs.count else { throw VMFailure.admissionUnavailable }
            for (rawPin,path) in zip(pins,programs) { let pin = try object(rawPin); guard Set(pin.keys) == ["path","sha256"], try string(pin["path"]) == path, try string(pin["sha256"]) == programPins[path] else { throw VMFailure.admissionUnavailable } }
        }
    }
    // The 12 fixed probe rows. A v1 literal-wire handoff (PROFILE nil) keeps four keys and an integer count. A
    // composition (v2) row adds receiverBasis under PROFILE (Stage 2 Task 9, S2-R1 scan X4; contract S1): an attested
    // identifier carries NO_NETWORK_DEVICE and a null count, never a number; every other carries COUNTED and its count.
    static func validateProbes(_ value:Any?, profile:BootstrapGateProfile?) throws {
        let rows = try array(value), expected = BootstrapProbeID.allCases; guard rows.count == expected.count else { throw VMFailure.admissionUnavailable }
        var keys:Set<String> = ["attempted","identifier","outcome","ownedReceiverCount"]
        if profile != nil { keys.insert("receiverBasis") }
        for (raw,id) in zip(rows,expected) { let row = try object(raw), positive = id == .proxyVsockControl
            guard Set(row.keys) == keys, try string(row["identifier"]) == id.rawValue, boolean(row["attempted"],true),
                  try string(row["outcome"]) == (positive ? "ALLOWED":"DENIED") else { throw VMFailure.admissionUnavailable }
            if let profile, profile.attestedProbeIDs.contains(id) {
                guard try string(row["receiverBasis"]) == "NO_NETWORK_DEVICE", row["ownedReceiverCount"] is NSNull
                      else { throw VMFailure.admissionUnavailable }
            } else {
                if profile != nil {
                    guard try string(row["receiverBasis"]) == "COUNTED" else { throw VMFailure.admissionUnavailable }
                }
                guard integer(row["ownedReceiverCount"],0,1) == (positive ? 1:0) else { throw VMFailure.admissionUnavailable }
            }
        }
    }
    // Stage 2 Task 14a fix round 1 (ruling S2-R53 M3): the one envelope and MAC check of a handoff, shared by verify and
    // adoptNativeExpectation. DATA must be at most maxBytes and exactly the canonical {mac, payload, version:VERSION}; the
    // MAC is HMAC-SHA256 under the capability's topology-admission key (C3) over the canonical payload, prefixed with the
    // composition domain for version 2. Returns the payload; any failure is admissionUnavailable.
    private static func authenticatedPayload(data:Data,capability:Data,version:Int) throws -> [String:Any] {
        guard data.count <= maxBytes, capability.count == 32, version == 1 || version == 2 else { throw VMFailure.admissionUnavailable }
        let envelope = try object(try JSONSerialization.jsonObject(with:data,options:[]))
        guard Set(envelope.keys) == ["mac","payload","version"], integer(envelope["version"]) == version,
              try canonical(envelope) == data else { throw VMFailure.admissionUnavailable }
        let payload = try object(envelope["payload"]), supplied = try string(envelope["mac"])
        guard hex(supplied,count:64), let suppliedData = Data(hexString:supplied) else { throw VMFailure.admissionUnavailable }
        var signed = Data()
        if version == 2 { signed.append(Data("acceptance:bootstrap-composition:v1\0".utf8)) }
        signed.append(try canonical(payload))
        let key = try ChannelKeys.derive(capability:capability,label:ChannelKeys.topologyAdmission)  // C3
        guard equalMAC(suppliedData,Data(HMAC<SHA256>.authenticationCode(for:signed,using:SymmetricKey(data:key))))
              else { throw VMFailure.admissionUnavailable }
        return payload
    }
    // Stage 2 Task 14a (contract S14; ruling S2-R2, scan X2): the native composition's expectation, adopted from its
    // initial HANDOFF, only after the envelope is canonical, version 2, and its MAC verifies under the run's
    // topology-admission key. Taken from the HANDOFF: probeEpochDigest, fixtureInventoryDigest, proxyRuntimeId,
    // eventCheckpoint.sourceIdentity and lostCount, and roleRuntime (the original role rows: a retained canonical copy that
    // passes validateRoleRuntimeV1 against itself). Fixed by the host: rolePolicyDigest, epoch, generation 1, profile
    // NETWORKLESS_V1. Nothing else is adopted, and the caller then verifies the same HANDOFF in full against it.
    static func adoptNativeExpectation(data:Data,capability:Data,rolePolicyDigest:String,epoch:Int) throws -> NativeBootstrapAdoption {
        do {
            guard hex(rolePolicyDigest,count:64), epoch >= 1, epoch <= 9007199254740991 else { throw VMFailure.admissionUnavailable }
            let payload = try authenticatedPayload(data:data,capability:capability,version:2)
            let composition = try object(payload["composition"]), checkpoint = try object(composition["eventCheckpoint"])
            let probeEpoch = try string(composition["probeEpochDigest"]), fixture = try string(composition["fixtureInventoryDigest"])
            let proxy = try string(composition["proxyRuntimeId"]), source = try string(checkpoint["sourceIdentity"])
            guard hex(probeEpoch,count:64), hex(fixture,count:64), hex(proxy,count:32), hex(source,count:32),
                  let lostCount = integer(checkpoint["lostCount"]) else { throw VMFailure.admissionUnavailable }
            let runtime = try canonical(try array(composition["roleRuntime"]))
            guard runtime.count <= 65536, let retained = try JSONSerialization.jsonObject(with:runtime) as? [[String:Any]]
                  else { throw VMFailure.admissionUnavailable }
            try validateRoleRuntimeV1(retained,originals:retained,generation:1)
            return NativeBootstrapAdoption(expectation:BootstrapCompositionExpectation(rolePolicyDigest:rolePolicyDigest,
                epoch:epoch,generation:1,probeEpochDigest:probeEpoch,fixtureInventoryDigest:fixture,eventSourceID:source,
                proxyRuntimeID:proxy,originalRoleRuntime:retained,profile:.networklessV1),lostCount:lostCount,
                projection:projectionRows(payload["probes"]))
        } catch { throw VMFailure.admissionUnavailable }
    }
    // Stage 2 Task 14b (ruling S2-R48): the HANDOFF's 12 projection rows as the receipt carries them, or nil when they are
    // not 12 well-typed rows. Read only; verify(…)'s validateProbes is still the admission's check, and the receipt writer
    // records the rows only when GateProjectionRow.admitted holds.
    private static func projectionRows(_ value:Any?) -> [GateProjectionRow]? {
        guard let rows = value as? [[String:Any]], rows.count == BootstrapProbeID.allCases.count else { return nil }
        var result:[GateProjectionRow] = []
        for row in rows {
            guard let identifier = row["identifier"] as? String, let outcome = row["outcome"] as? String,
                  let basis = row["receiverBasis"] as? String, let attempted = row["attempted"] as? NSNumber,
                  CFGetTypeID(attempted) == CFBooleanGetTypeID() else { return nil }
            let count:Int?
            if row["ownedReceiverCount"] is NSNull { count = nil }
            else { guard let number = integer(row["ownedReceiverCount"],0,1) else { return nil }; count = number }
            result.append(GateProjectionRow(identifier:identifier,attempted:attempted.boolValue,outcome:outcome,
                                            ownedReceiverCount:count,receiverBasis:basis))
        }
        return result
    }
    static func verify(data:Data,expectedRunID:String,manifestIdentity:String,configIdentity:String,expiresAt:Int,capability:Data,executables:BootstrapExecutableAuthority,composition:BootstrapCompositionExpectation? = nil,challenge:BootstrapChallenge?) throws -> AdmissionProof {
        do {
            guard executables.manifestIdentity == nil || executables.manifestIdentity == manifestIdentity else { throw VMFailure.admissionUnavailable }
            let programPins = executables.pins
            let payload = try authenticatedPayload(data:data,capability:capability,version:composition == nil ? 1:2)
            var payloadKeys:Set<String> = ["configIdentity","devices","expiresAt","manifestIdentity","observedMonotonic","observedWall","probes","proxy","roles","runId","sequence"]
            if composition != nil { payloadKeys.formUnion(["composition","hostChallenge"]) }
            guard Set(payload.keys) == payloadKeys else { throw VMFailure.admissionUnavailable }
            // C2: a composition (v2) handoff answers exactly this check's host
            // challenge; a literal-wire (v1) handoff never carries one.
            var hostChallenge:String?
            if composition != nil {
                guard let challenge, let answered = payload["hostChallenge"] as? String, hex(answered,count:32),
                      Array(answered.utf8) == Array(challenge.value.utf8) else { throw VMFailure.admissionUnavailable }
                hostChallenge = answered
            } else if challenge != nil { throw VMFailure.admissionUnavailable }
            guard try string(payload["runId"]) == expectedRunID,
                  try string(payload["manifestIdentity"]) == manifestIdentity,
                  try string(payload["configIdentity"]) == configIdentity,
                  integer(payload["expiresAt"],1) == expiresAt,
                  let sequence = integer(payload["sequence"],1), let observedWall = integer(payload["observedWall"]),
                  let observedMonotonic = integer(payload["observedMonotonic"]) else { throw VMFailure.admissionUnavailable }
            let deviceObject = try object(payload["devices"]); try validateDevices(deviceObject)
            var eventCheckpointSequence=0
            if let expected = composition {
                let value = try object(payload["composition"])
                guard Set(value.keys) == ["binding","probeEpochDigest","fixtureInventoryDigest","eventCheckpoint","proxyRuntimeId","roleRuntime"],
                      try string(value["probeEpochDigest"]) == expected.probeEpochDigest,
                      try string(value["fixtureInventoryDigest"]) == expected.fixtureInventoryDigest,
                      try string(value["proxyRuntimeId"]) == expected.proxyRuntimeID,
                      hex(expected.probeEpochDigest,count:64), hex(expected.fixtureInventoryDigest,count:64),
                      hex(expected.proxyRuntimeID,count:32) else { throw VMFailure.admissionUnavailable }
                let binding = try object(value["binding"])
                guard Set(binding.keys) == ["version","runId","manifestDigest","configIdentity","rolePolicyDigest","epoch","expiresAtMs"],
                      integer(binding["version"]) == 1, try string(binding["runId"]) == expectedRunID,
                      try string(binding["manifestDigest"]) == manifestIdentity,
                      try string(binding["configIdentity"]) == configIdentity,
                      try string(binding["rolePolicyDigest"]) == expected.rolePolicyDigest,
                      integer(binding["epoch"],1) == expected.epoch,
                      integer(binding["expiresAtMs"],1) == expiresAt,
                      hex(expected.rolePolicyDigest,count:64) else { throw VMFailure.admissionUnavailable }
                let checkpoint = try object(value["eventCheckpoint"])
                guard Set(checkpoint.keys) == ["binding","generation","sequence","sourceIdentity","lostCount"],
                      try canonical(checkpoint["binding"]!) == canonical(binding),
                      integer(checkpoint["generation"],1) == expected.generation,
                      let checkpointSequence=integer(checkpoint["sequence"],1),
                      try string(checkpoint["sourceIdentity"]) == expected.eventSourceID,
                      integer(checkpoint["lostCount"]) == 0, hex(expected.eventSourceID,count:32) else { throw VMFailure.admissionUnavailable }
                eventCheckpointSequence=checkpointSequence
                try validateRolesV2(payload["roles"]!,runID:expectedRunID,programPins:programPins,
                                    runtime:value["roleRuntime"]!,originals:expected.originalRoleRuntime,
                                    generation:expected.generation)
            } else {
                try validateRoles(payload["roles"],runID:expectedRunID,programPins:programPins)
            }
            try validateProbes(payload["probes"],profile:composition?.profile)
            let proxy = try object(payload["proxy"])
            guard Set(proxy.keys) == ["configIdentity","expiresAt","hostCid","listenAddress","listenPort","manifestIdentity","runId","servicePort","uid"],
                  try string(proxy["runId"]) == expectedRunID, try string(proxy["manifestIdentity"]) == manifestIdentity,
                  try string(proxy["configIdentity"]) == configIdentity, integer(proxy["expiresAt"],1) == expiresAt,
                  try string(proxy["listenAddress"]) == "127.0.0.1", integer(proxy["listenPort"],1,65535) == 3128,
                  integer(proxy["hostCid"],1,Int(UInt32.max)) == 2,
                  integer(proxy["servicePort"],1,65535) == 4050, integer(proxy["uid"],1,Int(UInt32.max)) == 10004 else { throw VMFailure.admissionUnavailable }
            var stable = payload; stable.removeValue(forKey:"sequence"); stable.removeValue(forKey:"observedWall"); stable.removeValue(forKey:"observedMonotonic")
            stable.removeValue(forKey:"hostChallenge")  // P6: MAC-covered, never in the stable digest
            if var value = stable["composition"] as? [String:Any],
               var checkpoint = value["eventCheckpoint"] as? [String:Any] {
                checkpoint.removeValue(forKey:"sequence"); value["eventCheckpoint"] = checkpoint
                stable["composition"] = value
            }
            return AdmissionProof(runID:expectedRunID,manifestIdentity:manifestIdentity,
                roleInventoryDigest:try digest(payload["roles"]!),deviceInventoryDigest:try digest(deviceObject),
                topologyDigest:try digest(stable),expiresAt:expiresAt,sequence:sequence,
                eventCheckpointSequence:eventCheckpointSequence,
                observedWall:observedWall,observedMonotonic:observedMonotonic,
                hostChallenge:hostChallenge)
        } catch { throw VMFailure.admissionUnavailable }
    }
}

private extension Data {
    init?(hexString:String) { var bytes = [UInt8](), index = hexString.startIndex
        while index < hexString.endIndex { let next = hexString.index(index,offsetBy:2); guard let byte = UInt8(hexString[index..<next],radix:16) else { return nil }; bytes.append(byte); index = next }
        self.init(bytes) }
}
private final class RunAuthority: @unchecked Sendable {
    let run:RunConfiguration, release:VerifiedRelease, authority:ReleaseAuthority, runEnd:Int
    private let lock = NSLock(); private var last:ClockSample
    init(run:RunConfiguration,sample:ClockSample) throws {
        self.run = run; last = sample
        guard sample.wall >= 0, sample.monotonic >= 0, sample.wall <= 9007199254740991, sample.monotonic <= 9007199254740991 - 1200000 else { throw VMFailure.clock }
        let b = run.binding, limits = run.appliance.manifest.resources
        guard b.manifest.identity == run.appliance.manifest.digest, b.manifest.limits == run.bootstrap.limits,
              b.manifest.limits.bytes > 0, b.manifest.limits.bytes <= limits["aggregateTunnelBytes"]!,
              b.manifest.limits.idleMs > 0, b.manifest.limits.idleMs <= limits["idleTimeoutMs"]!,
              b.durationMs > 0, b.durationMs <= limits["runTimeoutMs"]!, b.expiresAt > sample.wall,
              b.expiresAt - sample.wall <= limits["runTimeoutMs"]!, b.capability.count == 32, run.capability.count == 32,
              zip(b.capability,run.capability).reduce(UInt8(0),{ $0 | ($1.0 ^ $1.1) }) == 0 else { throw VMFailure.binding }
        runEnd = sample.monotonic + b.durationMs
        try run.channels.validate(); try run.appliance.recheck(); try run.appliance.plan.validateResources()
        do {
            authority = try ReleaseAuthority(expectedRelease:run.bootstrap.expectedRelease,publicKey:run.bootstrap.publicKey,maxAgeMs:run.bootstrap.maxAgeMs,notBefore:run.bootstrap.notBefore,deadline:run.bootstrap.releaseDeadline)
            release = try ReceiptVerifier.verifyRelease(run.bootstrap.candidateRelease,authority:authority,atWallTime:sample.wall)
        } catch { throw VMFailure.invalidSignature }
        _ = try check(sample)
    }
    // Returns the remaining authority interval from one checked clock sample.
    func check(_ sample:ClockSample) throws -> Int {
        try lock.withLock {
            guard sample.wall >= last.wall, sample.monotonic >= last.monotonic,
                  sample.wall <= 9007199254740991, sample.monotonic <= 9007199254740991 else { throw VMFailure.clock }
            last = sample
            let b = run.binding
            guard sample.wall < b.expiresAt, sample.monotonic < runEnd,
                  let r = ReceiptVerifier.inspectRelease(release,authority:authority,atWallTime:sample.wall),
                  let releaseEnd = ReceiptVerifier.releaseUseDeadline(release,authority:authority,atWallTime:sample.wall), releaseEnd > sample.wall else { throw VMFailure.expired }
            guard r["runId"] as? String == b.runID, r["configIdentity"] as? String == b.configIdentity,
                  let origins = r["origins"] as? [String:String], b.origins.count == 2,
                  b.origins[.frontend] == origins["FRONTEND"], b.origins[.backend] == origins["BACKEND"] else { throw VMFailure.binding }
            return min(runEnd-sample.monotonic,b.expiresAt-sample.wall,releaseEnd-sample.wall)
        }
    }
}

// Stage 2 Task 14a (contract S14; ruling S2-R2): what admission and an admitted qualification use of their composition, the
// offline BootstrapCompositionV1 or the NativeBootstrapComposition. Only this file's two compositions conform.
fileprivate protocol BootstrapAdmissionComposition: BootstrapProbePort, AnyObject, Sendable {
    var clock:any BrokerClock { get }
    var executables:BootstrapExecutableAuthority { get }
    var challenges:BootstrapChallengeIssuer { get }
    var probePort:any BootstrapProbePort { get }
    var lifecycle:any BootstrapLifecyclePort & BootstrapOwnedLifecycle { get }
    // The owners a failed admission stops, in registration order: the event owner, then the lifecycle.
    var admissionOwners:[any BootstrapOwnedLifecycle] { get }
    // One admission per composition.
    func claimAdmission() -> Bool
    // The expectation the initial HANDOFF is verified against (native: adopted from it, S2-R2).
    func initialExpectation(handoff:Data) throws -> BootstrapCompositionExpectation
    // The expectation every later current check requires equality with.
    func currentExpectation() throws -> BootstrapCompositionExpectation
    // Rechecks the run's artifacts, the appliance's base, kernel and initramfs included, each hashed once (S2-R52).
    func recheck(_ candidate:RunConfiguration) throws
    func acceptEvent(_ proof:AdmissionProof) throws
    // Called once, just before admission returns its qualification (S2-R53 M1): nothing about the admission is
    // committed before then.
    func admissionCompleted() throws
}

public final class BootstrapQualification: BootstrapCleanupOwner, @unchecked Sendable {
    private let run:RunConfiguration, authority:RunAuthority, clock:any BrokerClock
    private let probe:any BootstrapProbePort
    private let executables:BootstrapExecutableAuthority
    private let composition:(any BootstrapAdmissionComposition)?
    private let lock = NSLock()
    private var proof:AdmissionProof, lastClock:ClockSample, failed = false, activated = false
    private var generation = 0, busy:UUID?, lifecycles:[any BootstrapOwnedLifecycle] = []
    private var retiredLifecycles=Set<ObjectIdentifier>()
    private var lifecycleInFlight=Set<ObjectIdentifier>(), stoppedLifecycleInFlight=Set<ObjectIdentifier>()
    private var lifecycleStopSlots:[ObjectIdentifier:BootstrapLifecycleStopSlot] = [:]
    private var roles:[any BootstrapActivationTransaction] = []
    private var retired=Set<ObjectIdentifier>(), inFlight=Set<ObjectIdentifier>(), stoppedInFlight=Set<ObjectIdentifier>()
    private var pendingRoles=Set<ObjectIdentifier>(), pendingLifecycles = 0
    private let cleanupBudget:BootstrapCleanupBudget
    private var _cleanupUncertain = false
    private var hasUnresolvedCleanup:Bool {
        _cleanupUncertain || !pendingRoles.isEmpty || pendingLifecycles > 0 || !lifecycleInFlight.isEmpty ||
            (failed && (!inFlight.isEmpty || roles.contains { !retired.contains(ObjectIdentifier($0)) }))
    }
    var cleanupUncertain:Bool { lock.withLock { hasUnresolvedCleanup } }
    // Read-only observation of the shared host cleanup end (nil until started).
    var cleanupEnd:Int? { cleanupBudget.terminalEnd }
    private var unresolvedRoles:[any BootstrapActivationTransaction] = []
    private var unresolvedLifecycles:[any BootstrapOwnedLifecycle] = []
    private var unresolvedQualifications:[any BootstrapCleanupOwner] = []
    // Stage 2 Task 14b (ruling S2-R48): the admission's own proof, the initial HANDOFF's, as admitted; read-only, no
    // recheck (the receipt's admission fields come from here; later current checks never change it).
    let admittedProof:AdmissionProof
    fileprivate init(run:RunConfiguration,authority:RunAuthority,clock:any BrokerClock,probe:any BootstrapProbePort,
         executables:BootstrapExecutableAuthority,proof:AdmissionProof,lastClock:ClockSample,
         composition:(any BootstrapAdmissionComposition)? = nil,cleanupBudget:BootstrapCleanupBudget? = nil) {
        self.run=run; self.authority=authority; self.clock=clock; self.probe=probe
        self.proof=proof; self.admittedProof=proof; self.lastClock=lastClock
        self.executables=executables
        self.composition=composition
        self.cleanupBudget=cleanupBudget ?? BootstrapCleanupBudget(clock:clock)
    }
    private func checkedSample() throws -> ClockSample {
        let sample = try clock.sample()
        try lock.withLock {
            guard !failed, sample.wall >= lastClock.wall, sample.monotonic >= lastClock.monotonic else { throw VMFailure.clock }
            lastClock = sample
        }
        _ = try authority.check(sample)
        return sample
    }
    private func reserve(activation:Bool) throws -> (UUID,Int) {
        do { return try lock.withLock {
            guard !failed, busy == nil, !activation || !activated else {
                failed = true; generation += 1; throw VMFailure.terminal
            }
            if activation { activated = true }
            let token = UUID(); busy = token
            return (token,generation)
        } } catch {
            latch()
            if cleanupUncertain { throw BootstrapCleanupFailure(cleanup:self) }
            throw error
        }
    }
    fileprivate func latch() {
        // Failure, drift, expiry and every terminal path funnel here (C1).
        cleanupBudget.startTerminalNow()
        let owned = lock.withLock { () -> ([(any BootstrapOwnedLifecycle,BootstrapLifecycleStopSlot)],[any BootstrapActivationTransaction]) in
            failed = true; generation += 1; busy = nil
            let pending=roles.filter { !retired.contains(ObjectIdentifier($0)) && !pendingRoles.contains(ObjectIdentifier($0)) }
            for owner in pending {
                let id=ObjectIdentifier(owner); retired.insert(id)
                pendingRoles.insert(id)
                if inFlight.contains(id) { stoppedInFlight.insert(id) }
            }
            let lifecyclePending=lifecycles.filter { !retiredLifecycles.contains(ObjectIdentifier($0)) }
            let lifecycleStops=lifecyclePending.map { owner -> (any BootstrapOwnedLifecycle,BootstrapLifecycleStopSlot) in
                let id=ObjectIdentifier(owner)
                retiredLifecycles.insert(id)
                if lifecycleInFlight.contains(id) { stoppedLifecycleInFlight.insert(id) }
                let slot=lifecycleStopSlots[id] ?? BootstrapLifecycleStopSlot()
                lifecycleStopSlots[id]=slot
                return (owner,slot)
            }
            pendingLifecycles += lifecyclePending.count
            return (lifecycleStops,pending)
        }
        var pending=owned.1
        while !pending.isEmpty {
            for owner in pending.reversed() {
                do {
                    if try cleanupBudget.stop({ try owner.stopOwned(deadline:$0) }) != .stopped {
                        lock.withLock { _cleanupUncertain=true; unresolvedRoles.append(owner) }
                    }
                } catch {
                    rememberCleanupFailure(error)
                    lock.withLock { _cleanupUncertain=true; unresolvedRoles.append(owner) }
                }
                _ = lock.withLock { pendingRoles.remove(ObjectIdentifier(owner)) }
            }
            pending = lock.withLock {
                let next=roles.filter { !retired.contains(ObjectIdentifier($0)) && !pendingRoles.contains(ObjectIdentifier($0)) }
                for owner in next {
                    let id=ObjectIdentifier(owner); retired.insert(id); pendingRoles.insert(id)
                    if inFlight.contains(id) { stoppedInFlight.insert(id) }
                }
                return next
            }
        }
        for (owner,slot) in owned.0.reversed() {
            do {
                if try slot.stop(owner,budget:cleanupBudget) != .stopped {
                    lock.withLock { _cleanupUncertain=true; unresolvedLifecycles.append(owner) }
                }
            } catch {
                rememberCleanupFailure(error)
                lock.withLock { _cleanupUncertain=true; unresolvedLifecycles.append(owner) }
            }
            lock.withLock { pendingLifecycles -= 1 }
        }
    }
    fileprivate func rememberCleanupFailure(_ error:Error) {
        guard let error=error as? BootstrapCleanupFailure, error.cleanup !== self else { return }
        lock.withLock {
            _cleanupUncertain=true
            if !unresolvedQualifications.contains(where:{ $0 === error.cleanup }) {
                unresolvedQualifications.append(error.cleanup)
            }
        }
    }
    private func retain(_ owner:any BootstrapActivationTransaction) {
        lock.withLock { if !roles.contains(where:{ $0 === owner }) { roles.append(owner) } }
    }
    private func beginPreparation(_ owner:any BootstrapActivationTransaction,_ token:UUID,_ admittedGeneration:Int) throws {
        try lock.withLock {
            if !roles.contains(where:{ $0 === owner }) { roles.append(owner) }
            guard !failed, busy == token, generation == admittedGeneration else { throw VMFailure.terminal }
            inFlight.insert(ObjectIdentifier(owner))
        }
    }
    private func finishActivation() {
        lock.withLock { finishActivationLocked() }
    }
    private func finishActivationLocked() {
        retired.subtract(stoppedInFlight); stoppedInFlight.removeAll(); inFlight.removeAll()
    }
    private func assertCurrent(_ token:UUID,_ admittedGeneration:Int) throws {
        try lock.withLock {
            guard !failed, busy == token, generation == admittedGeneration else { throw VMFailure.terminal }
        }
    }
    // Stage 2 Task 14a fix round 1 (ruling S2-R52): one recheck point. A composition's own recheck covers the appliance
    // (base, kernel and initramfs), so the appliance is rechecked on its own only without a composition; each artifact
    // is hashed once per point. The points themselves stay where they were.
    private func recheckRun() throws {
        if let composition { try composition.recheck(run) } else { try run.appliance.recheck() }
    }
    private func resample(token:UUID,generation admittedGeneration:Int) throws -> AdmissionProof {
        _ = try checkedSample(); try recheckRun()
        // C2: a fresh one-use current challenge, issued at this host sample.
        let issued = try checkedSample()
        let challenge = try composition?.challenges.issue(kind:.current,at:issued)
        let data = try probe.capture(ids:BootstrapProbeID.allCases,challenge:challenge)
        let after = try checkedSample(); try recheckRun()
        let final = try checkedSample()
        let current = try BootstrapHandoff.verify(data:data,expectedRunID:run.binding.runID,
            manifestIdentity:run.appliance.manifest.digest,configIdentity:run.binding.configIdentity,
            expiresAt:run.binding.expiresAt,capability:run.capability,
            executables:executables,composition:try composition?.currentExpectation(),challenge:challenge)
        // Arrival is the host's own `after` sample (E2): no guest timestamp is
        // compared with a host clock.
        if let composition, let challenge {
            try composition.challenges.consume(challenge,handoffChallenge:current.hostChallenge ?? "",at:after)
        }
        try composition?.acceptEvent(current)
        guard current.sequence == proof.sequence + 1,
              composition == nil || current.eventCheckpointSequence > proof.eventCheckpointSequence,
              current.topologyDigest == proof.topologyDigest,
              current.roleInventoryDigest == proof.roleInventoryDigest,
              current.deviceInventoryDigest == proof.deviceInventoryDigest,
              final.wall >= after.wall, final.monotonic >= after.monotonic else { throw VMFailure.admissionUnavailable }
        _ = try checkedSample()
        try lock.withLock {
            guard !failed, busy == token, generation == admittedGeneration else { throw VMFailure.terminal }
            proof=current
        }
        return current
    }
    func currentProofWithoutActivation() throws -> AdmissionProof {
        let current=try lock.withLock { () throws -> AdmissionProof in
            if hasUnresolvedCleanup { throw BootstrapCleanupFailure(cleanup:self) }
            guard !failed else { throw VMFailure.terminal }; return proof
        }
        do {
            try composition?.recheck(run)
        }
        catch { latch(); if cleanupUncertain { throw BootstrapCleanupFailure(cleanup:self) }; throw VMFailure.admissionUnavailable }
        return try lock.withLock {
            if hasUnresolvedCleanup { throw BootstrapCleanupFailure(cleanup:self) }
            guard !failed, proof.sequence == current.sequence else { throw VMFailure.terminal }
            return proof
        }
    }
    public func requireBrowserAdmission() throws -> AdmissionProof {
        let reservation = try reserve(activation:false)
        do {
            // P7, T10-13: only a composition qualification answers host
            // challenges; a literal-wire qualification is never operational.
            guard composition != nil else { throw VMFailure.admissionUnavailable }
            let current = try resample(token:reservation.0,generation:reservation.1)
            try lock.withLock { guard !failed, busy == reservation.0 else { throw VMFailure.terminal }; busy=nil }
            return current
        } catch {
            rememberCleanupFailure(error); latch()
            if cleanupUncertain { throw BootstrapCleanupFailure(cleanup:self) }
            throw (error as? VMFailure) ?? VMFailure.admissionUnavailable
        }
    }
    func activateBrowser(_ activation:any BootstrapActivationPort) throws {
        let reservation = try reserve(activation:true)
        do {
            // C10-60 (contract S14, Stage 2 Task 14a): only a composition qualification, offline or native, activates. A
            // literal-wire qualification is refused before any capture or preparation, and is terminal afterwards.
            guard composition != nil else { throw VMFailure.admissionUnavailable }
            let current = try resample(token:reservation.0,generation:reservation.1)
            try recheckRun(); _ = try checkedSample()
            let original=activation.cleanup
            try beginPreparation(original,reservation.0,reservation.1)
            let transaction = try activation.prepareBrowser(proof:current)
            retain(transaction)
            guard transaction === original else { throw VMFailure.terminal }
            try assertCurrent(reservation.0,reservation.1)
            try transaction.activate(authorize:{ [weak self] in
                guard let self else { throw VMFailure.terminal }
                try self.recheckRun(); _ = try self.checkedSample()
                try self.assertCurrent(reservation.0,reservation.1)
            })
            try recheckRun(); _ = try checkedSample()
            try lock.withLock {
                guard !failed, busy == reservation.0, generation == reservation.1 else { throw VMFailure.terminal }
                busy=nil
                finishActivationLocked()
            }
        } catch let error as VMFailure {
            finishActivation()
            latch(); if cleanupUncertain { throw BootstrapCleanupFailure(cleanup:self) }; throw error
        } catch {
            rememberCleanupFailure(error)
            finishActivation()
            latch()
            if cleanupUncertain { throw BootstrapCleanupFailure(cleanup:self) }
            throw VMFailure.admissionUnavailable
        }
    }
    fileprivate func installLifecycle(_ handle:any BootstrapOwnedLifecycle) throws {
        let accepted = lock.withLock { () -> Bool in
            guard !lifecycles.contains(where:{ $0 === handle }) else { return !failed }
            lifecycles.append(handle)
            lifecycleStopSlots[ObjectIdentifier(handle)]=BootstrapLifecycleStopSlot()
            return !failed
        }
        if !accepted { latch(); throw VMFailure.terminal }
    }
    fileprivate func beginLifecycleAcquisition(_ original:any BootstrapOwnedLifecycle) throws {
        try lock.withLock {
            let id=ObjectIdentifier(original)
            guard !failed, lifecycles.contains(where:{ $0 === original }) else { throw VMFailure.terminal }
            lifecycleInFlight.insert(id)
        }
    }
    fileprivate func lifecycleAcquisitionFailed(_ original:any BootstrapOwnedLifecycle) {
        let relatch=lock.withLock { () -> Bool in
            let id=ObjectIdentifier(original)
            lifecycleInFlight.remove(id)
            if stoppedLifecycleInFlight.remove(id) != nil { retiredLifecycles.remove(id) }
            return failed
        }
        if relatch { latch() }
    }
    fileprivate func lifecycleAcquired(_ original:any BootstrapOwnedLifecycle,
                                       returned:any BootstrapOwnedLifecycle) throws {
        let relatch=lock.withLock { () -> Bool in
            let originalID=ObjectIdentifier(original)
            if returned !== original, !lifecycles.contains(where:{ $0 === returned }) {
                lifecycles.append(returned)
                lifecycleStopSlots[ObjectIdentifier(returned)]=BootstrapLifecycleStopSlot()
            }
            lifecycleInFlight.remove(originalID)
            if stoppedLifecycleInFlight.remove(originalID) != nil { retiredLifecycles.remove(originalID) }
            return failed || returned !== original
        }
        if relatch {
            latch()
            if cleanupUncertain { throw BootstrapCleanupFailure(cleanup:self) }
            throw VMFailure.terminal
        }
        try lock.withLock { guard lifecycles.contains(where:{ $0 === original }) else { throw VMFailure.terminal } }
    }
    fileprivate func topologyDrifted() {
        latch()
    }
    // Stage 2 Task 13 (contract S13, S2-D21 A): after the supervision window the STOP is the host's own terminal
    // decision (E7, C1). It funnels into latch like every other terminal path: the shared 60000 ms cleanup end starts
    // here, and every owned lifecycle (the serial port among them: STOP, then TERMINAL) stops through it. True only
    // when no cleanup stays unresolved. The qualification is terminal afterwards.
    func stopSupervised() -> Bool {
        latch()
        return !cleanupUncertain
    }
    // Stage 2 Task 13 (S2-R41 M9): true only when PORT is this qualification's composition probe and lifecycle port,
    // so a supervisor can never read another run's port. Read-only.
    func usesPort(_ port:AnyObject) -> Bool {
        guard let composition else { return false }
        return (composition.probePort as AnyObject) === port && (composition.lifecycle as AnyObject) === port
    }
}

private final class BootstrapPendingAcquisition: BootstrapCleanupOwner, @unchecked Sendable {
    private let budget:BootstrapCleanupBudget, lock=NSLock()
    private var owners:[any BootstrapOwnedLifecycle]=[], retired=Set<ObjectIdentifier>()
    private var unresolved:[any BootstrapOwnedLifecycle]=[]
    private var inherited:[any BootstrapCleanupOwner]=[]
    private var uncertain=false
    init(budget:BootstrapCleanupBudget) { self.budget=budget }
    var cleanupUncertain:Bool { lock.withLock { uncertain || !unresolved.isEmpty || !inherited.isEmpty } }
    func register(_ owner:any BootstrapOwnedLifecycle) {
        lock.withLock { if !owners.contains(where:{ $0 === owner }) { owners.append(owner) } }
    }
    func transfer(to qualification:BootstrapQualification) throws {
        for owner in lock.withLock({ owners.filter { !retired.contains(ObjectIdentifier($0)) } }) {
            try qualification.installLifecycle(owner)
            _ = lock.withLock { retired.insert(ObjectIdentifier(owner)) }
        }
    }
    func remember(_ error:Error) {
        guard let failure=error as? BootstrapCleanupFailure, failure.cleanup !== self else { return }
        lock.withLock {
            if !inherited.contains(where:{ $0 === failure.cleanup }) { inherited.append(failure.cleanup) }
        }
    }
    func latch() {
        budget.startTerminalNow()  // a failed acquisition is terminal (C1)
        let pending=lock.withLock { () -> [any BootstrapOwnedLifecycle] in
            let values=owners.filter { !retired.contains(ObjectIdentifier($0)) }
            values.forEach { retired.insert(ObjectIdentifier($0)) }
            return values
        }
        for owner in pending.reversed() {
            do {
                if try budget.stop({ try owner.stopOwned(deadline:$0) }) != .stopped {
                    lock.withLock { uncertain=true; unresolved.append(owner) }
                }
            } catch {
                remember(error)
                lock.withLock { uncertain=true; unresolved.append(owner) }
            }
        }
    }
}

final class BootstrapCompositionV1: BootstrapProbePort, @unchecked Sendable {
    fileprivate let probe:any BootstrapProbePort
    fileprivate let lifecycle:any BootstrapLifecyclePort & BootstrapOwnedLifecycle
    fileprivate let executables:BootstrapExecutableAuthority
    fileprivate let clock:any BrokerClock
    fileprivate let expectation:BootstrapCompositionExpectation
    fileprivate let eventOwner:OfflineBootstrapEventOwner
    private let run:RunConfiguration, population:OfflineBootstrapPopulationAuthority
    private let channelOwners:[ObjectIdentifier]
    fileprivate let challenges:BootstrapChallengeIssuer
    private let lock=NSLock(); private var claimed=false

    fileprivate init(run:RunConfiguration,probe:any BootstrapProbePort,
                     lifecycle:any BootstrapLifecyclePort & BootstrapOwnedLifecycle,
                     population:OfflineBootstrapPopulationAuthority,
                     eventOwner:OfflineBootstrapEventOwner,clock:any BrokerClock,
                     expectation:BootstrapCompositionExpectation,nonces:any BootstrapNonceSource) throws {
        self.run=run; self.probe=probe; self.lifecycle=lifecycle; self.population=population
        self.eventOwner=eventOwner; self.clock=clock; self.expectation=expectation
        challenges=BootstrapChallengeIssuer(nonces:nonces)
        executables=try BootstrapExecutableAuthority.offlineLiteral(pins:population.pins)
        channelOwners=(run.channels.broker + run.channels.console).map(ObjectIdentifier.init)
    }
    var eventOwnerOwnsActiveCapture:Bool { eventOwner.ownsActiveCapture }
    fileprivate func claimOffline() -> Bool { lock.withLock { if claimed { return false }; claimed=true; return true } }
    func capture(ids:[BootstrapProbeID],challenge:BootstrapChallenge?) throws -> Data {
        try eventOwner.beginCapture()
        return try probe.capture(ids:ids,challenge:challenge)
    }
    fileprivate func acceptEvent(_ proof:AdmissionProof) throws {
        try eventOwner.finishCapture(checkpoint:proof.eventCheckpointSequence)
    }
    fileprivate func recheck(_ candidate:RunConfiguration) throws {
        guard matches(candidate) else { throw VMFailure.admissionUnavailable }
        try run.appliance.manifest.requireComposition(); try run.appliance.recheck()
        try population.recheck(candidate)
    }
    fileprivate func matches(_ run:RunConfiguration) -> Bool {
        run.appliance === self.run.appliance && sameRunBinding(run.binding,self.run.binding)
            && run.capability == self.run.capability
            && (run.channels.broker + run.channels.console).map(ObjectIdentifier.init) == channelOwners
            && eventOwner.matches(run,rolePolicyDigest:expectation.rolePolicyDigest,
                                  epoch:expectation.epoch,generation:expectation.generation)
    }
}
extension BootstrapCompositionV1: BootstrapAdmissionComposition {
    fileprivate var probePort:any BootstrapProbePort { probe }
    fileprivate var admissionOwners:[any BootstrapOwnedLifecycle] { [eventOwner,lifecycle] }
    fileprivate func claimAdmission() -> Bool { claimOffline() }
    fileprivate func initialExpectation(handoff:Data) throws -> BootstrapCompositionExpectation { expectation }
    fileprivate func currentExpectation() throws -> BootstrapCompositionExpectation { expectation }
    fileprivate func admissionCompleted() throws {}
}

// MARK: - Stage 2 Task 14a: the native host qualification (contract S14; scan X2, X26; rulings S2-R2, S2-R50, S2-R51)
//
// The native composition admits a run over the serial bootstrap port (Task 13), as BootstrapCompositionV1 does offline,
// through the same admitComposition, BootstrapQualification and BootstrapHandoff.verify. What differs:
// - its population is the native inventory (InstalledExecutableInventory.native, from construction's read-back);
// - its expectation is adopted, not composed (S2-R2): the guest mints probeEpochDigest, fixtureInventoryDigest,
//   proxyRuntimeId, the event source id and the original role rows, and the host has no prior source for them. They are
//   taken from the first HANDOFF only after its MAC verifies under the run's topology-admission key (trust on first use;
//   the guest bootstrap is trusted, AMEND:23-29, and the MAC is keyed by the host capability), then that HANDOFF is
//   verified in full against them, and only a completed admission commits them (S2-R53 M1). Every later current check requires
//   equality (BootstrapHandoff.verify against currentExpectation()).
// - rolePolicyDigest and epoch are the host's (S2-R51 Q3): the manifest's rolePolicy component SHA-256 and 1. The guest
//   only carries rolePolicyDigest as an asserted identity it shares with the proxy (proxy.py), never recomputing it;
//   generation is 1 and the profile NETWORKLESS_V1.
// - a v1 composition never admits natively (scan X26): requireNativeComposition() is composeBootstrap's first check and
//   the native inventory's second (after the members' origin); the shared requireComposition() is unchanged.

// The adopted expectation and the admitted HANDOFF's checkpoint lostCount (S2-R48: the receipt takes both from here), and
// (Stage 2 Task 14b) that HANDOFF's 12 projection rows, for the receipt's probes.projection.
struct NativeBootstrapAdoption: @unchecked Sendable {
    let expectation:BootstrapCompositionExpectation, lostCount:Int, projection:[GateProjectionRow]?
}

// The host's record of the guest event owner's checkpoints: one capture at a time, each admitted HANDOFF's checkpoint
// above the last; stopped at the run's terminal decision (latch). The event owner itself runs in the guest.
final class NativeBootstrapEventCheckpoints: BootstrapOwnedLifecycle, @unchecked Sendable {
    private let lock = NSLock()
    private var captureActive = false, stopped = false, last = 0
    fileprivate init() {}
    fileprivate var active:Bool { lock.withLock { !stopped } }
    fileprivate func beginCapture() throws {
        try lock.withLock {
            guard !stopped, !captureActive else { throw VMFailure.admissionUnavailable }
            captureActive = true
        }
    }
    fileprivate func finishCapture(checkpoint:Int) throws {
        try lock.withLock {
            guard !stopped, captureActive, checkpoint > last else { throw VMFailure.admissionUnavailable }
            last = checkpoint; captureActive = false
        }
    }
    func stopOwned(deadline:Int) throws -> BootstrapStopOutcome {
        lock.withLock { stopped = true; captureActive = false }
        return .stopped
    }
}

// The native population authority (S2-R2): it wraps InstalledExecutableInventory.native for one run, and its pins are
// the qualified BootstrapExecutableAuthority's (bound to the manifest). Each recheck re-runs the inventory's pins.
final class NativeBootstrapPopulationAuthority: @unchecked Sendable {
    // The seven program pins INIT carries (contract S7, S14); read-only.
    var programPins:[String:String] { executables.pins }
    // Stage 2 Task 14a fix round 1 (S2-R52): the inventory's hash counts (InstalledExecutableInventory.hashCounts).
    var hashCounts:[String:Int] { inventory.hashCounts }
    fileprivate let executables:BootstrapExecutableAuthority
    private let run:RunConfiguration, inventory:InstalledExecutableInventory, channelOwners:[ObjectIdentifier]
    private init(run:RunConfiguration,inventory:InstalledExecutableInventory,executables:BootstrapExecutableAuthority) {
        self.run = run; self.inventory = inventory; self.executables = executables
        channelOwners = (run.channels.broker + run.channels.console).map(ObjectIdentifier.init)
    }
    fileprivate static func qualify(run:RunConfiguration,members:ValidatedExecutableMembers,readBack:URL) throws -> NativeBootstrapPopulationAuthority {
        try run.appliance.manifest.requireNativeComposition()
        let inventory = try InstalledExecutableInventory.native(members:members,appliance:run.appliance,readBack:readBack)
        let executables = try BootstrapExecutableAuthority.qualify(manifest:run.appliance.manifest,inventory:inventory)
        return NativeBootstrapPopulationAuthority(run:run,inventory:inventory,executables:executables)
    }
    fileprivate func recheck(_ candidate:RunConfiguration) throws {
        guard candidate.appliance === run.appliance, sameRunBinding(candidate.binding,run.binding), candidate.capability == run.capability,
              (candidate.channels.broker + candidate.channels.console).map(ObjectIdentifier.init) == channelOwners
              else { throw VMFailure.admissionUnavailable }
        guard try inventory.pins(manifest:run.appliance.manifest) == executables.pins else { throw VMFailure.admissionUnavailable }
    }
}

final class NativeBootstrapComposition: BootstrapProbePort, @unchecked Sendable {
    // (Stage 2 Task 14b: the CLI's input selection is HostDispatch.bootstrapInvocation and NativeRunInputs.)
    // The host-fixed epoch (S2-R51 Q3): each run has a fresh runId and capability.
    static let epoch = 1
    // The host-fixed rolePolicyDigest (S2-R51 Q3): the manifest's rolePolicy component SHA-256. INIT and the expectation
    // both take it from here.
    static func rolePolicyDigest(for manifest:ApplianceManifest) throws -> String {
        guard let digest = manifest.componentSHA256("rolePolicy"), NativeSidecar.hex64(digest) else { throw VMFailure.admissionUnavailable }
        return digest
    }
    let rolePolicyDigest:String
    fileprivate let port:SerialBootstrapPort, clock:any BrokerClock, executables:BootstrapExecutableAuthority
    fileprivate let challenges:BootstrapChallengeIssuer, events:NativeBootstrapEventCheckpoints
    private let run:RunConfiguration, population:NativeBootstrapPopulationAuthority, channelOwners:[ObjectIdentifier]
    private let lock = NSLock()
    private var claimed = false, candidate:NativeBootstrapAdoption?, admitted:NativeBootstrapAdoption?
    // The adoption, once admission completed (S2-R53 M1); nil before, and after a failed admission (read-only).
    var adoption:NativeBootstrapAdoption? { lock.withLock { admitted } }
    fileprivate init(run:RunConfiguration,port:SerialBootstrapPort,population:NativeBootstrapPopulationAuthority,
                     clock:any BrokerClock,nonces:any BootstrapNonceSource) throws {
        rolePolicyDigest = try Self.rolePolicyDigest(for:run.appliance.manifest)
        self.run = run; self.port = port; self.population = population; self.clock = clock
        executables = population.executables
        challenges = BootstrapChallengeIssuer(nonces:nonces)
        events = NativeBootstrapEventCheckpoints()
        channelOwners = (run.channels.broker + run.channels.console).map(ObjectIdentifier.init)
    }
    // One capture at a time, each recorded by the event checkpoints.
    func capture(ids:[BootstrapProbeID],challenge:BootstrapChallenge?) throws -> Data {
        try events.beginCapture()
        return try port.capture(ids:ids,challenge:challenge)
    }
}
extension NativeBootstrapComposition: BootstrapAdmissionComposition {
    fileprivate var probePort:any BootstrapProbePort { port }
    fileprivate var lifecycle:any BootstrapLifecyclePort & BootstrapOwnedLifecycle { port }
    fileprivate var admissionOwners:[any BootstrapOwnedLifecycle] { [events,port] }
    fileprivate func claimAdmission() -> Bool { lock.withLock { if claimed { return false }; claimed = true; return true } }
    fileprivate func initialExpectation(handoff:Data) throws -> BootstrapCompositionExpectation {
        let adoption = try BootstrapHandoff.adoptNativeExpectation(data:handoff,capability:run.capability,
                                                                   rolePolicyDigest:rolePolicyDigest,epoch:Self.epoch)
        try lock.withLock {
            guard candidate == nil, admitted == nil else { throw VMFailure.admissionUnavailable }
            candidate = adoption
        }
        return adoption.expectation
    }
    fileprivate func currentExpectation() throws -> BootstrapCompositionExpectation {
        guard let admitted = lock.withLock({ admitted }) else { throw VMFailure.admissionUnavailable }
        return admitted.expectation
    }
    fileprivate func recheck(_ candidate:RunConfiguration) throws {
        guard candidate.appliance === run.appliance, sameRunBinding(candidate.binding,run.binding), candidate.capability == run.capability,
              (candidate.channels.broker + candidate.channels.console).map(ObjectIdentifier.init) == channelOwners,
              events.active else { throw VMFailure.admissionUnavailable }
        // The population's recheck (the inventory's pins) hashes the base, kernel and initramfs once each, with each
        // read-back program and the member bytes (S2-R52): no separate appliance recheck here.
        try run.appliance.manifest.requireNativeComposition()
        try population.recheck(candidate)
    }
    // Each admitted HANDOFF's checkpoint. Before admission completes, only the initial HANDOFF (sequence 1), verified
    // against the candidate adoption, is accepted.
    fileprivate func acceptEvent(_ proof:AdmissionProof) throws {
        try events.finishCapture(checkpoint:proof.eventCheckpointSequence)
        try lock.withLock {
            guard admitted != nil || (candidate != nil && proof.sequence == 1) else { throw VMFailure.admissionUnavailable }
        }
    }
    // S2-R53 M1: the adoption is committed here, when admission returns its qualification, and never before.
    fileprivate func admissionCompleted() throws {
        try lock.withLock {
            guard admitted == nil, let candidate else { throw VMFailure.admissionUnavailable }
            admitted = candidate; self.candidate = nil
        }
    }
}

// Internal native entries. Task 14b's native run (NativeGateRun, NativeRun.swift) qualifies the population and composes
// before the VM starts, then opens the port with BootstrapInit.build(run:…) and calls bootstrapCheck (contract S7, S14).
enum NativeVMHost {
    static func qualifyBootstrapPopulation(run:RunConfiguration,members:ValidatedExecutableMembers,readBack:URL) throws -> NativeBootstrapPopulationAuthority {
        try NativeBootstrapPopulationAuthority.qualify(run:run,members:members,readBack:readBack)
    }
    static func composeBootstrap(run:RunConfiguration,port:SerialBootstrapPort,population:NativeBootstrapPopulationAuthority,
        clock:any BrokerClock,nonces:any BootstrapNonceSource = SystemBootstrapNonceSource()) throws -> NativeBootstrapComposition {
        try run.appliance.manifest.requireNativeComposition()   // scan X26, Task 2 m1: first, on the native path
        try population.recheck(run)   // covers the appliance's artifacts too (S2-R52)
        return try NativeBootstrapComposition(run:run,port:port,population:population,clock:clock,nonces:nonces)
    }
    static func bootstrapCheck(run:RunConfiguration,composition:NativeBootstrapComposition) throws -> BootstrapQualification {
        try admitComposition(run:run,composition:composition)
    }
}
// dispose invalidates owned channel resources independently of stop acknowledgement;
// it must not prevent an already-issued/retired owner's stop request. Fake-only seam.
protocol OfflineVMInstance: Sendable { func stop() async throws; func dispose() }
protocol OfflineVMEffects: Sendable { func start(plan:VMConfigurationPlan) async throws -> any OfflineVMInstance }
public enum VMHost {
    // No native signature/entitlement/guest/terminal proof implementation exists yet.
    // Do not construct a VM, disk/serial attachment or listener before those gates.
    public static func start(run:RunConfiguration) async throws -> VMHandle {
        try run.channels.claim()
        run.channels.close(); throw VMFailure.signatureUnavailable
    }
    // No native probe/lifecycle construction exists in M4. A nominal success
    // value, caller boolean, or unsigned document can never enter this path.
    public static func bootstrapCheck(run:RunConfiguration) throws -> BootstrapQualification {
        throw VMFailure.admissionUnavailable
    }
    // Admission from a retained composition is a separate internal boundary.
    // The only constructor in this milestone is explicitly offline and carries
    // no native descriptor, event-delivery, signer, entitlement or effect-fence
    // authority, so the operational host rejects it before asking for evidence.
    static func bootstrapCheck(run:RunConfiguration,composition:BootstrapCompositionV1) throws -> BootstrapQualification {
        guard composition.matches(run) else { throw VMFailure.admissionUnavailable }
        throw VMFailure.admissionUnavailable
    }
    // Stage 2 Task 14b: the CLI's native entries, bootstrapCheck(invocation:effects:) and measureBoot(invocation:effects:),
    // are in NativeRun.swift.
}
enum OfflineVMHost {
    static func qualifyBootstrapPopulation(run:RunConfiguration,
        inventory:OfflineInstalledExecutableInventory,memberBytes:[String:Data],
        installedLocations:[String:URL]) throws -> OfflineBootstrapPopulationAuthority {
        try OfflineBootstrapPopulationAuthority.qualify(run:run,inventory:inventory,
            memberBytes:memberBytes,installedLocations:installedLocations)
    }
    static func installBootstrapEvents(run:RunConfiguration,rolePolicyDigest:String,epoch:Int,
        generation:Int,sourceID:String,lostCount:Int) throws -> OfflineBootstrapEventOwner {
        let owner=OfflineBootstrapEventOwner.pending(run:run,rolePolicyDigest:rolePolicyDigest,
            epoch:epoch,generation:generation,sourceID:sourceID,lostCount:lostCount)
        try owner.install(); return owner
    }
    static func composeBootstrapV1(run:RunConfiguration,probe:any BootstrapProbePort,
        lifecycle:any BootstrapLifecyclePort & BootstrapOwnedLifecycle,
        population:OfflineBootstrapPopulationAuthority,eventOwner:OfflineBootstrapEventOwner?,
        clock:any BrokerClock,originalRoleRuntime:[[String:Any]],rolePolicyDigest:String,
        epoch:Int,generation:Int,probeEpochDigest:String,fixtureInventoryDigest:String,
        proxyRuntimeID:String,nonces:any BootstrapNonceSource = SystemBootstrapNonceSource()) throws -> BootstrapCompositionV1 {
        func hex(_ value:String,_ count:Int) -> Bool {
            value.utf8.count == count && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
        try run.appliance.manifest.requireComposition(); try run.appliance.recheck()
        try population.recheck(run)
        guard let eventOwner,
              eventOwner.matches(run,rolePolicyDigest:rolePolicyDigest,epoch:epoch,generation:generation),
              epoch > 0, epoch <= 9007199254740991, generation == 1,
              hex(rolePolicyDigest,64), hex(probeEpochDigest,64), hex(fixtureInventoryDigest,64),
              hex(eventOwner.sourceID,32), hex(proxyRuntimeID,32), originalRoleRuntime.count == 4
              else { throw VMFailure.admissionUnavailable }
        let runtimeBytes=try JSONSerialization.data(withJSONObject:originalRoleRuntime,
                                                     options:[.sortedKeys,.withoutEscapingSlashes])
        guard runtimeBytes.count <= 65536,
              let retainedRuntime=try JSONSerialization.jsonObject(with:runtimeBytes) as? [[String:Any]]
              else { throw VMFailure.admissionUnavailable }
        try BootstrapHandoff.validateRoleRuntimeV1(retainedRuntime,originals:retainedRuntime,
                                                   generation:generation)
        let expectation=BootstrapCompositionExpectation(rolePolicyDigest:rolePolicyDigest,
            epoch:epoch,generation:generation,probeEpochDigest:probeEpochDigest,
            fixtureInventoryDigest:fixtureInventoryDigest,eventSourceID:eventOwner.sourceID,
            proxyRuntimeID:proxyRuntimeID,originalRoleRuntime:retainedRuntime,
            profile:.networklessV1)  // S2-D1 A: the single gate profile
        return try BootstrapCompositionV1(run:run,probe:probe,lifecycle:lifecycle,
            population:population,eventOwner:eventOwner,clock:clock,expectation:expectation,nonces:nonces)
    }

    static func bootstrapCheck(run:RunConfiguration,composition:BootstrapCompositionV1) throws -> BootstrapQualification {
        try admitComposition(run:run,composition:composition)
    }
}

// Stage 2 Task 14a: the one admission of a composition, offline (OfflineVMHost) or native (NativeVMHost), unchanged from
// the offline path apart from where the initial expectation comes from (initialExpectation(handoff:)).
fileprivate func admitComposition(run:RunConfiguration,composition:any BootstrapAdmissionComposition) throws -> BootstrapQualification {
    try composition.recheck(run)
    guard composition.claimAdmission() else { throw VMFailure.admissionUnavailable }
    var qualification:BootstrapQualification?
    var acquisition:BootstrapPendingAcquisition?
    do {
        let clock=composition.clock, before=try clock.sample()
        let authority=try RunAuthority(run:run,sample:before)
        _=try authority.check(before); try composition.recheck(run); try run.appliance.plan.validateResources()
        // The shared end is not started here: admission is routine (E7, R9).
        let budget=BootstrapCleanupBudget(clock:clock)
        let pending=BootstrapPendingAcquisition(budget:budget)
        composition.admissionOwners.forEach(pending.register); acquisition=pending
        // C2: the one initial challenge, issued at the host's `before` sample.
        let challenge=try composition.challenges.issue(kind:.initial,at:before)
        let handoff=try composition.capture(ids:BootstrapProbeID.allCases,challenge:challenge)
        let after=try clock.sample(); _=try authority.check(after); try composition.recheck(run)
        guard after.wall >= before.wall, after.monotonic >= before.monotonic else { throw VMFailure.clock }
        let expectation=try composition.initialExpectation(handoff:handoff)
        let proof=try BootstrapHandoff.verify(data:handoff,expectedRunID:run.binding.runID,
            manifestIdentity:run.appliance.manifest.digest,configIdentity:run.binding.configIdentity,
            expiresAt:run.binding.expiresAt,capability:run.capability,
            executables:composition.executables,composition:expectation,challenge:challenge)
        // Arrival is the host's own `after` sample; guest times stay guest-local (E2).
        try composition.challenges.consume(challenge,handoffChallenge:proof.hostChallenge ?? "",at:after)
        try composition.acceptEvent(proof)
        guard proof.sequence == 1, proof.eventCheckpointSequence > 0 else { throw VMFailure.admissionUnavailable }
        let owner=BootstrapQualification(run:run,authority:authority,clock:clock,
            probe:composition,executables:composition.executables,proof:proof,
            lastClock:after,composition:composition,cleanupBudget:budget)
        qualification=owner
        try pending.transfer(to:owner)
        try owner.beginLifecycleAcquisition(composition.lifecycle)
        let lifecycleHandle:any BootstrapOwnedLifecycle
        do {
            // Stage 2 Task 14b fix round 2 (S2-R57): the qualification holds the lifecycle (the serial port) and the port
            // keeps this drift callback, so the callback holds the qualification weakly; the run holds it while it lasts.
            lifecycleHandle=try composition.lifecycle.begin(handoff:handoff,onDrift:{ [weak owner] in owner?.topologyDrifted() })
        } catch {
            owner.lifecycleAcquisitionFailed(composition.lifecycle)
            throw error
        }
        try owner.lifecycleAcquired(composition.lifecycle,returned:lifecycleHandle)
        let final=try clock.sample(); _=try authority.check(final); try composition.recheck(run)
        let postRecheck=try clock.sample(); _=try authority.check(postRecheck)
        guard final.wall >= after.wall, final.monotonic >= after.monotonic,
              postRecheck.wall >= final.wall, postRecheck.monotonic >= final.monotonic else { throw VMFailure.clock }
        _=try owner.currentProofWithoutActivation()
        try composition.admissionCompleted()   // S2-R53 M1: the last step; nothing is committed before it
        return owner
    } catch let error as VMFailure {
        if let qualification { qualification.latch() } else { acquisition?.latch() }
        if let qualification, qualification.cleanupUncertain { throw BootstrapCleanupFailure(cleanup:qualification) }
        if let acquisition, qualification == nil, acquisition.cleanupUncertain { throw BootstrapCleanupFailure(cleanup:acquisition) }
        if error == .terminal { throw error }
        throw VMFailure.admissionUnavailable
    } catch {
        if let qualification { qualification.rememberCleanupFailure(error); qualification.latch() }
        else { acquisition?.remember(error); acquisition?.latch() }
        if let qualification, qualification.cleanupUncertain { throw BootstrapCleanupFailure(cleanup:qualification) }
        if let acquisition, qualification == nil, acquisition.cleanupUncertain { throw BootstrapCleanupFailure(cleanup:acquisition) }
        if let typed=error as? BootstrapCleanupFailure { throw typed }
        throw VMFailure.admissionUnavailable
    }
}

extension OfflineVMHost {
    static func start(run:RunConfiguration,admission:OfflineAdmission,effects:any OfflineVMEffects,clock:any BrokerClock) async throws -> VMHandle {
        // Duplicate callers acquire no ownership and must not close an active run.
        try run.channels.claim()
        do {
            try admission.check()
            let authority = try RunAuthority(run:run,sample:clock.sample())
            let handle = VMHandle(run:run,authority:authority,clock:clock)
            try await handle.begin(effects:effects)
            return handle
        } catch { run.channels.close(); throw error }
    }
    static func bootstrapCheck(run:RunConfiguration,probe:any BootstrapProbePort,lifecycle:any BootstrapLifecyclePort,executables:BootstrapExecutableAuthority,clock:any BrokerClock) throws -> BootstrapQualification {
        var qualification:BootstrapQualification?
        do {
            // This internal model exercises lifecycle with literal wire vectors.
            // No inspector/native provenance is implied or available.
            guard executables.manifestIdentity == nil else { throw VMFailure.admissionUnavailable }
            // T10-13: one sequence-1 literal-wire handoff per run, claimed before capture.
            guard run.channels.claimLegacyBootstrap() else { throw VMFailure.admissionUnavailable }
            let before = try clock.sample(), authority = try RunAuthority(run:run,sample:before)
            _ = try authority.check(before)
            try run.appliance.recheck(); try run.appliance.plan.validateResources()
            let ids = BootstrapProbeID.allCases
            let handoff = try probe.capture(ids:ids,challenge:nil)
            let after = try clock.sample(); _ = try authority.check(after); try run.appliance.recheck()
            guard after.wall >= before.wall, after.monotonic >= before.monotonic else { throw VMFailure.clock }
            let proof = try BootstrapHandoff.verify(data:handoff,expectedRunID:run.binding.runID,
                manifestIdentity:run.appliance.manifest.digest,configIdentity:run.binding.configIdentity,
                expiresAt:run.binding.expiresAt,capability:run.capability,
                executables:executables,challenge:nil)
            // No host-clock comparison of guest-local observation times (E2).
            guard proof.sequence == 1 else { throw VMFailure.admissionUnavailable }
            let owner = BootstrapQualification(run:run,authority:authority,clock:clock,
                probe:probe,executables:executables,proof:proof,lastClock:after)
            qualification=owner
            let lifecycleHandle = try lifecycle.begin(handoff:handoff,onDrift:{ [weak owner] in owner?.topologyDrifted() })   // S2-R57
            try owner.installLifecycle(lifecycleHandle)
            let final = try clock.sample(); _ = try authority.check(final); try run.appliance.recheck()
            let postRecheck = try clock.sample(); _ = try authority.check(postRecheck)
            guard final.wall >= after.wall, final.monotonic >= after.monotonic,
                  postRecheck.wall >= final.wall, postRecheck.monotonic >= final.monotonic else { throw VMFailure.clock }
            _ = try owner.currentProofWithoutActivation()
            return owner
        } catch let error as VMFailure {
            qualification?.latch()
            if let qualification, qualification.cleanupUncertain { throw BootstrapCleanupFailure(cleanup:qualification) }
            if error == .terminal { throw error }
            throw VMFailure.admissionUnavailable
        } catch {
            if let error=error as? BootstrapCleanupFailure {
                guard let qualification else { throw error }
                qualification.rememberCleanupFailure(error)
            }
            qualification?.latch()
            if let qualification, qualification.cleanupUncertain { throw BootstrapCleanupFailure(cleanup:qualification) }
            throw VMFailure.admissionUnavailable
        }
    }
}
private final class OwnedVMInstance: @unchecked Sendable {
    let instance:any OfflineVMInstance
    private let lock = NSLock(); private var disposed = false
    init(_ instance:any OfflineVMInstance) { self.instance = instance }
    func dispose() { let first = lock.withLock { if disposed { return false }; disposed = true; return true }; if first { instance.dispose() } }
}

// Lock-serialized ownership; no task-group join can hold a cancelled waiter hostage
// to an adapter that ignores cancellation. Late results remain owned and retired.
public final class VMHandle: @unchecked Sendable {
    private let run:RunConfiguration, authority:RunAuthority, clock:any BrokerClock, lock = NSLock()
    private var failure:VMFailure?, started = false, instance:OwnedVMInstance?
    private var startWaiter:CheckedContinuation<Void,any Error>?
    private var startTask:Task<Void,Never>?, watchTask:Task<Void,Never>?, stopTimer:Task<Void,Never>?
    private var stopping = false, stopResult:StopOutcome?, stopWaiters:[CheckedContinuation<StopOutcome,Never>] = []
    private var lastStopSample:ClockSample?
    fileprivate init(run:RunConfiguration,authority:RunAuthority,clock:any BrokerClock) { self.run = run; self.authority = authority; self.clock = clock }
    fileprivate func begin(effects:any OfflineVMEffects) async throws {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c:CheckedContinuation<Void,any Error>) in
                lock.withLock {
                    if Task.isCancelled || failure != nil { c.resume(throwing:failure ?? .cancelled); return }
                    startWaiter = c
                    startTask = Task { [self] in
                        do {
                            guard lock.withLock({ failure == nil }) else { return }
                            _ = try authority.check(clock.sample()); try run.appliance.recheck()
                            guard lock.withLock({ failure == nil }) else { return }
                            let result = try await effects.start(plan:run.appliance.plan)
                            receive(result)
                        } catch { abort(error as? VMFailure ?? .start) }
                    }
                    watchTask = Task { [self] in
                        do {
                            while !Task.isCancelled {
                                let delay = try authority.check(clock.sample())
                                try await clock.wait(milliseconds:delay)
                            }
                        } catch { if !Task.isCancelled { abort(error as? VMFailure ?? .clock) } }
                    }
                }
            }
            if Task.isCancelled { abort(.cancelled); throw VMFailure.cancelled }
        } onCancel: { self.abort(.cancelled) }
    }
    private func receive(_ result:any OfflineVMInstance) {
        let owned = OwnedVMInstance(result)
        let publish:Bool = lock.withLock {
            do { _ = try authority.check(clock.sample()); try run.appliance.recheck() }
            catch { if failure == nil { failure = error as? VMFailure ?? .binding } }
            guard failure == nil else { return false }
            instance = owned; started = true
            let waiter = startWaiter; startWaiter = nil; waiter?.resume(); return true
        }
        if !publish {
            abort(lock.withLock { failure ?? .terminal })
            // A retired result cannot publish a handle. Disposal is not stopped proof.
            owned.dispose()
            Task { try? await owned.instance.stop() }
        }
    }
    private func abort(_ reason:VMFailure) {
        let hasInstance = lock.withLock {
            if failure == nil { failure = reason }
            let waiter = startWaiter; startWaiter = nil; waiter?.resume(throwing:failure!)
            startTask?.cancel(); watchTask?.cancel()
            return instance != nil
        }
        run.channels.close()
        if hasInstance { Task { _ = await stop(deadline:cleanupDeadline()) } }
    }
    private func cleanupDeadline() -> Int {
        guard let sample = try? clock.sample(), sample.monotonic >= 0, sample.monotonic <= 9007199254739991 else { return 0 }
        return sample.monotonic + 1000
    }
    private func prepareStop(deadline:Int) {
        lock.withLock {
            guard !stopping else { return }
            stopping = true; if failure == nil { failure = .terminal }
            let waiter = startWaiter; startWaiter = nil; waiter?.resume(throwing:failure!)
            startTask?.cancel(); watchTask?.cancel(); run.channels.close()
            guard let owned = instance, started else { finishStopLocked(.failed); return }
            if Task.isCancelled { finishStopLocked(.failed) }
            let sample = try? clock.sample()
            let valid = deadline >= 0 && deadline <= 9007199254740991 && sample != nil && sample!.monotonic >= 0 && sample!.monotonic <= 9007199254740991 && sample!.wall >= 0 && sample!.wall <= 9007199254740991
            if valid { lastStopSample = sample }
            let remaining = valid && deadline > sample!.monotonic ? deadline - sample!.monotonic : 0
            if !valid || remaining > 120000 { finishStopLocked(.failed) }
            else if remaining == 0 { finishStopLocked(.deadlineExceeded) }
            Task {
                do { try await owned.instance.stop(); finishSuccessfulStop(deadline:deadline) }
                catch { finishStop(.failed) }
                owned.dispose()
            }
            if stopResult == nil {
                stopTimer = Task {
                    do {
                        var sample = try lock.withLock { try observeStopClockLocked(deadline:deadline) }
                        while sample.monotonic < deadline {
                            try await clock.wait(milliseconds:deadline-sample.monotonic)
                            sample = try lock.withLock { try observeStopClockLocked(deadline:deadline) }
                        }
                        finishStop(.deadlineExceeded)
                    } catch { if !Task.isCancelled { finishStop(.failed) } }
                }
            }
        }
    }
    public func stop(deadline:Int) async -> StopOutcome {
        // Claim teardown before installing the cancellation handler: a caller already
        // cancelled must still close channels and dispatch the one owned stop request.
        prepareStop(deadline:deadline)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { c in
                lock.withLock {
                    if let result = stopResult { c.resume(returning:result) }
                    else { stopWaiters.append(c) }
                }
            }
        } onCancel: { self.finishStop(.failed) }
    }
    private func finishStopLocked(_ outcome:StopOutcome) {
        guard stopResult == nil else { return }; stopResult = outcome; stopTimer?.cancel(); instance?.dispose()
        let waiters = stopWaiters; stopWaiters = []; waiters.forEach { $0.resume(returning:outcome) }
    }
    // Both timer and completion share the latest observation. Check and publication
    // are serialized so a late success cannot beat a timer through scheduling order.
    private func observeStopClockLocked(deadline:Int) throws -> ClockSample {
        do {
            let sample = try clock.sample()
            guard let previous = lastStopSample, sample.monotonic >= previous.monotonic, sample.wall >= previous.wall,
                  sample.monotonic <= 9007199254740991, sample.wall <= 9007199254740991 else { throw VMFailure.clock }
            lastStopSample = sample
            if sample.monotonic >= deadline { finishStopLocked(.deadlineExceeded) }
            return sample
        } catch {
            // Latch before releasing the observer's lock: a recovered clock in a
            // concurrent completion must not turn an observed failure into success.
            finishStopLocked(.failed)
            throw error
        }
    }
    private func finishSuccessfulStop(deadline:Int) {
        lock.withLock {
            guard stopResult == nil else { return }
            do { _ = try observeStopClockLocked(deadline:deadline); finishStopLocked(.stopped) }
            catch { finishStopLocked(.failed) }
        }
    }
    private func finishStop(_ outcome:StopOutcome) { lock.withLock { finishStopLocked(outcome) } }
    public func terminalLost() async { abort(.terminal); _ = await stop(deadline:cleanupDeadline()) }
    public func channelLost() async { abort(.terminal); _ = await stop(deadline:cleanupDeadline()) }
}

// Stage 2 Task 14b (contract S12; scan X32): the three absolute input locations of bootstrap-check and measure-boot.
public struct BootstrapInvocation: Equatable, Sendable { public let manifest:String, release:String, readback:String }
public enum HostCommand: Equatable, Sendable { case validateAppliance(manifest:String, expected:String, base:String, kernel:String, initramfs:String), bootstrapCheck, measureBoot, syntheticRelease, qualify, runSynthetic }
public enum HostDispatch {
    // Stage 2 Task 14b (scan X32): `bootstrap-check --manifest <abs> --release <abs> --readback <abs>` exactly. The bare
    // `bootstrap-check` stays the closed HostCommand.bootstrapCheck; any other bootstrap-check shape (the old five-argument
    // one included) is usage.
    public static func bootstrapInvocation(_ args:[String]) throws -> BootstrapInvocation? {
        guard args.first == "bootstrap-check", args != ["bootstrap-check"] else { return nil }
        return try invocation(args)
    }
    // `measure-boot --manifest <abs> --release <abs> --readback <abs>` exactly (contract S11); any other shape is usage.
    public static func measureInvocation(_ args:[String]) throws -> BootstrapInvocation? {
        guard args.first == "measure-boot" else { return nil }
        return try invocation(args)
    }
    // `synthetic-release --out <abs>` exactly; any other shape is usage.
    public static func syntheticReleaseDirectory(_ args:[String]) throws -> String? {
        guard args.first == "synthetic-release" else { return nil }
        guard args.count == 3, args[1] == "--out", absolute(args[2]) else { throw VMFailure.usage }
        return args[2]
    }
    private static func absolute(_ path:String) -> Bool { path.first == "/" && path.utf8.count <= 4096 && !path.utf8.contains(0) }
    private static func invocation(_ args:[String]) throws -> BootstrapInvocation {
        guard args.count == 7, [args[1],args[3],args[5]] == ["--manifest","--release","--readback"],
              absolute(args[2]), absolute(args[4]), absolute(args[6]) else { throw VMFailure.usage }
        return BootstrapInvocation(manifest:args[2],release:args[4],readback:args[6])
    }
    public static func parse(_ args:[String]) throws -> HostCommand {
        if args == ["bootstrap-check"] { return .bootstrapCheck }
        if args.first == "bootstrap-check" { _ = try invocation(args); return .bootstrapCheck }
        if args.first == "measure-boot" { _ = try invocation(args); return .measureBoot }
        if args.first == "synthetic-release" { _ = try syntheticReleaseDirectory(args); return .syntheticRelease }
        if args == ["qualify"] { return .qualify }
        if args == ["run-synthetic"] { return .runSynthetic }
        guard args.count == 11, args[0] == "validate-appliance", [args[1],args[3],args[5],args[7],args[9]] == ["--manifest","--expected-digest","--base","--kernel","--initramfs"], [2,4,6,8,10].allSatisfy({ !args[$0].isEmpty }) else { throw VMFailure.usage }
        return .validateAppliance(manifest:args[2],expected:args[4],base:args[6],kernel:args[8],initramfs:args[10])
    }
    // The native commands run through HostCLI (their invocations above), never through execute.
    public static func execute(_ command:HostCommand,validate:(String,String,String,String,String) throws -> [ApplianceFailure]) throws -> [ApplianceFailure] {
        switch command {
        case let .validateAppliance(manifest,expected,base,kernel,initramfs):
            let result = try validate(manifest,expected,base,kernel,initramfs)
            // Even an incorrectly permissive injected validator cannot qualify runtime.
            return result + [.signingUnavailable,.qualificationUnavailable].filter { !result.contains($0) }
        case .bootstrapCheck,.measureBoot,.syntheticRelease,.qualify,.runSynthetic: throw VMFailure.unavailable
        }
    }
}
