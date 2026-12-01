import Foundation

// Stage 2 Task 16 carry (Task 14a review M7): the bootstrap probe ids, gate profile, challenge issuer, lifecycle and
// activation ports and the executable authority, split from VMHost.swift unchanged.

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
