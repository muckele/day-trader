import Foundation
import CryptoKit

// Stage 2 Task 16 carry (Task 14a review M7): the handoff validation (BootstrapHandoff) and its hex decoder, split from
// VMHost.swift unchanged.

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
    // and NODE_RUNTIME_PROFILES, NODE_PROFILE_INPUT) by v1_node_profile_vectors_match_python and
    // v1_measured_node_profiles_match_python, as `roles` is with the filter digests (scan X35). Task 23 (ruling
    // S2-R107 D1, the owner's "Approve all, D12 B" of 2026-12-05): each Node role's profile is M12's 14 rows,
    // byte-equal on boots 5, 6 and 7 (flags as fdinfo prints them, octal). M12 carries no identity, so pipe
    // pairing is not attested (contract S10 (c), a residual).
    static let nodeRuntimeKinds = ["NODE_EPOLL","NODE_EVENTFD","NODE_PIPE_READ","NODE_PIPE_WRITE","NODE_SIGNALFD","NODE_TIMERFD"]
    private static let measuredNodeProfile:[NodeRuntimeRow] = [
        NodeRuntimeRow(fd:5,kind:"NODE_EPOLL",flags:0o2000002),NodeRuntimeRow(fd:6,kind:"NODE_PIPE_READ",flags:0o2000000),
        NodeRuntimeRow(fd:7,kind:"NODE_PIPE_WRITE",flags:0o2000001),NodeRuntimeRow(fd:8,kind:"NODE_PIPE_READ",flags:0o2004000),
        NodeRuntimeRow(fd:9,kind:"NODE_PIPE_WRITE",flags:0o2004001),NodeRuntimeRow(fd:10,kind:"NODE_EVENTFD",flags:0o2004002),
        NodeRuntimeRow(fd:11,kind:"NODE_EPOLL",flags:0o2000002),NodeRuntimeRow(fd:12,kind:"NODE_PIPE_READ",flags:0o2004000),
        NodeRuntimeRow(fd:13,kind:"NODE_PIPE_WRITE",flags:0o2004001),NodeRuntimeRow(fd:14,kind:"NODE_EVENTFD",flags:0o2004002),
        NodeRuntimeRow(fd:15,kind:"NODE_EPOLL",flags:0o2000002),NodeRuntimeRow(fd:16,kind:"NODE_PIPE_READ",flags:0o2004000),
        NodeRuntimeRow(fd:17,kind:"NODE_PIPE_WRITE",flags:0o2004001),NodeRuntimeRow(fd:18,kind:"NODE_EVENTFD",flags:0o2004002)]
    static let nodeRuntimeProfiles:[(role:String,rows:[NodeRuntimeRow])] = [
        (role:"CONTROLLER",rows:measuredNodeProfile),(role:"BROWSER",rows:measuredNodeProfile),
        (role:"VERIFIER",rows:measuredNodeProfile)]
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
