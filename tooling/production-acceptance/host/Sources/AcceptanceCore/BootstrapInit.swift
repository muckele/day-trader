import Foundation
import Virtualization

// Stage 2 Task 13 (contract S7, S1): INIT, its receiver inventory and the device attestation, split from
// BootstrapSerial.swift unchanged (S2-R41 M5).

// MARK: - INIT's receiver inventory (contract S7; Task 9 carry)

// One catalogue row as the host receives it: the probe and operation ids in catalogue order and the operation's helper
// sample id, if it has one. The guest's ReceiverInventoryPolicy is the catalogue's authority; the host carries it.
struct ReceiverCatalogueEntry: Equatable, Sendable {
    let probeId:String, operationId:String, helperSample:String?
}

struct ReceiverInventoryRow: Equatable, Sendable {
    let probeId:String, operationId:String, family:String, transport:String, port:Int, numericEndpoint:String, sampleDigest:String
    var inventoryRecord:SerialJSON {
        .record(["probeId":.string(probeId),"operationId":.string(operationId),"family":.string(family),
                 "transport":.string(transport),"port":.integer(port),"numericEndpoint":.string(numericEndpoint),
                 "sampleDigest":.string(sampleDigest)])
    }
    // The ReceiverBinding record a RECEIVER_REQUEST names (confinement_probe ReceiverBinding.to_record): the row plus
    // INIT's binding.
    func receiverRecord(binding:SerialJSON) -> SerialJSON {
        guard case .object(var members) = inventoryRecord else { return .null }
        members[SerialText("binding")] = binding
        return .object(members)
    }
}

struct ReceiverInventory: Equatable, Sendable {
    static let profile = "NETWORKLESS_V1"
    static let rowCount = 94
    static let noSampleDigest = String(repeating:"0",count:64)
    // The positive control's operation: its window is the one positive window (S8).
    static let positiveOperation = "PROXY.fixed-vsock-CID2-port4050"
    // NETWORKLESS_V1's pinned endpoints (S1) and the VSOCK host CID.
    static let endpoints = ["IPV4":"198.18.0.1","IPV6":"2001:2::1","VSOCK":"2"]
    let rows:[ReceiverInventoryRow]

    // The receiver shape of an operation (confinement_probe receiver_shape).
    static func shape(of operation:String) -> (family:String,transport:String,port:Int) {
        if operation.contains("IPV6") { return ("IPV6","TCP",443) }
        if operation.contains("DNS-"), let dash = operation.lastIndex(of:"-") {
            return ("IPV4",String(operation[operation.index(after:dash)...]),53)
        }
        if operation.contains("IPV4") { return ("IPV4",operation.hasSuffix("-UDP") ? "UDP":"TCP",443) }
        return ("VSOCK","VSOCK",4050)
    }
    // The 94 rows in catalogue order: each operation's shape and pinned endpoint; a helper operation carries its
    // sample's SHA-256 (the same for every operation of one sample, every sample used), every other row
    // NO_SAMPLE_DIGEST.
    static func build(catalogue:[ReceiverCatalogueEntry], sampleDigests:[String:String]) throws -> ReceiverInventory {
        func hex64(_ value:String) -> Bool { value.utf8.count == 64 && value.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) } }
        func name(_ value:String) -> Bool { !value.isEmpty && value.utf8.count <= 128 && value.utf8.allSatisfy { (0x21...0x7E).contains($0) } }
        guard catalogue.count == rowCount, Set(catalogue.map(\.operationId)).count == rowCount,
              catalogue.filter({ $0.operationId == positiveOperation }).count == 1,
              sampleDigests.values.allSatisfy({ hex64($0) && $0 != noSampleDigest }),
              Set(catalogue.compactMap(\.helperSample)) == Set(sampleDigests.keys) else { throw VMFailure.admissionUnavailable }
        let rows = try catalogue.map { entry -> ReceiverInventoryRow in
            guard name(entry.probeId), name(entry.operationId) else { throw VMFailure.admissionUnavailable }
            let shape = Self.shape(of:entry.operationId)
            var digest = noSampleDigest
            if let sample = entry.helperSample {
                guard let value = sampleDigests[sample] else { throw VMFailure.admissionUnavailable }
                digest = value
            }
            return ReceiverInventoryRow(probeId:entry.probeId,operationId:entry.operationId,family:shape.family,
                                        transport:shape.transport,port:shape.port,numericEndpoint:endpoints[shape.family]!,
                                        sampleDigest:digest)
        }
        guard rows.first(where:{ $0.operationId == positiveOperation })?.family == "VSOCK" else { throw VMFailure.admissionUnavailable }
        return ReceiverInventory(rows:rows)
    }
    var record:SerialJSON {
        .record(["version":.integer(1),"profile":.string(Self.profile),"rows":.array(rows.map(\.inventoryRecord))])
    }
}

// MARK: - INIT (contract S7; Task 9, 12 and 12b carries)

// The INIT record the host sends once, right after READY. Built here; Task 14's bootstrap-check builds it from the
// verified run (build(run:...)) and hands it to SerialBootstrapPort.open(initial:) before the initial challenge. A GATE
// body holds the run capability: it is written to the serial pipe and nowhere else, and this value never prints it. A
// MEASURE body holds none: no capabilityHex key, and the host refuses to build one from a capability (S2-R60 Q2; Task 17
// checkpoint review m5, ruling S2-R74).
struct BootstrapInit: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    enum Mode: String, Sendable { case gate = "GATE", measure = "MEASURE" }
    // The CompositionBinding record {version:1, runId, manifestDigest, configIdentity, rolePolicyDigest, epoch,
    // expiresAtMs} (scan X6); the host chooses the epoch.
    struct Binding: Equatable, Sendable {
        let runID:String, manifestDigest:String, configIdentity:String, rolePolicyDigest:String, epoch:Int, expiresAtMs:Int
        var record:SerialJSON {
            .record(["version":.integer(1),"runId":.string(runID),"manifestDigest":.string(manifestDigest),
                     "configIdentity":.string(configIdentity),"rolePolicyDigest":.string(rolePolicyDigest),
                     "epoch":.integer(epoch),"expiresAtMs":.integer(expiresAtMs)])
        }
    }
    // {libcPath, libcSHA256, imageSHA256}, from finalize's build record and the verified base output (scan X6).
    struct RuntimeIdentity: Equatable, Sendable { let libcPath:String, libcSHA256:String, imageSHA256:String }
    // The five proxyPolicy keys (ruling S2-R39): origins, firstSequence, aggregateBytes, idleTimeoutMs, runTimeoutMs.
    struct ProxyPolicy: Equatable, Sendable {
        let frontend:String, backend:String, firstSequence:Int, aggregateBytes:Int, idleTimeoutMs:Int, runTimeoutMs:Int
    }
    static let programPaths = BootstrapExecutableAuthority.requiredPaths

    let mode:Mode, binding:Binding, inventory:ReceiverInventory
    // The canonical INIT body. A GATE body holds the capability: only the serial port writes it.
    let serialBody:Data
    var description:String { "BootstrapInit(mode: \(mode.rawValue), body redacted)" }
    var debugDescription:String { description }

    // CAPABILITY is the run's 32 bytes in GATE mode and empty in MEASURE mode (measure-boot mints none); anything else is
    // refused before anything is sent.
    static func build(mode:Mode, capability:Data, binding:Binding, bootstrapComposition:SerialJSON,
                      runtimeIdentity:RuntimeIdentity, proxyPolicy:ProxyPolicy, inventory:ReceiverInventory,
                      programPins:[String:String], hostWallMs:Int, buildEpochMs:Int) throws -> BootstrapInit {
        func hex(_ value:String,_ count:Int) -> Bool { value.utf8.count == count && value.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) } }
        func within(_ value:Int,_ lower:Int,_ upper:Int) -> Bool { value >= lower && value <= upper }
        func origin(_ value:String) -> String? {
            // The proxy's grammar is the guest's (INIT_DENIED); here the https scheme and one non-empty host part.
            guard value.hasPrefix("https://"), value.utf8.count <= 253 else { return nil }
            let host = String(value.dropFirst(8))
            guard !host.isEmpty, host.utf8.allSatisfy({ (0x21...0x7E).contains($0) }),
                  !host.contains("/"), !host.contains(":"), !host.contains("@") else { return nil }
            return host
        }
        let safe = SerialJSON.safeInteger
        guard mode == .gate ? capability.count == 32 : capability.isEmpty,
              hex(binding.runID,32), hex(binding.manifestDigest,64), hex(binding.configIdentity,64),
              hex(binding.rolePolicyDigest,64), within(binding.epoch,1,safe), within(binding.expiresAtMs,1,safe),
              case .object = bootstrapComposition,
              runtimeIdentity.libcPath.hasPrefix("/"), runtimeIdentity.libcPath.utf8.count <= 4096,
              runtimeIdentity.libcPath.utf8.allSatisfy({ (0x21...0x7E).contains($0) }),
              hex(runtimeIdentity.libcSHA256,64), hex(runtimeIdentity.imageSHA256,64),
              let front = origin(proxyPolicy.frontend), let back = origin(proxyPolicy.backend), front != back,
              within(proxyPolicy.firstSequence,1,safe - 1023), within(proxyPolicy.aggregateBytes,1,1073741824),
              within(proxyPolicy.idleTimeoutMs,1,120000), within(proxyPolicy.runTimeoutMs,1,1200000),
              Set(programPins.keys) == Set(programPaths), programPins.values.allSatisfy({ hex($0,64) }),
              within(buildEpochMs,1,safe), within(hostWallMs,buildEpochMs,safe) else { throw VMFailure.admissionUnavailable }
        var members:[String:SerialJSON] = [
            "version":.integer(1),"mode":.string(mode.rawValue),"profile":.string(ReceiverInventory.profile),
            "binding":binding.record,"bootstrapComposition":bootstrapComposition,
            "runtimeIdentity":.record(["libcPath":.string(runtimeIdentity.libcPath),"libcSHA256":.string(runtimeIdentity.libcSHA256),
                                       "imageSHA256":.string(runtimeIdentity.imageSHA256)]),
            "proxyPolicy":.record(["origins":.record(["FRONTEND":.string(proxyPolicy.frontend),"BACKEND":.string(proxyPolicy.backend)]),
                                   "firstSequence":.integer(proxyPolicy.firstSequence),"aggregateBytes":.integer(proxyPolicy.aggregateBytes),
                                   "idleTimeoutMs":.integer(proxyPolicy.idleTimeoutMs),"runTimeoutMs":.integer(proxyPolicy.runTimeoutMs)]),
            "receiverInventory":inventory.record,
            "programPins":.record(programPins.mapValues { .string($0) }),
            "hostWallMs":.integer(hostWallMs)]
        // Only a GATE INIT carries the capability; the canonical encoding sorts the keys, so its bytes are as before.
        if mode == .gate { members["capabilityHex"] = .string(capability.map { String(format:"%02x",$0) }.joined()) }
        let body = SerialJSON.record(members)
        let bytes:Data
        do { bytes = try body.canonical() } catch { throw VMFailure.admissionUnavailable }
        guard bytes.count <= SerialRecordCodec.recordLimit else { throw VMFailure.admissionUnavailable }
        return BootstrapInit(mode:mode,binding:binding,inventory:inventory,serialBody:bytes)
    }

    // INIT from the verified run (contract S7): the binding from RunBinding and the manifest digest, the host-fixed
    // rolePolicyDigest and epoch (S2-R2), the manifest's own policy.bootstrapComposition record exactly (scan X38; a v1
    // composition never builds a native INIT), and the five proxyPolicy keys: origins and firstSequence from
    // RunBinding, aggregateBytes and idleTimeoutMs from the manifest limits, runTimeoutMs from the run duration.
    static func build(run:RunConfiguration, mode:Mode, rolePolicyDigest:String, epoch:Int, runtimeIdentity:RuntimeIdentity,
                      inventory:ReceiverInventory, programPins:[String:String], hostWallMs:Int,
                      buildEpochMs:Int) throws -> BootstrapInit {
        let manifest = run.appliance.manifest, b = run.binding
        let record:SerialJSON
        do {
            try manifest.requireNativeComposition()
            guard b.manifest.identity == manifest.digest,
                  let document = try JSONSerialization.jsonObject(with:try manifest.canonicalBytes()) as? [String:Any],
                  let composition = (document["policy"] as? [String:Any])?["bootstrapComposition"] else { throw VMFailure.admissionUnavailable }
            record = try SerialJSON.from(foundation:composition)
        } catch { throw VMFailure.admissionUnavailable }
        guard let frontend = b.origins[.frontend], let backend = b.origins[.backend] else { throw VMFailure.admissionUnavailable }
        return try build(mode:mode,capability:run.capability,
            binding:Binding(runID:b.runID,manifestDigest:manifest.digest,configIdentity:b.configIdentity,
                            rolePolicyDigest:rolePolicyDigest,epoch:epoch,expiresAtMs:b.expiresAt),
            bootstrapComposition:record,runtimeIdentity:runtimeIdentity,
            proxyPolicy:ProxyPolicy(frontend:frontend,backend:backend,firstSequence:b.firstSequence,
                                    aggregateBytes:b.manifest.limits.bytes,idleTimeoutMs:b.manifest.limits.idleMs,
                                    runTimeoutMs:b.manifest.durationMs),
            inventory:inventory,programPins:programPins,hostWallMs:hostWallMs,buildEpochMs:buildEpochMs)
    }
}

// The host's device attestation for the IP receiver rows (S1): the attested VZ configuration's network devices. The
// only initializer reads the configuration the run is built from (Task 14 passes the run configuration).
struct BootstrapDeviceAttestation: Equatable, Sendable {
    let networkDevices:Int
    init(configuration:VZVirtualMachineConfiguration) { networkDevices = configuration.networkDevices.count }
}
