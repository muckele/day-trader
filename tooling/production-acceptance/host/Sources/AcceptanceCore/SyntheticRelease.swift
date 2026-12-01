import Foundation
import CryptoKit

// Stage 2 Task 14b (contract S12; ruling S2-R51 Q4): release.json, the run's signed release input, and the synthetic
// release the gate and measurement boots use (plan Tasks 21 and 25: `acceptance-host synthetic-release --out <abs>`).
//
// release.json is exactly the canonical {version:1, expectedRelease, candidateRelease, publicKey, maxAgeMs, notBefore,
// releaseDeadline}: the two RELEASE_RECEIPT frames as JSON objects, the Ed25519 public key as 64 lowercase hex, and the
// release authority's three times. The run's capability is never in it: the CLI mints it in memory for each run. The run's
// runId, configIdentity and origins are the verified candidate release's; its expiry, duration and limits come from the
// manifest's resources at start (NativeRun.swift).

struct NativeRelease: Sendable {
    static let fileName = "release.json"
    let expectedRelease:Data, candidateRelease:Data, publicKey:Data, maxAgeMs:Int, notBefore:Int, releaseDeadline:Int
    // The candidate's two origins, FRONTEND then BACKEND.
    let origins:[String]

    // A canonical release.json; anything else, or a frame that is not a RELEASE_RECEIPT, is .invalidSignature (the
    // release's failure, as RunAuthority reports it).
    static func decode(_ data:Data) throws -> NativeRelease {
        do {
            let value = try SerialJSON.parseCanonical(data)
            guard value.keys == ["version","expectedRelease","candidateRelease","publicKey","maxAgeMs","notBefore","releaseDeadline"],
                  value["version"] == .integer(1), let expected = value["expectedRelease"], expected.keys != nil,
                  let candidate = value["candidateRelease"], candidate.keys != nil,
                  let key = value["publicKey"]?.stringValue, NativeSidecar.hex64(key),
                  let maxAge = value["maxAgeMs"]?.integerValue, let notBefore = value["notBefore"]?.integerValue,
                  let deadline = value["releaseDeadline"]?.integerValue, maxAge > 0, notBefore >= 0, deadline > notBefore
                  else { throw VMFailure.invalidSignature }
            let expectedBytes = try expected.canonical(), candidateBytes = try candidate.canonical()
            _ = try Contracts.decode(expectedBytes,kind:.releaseReceipt)
            let frame = try Contracts.decode(candidateBytes,kind:.releaseReceipt)
            guard let origins = (frame.value["payload"] as? [String:Any])?["origins"] as? [String:String],
                  let frontend = origins["FRONTEND"], let backend = origins["BACKEND"] else { throw VMFailure.invalidSignature }
            return NativeRelease(expectedRelease:expectedBytes,candidateRelease:candidateBytes,publicKey:try hexBytes(key),
                                 maxAgeMs:maxAge,notBefore:notBefore,releaseDeadline:deadline,origins:[frontend,backend])
        } catch { throw VMFailure.invalidSignature }
    }
    // DIRECTORY/release.json under the sidecar file rule (a regular file, never a link, at most 65536 bytes).
    static func read(_ url:URL) throws -> NativeRelease {
        let data:Data
        do { data = try NativeSidecar.read(url.lastPathComponent,in:url.deletingLastPathComponent()) } catch { throw VMFailure.invalidSignature }
        return try decode(data)
    }
    private static func hexBytes(_ text:String) throws -> Data {
        var bytes = [UInt8](), index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index,offsetBy:2)
            guard let byte = UInt8(text[index..<next],radix:16) else { throw VMFailure.invalidSignature }
            bytes.append(byte); index = next
        }
        return Data(bytes)
    }
}

enum SyntheticRelease {
    // Synthetic origins only: the reserved .invalid top-level domain (RFC 2606) never resolves.
    static let origins = ["https://frontend.acceptance.invalid","https://backend.acceptance.invalid"]
    // How long the release may be used after it is made: one hour, so a run follows its release at once.
    static let validityMs = 3600000

    // A fresh release in DIRECTORY (created if absent, under an existing durable parent, as a receipt's): release.json, signed
    // with an Ed25519 key that exists only in memory and is dropped when this returns. Returns release.json's URL.
    static func generate(directory:URL) throws -> URL {
        try generate(directory:directory,key:Curve25519.Signing.PrivateKey(),wallMs:try SystemBrokerClock().sample().wall)
    }
    // The same with KEY and the issue time WALLMS given (tests); the key is never written.
    static func generate(directory:URL, key:Curve25519.Signing.PrivateKey, wallMs:Int) throws -> URL {
        guard directory.isFileURL, directory.path.hasPrefix("/"), wallMs >= 0, wallMs <= SerialJSON.safeInteger - validityMs
              else { throw VMFailure.usage }
        // S2-R56 m10: DIRECTORY is made only once its existing parent passes the durable rule; a transient one is left as it was.
        _ = try GateReceipt.durableDirectory(of:directory)
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:true)
        let publicKey = key.publicKey.rawRepresentation
        let keyHex = NativeSidecar.lowercaseHex(publicKey), keyID = applianceHash(publicKey)
        func random(_ count:Int) -> String {
            var bytes = [UInt8](repeating:0,count:count); arc4random_buf(&bytes,count)
            return NativeSidecar.lowercaseHex(bytes)
        }
        let runID = random(16), configIdentity = random(32), zero40 = String(repeating:"0",count:40), zero64 = String(repeating:"0",count:64)
        func frame(issuedAt:Int, expiresAt:Int, keyId:String, signature:String) -> SerialJSON {
            .record(["version":.integer(1),"kind":.string("RELEASE_RECEIPT"),"runId":.string(runID),"sequence":.integer(1),
                     "payload":.record([
                        "issuedAt":.integer(issuedAt),"expiresAt":.integer(expiresAt),"keyId":.string(keyId),"signature":.string(signature),
                        "intendedApp":.string("acceptance-synthetic"),
                        // The release schema admits only this environment; the origins mark the release synthetic.
                        "environment":.string("production"),"appSHA":.string(zero40),
                        "frontendRegistryDigest":.string(zero64),"frontendPlatformDigest":.string(zero64),
                        "backendRegistryDigest":.string(zero64),"backendPlatformDigest":.string(zero64),
                        "origins":.record(["FRONTEND":.string(origins[0]),"BACKEND":.string(origins[1])]),
                        "assetManifestDigest":.string(zero64),"configIdentity":.string(configIdentity),
                        "operationId":.string("synthetic-bootstrap-gate"),"expectedInstances":.array([.string("synthetic")])])])
        }
        let expires = wallMs + validityMs
        let unsigned = try frame(issuedAt:wallMs,expiresAt:expires,keyId:keyID,signature:String(repeating:"0",count:128)).canonical()
        let signing = try Contracts.receiptSigningBytes(try Contracts.decode(unsigned,kind:.releaseReceipt))
        let signature = NativeSidecar.lowercaseHex(try key.signature(for:signing))
        let candidate = frame(issuedAt:wallMs,expiresAt:expires,keyId:keyID,signature:signature)
        let expected = frame(issuedAt:0,expiresAt:1,keyId:zero64,signature:String(repeating:"0",count:128))
        let body = try SerialJSON.record(["version":.integer(1),"expectedRelease":expected,"candidateRelease":candidate,
            "publicKey":.string(keyHex),"maxAgeMs":.integer(validityMs),"notBefore":.integer(wallMs),
            "releaseDeadline":.integer(expires)]).canonical()
        let url = directory.appendingPathComponent(NativeRelease.fileName)
        try GateReceipt.writeDurable(body,to:url)
        return url
    }
}
