import Foundation

// Stage 2 Task 14b (contract S11, S12; scan X32; Task 15 concern 1): the acceptance-host command line, as one function the
// executable's main calls and the tests call with injected effects.
//
// - bootstrap-check --manifest <abs> --release <abs> --readback <abs>: the native gate run (VMHost.bootstrapCheck). It
//   always writes the receipt once the run's identity is known. Only a QUALIFIED receipt prints, on stdout, exactly
//   `BOOTSTRAP_CONFINEMENT_QUALIFIED <receipt-sha256>` and exits 0; any other outcome prints its code on stderr and exits
//   78. Either way stderr says where the receipt is and that it is the host's verdict only: appliance/verify_gate_receipt.py
//   must accept it before it is gate evidence (contract S12, Task 25).
// - measure-boot (same arguments): the measurement run; it never prints a verdict. It always writes its record; it exits 0
//   with `MEASUREMENT_RECORD <sha256>` when the guest's TERMINAL was read, otherwise 78 with the run's code on stderr.
// - Before a run's identity is known, a failure prints its error's raw value: a VMFailure in camelCase (usage, unavailable,
//   entitlementMissing, invalidSignature, …), an ApplianceFailure or GateReceiptFailure in upper snake case.
// - synthetic-release --out <abs>: a fresh synthetic release.json in that directory.
// - validate-appliance and the closed commands, unchanged.
public struct HostCLIResult: Equatable, Sendable {
    public let stdout:String, stderr:String, status:Int32
}

public enum HostCLI {
    public static let usageStatus:Int32 = 78
    static let verifierNote = "the receipt is the host's verdict only: appliance/verify_gate_receipt.py must accept it before it is gate evidence\n"
    static let measurementNote = "a measurement record is never gate evidence\n"

    public static func main(_ arguments:[String]) -> HostCLIResult { run(arguments,effects:.system) }

    static func run(_ arguments:[String], effects:NativeHostEffects) -> HostCLIResult {
        do {
            if let invocation = try HostDispatch.bootstrapInvocation(arguments) {
                let result = try VMHost.bootstrapCheck(invocation:invocation,effects:effects)
                let note = "receipt " + result.url.path + "\n" + verifierNote
                if result.receipt.verdict == .qualified {
                    return HostCLIResult(stdout:GateVerdict.qualified.rawValue + " " + result.receipt.sha256 + "\n",stderr:note,status:0)
                }
                return HostCLIResult(stdout:"",stderr:(result.receipt.failureCode ?? "RUN_FAILED") + "\n" + note,status:usageStatus)
            }
            if let invocation = try HostDispatch.measureInvocation(arguments) {
                let result = try VMHost.measureBoot(invocation:invocation,effects:effects)
                // S2-R63 m4: what the operator should look at, whatever the exit status.
                let host = "measurement host: rechecks failed \(result.failedRechecks) of \(result.rechecks), stop "
                    + result.stopReason + ", inert unread \(result.inertUnread)\n"
                let note = "measurement record " + result.url.path + "\n" + "measurement host log " + result.hostLog.path + "\n"
                    + host + measurementNote
                // S2-R56 m3: the record is always written; a run that read no TERMINAL exits 78 with its own code.
                if let code = result.runFailure { return HostCLIResult(stdout:"",stderr:code + "\n" + note,status:usageStatus) }
                return HostCLIResult(stdout:"MEASUREMENT_RECORD " + applianceHash(result.record.bytes) + "\n",stderr:note,status:0)
            }
            if let directory = try HostDispatch.syntheticReleaseDirectory(arguments) {
                let url = try SyntheticRelease.generate(directory:URL(fileURLWithPath:directory))
                return HostCLIResult(stdout:"SYNTHETIC_RELEASE " + url.path + "\n",stderr:"",status:0)
            }
            let command = try HostDispatch.parse(arguments)
            let blockers = try HostDispatch.execute(command) { path,expected,base,kernel,initramfs in
                let url = URL(fileURLWithPath:path)
                let handle = try FileHandle(forReadingFrom:url); defer { try? handle.close() }
                let bytes = try handle.read(upToCount:65537) ?? Data()
                let manifest = try ApplianceManifest.decode(bytes)
                _ = try manifest.verifyArtifacts(locations:["base":URL(fileURLWithPath:base),"kernel":URL(fileURLWithPath:kernel),
                                                            "initramfs":URL(fileURLWithPath:initramfs)],expectedManifestDigest:expected)
                return manifest.runtimeBlockers
            }
            return HostCLIResult(stdout:"ARTIFACT_BYTES_VALID; RUNTIME_UNAVAILABLE; " + blockers.map(\.rawValue).joined(separator:",") + "\n",
                                 stderr:"",status:0)
        } catch {
            return HostCLIResult(stdout:"",stderr:code(error) + "\n",status:usageStatus)
        }
    }
    static func code(_ error:any Error) -> String {
        (error as? VMFailure)?.rawValue ?? (error as? ApplianceFailure)?.rawValue ?? (error as? GateReceiptFailure)?.rawValue ?? "INVALID_INPUT"
    }
}
