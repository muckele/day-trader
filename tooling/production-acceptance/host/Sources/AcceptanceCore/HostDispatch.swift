import Foundation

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
