import AcceptanceCore
import Foundation
import Darwin

// Stage 2 Task 14b: the command line is HostCLI (AcceptanceCore/HostCLI.swift); this only writes its output and exits with
// its status. bootstrap-check and measure-boot start a VM: run them only as an approved STOP task (contract S9, S12).
let result = HostCLI.main(Array(CommandLine.arguments.dropFirst()))
FileHandle.standardOutput.write(Data(result.stdout.utf8))
FileHandle.standardError.write(Data(result.stderr.utf8))
exit(result.status)
