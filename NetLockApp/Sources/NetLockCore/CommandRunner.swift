// [Decision: D-NET-01 | Pitfall: P-MAC-02]

import Foundation

public struct CommandResult: Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(exitCode: Int32, stdout: String, stderr: String) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

public enum CommandRunner {
    @discardableResult
    public static func run(
        _ executable: String,
        arguments: [String] = [],
        stdinText: String? = nil,
        timeout: TimeInterval = 5.0
    ) -> CommandResult {
        autoreleasepool {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: executable)
            proc.arguments = arguments

            let outPipe = Pipe()
            let errPipe = Pipe()
            var inPipe: Pipe?
            proc.standardOutput = outPipe
            proc.standardError = errPipe

            defer {
                try? outPipe.fileHandleForReading.close()
                try? outPipe.fileHandleForWriting.close()
                try? errPipe.fileHandleForReading.close()
                try? errPipe.fileHandleForWriting.close()
                if let inPipe {
                    try? inPipe.fileHandleForReading.close()
                    try? inPipe.fileHandleForWriting.close()
                }
            }

            if stdinText != nil {
                let pipe = Pipe()
                proc.standardInput = pipe
                inPipe = pipe
            }

            let sem = DispatchSemaphore(value: 0)
            proc.terminationHandler = { _ in sem.signal() }

            do {
                try proc.run()
            } catch {
                return CommandResult(exitCode: 127, stdout: "", stderr: error.localizedDescription)
            }

            if let stdinText, let pipe = inPipe {
                if let data = stdinText.data(using: .utf8) {
                    try? pipe.fileHandleForWriting.write(contentsOf: data)
                }
                try? pipe.fileHandleForWriting.close()
            }

            if sem.wait(timeout: .now() + timeout) == .timedOut {
                proc.terminate()
                _ = sem.wait(timeout: .now() + 0.5)
                return CommandResult(exitCode: 124, stdout: "", stderr: "Command timed out")
            }

            let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            let stdout = String(data: outData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let stderr = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return CommandResult(exitCode: proc.terminationStatus, stdout: stdout, stderr: stderr)
        }
    }
}
