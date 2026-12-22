// [Decision: D-NET-01 | Pitfall: P-NET-02]

import Foundation

public final class ConfigStore: @unchecked Sendable {
    public static let systemSupportDir = URL(fileURLWithPath: "/Library/Application Support/NetLock", isDirectory: true)
    public static let daemonBinaryPath = "/Library/PrivilegedHelperTools/com.netlock.daemon"

    public let rootDir: URL
    public let configURL: URL
    public let stateDir: URL
    public let statusURL: URL
    public let snapshotURL: URL
    public let proxyBaselineURL: URL
    public let sessionURL: URL
    public let pidURL: URL
    public let logURL: URL
    public let jsonlLogURL: URL
    public let disarmFlagURL: URL
    public let reconnectFlagURL: URL
    public let reconnectResultURL: URL
    public let restoreFlagURL: URL
    public let quitVpnFlagURL: URL

    public init(rootDir: URL? = nil) {
        let resolved = rootDir ?? ConfigStore.resolveDefaultRoot()
        self.rootDir = resolved
        self.configURL = resolved.appendingPathComponent("config.json")
        self.stateDir = resolved.appendingPathComponent(".state", isDirectory: true)
        self.statusURL = stateDir.appendingPathComponent("status.json")
        self.snapshotURL = stateDir.appendingPathComponent("snapshot.json")
        self.proxyBaselineURL = stateDir.appendingPathComponent("proxy_baseline.json")
        self.sessionURL = stateDir.appendingPathComponent("session.json")
        self.pidURL = stateDir.appendingPathComponent("daemon.pid")
        self.logURL = stateDir.appendingPathComponent("events.log")
        self.jsonlLogURL = stateDir.appendingPathComponent("events.jsonl")
        self.disarmFlagURL = stateDir.appendingPathComponent("disarm.flag")
        self.reconnectFlagURL = stateDir.appendingPathComponent("reconnect.flag")
        self.reconnectResultURL = stateDir.appendingPathComponent("reconnect_result.txt")
        self.restoreFlagURL = stateDir.appendingPathComponent("restore.flag")
        self.quitVpnFlagURL = stateDir.appendingPathComponent("quit_vpn.flag")
    }

    public static func resolveDefaultRoot() -> URL {
        let fm = FileManager.default
        if let envRoot = ProcessInfo.processInfo.environment["NETLOCK_ROOT"], !envRoot.isEmpty {
            return URL(fileURLWithPath: envRoot, isDirectory: true)
        }
        if fm.fileExists(atPath: daemonBinaryPath) || geteuid() == 0 {
            return systemSupportDir
        }
        let cwd = URL(fileURLWithPath: fm.currentDirectoryPath, isDirectory: true)
        if fm.fileExists(atPath: cwd.appendingPathComponent("campus_guard.py").path)
            || fm.fileExists(atPath: cwd.appendingPathComponent("config.json").path) {
            return cwd
        }
        // Check ancestors of NetLock.app when launched from Finder (cwd is "/")
        var probe = Bundle.main.bundleURL
        for _ in 0..<4 {
            probe = probe.deletingLastPathComponent()
            if fm.fileExists(atPath: probe.appendingPathComponent("campus_guard.py").path) {
                return probe
            }
        }
        let userSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        return userSupport.appendingPathComponent("NetLock", isDirectory: true)
    }

    public func ensureStateDir() {
        try? FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
    }

    public func loadConfig(defaultWifiIface: String = "en0", defaultService: String = "Wi-Fi") -> GuardConfig {
        guard let data = try? Data(contentsOf: configURL),
              let cfg = try? JSONDecoder().decode(GuardConfig.self, from: data) else {
            return GuardConfig.makeDefault(wifiIface: defaultWifiIface, serviceName: defaultService)
        }
        return cfg
    }

    public func saveConfig(_ cfg: GuardConfig) {
        try? FileManager.default.createDirectory(at: rootDir, withIntermediateDirectories: true)
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(cfg) {
            try? data.write(to: configURL, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o664], ofItemAtPath: configURL.path)
        }
    }

    public func loadStatus() -> RuntimeStatus? {
        guard let data = try? Data(contentsOf: statusURL) else { return nil }
        return try? JSONDecoder().decode(RuntimeStatus.self, from: data)
    }

    public func writeStatus(_ status: RuntimeStatus) {
        ensureStateDir()
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(status) {
            try? data.write(to: statusURL, options: .atomic)
        }
    }

    public func appendLog(_ message: String, level: String = "info") {
        ensureStateDir()
        let fmt = DateFormatter()
        fmt.dateFormat = "yyyy-MM-dd HH:mm:ss"
        let ts = fmt.string(from: Date())
        let line = "[\(ts)] \(message)\n"
        if let data = line.data(using: .utf8) {
            if FileManager.default.fileExists(atPath: logURL.path),
               let fh = try? FileHandle(forWritingTo: logURL) {
                _ = try? fh.seekToEnd()
                try? fh.write(contentsOf: data)
                try? fh.close()
            } else {
                try? data.write(to: logURL, options: .atomic)
            }
        }
        let rec = AuditRecord(ts: ts, level: level, message: message)
        if let jData = try? JSONEncoder().encode(rec),
           var jStr = String(data: jData, encoding: .utf8) {
            jStr.append("\n")
            if let lineData = jStr.data(using: .utf8) {
                if FileManager.default.fileExists(atPath: jsonlLogURL.path),
                   let fh = try? FileHandle(forWritingTo: jsonlLogURL) {
                    _ = try? fh.seekToEnd()
                    try? fh.write(contentsOf: lineData)
                    try? fh.close()
                } else {
                    try? lineData.write(to: jsonlLogURL, options: .atomic)
                }
            }
        }
    }

    public func loadAuditRecords(limit: Int = 120) -> [AuditRecord] {
        if let raw = try? String(contentsOf: jsonlLogURL, encoding: .utf8), !raw.isEmpty {
            let items = raw.components(separatedBy: .newlines)
                .compactMap { line -> AuditRecord? in
                    guard !line.isEmpty, let d = line.data(using: .utf8) else { return nil }
                    return try? JSONDecoder().decode(AuditRecord.self, from: d)
                }
            return Array(items.suffix(limit).reversed())
        }
        if let raw = try? String(contentsOf: logURL, encoding: .utf8), !raw.isEmpty {
            let items = raw.components(separatedBy: .newlines)
                .filter { !$0.isEmpty }
                .map { line -> AuditRecord in
                    if line.hasPrefix("["), let closeIdx = line.firstIndex(of: "]") {
                        let ts = String(line[line.index(after: line.startIndex)..<closeIdx])
                        let msg = String(line[line.index(after: closeIdx)...]).trimmingCharacters(in: .whitespaces)
                        return AuditRecord(ts: ts, level: "info", message: msg)
                    }
                    return AuditRecord(ts: "", level: "info", message: line)
                }
            return Array(items.suffix(limit).reversed())
        }
        return []
    }

    public func sendDisarmSignal() {
        ensureStateDir()
        try? "1".write(to: disarmFlagURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o664], ofItemAtPath: disarmFlagURL.path)
    }

    public func sendReconnectSignal(ssid: String) {
        ensureStateDir()
        try? FileManager.default.removeItem(at: reconnectResultURL)
        try? ssid.write(to: reconnectFlagURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o664], ofItemAtPath: reconnectFlagURL.path)
    }

    public func writeReconnectResult(_ statusToken: String) {
        ensureStateDir()
        try? statusToken.write(to: reconnectResultURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o664], ofItemAtPath: reconnectResultURL.path)
    }

    public func readReconnectResult() -> String? {
        guard let raw = try? String(contentsOf: reconnectResultURL, encoding: .utf8) else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    public func sendRestoreSignal() {
        ensureStateDir()
        try? "1".write(to: restoreFlagURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o664], ofItemAtPath: restoreFlagURL.path)
    }

    public func sendQuitVpnSignal() {
        ensureStateDir()
        try? "1".write(to: quitVpnFlagURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o664], ofItemAtPath: quitVpnFlagURL.path)
    }
}
