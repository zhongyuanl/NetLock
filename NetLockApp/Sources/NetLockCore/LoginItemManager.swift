// [Decision: D-NET-01 | Pitfall: P-LAUNCHD-01]

import Foundation

public enum LoginItemManager {
    public static let agentLabel = "com.netlock.app"
    public static let defaultAppPath = "/Applications/NetLock.app"

    public static func defaultAgentPlistURL(homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser) -> URL {
        homeDirectory
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
            .appendingPathComponent("\(agentLabel).plist")
    }

    public static func buildPlistDictionary(appPath: String = defaultAppPath) -> [String: Any] {
        [
            "Label": agentLabel,
            "ProgramArguments": [
                "/usr/bin/open",
                "-g",
                "-a",
                appPath,
                "--args",
                "--background",
            ],
            "RunAtLoad": true,
            "KeepAlive": false,
            "LimitLoadToSessionType": "Aqua",
        ]
    }

    /// Synchronizes the user-level LaunchAgent (`~/Library/LaunchAgents/com.netlock.app.plist`)
    /// using Apple-signed `/usr/bin/open` so macOS BTM/LWCR cdhash drift never breaks auto-launch
    /// across app upgrades, and zero sudo privileges are required.
    @discardableResult
    public static func sync(
        enabled: Bool,
        appPath: String = defaultAppPath,
        plistURL: URL? = nil
    ) -> Bool {
        let targetURL = plistURL ?? defaultAgentPlistURL()
        let fm = FileManager.default

        if enabled {
            let dir = targetURL.deletingLastPathComponent()
            do {
                try fm.createDirectory(at: dir, withIntermediateDirectories: true)
                let dict = buildPlistDictionary(appPath: appPath)
                let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
                if let existing = try? Data(contentsOf: targetURL), existing == data {
                    return true
                }
                try data.write(to: targetURL, options: .atomic)
                try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: targetURL.path)
                return true
            } catch {
                return false
            }
        } else {
            if fm.fileExists(atPath: targetURL.path) {
                do {
                    try fm.removeItem(at: targetURL)
                    return true
                } catch {
                    return false
                }
            }
            return true
        }
    }

    public static func isInstalled(plistURL: URL? = nil) -> Bool {
        let targetURL = plistURL ?? defaultAgentPlistURL()
        return FileManager.default.fileExists(atPath: targetURL.path)
    }
}
