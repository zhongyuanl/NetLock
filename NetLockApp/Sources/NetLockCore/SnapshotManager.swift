// [Decision: D-NET-01 | Pitfall: P-NET-02]

import Foundation

public struct NetworkSnapshot: Codable, Equatable, Sendable {
    public let savedAt: String
    public let wifiIface: String
    public let serviceName: String
    public let dnsServers: [String]
    public let ipv6Mode: String

    enum CodingKeys: String, CodingKey {
        case savedAt = "saved_at"
        case wifiIface = "wifi_iface"
        case serviceName = "service_name"
        case dnsServers = "dns_servers"
        case ipv6Mode = "ipv6_mode"
    }
}

public enum SnapshotManager {
    public static func saveIfNeeded(
        snapshotURL: URL,
        wifiIface: String,
        serviceName: String,
        dnsProvider: (String) -> [String] = { NetworkInspector.getDnsServers(serviceName: $0) },
        ipv6Provider: (String) -> String = { NetworkInspector.getIpv6Mode(serviceName: $0) }
    ) -> NetworkSnapshot? {
        let fm = FileManager.default
        if fm.fileExists(atPath: snapshotURL.path) {
            return load(snapshotURL: snapshotURL)
        }
        try? fm.createDirectory(at: snapshotURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let snap = NetworkSnapshot(
            savedAt: ISO8601DateFormatter().string(from: Date()),
            wifiIface: wifiIface,
            serviceName: serviceName,
            dnsServers: dnsProvider(serviceName),
            ipv6Mode: ipv6Provider(serviceName)
        )
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(snap) {
            try? data.write(to: snapshotURL, options: .atomic)
        }
        return snap
    }

    public static func load(snapshotURL: URL) -> NetworkSnapshot? {
        guard let data = try? Data(contentsOf: snapshotURL) else { return nil }
        return try? JSONDecoder().decode(NetworkSnapshot.self, from: data)
    }

    public static func applyHardening(cfg: GuardConfig, serviceName: String) {
        let dns = GuardStateMachine.resolveTargetDns(cfg: cfg)
        if !dns.isEmpty {
            _ = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-setdnsservers", serviceName] + dns)
        }
        if cfg.disableIpv6 {
            _ = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-setv6off", serviceName])
        }
    }

    @discardableResult
    public static func restore(
        snapshotURL: URL,
        commandRunner: (String, [String]) -> CommandResult = { exe, args in
            CommandRunner.run(exe, arguments: args)
        },
        dnsAliveCheck: () -> Bool = ProxyRecoveryManager.isDns53Listening
    ) -> NetworkSnapshot? {
        guard let snap = load(snapshotURL: snapshotURL) else { return nil }
        let unsafeDns = snap.dnsServers.contains {
            ProxyRecoveryManager.isLoopbackHost($0) || ProxyRecoveryManager.isFakeIpDns($0)
        }
        let dnsToRestore: [String]
        if unsafeDns && !dnsAliveCheck() {
            dnsToRestore = []
        } else {
            dnsToRestore = snap.dnsServers
        }
        let dnsArgs = dnsToRestore.isEmpty ? ["Empty"] : dnsToRestore
        _ = commandRunner("/usr/sbin/networksetup", ["-setdnsservers", snap.serviceName] + dnsArgs)

        let mode = snap.ipv6Mode.trimmingCharacters(in: .whitespacesAndNewlines)
        switch mode {
        case "Automatic":
            _ = commandRunner("/usr/sbin/networksetup", ["-setv6automatic", snap.serviceName])
        case "Off":
            _ = commandRunner("/usr/sbin/networksetup", ["-setv6off", snap.serviceName])
        case "Link-local only", "LinkLocal":
            _ = commandRunner("/usr/sbin/networksetup", ["-setv6linklocal", snap.serviceName])
        default:
            break
        }
        try? FileManager.default.removeItem(at: snapshotURL)
        return snap
    }
}
