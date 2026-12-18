// [Decision: D-NET-01 | Pitfall: P-NET-02]
// [Decision: D-HARNESS-02 | Pitfall: P-HARNESS-02]

import Foundation

public enum PfAnchorManager {
    public static let anchorName = "com.apple/000.NetGate"
    public static let anchorFilePath = "/tmp/netgate.anchor.conf"
    public static let tokenFilePath = "/tmp/netgate.pf.token"

    public static func buildAnchorRules(
        mode: PfMode,
        wifiIface: String = "en0",
        vpnIfaces: [String] = [],
        trustedPhysicalIfaces: [String]? = nil,
        probePhysicalIfaces: [String]? = nil
    ) -> String {
        var lines = [
            "# NetGate PF sub-anchor rules (mode=\(mode.rawValue))",
            "pass quick on lo0 all",
        ]

        switch mode {
        case .standby, .off:
            lines.append("pass quick all")
        case .trusted:
            let allowedPhys = (trustedPhysicalIfaces?.isEmpty == false) ? trustedPhysicalIfaces! : [wifiIface]
            for iface in allowedPhys {
                lines.append("pass quick on \(iface) all")
            }
            if !allowedPhys.contains(wifiIface) {
                lines.append("block drop quick on \(wifiIface) all")
            }
            for iface in vpnIfaces {
                lines.append("pass quick on \(iface) all")
            }
        case .reconnectProbe:
            let probePhys = (probePhysicalIfaces?.isEmpty == false) ? probePhysicalIfaces! : [wifiIface]
            for iface in probePhys {
                lines.append("pass quick on \(iface) inet proto udp from any port 68 to any port 67")
                lines.append("pass quick on \(iface) inet proto udp from any port 67 to any port 68")
                lines.append("pass quick on \(iface) inet proto icmp from (\(iface)) to (\(iface):network)")
            }
            lines.append("block drop quick all")
        case .lockdown:
            lines.append("block drop quick all")
        }

        return lines.joined(separator: "\n") + "\n"
    }

    public static func verifySyntax(wifiIface: String = "en0", vpnIfaces: [String] = ["utun6"]) -> (Bool, String) {
        let tmpFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("netgate.syntax.\(UUID().uuidString).conf")
        defer { try? FileManager.default.removeItem(at: tmpFile) }

        for mode in [PfMode.standby, .lockdown, .reconnectProbe, .trusted] {
            let rules = buildAnchorRules(mode: mode, wifiIface: wifiIface, vpnIfaces: vpnIfaces)
            do {
                try rules.write(to: tmpFile, atomically: true, encoding: .utf8)
            } catch {
                return (false, "Failed to write temp PF rules: \(error.localizedDescription)")
            }
            let res = CommandRunner.run("/sbin/pfctl", arguments: ["-nf", tmpFile.path])
            if res.exitCode != 0 {
                return (false, "\(mode.rawValue) syntax error: \(res.stderr.isEmpty ? res.stdout : res.stderr)")
            }
        }
        return (true, "PF sub-anchor syntax check passed (all 4 modes)")
    }

    public static func acquireToken() {
        let fm = FileManager.default
        if fm.fileExists(atPath: tokenFilePath),
           let existing = try? String(contentsOfFile: tokenFilePath, encoding: .utf8)
           .trimmingCharacters(in: .whitespacesAndNewlines),
           !existing.isEmpty {
            return
        }
        let res = CommandRunner.run("/sbin/pfctl", arguments: ["-E"])
        let combined = res.stdout + "\n" + res.stderr
        if let range = combined.range(of: #"Token\s*:\s*(\S+)"#, options: .regularExpression) {
            let matchStr = String(combined[range])
            if let colon = matchStr.firstIndex(of: ":") {
                let token = matchStr[matchStr.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines)
                if !token.isEmpty {
                    try? token.write(toFile: tokenFilePath, atomically: true, encoding: .utf8)
                }
            }
        }
    }

    public static func releaseToken() {
        let fm = FileManager.default
        if fm.fileExists(atPath: tokenFilePath),
           let token = try? String(contentsOfFile: tokenFilePath, encoding: .utf8)
           .trimmingCharacters(in: .whitespacesAndNewlines),
           !token.isEmpty {
            _ = CommandRunner.run("/sbin/pfctl", arguments: ["-X", token])
        }
        try? fm.removeItem(atPath: tokenFilePath)
    }

    public static func applyMode(
        _ mode: PfMode,
        wifiIface: String = "en0",
        vpnIfaces: [String] = [],
        trustedPhysicalIfaces: [String]? = nil,
        probePhysicalIfaces: [String]? = nil,
        initialLoad: Bool = false
    ) -> (Bool, String) {
        let rules = buildAnchorRules(
            mode: mode,
            wifiIface: wifiIface,
            vpnIfaces: vpnIfaces,
            trustedPhysicalIfaces: trustedPhysicalIfaces,
            probePhysicalIfaces: probePhysicalIfaces
        )
        do {
            try rules.write(toFile: anchorFilePath, atomically: true, encoding: .utf8)
        } catch {
            return (false, "无法写入 PF 临时规则: \(error.localizedDescription)")
        }

        if initialLoad {
            acquireToken()
        }

        let res = CommandRunner.run("/sbin/pfctl", arguments: ["-a", anchorName, "-f", anchorFilePath])
        if res.exitCode != 0 {
            let msg = res.stderr.isEmpty ? res.stdout : res.stderr
            return (false, "pfctl 子锚点加载失败: \(msg)")
        }
        return (true, "PF sub-anchor (\(anchorName)) switched to \(mode.rawValue)")
    }

    public static func restoreDefault() -> (Bool, String) {
        let res = CommandRunner.run("/sbin/pfctl", arguments: ["-a", anchorName, "-F", "all"])
        releaseToken()
        try? FileManager.default.removeItem(atPath: anchorFilePath)
        if res.exitCode != 0 {
            let msg = res.stderr.isEmpty ? res.stdout : res.stderr
            return (false, "清空子锚点失败: \(msg)")
        }
        return (true, "已清空 \(anchorName) 并释放 PF 引用令牌")
    }
}
