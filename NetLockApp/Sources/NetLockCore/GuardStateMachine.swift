// [Decision: D-NET-01 | Pitfall: P-MAC-01]
// [Decision: D-NET-01 | Pitfall: P-NET-02]

import Foundation

public struct TrustEvaluation: Equatable, Sendable {
    public let trusted: Bool
    public let matchedName: String?
    public let reason: String
}

public struct GuardStepEvaluation: Equatable, Sendable {
    public let sessionArmed: Bool
    public let desiredMode: PfMode
    public let shouldPreLockFirst: Bool
}

public enum GuardStateMachine {
    public static let dnsPresets: [String: [String]] = [
        "follow_vpn": [],
        "auto": ["223.5.5.5", "1.1.1.1"],
        "cn": ["223.5.5.5", "119.29.29.29"],
        "global": ["1.1.1.1", "8.8.8.8"],
    ]

    public static func resolveTargetDns(cfg: GuardConfig) -> [String] {
        if cfg.dnsMode == "follow_vpn" && !cfg.lockDns {
            return []
        }
        if let preset = dnsPresets[cfg.dnsMode], cfg.dnsMode != "follow_vpn" {
            return preset
        }
        if cfg.dnsMode == "custom" || cfg.lockDns {
            return cfg.lockedDns
        }
        return []
    }

    public static func isWifiTrusted(wifi: WifiState, cfg: GuardConfig) -> TrustEvaluation {
        if !wifi.untrustedWiredIfaces.isEmpty {
            let list = wifi.untrustedWiredIfaces.joined(separator: ", ")
            return TrustEvaluation(trusted: false, matchedName: nil, reason: "检测到外接有线或共享网卡 (\(list))，已禁止绕行")
        }
        guard wifi.linkUp, let routerIp = wifi.routerIp, !routerIp.isEmpty else {
            return TrustEvaluation(trusted: false, matchedName: nil, reason: "Wi-Fi 未连接或正在切换中")
        }

        let allowed = Set(cfg.allowedSsids)
        let blocked = Set(cfg.blockedSsids)

        if let ssid = wifi.ssid, !ssid.isEmpty, !wifi.ssidRedacted {
            if blocked.contains(ssid) {
                return TrustEvaluation(trusted: false, matchedName: ssid, reason: "命中禁止 Wi-Fi (\(ssid))")
            }
            if !allowed.isEmpty && !allowed.contains(ssid) {
                return TrustEvaluation(trusted: false, matchedName: ssid, reason: "当前 Wi-Fi (\(ssid)) 不在允许列表中")
            }
            if let fp = cfg.trustedFingerprints[ssid] {
                if !fp.routerIp.isEmpty && routerIp != fp.routerIp {
                    return TrustEvaluation(trusted: false, matchedName: ssid, reason: "网关 IP 异常 (当前=\(routerIp), 预期=\(fp.routerIp))")
                }
                if !fp.routerMac.isEmpty, let curMac = wifi.routerMac?.lowercased(), curMac != fp.routerMac.lowercased() {
                    return TrustEvaluation(trusted: false, matchedName: ssid, reason: "网关 MAC 异常 (当前=\(curMac), 预期=\(fp.routerMac))")
                }
            }
            return TrustEvaluation(trusted: true, matchedName: ssid, reason: "已验证允许的 Wi-Fi (\(ssid))")
        }

        let curMac = (wifi.routerMac ?? "").lowercased()

        // Check explicitly allowed trusted fingerprints FIRST so a dual-band router
        // whose 5G/2.4G bands share the same gateway MAC is not falsely blocked by a stale sibling entry.
        if !curMac.isEmpty {
            for (tSsid, fp) in cfg.trustedFingerprints.sorted(by: { $0.key < $1.key }) {
                if !allowed.isEmpty && !allowed.contains(tSsid) {
                    continue
                }
                if fp.routerIp == routerIp && fp.routerMac.lowercased() == curMac {
                    return TrustEvaluation(trusted: true, matchedName: tSsid, reason: "网关指纹匹配允许网络 (\(tSsid))")
                }
            }

            for (bSsid, fp) in cfg.blockedFingerprints.sorted(by: { $0.key < $1.key }) {
                if fp.routerIp == routerIp && fp.routerMac.lowercased() == curMac {
                    return TrustEvaluation(trusted: false, matchedName: bSsid, reason: "网关指纹命中禁止网络 (\(bSsid))")
                }
            }
        }

        guard !cfg.trustedFingerprints.isEmpty else {
            return TrustEvaluation(trusted: false, matchedName: nil, reason: "尚未记录允许网络的网关指纹")
        }
        guard !curMac.isEmpty else {
            return TrustEvaluation(trusted: false, matchedName: nil, reason: "无法解析网关 \(routerIp) 的 MAC 地址")
        }

        return TrustEvaluation(trusted: false, matchedName: nil, reason: "当前网络 (\(routerIp) / \(curMac)) 不在允许列表中")
    }

    public static func evaluateStep(
        sessionArmed: Bool,
        wifiOk: Bool,
        vpnActive: Bool,
        eventRequiresPreLock: Bool = false,
        wakeGuard: Bool = true
    ) -> GuardStepEvaluation {
        // Core invariant: prevent VPN traffic from ever flowing over untrusted/restricted Wi-Fi.
        // Once VPN is turned off, immediately disarm to STANDBY and allow normal internet access.
        let armed = vpnActive
        let preLock = armed && wakeGuard && eventRequiresPreLock
        let mode: PfMode
        if !vpnActive {
            mode = .standby
        } else if wifiOk {
            mode = .trusted
        } else {
            mode = .lockdown
        }
        return GuardStepEvaluation(sessionArmed: armed, desiredMode: mode, shouldPreLockFirst: preLock)
    }
}
