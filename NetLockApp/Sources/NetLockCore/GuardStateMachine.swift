// [Decision: D-NET-01 | Pitfall: P-MAC-01]
// [Decision: D-NET-01 | Pitfall: P-NET-02]
// [Decision: D-NET-01 | Pitfall: P-NET-06]

import Foundation

public struct TrustEvaluation: Equatable, Sendable {
    public let trusted: Bool
    public let matchedName: String?
    public let reason: String
    public let activeInterface: String?
    public let isWired: Bool
    public let untrustedWiredIfaces: [String]

    public init(
        trusted: Bool,
        matchedName: String?,
        reason: String,
        activeInterface: String? = nil,
        isWired: Bool = false,
        untrustedWiredIfaces: [String] = []
    ) {
        self.trusted = trusted
        self.matchedName = matchedName
        self.reason = reason
        self.activeInterface = activeInterface
        self.isWired = isWired
        self.untrustedWiredIfaces = untrustedWiredIfaces
    }
}

public struct GuardStepEvaluation: Equatable, Sendable {
    public let sessionArmed: Bool
    public let desiredMode: PfMode
    public let shouldPreLockFirst: Bool
}

public struct ConsecutiveConditionDebouncer: Sendable, Equatable {
    public let requiredConsecutiveHits: Int
    public private(set) var consecutiveHits: Int = 0

    public init(requiredConsecutiveHits: Int = 3) {
        self.requiredConsecutiveHits = max(1, requiredConsecutiveHits)
    }

    public mutating func record(_ conditionMet: Bool) -> Bool {
        if conditionMet {
            consecutiveHits += 1
            return consecutiveHits >= requiredConsecutiveHits
        } else {
            consecutiveHits = 0
            return false
        }
    }

    public mutating func reset() {
        consecutiveHits = 0
    }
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

    public static func resolvePreferredReconnectSsid(cfg: GuardConfig, status: RuntimeStatus? = nil) -> String? {
        let wiredSet = Set(cfg.knownWiredNetworks)
        let allowedWifi = cfg.allowedSsids.filter { !wiredSet.contains($0) }
        let allowedSet = Set(allowedWifi)
        if let stLast = status?.lastTrustedSsid, allowedSet.contains(stLast) {
            return stLast
        }
        if let cfgLast = cfg.lastTrustedSsid, allowedSet.contains(cfgLast) {
            return cfgLast
        }
        return allowedWifi.first
    }

    public static func isWifiTrusted(wifi: WifiState, cfg: GuardConfig) -> TrustEvaluation {
        let allowed = Set(cfg.allowedSsids)
        let blocked = Set(cfg.blockedSsids)

        // 1. Strict Mode (Plan B): if Wi-Fi is still connected to any BLOCKED network,
        //    force LOCKDOWN even when a trusted USB/wired adapter (e.g. F50 Pro) is primary.
        if wifi.linkUp {
            if let ssid = wifi.ssid, !ssid.isEmpty, !wifi.ssidRedacted {
                if blocked.contains(ssid) {
                    return TrustEvaluation(
                        trusted: false,
                        matchedName: ssid,
                        reason: "当前仍连着禁止 Wi-Fi (\(ssid))，请先断开该 Wi-Fi 再使用",
                        activeInterface: wifi.interface,
                        isWired: false
                    )
                }
            } else if let rIp = wifi.routerIp, !rIp.isEmpty, let curMac = wifi.routerMac?.lowercased(), !curMac.isEmpty {
                let matchedAllowedFp = cfg.trustedFingerprints.sorted(by: { $0.key < $1.key }).contains { key, fp in
                    (allowed.isEmpty || allowed.contains(key)) && fp.routerIp == rIp && fp.routerMac.lowercased() == curMac
                }
                if !matchedAllowedFp,
                   let blockedMatch = cfg.blockedFingerprints.sorted(by: { $0.key < $1.key }).first(where: { _, fp in
                       fp.routerIp == rIp && fp.routerMac.lowercased() == curMac
                   }) {
                    return TrustEvaluation(
                        trusted: false,
                        matchedName: blockedMatch.key,
                        reason: "当前仍连着禁止 Wi-Fi (\(blockedMatch.key))，请先断开该 Wi-Fi 再使用",
                        activeInterface: wifi.interface,
                        isWired: false
                    )
                }
            }
        }

        // 2. Evaluate active wired / USB physical adapters (e.g. ZTE F50 Pro over USB, iPhone USB, Ethernet)
        let activeWired = wifi.wiredAdapters.filter {
            $0.linkUp && ($0.hasDefaultRoute || !($0.routerIp ?? "").isEmpty)
        }
        if activeWired.isEmpty && !wifi.untrustedWiredIfaces.isEmpty {
            let list = wifi.untrustedWiredIfaces.joined(separator: ", ")
            return TrustEvaluation(
                trusted: false,
                matchedName: nil,
                reason: "检测到外接有线或共享网卡 (\(list))，已禁止绕行",
                untrustedWiredIfaces: wifi.untrustedWiredIfaces
            )
        }

        if !activeWired.isEmpty {
            let sortedWired = activeWired.sorted { a, b in
                let aPrim = (a.interfaceName == wifi.primaryInterface) || a.hasDefaultRoute
                let bPrim = (b.interfaceName == wifi.primaryInterface) || b.hasDefaultRoute
                if aPrim != bPrim { return aPrim }
                return a.interfaceName < b.interfaceName
            }

            for adapter in sortedWired {
                if blocked.contains(adapter.name) {
                    return TrustEvaluation(
                        trusted: false,
                        matchedName: adapter.name,
                        reason: "命中禁止有线/USB 网络 (\(adapter.name))",
                        activeInterface: adapter.interfaceName,
                        isWired: true,
                        untrustedWiredIfaces: [adapter.interfaceName]
                    )
                }
                if !allowed.contains(adapter.name) {
                    return TrustEvaluation(
                        trusted: false,
                        matchedName: adapter.name,
                        reason: "检测到未允许的有线/USB 网络 (\(adapter.name))，请在列表设为允许或断开连接",
                        activeInterface: adapter.interfaceName,
                        isWired: true,
                        untrustedWiredIfaces: [adapter.interfaceName]
                    )
                }

                let gwIp = adapter.routerIp ?? ""
                let gwMac = (adapter.routerMac ?? "").lowercased()
                if let fp = cfg.trustedFingerprints[adapter.name] {
                    if !fp.routerIp.isEmpty && gwIp != fp.routerIp {
                        return TrustEvaluation(
                            trusted: false,
                            matchedName: adapter.name,
                            reason: "有线/USB 网关 IP 异常 (当前=\(gwIp.isEmpty ? "无" : gwIp), 预期=\(fp.routerIp))",
                            activeInterface: adapter.interfaceName,
                            isWired: true,
                            untrustedWiredIfaces: [adapter.interfaceName]
                        )
                    }
                    if !fp.routerMac.isEmpty && gwMac != fp.routerMac.lowercased() {
                        return TrustEvaluation(
                            trusted: false,
                            matchedName: adapter.name,
                            reason: "有线/USB 网关 MAC 异常 (当前=\(gwMac.isEmpty ? "未解析" : gwMac), 预期=\(fp.routerMac))",
                            activeInterface: adapter.interfaceName,
                            isWired: true,
                            untrustedWiredIfaces: [adapter.interfaceName]
                        )
                    }
                }
            }

            let primaryWired = sortedWired[0]
            // If Wi-Fi is still the OS primary egress while wired is merely auxiliary, validate Wi-Fi too.
            if wifi.primaryInterface == wifi.interface && wifi.linkUp {
                let wifiEval = evaluateWifiOnly(wifi: wifi, cfg: cfg)
                if !wifiEval.trusted {
                    return wifiEval
                }
            }

            return TrustEvaluation(
                trusted: true,
                matchedName: primaryWired.name,
                reason: "已验证允许的 USB/有线网络 (\(primaryWired.name))",
                activeInterface: primaryWired.interfaceName,
                isWired: true
            )
        }

        // 3. No active wired/USB adapter: evaluate Wi-Fi normally
        return evaluateWifiOnly(wifi: wifi, cfg: cfg)
    }

    private static func evaluateWifiOnly(wifi: WifiState, cfg: GuardConfig) -> TrustEvaluation {
        guard wifi.linkUp, let routerIp = wifi.routerIp, !routerIp.isEmpty else {
            return TrustEvaluation(trusted: false, matchedName: nil, reason: "Wi-Fi 未连接或正在切换中", activeInterface: wifi.interface)
        }

        let allowed = Set(cfg.allowedSsids)
        let blocked = Set(cfg.blockedSsids)

        if let ssid = wifi.ssid, !ssid.isEmpty, !wifi.ssidRedacted {
            if blocked.contains(ssid) {
                return TrustEvaluation(trusted: false, matchedName: ssid, reason: "命中禁止 Wi-Fi (\(ssid))", activeInterface: wifi.interface)
            }
            if !allowed.isEmpty && !allowed.contains(ssid) {
                return TrustEvaluation(trusted: false, matchedName: ssid, reason: "当前 Wi-Fi (\(ssid)) 不在允许列表中", activeInterface: wifi.interface)
            }
            if allowed.isEmpty {
                return TrustEvaluation(trusted: false, matchedName: ssid, reason: "尚未设置允许的网络，已默认拦截", activeInterface: wifi.interface)
            }
            if let fp = cfg.trustedFingerprints[ssid] {
                if !fp.routerIp.isEmpty && routerIp != fp.routerIp {
                    return TrustEvaluation(trusted: false, matchedName: ssid, reason: "网关 IP 异常 (当前=\(routerIp), 预期=\(fp.routerIp))", activeInterface: wifi.interface)
                }
                if !fp.routerMac.isEmpty, let curMac = wifi.routerMac?.lowercased(), curMac != fp.routerMac.lowercased() {
                    return TrustEvaluation(trusted: false, matchedName: ssid, reason: "网关 MAC 异常 (当前=\(curMac), 预期=\(fp.routerMac))", activeInterface: wifi.interface)
                }
            }
            return TrustEvaluation(trusted: true, matchedName: ssid, reason: "已验证允许的 Wi-Fi (\(ssid))", activeInterface: wifi.interface)
        }

        let curMac = (wifi.routerMac ?? "").lowercased()

        let wiredSet = Set(cfg.knownWiredNetworks)

        // Check explicitly allowed trusted fingerprints FIRST so a dual-band router
        // whose 5G/2.4G bands share the same gateway MAC is not falsely blocked by a stale sibling entry.
        if !curMac.isEmpty {
            for (tSsid, fp) in cfg.trustedFingerprints.sorted(by: { $0.key < $1.key }) {
                if wiredSet.contains(tSsid) {
                    continue
                }
                if !allowed.isEmpty && !allowed.contains(tSsid) {
                    continue
                }
                if fp.routerIp == routerIp && fp.routerMac.lowercased() == curMac {
                    return TrustEvaluation(trusted: true, matchedName: tSsid, reason: "网关指纹匹配允许网络 (\(tSsid))", activeInterface: wifi.interface)
                }
            }

            for (bSsid, fp) in cfg.blockedFingerprints.sorted(by: { $0.key < $1.key }) {
                if wiredSet.contains(bSsid) {
                    continue
                }
                if fp.routerIp == routerIp && fp.routerMac.lowercased() == curMac {
                    return TrustEvaluation(trusted: false, matchedName: bSsid, reason: "网关指纹命中禁止网络 (\(bSsid))", activeInterface: wifi.interface)
                }
            }
        }

        guard !cfg.trustedFingerprints.isEmpty else {
            return TrustEvaluation(trusted: false, matchedName: nil, reason: "尚未记录允许网络的网关指纹", activeInterface: wifi.interface)
        }
        guard !curMac.isEmpty else {
            return TrustEvaluation(trusted: false, matchedName: nil, reason: "无法解析网关 \(routerIp) 的 MAC 地址", activeInterface: wifi.interface)
        }

        return TrustEvaluation(trusted: false, matchedName: nil, reason: "当前网络 (\(routerIp) / \(curMac)) 不在允许列表中", activeInterface: wifi.interface)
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
