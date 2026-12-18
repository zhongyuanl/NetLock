// [Decision: D-NET-01 | Pitfall: P-NET-02]
// [Decision: D-UI-01 | Pitfall: P-UI-01]

import Foundation

public enum PfMode: String, Codable, Sendable {
    case standby = "STANDBY"
    case trusted = "TRUSTED"
    case lockdown = "LOCKDOWN"
    case reconnectProbe = "RECONNECT_PROBE"
    case off = "OFF"
}

public enum ProtectionUiState: String, Sendable {
    case off
    case standby
    case trusted
    case lockdown
}

public enum WifiRule: String, Codable, Sendable, CaseIterable {
    case allow
    case block
    case none
}

public enum DnsPresetOption: String, Codable, Sendable, CaseIterable, Identifiable {
    case followVpn = "follow_vpn"
    case auto = "auto"
    case cn = "cn"
    case global = "global"
    case custom = "custom"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .followVpn: return "跟随当前 VPN"
        case .auto: return "自动推荐公共解析"
        case .cn: return "国内加速优先"
        case .global: return "海外隐私优先"
        case .custom: return "手动指定..."
        }
    }
}

public enum VpnDetectOption: String, Codable, Sendable, CaseIterable, Identifiable {
    case auto = "auto"
    case tunOnly = "tun_only"
    case portsOnly = "ports_only"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .auto: return "自动识别"
        case .tunOnly: return "仅识别虚拟网卡"
        case .portsOnly: return "指定本地代理端口"
        }
    }
}

public enum AppearanceOption: String, Codable, Sendable, CaseIterable, Identifiable {
    case system = "system"
    case light = "light"
    case dark = "dark"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .system: return "跟随系统"
        case .light: return "始终浅色"
        case .dark: return "始终深色"
        }
    }
}

public struct GatewayFingerprint: Codable, Equatable, Sendable {
    public var routerIp: String
    public var routerMac: String

    enum CodingKeys: String, CodingKey {
        case routerIp = "router_ip"
        case routerMac = "router_mac"
    }

    public init(routerIp: String, routerMac: String) {
        self.routerIp = routerIp
        self.routerMac = routerMac.lowercased()
    }
}

public struct WiredAdapterInfo: Codable, Equatable, Sendable {
    public var name: String
    public var interfaceName: String
    public var hardwareName: String
    public var linkUp: Bool
    public var hasDefaultRoute: Bool
    public var ipAddress: String?
    public var routerIp: String?
    public var routerMac: String?

    enum CodingKeys: String, CodingKey {
        case name
        case interfaceName = "interface_name"
        case hardwareName = "hardware_name"
        case linkUp = "link_up"
        case hasDefaultRoute = "has_default_route"
        case ipAddress = "ip_address"
        case routerIp = "router_ip"
        case routerMac = "router_mac"
    }

    public init(
        name: String,
        interfaceName: String,
        hardwareName: String = "",
        linkUp: Bool = false,
        hasDefaultRoute: Bool = false,
        ipAddress: String? = nil,
        routerIp: String? = nil,
        routerMac: String? = nil
    ) {
        self.name = name
        self.interfaceName = interfaceName
        self.hardwareName = hardwareName
        self.linkUp = linkUp
        self.hasDefaultRoute = hasDefaultRoute
        self.ipAddress = ipAddress
        self.routerIp = routerIp
        self.routerMac = routerMac?.lowercased()
    }
}

public struct GuardConfig: Codable, Equatable, Sendable {
    public var wifiIface: String
    public var serviceName: String
    public var guardEnabled: Bool
    public var allowedSsids: [String]
    public var blockedSsids: [String]
    public var knownWiredNetworks: [String]
    public var lastTrustedSsid: String?
    public var trustedFingerprints: [String: GatewayFingerprint]
    public var blockedFingerprints: [String: GatewayFingerprint]
    public var expectedVpnIfaces: [String]
    public var watchProxyPorts: [Int]
    public var vpnDetectMode: String
    public var dnsMode: String
    public var lockDns: Bool
    public var lockedDns: [String]
    public var disableIpv6: Bool
    public var wakeGuard: Bool
    public var autoReconnectTrusted: Bool
    public var launchAtBoot: Bool
    public var keepRunningOnClose: Bool
    public var warnVpnWithoutGuard: Bool
    public var appearance: String
    public var pollIntervalSec: Double

    enum CodingKeys: String, CodingKey {
        case wifiIface = "wifi_iface"
        case serviceName = "service_name"
        case guardEnabled = "guard_enabled"
        case allowedSsids = "allowed_ssids"
        case blockedSsids = "blocked_ssids"
        case knownWiredNetworks = "known_wired_networks"
        case lastTrustedSsid = "last_trusted_ssid"
        case trustedFingerprints = "trusted_fingerprints"
        case blockedFingerprints = "blocked_fingerprints"
        case expectedVpnIfaces = "expected_vpn_ifaces"
        case watchProxyPorts = "watch_proxy_ports"
        case vpnDetectMode = "vpn_detect_mode"
        case dnsMode = "dns_mode"
        case lockDns = "lock_dns"
        case lockedDns = "locked_dns"
        case disableIpv6 = "disable_ipv6"
        case wakeGuard = "wake_guard"
        case autoReconnectTrusted = "auto_reconnect_trusted"
        case launchAtBoot = "launch_at_boot"
        case keepRunningOnClose = "keep_running_on_close"
        case warnVpnWithoutGuard = "warn_vpn_without_guard"
        case appearance = "appearance"
        case pollIntervalSec = "poll_interval_sec"
    }

    public static func makeDefault(wifiIface: String = "en0", serviceName: String = "Wi-Fi") -> GuardConfig {
        GuardConfig(
            wifiIface: wifiIface,
            serviceName: serviceName,
            guardEnabled: true,
            allowedSsids: [],
            blockedSsids: [],
            knownWiredNetworks: [],
            lastTrustedSsid: nil,
            trustedFingerprints: [:],
            blockedFingerprints: [:],
            expectedVpnIfaces: [],
            watchProxyPorts: [7890, 7897, 6152, 1080, 10808],
            vpnDetectMode: "auto",
            dnsMode: "follow_vpn",
            lockDns: false,
            lockedDns: ["223.5.5.5", "1.1.1.1"],
            disableIpv6: true,
            wakeGuard: true,
            autoReconnectTrusted: false,
            launchAtBoot: true,
            keepRunningOnClose: true,
            warnVpnWithoutGuard: true,
            appearance: "system",
            pollIntervalSec: 0.5
        )
    }

    public init(
        wifiIface: String = "en0",
        serviceName: String = "Wi-Fi",
        guardEnabled: Bool = true,
        allowedSsids: [String] = [],
        blockedSsids: [String] = [],
        knownWiredNetworks: [String] = [],
        lastTrustedSsid: String? = nil,
        trustedFingerprints: [String: GatewayFingerprint] = [:],
        blockedFingerprints: [String: GatewayFingerprint] = [:],
        expectedVpnIfaces: [String] = [],
        watchProxyPorts: [Int] = [7890, 7897, 6152, 1080, 10808],
        vpnDetectMode: String = "auto",
        dnsMode: String = "follow_vpn",
        lockDns: Bool = false,
        lockedDns: [String] = ["223.5.5.5", "1.1.1.1"],
        disableIpv6: Bool = true,
        wakeGuard: Bool = true,
        autoReconnectTrusted: Bool = false,
        launchAtBoot: Bool = true,
        keepRunningOnClose: Bool = true,
        warnVpnWithoutGuard: Bool = true,
        appearance: String = "system",
        pollIntervalSec: Double = 0.5
    ) {
        self.wifiIface = wifiIface
        self.serviceName = serviceName
        self.guardEnabled = guardEnabled
        self.allowedSsids = allowedSsids
        self.blockedSsids = blockedSsids
        self.knownWiredNetworks = knownWiredNetworks
        self.lastTrustedSsid = lastTrustedSsid
        self.trustedFingerprints = trustedFingerprints
        self.blockedFingerprints = blockedFingerprints
        self.expectedVpnIfaces = expectedVpnIfaces
        self.watchProxyPorts = watchProxyPorts
        self.vpnDetectMode = vpnDetectMode
        self.dnsMode = dnsMode
        self.lockDns = lockDns
        self.lockedDns = lockedDns
        self.disableIpv6 = disableIpv6
        self.wakeGuard = wakeGuard
        self.autoReconnectTrusted = autoReconnectTrusted
        self.launchAtBoot = launchAtBoot
        self.keepRunningOnClose = keepRunningOnClose
        self.warnVpnWithoutGuard = warnVpnWithoutGuard
        self.appearance = appearance
        self.pollIntervalSec = pollIntervalSec
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let def = GuardConfig.makeDefault()
        wifiIface = try c.decodeIfPresent(String.self, forKey: .wifiIface) ?? def.wifiIface
        serviceName = try c.decodeIfPresent(String.self, forKey: .serviceName) ?? def.serviceName
        guardEnabled = try c.decodeIfPresent(Bool.self, forKey: .guardEnabled) ?? def.guardEnabled
        allowedSsids = try c.decodeIfPresent([String].self, forKey: .allowedSsids) ?? def.allowedSsids
        blockedSsids = try c.decodeIfPresent([String].self, forKey: .blockedSsids) ?? def.blockedSsids
        knownWiredNetworks = try c.decodeIfPresent([String].self, forKey: .knownWiredNetworks) ?? def.knownWiredNetworks
        lastTrustedSsid = try c.decodeIfPresent(String.self, forKey: .lastTrustedSsid)
        trustedFingerprints = try c.decodeIfPresent([String: GatewayFingerprint].self, forKey: .trustedFingerprints) ?? def.trustedFingerprints
        blockedFingerprints = try c.decodeIfPresent([String: GatewayFingerprint].self, forKey: .blockedFingerprints) ?? def.blockedFingerprints
        expectedVpnIfaces = try c.decodeIfPresent([String].self, forKey: .expectedVpnIfaces) ?? def.expectedVpnIfaces
        watchProxyPorts = try c.decodeIfPresent([Int].self, forKey: .watchProxyPorts) ?? def.watchProxyPorts
        vpnDetectMode = try c.decodeIfPresent(String.self, forKey: .vpnDetectMode) ?? def.vpnDetectMode
        dnsMode = try c.decodeIfPresent(String.self, forKey: .dnsMode) ?? def.dnsMode
        lockDns = try c.decodeIfPresent(Bool.self, forKey: .lockDns) ?? def.lockDns
        lockedDns = try c.decodeIfPresent([String].self, forKey: .lockedDns) ?? def.lockedDns
        disableIpv6 = try c.decodeIfPresent(Bool.self, forKey: .disableIpv6) ?? def.disableIpv6
        wakeGuard = try c.decodeIfPresent(Bool.self, forKey: .wakeGuard) ?? def.wakeGuard
        autoReconnectTrusted = try c.decodeIfPresent(Bool.self, forKey: .autoReconnectTrusted) ?? def.autoReconnectTrusted
        launchAtBoot = try c.decodeIfPresent(Bool.self, forKey: .launchAtBoot) ?? def.launchAtBoot
        keepRunningOnClose = try c.decodeIfPresent(Bool.self, forKey: .keepRunningOnClose) ?? def.keepRunningOnClose
        warnVpnWithoutGuard = try c.decodeIfPresent(Bool.self, forKey: .warnVpnWithoutGuard) ?? def.warnVpnWithoutGuard
        appearance = try c.decodeIfPresent(String.self, forKey: .appearance) ?? def.appearance
        pollIntervalSec = try c.decodeIfPresent(Double.self, forKey: .pollIntervalSec) ?? def.pollIntervalSec
    }
}

public struct WifiState: Sendable, Equatable {
    public var interface: String
    public var serviceName: String
    public var linkUp: Bool
    public var ipAddress: String?
    public var routerIp: String?
    public var routerMac: String?
    public var ssid: String?
    public var ssidRedacted: Bool
    public var primaryInterface: String?
    public var untrustedWiredIfaces: [String]
    public var wiredAdapters: [WiredAdapterInfo]

    public init(
        interface: String = "en0",
        serviceName: String = "Wi-Fi",
        linkUp: Bool = false,
        ipAddress: String? = nil,
        routerIp: String? = nil,
        routerMac: String? = nil,
        ssid: String? = nil,
        ssidRedacted: Bool = false,
        primaryInterface: String? = nil,
        untrustedWiredIfaces: [String] = [],
        wiredAdapters: [WiredAdapterInfo] = []
    ) {
        self.interface = interface
        self.serviceName = serviceName
        self.linkUp = linkUp
        self.ipAddress = ipAddress
        self.routerIp = routerIp
        self.routerMac = routerMac
        self.ssid = ssid
        self.ssidRedacted = ssidRedacted
        self.primaryInterface = primaryInterface
        self.untrustedWiredIfaces = untrustedWiredIfaces
        self.wiredAdapters = wiredAdapters
    }
}

public struct VpnState: Sendable, Equatable {
    public var active: Bool
    public var interfaces: [String]
    public var routedTuns: [String]
    public var proxyPortsOpen: [Int]
    public var summary: String

    public init(
        active: Bool = false,
        interfaces: [String] = [],
        routedTuns: [String] = [],
        proxyPortsOpen: [Int] = [],
        summary: String = "No active VPN/Proxy detected"
    ) {
        self.active = active
        self.interfaces = interfaces
        self.routedTuns = routedTuns
        self.proxyPortsOpen = proxyPortsOpen
        self.summary = summary
    }
}

public struct RuntimeStatus: Codable, Equatable, Sendable {
    public static let currentDaemonVersion = "1.4.4"

    public var running: Bool
    public var daemonVersion: String?
    public var pid: Int?
    public var sessionArmed: Bool?
    public var pfMode: String
    public var wifiOk: Bool?
    public var wifiReason: String?
    public var vpnActive: Bool?
    public var vpnSummary: String?
    public var routerIp: String?
    public var routerMac: String?
    public var ssid: String?
    public var matchedNetworkName: String?
    public var lastTrustedSsid: String?
    public var primaryInterface: String?
    public var untrustedWiredIfaces: [String]?
    public var activeEgressInterface: String?
    public var activeIsWired: Bool?
    public var activeNetworkName: String?
    public var wiredAdapters: [WiredAdapterInfo]?
    public var updatedAt: String

    enum CodingKeys: String, CodingKey {
        case running
        case daemonVersion = "daemon_version"
        case pid
        case sessionArmed = "session_armed"
        case pfMode = "pf_mode"
        case wifiOk = "wifi_ok"
        case wifiReason = "wifi_reason"
        case vpnActive = "vpn_active"
        case vpnSummary = "vpn_summary"
        case routerIp = "router_ip"
        case routerMac = "router_mac"
        case ssid
        case matchedNetworkName = "matched_network_name"
        case lastTrustedSsid = "last_trusted_ssid"
        case primaryInterface = "primary_interface"
        case untrustedWiredIfaces = "untrusted_wired_ifaces"
        case activeEgressInterface = "active_egress_interface"
        case activeIsWired = "active_is_wired"
        case activeNetworkName = "active_network_name"
        case wiredAdapters = "wired_adapters"
        case updatedAt = "updated_at"
    }

    public init(
        running: Bool = false,
        daemonVersion: String? = nil,
        pid: Int? = nil,
        sessionArmed: Bool? = nil,
        pfMode: String = "OFF",
        wifiOk: Bool? = nil,
        wifiReason: String? = nil,
        vpnActive: Bool? = nil,
        vpnSummary: String? = nil,
        routerIp: String? = nil,
        routerMac: String? = nil,
        ssid: String? = nil,
        matchedNetworkName: String? = nil,
        lastTrustedSsid: String? = nil,
        primaryInterface: String? = nil,
        untrustedWiredIfaces: [String]? = nil,
        activeEgressInterface: String? = nil,
        activeIsWired: Bool? = nil,
        activeNetworkName: String? = nil,
        wiredAdapters: [WiredAdapterInfo]? = nil,
        updatedAt: String = ""
    ) {
        self.running = running
        self.daemonVersion = daemonVersion
        self.pid = pid
        self.sessionArmed = sessionArmed
        self.pfMode = pfMode
        self.wifiOk = wifiOk
        self.wifiReason = wifiReason
        self.vpnActive = vpnActive
        self.vpnSummary = vpnSummary
        self.routerIp = routerIp
        self.routerMac = routerMac
        self.ssid = ssid
        self.matchedNetworkName = matchedNetworkName
        self.lastTrustedSsid = lastTrustedSsid
        self.primaryInterface = primaryInterface
        self.untrustedWiredIfaces = untrustedWiredIfaces
        self.activeEgressInterface = activeEgressInterface
        self.activeIsWired = activeIsWired
        self.activeNetworkName = activeNetworkName
        self.wiredAdapters = wiredAdapters
        self.updatedAt = updatedAt
    }
}

public struct WifiNetworkItem: Identifiable, Equatable, Sendable {
    public var id: String { ssid }
    public var ssid: String
    public var rule: WifiRule
    public var isCurrent: Bool
    public var hasFingerprint: Bool
    public var isWired: Bool
    public var isConnected: Bool
    public var hardwareSubtitle: String?

    public init(
        ssid: String,
        rule: WifiRule,
        isCurrent: Bool = false,
        hasFingerprint: Bool = false,
        isWired: Bool = false,
        isConnected: Bool = false,
        hardwareSubtitle: String? = nil
    ) {
        self.ssid = ssid
        self.rule = rule
        self.isCurrent = isCurrent
        self.hasFingerprint = hasFingerprint
        self.isWired = isWired
        self.isConnected = isConnected
        self.hardwareSubtitle = hardwareSubtitle
    }
}

public struct AuditRecord: Identifiable, Codable, Equatable, Sendable {
    public var id: String { "\(ts)-\(message)" }
    public var ts: String
    public var level: String
    public var message: String

    public init(ts: String, level: String = "info", message: String) {
        self.ts = ts
        self.level = level
        self.message = message
    }
}
