// [Decision: D-NET-01 | Pitfall: P-MAC-01]
// [Decision: D-NET-01 | Pitfall: P-NET-01]
// [Decision: D-NET-01 | Pitfall: P-NET-02]

import AppKit
import CoreLocation
import CoreWLAN
import Foundation

public final class LocationPermissionHelper: NSObject, CLLocationManagerDelegate, @unchecked Sendable {
    private let manager = CLLocationManager()
    private let onChangeLock = NSLock()
    private var authorizationChangedHandler: (@Sendable () -> Void)?

    public override init() {
        super.init()
        manager.delegate = self
    }

    public var authorizationStatus: CLAuthorizationStatus {
        manager.authorizationStatus
    }

    public func onAuthorizationChanged(_ handler: @escaping @Sendable () -> Void) {
        onChangeLock.lock()
        authorizationChangedHandler = handler
        onChangeLock.unlock()
    }

    public func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        onChangeLock.lock()
        let cb = authorizationChangedHandler
        onChangeLock.unlock()
        cb?()
    }

    public func requestWhenNeeded() {
        let status = manager.authorizationStatus
        if status == .notDetermined {
            manager.requestWhenInUseAuthorization()
        }
    }
}

public enum NetworkInspector {
    public static func detectWifiInterface() -> (iface: String, serviceName: String) {
        let res = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-listallhardwareports"])
        if res.exitCode == 0 {
            let blocks = res.stdout.components(separatedBy: "\n\n")
            for block in blocks {
                if block.contains("Hardware Port: Wi-Fi") || block.contains("Hardware Port: AirPort") {
                    let portName = firstMatch(in: block, pattern: #"Hardware Port:\s*(.+)"#) ?? "Wi-Fi"
                    if let dev = firstMatch(in: block, pattern: #"Device:\s*(\S+)"#) {
                        return (dev, portName.trimmingCharacters(in: .whitespacesAndNewlines))
                    }
                }
            }
        }
        return ("en0", "Wi-Fi")
    }

    public static func getPreferredNetworks(interface: String = "en0") -> [String] {
        var ordered: [String] = []
        var seen: Set<String> = []

        // 1. CoreWLAN saved profiles (does not require root or mutate anything)
        if let cwIface = CWWiFiClient.shared().interface(withName: interface),
           let profiles = cwIface.configuration()?.networkProfiles.array as? [CWNetworkProfile] {
            for profile in profiles {
                if let ssid = profile.ssid, !ssid.isEmpty, seen.insert(ssid).inserted {
                    ordered.append(ssid)
                }
            }
        }

        // 2. Fallback / supplement from networksetup -listpreferredwirelessnetworks (read-only)
        let res = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-listpreferredwirelessnetworks", interface])
        if res.exitCode == 0 {
            let lines = res.stdout.components(separatedBy: .newlines).dropFirst()
            for raw in lines {
                let ssid = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                if !ssid.isEmpty, seen.insert(ssid).inserted {
                    ordered.append(ssid)
                }
            }
        }

        return ordered
    }

    public static func detectPrimaryAndWiredEgress(wifiIface: String = "en0") -> (primary: String?, wired: [String], defaultRouteIfaces: Set<String>) {
        var primary: String?
        var wired: Set<String> = []
        var defaultRouteIfaces: Set<String> = []

        let scRes = CommandRunner.run("/usr/sbin/scutil", stdinText: "show State:/Network/Global/IPv4\n", timeout: 2.0)
        if scRes.exitCode == 0,
           let p = firstMatch(in: scRes.stdout, pattern: #"PrimaryInterface\s*:\s*(\S+)"#) {
            primary = p
            defaultRouteIfaces.insert(p)
            if p != wifiIface && !matches(p, pattern: #"^(?:utun|ppp|ipsec|lo|bridge)\d*$"#) {
                wired.insert(p)
            }
        }

        let rtRes = CommandRunner.run("/usr/sbin/netstat", arguments: ["-rn", "-f", "inet"], timeout: 2.0)
        if rtRes.exitCode == 0 {
            for line in rtRes.stdout.components(separatedBy: .newlines) {
                let parts = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
                if parts.count >= 4, parts[0] == "default" {
                    let flags = parts[2]
                    let netif = parts[3]
                    if flags.contains("G"),
                       !matches(netif, pattern: #"^(?:utun|ppp|ipsec|lo|bridge)\d*$"#) {
                        defaultRouteIfaces.insert(netif)
                        if netif != wifiIface {
                            wired.insert(netif)
                        }
                    }
                }
            }
        }
        return (primary, wired.sorted(), defaultRouteIfaces)
    }

    private static let ignoredPhysicalPrefixes = [
        "utun", "ppp", "ipsec", "lo", "bridge", "awdl", "llw", "nan", "vmenet", "anpi", "gif", "stf", "ap", "xhc"
    ]

    private static func isIgnoredPhysicalIface(_ dev: String) -> Bool {
        let lower = dev.lowercased()
        return ignoredPhysicalPrefixes.contains { lower.hasPrefix($0) }
    }

    public static func detectWiredAdapters(
        wifiIface: String = "en0",
        primaryInterface: String? = nil,
        defaultRouteIfaces: Set<String> = []
    ) -> [WiredAdapterInfo] {
        // 1. Parse named services in order (e.g. "(2) F50 Pro\n(Hardware Port: F50 Pro, Device: en7)")
        var serviceByDev: [String: (service: String, port: String)] = [:]
        var orderedDevs: [String] = []

        let svcRes = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-listnetworkserviceorder"], timeout: 2.0)
        if svcRes.exitCode == 0 {
            let lines = svcRes.stdout.components(separatedBy: .newlines)
            var currentService: String?
            var currentDisabled = false
            for rawLine in lines {
                let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
                if line.isEmpty {
                    currentService = nil
                    currentDisabled = false
                    continue
                }
                if let svcName = firstMatch(in: line, pattern: #"^\(\*\)\s*(.+)$"#) {
                    currentService = svcName.trimmingCharacters(in: .whitespacesAndNewlines)
                    currentDisabled = true
                } else if let svcName = firstMatch(in: line, pattern: #"^\(\d+\)\s*(.+)$"#) {
                    currentService = svcName.trimmingCharacters(in: .whitespacesAndNewlines)
                    currentDisabled = false
                } else if let svc = currentService,
                          !currentDisabled,
                          let port = firstMatch(in: line, pattern: #"Hardware Port:\s*([^,]+),\s*Device:\s*([^)]+)"#),
                          let dev = firstMatch(in: line, pattern: #"Device:\s*([^)]+)\)"#) {
                    let devClean = dev.trimmingCharacters(in: .whitespacesAndNewlines)
                    let portClean = port.trimmingCharacters(in: .whitespacesAndNewlines)
                    if devClean != wifiIface && !isIgnoredPhysicalIface(devClean)
                        && !portClean.localizedCaseInsensitiveContains("Thunderbolt Bridge")
                        && !portClean.localizedCaseInsensitiveContains("Bluetooth") {
                        serviceByDev[devClean] = (svc, portClean)
                        if !orderedDevs.contains(devClean) {
                            orderedDevs.append(devClean)
                        }
                    }
                    currentService = nil
                }
            }
        }

        // 2. Supplement with hardware ports map (in case a newly plugged USB dongle hasn't been given a service name or appears in default routes)
        var hwPortByDev: [String: String] = [:]
        let hwRes = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-listallhardwareports"], timeout: 2.0)
        if hwRes.exitCode == 0 {
            for block in hwRes.stdout.components(separatedBy: "\n\n") {
                if let port = firstMatch(in: block, pattern: #"Hardware Port:\s*(.+)"#),
                   let dev = firstMatch(in: block, pattern: #"Device:\s*(\S+)"#) {
                    let devClean = dev.trimmingCharacters(in: .whitespacesAndNewlines)
                    let portClean = port.trimmingCharacters(in: .whitespacesAndNewlines)
                    if devClean != wifiIface && !isIgnoredPhysicalIface(devClean) {
                        hwPortByDev[devClean] = portClean
                    }
                }
            }
        }

        for dev in defaultRouteIfaces where dev != wifiIface && !isIgnoredPhysicalIface(dev) {
            if !orderedDevs.contains(dev) {
                orderedDevs.append(dev)
            }
        }

        // Also check any hardware port that actually has an active IPv4 address right now
        for dev in hwPortByDev.keys.sorted() where !orderedDevs.contains(dev) {
            let ipCheck = CommandRunner.run("/usr/sbin/ipconfig", arguments: ["getifaddr", dev], timeout: 1.0)
            if ipCheck.exitCode == 0 && !ipCheck.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                orderedDevs.append(dev)
            }
        }

        var result: [WiredAdapterInfo] = []
        for dev in orderedDevs {
            let svcInfo = serviceByDev[dev]
            let hwName = svcInfo?.port ?? hwPortByDev[dev] ?? "USB/Ethernet"
            let displayName = svcInfo?.service ?? (hwName == "Ethernet Adapter" ? "USB/有线 (\(dev))" : hwName)

            var ipAddr: String?
            var routerIp: String?
            var linkUp = false

            let summaryRes = CommandRunner.run("/usr/sbin/ipconfig", arguments: ["getsummary", dev], timeout: 1.5)
            if summaryRes.exitCode == 0 && !summaryRes.stdout.isEmpty {
                if let r = firstMatch(in: summaryRes.stdout, pattern: #"(?m)^\s*Router\s*:\s*(\S+)"#) {
                    routerIp = r
                }
                if summaryRes.stdout.contains("Active : TRUE") {
                    linkUp = true
                }
            }

            let ipRes = CommandRunner.run("/usr/sbin/ipconfig", arguments: ["getifaddr", dev], timeout: 1.0)
            if ipRes.exitCode == 0 {
                let trimmedIp = ipRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedIp.isEmpty {
                    ipAddr = trimmedIp
                    linkUp = true
                }
            }

            var routerMac: String?
            if linkUp, let gwIp = routerIp, !gwIp.isEmpty {
                let escapedIp = NSRegularExpression.escapedPattern(for: gwIp)
                let escapedIf = NSRegularExpression.escapedPattern(for: dev)
                let arpRegex = "\\(" + escapedIp + "\\)\\s+at\\s+([0-9a-fA-F:]{11,17})\\s+on\\s+" + escapedIf
                var arpRes = CommandRunner.run("/usr/sbin/arp", arguments: ["-an"], timeout: 1.5)
                var mac = arpRes.exitCode == 0 ? firstMatch(in: arpRes.stdout, pattern: arpRegex) : nil
                if mac == nil {
                    _ = CommandRunner.run("/sbin/ping", arguments: ["-c", "1", "-W", "300", "-b", dev, gwIp], timeout: 1.5)
                    arpRes = CommandRunner.run("/usr/sbin/arp", arguments: ["-an"], timeout: 1.5)
                    mac = arpRes.exitCode == 0 ? firstMatch(in: arpRes.stdout, pattern: arpRegex) : nil
                }
                routerMac = mac?.lowercased()
            }

            let hasDef = (primaryInterface == dev) || defaultRouteIfaces.contains(dev)
            result.append(WiredAdapterInfo(
                name: displayName,
                interfaceName: dev,
                hardwareName: hwName,
                linkUp: linkUp,
                hasDefaultRoute: hasDef,
                ipAddress: ipAddr,
                routerIp: routerIp,
                routerMac: routerMac
            ))
        }
        return result
    }

    public static func getWifiState(interface: String = "en0", serviceName: String = "Wi-Fi") -> WifiState {
        var state = WifiState(interface: interface, serviceName: serviceName)

        let summaryRes = CommandRunner.run("/usr/sbin/ipconfig", arguments: ["getsummary", interface])
        if summaryRes.exitCode == 0, !summaryRes.stdout.isEmpty {
            if let router = firstMatch(in: summaryRes.stdout, pattern: #"(?m)^\s*Router\s*:\s*(\S+)"#) {
                state.routerIp = router
            }
            if let rawSsid = firstMatch(in: summaryRes.stdout, pattern: #"(?m)^\s*SSID\s*:\s*(.+)$"#) {
                let trimmed = rawSsid.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed == "<redacted>" {
                    state.ssidRedacted = true
                } else if !trimmed.isEmpty {
                    state.ssid = trimmed
                }
            }
        }

        // CoreWLAN live SSID fallback when location permission is granted
        if state.ssid == nil, let cwSsid = CWWiFiClient.shared().interface(withName: interface)?.ssid(), !cwSsid.isEmpty {
            state.ssid = cwSsid
            state.ssidRedacted = false
        }

        let ipRes = CommandRunner.run("/usr/sbin/ipconfig", arguments: ["getifaddr", interface])
        if ipRes.exitCode == 0, !ipRes.stdout.isEmpty {
            state.ipAddress = ipRes.stdout
            state.linkUp = true
        }

        if let routerIp = state.routerIp {
            let escapedIp = NSRegularExpression.escapedPattern(for: routerIp)
            let escapedIf = NSRegularExpression.escapedPattern(for: interface)
            let arpRegex = "\\(" + escapedIp + "\\)\\s+at\\s+([0-9a-fA-F:]{11,17})\\s+on\\s+" + escapedIf
            var arpRes = CommandRunner.run("/usr/sbin/arp", arguments: ["-an"])
            var mac = arpRes.exitCode == 0 ? firstMatch(in: arpRes.stdout, pattern: arpRegex) : nil
            if mac == nil {
                _ = CommandRunner.run("/sbin/ping", arguments: ["-c", "1", "-W", "300", "-b", interface, routerIp], timeout: 1.5)
                arpRes = CommandRunner.run("/usr/sbin/arp", arguments: ["-an"])
                mac = arpRes.exitCode == 0 ? firstMatch(in: arpRes.stdout, pattern: arpRegex) : nil
            }
            state.routerMac = mac?.lowercased()
        }

        let egress = detectPrimaryAndWiredEgress(wifiIface: interface)
        state.primaryInterface = egress.primary
        state.untrustedWiredIfaces = egress.wired
        state.wiredAdapters = detectWiredAdapters(
            wifiIface: interface,
            primaryInterface: egress.primary,
            defaultRouteIfaces: egress.defaultRouteIfaces
        )
        return state
    }

    public static func getVpnState(
        watchPorts: [Int] = [7890, 7897, 6152, 1080, 10808],
        expectedIfaces: [String] = [],
        detectMode: String = "auto"
    ) -> VpnState {
        let checkTun = detectMode == "auto" || detectMode == "tun_only"
        let checkPorts = detectMode == "auto" || detectMode == "ports_only"

        var ifaceWithIp: Set<String> = []
        var routedTuns: Set<String> = []

        if checkTun {
            let ifRes = CommandRunner.run("/sbin/ifconfig")
            if ifRes.exitCode == 0 {
                var cur: String?
                for line in ifRes.stdout.components(separatedBy: .newlines) {
                    if let hdr = firstMatch(in: line, pattern: #"^((?:utun|ppp|ipsec)\d+):"#) {
                        cur = hdr
                    } else if let first = line.first, !first.isWhitespace {
                        cur = nil
                    } else if let iface = cur, line.contains("inet ") || (line.contains("inet6 ") && !line.contains("fe80:")) {
                        ifaceWithIp.insert(iface)
                    }
                }
            }

            let rtRes = CommandRunner.run("/usr/sbin/netstat", arguments: ["-rn", "-f", "inet"])
            if rtRes.exitCode == 0 {
                let tunDests: Set<String> = [
                    "default", "0/1", "0.0.0.0/1", "128.0/1", "128.0.0.0/1",
                    "1", "2/7", "4/6", "8/5", "8/7", "16/4", "32/3", "64/2", "64/3",
                ]
                for line in rtRes.stdout.components(separatedBy: .newlines) {
                    let parts = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
                    if parts.count >= 4 {
                        let dest = parts[0]
                        let netif = parts[3]
                        if ifaceWithIp.contains(netif), tunDests.contains(dest) {
                            routedTuns.insert(netif)
                        }
                    }
                }
            }

            for exp in expectedIfaces where ifaceWithIp.contains(exp) {
                routedTuns.insert(exp)
            }
        }

        var openPorts: [Int] = []
        if checkPorts {
            let dynamicPorts = discoverDynamicLoopbackProxyPorts()
            let combinedPorts = Array(Set(watchPorts + dynamicPorts)).sorted()
            for port in combinedPorts where isLocalPortOpen(UInt16(clamping: port)) {
                openPorts.append(port)
            }
        }

        let connectedNcServices = checkTun ? connectedSystemVpnServices() : []

        let active = !routedTuns.isEmpty || !openPorts.isEmpty || !connectedNcServices.isEmpty
        var parts: [String] = []
        if !routedTuns.isEmpty {
            parts.append("TUN/VPN=\(routedTuns.sorted().joined(separator: ","))")
        }
        if !connectedNcServices.isEmpty {
            parts.append("SysVPN=\(connectedNcServices.joined(separator: ","))")
        }
        if !openPorts.isEmpty {
            parts.append("ProxyPort=\(openPorts.map(String.init).joined(separator: ","))")
        }
        let summary = parts.isEmpty ? "No active VPN/Proxy detected" : parts.joined(separator: " | ")

        return VpnState(
            active: active,
            interfaces: ifaceWithIp.sorted(),
            routedTuns: routedTuns.sorted(),
            proxyPortsOpen: openPorts,
            summary: summary
        )
    }

    /// Universally discovers any macOS system VPN / NetworkExtension service currently in (Connected) state.
    public static func connectedSystemVpnServices() -> [String] {
        let ncRes = CommandRunner.run("/usr/sbin/scutil", arguments: ["--nc", "list"], timeout: 1.5)
        guard ncRes.exitCode == 0 else { return [] }
        var services: [String] = []
        for line in ncRes.stdout.components(separatedBy: .newlines) where line.contains("(Connected)") {
            if let name = firstMatch(in: line, pattern: #""([^"]+)""#), !name.isEmpty {
                services.append(name)
            }
        }
        return Array(Set(services)).sorted()
    }

    /// Universally discovers any loopback proxy port configured in macOS System Proxy (HTTP/HTTPS/SOCKS),
    /// regardless of which VPN/proxy app set it or what custom port number it chose.
    public static func discoverDynamicLoopbackProxyPorts() -> [Int] {
        let proxyRes = CommandRunner.run("/usr/sbin/scutil", arguments: ["--proxy"], timeout: 1.5)
        guard proxyRes.exitCode == 0 else { return [] }
        let out = proxyRes.stdout
        var ports: Set<Int> = []

        func extractPort(enableKey: String, hostKey: String, portKey: String) {
            guard out.contains("\(enableKey) : 1") else { return }
            if let host = firstMatch(in: out, pattern: #"(?m)^\s*"# + hostKey + #"\s*:\s*(\S+)"#),
               host == "127.0.0.1" || host == "localhost" || host == "::1",
               let portStr = firstMatch(in: out, pattern: #"(?m)^\s*"# + portKey + #"\s*:\s*(\d+)"#),
               let port = Int(portStr), port > 0, port <= 65535 {
                ports.insert(port)
            }
        }

        extractPort(enableKey: "HTTPEnable", hostKey: "HTTPProxy", portKey: "HTTPPort")
        extractPort(enableKey: "HTTPSEnable", hostKey: "HTTPSProxy", portKey: "HTTPSPort")
        extractPort(enableKey: "SOCKSEnable", hostKey: "SOCKSProxy", portKey: "SOCKSPort")
        return ports.sorted()
    }

    public static func getDnsServers(serviceName: String = "Wi-Fi") -> [String] {
        let res = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-getdnsservers", serviceName])
        guard res.exitCode == 0, !res.stdout.contains("There aren't any DNS Servers set") else {
            return []
        }
        return res.stdout.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    public static func getIpv6Mode(serviceName: String = "Wi-Fi") -> String {
        let res = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-getinfo", serviceName])
        guard res.exitCode == 0 else { return "Unknown" }
        for line in res.stdout.components(separatedBy: .newlines) where line.hasPrefix("IPv6:") {
            return line.dropFirst("IPv6:".count).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return "Unknown"
    }

    public static func getBootId() -> String {
        let res = CommandRunner.run("/usr/sbin/sysctl", arguments: ["-n", "kern.boottime"])
        return res.exitCode == 0 && !res.stdout.isEmpty ? res.stdout : "unknown"
    }

    /// Fast check usable by root daemon to determine whether the NetLock GUI app is currently running.
    public static func isNetLockAppRunning() -> Bool {
        let res = CommandRunner.run("/usr/bin/pgrep", arguments: ["-x", "NetLockApp"], timeout: 1.0)
        return res.exitCode == 0 && !res.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// When running as root daemon, retrieves a Wi-Fi network's already-saved passphrase from macOS
    /// `/Library/Keychains/System.keychain` strictly in memory so users never have to retype passwords
    /// their Mac already knows. Never logs or persists the secret.
    private static func lookupSystemSavedWifiPassword(ssid: String) -> String? {
        guard geteuid() == 0, !ssid.isEmpty else { return nil }
        let primary = CommandRunner.run(
            "/usr/bin/security",
            arguments: ["find-generic-password", "-D", "AirPort network password", "-a", ssid, "-w", "/Library/Keychains/System.keychain"],
            timeout: 2.0
        )
        if primary.exitCode == 0 {
            let pwd = primary.stdout.trimmingCharacters(in: .newlines)
            if !pwd.isEmpty { return pwd }
        }
        let fallback = CommandRunner.run(
            "/usr/bin/security",
            arguments: ["find-generic-password", "-s", "AirPort", "-a", ssid, "-w", "/Library/Keychains/System.keychain"],
            timeout: 2.0
        )
        if fallback.exitCode == 0 {
            let pwd = fallback.stdout.trimmingCharacters(in: .newlines)
            if !pwd.isEmpty { return pwd }
        }
        return nil
    }

    public static func connectToWifi(ssid: String, interface: String = "en0", password: String? = nil) -> CommandResult {
        let effectivePassword: String? = {
            if let password, !password.isEmpty { return password }
            if geteuid() == 0 {
                return lookupSystemSavedWifiPassword(ssid: ssid)
            }
            return nil
        }()

        var coreWlanError: CommandResult?
        var scanFoundNetwork = false
        if let cwIface = CWWiFiClient.shared().interface(withName: interface) {
            if let nets = try? cwIface.scanForNetworks(withName: ssid),
               let target = nets.first {
                scanFoundNetwork = true
                do {
                    try cwIface.associate(to: target, password: effectivePassword)
                    return CommandResult(exitCode: 0, stdout: "CoreWLAN associated \(ssid)", stderr: "")
                } catch {
                    let nsErr = error as NSError
                    let errMsg = nsErr.localizedDescription
                    if effectivePassword == nil && (nsErr.code == -3900 || nsErr.code == -3903 || nsErr.code == -3905 || errMsg.localizedCaseInsensitiveContains("password") || errMsg.localizedCaseInsensitiveContains("auth")) {
                        coreWlanError = CommandResult(exitCode: Int32(nsErr.code), stdout: "", stderr: "MISSING_WIFI_PASSWORD: \(errMsg) (\(nsErr.code))")
                    } else if effectivePassword != nil {
                        coreWlanError = CommandResult(exitCode: Int32(nsErr.code), stdout: "", stderr: "AUTH_FAILED: \(errMsg) (\(nsErr.code))")
                    } else {
                        coreWlanError = CommandResult(exitCode: Int32(nsErr.code), stdout: "", stderr: errMsg)
                    }
                }
            }
        }

        // Fallback to Apple's networksetup (works even when CoreWLAN scan is redacted without Location permission)
        if let effectivePassword, !effectivePassword.isEmpty {
            let nsRes = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-setairportnetwork", interface, ssid, effectivePassword], timeout: 10.0)
            if nsRes.exitCode == 0 && !nsRes.stdout.localizedCaseInsensitiveContains("Failed") && !nsRes.stdout.localizedCaseInsensitiveContains("Could not find") {
                return nsRes
            }
            let detail = nsRes.stderr.isEmpty ? nsRes.stdout : nsRes.stderr
            if detail.localizedCaseInsensitiveContains("Could not find") {
                return CommandResult(exitCode: 2, stdout: "", stderr: "Could not find network \(ssid)")
            }
            return coreWlanError ?? CommandResult(exitCode: nsRes.exitCode == 0 ? 1 : nsRes.exitCode, stdout: "", stderr: "AUTH_FAILED: \(detail)")
        }

        if let coreWlanError {
            return coreWlanError
        }
        let nsNoPwd = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-setairportnetwork", interface, ssid], timeout: 10.0)
        if nsNoPwd.exitCode == 0 && !nsNoPwd.stdout.localizedCaseInsensitiveContains("Failed") && !nsNoPwd.stdout.localizedCaseInsensitiveContains("Could not find") {
            return nsNoPwd
        }
        let noPwdDetail = nsNoPwd.stderr.isEmpty ? nsNoPwd.stdout : nsNoPwd.stderr
        if noPwdDetail.localizedCaseInsensitiveContains("Could not find") && !scanFoundNetwork {
            return CommandResult(exitCode: 2, stdout: "", stderr: "Could not find network \(ssid)")
        }
        return CommandResult(exitCode: -3900, stdout: "", stderr: "MISSING_WIFI_PASSWORD: \(noPwdDetail)")
    }

    @MainActor
    public static func terminateActiveVpnAndProxies(watchPorts: [Int]) -> [String] {
        var stoppedNames: [String] = []

        // 1. Stop any connected macOS Network Extension / IKEv2 / WireGuard service via scutil --nc
        let ncRes = CommandRunner.run("/usr/sbin/scutil", arguments: ["--nc", "list"])
        if ncRes.exitCode == 0 {
            for line in ncRes.stdout.components(separatedBy: .newlines) where line.contains("(Connected)") {
                if let name = firstMatch(in: line, pattern: #""([^"]+)""#) {
                    _ = CommandRunner.run("/usr/sbin/scutil", arguments: ["--nc", "stop", name], timeout: 3.0)
                    stoppedNames.append(name)
                }
            }
        }

        // 2. Discover helper-owned GUI bundle IDs (e.g. com.qytapp.clients.apex.helper -> com.qytapp.clients.apex)
        //    so dual-process VPN/proxy apps (GUI + root PrivilegedHelper) exit cleanly instead of respawning their core.
        let helperOwnedBundlePrefixes = discoverActiveProxyHelperBundlePrefixes()
        let knownProxyTokens = [
            "qytapp", "apex", "clash", "mihomo", "flclash", "verge",
            "surge", "stash", "loon", "v2ray", "hiddify", "nekoray",
            "sing-box", "shadowrocket", "wireguard", "openvpn", "tailscale",
            "青云梯", "小火箭"
        ]

        let selfPid = ProcessInfo.processInfo.processIdentifier
        var handledPids: Set<pid_t> = [selfPid, 1]
        var terminatedApps: [NSRunningApplication] = []

        for app in NSWorkspace.shared.runningApplications {
            let pid = app.processIdentifier
            guard pid != selfPid, pid > 1 else { continue }
            let bundleId = (app.bundleIdentifier ?? "").lowercased()
            let appName = (app.localizedName ?? "").lowercased()
            let bundlePath = (app.bundleURL?.path ?? "").lowercased()
            if bundleId.hasPrefix("com.apple.") || bundlePath.hasPrefix("/system/") || bundleId.contains("netlock") {
                continue
            }

            let matchesHelper = helperOwnedBundlePrefixes.contains { prefix in
                !prefix.isEmpty && (bundleId == prefix || bundleId.hasPrefix(prefix + "."))
            }
            let matchesKnown = knownProxyTokens.contains { token in
                bundleId.contains(token) || appName.contains(token)
            }
            if (matchesHelper || matchesKnown), handledPids.insert(pid).inserted {
                let displayName = app.localizedName ?? bundleId
                _ = app.terminate()
                terminatedApps.append(app)
                stoppedNames.append(displayName)
            }
        }

        // 3. Universally discover exact kernel owner PIDs of active routed utun* tunnels via `netstat -anv`
        //    (works even in pure TUN mode with System Proxy OFF and unknown ports, zero hardcoded app names!)
        let activeVpn = getVpnState(watchPorts: watchPorts)
        var candidateSeedPids: [(pid: pid_t, label: String)] = []
        for utunPid in discoverRoutedUtunOwnerPids(routedTuns: activeVpn.routedTuns) {
            candidateSeedPids.append((utunPid, "VPN 隧道进程"))
        }

        // 4. Also inspect user-owned processes directly listening on watched or dynamic system proxy ports
        let effectivePorts = Array(Set(watchPorts + discoverDynamicLoopbackProxyPorts())).sorted()
        for port in effectivePorts {
            let lsofRes = CommandRunner.run("/usr/sbin/lsof", arguments: ["-nP", "-t", "-iTCP:\(port)", "-sTCP:LISTEN"], timeout: 1.5)
            guard lsofRes.exitCode == 0, !lsofRes.stdout.isEmpty else { continue }
            for line in lsofRes.stdout.components(separatedBy: .newlines) {
                guard let raw = Int32(line.trimmingCharacters(in: .whitespacesAndNewlines)),
                      raw > 1 else { continue }
                candidateSeedPids.append((pid_t(raw), "本地代理 (\(port))"))
            }
        }

        for seed in candidateSeedPids {
            var candidatePid: pid_t = seed.pid
            var targetApp: NSRunningApplication?
            for _ in 0..<4 {
                if let app = NSRunningApplication(processIdentifier: candidatePid),
                   app.processIdentifier != selfPid,
                   app.bundleURL != nil {
                    let bid = (app.bundleIdentifier ?? "").lowercased()
                    let bpath = (app.bundleURL?.path ?? "").lowercased()
                    if !bid.hasPrefix("com.apple.") && !bpath.hasPrefix("/system/") && !bid.contains("netlock") {
                        targetApp = app
                        if app.activationPolicy != .prohibited {
                            break
                        }
                    }
                }
                let ppidRes = CommandRunner.run("/bin/ps", arguments: ["-o", "ppid=", "-p", "\(candidatePid)"], timeout: 1.0)
                if let pRaw = Int32(ppidRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)), pRaw > 1 {
                    candidatePid = pid_t(pRaw)
                } else {
                    break
                }
            }
            if let app = targetApp, handledPids.insert(app.processIdentifier).inserted {
                let name = app.localizedName ?? "VPN 客户端"
                _ = app.terminate()
                terminatedApps.append(app)
                stoppedNames.append(name)
            } else if handledPids.insert(seed.pid).inserted {
                kill(seed.pid, SIGTERM)
                stoppedNames.append(seed.label)
            }
        }

        // 5. Wait briefly for GUI apps to finish graceful shutdown; force-terminate if any tray app refuses to quit
        if !terminatedApps.isEmpty {
            for _ in 0..<5 {
                if terminatedApps.allSatisfy(\.isTerminated) { break }
                Thread.sleep(forTimeInterval: 0.18)
            }
            for app in terminatedApps where !app.isTerminated {
                _ = app.forceTerminate()
            }
        }

        return Array(Set(stoppedNames)).sorted()
    }

    /// Parses `netstat -anv` kernel control sockets (`com.apple.net.utun_control`) to find the exact PID
    /// owning each active routed `utunN` interface (`unit == N + 1` in macOS XNU kernel).
    public static func parseRoutedUtunOwnerPids(netstatOutput: String, routedTuns: [String]) -> [pid_t] {
        var targetUnits: Set<Int> = []
        for iface in routedTuns where iface.hasPrefix("utun") {
            if let num = Int(iface.dropFirst("utun".count)) {
                targetUnits.insert(num + 1)
            }
        }
        guard !targetUnits.isEmpty else { return [] }

        var pids: [pid_t] = []
        var seen: Set<pid_t> = []
        for rawLine in netstatOutput.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard line.hasPrefix("kctl"), line.hasSuffix("com.apple.net.utun_control") else { continue }
            let tokens = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            guard tokens.count >= 10,
                  let unit = Int(tokens[tokens.count - 3]),
                  targetUnits.contains(unit) else {
                continue
            }
            for tok in tokens {
                guard let colonIdx = tok.lastIndex(of: ":") else { continue }
                let pidStr = String(tok[tok.index(after: colonIdx)...])
                if let pidNum = Int32(pidStr), pidNum > 1 {
                    let pid = pid_t(pidNum)
                    if seen.insert(pid).inserted {
                        pids.append(pid)
                    }
                    break
                }
            }
        }
        return pids
    }

    public static func discoverRoutedUtunOwnerPids(routedTuns: [String]) -> [pid_t] {
        guard !routedTuns.isEmpty else { return [] }
        let res = CommandRunner.run("/usr/sbin/netstat", arguments: ["-anv"], timeout: 2.0)
        guard res.exitCode == 0, !res.stdout.isEmpty else { return [] }
        return parseRoutedUtunOwnerPids(netstatOutput: res.stdout, routedTuns: routedTuns)
    }

    /// Reads running `/Library/PrivilegedHelperTools/*` processes that look like proxy/VPN helpers
    /// and derives their parent GUI app Bundle IDs (e.g., `com.qytapp.clients.apex.helper` -> `com.qytapp.clients.apex`).
    private static func discoverActiveProxyHelperBundlePrefixes() -> Set<String> {
        let psRes = CommandRunner.run("/bin/ps", arguments: ["-eo", "comm="], timeout: 1.5)
        guard psRes.exitCode == 0 else { return [] }
        let helperTokens = ["apex", "qytapp", "clash", "mihomo", "surge", "flclash", "v2ray", "sing", "hiddify", "stash", "loon", "proxy"]
        let stripSuffixes = [".proxyconfighelper", ".helper", ".service", ".daemon"]
        var prefixes: Set<String> = []
        for rawLine in psRes.stdout.components(separatedBy: .newlines) {
            let path = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard path.contains("/Library/PrivilegedHelperTools/") else { continue }
            let lowerPath = path.lowercased()
            if lowerPath.contains("netlock") { continue }
            guard helperTokens.contains(where: { lowerPath.contains($0) }) else { continue }
            var name = URL(fileURLWithPath: path).lastPathComponent.lowercased()
            for suffix in stripSuffixes where name.hasSuffix(suffix) {
                name = String(name.dropLast(suffix.count))
            }
            if !name.isEmpty {
                prefixes.insert(name)
            }
        }
        return prefixes
    }

    /// Daemon-side (root) termination of system VPN services, root-owned local proxy cores,
    /// and stale loopback system proxy flags so normal internet resumes immediately.
    public static func stopRootProxyListenersAndVpnTunnels(watchPorts: [Int], serviceName: String = "Wi-Fi") -> [String] {
        var stopped: [String] = []

        // 1. Stop any connected macOS Network Extension / IKEv2 / WireGuard service via scutil --nc
        let ncRes = CommandRunner.run("/usr/sbin/scutil", arguments: ["--nc", "list"])
        if ncRes.exitCode == 0 {
            for line in ncRes.stdout.components(separatedBy: .newlines) where line.contains("(Connected)") {
                if let name = firstMatch(in: line, pattern: #""([^"]+)""#) {
                    _ = CommandRunner.run("/usr/sbin/scutil", arguments: ["--nc", "stop", name], timeout: 3.0)
                    stopped.append(name)
                }
            }
        }

        // 2. Find and terminate non-Apple owners of active routed utun* tunnels AND active proxy ports as root,
        //    universally tracing owning `.app/Contents/MacOS/*` GUI parents (zero hardcoded VPN names)
        let selfPid = ProcessInfo.processInfo.processIdentifier
        var targetPids: [pid_t] = []
        var guiOwnerPids: [pid_t] = []
        var candidateHelpers: [pid_t] = []
        var seen: Set<pid_t> = [selfPid, 1]

        var seedTargets: [(pid: pid_t, label: String)] = []
        let activeVpn = getVpnState(watchPorts: watchPorts)
        for utunPid in discoverRoutedUtunOwnerPids(routedTuns: activeVpn.routedTuns) {
            seedTargets.append((utunPid, "TUN 隧道"))
        }

        let effectivePorts = Array(Set(watchPorts + discoverDynamicLoopbackProxyPorts())).sorted()
        for port in effectivePorts {
            let lsofRes = CommandRunner.run("/usr/sbin/lsof", arguments: ["-nP", "-t", "-iTCP:\(port)", "-sTCP:LISTEN"], timeout: 1.5)
            guard lsofRes.exitCode == 0, !lsofRes.stdout.isEmpty else { continue }
            for line in lsofRes.stdout.components(separatedBy: .newlines) {
                guard let raw = Int32(line.trimmingCharacters(in: .whitespacesAndNewlines)),
                      raw > 1 else { continue }
                seedTargets.append((pid_t(raw), "端口 \(port)"))
            }
        }

        for seed in seedTargets {
            let pid = seed.pid
            guard seen.insert(pid).inserted else { continue }

            let commRes = CommandRunner.run("/bin/ps", arguments: ["-o", "ppid=,comm=", "-p", "\(pid)"], timeout: 1.0)
            let infoLine = commRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            let lowerInfo = infoLine.lowercased()
            if lowerInfo.contains("netlock")
                || lowerInfo.contains("/system/")
                || lowerInfo.contains("/usr/libexec/")
                || lowerInfo.contains("/usr/sbin/") {
                continue
            }
            targetPids.append(pid)
            stopped.append(seed.label)

            // Walk up parent chain (up to 4 hops) to find any owning GUI .app or PrivilegedHelper
            var walkPid = pid
            for _ in 0..<4 {
                let ppRes = CommandRunner.run("/bin/ps", arguments: ["-o", "ppid=", "-p", "\(walkPid)"], timeout: 1.0)
                guard let ppRaw = Int32(ppRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)),
                      ppRaw > 1 else { break }
                let ppid = pid_t(ppRaw)
                walkPid = ppid
                let parentComm = CommandRunner.run("/bin/ps", arguments: ["-o", "comm=", "-p", "\(ppid)"], timeout: 1.0)
                    .stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                let lowerParent = parentComm.lowercased()
                if lowerParent.contains("netlock")
                    || lowerParent.contains("/system/")
                    || lowerParent.contains("/usr/") {
                    break
                }
                if lowerParent.contains(".app/contents/macos/") {
                    if seen.insert(ppid).inserted {
                        guiOwnerPids.append(ppid)
                        let appName = URL(fileURLWithPath: parentComm).lastPathComponent
                        stopped.append(appName)
                    }
                    break
                }
                if lowerParent.contains("/library/privilegedhelpertools/") {
                    if seen.insert(ppid).inserted {
                        candidateHelpers.append(ppid)
                    }
                }
            }
        }

        // Terminate owning GUI .app processes FIRST so they do not auto-respawn their proxy core
        for gpid in guiOwnerPids {
            kill(gpid, SIGTERM)
        }
        if !guiOwnerPids.isEmpty {
            Thread.sleep(forTimeInterval: 0.5)
        }

        for pid in targetPids {
            kill(pid, SIGTERM)
        }
        if !targetPids.isEmpty {
            Thread.sleep(forTimeInterval: 0.45)
            for pid in targetPids where kill(pid, 0) == 0 {
                kill(pid, SIGKILL)
            }
        }
        for gpid in guiOwnerPids where kill(gpid, 0) == 0 {
            kill(gpid, SIGKILL)
        }

        // If a privileged helper immediately respawned the proxy port, terminate the helper cleanly too
        let stillOpen = effectivePorts.contains { isLocalPortOpen(UInt16($0)) }
        if stillOpen && !candidateHelpers.isEmpty {
            for ppid in candidateHelpers {
                kill(ppid, SIGTERM)
            }
            Thread.sleep(forTimeInterval: 0.4)
            for pid in targetPids {
                kill(pid, SIGTERM)
            }
        }

        // 3. Disable any stale macOS system proxy pointing at 127.0.0.1 so browsers immediately recover normal internet
        clearStaleLoopbackSystemProxy(serviceName: serviceName)

        return Array(Set(stopped)).sorted()
    }

    private static func clearStaleLoopbackSystemProxy(serviceName: String) {
        let proxyRes = CommandRunner.run("/usr/sbin/scutil", arguments: ["--proxy"], timeout: 1.5)
        guard proxyRes.exitCode == 0 else { return }
        let out = proxyRes.stdout
        let hasLoopback = out.contains("127.0.0.1") || out.contains("localhost")
        guard hasLoopback else { return }
        if out.contains("HTTPEnable : 1") {
            _ = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-setwebproxystate", serviceName, "off"], timeout: 2.0)
        }
        if out.contains("HTTPSEnable : 1") {
            _ = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-setsecurewebproxystate", serviceName, "off"], timeout: 2.0)
        }
        if out.contains("SOCKSEnable : 1") {
            _ = CommandRunner.run("/usr/sbin/networksetup", arguments: ["-setsocksfirewallproxystate", serviceName, "off"], timeout: 2.0)
        }
    }

    private static func isLocalPortOpen(_ port: UInt16) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if res == 0 { return true }
        if errno != EINPROGRESS { return false }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pr = Darwin.poll(&pfd, 1, 150)
        guard pr > 0 else { return false }
        var err: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
        return err == 0
    }

    private static func firstMatch(in text: String, pattern: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(text.startIndex..., in: text)
        guard let m = regex.firstMatch(in: text, range: range), m.numberOfRanges > 1,
              let r = Range(m.range(at: 1), in: text) else {
            return nil
        }
        return String(text[r])
    }

    private static func matches(_ text: String, pattern: String) -> Bool {
        text.range(of: pattern, options: .regularExpression) != nil
    }
}
