// [Decision: D-NET-01 | Pitfall: P-NET-02]
// [Decision: D-NET-01 | Pitfall: P-NET-05]

import Darwin
import Foundation

public enum ProxyProtocol: String, Codable, CaseIterable, Sendable {
    case http
    case https
    case socks

    public var displayName: String {
        switch self {
        case .http: return "HTTP"
        case .https: return "HTTPS"
        case .socks: return "SOCKS"
        }
    }

    public var getFlag: String {
        switch self {
        case .http: return "-getwebproxy"
        case .https: return "-getsecurewebproxy"
        case .socks: return "-getsocksfirewallproxy"
        }
    }

    public var setStateFlag: String {
        switch self {
        case .http: return "-setwebproxystate"
        case .https: return "-setsecurewebproxystate"
        case .socks: return "-setsocksfirewallproxystate"
        }
    }

    public var setEndpointFlag: String {
        switch self {
        case .http: return "-setwebproxy"
        case .https: return "-setsecurewebproxy"
        case .socks: return "-setsocksfirewallproxy"
        }
    }
}

public struct ProxyProtocolState: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var server: String
    public var port: Int

    public init(enabled: Bool = false, server: String = "", port: Int = 0) {
        self.enabled = enabled
        self.server = server
        self.port = port
    }

    public var isLoopbackTarget: Bool {
        enabled && ProxyRecoveryManager.isLoopbackHost(server) && port > 0 && port <= 65535
    }
}

public struct ServiceNetworkBaseline: Codable, Equatable, Sendable {
    public var serviceName: String
    public var dnsServers: [String]
    public var http: ProxyProtocolState
    public var https: ProxyProtocolState
    public var socks: ProxyProtocolState

    enum CodingKeys: String, CodingKey {
        case serviceName = "service_name"
        case dnsServers = "dns_servers"
        case http
        case https
        case socks
    }

    public init(
        serviceName: String,
        dnsServers: [String] = [],
        http: ProxyProtocolState = ProxyProtocolState(),
        https: ProxyProtocolState = ProxyProtocolState(),
        socks: ProxyProtocolState = ProxyProtocolState()
    ) {
        self.serviceName = serviceName
        self.dnsServers = dnsServers
        self.http = http
        self.https = https
        self.socks = socks
    }

    public func state(for proto: ProxyProtocol) -> ProxyProtocolState {
        switch proto {
        case .http: return http
        case .https: return https
        case .socks: return socks
        }
    }
}

public struct ProxyBaselineSnapshot: Codable, Equatable, Sendable {
    public var savedAt: String
    public var services: [String: ServiceNetworkBaseline]

    enum CodingKeys: String, CodingKey {
        case savedAt = "saved_at"
        case services
    }

    public init(savedAt: String = "", services: [String: ServiceNetworkBaseline] = [:]) {
        self.savedAt = savedAt
        self.services = services
    }
}

public struct DeadProxyTarget: Equatable, Hashable, Sendable {
    public let serviceName: String
    public let proto: ProxyProtocol
    public let server: String
    public let port: Int

    public var signature: String {
        "\(serviceName)|\(proto.rawValue)|\(server.lowercased()):\(port)"
    }
}

public struct DeadDnsTarget: Equatable, Hashable, Sendable {
    public let serviceName: String
    public let servers: [String]

    public var signature: String {
        "\(serviceName)|dns|\(servers.joined(separator: ","))"
    }
}

public struct ProxyReconcileReport: Equatable, Sendable {
    public var disabledProxies: [DeadProxyTarget] = []
    public var restoredProxies: [String] = []
    public var restoredDns: [String] = []
    public var messages: [String] = []

    public var didChangeAnything: Bool {
        !disabledProxies.isEmpty || !restoredProxies.isEmpty || !restoredDns.isEmpty
    }

    public init(
        disabledProxies: [DeadProxyTarget] = [],
        restoredProxies: [String] = [],
        restoredDns: [String] = [],
        messages: [String] = []
    ) {
        self.disabledProxies = disabledProxies
        self.restoredProxies = restoredProxies
        self.restoredDns = restoredDns
        self.messages = messages
    }
}

/// Tracks consecutive dead-proxy / dead-DNS observations so transient client restarts (1-3s)
/// never trigger premature proxy cleanup.
public struct DeadProxyDebouncer: Sendable {
    public let requiredConsecutiveHits: Int
    private var consecutiveHits: [String: Int] = [:]

    public init(requiredConsecutiveHits: Int = 3) {
        self.requiredConsecutiveHits = max(1, requiredConsecutiveHits)
    }

    public var pendingCount: Int {
        consecutiveHits.count
    }

    public mutating func reset() {
        consecutiveHits.removeAll()
    }

    /// Updates hit counts for the currently observed dead signatures and returns those
    /// that have reached `requiredConsecutiveHits`. Any signature absent from `current`
    /// is immediately cleared (e.g., port came back alive or user disabled the proxy).
    public mutating func observe(deadSignatures: Set<String>) -> Set<String> {
        guard !deadSignatures.isEmpty else {
            consecutiveHits.removeAll()
            return []
        }
        var nextCounts: [String: Int] = [:]
        var ready: Set<String> = []
        for sig in deadSignatures {
            let count = (consecutiveHits[sig] ?? 0) + 1
            nextCounts[sig] = count
            if count >= requiredConsecutiveHits {
                ready.insert(sig)
            }
        }
        consecutiveHits = nextCounts
        return ready
    }
}

public enum ProxyRecoveryManager {
    public typealias CommandExec = (String, [String]) -> CommandResult
    public typealias PortAliveCheck = (Int) -> Bool
    public typealias DnsAliveCheck = () -> Bool

    public static func defaultCommandExec(_ exe: String, _ args: [String]) -> CommandResult {
        CommandRunner.run(exe, arguments: args, timeout: 2.0)
    }

    public static func isLoopbackHost(_ rawHost: String) -> Bool {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count >= 2 {
            host = String(host.dropFirst().dropLast())
        }
        return host == "127.0.0.1"
            || host == "localhost"
            || host == "::1"
            || host == "0:0:0:0:0:0:0:1"
    }

    /// Detects Mihomo/Clash/Sing-box fake-IP DNS addresses (`198.18.0.0/15`) or loopback DNS resolvers.
    public static func isFakeIpDns(_ rawServer: String) -> Bool {
        let s = rawServer.trimmingCharacters(in: .whitespacesAndNewlines)
        return s.hasPrefix("198.18.") || s.hasPrefix("198.19.")
    }

    public static func isProblematicDnsServer(_ server: String, isLocalDns53Alive: Bool, vpnActive: Bool) -> Bool {
        if isLoopbackHost(server) {
            return !isLocalDns53Alive
        }
        if isFakeIpDns(server) {
            return !vpnActive
        }
        return false
    }

    public static func hasUnhealthyDns(_ servers: [String], isLocalDns53Alive: Bool, vpnActive: Bool) -> Bool {
        servers.contains { isProblematicDnsServer($0, isLocalDns53Alive: isLocalDns53Alive, vpnActive: vpnActive) }
    }

    public static func parseNetworkServices(_ output: String) -> [String] {
        var services: [String] = []
        for rawLine in output.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            if line.hasPrefix("An asterisk") { continue }
            if line.hasPrefix("*") { continue }
            services.append(line)
        }
        return services
    }

    public static func parseProxyState(_ output: String) -> ProxyProtocolState {
        var enabled = false
        var server = ""
        var port = 0
        for rawLine in output.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if let range = line.range(of: "Enabled:", options: .caseInsensitive), line.hasPrefix("Enabled:") || line.lowercased().hasPrefix("enabled:") {
                let val = line[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                enabled = (val == "yes" || val == "1" || val == "true")
            } else if line.lowercased().hasPrefix("server:") {
                server = line.dropFirst("server:".count).trimmingCharacters(in: .whitespacesAndNewlines)
            } else if line.lowercased().hasPrefix("port:") {
                let val = line.dropFirst("port:".count).trimmingCharacters(in: .whitespacesAndNewlines)
                port = Int(val) ?? 0
            }
        }
        return ProxyProtocolState(enabled: enabled, server: server, port: port)
    }

    public static func parseDnsServers(_ output: String) -> [String] {
        if output.contains("There aren't any DNS Servers set") {
            return []
        }
        return output.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    /// Fast-path inspection of `scutil --proxy` output for any enabled loopback proxy (IPv4 or IPv6).
    public static func scutilHasEnabledLoopbackProxy(_ output: String) -> Bool {
        func enabledLoopback(enableKey: String, hostKey: String, portKey: String) -> Bool {
            guard output.range(of: #"(?m)^\s*"# + enableKey + #"\s*:\s*1\b"#, options: .regularExpression) != nil else {
                return false
            }
            guard let host = firstMatch(in: output, pattern: #"(?m)^\s*"# + hostKey + #"\s*:\s*(\S+)"#),
                  isLoopbackHost(host) else {
                return false
            }
            if let portStr = firstMatch(in: output, pattern: #"(?m)^\s*"# + portKey + #"\s*:\s*(\d+)"#),
               let port = Int(portStr), port > 0, port <= 65535 {
                return true
            }
            return false
        }

        return enabledLoopback(enableKey: "HTTPEnable", hostKey: "HTTPProxy", portKey: "HTTPPort")
            || enabledLoopback(enableKey: "HTTPSEnable", hostKey: "HTTPSProxy", portKey: "HTTPSPort")
            || enabledLoopback(enableKey: "SOCKSEnable", hostKey: "SOCKSProxy", portKey: "SOCKSPort")
    }

    public static func scutilHasEnabledLoopbackProxyLive(commandRunner: CommandExec = defaultCommandExec) -> Bool {
        let res = commandRunner("/usr/sbin/scutil", ["--proxy"])
        guard res.exitCode == 0 else { return false }
        return scutilHasEnabledLoopbackProxy(res.stdout)
    }

    public static func isPortListening(_ port: Int) -> Bool {
        guard port > 0 && port <= 65535 else { return false }
        let res = CommandRunner.run("/usr/sbin/lsof", arguments: ["-nP", "-iTCP:\(port)", "-sTCP:LISTEN", "-t"], timeout: 1.5)
        if res.exitCode == 0 {
            let hasPid = res.stdout.components(separatedBy: .newlines).contains { line in
                if let pid = Int(line.trimmingCharacters(in: .whitespacesAndNewlines)), pid > 0 {
                    return true
                }
                return false
            }
            if hasPid { return true }
        }
        // Exit code 1 with empty output is lsof's standard "nothing listening".
        // Only fall back to BSD loopback connect probes if lsof failed unexpectedly (e.g. exit > 1).
        if res.exitCode > 1 {
            return isLoopbackTcpConnectable(port: UInt16(clamping: port))
        }
        return false
    }

    public static func isDns53Listening() -> Bool {
        let tcpRes = CommandRunner.run("/usr/sbin/lsof", arguments: ["-nP", "-iTCP:53", "-sTCP:LISTEN", "-t"], timeout: 1.5)
        if tcpRes.exitCode == 0 && !tcpRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        let udpRes = CommandRunner.run("/usr/sbin/lsof", arguments: ["-nP", "-iUDP:53", "-t"], timeout: 1.5)
        if udpRes.exitCode == 0 && !udpRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return true
        }
        return false
    }

    /// Probes both IPv4 (`127.0.0.1`) and IPv6 (`::1`) loopback TCP sockets.
    public static func isLoopbackTcpConnectable(port: UInt16) -> Bool {
        if canConnectIPv4Loopback(port: port) { return true }
        return canConnectIPv6Loopback(port: port)
    }

    private static func canConnectIPv4Loopback(port: UInt16) -> Bool {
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
        guard Darwin.poll(&pfd, 1, 150) > 0 else { return false }
        var err: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
        return err == 0
    }

    private static func canConnectIPv6Loopback(port: UInt16) -> Bool {
        let fd = Darwin.socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        addr.sin6_addr = in6addr_loopback

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if res == 0 { return true }
        if errno != EINPROGRESS { return false }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard Darwin.poll(&pfd, 1, 150) > 0 else { return false }
        var err: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
        return err == 0
    }

    public static func loadBaseline(from url: URL) -> ProxyBaselineSnapshot? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(ProxyBaselineSnapshot.self, from: data)
    }

    public static func saveBaseline(_ snapshot: ProxyBaselineSnapshot, to url: URL) {
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(snapshot) {
            try? data.write(to: url, options: .atomic)
        }
    }

    /// Reads the current network service list and captures a clean pre-VPN baseline for any service
    /// that does NOT currently point to a loopback proxy or loopback/fake-IP DNS.
    @discardableResult
    public static func captureHealthyBaseline(
        baselineURL: URL,
        commandRunner: CommandExec = defaultCommandExec
    ) -> ProxyBaselineSnapshot {
        let existing = loadBaseline(from: baselineURL) ?? ProxyBaselineSnapshot()
        var merged = existing.services

        let listRes = commandRunner("/usr/sbin/networksetup", ["-listallnetworkservices"])
        guard listRes.exitCode == 0 else { return existing }
        let services = parseNetworkServices(listRes.stdout)
        var changed = false

        for service in services {
            let http = parseProxyState(commandRunner("/usr/sbin/networksetup", [ProxyProtocol.http.getFlag, service]).stdout)
            let https = parseProxyState(commandRunner("/usr/sbin/networksetup", [ProxyProtocol.https.getFlag, service]).stdout)
            let socks = parseProxyState(commandRunner("/usr/sbin/networksetup", [ProxyProtocol.socks.getFlag, service]).stdout)
            let dns = parseDnsServers(commandRunner("/usr/sbin/networksetup", ["-getdnsservers", service]).stdout)

            let hasLoopbackProxy = http.isLoopbackTarget || https.isLoopbackTarget || socks.isLoopbackTarget
            let hasLocalOrFakeDns = dns.contains { isLoopbackHost($0) || isFakeIpDns($0) }
            guard !hasLoopbackProxy && !hasLocalOrFakeDns else {
                continue
            }

            let entry = ServiceNetworkBaseline(
                serviceName: service,
                dnsServers: dns,
                http: http,
                https: https,
                socks: socks
            )
            if merged[service] != entry {
                merged[service] = entry
                changed = true
            }
        }

        let updated = ProxyBaselineSnapshot(
            savedAt: ISO8601DateFormatter().string(from: Date()),
            services: merged
        )
        if changed || !FileManager.default.fileExists(atPath: baselineURL.path) {
            saveBaseline(updated, to: baselineURL)
        }
        return updated
    }

    public static func inspectCurrentStates(
        servicesOverride: [String]? = nil,
        commandRunner: CommandExec = defaultCommandExec
    ) -> [ServiceNetworkBaseline] {
        let services: [String]
        if let servicesOverride {
            services = servicesOverride
        } else {
            let listRes = commandRunner("/usr/sbin/networksetup", ["-listallnetworkservices"])
            guard listRes.exitCode == 0 else { return [] }
            services = parseNetworkServices(listRes.stdout)
        }
        return services.map { service in
            let http = parseProxyState(commandRunner("/usr/sbin/networksetup", [ProxyProtocol.http.getFlag, service]).stdout)
            let https = parseProxyState(commandRunner("/usr/sbin/networksetup", [ProxyProtocol.https.getFlag, service]).stdout)
            let socks = parseProxyState(commandRunner("/usr/sbin/networksetup", [ProxyProtocol.socks.getFlag, service]).stdout)
            let dns = parseDnsServers(commandRunner("/usr/sbin/networksetup", ["-getdnsservers", service]).stdout)
            return ServiceNetworkBaseline(
                serviceName: service,
                dnsServers: dns,
                http: http,
                https: https,
                socks: socks
            )
        }
    }

    /// Scans all enabled macOS network services for enabled loopback proxies whose port has no listener,
    /// and loopback/fake-IP DNS entries whose resolver is dead (or orphaned after VPN exit).
    /// - When `debouncer` is non-nil, only targets confirmed dead for `requiredConsecutiveHits` cycles are cleaned.
    /// - When `restoreBaselineProxies` is true (e.g. explicit restore), non-loopback proxies from the clean
    ///   pre-VPN baseline are restored if currently disabled/overwritten.
    /// - Only the proxy state switch is turned `off` so existing Server/Port entries are preserved for reuse.
    @discardableResult
    public static func reconcile(
        baselineURL: URL? = nil,
        vpnActive: Bool,
        debouncer: inout DeadProxyDebouncer?,
        restoreBaselineProxies: Bool = false,
        preferredServices: [String]? = nil,
        commandRunner: CommandExec = defaultCommandExec,
        portAliveCheck: PortAliveCheck = isPortListening,
        dnsAliveCheck: DnsAliveCheck = isDns53Listening
    ) -> ProxyReconcileReport {
        var report = ProxyReconcileReport()
        let states = inspectCurrentStates(servicesOverride: preferredServices, commandRunner: commandRunner)
        guard !states.isEmpty else {
            debouncer?.reset()
            return report
        }

        let baseline: ProxyBaselineSnapshot? = baselineURL.flatMap { loadBaseline(from: $0) }
        var portAliveCache: [Int: Bool] = [:]
        func checkPort(_ port: Int) -> Bool {
            if let cached = portAliveCache[port] { return cached }
            let alive = portAliveCheck(port)
            portAliveCache[port] = alive
            return alive
        }

        var deadProxies: [DeadProxyTarget] = []
        var deadDnsEntries: [DeadDnsTarget] = []
        var cachedDns53Alive: Bool?

        for svc in states {
            for proto in ProxyProtocol.allCases {
                let st = svc.state(for: proto)
                if st.isLoopbackTarget && !checkPort(st.port) {
                    deadProxies.append(DeadProxyTarget(serviceName: svc.serviceName, proto: proto, server: st.server, port: st.port))
                }
            }

            if !svc.dnsServers.isEmpty {
                let hasLoopback = svc.dnsServers.contains { isLoopbackHost($0) }
                let hasFakeIp = svc.dnsServers.contains { isFakeIpDns($0) }
                var isUnhealthy = false
                if hasLoopback {
                    let alive = cachedDns53Alive ?? {
                        let v = dnsAliveCheck()
                        cachedDns53Alive = v
                        return v
                    }()
                    if !alive { isUnhealthy = true }
                }
                if hasFakeIp && !vpnActive {
                    isUnhealthy = true
                }
                if isUnhealthy {
                    deadDnsEntries.append(DeadDnsTarget(serviceName: svc.serviceName, servers: svc.dnsServers))
                }
            }
        }

        let allDeadSignatures = Set(deadProxies.map(\.signature) + deadDnsEntries.map(\.signature))
        let readySignatures: Set<String>
        if var deb = debouncer {
            readySignatures = deb.observe(deadSignatures: allDeadSignatures)
            debouncer = deb
        } else {
            readySignatures = allDeadSignatures
        }

        // Group disabled proxy actions by service for cleaner logs
        var disabledByService: [String: (protos: [String], endpoints: Set<String>)] = [:]
        for target in deadProxies where readySignatures.contains(target.signature) {
            let res = commandRunner("/usr/sbin/networksetup", [target.proto.setStateFlag, target.serviceName, "off"])
            if res.exitCode == 0 {
                report.disabledProxies.append(target)
                var bucket = disabledByService[target.serviceName] ?? ([], [])
                bucket.protos.append(target.proto.displayName)
                bucket.endpoints.insert("\(target.server):\(target.port)")
                disabledByService[target.serviceName] = bucket
            }
        }

        for svcName in disabledByService.keys.sorted() {
            guard let info = disabledByService[svcName] else { continue }
            let protoDesc = info.protos.joined(separator: "/")
            let epDesc = info.endpoints.sorted().joined(separator: ", ")
            report.messages.append("已自动关闭失效系统代理 (\(svcName): \(protoDesc) -> \(epDesc))")
        }

        // Restore dead loopback / fake-IP DNS to healthy pre-VPN baseline (or Empty / DHCP)
        for dnsTarget in deadDnsEntries where readySignatures.contains(dnsTarget.signature) {
            let baseDns = baseline?.services[dnsTarget.serviceName]?.dnsServers ?? []
            let healthyBaseDns = baseDns.filter { !isLoopbackHost($0) && !isFakeIpDns($0) }
            let args = healthyBaseDns.isEmpty ? ["Empty"] : healthyBaseDns
            let res = commandRunner("/usr/sbin/networksetup", ["-setdnsservers", dnsTarget.serviceName] + args)
            if res.exitCode == 0 {
                let targetDesc = healthyBaseDns.isEmpty ? "自动 DHCP" : healthyBaseDns.joined(separator: ", ")
                let oldDesc = dnsTarget.servers.joined(separator: ", ")
                report.restoredDns.append(dnsTarget.serviceName)
                report.messages.append("已自动恢复 DNS 设置 (\(dnsTarget.serviceName): \(oldDesc) -> \(targetDesc))")
            }
        }

        // Optional explicit baseline restore for non-loopback proxies (e.g. corporate static HTTP proxy)
        if restoreBaselineProxies, let baseline {
            for svc in states {
                guard let baseSvc = baseline.services[svc.serviceName] else { continue }
                for proto in ProxyProtocol.allCases {
                    let baseSt = baseSvc.state(for: proto)
                    guard baseSt.enabled, !baseSt.server.isEmpty, baseSt.port > 0, baseSt.port <= 65535 else { continue }
                    // Never restore a dead loopback proxy
                    if isLoopbackHost(baseSt.server) && !checkPort(baseSt.port) { continue }
                    let curSt = svc.state(for: proto)
                    if curSt == baseSt { continue }
                    let setRes = commandRunner("/usr/sbin/networksetup", [proto.setEndpointFlag, svc.serviceName, baseSt.server, "\(baseSt.port)"])
                    let onRes = commandRunner("/usr/sbin/networksetup", [proto.setStateFlag, svc.serviceName, "on"])
                    if setRes.exitCode == 0 && onRes.exitCode == 0 {
                        let desc = "\(svc.serviceName): \(proto.displayName) -> \(baseSt.server):\(baseSt.port)"
                        report.restoredProxies.append(desc)
                        report.messages.append("已从快照恢复代理设置 (\(desc))")
                    }
                }
            }
        }

        return report
    }

    @discardableResult
    public static func reconcileImmediate(
        baselineURL: URL? = nil,
        vpnActive: Bool,
        restoreBaselineProxies: Bool = false,
        preferredServices: [String]? = nil,
        commandRunner: CommandExec = defaultCommandExec,
        portAliveCheck: PortAliveCheck = isPortListening,
        dnsAliveCheck: DnsAliveCheck = isDns53Listening
    ) -> ProxyReconcileReport {
        var none: DeadProxyDebouncer? = nil
        return reconcile(
            baselineURL: baselineURL,
            vpnActive: vpnActive,
            debouncer: &none,
            restoreBaselineProxies: restoreBaselineProxies,
            preferredServices: preferredServices,
            commandRunner: commandRunner,
            portAliveCheck: portAliveCheck,
            dnsAliveCheck: dnsAliveCheck
        )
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
}
