// [Decision: D-NET-01 | Pitfall: P-NET-02]
// [Decision: D-UI-01 | Pitfall: P-UI-01]

import AppKit
import Foundation
import NetLockCore
import Observation
import SwiftUI
import UserNotifications

public enum WifiFilterOption: String, CaseIterable, Identifiable {
    case all = "全部"
    case allow = "允许"
    case block = "拦截"
    public var id: String { rawValue }
}

public enum ActiveDrawer: Equatable {
    case none
    case settings
    case logs
}

@Observable
@MainActor
public final class NetLockViewModel {
    public var config: GuardConfig
    public var status: RuntimeStatus
    public var wifiNetworks: [WifiNetworkItem] = []
    public var currentWifi: WifiState = WifiState()
    public var vpnState: VpnState = VpnState()
    public var auditRecords: [AuditRecord] = []

    public var filter: WifiFilterOption = .all
    public var searchQuery: String = ""
    public var activeDrawer: ActiveDrawer = .none
    public var toastMessage: String?
    public var customDnsText: String = "223.5.5.5, 1.1.1.1"
    public var isDemoMode: Bool = false
    public var isQuittingVpn: Bool = false
    public var connectingWifiSsid: String? = nil
    public var menuBarShowingWifiPicker: Bool = false
    public var showingBatchWifiPasswordSheet: Bool = false
    public var batchPasswordInputs: [String: String] = [:]
    public var batchPasswordVersion: Int = 0

    private var store: ConfigStore
    private let locationHelper = LocationPermissionHelper()
    private var pollTimer: Timer?
    private var pollTick: Int = 0
    private var toastTask: Task<Void, Never>?
    private var cachedPreferredNetworks: [String] = []
    private var isProbingBackground: Bool = false
    private var lastAutoReconnectAt: TimeInterval = 0
    private var manualSwitchGraceUntil: TimeInterval = 0
    private var previousUiState: ProtectionUiState = .off
    public var onRequestCloseMenuBar: (() -> Void)?

    public init(store: ConfigStore = ConfigStore(), demoState: ProtectionUiState? = nil) {
        self.store = store
        let loaded = store.loadConfig(defaultWifiIface: "en0", defaultService: "Wi-Fi")
        self.config = loaded
        self.customDnsText = loaded.lockedDns.joined(separator: ", ")
        self.status = store.loadStatus() ?? RuntimeStatus(running: false, pfMode: "OFF", updatedAt: "")

        locationHelper.onAuthorizationChanged { [weak self] in
            Task { @MainActor [weak self] in
                self?.refreshAll()
            }
        }

        if let demoState {
            applyDemoState(demoState)
        } else {
            refreshStatusQuickly()
            refreshAll()
            startPolling()
        }
    }

    public var isDaemonInstalledAndCurrent: Bool {
        if isDemoMode { return true }
        let fm = FileManager.default
        let plistInstalled = fm.fileExists(atPath: "/Library/LaunchDaemons/com.netlock.daemon.plist")
        let binInstalled = fm.fileExists(atPath: ConfigStore.daemonBinaryPath)
        return plistInstalled && binInstalled && status.running && status.daemonVersion == RuntimeStatus.currentDaemonVersion
    }

    public var daemonVersionDisplay: String {
        if isDemoMode {
            return "后台保护运行正常"
        }
        if !status.running {
            return "后台守护未开启"
        }
        if let cur = status.daemonVersion, !cur.isEmpty, cur != RuntimeStatus.currentDaemonVersion {
            return "后台守护待同步，开关一次保护即可完成更新"
        }
        return "后台保护运行正常"
    }

    public var needsFingerprintBinding: Bool {
        guard !isDemoMode, !config.allowedSsids.isEmpty else { return false }
        let wiredSet = Set(config.knownWiredNetworks)
        return config.allowedSsids.contains { !wiredSet.contains($0) && config.trustedFingerprints[$0] == nil }
    }

    public var firstUnboundAllowedSsid: String? {
        let wiredSet = Set(config.knownWiredNetworks)
        return config.allowedSsids.first { !wiredSet.contains($0) && config.trustedFingerprints[$0] == nil }
    }

    public var canBindCurrentRouter: Bool {
        let ip = currentWifi.routerIp ?? status.routerIp
        let mac = currentWifi.routerMac ?? status.routerMac
        return !(ip ?? "").isEmpty && !(mac ?? "").isEmpty
    }

    public var uiState: ProtectionUiState {
        if !status.running || status.pfMode == "OFF" {
            return .off
        }
        if status.pfMode == "LOCKDOWN" || status.pfMode == "RECONNECT_PROBE" {
            return .lockdown
        }
        if status.pfMode == "TRUSTED" {
            return .trusted
        }
        return .standby
    }

    public var isMasterSwitchOn: Bool {
        if isDemoMode { return uiState != .off }
        return config.guardEnabled && uiState != .off
    }

    public var allowedSsidsMissingPassword: [String] {
        _ = batchPasswordVersion
        if isDemoMode { return [] }
        let wiredSet = Set(config.knownWiredNetworks)
        return config.allowedSsids.filter { !wiredSet.contains($0) && !WifiCredentialStore.hasPassword(forSsid: $0) }
    }

    public func hasSavedWifiPassword(for ssid: String) -> Bool {
        _ = batchPasswordVersion
        if isDemoMode { return true }
        return WifiCredentialStore.hasPassword(forSsid: ssid)
    }

    public func openBatchWifiPasswordSheet() {
        let wiredSet = Set(config.knownWiredNetworks)
        var draft: [String: String] = [:]
        for ssid in config.allowedSsids where !wiredSet.contains(ssid) {
            draft[ssid] = ""
        }
        batchPasswordInputs = draft
        showingBatchWifiPasswordSheet = true
    }

    public func saveBatchWifiPasswords() {
        let wiredSet = Set(config.knownWiredNetworks)
        var savedCount = 0
        for ssid in config.allowedSsids where !wiredSet.contains(ssid) {
            let pwd = (batchPasswordInputs[ssid] ?? "").trimmingCharacters(in: .newlines)
            if !pwd.isEmpty {
                WifiCredentialStore.savePassword(pwd, forSsid: ssid)
                savedCount += 1
            }
        }
        batchPasswordInputs = [:]
        batchPasswordVersion += 1
        showingBatchWifiPasswordSheet = false
        if savedCount > 0 {
            showToast("已加密保存 \(savedCount) 个 Wi-Fi 密码，以后切换免密直连")
        }
    }

    public var firstAllowedSsid: String? {
        config.allowedSsids.first
    }

    public var preferredReconnectSsid: String? {
        GuardStateMachine.resolvePreferredReconnectSsid(cfg: config, status: status)
    }

    private var activeWiredAdapter: WiredAdapterInfo? {
        let adapters = !currentWifi.wiredAdapters.isEmpty ? currentWifi.wiredAdapters : (status.wiredAdapters ?? [])
        let active = adapters.filter { $0.linkUp && ($0.hasDefaultRoute || !($0.routerIp ?? "").isEmpty) }
        if let prim = active.first(where: { $0.interfaceName == (currentWifi.primaryInterface ?? status.primaryInterface) || $0.hasDefaultRoute }) {
            return prim
        }
        return active.first
    }

    public var isActiveWired: Bool {
        if status.activeIsWired == true { return true }
        if let w = activeWiredAdapter, (currentWifi.primaryInterface ?? status.primaryInterface) == w.interfaceName || !currentWifi.linkUp {
            return true
        }
        return false
    }

    public var currentNetworkDisplayName: String {
        if let w = activeWiredAdapter,
           (status.activeIsWired == true || (currentWifi.primaryInterface ?? status.primaryInterface) == w.interfaceName || !currentWifi.linkUp) {
            return w.name
        }
        if let activeName = status.activeNetworkName, !activeName.isEmpty {
            return activeName
        }
        if let ssid = currentWifi.ssid, !ssid.isEmpty, !currentWifi.ssidRedacted {
            return ssid
        }
        if let matched = status.matchedNetworkName, !matched.isEmpty {
            return matched
        }
        if let statusSsid = status.ssid, !statusSsid.isEmpty {
            return statusSsid
        }
        return "当前未识别网络"
    }

    public var menuBarWifiTitle: String {
        if let w = activeWiredAdapter,
           (status.activeIsWired == true || (currentWifi.primaryInterface ?? status.primaryInterface) == w.interfaceName || !currentWifi.linkUp) {
            return w.name
        }
        if let activeName = status.activeNetworkName, !activeName.isEmpty {
            return activeName
        }
        if let ssid = currentWifi.ssid, !ssid.isEmpty, !currentWifi.ssidRedacted {
            return ssid
        }
        if let matched = status.matchedNetworkName, !matched.isEmpty {
            return matched
        }
        if let statusSsid = status.ssid, !statusSsid.isEmpty {
            return statusSsid
        }
        if let ip = currentWifi.routerIp ?? status.routerIp, !ip.isEmpty {
            return "未知网络 (\(ip))"
        }
        return "未连接"
    }

    public var menuBarVpnSubtitle: String {
        switch uiState {
        case .trusted:
            return "已锁定保护"
        case .lockdown:
            return status.vpnActive == false ? "已断开" : "已拦截"
        case .standby:
            return config.allowedSsids.first ?? "已就绪"
        case .off:
            return vpnState.active ? "已开启 VPN" : "未开启"
        }
    }

    public var statusTitle: String {
        switch uiState {
        case .off:
            return "防跳网保护未开启"
        case .standby:
            return "待命中 · 当前未开 VPN，正常上网"
        case .trusted:
            return "已开启保护，防止误切未允许网络"
        case .lockdown:
            return "已暂停联网，防止走未允许网络"
        }
    }

    public var statusSubtitle: String {
        switch uiState {
        case .off:
            return "打开右侧开关后，一旦使用 VPN 就会自动保护"
        case .standby:
            return "正在使用「\(currentNetworkDisplayName)」；一旦检测到开启 VPN，将自动保护"
        case .trusted:
            return "当前正在用「\(currentNetworkDisplayName)」配合 VPN 安全上网"
        case .lockdown:
            if let reason = status.wifiReason, !reason.isEmpty,
               (reason.contains("当前仍连着禁止 Wi-Fi") || reason.contains("有线/USB")) {
                return reason
            }
            if needsFingerprintBinding && status.wifiOk == false && !isActiveWired {
                let target = preferredReconnectSsid ?? "允许网络"
                return "尚未记录「\(target)」的路由器指纹，请授权定位权限或点击右方「绑定当前网络」"
            }
            if let wired = status.untrustedWiredIfaces, !wired.isEmpty {
                return "检测到接入了未允许的有线或共享网络，请在下方列表设为允许或断开连接"
            }
            if status.wifiOk == true && status.vpnActive == true {
                if let reason = status.wifiReason, !reason.isEmpty {
                    return reason
                }
                return "当前保护未开启却启动了 VPN，已立即暂停联网防泄漏"
            }
            return "检测到切到了「\(currentNetworkDisplayName)」，已立即拦住不让漏流"
        }
    }

    public var filteredNetworks: [WifiNetworkItem] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return wifiNetworks.filter { item in
            let matchFilter: Bool
            switch filter {
            case .all: matchFilter = true
            case .allow: matchFilter = item.rule == .allow
            case .block: matchFilter = item.rule != .allow
            }
            let matchQuery = q.isEmpty || item.ssid.lowercased().contains(q)
            return matchFilter && matchQuery
        }
    }

    public var wifiSummaryText: String {
        let allowed = wifiNetworks.filter { $0.rule == .allow }.map(\.ssid)
        let blockedCount = wifiNetworks.filter { $0.rule != .allow }.count
        if allowed.isEmpty {
            return "允许：暂未选择 · 拦截：全部 \(blockedCount) 个网络"
        }
        let allowDesc: String
        if allowed.count == 1 {
            allowDesc = allowed[0]
        } else if allowed.count == 2 {
            allowDesc = "\(allowed[0])、\(allowed[1])"
        } else {
            allowDesc = "\(allowed[0]) 等 \(allowed.count) 个"
        }
        return "允许：\(allowDesc) · 拦截：其余 \(blockedCount) 个"
    }

    public var preferredColorScheme: ColorScheme? {
        switch config.appearance {
        case "light": return .light
        case "dark": return .dark
        default: return nil
        }
    }

    public func requestLocationPermissionIfNeeded() {
        guard !isDemoMode else { return }
        locationHelper.requestWhenNeeded()
    }

    private var didPromptLaunchSync: Bool = false

    public func startPolling() {
        syncLaunchAtBootAgent()
        ensureWatchdogAgentLoaded(forceRestart: false)
        syncHelpersOnLaunchIfNeeded()
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshRuntimeOnly()
            }
        }
    }

    public func syncLaunchAtBootAgent() {
        guard !isDemoMode else { return }
        let appPath: String = {
            let bundlePath = Bundle.main.bundleURL.path
            if bundlePath.hasPrefix("/Applications/") && bundlePath.hasSuffix(".app") {
                return bundlePath
            }
            return LoginItemManager.defaultAppPath
        }()
        _ = LoginItemManager.sync(enabled: config.launchAtBoot, appPath: appPath)
    }

    public func setLaunchAtBoot(_ enabled: Bool) {
        config.launchAtBoot = enabled
        saveSettings()
        if isDemoMode {
            showToast(enabled ? "已开启开机自启" : "已关闭开机自启")
            return
        }
        let appPath: String = {
            let bundlePath = Bundle.main.bundleURL.path
            if bundlePath.hasPrefix("/Applications/") && bundlePath.hasSuffix(".app") {
                return bundlePath
            }
            return LoginItemManager.defaultAppPath
        }()
        let ok = LoginItemManager.sync(enabled: enabled, appPath: appPath)
        if ok {
            showToast(enabled ? "已开启开机自启（重启后静默驻留菜单栏）" : "已关闭开机自启")
        } else {
            showToast("更新开机自启失败，请检查用户目录写入权限")
        }
    }

    /// Consolidates daemon + watchdog install/upgrade into a single one-time authorization on launch
    /// so every subsequent toggle, Wi-Fi switch, VPN exit, and app quit stays completely password-free.
    public func syncHelpersOnLaunchIfNeeded() {
        guard !isDemoMode, !didPromptLaunchSync else { return }
        didPromptLaunchSync = true
        if isDaemonInstalledAndCurrent {
            return
        }
        let fm = FileManager.default
        let bundledDaemon = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Helpers/com.netlock.daemon").path
        guard fm.fileExists(atPath: bundledDaemon) else { return }

        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(450))
            guard let self, !self.isDaemonInstalledAndCurrent else { return }
            let wantOff = !self.config.guardEnabled && self.status.running
            if self.runPrivilegedAction(stopDaemon: wantOff) {
                self.showToast("后台守护与看门狗已一步同步，后续操作全部免密")
            }
        }
    }

    public func ensureWatchdogAgentLoaded(forceRestart: Bool = false) {
        guard !isDemoMode else { return }
        let plistPath = "/Library/LaunchAgents/com.netlock.watchdog.plist"
        guard FileManager.default.fileExists(atPath: plistPath) else { return }
        let uid = getuid()
        Task.detached(priority: .utility) {
            let check = CommandRunner.run("/bin/launchctl", arguments: ["print", "gui/\(uid)/com.netlock.watchdog"], timeout: 1.5)
            let isHealthyRunning = check.exitCode == 0
                && check.stdout.contains("job state = running")
                && !check.stdout.contains("needs LWCR update")
                && !check.stdout.contains("EX_CONFIG")
            if !isHealthyRunning || forceRestart {
                // Full bootout + bootstrap is required on macOS 13+ BTM/LWCR whenever the binary cdhash changes;
                // kickstart -k alone leaves stale LWCR and fails repeatedly with EX_CONFIG (78).
                _ = CommandRunner.run("/bin/launchctl", arguments: ["bootout", "gui/\(uid)/com.netlock.watchdog"], timeout: 2.0)
                try? await Task.sleep(for: .milliseconds(400))
                _ = CommandRunner.run("/bin/launchctl", arguments: ["bootstrap", "gui/\(uid)", plistPath], timeout: 2.0)
            }
        }
    }

    private var isQuittingApp: Bool = false

    public func quitAppAndLinkedVpn(completion: @escaping @MainActor (Bool) -> Void) {
        if isDemoMode {
            completion(true)
            return
        }
        guard !isQuittingApp else { return }
        isQuittingApp = true
        ensureWatchdogAgentLoaded()

        let watchPorts = config.watchProxyPorts
        let expectedIfaces = config.expectedVpnIfaces
        let detectMode = config.vpnDetectMode

        Task { @MainActor [weak self] in
            guard let self else {
                completion(true)
                return
            }
            let initialVpn = await Task.detached(priority: .userInitiated) {
                NetworkInspector.getVpnState(
                    watchPorts: watchPorts,
                    expectedIfaces: expectedIfaces,
                    detectMode: detectMode
                )
            }.value

            if initialVpn.active {
                let alert = NSAlert()
                alert.messageText = "退出 NetLock 将同时关闭当前 VPN"
                alert.informativeText = "为防止退出后电脑后台切入未允许网络（如公司网、校园网或公共 Wi-Fi）导致流量泄漏，退出 NetLock 时会自动关闭当前正在运行的 VPN。确定要继续退出吗？"
                alert.alertStyle = .warning
                alert.addButton(withTitle: "退出并关闭 VPN")
                alert.addButton(withTitle: "取消")
                alert.window.level = .floating
                alert.window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

                NSRunningApplication.current.activate(options: [.activateAllWindows])
                NSApp.activate(ignoringOtherApps: true)
                let response = alert.runModal()
                guard response == .alertFirstButtonReturn else {
                    isQuittingApp = false
                    completion(false)
                    return
                }

                showToast("正在同步退出 VPN，确认安全后关闭 NetLock...")
                _ = NetworkInspector.terminateActiveVpnAndProxies(watchPorts: watchPorts)
                store.sendQuitVpnSignal()
                for _ in 0..<12 {
                    try? await Task.sleep(for: .milliseconds(250))
                    let probe = await Task.detached(priority: .userInitiated) {
                        NetworkInspector.getVpnState(
                            watchPorts: watchPorts,
                            expectedIfaces: expectedIfaces,
                            detectMode: detectMode
                        )
                    }.value
                    if !probe.active {
                        store.sendDisarmSignal()
                        break
                    }
                }
            }
            completion(true)
        }
    }

    public var onStateTransitionAlert: ((ProtectionUiState, ProtectionUiState) -> Void)?
    private var lastNotifiedUiState: ProtectionUiState?
    private var lastNotificationSentAt: TimeInterval = 0
    private var lastConfigMtime: Date?

    private func currentConfigMtime() -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: store.configURL.path)[.modificationDate]) as? Date
    }

    private func syncExternalConfigIfChanged() {
        guard !isDemoMode else { return }
        guard let diskMtime = currentConfigMtime() else { return }
        if lastConfigMtime == nil {
            lastConfigMtime = diskMtime
            return
        }
        if diskMtime != lastConfigMtime {
            let reloaded = store.loadConfig(defaultWifiIface: config.wifiIface, defaultService: config.serviceName)
            config = reloaded
            lastConfigMtime = diskMtime
        }
    }

    private func persistConfig(preserveActiveGuard: Bool = true) {
        if preserveActiveGuard && status.running && (status.pfMode == "TRUSTED" || status.pfMode == "STANDBY") {
            config.guardEnabled = true
        }
        store.saveConfig(config)
        lastConfigMtime = currentConfigMtime()
    }

    public func refreshStatusQuickly() {
        guard !isDemoMode else { return }
        syncExternalConfigIfChanged()
        if let st = store.loadStatus() {
            status = st
            if st.running && (st.pfMode == "TRUSTED" || st.pfMode == "STANDBY") && !config.guardEnabled {
                config.guardEnabled = true
            }
        }
        auditRecords = store.loadAuditRecords(limit: 80)
        rebuildNetworkList()
        notifyUiStateTransitionIfNeeded()
        triggerAutoReconnectIfNeeded()
    }

    private var pendingLockdownAlertTask: Task<Void, Never>?
    private var didAlertLockdown: Bool = false

    private func notifyUiStateTransitionIfNeeded() {
        let cur = uiState
        guard let prev = lastNotifiedUiState else {
            lastNotifiedUiState = cur
            return
        }
        guard prev != cur else { return }
        lastNotifiedUiState = cur

        if cur == .lockdown {
            pendingLockdownAlertTask?.cancel()
            pendingLockdownAlertTask = Task { @MainActor [weak self] in
                // Wait past normal 2.2s DHCP handshake so transient switches never trigger false alerts
                try? await Task.sleep(for: .milliseconds(2500))
                guard let self,
                      !Task.isCancelled,
                      self.uiState == .lockdown,
                      self.status.pfMode == "LOCKDOWN",
                      !self.didAlertLockdown else {
                    return
                }
                self.didAlertLockdown = true
                self.lastNotificationSentAt = Date().timeIntervalSince1970
                let body = self.statusSubtitle
                self.postSystemNotification(title: "NetLock · 已暂停联网防泄漏", body: body, isAlert: true)
                self.onStateTransitionAlert?(prev, .lockdown)
            }
        } else {
            pendingLockdownAlertTask?.cancel()
            pendingLockdownAlertTask = nil
            // Only send ONE recovery banner if a real lockdown alert was actually shown
            if didAlertLockdown && (cur == .trusted || cur == .standby) {
                didAlertLockdown = false
                lastNotificationSentAt = Date().timeIntervalSince1970
                let body = cur == .trusted
                    ? "已切回允许网络「\(currentNetworkDisplayName)」，VPN 防泄漏保护正常放行"
                    : "已安全退出 VPN，恢复日常普通上网"
                postSystemNotification(title: "NetLock · 已恢复安全上网", body: body, isAlert: false)
                onStateTransitionAlert?(prev, cur)
            }
        }
    }

    private func postSystemNotification(title: String, body: String, isAlert: Bool) {
        guard Bundle.main.bundleURL.pathExtension == "app",
              Bundle.main.bundleIdentifier != nil else {
            return
        }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        content.interruptionLevel = isAlert ? .timeSensitive : .active

        // Fixed coalescing identifier ensures macOS replaces any prior banner instead of stacking duplicates
        let req = UNNotificationRequest(
            identifier: "netlock.status.banner",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(req, withCompletionHandler: nil)
    }

    private func triggerAutoReconnectIfNeeded() {
        let curState = uiState
        defer { previousUiState = curState }
        guard curState == .lockdown,
              previousUiState != .lockdown,
              config.autoReconnectTrusted,
              status.wifiOk == false,
              status.vpnActive != false,
              connectingWifiSsid == nil,
              isDaemonInstalledAndCurrent,
              let target = preferredReconnectSsid else {
            return
        }
        let now = Date().timeIntervalSince1970
        guard now >= manualSwitchGraceUntil else { return }
        guard now - lastAutoReconnectAt > 12.0 else { return }
        lastAutoReconnectAt = now
        connectToWifi(ssid: target)
    }

    public func refreshRuntimeOnly() {
        guard !isDemoMode else { return }
        pollTick += 1
        refreshStatusQuickly()
        if pollTick % 2 == 0 {
            triggerBackgroundProbe(full: false)
        }
    }

    public func refreshAll() {
        guard !isDemoMode else { return }
        refreshStatusQuickly()
        triggerBackgroundProbe(full: true)
    }

    public func triggerBackgroundProbe(full: Bool) {
        guard !isDemoMode, !isProbingBackground else { return }
        isProbingBackground = true
        let curIface = config.wifiIface
        let curService = config.serviceName
        let ports = config.watchProxyPorts
        let expectedIfaces = config.expectedVpnIfaces
        let detectMode = config.vpnDetectMode

        Task.detached(priority: .utility) { [weak self] in
            var iface = curIface
            var svc = curService
            if full {
                let det = NetworkInspector.detectWifiInterface()
                iface = det.iface
                svc = det.serviceName
            }
            let wifi = NetworkInspector.getWifiState(interface: iface, serviceName: svc)
            let vpn = NetworkInspector.getVpnState(
                watchPorts: ports,
                expectedIfaces: expectedIfaces,
                detectMode: detectMode
            )
            let preferred: [String]? = full || (wifi.linkUp && !wifi.ssidRedacted)
                ? NetworkInspector.getPreferredNetworks(interface: iface)
                : nil

            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isProbingBackground = false
                if full {
                    self.config.wifiIface = iface
                    self.config.serviceName = svc
                }
                self.currentWifi = wifi
                self.vpnState = vpn
                if let preferred {
                    self.cachedPreferredNetworks = preferred
                }
                if let st = self.store.loadStatus() {
                    self.status = st
                }
                self.backfillFingerprintsFromKnownSsid()
                self.rebuildNetworkList()
                self.auditRecords = self.store.loadAuditRecords(limit: 80)
            }
        }
    }

    private func backfillFingerprintsFromKnownSsid() {
        guard !isDemoMode else { return }
        var changed = false

        if let ssid = currentWifi.ssid, !ssid.isEmpty, !currentWifi.ssidRedacted,
           let ip = currentWifi.routerIp ?? status.routerIp, !ip.isEmpty,
           let mac = (currentWifi.routerMac ?? status.routerMac)?.lowercased(), !mac.isEmpty {
            let fp = GatewayFingerprint(routerIp: ip, routerMac: mac)
            if config.allowedSsids.contains(ssid) {
                if config.trustedFingerprints[ssid] != fp {
                    config.trustedFingerprints[ssid] = fp
                    changed = true
                }
                if !config.knownWiredNetworks.contains(ssid) && config.lastTrustedSsid != ssid {
                    config.lastTrustedSsid = ssid
                    changed = true
                }
            }
            if config.blockedSsids.contains(ssid), config.blockedFingerprints[ssid] != fp {
                config.blockedFingerprints[ssid] = fp
                changed = true
            }
        }

        let wiredList = !currentWifi.wiredAdapters.isEmpty ? currentWifi.wiredAdapters : (status.wiredAdapters ?? [])
        for adapter in wiredList where adapter.linkUp {
            if let ip = adapter.routerIp, !ip.isEmpty,
               let mac = adapter.routerMac?.lowercased(), !mac.isEmpty {
                let fp = GatewayFingerprint(routerIp: ip, routerMac: mac)
                if config.allowedSsids.contains(adapter.name) {
                    if !config.knownWiredNetworks.contains(adapter.name) {
                        config.knownWiredNetworks.append(adapter.name)
                        changed = true
                    }
                    if config.trustedFingerprints[adapter.name] != fp {
                        config.trustedFingerprints[adapter.name] = fp
                        changed = true
                    }
                } else if config.blockedSsids.contains(adapter.name) {
                    if !config.knownWiredNetworks.contains(adapter.name) {
                        config.knownWiredNetworks.append(adapter.name)
                        changed = true
                    }
                    if config.blockedFingerprints[adapter.name] != fp {
                        config.blockedFingerprints[adapter.name] = fp
                        changed = true
                    }
                }
            }
        }

        if changed {
            persistConfig(preserveActiveGuard: true)
        }
    }

    public func bindCurrentRouterToAllowed(ssid: String) {
        if !isDemoMode {
            currentWifi = NetworkInspector.getWifiState(interface: config.wifiIface, serviceName: config.serviceName)
        }
        guard let ip = currentWifi.routerIp ?? status.routerIp, !ip.isEmpty,
              let mac = (currentWifi.routerMac ?? status.routerMac)?.lowercased(), !mac.isEmpty else {
            showToast("当前未获取到路由器指纹，请确认已连上 Wi-Fi")
            return
        }
        config.blockedSsids.removeAll { $0 == ssid }
        config.blockedFingerprints.removeValue(forKey: ssid)
        if !config.allowedSsids.contains(ssid) {
            config.allowedSsids.append(ssid)
        }
        config.trustedFingerprints[ssid] = GatewayFingerprint(routerIp: ip, routerMac: mac)
        if !isDemoMode {
            persistConfig(preserveActiveGuard: true)
            rebuildNetworkList()
        }
        showToast("已将当前路由器绑定为「\(ssid)」")
    }

    public func rebuildNetworkList() {
        let preferred = cachedPreferredNetworks
        let liveWired = !currentWifi.wiredAdapters.isEmpty ? currentWifi.wiredAdapters : (status.wiredAdapters ?? [])
        var wiredByName: [String: WiredAdapterInfo] = [:]
        for w in liveWired where wiredByName[w.name] == nil {
            wiredByName[w.name] = w
        }
        var wiredNamesSet = Set(config.knownWiredNetworks)
        for w in liveWired {
            wiredNamesSet.insert(w.name)
        }

        var ordered: [String] = []
        var seen: Set<String> = []

        for w in liveWired where w.linkUp && seen.insert(w.name).inserted {
            ordered.append(w.name)
        }
        if let cur = currentWifi.ssid, !cur.isEmpty, !currentWifi.ssidRedacted, seen.insert(cur).inserted {
            ordered.append(cur)
        }
        for s in config.allowedSsids where seen.insert(s).inserted {
            ordered.append(s)
        }
        for s in config.blockedSsids where seen.insert(s).inserted {
            ordered.append(s)
        }
        for w in liveWired where seen.insert(w.name).inserted {
            ordered.append(w.name)
        }
        for s in config.knownWiredNetworks where seen.insert(s).inserted {
            ordered.append(s)
        }
        for s in preferred where seen.insert(s).inserted {
            ordered.append(s)
        }

        var currentMatchName = status.matchedNetworkName ?? (currentWifi.ssidRedacted ? nil : currentWifi.ssid)
        let effIp = currentWifi.routerIp ?? status.routerIp
        let effMac = (currentWifi.routerMac ?? status.routerMac)?.lowercased()
        if currentMatchName == nil, let rIp = effIp, let rMac = effMac, !rIp.isEmpty, !rMac.isEmpty {
            for (ssid, fp) in config.trustedFingerprints.sorted(by: { $0.key < $1.key })
            where !wiredNamesSet.contains(ssid) && fp.routerIp == rIp && fp.routerMac.lowercased() == rMac {
                currentMatchName = ssid
                break
            }
            if currentMatchName == nil {
                for (ssid, fp) in config.blockedFingerprints.sorted(by: { $0.key < $1.key })
                where !wiredNamesSet.contains(ssid) && fp.routerIp == rIp && fp.routerMac.lowercased() == rMac {
                    currentMatchName = ssid
                    break
                }
            }
        }
        wifiNetworks = ordered.map { ssid in
            let rule: WifiRule
            if config.allowedSsids.contains(ssid) {
                rule = .allow
            } else if config.blockedSsids.contains(ssid) {
                rule = .block
            } else {
                rule = .none
            }
            let hasFp = config.trustedFingerprints[ssid] != nil || config.blockedFingerprints[ssid] != nil
            let isWired = wiredNamesSet.contains(ssid)
            if isWired {
                let adapter = wiredByName[ssid]
                let connected = adapter?.linkUp == true
                let isCur = connected && (
                    adapter?.hasDefaultRoute == true
                    || !(adapter?.routerIp ?? "").isEmpty
                    || (status.activeIsWired == true && status.activeNetworkName == ssid)
                )
                let sub = connected
                    ? "USB / 有线 · \(adapter?.interfaceName ?? "已连接")"
                    : (adapter != nil ? "USB / 有线 · \(adapter!.interfaceName) · 未插入" : "USB / 有线 · 未插入")
                return WifiNetworkItem(
                    ssid: ssid,
                    rule: rule,
                    isCurrent: isCur,
                    hasFingerprint: hasFp,
                    isWired: true,
                    isConnected: connected,
                    hardwareSubtitle: sub
                )
            } else {
                let isCur = (ssid == currentMatchName) || (ssid == currentWifi.ssid && !currentWifi.ssidRedacted)
                return WifiNetworkItem(
                    ssid: ssid,
                    rule: rule,
                    isCurrent: isCur,
                    hasFingerprint: hasFp,
                    isWired: false,
                    isConnected: isCur
                )
            }
        }
    }

    public func setRule(ssid: String, rule: WifiRule) {
        config.allowedSsids.removeAll { $0 == ssid }
        config.blockedSsids.removeAll { $0 == ssid }

        let wiredList = !currentWifi.wiredAdapters.isEmpty ? currentWifi.wiredAdapters : (status.wiredAdapters ?? [])
        let wiredAdapter = wiredList.first(where: { $0.name == ssid })
        let isWiredDevice = wiredAdapter != nil
            || config.knownWiredNetworks.contains(ssid)
            || wifiNetworks.first(where: { $0.ssid == ssid })?.isWired == true

        let activeRouterIp = isWiredDevice ? wiredAdapter?.routerIp : (currentWifi.routerIp ?? status.routerIp)
        let activeRouterMac = (isWiredDevice ? wiredAdapter?.routerMac : (currentWifi.routerMac ?? status.routerMac))?.lowercased()
        let liveSsidMatches = isWiredDevice
            ? (wiredAdapter?.linkUp == true)
            : (currentWifi.ssid == ssid && !currentWifi.ssidRedacted)
        let redactedMatchesCurrent = !isWiredDevice
            && currentWifi.ssidRedacted
            && wifiNetworks.first(where: { $0.ssid == ssid })?.isCurrent == true
        let isCurrentNetwork = liveSsidMatches || redactedMatchesCurrent

        if isWiredDevice && (rule == .allow || rule == .block) && !config.knownWiredNetworks.contains(ssid) {
            config.knownWiredNetworks.append(ssid)
        }

        switch rule {
        case .allow:
            config.allowedSsids.append(ssid)
            var assignedFp: GatewayFingerprint?
            if isCurrentNetwork, let ip = activeRouterIp, let mac = activeRouterMac {
                let fp = GatewayFingerprint(routerIp: ip, routerMac: mac)
                config.trustedFingerprints[ssid] = fp
                config.blockedFingerprints.removeValue(forKey: ssid)
                if !isWiredDevice {
                    config.lastTrustedSsid = ssid
                }
                assignedFp = fp
                showToast(isWiredDevice ? "已将有线/USB 网络「\(ssid)」设为允许并绑定指纹" : "已将当前网络「\(ssid)」设为允许并放行")
            } else if let oldFp = config.blockedFingerprints.removeValue(forKey: ssid) {
                config.trustedFingerprints[ssid] = oldFp
                assignedFp = oldFp
                showToast(isWiredDevice ? "已将有线/USB 网络「\(ssid)」设为允许" : "已将「\(ssid)」设为允许，可点击「切换」连接")
            } else {
                showToast(isWiredDevice ? "已将有线/USB 网络「\(ssid)」设为允许，插线即自动识别" : "已将「\(ssid)」设为允许，可点击「切换」连接")
            }
            if let fp = assignedFp {
                let macLower = fp.routerMac.lowercased()
                for (bKey, bFp) in config.blockedFingerprints where bFp.routerIp == fp.routerIp && bFp.routerMac.lowercased() == macLower {
                    config.blockedFingerprints.removeValue(forKey: bKey)
                }
            }
        case .block:
            config.blockedSsids.append(ssid)
            if isCurrentNetwork, let ip = activeRouterIp, let mac = activeRouterMac {
                config.blockedFingerprints[ssid] = GatewayFingerprint(routerIp: ip, routerMac: mac)
                config.trustedFingerprints.removeValue(forKey: ssid)
            } else if let oldFp = config.trustedFingerprints.removeValue(forKey: ssid) {
                config.blockedFingerprints[ssid] = oldFp
            }
            showToast("\(ssid)：已设为拦截")
        case .none:
            config.trustedFingerprints.removeValue(forKey: ssid)
            showToast("\(ssid)：已设为拦截")
        }

        if !isDemoMode {
            persistConfig(preserveActiveGuard: true)
            rebuildNetworkList()
        } else {
            wifiNetworks = wifiNetworks.map { item in
                guard item.ssid == ssid else { return item }
                return WifiNetworkItem(
                    ssid: item.ssid,
                    rule: rule,
                    isCurrent: item.isCurrent,
                    hasFingerprint: item.hasFingerprint,
                    isWired: item.isWired,
                    isConnected: item.isConnected,
                    hardwareSubtitle: item.hardwareSubtitle
                )
            }
        }
    }

    public func toggleMasterSwitch() {
        if isDemoMode {
            if isMasterSwitchOn {
                status = RuntimeStatus(running: false, pfMode: "OFF", updatedAt: "")
                showToast("已关闭保护并还原原有网络")
            } else {
                status = RuntimeStatus(running: true, sessionArmed: true, pfMode: "TRUSTED", wifiOk: true, vpnActive: true, matchedNetworkName: "MyRouter_5G", updatedAt: "")
                showToast("已开启防跳网保护")
            }
            return
        }

        if config.allowedSsids.isEmpty {
            showToast("请先至少将一个 Wi-Fi 设为「允许」")
            return
        }

        if isMasterSwitchOn {
            turnOffGuardAndRestore(
                alertTitle: "关闭防跳网保护将同时退出当前 VPN",
                alertBody: "为防止关闭保护后电脑在后台切入未允许网络（如公司网、校园网或公共 Wi-Fi）导致流量泄漏，关闭保护时会先同步关闭当前正在运行的 VPN，并恢复日常普通上网。",
                confirmButton: "关闭保护并退出 VPN",
                doneToast: "已关闭保护并恢复普通上网"
            )
        } else {
            backfillFingerprintsFromKnownSsid()
            config.guardEnabled = true
            persistConfig(preserveActiveGuard: false)
            if isDaemonInstalledAndCurrent {
                try? FileManager.default.removeItem(at: store.restoreFlagURL)
                waitForDaemonMode(expectOff: false)
                showToast("已开启防跳网保护")
            } else if runPrivilegedAction(stopDaemon: false) {
                if status.running && status.pfMode != "OFF" {
                    showToast("已开启防跳网保护")
                } else {
                    showToast("守护进程已就绪，正在同步保护状态...")
                }
            }
        }
    }

    private func waitForDaemonMode(expectOff: Bool) {
        for _ in 0..<8 {
            refreshRuntimeOnly()
            let isOff = !status.running || status.pfMode == "OFF"
            if isOff == expectOff {
                break
            }
            Thread.sleep(forTimeInterval: 0.15)
        }
    }

    public func setAllowed(ssid: String, allowed: Bool) {
        setRule(ssid: ssid, rule: allowed ? .allow : .block)
    }

    public func disarmSession() {
        if isDemoMode {
            status = RuntimeStatus(running: true, sessionArmed: false, pfMode: "STANDBY", wifiOk: true, vpnActive: false, matchedNetworkName: currentNetworkDisplayName, updatedAt: "")
            showToast("已退出 VPN，恢复日常上网")
            return
        }
        guard !isQuittingVpn else { return }

        if isMasterSwitchOn && status.running && status.daemonVersion != RuntimeStatus.currentDaemonVersion {
            showToast("正在同步新版后台守护，授权一次即可...")
            guard runPrivilegedAction(stopDaemon: false) else {
                showToast("后台守护尚未更新，请先授权后再退出 VPN")
                return
            }
        }

        isQuittingVpn = true
        showToast("正在关闭 VPN 与代理服务...")

        let watchPorts = config.watchProxyPorts
        let expectedIfaces = config.expectedVpnIfaces
        let detectMode = config.vpnDetectMode

        Task { @MainActor [weak self] in
            guard let self else { return }
            _ = NetworkInspector.terminateActiveVpnAndProxies(watchPorts: watchPorts)
            store.sendQuitVpnSignal()

            var vpnStopped = false
            for _ in 0..<18 {
                try? await Task.sleep(for: .milliseconds(250))
                refreshRuntimeOnly()
                let probe = await Task.detached(priority: .userInitiated) {
                    NetworkInspector.getVpnState(
                        watchPorts: watchPorts,
                        expectedIfaces: expectedIfaces,
                        detectMode: detectMode
                    )
                }.value
                if !probe.active && status.pfMode != "LOCKDOWN" {
                    vpnStopped = true
                    break
                }
                if !probe.active {
                    store.sendDisarmSignal()
                }
            }

            isQuittingVpn = false
            refreshAll()
            if vpnStopped || status.pfMode != "LOCKDOWN" {
                showToast("已确认安全退出 VPN，恢复日常上网")
            } else {
                showToast("部分 VPN 服务需在其应用内手动断开，请退出后再点一次")
            }
        }
    }

    public func reconnectAllowedWifi() {
        guard let target = preferredReconnectSsid else { return }
        connectToWifi(ssid: target)
    }

    public func connectToWifi(ssid: String, enteredPassword: String? = nil) {
        if isDemoMode {
            if !config.allowedSsids.contains(ssid) {
                setAllowed(ssid: ssid, allowed: true)
            }
            currentWifi = WifiState(interface: config.wifiIface, serviceName: config.serviceName, linkUp: true, ssid: ssid, ssidRedacted: false)
            if uiState != .off {
                status = RuntimeStatus(
                    running: true,
                    sessionArmed: status.sessionArmed,
                    pfMode: vpnState.active ? "TRUSTED" : "STANDBY",
                    wifiOk: true,
                    vpnActive: vpnState.active,
                    matchedNetworkName: ssid,
                    updatedAt: ""
                )
            }
            wifiNetworks = wifiNetworks.map { item in
                WifiNetworkItem(ssid: item.ssid, rule: item.rule, isCurrent: item.ssid == ssid, hasFingerprint: item.hasFingerprint)
            }
            showToast("已切换到「\(ssid)」")
            return
        }

        if !config.allowedSsids.contains(ssid) {
            setAllowed(ssid: ssid, allowed: true)
        }

        let guarded = isMasterSwitchOn && status.running
        if guarded && status.daemonVersion != RuntimeStatus.currentDaemonVersion {
            showToast("正在同步新版后台守护，授权一次即可...")
            guard runPrivilegedAction(stopDaemon: false),
                  status.daemonVersion == RuntimeStatus.currentDaemonVersion else {
                showToast("后台守护尚未升级完成，请先在主窗开关一次保护")
                return
            }
        }

        connectingWifiSsid = ssid
        manualSwitchGraceUntil = Date().timeIntervalSince1970 + 18.0
        showToast("正在切换到「\(ssid)」...")

        let iface = config.wifiIface
        let serviceName = config.serviceName
        let savedPwd = WifiCredentialStore.loadPassword(forSsid: ssid)
        let passwordToUse = enteredPassword ?? savedPwd
        let initialRouterIp = currentWifi.routerIp ?? status.routerIp
        let initialRouterMac = (currentWifi.routerMac ?? status.routerMac)?.lowercased()

        Task { @MainActor [weak self] in
            guard let self else { return }

            // Only try root daemon's System.keychain lookup when we don't already have a vault/entered password.
            // Never abort early on root daemon NOT_FOUND because root lacks GUI Location permission to scan SSIDs.
            var daemonAttempted = false
            var daemonResult: String? = nil
            if passwordToUse == nil && isDaemonInstalledAndCurrent {
                daemonAttempted = true
                store.sendReconnectSignal(ssid: ssid)
                for _ in 0..<18 {
                    try? await Task.sleep(for: .milliseconds(250))
                    if let res = store.readReconnectResult() {
                        daemonResult = res
                        break
                    }
                }
            }

            if daemonAttempted && daemonResult == "OK" {
                // Daemon already associated using system saved Wi-Fi credentials; wait for link & IP
            } else {
                // Direct user-side association with vault/entered password (or GUI-privileged CoreWLAN scan)
                if guarded {
                    store.sendReconnectSignal(ssid: "PROBE_ONLY")
                }
                let cmdRes: CommandResult = await Task.detached(priority: .userInitiated) {
                    if guarded {
                        try? await Task.sleep(for: .milliseconds(350))
                    }
                    return NetworkInspector.connectToWifi(ssid: ssid, interface: iface, password: passwordToUse)
                }.value

                if cmdRes.exitCode != 0 {
                    connectingWifiSsid = nil
                    manualSwitchGraceUntil = Date().timeIntervalSince1970 + 3.0
                    let errDetail = cmdRes.stderr.isEmpty ? cmdRes.stdout : cmdRes.stderr
                    let needsPwd = errDetail.contains("MISSING_WIFI_PASSWORD")
                        || errDetail.contains("AUTH_FAILED")
                        || errDetail.contains("-3900")
                        || errDetail.contains("-3905")
                    if needsPwd {
                        if enteredPassword == nil && savedPwd != nil {
                            WifiCredentialStore.deletePassword(forSsid: ssid)
                            promptForWifiPassword(ssid: ssid, errorHint: "原保存的密码未能通过验证，请重新输入「\(ssid)」的 Wi-Fi 密码。")
                        } else if enteredPassword != nil {
                            promptForWifiPassword(ssid: ssid, errorHint: "密码不正确或未能通过路由器验证，请确认后重试。")
                        } else {
                            promptForWifiPassword(ssid: ssid, errorHint: nil)
                        }
                    } else if errDetail.localizedCaseInsensitiveContains("not found") || errDetail.localizedCaseInsensitiveContains("Could not find") {
                        showToast("附近未扫描到「\(ssid)」，请确认路由器或热点已开启")
                    } else {
                        showToast("未能连上「\(ssid)」，请确认热点或 Wi-Fi 已开启且在附近")
                    }
                    refreshAll()
                    return
                }
            }

            if let enteredPassword, !enteredPassword.isEmpty {
                WifiCredentialStore.savePassword(enteredPassword, forSsid: ssid)
                batchPasswordVersion += 1
            }

            for tick in 0..<18 {
                try? await Task.sleep(for: .milliseconds(450))
                let probedWifi = await Task.detached(priority: .utility) {
                    NetworkInspector.getWifiState(interface: iface, serviceName: serviceName)
                }.value
                currentWifi = probedWifi
                if let st = store.loadStatus() {
                    status = st
                }

                let liveIp = probedWifi.routerIp ?? status.routerIp
                let liveMac = (probedWifi.routerMac ?? status.routerMac)?.lowercased()
                let gatewayReady = probedWifi.linkUp && !(liveIp ?? "").isEmpty && !(liveMac ?? "").isEmpty
                let ssidConfirmed = (!probedWifi.ssidRedacted && probedWifi.ssid == ssid && probedWifi.linkUp)
                    || (status.matchedNetworkName == ssid && probedWifi.linkUp)
                let gatewayChanged = gatewayReady && (liveIp != initialRouterIp || liveMac != initialRouterMac)
                let settledWithRedacted = gatewayReady && probedWifi.ssidRedacted && (gatewayChanged || tick >= 4)

                if ssidConfirmed || settledWithRedacted {
                    if let ip = liveIp, !ip.isEmpty, let mac = liveMac, !mac.isEmpty {
                        let fp = GatewayFingerprint(routerIp: ip, routerMac: mac)
                        config.trustedFingerprints[ssid] = fp
                        config.blockedFingerprints.removeValue(forKey: ssid)
                        for (bKey, bFp) in config.blockedFingerprints where bFp.routerIp == ip && bFp.routerMac.lowercased() == mac {
                            config.blockedFingerprints.removeValue(forKey: bKey)
                        }
                        config.lastTrustedSsid = ssid
                        persistConfig(preserveActiveGuard: true)
                    } else {
                        backfillFingerprintsFromKnownSsid()
                    }
                    rebuildNetworkList()
                    connectingWifiSsid = nil
                    manualSwitchGraceUntil = Date().timeIntervalSince1970 + 8.0
                    showToast("已切换到「\(ssid)」")
                    return
                }
            }

            connectingWifiSsid = nil
            manualSwitchGraceUntil = Date().timeIntervalSince1970 + 6.0
            refreshAll()
            showToast("已发起切换，请稍候等待网络就绪")
        }
    }

    private func promptForWifiPassword(ssid: String, errorHint: String?) {
        onRequestCloseMenuBar?()
        NSRunningApplication.current.activate(options: [.activateAllWindows])
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = "首次切回需输入「\(ssid)」密码"
        alert.informativeText = errorHint
            ?? "受 macOS 安全限制，第三方应用无法直接读取系统内置 Wi-Fi 密码。输入一次后将采用硬件加密保存在您本机，以后点「切回」、自动回连或升级软件均可免密直连，不再弹窗询问。"
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = "请输入 Wi-Fi 密码"
        alert.accessoryView = field
        alert.addButton(withTitle: "连接并记住")
        alert.addButton(withTitle: "打开系统 Wi-Fi 设置")
        alert.addButton(withTitle: "取消")
        alert.window.level = .floating
        alert.window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        alert.window.initialFirstResponder = field
        let response = alert.runModal()
        if response == .alertFirstButtonReturn {
            let pwd = field.stringValue
            guard !pwd.isEmpty else {
                showToast("未输入密码，已取消切换")
                return
            }
            connectToWifi(ssid: ssid, enteredPassword: pwd)
        } else if response == .alertSecondButtonReturn {
            if let url = URL(string: "x-apple.systempreferences:com.apple.wifi-settings-extension") {
                NSWorkspace.shared.open(url)
            }
            showToast("请在系统 Wi-Fi 设置中切换至「\(ssid)」")
        }
    }

    public func restoreDefaults() {
        if isDemoMode {
            status = RuntimeStatus(running: false, pfMode: "OFF", updatedAt: "")
            showToast("已恢复电脑默认网络设置")
            return
        }
        turnOffGuardAndRestore(
            alertTitle: "恢复默认将关闭保护并同步退出当前 VPN",
            alertBody: "「恢复默认」用于一键撤销 NetLock 的全部网络保护并还原电脑默认上网设置。为防止关闭保护后流量误入未允许网络导致泄漏，将先退出当前正在运行的 VPN，再彻底恢复普通上网。",
            confirmButton: "恢复默认并关闭 VPN",
            doneToast: "已退出 VPN 并恢复电脑默认网络设置"
        )
    }

    private func turnOffGuardAndRestore(
        alertTitle: String,
        alertBody: String,
        confirmButton: String,
        doneToast: String
    ) {
        let watchPorts = config.watchProxyPorts
        let expectedIfaces = config.expectedVpnIfaces
        let detectMode = config.vpnDetectMode

        Task { @MainActor [weak self] in
            guard let self else { return }
            let liveVpn = await Task.detached(priority: .userInitiated) {
                NetworkInspector.getVpnState(
                    watchPorts: watchPorts,
                    expectedIfaces: expectedIfaces,
                    detectMode: detectMode
                )
            }.value

            if liveVpn.active {
                let alert = NSAlert()
                alert.messageText = alertTitle
                alert.informativeText = alertBody
                alert.alertStyle = .warning
                alert.addButton(withTitle: confirmButton)
                alert.addButton(withTitle: "取消")
                alert.window.level = .floating
                alert.window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

                NSRunningApplication.current.activate(options: [.activateAllWindows])
                NSApp.activate(ignoringOtherApps: true)
                guard alert.runModal() == .alertFirstButtonReturn else {
                    return
                }

                showToast("正在关闭 VPN 并还原电脑默认网络...")
                _ = NetworkInspector.terminateActiveVpnAndProxies(watchPorts: watchPorts)
                store.sendQuitVpnSignal()
                for _ in 0..<14 {
                    try? await Task.sleep(for: .milliseconds(250))
                    let probe = await Task.detached(priority: .userInitiated) {
                        NetworkInspector.getVpnState(
                            watchPorts: watchPorts,
                            expectedIfaces: expectedIfaces,
                            detectMode: detectMode
                        )
                    }.value
                    if !probe.active {
                        break
                    }
                }
            }

            config.guardEnabled = false
            persistConfig(preserveActiveGuard: false)
            if isDaemonInstalledAndCurrent {
                store.sendRestoreSignal()
                waitForDaemonMode(expectOff: true)
                showToast(liveVpn.active ? doneToast : "已关闭保护并恢复电脑默认网络设置")
            } else if runPrivilegedAction(stopDaemon: true) {
                showToast(liveVpn.active ? doneToast : "已关闭保护并恢复电脑默认网络设置")
            }
            refreshAll()
        }
    }

    public func saveSettings() {
        let parsedDns = customDnsText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if !parsedDns.isEmpty {
            config.lockedDns = parsedDns
        }
        if !isDemoMode {
            persistConfig(preserveActiveGuard: true)
        }
    }

    public func exportLogs() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "NetLock-安全记录.log"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            let content = auditRecords.map { "[\($0.ts)] \($0.message)" }.joined(separator: "\n")
            do {
                try content.write(to: url, atomically: true, encoding: .utf8)
                showToast("已导出记录文件")
            } catch {
                showToast("导出失败：\(error.localizedDescription)")
            }
        }
    }

    public func showToast(_ message: String) {
        toastMessage = message
        toastTask?.cancel()
        toastTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.0))
            guard !Task.isCancelled else { return }
            self?.toastMessage = nil
        }
    }

    @discardableResult
    private func runPrivilegedAction(stopDaemon: Bool) -> Bool {
        let fm = FileManager.default
        let plistPath = "/Library/LaunchDaemons/com.netlock.daemon.plist"
        let daemonBin = ConfigStore.daemonBinaryPath
        let supportDir = ConfigStore.systemSupportDir.path
        let helpersDir = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers", isDirectory: true)
        let bundledDaemon = helpersDir.appendingPathComponent("com.netlock.daemon").path
        let bundledWatchdog = helpersDir.appendingPathComponent("com.netlock.watchdog").path
        let bundledDaemonPlist = helpersDir.appendingPathComponent("com.netlock.daemon.plist").path
        let bundledWatchdogPlist = helpersDir.appendingPathComponent("com.netlock.watchdog.plist").path

        let shellCmd: String
        let helperMatchesBundle = !fm.fileExists(atPath: bundledDaemon)
            || fm.contentsEqual(atPath: daemonBin, andPath: bundledDaemon)

        if helperMatchesBundle && fm.fileExists(atPath: plistPath) && fm.fileExists(atPath: daemonBin) {
            if stopDaemon {
                shellCmd = "launchctl bootout system/com.netlock.daemon 2>/dev/null || true; sleep 0.5; '\(daemonBin)' --root '\(supportDir)' --restore"
            } else {
                shellCmd = "cp -f '\(store.configURL.path)' '\(supportDir)/config.json' 2>/dev/null || true; chown root:admin '\(supportDir)/config.json' 2>/dev/null || true; chmod 664 '\(supportDir)/config.json' 2>/dev/null || true; launchctl bootstrap system '\(plistPath)' 2>/dev/null || launchctl kickstart -k system/com.netlock.daemon"
            }
        } else if fm.fileExists(atPath: bundledDaemon) && fm.fileExists(atPath: bundledDaemonPlist) {
            // One-time install or upgrade of bundled privileged helper + launchd daemon (works for both ON and OFF!)
            let copyConfigCmd = "[ '\(store.configURL.path)' = '\(supportDir)/config.json' ] || cp -f '\(store.configURL.path)' '\(supportDir)/config.json'"
            var cmds = [
                "mkdir -p '\(supportDir)/.state' /Library/PrivilegedHelperTools",
                copyConfigCmd,
                "chown -R root:admin '\(supportDir)' && chmod 775 '\(supportDir)' '\(supportDir)/.state' && chmod 664 '\(supportDir)/config.json'",
                "install -o root -g wheel -m 0755 '\(bundledDaemon)' '\(daemonBin)'",
                "install -o root -g wheel -m 0755 '\(bundledWatchdog)' '/Library/PrivilegedHelperTools/com.netlock.watchdog'",
                "codesign --force --sign - --identifier com.netlock.daemon '\(daemonBin)'",
                "codesign --force --sign - --identifier com.netlock.watchdog '/Library/PrivilegedHelperTools/com.netlock.watchdog'",
                "launchctl bootout system/com.netlock.daemon 2>/dev/null || true",
                "for i in 1 2 3 4 5; do launchctl print system/com.netlock.daemon >/dev/null 2>&1 || break; sleep 0.2; done",
                "install -o root -g wheel -m 0644 '\(bundledDaemonPlist)' '\(plistPath)'",
                "install -o root -g wheel -m 0644 '\(bundledWatchdogPlist)' '/Library/LaunchAgents/com.netlock.watchdog.plist'",
            ]
            if stopDaemon {
                cmds.append("('\(daemonBin)' --root '\(supportDir)' --restore || true)")
                cmds.append("launchctl bootstrap system '\(plistPath)'")
            } else {
                cmds.append("launchctl bootstrap system '\(plistPath)'")
            }
            shellCmd = cmds.joined(separator: " && ")
        } else if fm.fileExists(atPath: store.rootDir.appendingPathComponent("campus_guard.py").path) {
            let pyScript = store.rootDir.appendingPathComponent("campus_guard.py").path
            if stopDaemon {
                shellCmd = "/usr/bin/python3 '\(pyScript)' stop"
            } else {
                shellCmd = "nohup /usr/bin/python3 '\(pyScript)' guard >/dev/null 2>&1 &"
            }
        } else {
            showToast("未找到内置守护组件，请重新打包 NetLock.app")
            return false
        }

        let escaped = shellCmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let appleScript = "do shell script \"\(escaped)\" with administrator privileges"
        let res = CommandRunner.run("/usr/bin/osascript", arguments: ["-e", appleScript], timeout: 30.0)
        if res.exitCode != 0 {
            if res.stderr.contains("User canceled") || res.stderr.contains("-128") {
                showToast(stopDaemon ? "已取消管理员授权，保护保持开启" : "已取消管理员授权，保护尚未开启")
            } else {
                showToast(stopDaemon ? "未能关闭保护，请检查管理员授权" : "未能启动系统守护，请检查管理员授权")
            }
            return false
        }

        if fm.fileExists(atPath: daemonBin) && store.rootDir != ConfigStore.systemSupportDir {
            store = ConfigStore(rootDir: ConfigStore.systemSupportDir)
            persistConfig(preserveActiveGuard: false)
        }
        for _ in 0..<8 {
            refreshRuntimeOnly()
            let isOff = !status.running || status.pfMode == "OFF"
            if isOff == stopDaemon {
                break
            }
            Thread.sleep(forTimeInterval: 0.2)
        }
        ensureWatchdogAgentLoaded(forceRestart: true)
        return true
    }

    private func applyDemoState(_ demo: ProtectionUiState) {
        isDemoMode = true
        config = GuardConfig(
            allowedSsids: ["MyRouter_5G"],
            blockedSsids: ["Corp-WiFi", "Campus-5G"],
            trustedFingerprints: ["MyRouter_5G": GatewayFingerprint(routerIp: "192.168.0.1", routerMac: "02:00:00:00:00:01")],
            blockedFingerprints: ["Corp-WiFi": GatewayFingerprint(routerIp: "192.168.31.1", routerMac: "02:00:00:00:00:02")]
        )
        let curName: String
        switch demo {
        case .off:
            curName = "MyRouter_5G"
            status = RuntimeStatus(running: false, pfMode: "OFF", updatedAt: "2026-12-16 20:15:00")
        case .standby:
            curName = "Corp-WiFi"
            status = RuntimeStatus(running: true, sessionArmed: false, pfMode: "STANDBY", wifiOk: false, vpnActive: false, matchedNetworkName: "Corp-WiFi", updatedAt: "2026-12-16 20:15:00")
        case .trusted:
            curName = "MyRouter_5G"
            status = RuntimeStatus(running: true, sessionArmed: true, pfMode: "TRUSTED", wifiOk: true, vpnActive: true, matchedNetworkName: "MyRouter_5G", updatedAt: "2026-12-16 20:15:00")
        case .lockdown:
            curName = "Corp-WiFi"
            status = RuntimeStatus(running: true, sessionArmed: true, pfMode: "LOCKDOWN", wifiOk: false, vpnActive: true, matchedNetworkName: "Corp-WiFi", updatedAt: "2026-12-16 20:15:00")
        }
        currentWifi = WifiState(linkUp: true, ssid: curName, ssidRedacted: false)
        wifiNetworks = [
            WifiNetworkItem(ssid: "MyRouter_5G", rule: .allow, isCurrent: curName == "MyRouter_5G", hasFingerprint: true),
            WifiNetworkItem(ssid: "Corp-WiFi", rule: .block, isCurrent: curName == "Corp-WiFi", hasFingerprint: true),
            WifiNetworkItem(ssid: "Campus-5G", rule: .block, isCurrent: false, hasFingerprint: false),
            WifiNetworkItem(ssid: "Personal-Hotspot", rule: .none, isCurrent: false, hasFingerprint: false),
            WifiNetworkItem(ssid: "Guest-WiFi", rule: .none, isCurrent: false, hasFingerprint: false),
            WifiNetworkItem(ssid: "Travel-Router", rule: .none, isCurrent: false, hasFingerprint: false),
        ]
        auditRecords = [
            AuditRecord(ts: "2026-12-16 20:15:00", level: "info", message: "已开启防跳网保护（当前允许 MyRouter_5G）"),
            AuditRecord(ts: "2026-12-16 20:14:58", level: "info", message: "已备份当前网络设置快照（关闭保护时自动还原）"),
        ]
    }
}
