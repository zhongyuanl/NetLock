// [Decision: D-NET-01 | Pitfall: P-NET-02]
// [Decision: D-NET-01 | Pitfall: P-MAC-01]
// [Decision: D-NET-01 | Pitfall: P-NET-06]

import Foundation
import NetLockCore

private final class SessionFile: Codable {
    let bootId: String
    let sessionArmed: Bool
    init(bootId: String, sessionArmed: Bool) {
        self.bootId = bootId
        self.sessionArmed = sessionArmed
    }
}

private final class DaemonController: @unchecked Sendable {
    private let store: ConfigStore
    private let testDuration: TimeInterval?
    private let condition = NSCondition()
    private var stopRequested = false
    private var pendingPreLock = false
    private var currentPfMode: PfMode = .lockdown
    private var wifiIface: String = "en0"
    private var serviceName: String = "Wi-Fi"
    private var sessionArmed = false
    private var wakeGuardEnabled = true
    private var lastTrustedSsid: String? = nil
    private var lastAppliedTrustedPhys: [String] = []
    private var deadProxyDebouncer: DeadProxyDebouncer? = DeadProxyDebouncer(requiredConsecutiveHits: 3)
    private var appMissingDebouncer = ConsecutiveConditionDebouncer(requiredConsecutiveHits: 3)
    private var lastProxyHealCheckUptime: TimeInterval = 0
    private var lastFullProxyScanUptime: TimeInterval = 0
    private var lastBaselineCaptureUptime: TimeInterval = 0

    init(store: ConfigStore, testDuration: TimeInterval?) {
        self.store = store
        self.testDuration = testDuration
    }

    func requestStop() {
        condition.lock()
        stopRequested = true
        condition.signal()
        condition.unlock()
    }

    func handleEvent(_ event: NetEvent) {
        condition.lock()
        if event.requirePreLock {
            pendingPreLock = true
            if sessionArmed && wakeGuardEnabled && currentPfMode != .lockdown {
                _ = PfAnchorManager.applyMode(.lockdown, wifiIface: wifiIface)
                currentPfMode = .lockdown
                store.appendLog("事件触发 (\(event.kind.rawValue): \(event.detail))，立即先落锁 (LOCKDOWN)", level: "warn")
            }
        }
        condition.signal()
        condition.unlock()
    }

    private func loadPersistedSession() -> Bool {
        guard let data = try? Data(contentsOf: store.sessionURL),
              let saved = try? JSONDecoder().decode(SessionFile.self, from: data) else {
            return false
        }
        return saved.bootId == NetworkInspector.getBootId() && saved.sessionArmed
    }

    private func savePersistedSession(_ armed: Bool) {
        store.ensureStateDir()
        let obj = SessionFile(bootId: NetworkInspector.getBootId(), sessionArmed: armed)
        if let data = try? JSONEncoder().encode(obj) {
            try? data.write(to: store.sessionURL, options: .atomic)
        }
    }

    func run() -> Int32 {
        guard geteuid() == 0 else {
            fputs("错误: NetLockDaemon 必须以 root 权限运行。\n", stderr)
            return 1
        }

        let detected = NetworkInspector.detectWifiInterface()
        var cfg = store.loadConfig(defaultWifiIface: detected.iface, defaultService: detected.serviceName)
        wifiIface = cfg.wifiIface
        serviceName = cfg.serviceName
        wakeGuardEnabled = cfg.wakeGuard
        lastTrustedSsid = cfg.lastTrustedSsid

        store.ensureStateDir()
        try? "\(ProcessInfo.processInfo.processIdentifier)".write(to: store.pidURL, atomically: true, encoding: .utf8)
        try? FileManager.default.removeItem(at: store.disarmFlagURL)
        try? FileManager.default.removeItem(at: store.reconnectFlagURL)
        try? FileManager.default.removeItem(at: store.restoreFlagURL)
        try? FileManager.default.removeItem(at: store.quitVpnFlagURL)

        if cfg.guardEnabled {
            _ = SnapshotManager.saveIfNeeded(snapshotURL: store.snapshotURL, wifiIface: wifiIface, serviceName: serviceName)
            sessionArmed = loadPersistedSession()
            currentPfMode = .lockdown
            let (bootOk, bootMsg) = PfAnchorManager.applyMode(.lockdown, wifiIface: wifiIface, initialLoad: true)
            guard bootOk else {
                store.appendLog("启动失败，无法加载 PF 保护锚点: \(bootMsg)", level: "error")
                return 1
            }
            SnapshotManager.applyHardening(cfg: cfg, serviceName: serviceName)
        } else {
            sessionArmed = false
            savePersistedSession(false)
            currentPfMode = .off
            _ = PfAnchorManager.restoreDefault()
            if FileManager.default.fileExists(atPath: store.snapshotURL.path) {
                SnapshotManager.restore(snapshotURL: store.snapshotURL)
            }
            let initVpn = NetworkInspector.getVpnState(
                watchPorts: cfg.watchProxyPorts,
                expectedIfaces: cfg.expectedVpnIfaces,
                detectMode: cfg.vpnDetectMode
            )
            let exitReport = ProxyRecoveryManager.reconcileImmediate(
                baselineURL: store.proxyBaselineURL,
                vpnActive: initVpn.active,
                restoreBaselineProxies: !initVpn.active
            )
            for msg in exitReport.messages {
                store.appendLog(msg)
            }
        }

        let monitor = NativeEventMonitor { [weak self] ev in
            self?.handleEvent(ev)
        }
        monitor.start()
        store.appendLog(cfg.guardEnabled
            ? "NetLock 特权守护已启动（Fail-Closed 初始落锁；CWEventDelegate + SCDynamicStore + 休眠监听就绪）"
            : "NetLock 特权守护已常驻待命（当前开关关闭，随时免密切入保护）")

        let startMono = ProcessInfo.processInfo.systemUptime
        var prevWall = Date().timeIntervalSince1970
        var prevMono = startMono

        defer {
            monitor.stop()
            store.appendLog("正在退出 NetLock 守护并无损还原系统网络...")
            let (ok, msg) = PfAnchorManager.restoreDefault()
            store.appendLog(ok ? msg : "PF 还原异常: \(msg)")
            if FileManager.default.fileExists(atPath: store.snapshotURL.path) {
                SnapshotManager.restore(snapshotURL: store.snapshotURL)
            }
            let deferReport = ProxyRecoveryManager.reconcileImmediate(
                baselineURL: store.proxyBaselineURL,
                vpnActive: false,
                restoreBaselineProxies: true
            )
            for msg in deferReport.messages {
                store.appendLog(msg)
            }
            savePersistedSession(false)
            let nowStr = Self.nowString()
            store.writeStatus(RuntimeStatus(running: false, daemonVersion: RuntimeStatus.currentDaemonVersion, pfMode: "OFF", updatedAt: nowStr))
            try? FileManager.default.removeItem(at: store.pidURL)
            store.appendLog("NetLock 守护已安全退出。")
        }

        var lastProbeUptime: TimeInterval = 0
        var shouldContinue = true
        while shouldContinue {
            autoreleasepool {
                condition.lock()
                let shouldStop = stopRequested
                let preLockFlag = pendingPreLock
                pendingPreLock = false
                condition.unlock()

                if shouldStop {
                    shouldContinue = false
                    return
                }
                if let limit = testDuration, (ProcessInfo.processInfo.systemUptime - startMono) >= limit {
                    store.appendLog("已达到安全测试时限 (\(Int(limit)) 秒)，自动触发无损回滚...")
                    shouldContinue = false
                    return
                }

                if FileManager.default.fileExists(atPath: store.configURL.path) {
                    cfg = store.loadConfig(defaultWifiIface: wifiIface, defaultService: serviceName)
                    wifiIface = cfg.wifiIface
                    serviceName = cfg.serviceName
                    wakeGuardEnabled = cfg.wakeGuard
                }

                let restoreRequested = FileManager.default.fileExists(atPath: store.restoreFlagURL.path)
                if restoreRequested {
                    try? FileManager.default.removeItem(at: store.restoreFlagURL)
                }

                // Always honor quit_vpn.flag even when NetLock.app is closed or guardEnabled is false
                // (e.g., user clicked "关闭当前 VPN 并恢复上网" in Watchdog alert).
                if FileManager.default.fileExists(atPath: store.quitVpnFlagURL.path) {
                    try? FileManager.default.removeItem(at: store.quitVpnFlagURL)
                    let stopped = NetworkInspector.stopRootProxyListenersAndVpnTunnels(watchPorts: cfg.watchProxyPorts, serviceName: serviceName)
                    if !stopped.isEmpty {
                        store.appendLog("已由守护权限停止 VPN/代理通道 (\(stopped.joined(separator: ", ")))")
                    }
                    for _ in 0..<8 {
                        let checkVpn = NetworkInspector.getVpnState(
                            watchPorts: cfg.watchProxyPorts,
                            expectedIfaces: cfg.expectedVpnIfaces,
                            detectMode: cfg.vpnDetectMode
                        )
                        if !checkVpn.active { break }
                        Thread.sleep(forTimeInterval: 0.25)
                    }
                    let finalVpn = NetworkInspector.getVpnState(
                        watchPorts: cfg.watchProxyPorts,
                        expectedIfaces: cfg.expectedVpnIfaces,
                        detectMode: cfg.vpnDetectMode
                    )
                    if !finalVpn.active {
                        sessionArmed = false
                        savePersistedSession(false)
                        let cleanReport = ProxyRecoveryManager.reconcileImmediate(
                            baselineURL: store.proxyBaselineURL,
                            vpnActive: false,
                            restoreBaselineProxies: false
                        )
                        deadProxyDebouncer?.reset()
                        for msg in cleanReport.messages {
                            store.appendLog(msg)
                        }
                        if cleanReport.didChangeAnything {
                            lastBaselineCaptureUptime = 0
                        }
                        store.appendLog("已确认 VPN/代理完全退出，自动解除本轮锁定并恢复正常上网")
                    } else {
                        store.appendLog("请求退出 VPN 后仍检测到隧道在线 (\(finalVpn.summary))，保持拦截防泄漏", level: "warn")
                    }
                }

                let appRunningNow = NetworkInspector.isNetLockAppRunning()
                let appConfirmedMissing = appMissingDebouncer.record(!appRunningNow)
                let unprotectedMode = !cfg.guardEnabled || appConfirmedMissing

                if restoreRequested || !cfg.guardEnabled {
                    if !restoreRequested && FileManager.default.fileExists(atPath: store.reconnectFlagURL.path) {
                        let req = (try? String(contentsOf: store.reconnectFlagURL, encoding: .utf8))?
                            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                        try? FileManager.default.removeItem(at: store.reconnectFlagURL)
                        if !req.isEmpty && req != "PROBE_ONLY" {
                            let res = NetworkInspector.connectToWifi(ssid: req, interface: wifiIface)
                            store.writeReconnectResult(Self.classifyReconnectResult(res))
                        }
                    }

                    let vpnOff = NetworkInspector.getVpnState(
                        watchPorts: cfg.watchProxyPorts,
                        expectedIfaces: cfg.expectedVpnIfaces,
                        detectMode: cfg.vpnDetectMode
                    )
                    let wifiOff = NetworkInspector.getWifiState(interface: wifiIface, serviceName: serviceName)
                    let trustOff = GuardStateMachine.isWifiTrusted(wifi: wifiOff, cfg: cfg)
                    if trustOff.trusted, let m = trustOff.matchedName, !m.isEmpty {
                        lastTrustedSsid = m
                    }

                    // Fail-Closed zero-trust intercept: if warnVpnWithoutGuard is enabled and ANY VPN starts
                    // while protection is OFF (or restore was not just requested with no VPN), immediately cut internet!
                    if !restoreRequested && cfg.warnVpnWithoutGuard && vpnOff.active {
                        if currentPfMode != .lockdown {
                            let (lkOk, lkMsg) = PfAnchorManager.applyMode(.lockdown, wifiIface: wifiIface, initialLoad: currentPfMode == .off)
                            if lkOk {
                                currentPfMode = .lockdown
                                store.appendLog("警报! 未开启保护时检测到 VPN 启动 (\(vpnOff.summary))，已立即硬件断网防泄漏 (LOCKDOWN)", level: "alert")
                            } else {
                                store.appendLog("未保护拦截落锁失败: \(lkMsg)", level: "error")
                            }
                        }
                    } else if currentPfMode != .off || restoreRequested {
                        let (ok, msg) = PfAnchorManager.restoreDefault()
                        if !ok {
                            store.appendLog("还原 PF 锚点异常: \(msg)", level: "warn")
                        }
                        if FileManager.default.fileExists(atPath: store.snapshotURL.path) {
                            SnapshotManager.restore(snapshotURL: store.snapshotURL)
                        }
                        let restoreReport = ProxyRecoveryManager.reconcileImmediate(
                            baselineURL: store.proxyBaselineURL,
                            vpnActive: vpnOff.active,
                            restoreBaselineProxies: !vpnOff.active
                        )
                        deadProxyDebouncer?.reset()
                        for msg in restoreReport.messages {
                            store.appendLog(msg)
                        }
                        lastBaselineCaptureUptime = 0
                        sessionArmed = false
                        savePersistedSession(false)
                        currentPfMode = .off
                        pendingPreLock = false
                        try? FileManager.default.removeItem(at: store.disarmFlagURL)
                        try? FileManager.default.removeItem(at: store.reconnectFlagURL)
                        store.appendLog("已关闭保护并无损还原电脑默认网络（守护继续在后台免密待命）")
                    }

                    runPassiveProxyHealingIfDue(cfg: cfg, vpnActive: vpnOff.active, nowMono: ProcessInfo.processInfo.systemUptime)

                    store.writeStatus(
                        RuntimeStatus(
                            running: true,
                            daemonVersion: RuntimeStatus.currentDaemonVersion,
                            pid: Int(ProcessInfo.processInfo.processIdentifier),
                            sessionArmed: false,
                            pfMode: currentPfMode.rawValue,
                            wifiOk: trustOff.trusted,
                            wifiReason: currentPfMode == .lockdown ? "未开启 NetLock 保护时启动了 VPN，已立即断网拦截" : trustOff.reason,
                            vpnActive: vpnOff.active,
                            vpnSummary: vpnOff.summary,
                            routerIp: wifiOff.routerIp,
                            routerMac: wifiOff.routerMac,
                            ssid: wifiOff.ssidRedacted ? nil : wifiOff.ssid,
                            matchedNetworkName: trustOff.matchedName,
                            lastTrustedSsid: lastTrustedSsid,
                            primaryInterface: wifiOff.primaryInterface,
                            untrustedWiredIfaces: trustOff.untrustedWiredIfaces.isEmpty ? nil : trustOff.untrustedWiredIfaces,
                            activeEgressInterface: trustOff.activeInterface,
                            activeIsWired: trustOff.isWired,
                            activeNetworkName: trustOff.matchedName ?? (wifiOff.ssidRedacted ? nil : wifiOff.ssid),
                            wiredAdapters: wifiOff.wiredAdapters,
                            updatedAt: Self.nowString()
                        )
                    )
                    let interval = max(0.3, cfg.pollIntervalSec)
                    condition.lock()
                    if !stopRequested {
                        condition.wait(until: Date().addingTimeInterval(interval))
                    }
                    condition.unlock()
                    return
                }

                if currentPfMode == .off {
                    _ = SnapshotManager.saveIfNeeded(snapshotURL: store.snapshotURL, wifiIface: wifiIface, serviceName: serviceName)
                    SnapshotManager.applyHardening(cfg: cfg, serviceName: serviceName)
                    let (engageOk, engageMsg) = PfAnchorManager.applyMode(.lockdown, wifiIface: wifiIface, initialLoad: true)
                    if !engageOk {
                        store.appendLog("重新开启 PF 保护失败: \(engageMsg)", level: "error")
                    } else {
                        currentPfMode = .lockdown
                        store.appendLog("保护开关已开启，NetLock 已接管防跳网防泄漏护航")
                    }
                }

                // Fail-Closed when NetLock.app has been quit: if ANY VPN starts without NetLock.app running,
                // immediately lock down all traffic at kernel PF layer so zero webpages can connect until NetLock opens or VPN quits.
                if unprotectedMode && cfg.warnVpnWithoutGuard {
                    let vpnCheck = NetworkInspector.getVpnState(
                        watchPorts: cfg.watchProxyPorts,
                        expectedIfaces: cfg.expectedVpnIfaces,
                        detectMode: cfg.vpnDetectMode
                    )
                    if vpnCheck.active {
                        if currentPfMode != .lockdown {
                            let (lkOk, lkMsg) = PfAnchorManager.applyMode(.lockdown, wifiIface: wifiIface, initialLoad: false)
                            if lkOk {
                                currentPfMode = .lockdown
                                store.appendLog("警报! NetLock 已退出时检测到 VPN 启动 (\(vpnCheck.summary))，已第一时间硬件断网防泄漏 (LOCKDOWN)", level: "alert")
                            } else {
                                store.appendLog("未运行拦截落锁失败: \(lkMsg)", level: "error")
                            }
                        }
                        let wifiCheck = NetworkInspector.getWifiState(interface: wifiIface, serviceName: serviceName)
                        store.writeStatus(
                            RuntimeStatus(
                                running: true,
                                daemonVersion: RuntimeStatus.currentDaemonVersion,
                                pid: Int(ProcessInfo.processInfo.processIdentifier),
                                sessionArmed: true,
                                pfMode: PfMode.lockdown.rawValue,
                                wifiOk: false,
                                wifiReason: "NetLock 未运行却启动了 VPN，已立即切断外网",
                                vpnActive: true,
                                vpnSummary: vpnCheck.summary,
                                routerIp: wifiCheck.routerIp,
                                routerMac: wifiCheck.routerMac,
                                ssid: wifiCheck.ssidRedacted ? nil : wifiCheck.ssid,
                                matchedNetworkName: nil,
                                lastTrustedSsid: lastTrustedSsid,
                                primaryInterface: wifiCheck.primaryInterface,
                                untrustedWiredIfaces: wifiCheck.untrustedWiredIfaces,
                                wiredAdapters: wifiCheck.wiredAdapters,
                                updatedAt: Self.nowString()
                            )
                        )
                        let interval = max(0.3, cfg.pollIntervalSec)
                        condition.lock()
                        if !stopRequested {
                            condition.wait(until: Date().addingTimeInterval(interval))
                        }
                        condition.unlock()
                        return
                    }
                }

                if FileManager.default.fileExists(atPath: store.disarmFlagURL.path) {
                    try? FileManager.default.removeItem(at: store.disarmFlagURL)
                    if sessionArmed {
                        sessionArmed = false
                        savePersistedSession(false)
                        store.appendLog("用户确认已退出 VPN，解除本轮锁定并恢复待命放行 (STANDBY)")
                    }
                }

                let nowWall = Date().timeIntervalSince1970
                let nowMono = ProcessInfo.processInfo.systemUptime
                let driftWake = (nowWall - prevWall) - (nowMono - prevMono) > 1.5
                prevWall = nowWall
                prevMono = nowMono

                if (preLockFlag || driftWake) && sessionArmed && wakeGuardEnabled && currentPfMode != .lockdown {
                    _ = PfAnchorManager.applyMode(.lockdown, wifiIface: wifiIface)
                    currentPfMode = .lockdown
                    store.appendLog(driftWake ? "检测到系统休眠唤醒，已执行先锁后验 (LOCKDOWN)" : "检测到网络变动，已执行先锁后验 (LOCKDOWN)", level: "warn")
                }

                var wifi = NetworkInspector.getWifiState(interface: wifiIface, serviceName: serviceName)
                let vpn = NetworkInspector.getVpnState(
                    watchPorts: cfg.watchProxyPorts,
                    expectedIfaces: cfg.expectedVpnIfaces,
                    detectMode: cfg.vpnDetectMode
                )

                // If LOCKDOWN blocked DHCP renewal after user switched Wi-Fi or plugged in a USB/wired adapter,
                // allow a brief 2.2s DHCP + local gateway ARP probe when link changes or router IP/MAC is missing.
                let activeWiredMissingGw = wifi.wiredAdapters.contains { $0.linkUp && (($0.routerIp ?? "").isEmpty || ($0.routerMac ?? "").isEmpty) }
                let wifiMissingGw = !wifi.linkUp || (wifi.routerIp ?? "").isEmpty || (wifi.routerMac ?? "").isEmpty
                let needsDhcpProbe = (wifiMissingGw && !wifi.wiredAdapters.contains(where: { $0.linkUp && !($0.routerIp ?? "").isEmpty && !($0.routerMac ?? "").isEmpty })) || activeWiredMissingGw || preLockFlag
                let probeIfaces = Array(Set([wifiIface] + wifi.wiredAdapters.map(\.interfaceName))).sorted()
                if currentPfMode == .lockdown && needsDhcpProbe && (nowMono - lastProbeUptime) > 2.0 {
                    lastProbeUptime = nowMono
                    store.appendLog("检测到网络切换，临时放行 DHCP 握手以便自动识别网络...")
                    let active = Array(Set(vpn.routedTuns + cfg.expectedVpnIfaces)).sorted()
                    _ = PfAnchorManager.applyMode(.reconnectProbe, wifiIface: wifiIface, vpnIfaces: active, probePhysicalIfaces: probeIfaces)
                    Thread.sleep(forTimeInterval: 2.2)
                    wifi = NetworkInspector.getWifiState(interface: wifiIface, serviceName: serviceName)
                    _ = PfAnchorManager.applyMode(.lockdown, wifiIface: wifiIface, vpnIfaces: active)
                    // Clear stale pre-lock events generated by macOS's own IPv4/AirPort update during this probe
                    condition.lock()
                    pendingPreLock = false
                    condition.unlock()
                }

                let trust = GuardStateMachine.isWifiTrusted(wifi: wifi, cfg: cfg)
                if trust.trusted, let m = trust.matchedName, !m.isEmpty, !trust.isWired {
                    lastTrustedSsid = m
                }

                let prevArmed = sessionArmed
                let eval = GuardStateMachine.evaluateStep(
                    sessionArmed: sessionArmed,
                    wifiOk: trust.trusted,
                    vpnActive: vpn.active,
                    wakeGuard: cfg.wakeGuard
                )
                sessionArmed = eval.sessionArmed
                if sessionArmed && !prevArmed {
                    savePersistedSession(true)
                    store.appendLog("检测到 VPN 启动 (\(vpn.summary))，已自动开启防跳网保护！")
                } else if !sessionArmed && prevArmed {
                    savePersistedSession(false)
                    lastProxyHealCheckUptime = 0
                    lastFullProxyScanUptime = 0
                    store.appendLog("检测到 VPN 已关闭，自动解除护航并恢复正常上网 (STANDBY)")
                }

                runPassiveProxyHealingIfDue(cfg: cfg, vpnActive: vpn.active, nowMono: nowMono)

                let activeVpns = Array(Set(vpn.routedTuns + cfg.expectedVpnIfaces)).sorted()
                let trustedPhys = trust.trusted ? [trust.activeInterface ?? wifiIface] : [wifiIface]

                if FileManager.default.fileExists(atPath: store.reconnectFlagURL.path) {
                    let req = (try? String(contentsOf: store.reconnectFlagURL, encoding: .utf8))?
                        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    try? FileManager.default.removeItem(at: store.reconnectFlagURL)
                    if req == "PROBE_ONLY" {
                        attemptReconnect(targetSsid: nil, activeVpns: activeVpns)
                        currentPfMode = .lockdown
                        return
                    }
                    let fallbackTarget = GuardStateMachine.resolvePreferredReconnectSsid(
                        cfg: cfg,
                        status: RuntimeStatus(lastTrustedSsid: lastTrustedSsid)
                    )
                    let wiredSet = Set(cfg.knownWiredNetworks)
                    let target = (cfg.allowedSsids.contains(req) && !wiredSet.contains(req)) ? req : (fallbackTarget ?? "")
                    if !target.isEmpty {
                        attemptReconnect(targetSsid: target, activeVpns: activeVpns)
                        currentPfMode = .lockdown
                        return
                    }
                }

                if eval.desiredMode != currentPfMode || (eval.desiredMode == .trusted && trust.activeInterface != nil) {
                    let shouldApply = eval.desiredMode != currentPfMode
                        || (eval.desiredMode == .trusted && lastAppliedTrustedPhys != trustedPhys)
                    if shouldApply {
                        let (ok, msg) = PfAnchorManager.applyMode(
                            eval.desiredMode,
                            wifiIface: wifiIface,
                            vpnIfaces: activeVpns,
                            trustedPhysicalIfaces: trustedPhys,
                            probePhysicalIfaces: probeIfaces,
                            initialLoad: false
                        )
                        if !ok {
                            store.appendLog("严重错误: \(msg)", level: "error")
                        } else {
                            currentPfMode = eval.desiredMode
                            lastAppliedTrustedPhys = eval.desiredMode == .trusted ? trustedPhys : []
                            switch eval.desiredMode {
                            case .standby, .off:
                                store.appendLog("状态 -> STANDBY (未开 VPN，正常放行)")
                            case .trusted:
                                store.appendLog("状态 -> TRUSTED (放行): \(trust.reason) | \(vpn.summary)")
                            case .lockdown, .reconnectProbe:
                                let reason = trust.reason
                                store.appendLog("警报! 状态 -> LOCKDOWN (全接口熔断): \(reason)", level: "alert")
                                if !trust.trusted && cfg.autoReconnectTrusted,
                                   GuardStateMachine.resolvePreferredReconnectSsid(cfg: cfg, status: RuntimeStatus(lastTrustedSsid: lastTrustedSsid)) != nil {
                                    store.appendLog("已通知客户端准备自动切回允许的 Wi-Fi（未切回前保持全接口熔断）")
                                }
                            }
                        }
                    }
                }

                let activeDispName: String? = trust.matchedName ?? (trust.isWired ? nil : (wifi.ssidRedacted ? nil : wifi.ssid))
                store.writeStatus(
                    RuntimeStatus(
                        running: true,
                        daemonVersion: RuntimeStatus.currentDaemonVersion,
                        pid: Int(ProcessInfo.processInfo.processIdentifier),
                        sessionArmed: sessionArmed,
                        pfMode: currentPfMode.rawValue,
                        wifiOk: trust.trusted,
                        wifiReason: trust.reason,
                        vpnActive: vpn.active,
                        vpnSummary: vpn.summary,
                        routerIp: trust.isWired ? (wifi.wiredAdapters.first(where: { $0.interfaceName == trust.activeInterface })?.routerIp ?? wifi.routerIp) : wifi.routerIp,
                        routerMac: trust.isWired ? (wifi.wiredAdapters.first(where: { $0.interfaceName == trust.activeInterface })?.routerMac ?? wifi.routerMac) : wifi.routerMac,
                        ssid: wifi.ssidRedacted ? nil : wifi.ssid,
                        matchedNetworkName: trust.matchedName,
                        lastTrustedSsid: lastTrustedSsid,
                        primaryInterface: wifi.primaryInterface,
                        untrustedWiredIfaces: trust.untrustedWiredIfaces.isEmpty ? nil : trust.untrustedWiredIfaces,
                        activeEgressInterface: trust.activeInterface,
                        activeIsWired: trust.isWired,
                        activeNetworkName: activeDispName,
                        wiredAdapters: wifi.wiredAdapters,
                        updatedAt: Self.nowString()
                    )
                )

                let interval = max(0.2, cfg.pollIntervalSec)
                condition.lock()
                if !stopRequested {
                    condition.wait(until: Date().addingTimeInterval(interval))
                }
                condition.unlock()
            }
        }

        return 0
    }

    private func runPassiveProxyHealingIfDue(cfg: GuardConfig, vpnActive: Bool, nowMono: TimeInterval) {
        // Save a healthy pre-VPN baseline snapshot periodically whenever no VPN/proxy is active
        // and NetLock itself is not overriding DNS via lock_dns / DNS preset.
        let netlockOwnsDns = cfg.guardEnabled && (cfg.lockDns || cfg.dnsMode != "follow_vpn")
        if !vpnActive && !netlockOwnsDns && (lastBaselineCaptureUptime == 0 || (nowMono - lastBaselineCaptureUptime) >= 60.0) {
            lastBaselineCaptureUptime = nowMono
            _ = ProxyRecoveryManager.captureHealthyBaseline(baselineURL: store.proxyBaselineURL)
        }

        // Check dead loopback proxies / DNS every 5s (3 consecutive hits ≈ 10-15s debounce)
        guard (nowMono - lastProxyHealCheckUptime) >= 5.0 else { return }
        lastProxyHealCheckUptime = nowMono

        let fastLoopbackHint = ProxyRecoveryManager.scutilHasEnabledLoopbackProxyLive()
        let fullScanDue = (nowMono - lastFullProxyScanUptime) >= 30.0
        let hasPendingHits = (deadProxyDebouncer?.pendingCount ?? 0) > 0
        guard fastLoopbackHint || fullScanDue || hasPendingHits else {
            return
        }
        if fullScanDue {
            lastFullProxyScanUptime = nowMono
        }

        let report = ProxyRecoveryManager.reconcile(
            baselineURL: store.proxyBaselineURL,
            vpnActive: vpnActive,
            debouncer: &deadProxyDebouncer,
            restoreBaselineProxies: false
        )
        for msg in report.messages {
            store.appendLog(msg)
        }
        if report.didChangeAnything && !vpnActive && !netlockOwnsDns {
            lastBaselineCaptureUptime = 0
        }
    }

    private static func classifyReconnectResult(_ res: CommandResult) -> String {
        if res.exitCode == 0 { return "OK" }
        let detail = res.stderr.isEmpty ? res.stdout : res.stderr
        if detail.contains("MISSING_WIFI_PASSWORD") || detail.contains("AUTH_FAILED") || detail.contains("-3900") || detail.contains("-3905") {
            return "MISSING_WIFI_PASSWORD"
        }
        if detail.localizedCaseInsensitiveContains("not found") || detail.localizedCaseInsensitiveContains("Could not find") {
            return "NOT_FOUND"
        }
        return "FAILED"
    }

    private func attemptReconnect(targetSsid: String?, activeVpns: [String]) {
        if let targetSsid {
            store.appendLog("尝试切回允许的 Wi-Fi: \(targetSsid) (自动调用系统已保存配置，仅放行握手帧)...")
        } else {
            store.appendLog("正在切换 Wi-Fi，临时放行 DHCP 握手等待地址就绪...")
        }
        let initial = NetworkInspector.getWifiState(interface: wifiIface, serviceName: serviceName)
        _ = PfAnchorManager.applyMode(.reconnectProbe, wifiIface: wifiIface, vpnIfaces: activeVpns)
        if let targetSsid {
            let res = NetworkInspector.connectToWifi(ssid: targetSsid, interface: wifiIface)
            let token = Self.classifyReconnectResult(res)
            store.writeReconnectResult(token)
            if token != "OK" {
                _ = PfAnchorManager.applyMode(.lockdown, wifiIface: wifiIface, vpnIfaces: activeVpns)
                condition.lock()
                pendingPreLock = false
                condition.unlock()
                return
            }
        } else {
            Thread.sleep(forTimeInterval: 1.2)
        }
        for tick in 0..<15 {
            Thread.sleep(forTimeInterval: 0.4)
            let w = NetworkInspector.getWifiState(interface: wifiIface, serviceName: serviceName)
            let ready = w.linkUp && !(w.routerIp ?? "").isEmpty && !(w.routerMac ?? "").isEmpty
            if ready {
                if targetSsid != nil {
                    break
                }
                let changedGateway = w.routerIp != initial.routerIp || w.routerMac != initial.routerMac
                if changedGateway || tick >= 7 {
                    break
                }
            }
        }
        _ = PfAnchorManager.applyMode(.lockdown, wifiIface: wifiIface, vpnIfaces: activeVpns)
        // Drain self-generated AirPort/IPv4 events from this reconnect so next tick doesn't re-bounce
        condition.lock()
        pendingPreLock = false
        condition.unlock()
    }

    private static func notify(title: String, body: String) {
        let safeTitle = title.replacingOccurrences(of: "\"", with: "\\\"")
        let safeBody = body.replacingOccurrences(of: "\"", with: "\\\"")
        let script = "display notification \"\(safeBody)\" with title \"\(safeTitle)\" sound name \"Basso\""
        _ = CommandRunner.run("/usr/bin/osascript", arguments: ["-e", script], timeout: 2.0)
    }

    private static func nowString() -> String {
        let fmt = DateFormatter()
        fmt.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return fmt.string(from: Date())
    }
}

nonisolated(unsafe) private var activeController: DaemonController?

private func runEventsOnly() -> Int32 {
    let monitor = NativeEventMonitor { ev in
        if let data = try? JSONEncoder().encode(ev),
           let line = String(data: data, encoding: .utf8) {
            print(line)
            fflush(stdout)
        }
    }
    monitor.start()
    RunLoop.main.run()
    return 0
}

private func runStatus(store: ConfigStore) -> Int32 {
    let det = NetworkInspector.detectWifiInterface()
    let cfg = store.loadConfig(defaultWifiIface: det.iface, defaultService: det.serviceName)
    let wifi = NetworkInspector.getWifiState(interface: cfg.wifiIface, serviceName: cfg.serviceName)
    let vpn = NetworkInspector.getVpnState(
        watchPorts: cfg.watchProxyPorts,
        expectedIfaces: cfg.expectedVpnIfaces,
        detectMode: cfg.vpnDetectMode
    )
    let trust = GuardStateMachine.isWifiTrusted(wifi: wifi, cfg: cfg)
    let persisted = store.loadStatus()
    let out = RuntimeStatus(
        running: persisted?.running ?? false,
        daemonVersion: persisted?.daemonVersion,
        pid: persisted?.pid,
        sessionArmed: persisted?.sessionArmed,
        pfMode: persisted?.pfMode ?? "OFF",
        wifiOk: trust.trusted,
        wifiReason: trust.reason,
        vpnActive: vpn.active,
        vpnSummary: vpn.summary,
        routerIp: wifi.routerIp,
        routerMac: wifi.routerMac,
        ssid: wifi.ssidRedacted ? nil : wifi.ssid,
        matchedNetworkName: trust.matchedName,
        primaryInterface: wifi.primaryInterface,
        untrustedWiredIfaces: trust.untrustedWiredIfaces.isEmpty ? nil : trust.untrustedWiredIfaces,
        activeEgressInterface: trust.activeInterface,
        activeIsWired: trust.isWired,
        activeNetworkName: trust.matchedName ?? (wifi.ssidRedacted ? nil : wifi.ssid),
        wiredAdapters: wifi.wiredAdapters,
        updatedAt: persisted?.updatedAt ?? ""
    )
    let enc = JSONEncoder()
    enc.outputFormatting = [.prettyPrinted, .sortedKeys]
    if let data = try? enc.encode(out), let str = String(data: data, encoding: .utf8) {
        print(str)
    }
    return 0
}

private func runRestore(store: ConfigStore) -> Int32 {
    guard geteuid() == 0 else {
        fputs("错误: --restore 需要 root 权限。\n", stderr)
        return 1
    }
    let (ok, msg) = PfAnchorManager.restoreDefault()
    store.appendLog(msg)
    SnapshotManager.restore(snapshotURL: store.snapshotURL)
    let restoreReport = ProxyRecoveryManager.reconcileImmediate(
        baselineURL: store.proxyBaselineURL,
        vpnActive: false,
        restoreBaselineProxies: true
    )
    for line in restoreReport.messages {
        store.appendLog(line)
    }
    let fmt = DateFormatter()
    fmt.dateFormat = "yyyy-MM-dd HH:mm:ss"
    store.writeStatus(RuntimeStatus(running: false, daemonVersion: RuntimeStatus.currentDaemonVersion, pfMode: "OFF", updatedAt: fmt.string(from: Date())))
    try? FileManager.default.removeItem(at: store.pidURL)
    return ok ? 0 : 1
}

let args = CommandLine.arguments
var rootOverride: URL?
var testDuration: TimeInterval?
var mode = "--status"

var idx = 1
while idx < args.count {
    let arg = args[idx]
    switch arg {
    case "--daemon", "--events-only", "--status", "--restore":
        mode = arg
    case "--root":
        if idx + 1 < args.count {
            rootOverride = URL(fileURLWithPath: args[idx + 1], isDirectory: true)
            idx += 1
        }
    case "--test-duration":
        if idx + 1 < args.count {
            testDuration = Double(args[idx + 1])
            idx += 1
        }
    default:
        break
    }
    idx += 1
}

let store = ConfigStore(rootDir: rootOverride)

switch mode {
case "--events-only":
    exit(runEventsOnly())
case "--status":
    exit(runStatus(store: store))
case "--restore":
    exit(runRestore(store: store))
case "--daemon":
    let controller = DaemonController(store: store, testDuration: testDuration)
    activeController = controller
    signal(SIGTERM) { _ in activeController?.requestStop() }
    signal(SIGINT) { _ in activeController?.requestStop() }
    exit(controller.run())
default:
    exit(runStatus(store: store))
}
