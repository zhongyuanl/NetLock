// [Decision: D-NET-01 | Pitfall: P-NET-02]

import AppKit
import Foundation
import NetLockCore

@MainActor
private final class WatchdogRunner {
    private let store: ConfigStore
    private var lastAlertTime: Date = .distantPast
    private var lastVpnActive: Bool = false
    private var isShowingAlert: Bool = false

    init(store: ConfigStore) {
        self.store = store
    }

    private static func loadNetLockIcon() -> NSImage? {
        let paths = [
            "/Applications/NetLock.app/Contents/Resources/AppIcon.icns",
            Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/AppIcon.icns").path,
        ]
        for p in paths where FileManager.default.fileExists(atPath: p) {
            if let img = NSImage(contentsOfFile: p) {
                return img
            }
        }
        return nil
    }

    func checkOnce() {
        guard !isShowingAlert else { return }

        let det = NetworkInspector.detectWifiInterface()
        let cfg = store.loadConfig(defaultWifiIface: det.iface, defaultService: det.serviceName)
        guard cfg.warnVpnWithoutGuard else { return }

        let vpn = NetworkInspector.getVpnState(
            watchPorts: cfg.watchProxyPorts,
            expectedIfaces: cfg.expectedVpnIfaces,
            detectMode: cfg.vpnDetectMode
        )

        if !vpn.active {
            // Reset edge trigger as soon as VPN exits so next VPN launch alerts immediately
            lastVpnActive = false
            return
        }

        let appRunning = !NSRunningApplication.runningApplications(withBundleIdentifier: "com.netlock.app").isEmpty
        let status = store.loadStatus()
        let guardActive = (status?.running ?? false) && (status?.pfMode != "OFF") && cfg.guardEnabled

        if appRunning && guardActive {
            lastVpnActive = true
            return
        }

        let now = Date()
        let isNewVpnEdge = !lastVpnActive
        lastVpnActive = true
        guard isNewVpnEdge || now.timeIntervalSince(lastAlertTime) > 35 else { return }
        lastAlertTime = now

        let reasonLog = !appRunning
            ? "未运行 NetLock 时启动了 VPN (\(vpn.summary))"
            : "保护关闭时启动了 VPN (\(vpn.summary))"
        store.appendLog("防裸奔看门狗拦截：\(reasonLog)，后台已同步硬件断网防泄漏", level: "warn")

        isShowingAlert = true
        defer { isShowingAlert = false }

        let alert = NSAlert()
        if let appIcon = Self.loadNetLockIcon() {
            alert.icon = appIcon
        }
        alert.messageText = !appRunning
            ? "已切断联网：请先打开 NetLock 再使用 VPN"
            : "已切断联网：请先开启 NetLock 防跳网保护"
        alert.informativeText = !appRunning
            ? "检测到 VPN 已启动，但 NetLock 当前尚未运行。\n\n为防止 VPN 流量误入未允许网络（如公司网、校园网或公共 Wi-Fi）导致泄漏，系统已第一时间切断全部外网连接。请打开 NetLock 接管保护，或关闭当前 VPN 恢复普通上网。"
            : "检测到 VPN 已启动，但 NetLock 防跳网保护当前处于关闭状态。\n\n为防止 VPN 流量误入未允许网络（如公司网、校园网或公共 Wi-Fi）导致泄漏，系统已第一时间切断全部外网连接。请立即开启保护，或关闭当前 VPN 恢复普通上网。"
        alert.alertStyle = .warning
        alert.addButton(withTitle: "打开 NetLock 开启保护")
        alert.addButton(withTitle: "关闭当前 VPN 并恢复上网")
        alert.window.level = .floating
        alert.window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

        NSRunningApplication.current.activate(options: [.activateAllWindows])
        NSApp.activate(ignoringOtherApps: true)
        let response = alert.runModal()
        if response == .alertFirstButtonReturn {
            if !cfg.guardEnabled {
                var updated = cfg
                updated.guardEnabled = true
                store.saveConfig(updated)
            }
            let appURL = URL(fileURLWithPath: "/Applications/NetLock.app")
            if FileManager.default.fileExists(atPath: appURL.path) {
                NSWorkspace.shared.openApplication(at: appURL, configuration: NSWorkspace.OpenConfiguration())
            }
        } else if response == .alertSecondButtonReturn {
            _ = NetworkInspector.terminateActiveVpnAndProxies(watchPorts: cfg.watchProxyPorts)
            store.sendQuitVpnSignal()
            lastVpnActive = false
        }
    }
}

let args = CommandLine.arguments
var rootOverride: URL?
if let idx = args.firstIndex(of: "--root"), idx + 1 < args.count {
    rootOverride = URL(fileURLWithPath: args[idx + 1], isDirectory: true)
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
print("NetLockWatchdog \(RuntimeStatus.currentDaemonVersion) started (pid=\(ProcessInfo.processInfo.processIdentifier))")
fflush(stdout)

private let runner = WatchdogRunner(store: ConfigStore(rootDir: rootOverride))
if args.contains("--once") {
    runner.checkOnce()
    exit(0)
}

let timer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { _ in
    Task { @MainActor in
        runner.checkOnce()
    }
}
RunLoop.main.add(timer, forMode: .common)
app.run()
