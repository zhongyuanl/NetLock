// [Decision: D-UI-01 | Pitfall: P-UI-01]
// [Decision: D-NET-01 | Pitfall: P-NET-02]

import AppKit
import NetLockCore
import SwiftUI
import UserNotifications

@MainActor
public final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    public var keepRunningOnClose: Bool = true
    public var vm: NetLockViewModel?
    public var openMainWindowAction: (() -> Void)?
    private var statusBarController: StatusBarPopoverController?
    public var launchedInBackground: Bool = CommandLine.arguments.contains("--background")

    public func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        if CommandLine.arguments.contains("--render-screenshots") {
            return
        }
        registerNativeNotificationsIfBundled()
        let activeVm = vm ?? SharedViewModelHolder.shared
        if let activeVm {
            installStatusBarIfNeeded(vm: activeVm)
            activeVm.syncLaunchAtBootAgent()
        }
        if launchedInBackground {
            // Hide any SwiftUI Window scene automatically instantiated at launch so boot login stays silent in menu bar
            DispatchQueue.main.async {
                for win in NSApp.windows where !(win is NSPanel) && win.canBecomeMain {
                    win.isReleasedWhenClosed = false
                    win.orderOut(nil)
                }
            }
        } else {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { [weak self] in
                self?.openMainWindow()
            }
        }
    }

    private func registerNativeNotificationsIfBundled() {
        guard Bundle.main.bundleURL.pathExtension == "app",
              Bundle.main.bundleIdentifier != nil else {
            return
        }
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    nonisolated public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }

    public func installStatusBarIfNeeded(vm: NetLockViewModel) {
        self.vm = vm
        guard statusBarController == nil else { return }
        statusBarController = StatusBarPopoverController(vm: vm) { [weak self] in
            self?.openMainWindow()
        }
    }

    public func openMainWindow() {
        NSApp.setActivationPolicy(.accessory)
        if let existing = NSApp.windows.first(where: { !($0 is NSPanel) && $0.canBecomeMain }) {
            existing.isReleasedWhenClosed = false
            existing.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        openMainWindowAction?()
        DispatchQueue.main.async {
            if let win = NSApp.windows.first(where: { !($0 is NSPanel) && $0.canBecomeMain }) {
                win.isReleasedWhenClosed = false
                win.makeKeyAndOrderFront(nil)
            }
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    public func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openMainWindow()
        return true
    }

    public func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return !keepRunningOnClose
    }

    private var allowImmediateTerminate = false

    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if allowImmediateTerminate || CommandLine.arguments.contains("--render-screenshots") {
            return .terminateNow
        }
        guard let vm else { return .terminateNow }
        vm.quitAppAndLinkedVpn { [weak self] shouldQuit in
            if shouldQuit {
                self?.allowImmediateTerminate = true
            }
            sender.reply(toApplicationShouldTerminate: shouldQuit)
        }
        return .terminateLater
    }
}

@MainActor
private enum SharedViewModelHolder {
    static var shared: NetLockViewModel?
}

@main
struct NetLockDesktopApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @Environment(\.openWindow) private var openWindow
    @State private var vm: NetLockViewModel

    init() {
        let args = CommandLine.arguments
        var demoState: ProtectionUiState?
        if let idx = args.firstIndex(of: "--demo-state"), idx + 1 < args.count {
            demoState = ProtectionUiState(rawValue: args[idx + 1])
        }
        let viewModel = NetLockViewModel(demoState: demoState)
        SharedViewModelHolder.shared = viewModel
        _vm = State(initialValue: viewModel)

        if let outIdx = args.firstIndex(of: "--render-screenshots"), outIdx + 1 < args.count {
            let outDir = URL(fileURLWithPath: args[outIdx + 1], isDirectory: true)
            Self.renderAllPreviewScreenshots(to: outDir)
            exit(0)
        }
    }

    var body: some Scene {
        Window("NetLock", id: "main") {
            MainWindowView(vm: vm)
                .onAppear {
                    appDelegate.openMainWindowAction = { openWindow(id: "main") }
                    appDelegate.installStatusBarIfNeeded(vm: vm)
                    NSApp.setActivationPolicy(.accessory)
                    for win in NSApp.windows where !(win is NSPanel) && win.canBecomeMain {
                        win.isReleasedWhenClosed = false
                        if appDelegate.launchedInBackground {
                            win.orderOut(nil)
                        }
                    }
                    appDelegate.launchedInBackground = false
                }
                .onChange(of: vm.config.keepRunningOnClose, initial: true) { _, newValue in
                    appDelegate.keepRunningOnClose = newValue
                }
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentSize)
    }

    @MainActor
    private static func renderAllPreviewScreenshots(to dir: URL) {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let cases: [(String, ProtectionUiState, String, ActiveDrawer)] = [
            ("01_trusted_light.png", .trusted, "light", .none),
            ("02_standby_light.png", .standby, "light", .none),
            ("03_lockdown_light.png", .lockdown, "light", .none),
            ("04_trusted_dark.png", .trusted, "dark", .none),
            ("05_settings_light.png", .trusted, "light", .settings),
        ]
        for (filename, state, appearance, drawer) in cases {
            let vm = NetLockViewModel(demoState: state)
            vm.config.appearance = appearance
            vm.activeDrawer = drawer
            let h: CGFloat = drawer == .settings ? 880 : 600
            let rootView = MainWindowView(vm: vm)
                .frame(width: 680, height: h)
                .environment(\.colorScheme, appearance == "dark" ? .dark : .light)
            captureView(rootView, size: NSSize(width: 680, height: h), appearance: appearance, to: dir.appendingPathComponent(filename))
        }

        let tooltipVm = NetLockViewModel(demoState: .trusted)
        tooltipVm.config.appearance = "light"
        let tooltipView = MainWindowView(vm: tooltipVm, initialHoverRestoreHint: true)
            .frame(width: 680, height: 600)
            .environment(\.colorScheme, .light)
        captureView(tooltipView, size: NSSize(width: 680, height: 600), appearance: "light", to: dir.appendingPathComponent("10_restore_tooltip_light.png"))

        let menuCases: [(String, ProtectionUiState, String, Bool, CGFloat)] = [
            ("06_menubar_trusted_dark.png", .trusted, "dark", false, 194),
            ("07_menubar_lockdown_dark.png", .lockdown, "dark", false, 256),
            ("07b_menubar_lockdown_light.png", .lockdown, "light", false, 256),
            ("08_menubar_standby_light.png", .standby, "light", false, 194),
            ("09_menubar_wifi_picker_dark.png", .trusted, "dark", true, 368),
        ]
        for (filename, state, appearance, showWifiPicker, height) in menuCases {
            let vm = NetLockViewModel(demoState: state)
            vm.config.appearance = appearance
            let bgColor = appearance == "dark"
                ? LinearGradient(colors: [Color(red: 0.08, green: 0.14, blue: 0.25), Color(red: 0.05, green: 0.08, blue: 0.14)], startPoint: .topLeading, endPoint: .bottomTrailing)
                : LinearGradient(colors: [Color(red: 0.80, green: 0.88, blue: 0.98), Color(red: 0.68, green: 0.80, blue: 0.96)], startPoint: .topLeading, endPoint: .bottomTrailing)
            let wrapped = ZStack {
                bgColor
                MenuBarPopoverView(vm: vm, openMainWindow: {}, initialShowWifiPicker: showWifiPicker)
                    .environment(\.netLockCaptureMode, true)
            }
            .frame(width: 354, height: height)
            .environment(\.colorScheme, appearance == "dark" ? .dark : .light)
            captureView(wrapped, size: NSSize(width: 354, height: height), appearance: appearance, borderless: true, to: dir.appendingPathComponent(filename))
        }
    }

    @MainActor
    private static func captureView<V: View>(
        _ view: V,
        size: NSSize,
        appearance: String,
        borderless: Bool = false,
        to fileURL: URL
    ) {
        let appAppearance = NSAppearance(named: appearance == "dark" ? .darkAqua : .aqua)
        NSApplication.shared.appearance = appAppearance
        let hosting = NSHostingView(rootView: view)
        hosting.frame = NSRect(origin: .zero, size: size)
        hosting.appearance = appAppearance

        let style: NSWindow.StyleMask = borderless ? [.borderless] : [.titled, .closable, .fullSizeContentView]
        let win = NSWindow(
            contentRect: NSRect(x: -2000, y: -2000, width: size.width, height: size.height),
            styleMask: style,
            backing: .buffered,
            defer: false
        )
        win.titlebarAppearsTransparent = true
        win.titleVisibility = .hidden
        win.appearance = appAppearance
        win.contentView = hosting
        win.layoutIfNeeded()
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.08))

        if let rep = hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds) {
            hosting.cacheDisplay(in: hosting.bounds, to: rep)
            if let png = rep.representation(using: .png, properties: [:]) {
                try? png.write(to: fileURL)
            }
        }
        win.close()
    }
}
