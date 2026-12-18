// [Decision: D-NET-01 | Pitfall: P-NET-02]

import AppKit
import CoreWLAN
import Foundation
import SystemConfiguration

public struct NetEvent: Codable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case willSleep = "will_sleep"
        case didWake = "did_wake"
        case wifiChanged = "wifi_changed"
        case scChanged = "sc_changed"
    }

    public let kind: Kind
    public let detail: String
    public let requirePreLock: Bool

    enum CodingKeys: String, CodingKey {
        case kind
        case detail
        case requirePreLock = "require_pre_lock"
    }

    public init(kind: Kind, detail: String, requirePreLock: Bool = true) {
        self.kind = kind
        self.detail = detail
        self.requirePreLock = requirePreLock
    }
}

public final class NativeEventMonitor: NSObject, CWEventDelegate, @unchecked Sendable {
    private let onEvent: @Sendable (NetEvent) -> Void
    private var scThread: Thread?
    private var scRunLoop: CFRunLoop?
    private var observers: [NSObjectProtocol] = []
    private let cwClient = CWWiFiClient.shared()

    public init(onEvent: @escaping @Sendable (NetEvent) -> Void) {
        self.onEvent = onEvent
        super.init()
    }

    public func start() {
        startWorkspaceNotifications()
        startCoreWLANEvents()
        startSCDynamicStore()
    }

    public func stop() {
        for token in observers {
            NSWorkspace.shared.notificationCenter.removeObserver(token)
        }
        observers.removeAll()
        try? cwClient.stopMonitoringAllEvents()
        cwClient.delegate = nil
        if let rl = scRunLoop {
            CFRunLoopStop(rl)
        }
    }

    private func startWorkspaceNotifications() {
        let nc = NSWorkspace.shared.notificationCenter
        let cb = onEvent
        let sleepObs = nc.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: nil) { _ in
            cb(NetEvent(kind: .willSleep, detail: "NSWorkspace.willSleepNotification", requirePreLock: true))
        }
        let wakeObs = nc.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: nil) { _ in
            cb(NetEvent(kind: .didWake, detail: "NSWorkspace.didWakeNotification", requirePreLock: true))
        }
        observers = [sleepObs, wakeObs]
    }

    private func startCoreWLANEvents() {
        cwClient.delegate = self
        let eventTypes: [CWEventType] = [
            .ssidDidChange,
            .bssidDidChange,
            .linkDidChange,
            .powerDidChange,
        ]
        for evType in eventTypes {
            try? cwClient.startMonitoringEvent(with: evType)
        }
    }

    public func ssidDidChangeForWiFiInterface(withName interfaceName: String) {
        onEvent(NetEvent(kind: .wifiChanged, detail: "ssidDidChange:\(interfaceName)", requirePreLock: true))
    }

    public func bssidDidChangeForWiFiInterface(withName interfaceName: String) {
        onEvent(NetEvent(kind: .wifiChanged, detail: "bssidDidChange:\(interfaceName)", requirePreLock: true))
    }

    public func linkDidChangeForWiFiInterface(withName interfaceName: String) {
        onEvent(NetEvent(kind: .wifiChanged, detail: "linkDidChange:\(interfaceName)", requirePreLock: true))
    }

    public func powerStateDidChangeForWiFiInterface(withName interfaceName: String) {
        onEvent(NetEvent(kind: .wifiChanged, detail: "powerDidChange:\(interfaceName)", requirePreLock: true))
    }

    /// Classifies `SCDynamicStore` changed keys so non-egress virtual/AirDrop interfaces
    /// (`nan*`, `awdl*`, `llw*`, `vmenet*`, `bridge*`, `ap*`, `gif*`, `stf*`, `lo*`) never trigger
    /// spurious 2.2s pre-locks, and periodic Wi-Fi RSSI/AirPort telemetry wakes the loop cleanly
    /// without cutting active traffic while true link/IPv4/Global changes still fail-closed immediately.
    public static func classifySCDynamicStoreKeys(_ keys: [String]) -> (shouldNotify: Bool, requirePreLock: Bool) {
        let ignoredPrefixes = ["nan", "awdl", "llw", "vmenet", "bridge", "ap", "gif", "stf", "lo", "anpi", "xhc"]
        var shouldNotify = false
        var requirePreLock = false

        for key in keys {
            if key == "State:/Network/Global/IPv4" || key == "State:/Network/Global/IPv6" {
                shouldNotify = true
                requirePreLock = true
                continue
            }
            if key == "State:/Network/Global/DNS" || key == "State:/Network/Global/Proxies" {
                shouldNotify = true
                continue
            }
            let prefix = "State:/Network/Interface/"
            if key.hasPrefix(prefix) {
                let rest = key.dropFirst(prefix.count)
                let parts = rest.split(separator: "/", maxSplits: 1)
                guard parts.count == 2 else { continue }
                let iface = String(parts[0]).lowercased()
                let field = String(parts[1])

                if ignoredPrefixes.contains(where: { iface.hasPrefix($0) }) {
                    continue
                }
                if iface.hasPrefix("utun") || iface.hasPrefix("ppp") || iface.hasPrefix("ipsec") {
                    // Wake daemon immediately so VPN up/down transitions happen in milliseconds
                    // without triggering an unnecessary 2.2s Wi-Fi DHCP probe.
                    shouldNotify = true
                    continue
                }
                if field == "AirPort" {
                    // AirPort key fires frequently for RSSI/noise telemetry; wake to verify quickly
                    // while CWEventDelegate (ssidDidChange/bssidDidChange/linkDidChange) handles hard pre-lock.
                    shouldNotify = true
                    continue
                }
                if field == "Link" || field == "IPv4" {
                    shouldNotify = true
                    requirePreLock = true
                }
            }
        }
        return (shouldNotify, requirePreLock)
    }

    private func startSCDynamicStore() {
        let cb = onEvent
        let t = Thread { [weak self] in
            var context = SCDynamicStoreContext(
                version: 0,
                info: UnsafeMutableRawPointer(Unmanaged.passRetained(CallbackBox(cb)).toOpaque()),
                retain: nil,
                release: { ptr in
                    Unmanaged<CallbackBox>.fromOpaque(ptr).release()
                },
                copyDescription: nil
            )
            let callback: SCDynamicStoreCallBack = { _, changedKeys, info in
                guard let info else { return }
                let box = Unmanaged<CallbackBox>.fromOpaque(info).takeUnretainedValue()
                var keys: [String] = []
                let cnt = CFArrayGetCount(changedKeys)
                for i in 0..<cnt {
                    if let raw = CFArrayGetValueAtIndex(changedKeys, i) {
                        let s = Unmanaged<CFString>.fromOpaque(raw).takeUnretainedValue() as String
                        keys.append(s)
                    }
                }
                let decision = NativeEventMonitor.classifySCDynamicStoreKeys(keys)
                guard decision.shouldNotify else { return }
                box.handler(NetEvent(kind: .scChanged, detail: keys.joined(separator: ","), requirePreLock: decision.requirePreLock))
            }

            guard let store = SCDynamicStoreCreate(nil, "com.netlock.daemon.sc" as CFString, callback, &context) else {
                return
            }
            let exact = [
                "State:/Network/Global/IPv4",
                "State:/Network/Global/IPv6",
                "State:/Network/Global/DNS",
                "State:/Network/Global/Proxies",
            ] as CFArray
            let patterns = [
                #"State:/Network/Interface/.*/Link"#,
                #"State:/Network/Interface/.*/IPv4"#,
                #"State:/Network/Interface/.*/AirPort"#,
            ] as CFArray
            guard SCDynamicStoreSetNotificationKeys(store, exact, patterns),
                  let rls = SCDynamicStoreCreateRunLoopSource(nil, store, 0) else {
                return
            }
            let rl = CFRunLoopGetCurrent()
            self?.scRunLoop = rl
            CFRunLoopAddSource(rl, rls, .defaultMode)
            CFRunLoopRun()
        }
        t.name = "netlock-scdynamicstore"
        scThread = t
        t.start()
    }

    private final class CallbackBox: @unchecked Sendable {
        let handler: @Sendable (NetEvent) -> Void
        init(_ handler: @escaping @Sendable (NetEvent) -> Void) {
            self.handler = handler
        }
    }
}
