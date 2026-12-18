// [Decision: D-NET-01 | Pitfall: P-NET-02]
// [Decision: D-UI-01 | Pitfall: P-UI-01]

import Foundation
import NetLockCore
import Security

private nonisolated(unsafe) var failCount = 0

private func expect(_ condition: Bool, _ message: String) {
    if !condition {
        fputs("  [FAIL] \(message)\n", stderr)
        failCount += 1
    }
}

private func runSuite(_ name: String, _ body: () throws -> Void) {
    do {
        try body()
        print("  [PASS] \(name)")
    } catch {
        fputs("  [FAIL] \(name): \(error)\n", stderr)
        failCount += 1
    }
}

print("=== NetLockCore Swift 6 Test Suite ===")

runSuite("PF rules cover all 4 modes and seal all interfaces in LOCKDOWN") {
    let standby = PfAnchorManager.buildAnchorRules(mode: .standby)
    expect(standby.contains("pass quick on lo0 all"), "STANDBY missing lo0")
    expect(standby.contains("pass quick all"), "STANDBY missing pass quick all")

    let trusted = PfAnchorManager.buildAnchorRules(mode: .trusted, wifiIface: "en0", vpnIfaces: ["utun6"])
    expect(trusted.contains("pass quick on en0 all"), "TRUSTED missing en0")
    expect(trusted.contains("pass quick on utun6 all"), "TRUSTED missing utun6")
    expect(!trusted.contains("block drop quick all"), "TRUSTED should not block all")

    let lockdown = PfAnchorManager.buildAnchorRules(mode: .lockdown, wifiIface: "en0", vpnIfaces: ["utun6"])
    expect(lockdown.contains("pass quick on lo0 all"), "LOCKDOWN missing lo0")
    expect(lockdown.contains("block drop quick all"), "LOCKDOWN missing block drop quick all")
    expect(!lockdown.contains("block drop quick on en0 all"), "LOCKDOWN must not be single-interface")

    let probe = PfAnchorManager.buildAnchorRules(mode: .reconnectProbe, wifiIface: "en0")
    expect(probe.contains("from any port 68 to any port 67"), "PROBE missing DHCP 68->67")
    expect(probe.contains("block drop quick all"), "PROBE missing block drop quick all")
}

runSuite("PF dry-run syntax validation passes via pfctl -nf") {
    let (ok, msg) = PfAnchorManager.verifySyntax(wifiIface: "en0", vpnIfaces: ["utun6"])
    expect(ok, msg)
}

runSuite("Dual-factor trust catches redacted SSIDs and wired bypasses") {
    let cfg = GuardConfig(
        allowedSsids: ["MyRouter_5G"],
        blockedSsids: ["Corp-WiFi"],
        trustedFingerprints: ["MyRouter_5G": GatewayFingerprint(routerIp: "192.168.0.1", routerMac: "02:00:00:00:00:01")],
        blockedFingerprints: ["Corp-WiFi": GatewayFingerprint(routerIp: "192.168.31.1", routerMac: "02:00:00:00:00:02")]
    )

    let okWifi = WifiState(
        interface: "en0",
        linkUp: true,
        ipAddress: "192.168.0.63",
        routerIp: "192.168.0.1",
        routerMac: "02:00:00:00:00:01",
        ssid: nil,
        ssidRedacted: true
    )
    let evalOk = GuardStateMachine.isWifiTrusted(wifi: okWifi, cfg: cfg)
    expect(evalOk.trusted, "Redacted allowed fingerprint should pass")
    expect(evalOk.matchedName == "MyRouter_5G", "Matched name should be MyRouter_5G")

    let wiredBypass = WifiState(
        interface: "en0",
        linkUp: true,
        ipAddress: "192.168.0.63",
        routerIp: "192.168.0.1",
        routerMac: "02:00:00:00:00:01",
        ssid: "MyRouter_5G",
        ssidRedacted: false,
        primaryInterface: "en5",
        untrustedWiredIfaces: ["en5"]
    )
    let evalWired = GuardStateMachine.isWifiTrusted(wifi: wiredBypass, cfg: cfg)
    expect(!evalWired.trusted, "Wired bypass must fail trust")
    expect(evalWired.reason.contains("en5"), "Reason must mention en5")
}

runSuite("State machine transitions STANDBY <-> TRUSTED <-> LOCKDOWN and auto-releases when VPN closes") {
    let s1 = GuardStateMachine.evaluateStep(sessionArmed: false, wifiOk: false, vpnActive: false)
    expect(!s1.sessionArmed, "Should stay unarmed when VPN off")
    expect(s1.desiredMode == .standby, "Should enter STANDBY when VPN off")

    let s2 = GuardStateMachine.evaluateStep(sessionArmed: s1.sessionArmed, wifiOk: true, vpnActive: true)
    expect(s2.sessionArmed, "Should arm when VPN active")
    expect(s2.desiredMode == .trusted, "Should enter TRUSTED on allowed Wi-Fi with VPN")

    let s3 = GuardStateMachine.evaluateStep(sessionArmed: s2.sessionArmed, wifiOk: false, vpnActive: true)
    expect(s3.sessionArmed, "Should stay armed when VPN active on untrusted Wi-Fi")
    expect(s3.desiredMode == .lockdown, "Should enter LOCKDOWN when VPN active on untrusted/restricted Wi-Fi")

    let s4 = GuardStateMachine.evaluateStep(sessionArmed: s3.sessionArmed, wifiOk: false, vpnActive: false)
    expect(!s4.sessionArmed, "Should auto-disarm as soon as VPN closes")
    expect(s4.desiredMode == .standby, "Should return to STANDBY normal internet when VPN closes")

    let s5 = GuardStateMachine.evaluateStep(
        sessionArmed: true,
        wifiOk: true,
        vpnActive: true,
        eventRequiresPreLock: true,
        wakeGuard: true
    )
    expect(s5.shouldPreLockFirst, "Should pre-lock first on network/sleep events while VPN active")
}

runSuite("SnapshotManager restores exact IPv6 mode and DNS servers") {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("nl_snap_test_\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let snapURL = tmpDir.appendingPathComponent("snapshot.json")
    let saved = SnapshotManager.saveIfNeeded(
        snapshotURL: snapURL,
        wifiIface: "en0",
        serviceName: "Wi-Fi",
        dnsProvider: { _ in [] },
        ipv6Provider: { _ in "Off" }
    )
    expect(saved?.ipv6Mode == "Off", "Snapshot should record Off")

    var recorded: [[String]] = []
    SnapshotManager.restore(snapshotURL: snapURL) { exe, args in
        recorded.append([exe] + args)
        return CommandResult(exitCode: 0, stdout: "", stderr: "")
    }
    expect(recorded.contains(["/usr/sbin/networksetup", "-setdnsservers", "Wi-Fi", "Empty"]), "Should restore Empty DNS")
    expect(recorded.contains(["/usr/sbin/networksetup", "-setv6off", "Wi-Fi"]), "Should keep IPv6 Off")
    expect(!FileManager.default.fileExists(atPath: snapURL.path), "Snapshot should be removed after restore")
}

runSuite("Default DNS mode follows VPN without overriding") {
    let cfg = GuardConfig.makeDefault()
    expect(GuardStateMachine.resolveTargetDns(cfg: cfg).isEmpty, "follow_vpn should return []")
    var autoCfg = cfg
    autoCfg.dnsMode = "auto"
    expect(GuardStateMachine.resolveTargetDns(cfg: autoCfg) == ["223.5.5.5", "1.1.1.1"], "auto preset mismatch")
}

runSuite("Passwordless guard_enabled flag & restore signal round-trip cleanly") {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("nl_cfg_test_\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let store = ConfigStore(rootDir: tmpDir)
    var cfg = GuardConfig.makeDefault()
    expect(cfg.guardEnabled, "guardEnabled should default to true")
    cfg.guardEnabled = false
    store.saveConfig(cfg)

    let reloaded = store.loadConfig()
    expect(!reloaded.guardEnabled, "guardEnabled=false must persist across save/load")

    store.sendRestoreSignal()
    expect(FileManager.default.fileExists(atPath: store.restoreFlagURL.path), "sendRestoreSignal must create restore.flag")

    store.sendQuitVpnSignal()
    expect(FileManager.default.fileExists(atPath: store.quitVpnFlagURL.path), "sendQuitVpnSignal must create quit_vpn.flag")
}

runSuite("CommandRunner does not leak Pipe file descriptors across 300 stdin runs") {
    func openFdCount() -> Int {
        (try? FileManager.default.contentsOfDirectory(atPath: "/dev/fd").count) ?? 0
    }
    _ = CommandRunner.run("/usr/bin/true", stdinText: "warmup\n")
    let baseline = openFdCount()
    for _ in 0..<300 {
        let res = CommandRunner.run("/usr/bin/true", stdinText: "show State:/Network/Global/IPv4\n")
        expect(res.exitCode == 0, "true command failed")
    }
    let after = openFdCount()
    expect(after <= baseline + 8, "FD leak detected: baseline=\(baseline), after=\(after)")
}

runSuite("lastTrustedSsid persists & reconnectProbe includes local subnet ICMP only") {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("nl_last_test_\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let store = ConfigStore(rootDir: tmpDir)
    var cfg = GuardConfig.makeDefault()
    cfg.allowedSsids = ["MyRouter_5G", "Personal Hotspot"]
    cfg.lastTrustedSsid = "Personal Hotspot"
    store.saveConfig(cfg)
    let loaded = store.loadConfig()
    expect(loaded.lastTrustedSsid == "Personal Hotspot", "lastTrustedSsid must round-trip cleanly")

    let probeRules = PfAnchorManager.buildAnchorRules(mode: .reconnectProbe, wifiIface: "en0", vpnIfaces: ["utun6"])
    expect(probeRules.contains("pass quick on en0 inet proto icmp from (en0) to (en0:network)"), "reconnectProbe must allow local subnet ICMP for router ARP resolution")
    expect(probeRules.contains("block drop quick all"), "reconnectProbe must still block all WAN traffic")
}

runSuite("WifiCredentialStore saves, loads, updates, and deletes passwords in Keychain") {
    let svc = "com.netlock.tests.wifi.\(UUID().uuidString)"
    let ssid = "Test-WiFi-\(UUID().uuidString.prefix(6))"
    defer { _ = WifiCredentialStore.deletePassword(forSsid: ssid, service: svc) }

    expect(!WifiCredentialStore.hasPassword(forSsid: ssid, service: svc), "Should not exist initially")
    expect(WifiCredentialStore.loadPassword(forSsid: ssid, service: svc) == nil, "Load should return nil when absent")

    let st1 = WifiCredentialStore.savePassword("pass1234", forSsid: ssid, service: svc)
    expect(st1 == errSecSuccess, "Initial savePassword failed: \(st1)")
    expect(WifiCredentialStore.hasPassword(forSsid: ssid, service: svc), "hasPassword should be true after save")
    expect(WifiCredentialStore.loadPassword(forSsid: ssid, service: svc) == "pass1234", "Loaded password mismatch")

    let st2 = WifiCredentialStore.savePassword("newpass5678", forSsid: ssid, service: svc)
    expect(st2 == errSecSuccess, "Update savePassword failed: \(st2)")
    expect(WifiCredentialStore.loadPassword(forSsid: ssid, service: svc) == "newpass5678", "Updated password mismatch")

    let st3 = WifiCredentialStore.deletePassword(forSsid: ssid, service: svc)
    expect(st3 == errSecSuccess, "deletePassword failed: \(st3)")
    expect(!WifiCredentialStore.hasPassword(forSsid: ssid, service: svc), "hasPassword should be false after delete")
}

runSuite("NetworkInspector parses macOS netstat utun_control owner PID universally") {
    let sample = """
    Active kernel control sockets
    kctl       0      0       113084            0  524288  524288 identityservices:668    00182 00000000 000000000000094a 00008000 00000000      1      0 000000      1      5 com.apple.net.utun_control
    kctl      80      0          160            0  524288  524288                 :470    00182 00000000 0000000000000a2a 00008000 00000000      1      0 000000      2      5 com.apple.net.utun_control
    kctl       0      0     72766222     37182806  524288  524288           mihomo:4753   00182 00000000 00000000012f8d1d 00008000 00000000      1      0 000000      7      5 com.apple.net.utun_control
    """
    let pids = NetworkInspector.parseRoutedUtunOwnerPids(netstatOutput: sample, routedTuns: ["utun6"])
    expect(pids == [4753], "Expected [4753] for utun6 (unit 7), got \(pids)")
    let empty = NetworkInspector.parseRoutedUtunOwnerPids(netstatOutput: sample, routedTuns: ["utun9"])
    expect(empty.isEmpty, "Expected empty for unused utun9")
}

runSuite("LoginItemManager writes and removes valid user LaunchAgent plist") {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("nl_login_test_\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let plistURL = tmpDir.appendingPathComponent("com.netlock.app.plist")
    expect(!LoginItemManager.isInstalled(plistURL: plistURL), "Should not exist before sync(enabled: true)")

    let okEnable = LoginItemManager.sync(enabled: true, appPath: "/Applications/NetLock.app", plistURL: plistURL)
    expect(okEnable, "sync(enabled: true) failed")
    expect(LoginItemManager.isInstalled(plistURL: plistURL), "Plist should exist after sync(enabled: true)")

    let data = try Data(contentsOf: plistURL)
    let parsed = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
    expect((parsed?["Label"] as? String) == "com.netlock.app", "Label mismatch")
    expect((parsed?["RunAtLoad"] as? Bool) == true, "RunAtLoad must be true")
    expect((parsed?["KeepAlive"] as? Bool) == false, "KeepAlive must be false")
    let progArgs = parsed?["ProgramArguments"] as? [String] ?? []
    expect(progArgs == ["/usr/bin/open", "-g", "-a", "/Applications/NetLock.app", "--args", "--background"], "ProgramArguments mismatch: \(progArgs)")

    let okDisable = LoginItemManager.sync(enabled: false, plistURL: plistURL)
    expect(okDisable, "sync(enabled: false) failed")
    expect(!LoginItemManager.isInstalled(plistURL: plistURL), "Plist should be removed after sync(enabled: false)")
}

runSuite("NativeEventMonitor filters virtual NIC noise while preserving physical pre-lock") {
    let noise = NativeEventMonitor.classifySCDynamicStoreKeys([
        "State:/Network/Interface/nan0/Link",
        "State:/Network/Interface/vmenet0/Link",
        "State:/Network/Interface/awdl0/Link",
    ])
    expect(!noise.shouldNotify && !noise.requirePreLock, "Virtual/AirDrop interfaces must be ignored")

    let rssi = NativeEventMonitor.classifySCDynamicStoreKeys(["State:/Network/Interface/en0/AirPort"])
    expect(rssi.shouldNotify && !rssi.requirePreLock, "en0/AirPort telemetry should wake without forced pre-lock")

    let vpnToggle = NativeEventMonitor.classifySCDynamicStoreKeys(["State:/Network/Interface/utun4/IPv4"])
    expect(vpnToggle.shouldNotify && !vpnToggle.requirePreLock, "utun IPv4 change should wake immediately without Wi-Fi DHCP probe")

    let physHop = NativeEventMonitor.classifySCDynamicStoreKeys(["State:/Network/Interface/en0/Link"])
    expect(physHop.shouldNotify && physHop.requirePreLock, "en0/Link change must require immediate pre-lock")

    let globalIp = NativeEventMonitor.classifySCDynamicStoreKeys(["State:/Network/Global/IPv4"])
    expect(globalIp.shouldNotify && globalIp.requirePreLock, "Global IPv4 change must require immediate pre-lock")
}

runSuite("USB/Wired F50 Pro trust, fingerprint spoofing, PF pinning, and Plan B blocked-Wi-Fi veto") {
    let f50 = WiredAdapterInfo(
        name: "F50 Pro",
        interfaceName: "en7",
        hardwareName: "F50 Pro",
        linkUp: true,
        hasDefaultRoute: true,
        ipAddress: "192.168.0.100",
        routerIp: "192.168.0.1",
        routerMac: "02:00:00:00:00:f5"
    )
    var cfg = GuardConfig(
        allowedSsids: ["MyRouter_5G", "F50 Pro"],
        blockedSsids: ["Corp-WiFi"],
        knownWiredNetworks: ["F50 Pro"],
        lastTrustedSsid: "F50 Pro",
        trustedFingerprints: [
            "MyRouter_5G": GatewayFingerprint(routerIp: "192.168.1.1", routerMac: "02:00:00:00:00:01"),
            "F50 Pro": GatewayFingerprint(routerIp: "192.168.0.1", routerMac: "02:00:00:00:00:f5"),
        ]
    )

    // 1. Allowed USB F50 Pro with Wi-Fi disconnected => TRUSTED on en7
    let f50Only = WifiState(
        interface: "en0",
        linkUp: false,
        primaryInterface: "en7",
        wiredAdapters: [f50]
    )
    let okEval = GuardStateMachine.isWifiTrusted(wifi: f50Only, cfg: cfg)
    expect(okEval.trusted && okEval.isWired && okEval.activeInterface == "en7", "Allowed F50 Pro should be trusted on en7")
    expect(okEval.matchedName == "F50 Pro", "Matched name must be F50 Pro")

    // PF TRUSTED mode pins en7 and explicitly seals en0
    let pfF50 = PfAnchorManager.buildAnchorRules(mode: .trusted, wifiIface: "en0", vpnIfaces: ["utun6"], trustedPhysicalIfaces: ["en7"])
    expect(pfF50.contains("pass quick on en7 all"), "PF must pass trusted USB iface en7")
    expect(pfF50.contains("block drop quick on en0 all"), "PF must block unused Wi-Fi en0 when trusting en7")

    // 2. Plan B: F50 Pro allowed + Wi-Fi still connected to BLOCKED Wi-Fi => LOCKDOWN veto
    let f50PlusBlockedWifi = WifiState(
        interface: "en0",
        linkUp: true,
        ipAddress: "172.18.0.10",
        routerIp: "172.18.0.1",
        routerMac: "02:00:00:00:00:02",
        ssid: "Corp-WiFi",
        ssidRedacted: false,
        primaryInterface: "en7",
        wiredAdapters: [f50]
    )
    let vetoEval = GuardStateMachine.isWifiTrusted(wifi: f50PlusBlockedWifi, cfg: cfg)
    expect(!vetoEval.trusted, "Plan B must reject even when F50 Pro is primary if blocked Wi-Fi is still connected")
    expect(vetoEval.reason.contains("断开"), "Veto reason must instruct user to disconnect blocked Wi-Fi")

    // 3. Spoofed/different router MAC on same USB port => LOCKDOWN
    let spoofedWired = WiredAdapterInfo(
        name: "F50 Pro",
        interfaceName: "en7",
        hardwareName: "F50 Pro",
        linkUp: true,
        hasDefaultRoute: true,
        ipAddress: "10.0.0.5",
        routerIp: "192.168.0.1",
        routerMac: "02:00:00:00:00:99"
    )
    let spoofEval = GuardStateMachine.isWifiTrusted(
        wifi: WifiState(interface: "en0", linkUp: false, primaryInterface: "en7", wiredAdapters: [spoofedWired]),
        cfg: cfg
    )
    expect(!spoofEval.trusted, "Wired adapter with mismatched gateway MAC must fail")

    // 4. resolvePreferredReconnectSsid skips wired F50 Pro and picks Wi-Fi
    expect(GuardStateMachine.resolvePreferredReconnectSsid(cfg: cfg) == "MyRouter_5G", "Wireless reconnect must skip wired F50 Pro")

    // 5. Unconfigured wired adapter => LOCKDOWN
    cfg.allowedSsids = ["MyRouter_5G"]
    let unallowedEval = GuardStateMachine.isWifiTrusted(wifi: f50Only, cfg: cfg)
    expect(!unallowedEval.trusted, "Unallowed wired adapter must fail closed")
}

if failCount > 0 {
    exit(1)
}
print("[OK] All Swift 6 NetLockCore tests passed.")
