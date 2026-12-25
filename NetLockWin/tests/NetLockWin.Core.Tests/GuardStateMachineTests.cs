using NetLockWin.Core;
using Xunit;

namespace NetLockWin.Core.Tests;

public sealed class GuardStateMachineTests
{
    [Fact]
    public void EvaluateStep_TransitionsThroughStandbyTrustedLockdownAndAutoReleasesOnVpnOff()
    {
        // F-01 + Red Line #1: STANDBY when VPN off
        var s1 = GuardStateMachine.EvaluateStep(sessionArmed: false, wifiOk: false, vpnActive: false);
        Assert.False(s1.SessionArmed);
        Assert.Equal(PfMode.Standby, s1.DesiredMode);
        Assert.False(s1.ShouldPreLockFirst);

        // VPN on + trusted Wi-Fi => TRUSTED
        var s2 = GuardStateMachine.EvaluateStep(sessionArmed: s1.SessionArmed, wifiOk: true, vpnActive: true);
        Assert.True(s2.SessionArmed);
        Assert.Equal(PfMode.Trusted, s2.DesiredMode);

        // VPN on + restricted/untrusted Wi-Fi => LOCKDOWN
        var s3 = GuardStateMachine.EvaluateStep(sessionArmed: s2.SessionArmed, wifiOk: false, vpnActive: true);
        Assert.True(s3.SessionArmed);
        Assert.Equal(PfMode.Lockdown, s3.DesiredMode);

        // VPN turned off while in LOCKDOWN => immediately disarm back to STANDBY
        var s4 = GuardStateMachine.EvaluateStep(sessionArmed: s3.SessionArmed, wifiOk: false, vpnActive: false);
        Assert.False(s4.SessionArmed);
        Assert.Equal(PfMode.Standby, s4.DesiredMode);
        Assert.False(s4.ShouldPreLockFirst);
    }

    [Fact]
    public void EvaluateStep_PreLocksOnPowerOrNetworkChangeOnlyWhenVpnActiveAndWakeGuardOn()
    {
        var armedPreLock = GuardStateMachine.EvaluateStep(
            sessionArmed: true,
            wifiOk: true,
            vpnActive: true,
            eventRequiresPreLock: true,
            wakeGuard: true);
        Assert.True(armedPreLock.ShouldPreLockFirst);

        var wakeGuardDisabled = GuardStateMachine.EvaluateStep(
            sessionArmed: true,
            wifiOk: true,
            vpnActive: true,
            eventRequiresPreLock: true,
            wakeGuard: false);
        Assert.False(wakeGuardDisabled.ShouldPreLockFirst);

        var vpnOffPreLock = GuardStateMachine.EvaluateStep(
            sessionArmed: false,
            wifiOk: true,
            vpnActive: false,
            eventRequiresPreLock: true,
            wakeGuard: true);
        Assert.False(vpnOffPreLock.ShouldPreLockFirst);
        Assert.Equal(PfMode.Standby, vpnOffPreLock.DesiredMode);
    }

    [Fact]
    public void IsWifiTrusted_CatchesRedactedAllowedFingerprintAndWiredBypass()
    {
        // F-02 & F-03
        var cfg = GuardConfig.MakeDefault();
        cfg.AllowedSsids.Add("MyRouter_5G");
        cfg.BlockedSsids.Add("Corp-WiFi");
        cfg.TrustedFingerprints["MyRouter_5G"] = new GatewayFingerprint("192.168.0.1", "02:00:00:00:00:01");
        cfg.BlockedFingerprints["Corp-WiFi"] = new GatewayFingerprint("192.168.31.1", "02:00:00:00:00:02");

        var redactedTrusted = new WifiState
        {
            Interface = "Wi-Fi",
            LinkUp = true,
            IpAddress = "192.168.0.63",
            RouterIp = "192.168.0.1",
            RouterMac = "02:00:00:00:00:01",
            Ssid = null,
            SsidRedacted = true
        };
        var evalOk = GuardStateMachine.IsWifiTrusted(redactedTrusted, cfg);
        Assert.True(evalOk.Trusted);
        Assert.Equal("MyRouter_5G", evalOk.MatchedName);

        var wiredBypass = new WifiState
        {
            Interface = "Wi-Fi",
            LinkUp = true,
            IpAddress = "192.168.0.63",
            RouterIp = "192.168.0.1",
            RouterMac = "02:00:00:00:00:01",
            Ssid = "MyRouter_5G",
            SsidRedacted = false,
            PrimaryInterface = "Ethernet",
            UntrustedWiredIfaces = new List<string> { "Ethernet" }
        };
        var evalWired = GuardStateMachine.IsWifiTrusted(wiredBypass, cfg);
        Assert.False(evalWired.Trusted);
        Assert.Contains("Ethernet", evalWired.Reason);
    }

    [Fact]
    public void IsWifiTrusted_PrioritizesAllowedFingerprintOnDualBandRouterSharingGatewayMac()
    {
        // F-02: Dual-band 2.4G/5G sharing the same router IP+MAC must not be falsely blocked by stale sibling block entry.
        var cfg = GuardConfig.MakeDefault();
        cfg.AllowedSsids.Add("Home_5G");
        cfg.BlockedSsids.Add("Home_2.4G");
        cfg.TrustedFingerprints["Home_5G"] = new GatewayFingerprint("192.168.1.1", "aa:bb:cc:dd:ee:01");
        cfg.BlockedFingerprints["Home_2.4G"] = new GatewayFingerprint("192.168.1.1", "aa:bb:cc:dd:ee:01");

        var redactedWifi = new WifiState
        {
            LinkUp = true,
            RouterIp = "192.168.1.1",
            RouterMac = "aa:bb:cc:dd:ee:01",
            SsidRedacted = true
        };

        var eval = GuardStateMachine.IsWifiTrusted(redactedWifi, cfg);
        Assert.True(eval.Trusted);
        Assert.Equal("Home_5G", eval.MatchedName);
    }

    [Fact]
    public void IsWifiTrusted_DetectsGatewayIpOrMacSpoofingOnAllowedSsid()
    {
        var cfg = GuardConfig.MakeDefault();
        cfg.AllowedSsids.Add("Lab_WiFi");
        cfg.TrustedFingerprints["Lab_WiFi"] = new GatewayFingerprint("192.168.10.1", "11:22:33:44:55:66");

        var wrongIp = new WifiState
        {
            LinkUp = true,
            Ssid = "Lab_WiFi",
            RouterIp = "10.0.0.1",
            RouterMac = "11:22:33:44:55:66"
        };
        var evalIp = GuardStateMachine.IsWifiTrusted(wrongIp, cfg);
        Assert.False(evalIp.Trusted);
        Assert.Contains("网关 IP 异常", evalIp.Reason);

        var wrongMac = new WifiState
        {
            LinkUp = true,
            Ssid = "Lab_WiFi",
            RouterIp = "192.168.10.1",
            RouterMac = "aa:bb:cc:dd:ee:ff"
        };
        var evalMac = GuardStateMachine.IsWifiTrusted(wrongMac, cfg);
        Assert.False(evalMac.Trusted);
        Assert.Contains("网关 MAC 异常", evalMac.Reason);

        var emptyWhitelistCfg = GuardConfig.MakeDefault();
        var anyWifi = new WifiState
        {
            LinkUp = true,
            Ssid = "Restricted-WiFi",
            RouterIp = "10.0.0.1",
            RouterMac = "aa:bb:cc:dd:ee:ff"
        };
        var evalEmpty = GuardStateMachine.IsWifiTrusted(anyWifi, emptyWhitelistCfg);
        Assert.False(evalEmpty.Trusted);
        Assert.Contains("尚未设置允许", evalEmpty.Reason);
    }

    [Fact]
    public void ApplyWifiRule_AllowClearsConflictingBlockedDualBandFingerprintAndSetsLastTrusted()
    {
        var cfg = GuardConfig.MakeDefault();
        cfg.BlockedSsids.Add("DualBand_2.4G");
        cfg.BlockedFingerprints["DualBand_2.4G"] = new GatewayFingerprint("192.168.31.1", "02:00:00:00:00:02");

        GuardStateMachine.ApplyWifiRule(
            cfg,
            ssid: "DualBand_5G",
            rule: WifiRule.Allow,
            currentSsid: "DualBand_5G",
            routerIp: "192.168.31.1",
            routerMac: "02:00:00:00:00:02");

        Assert.Contains("DualBand_5G", cfg.AllowedSsids);
        Assert.True(cfg.TrustedFingerprints.ContainsKey("DualBand_5G"));
        Assert.False(cfg.BlockedFingerprints.ContainsKey("DualBand_2.4G"));
        Assert.Equal("DualBand_5G", cfg.LastTrustedSsid);
    }

    [Fact]
    public void ResolveTargetDns_HandlesFollowVpnPresetsAndCustom()
    {
        var cfg = GuardConfig.MakeDefault();
        Assert.Empty(GuardStateMachine.ResolveTargetDns(cfg));

        cfg.DnsMode = DnsPresetModes.Auto;
        Assert.Equal(new[] { "223.5.5.5", "1.1.1.1" }, GuardStateMachine.ResolveTargetDns(cfg));

        cfg.DnsMode = DnsPresetModes.Cn;
        Assert.Equal(new[] { "223.5.5.5", "119.29.29.29" }, GuardStateMachine.ResolveTargetDns(cfg));

        cfg.DnsMode = DnsPresetModes.Global;
        Assert.Equal(new[] { "1.1.1.1", "8.8.8.8" }, GuardStateMachine.ResolveTargetDns(cfg));

        cfg.DnsMode = DnsPresetModes.Custom;
        cfg.LockedDns = GuardStateMachine.ParseCustomDns("9.9.9.9, 1.1.1.1, invalid, 9.9.9.9");
        Assert.Equal(new[] { "9.9.9.9", "1.1.1.1" }, GuardStateMachine.ResolveTargetDns(cfg));
    }

    [Fact]
    public void DeriveUiState_And_PreferredReconnectSsid_FollowMacBenchmark()
    {
        Assert.Equal(ProtectionUiState.Off, GuardStateMachine.DeriveUiState(null));
        Assert.Equal(ProtectionUiState.Off, GuardStateMachine.DeriveUiState(new RuntimeStatus { Running = false, PfMode = "LOCKDOWN" }));
        Assert.Equal(ProtectionUiState.Standby, GuardStateMachine.DeriveUiState(new RuntimeStatus { Running = true, PfMode = "STANDBY" }));
        Assert.Equal(ProtectionUiState.Trusted, GuardStateMachine.DeriveUiState(new RuntimeStatus { Running = true, PfMode = "TRUSTED" }));
        Assert.Equal(ProtectionUiState.Lockdown, GuardStateMachine.DeriveUiState(new RuntimeStatus { Running = true, PfMode = "LOCKDOWN" }));
        Assert.Equal(ProtectionUiState.Lockdown, GuardStateMachine.DeriveUiState(new RuntimeStatus { Running = true, PfMode = "RECONNECT_PROBE" }));

        var cfg = GuardConfig.MakeDefault();
        cfg.AllowedSsids = new List<string> { "HomeWiFi", "Personal-Hotspot" };
        cfg.LastTrustedSsid = "HomeWiFi";
        var status = new RuntimeStatus { LastTrustedSsid = "Personal-Hotspot" };
        Assert.Equal("Personal-Hotspot", GuardStateMachine.ResolvePreferredReconnectSsid(cfg, status));
    }

    [Fact]
    public void UsbWiredAdapter_F50Pro_SupportsAllowSpoofCheckAndPlanBVeto()
    {
        var f50 = new WiredAdapterInfo
        {
            Name = "F50 Pro",
            InterfaceName = "Ethernet 2",
            HardwareName = "Remote NDIS Compatible Device",
            LinkUp = true,
            HasDefaultRoute = true,
            IpAddress = "192.168.0.100",
            RouterIp = "192.168.0.1",
            RouterMac = "02:00:00:00:00:f5"
        };

        var cfg = GuardConfig.MakeDefault("WLAN", "WLAN");
        cfg.AllowedSsids.Add("HomeWiFi");
        cfg.BlockedSsids.Add("Corp-WiFi");
        cfg.TrustedFingerprints["HomeWiFi"] = new GatewayFingerprint("192.168.1.1", "02:00:00:00:00:01");

        // Apply Allow rule on F50 Pro => records KnownWiredNetworks + TrustedFingerprints without hijacking LastTrustedSsid
        GuardStateMachine.ApplyWifiRule(
            cfg,
            ssid: "F50 Pro",
            rule: WifiRule.Allow,
            currentSsid: "F50 Pro",
            routerIp: "192.168.0.1",
            routerMac: "02:00:00:00:00:f5",
            isWired: true);

        Assert.Contains("F50 Pro", cfg.KnownWiredNetworks);
        Assert.Contains("F50 Pro", cfg.AllowedSsids);
        Assert.True(cfg.TrustedFingerprints.ContainsKey("F50 Pro"));
        Assert.Equal("HomeWiFi", GuardStateMachine.ResolvePreferredReconnectSsid(cfg, null));

        // 1. F50 Pro active with Wi-Fi disconnected => Trusted
        var okEval = GuardStateMachine.IsWifiTrusted(
            new WifiState
            {
                Interface = "WLAN",
                LinkUp = false,
                PrimaryInterface = "Ethernet 2",
                WiredAdapters = new List<WiredAdapterInfo> { f50 }
            },
            cfg);
        Assert.True(okEval.Trusted);
        Assert.True(okEval.IsWired);
        Assert.Equal("F50 Pro", okEval.MatchedName);

        // 2. Plan B: F50 Pro active while still connected to BLOCKED Wi-Fi => Lockdown veto
        var vetoEval = GuardStateMachine.IsWifiTrusted(
            new WifiState
            {
                Interface = "WLAN",
                LinkUp = true,
                Ssid = "Corp-WiFi",
                IpAddress = "172.18.0.10",
                RouterIp = "172.18.0.1",
                RouterMac = "02:00:00:00:00:02",
                PrimaryInterface = "Ethernet 2",
                WiredAdapters = new List<WiredAdapterInfo> { f50 }
            },
            cfg);
        Assert.False(vetoEval.Trusted);
        Assert.Contains("断开", vetoEval.Reason);

        // 3. Different gateway MAC on same adapter name => Lockdown
        var spoofedEval = GuardStateMachine.IsWifiTrusted(
            new WifiState
            {
                Interface = "WLAN",
                LinkUp = false,
                PrimaryInterface = "Ethernet 2",
                WiredAdapters = new List<WiredAdapterInfo> { f50 with { RouterMac = "02:00:00:00:00:99" } }
            },
            cfg);
        Assert.False(spoofedEval.Trusted);
    }

    [Fact]
    public void ConsecutiveConditionDebouncer_TracksResetAndThreshold()
    {
        var debouncer = new ConsecutiveConditionDebouncer(requiredConsecutiveHits: 3);
        Assert.False(debouncer.Record(true));
        Assert.Equal(1, debouncer.ConsecutiveHits);
        Assert.False(debouncer.Record(true));
        Assert.Equal(2, debouncer.ConsecutiveHits);
        Assert.False(debouncer.Record(false));
        Assert.Equal(0, debouncer.ConsecutiveHits);
        Assert.False(debouncer.Record(true));
        Assert.False(debouncer.Record(true));
        Assert.True(debouncer.Record(true));
        Assert.Equal(3, debouncer.ConsecutiveHits);
        debouncer.Reset();
        Assert.Equal(0, debouncer.ConsecutiveHits);
    }
}
