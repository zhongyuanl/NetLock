using System.Text.Json.Serialization;

namespace NetLockWin.Core;

public enum PfMode
{
    Standby,
    Trusted,
    Lockdown,
    ReconnectProbe,
    Off
}

public static class PfModeExtensions
{
    public static string ToWireString(this PfMode mode) => mode switch
    {
        PfMode.Standby => "STANDBY",
        PfMode.Trusted => "TRUSTED",
        PfMode.Lockdown => "LOCKDOWN",
        PfMode.ReconnectProbe => "RECONNECT_PROBE",
        PfMode.Off => "OFF",
        _ => "OFF"
    };

    public static PfMode ParsePfMode(string? raw) => (raw ?? string.Empty).Trim().ToUpperInvariant() switch
    {
        "STANDBY" => PfMode.Standby,
        "TRUSTED" => PfMode.Trusted,
        "LOCKDOWN" => PfMode.Lockdown,
        "RECONNECT_PROBE" => PfMode.ReconnectProbe,
        "OFF" => PfMode.Off,
        _ => PfMode.Off
    };
}

public enum ProtectionUiState
{
    Off,
    Standby,
    Trusted,
    Lockdown
}

public enum WifiRule
{
    Allow,
    Block,
    None
}

public static class DnsPresetModes
{
    public const string FollowVpn = "follow_vpn";
    public const string Auto = "auto";
    public const string Cn = "cn";
    public const string Global = "global";
    public const string Custom = "custom";
}

public static class VpnDetectModes
{
    public const string Auto = "auto";
    public const string TunOnly = "tun_only";
    public const string PortsOnly = "ports_only";
}

public static class AppearanceModes
{
    public const string System = "system";
    public const string Light = "light";
    public const string Dark = "dark";
}

public sealed record GatewayFingerprint
{
    [JsonPropertyName("router_ip")]
    public string RouterIp { get; init; } = string.Empty;

    private readonly string _routerMac = string.Empty;

    [JsonPropertyName("router_mac")]
    public string RouterMac
    {
        get => _routerMac;
        init => _routerMac = (value ?? string.Empty).Trim().ToLowerInvariant();
    }

    public GatewayFingerprint() { }

    public GatewayFingerprint(string routerIp, string routerMac)
    {
        RouterIp = (routerIp ?? string.Empty).Trim();
        _routerMac = (routerMac ?? string.Empty).Trim().ToLowerInvariant();
    }
}

public sealed class GuardConfig
{
    [JsonPropertyName("wifi_iface")]
    public string WifiIface { get; set; } = "Wi-Fi";

    [JsonPropertyName("service_name")]
    public string ServiceName { get; set; } = "WLAN";

    [JsonPropertyName("guard_enabled")]
    public bool GuardEnabled { get; set; } = true;

    [JsonPropertyName("allowed_ssids")]
    public List<string> AllowedSsids { get; set; } = new();

    [JsonPropertyName("blocked_ssids")]
    public List<string> BlockedSsids { get; set; } = new();

    [JsonPropertyName("known_wired_networks")]
    public List<string> KnownWiredNetworks { get; set; } = new();

    [JsonPropertyName("last_trusted_ssid")]
    public string? LastTrustedSsid { get; set; }

    [JsonPropertyName("trusted_fingerprints")]
    public Dictionary<string, GatewayFingerprint> TrustedFingerprints { get; set; } = new(StringComparer.Ordinal);

    [JsonPropertyName("blocked_fingerprints")]
    public Dictionary<string, GatewayFingerprint> BlockedFingerprints { get; set; } = new(StringComparer.Ordinal);

    [JsonPropertyName("expected_vpn_ifaces")]
    public List<string> ExpectedVpnIfaces { get; set; } = new();

    [JsonPropertyName("watch_proxy_ports")]
    public List<int> WatchProxyPorts { get; set; } = new(NetLockConstants.DefaultWatchProxyPorts);

    [JsonPropertyName("vpn_detect_mode")]
    public string VpnDetectMode { get; set; } = VpnDetectModes.Auto;

    [JsonPropertyName("dns_mode")]
    public string DnsMode { get; set; } = DnsPresetModes.FollowVpn;

    [JsonPropertyName("lock_dns")]
    public bool LockDns { get; set; }

    [JsonPropertyName("locked_dns")]
    public List<string> LockedDns { get; set; } = new(NetLockConstants.DefaultLockedDns);

    [JsonPropertyName("disable_ipv6")]
    public bool DisableIpv6 { get; set; } = true;

    [JsonPropertyName("wake_guard")]
    public bool WakeGuard { get; set; } = true;

    [JsonPropertyName("auto_reconnect_trusted")]
    public bool AutoReconnectTrusted { get; set; }

    [JsonPropertyName("launch_at_boot")]
    public bool LaunchAtBoot { get; set; } = true;

    [JsonPropertyName("keep_running_on_close")]
    public bool KeepRunningOnClose { get; set; } = true;

    [JsonPropertyName("warn_vpn_without_guard")]
    public bool WarnVpnWithoutGuard { get; set; } = true;

    [JsonPropertyName("hide_taskbar_icon")]
    public bool HideTaskbarIcon { get; set; } = true;

    [JsonPropertyName("appearance")]
    public string Appearance { get; set; } = AppearanceModes.System;

    [JsonPropertyName("poll_interval_sec")]
    public double PollIntervalSec { get; set; } = 0.5;

    public static GuardConfig MakeDefault(string wifiIface = "Wi-Fi", string serviceName = "WLAN") => new()
    {
        WifiIface = wifiIface,
        ServiceName = serviceName,
        GuardEnabled = true,
        AllowedSsids = new List<string>(),
        BlockedSsids = new List<string>(),
        KnownWiredNetworks = new List<string>(),
        LastTrustedSsid = null,
        TrustedFingerprints = new Dictionary<string, GatewayFingerprint>(StringComparer.Ordinal),
        BlockedFingerprints = new Dictionary<string, GatewayFingerprint>(StringComparer.Ordinal),
        ExpectedVpnIfaces = new List<string>(),
        WatchProxyPorts = new List<int>(NetLockConstants.DefaultWatchProxyPorts),
        VpnDetectMode = VpnDetectModes.Auto,
        DnsMode = DnsPresetModes.FollowVpn,
        LockDns = false,
        LockedDns = new List<string>(NetLockConstants.DefaultLockedDns),
        DisableIpv6 = true,
        WakeGuard = true,
        AutoReconnectTrusted = false,
        LaunchAtBoot = true,
        KeepRunningOnClose = true,
        WarnVpnWithoutGuard = true,
        HideTaskbarIcon = true,
        Appearance = AppearanceModes.System,
        PollIntervalSec = 0.5
    };

    public GuardConfig DeepClone()
    {
        var trusted = new Dictionary<string, GatewayFingerprint>(StringComparer.Ordinal);
        foreach (var kv in TrustedFingerprints)
        {
            trusted[kv.Key] = kv.Value with { };
        }
        var blocked = new Dictionary<string, GatewayFingerprint>(StringComparer.Ordinal);
        foreach (var kv in BlockedFingerprints)
        {
            blocked[kv.Key] = kv.Value with { };
        }
        return new GuardConfig
        {
            WifiIface = WifiIface,
            ServiceName = ServiceName,
            GuardEnabled = GuardEnabled,
            AllowedSsids = new List<string>(AllowedSsids),
            BlockedSsids = new List<string>(BlockedSsids),
            KnownWiredNetworks = new List<string>(KnownWiredNetworks),
            LastTrustedSsid = LastTrustedSsid,
            TrustedFingerprints = trusted,
            BlockedFingerprints = blocked,
            ExpectedVpnIfaces = new List<string>(ExpectedVpnIfaces),
            WatchProxyPorts = new List<int>(WatchProxyPorts),
            VpnDetectMode = VpnDetectMode,
            DnsMode = DnsMode,
            LockDns = LockDns,
            LockedDns = new List<string>(LockedDns),
            DisableIpv6 = DisableIpv6,
            WakeGuard = WakeGuard,
            AutoReconnectTrusted = AutoReconnectTrusted,
            LaunchAtBoot = LaunchAtBoot,
            KeepRunningOnClose = KeepRunningOnClose,
            WarnVpnWithoutGuard = WarnVpnWithoutGuard,
            HideTaskbarIcon = HideTaskbarIcon,
            Appearance = Appearance,
            PollIntervalSec = PollIntervalSec
        };
    }
}

public sealed record WiredAdapterInfo
{
    [JsonPropertyName("name")]
    public string Name { get; init; } = string.Empty;

    [JsonPropertyName("interface_name")]
    public string InterfaceName { get; init; } = string.Empty;

    [JsonPropertyName("hardware_name")]
    public string HardwareName { get; init; } = string.Empty;

    [JsonPropertyName("link_up")]
    public bool LinkUp { get; init; }

    [JsonPropertyName("has_default_route")]
    public bool HasDefaultRoute { get; init; }

    [JsonPropertyName("ip_address")]
    public string? IpAddress { get; init; }

    [JsonPropertyName("router_ip")]
    public string? RouterIp { get; init; }

    private readonly string? _routerMac;

    [JsonPropertyName("router_mac")]
    public string? RouterMac
    {
        get => _routerMac;
        init => _routerMac = string.IsNullOrWhiteSpace(value) ? null : value.Trim().ToLowerInvariant();
    }
}

public sealed record WifiState
{
    public string Interface { get; init; } = "Wi-Fi";
    public string ServiceName { get; init; } = "WLAN";
    public bool LinkUp { get; init; }
    public string? IpAddress { get; init; }
    public string? RouterIp { get; init; }
    public string? RouterMac { get; init; }
    public string? Ssid { get; init; }
    public string? Bssid { get; init; }
    public bool SsidRedacted { get; init; }
    public string? PrimaryInterface { get; init; }
    public List<string> UntrustedWiredIfaces { get; init; } = new();
    public List<WiredAdapterInfo> WiredAdapters { get; init; } = new();
}

public sealed record VpnState
{
    public bool Active { get; init; }
    public List<string> Interfaces { get; init; } = new();
    public List<string> RoutedTuns { get; init; } = new();
    public List<int> ProxyPortsOpen { get; init; } = new();
    public List<string> ActiveRasVpns { get; init; } = new();
    public string Summary { get; init; } = "No active VPN/Proxy detected";
}

public sealed class RuntimeStatus
{
    [JsonPropertyName("running")]
    public bool Running { get; set; }

    [JsonPropertyName("daemon_version")]
    public string? DaemonVersion { get; set; }

    [JsonPropertyName("pid")]
    public int? Pid { get; set; }

    [JsonPropertyName("session_armed")]
    public bool? SessionArmed { get; set; }

    [JsonPropertyName("pf_mode")]
    public string PfMode { get; set; } = "OFF";

    [JsonPropertyName("wifi_ok")]
    public bool? WifiOk { get; set; }

    [JsonPropertyName("wifi_reason")]
    public string? WifiReason { get; set; }

    [JsonPropertyName("vpn_active")]
    public bool? VpnActive { get; set; }

    [JsonPropertyName("vpn_summary")]
    public string? VpnSummary { get; set; }

    [JsonPropertyName("router_ip")]
    public string? RouterIp { get; set; }

    [JsonPropertyName("router_mac")]
    public string? RouterMac { get; set; }

    [JsonPropertyName("ssid")]
    public string? Ssid { get; set; }

    [JsonPropertyName("matched_network_name")]
    public string? MatchedNetworkName { get; set; }

    [JsonPropertyName("last_trusted_ssid")]
    public string? LastTrustedSsid { get; set; }

    [JsonPropertyName("primary_interface")]
    public string? PrimaryInterface { get; set; }

    [JsonPropertyName("untrusted_wired_ifaces")]
    public List<string>? UntrustedWiredIfaces { get; set; }

    [JsonPropertyName("active_egress_interface")]
    public string? ActiveEgressInterface { get; set; }

    [JsonPropertyName("active_is_wired")]
    public bool? ActiveIsWired { get; set; }

    [JsonPropertyName("active_network_name")]
    public string? ActiveNetworkName { get; set; }

    [JsonPropertyName("wired_adapters")]
    public List<WiredAdapterInfo>? WiredAdapters { get; set; }

    [JsonPropertyName("updated_at")]
    public string UpdatedAt { get; set; } = string.Empty;
}

public sealed record WifiNetworkItem(
    string Ssid,
    WifiRule Rule,
    bool IsCurrent = false,
    bool HasFingerprint = false,
    bool IsWired = false,
    bool IsConnected = false,
    string? HardwareSubtitle = null
);

public sealed class AuditRecord
{
    [JsonPropertyName("ts")]
    public string Ts { get; set; } = string.Empty;

    [JsonPropertyName("level")]
    public string Level { get; set; } = "info";

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;

    public AuditRecord() { }

    public AuditRecord(string ts, string level, string message)
    {
        Ts = ts;
        Level = level;
        Message = message;
    }
}

public sealed record TrustEvaluation(
    bool Trusted,
    string? MatchedName,
    string Reason,
    string? ActiveInterface = null,
    bool IsWired = false,
    IReadOnlyList<string>? UntrustedWiredIfaces = null
);

public sealed record GuardStepEvaluation(
    bool SessionArmed,
    PfMode DesiredMode,
    bool ShouldPreLockFirst
);

public sealed class InterfaceSnapshot
{
    [JsonPropertyName("interface_name")]
    public string InterfaceName { get; set; } = string.Empty;

    [JsonPropertyName("interface_guid")]
    public string InterfaceGuid { get; set; } = string.Empty;

    [JsonPropertyName("dns_dhcp")]
    public bool DnsDhcp { get; set; } = true;

    [JsonPropertyName("dns_servers")]
    public List<string> DnsServers { get; set; } = new();

    [JsonPropertyName("ipv6_enabled")]
    public bool Ipv6Enabled { get; set; } = true;
}

public sealed class NetworkSnapshot
{
    [JsonPropertyName("created_at")]
    public string CreatedAt { get; set; } = string.Empty;

    [JsonPropertyName("wifi_iface")]
    public string WifiIface { get; set; } = "Wi-Fi";

    [JsonPropertyName("interfaces")]
    public List<InterfaceSnapshot> Interfaces { get; set; } = new();
}

public sealed class WinInetProxyBaseline
{
    [JsonPropertyName("hive_key")]
    public string HiveKey { get; set; } = string.Empty;

    [JsonPropertyName("proxy_enable")]
    public bool ProxyEnable { get; set; }

    [JsonPropertyName("proxy_server")]
    public string ProxyServer { get; set; } = string.Empty;
}

public sealed class AdapterDnsBaseline
{
    [JsonPropertyName("interface_name")]
    public string InterfaceName { get; set; } = string.Empty;

    [JsonPropertyName("interface_guid")]
    public string InterfaceGuid { get; set; } = string.Empty;

    [JsonPropertyName("dns_dhcp")]
    public bool DnsDhcp { get; set; } = true;

    [JsonPropertyName("dns_servers")]
    public List<string> DnsServers { get; set; } = new();
}

public sealed class ProxyBaselineSnapshot
{
    [JsonPropertyName("saved_at")]
    public string SavedAt { get; set; } = string.Empty;

    [JsonPropertyName("wininet")]
    public Dictionary<string, WinInetProxyBaseline> WinInet { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    [JsonPropertyName("adapters")]
    public Dictionary<string, AdapterDnsBaseline> Adapters { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}
