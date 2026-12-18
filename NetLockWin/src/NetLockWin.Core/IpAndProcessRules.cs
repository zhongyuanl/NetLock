using System.Net.NetworkInformation;

namespace NetLockWin.Core;

public enum AdapterKind
{
    Wifi,
    WiredPhysical,
    VpnTunnel,
    IgnoredNoise,
    Loopback
}

public static class IpAndProcessRules
{
    private static readonly string[] NoiseTokens =
    {
        "hyper-v",
        "vethernet",
        "wsl",
        "vmware",
        "vmnet",
        "virtualbox",
        "vbox",
        "bluetooth",
        "wi-fi direct",
        "wifi direct",
        "microsoft hosted network",
        "teredo",
        "isatap",
        "6to4",
        "ip-https",
        "km-test",
        "npcap",
        "docker",
        "podman",
        "microsoft kernel debug",
        "wan miniport",
        "ras async",
        "qos packet scheduler",
        "wfp"
    };

    private static readonly string[] VpnAdapterTokens =
    {
        "wintun",
        "wireguard",
        "tun",
        "tap-windows",
        "openvpn",
        "sing-box",
        "mihomo",
        "clash",
        "meta",
        "nekoray",
        "nekobox",
        "v2ray",
        "tailscale",
        "zerotier",
        "easytier",
        "radmin",
        "hamachi",
        "netbird",
        "letsvpn",
        "anyconnect",
        "cisco",
        "fortinet",
        "fortissl",
        "globalprotect",
        "pulse secure",
        "juniper",
        "nordlynx",
        "mullvad",
        "protonvpn",
        "surfshark",
        "expressvpn",
        "windscribe",
        "astrill",
        "ikev2",
        "l2tp",
        "pptp",
        "sstp"
    };

    private static readonly string[] ProtectedSystemProcessNames =
    {
        "idle",
        "system",
        "registry",
        "smss",
        "csrss",
        "wininit",
        "services",
        "lsass",
        "svchost",
        "winlogon",
        "dwm",
        "explorer",
        "taskmgr",
        "netlock",
        "netlockservice",
        "netlock.app",
        "netlockwin.app",
        "netlockwin.service"
    };

    private static readonly string[] KnownVpnProcessTokens =
    {
        "clash",
        "mihomo",
        "flclash",
        "verge",
        "v2ray",
        "xray",
        "sing-box",
        "hiddify",
        "nekoray",
        "nekobox",
        "shadowsocks",
        "wireguard",
        "openvpn",
        "tailscale",
        "proxifier",
        "sstap",
        "netch",
        "apex",
        "qytapp"
    };

    /// <summary>
    /// F-06: Filters out Hyper-V, WSL, VMware, VirtualBox, Docker, Bluetooth PAN, Wi-Fi Direct,
    /// Teredo, Loopback and WAN Miniport noise so background virtual NIC telemetry never triggers false pre-locks.
    /// </summary>
    public static bool IsIgnoredNoiseInterface(string? name, string? description, NetworkInterfaceType? type = null)
    {
        if (type == NetworkInterfaceType.Loopback)
        {
            return true;
        }

        var combined = $"{name ?? string.Empty} {description ?? string.Empty}".ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(combined))
        {
            return false;
        }

        foreach (var token in NoiseTokens)
        {
            if (combined.Contains(token, StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// F-03 / F-06 / F-14: Classifies a Windows network adapter into Wifi, VpnTunnel, WiredPhysical, Loopback, or IgnoredNoise.
    /// </summary>
    public static AdapterKind ClassifyNetworkAdapter(
        string? name,
        string? description,
        NetworkInterfaceType type,
        string? configuredWifiIface = null)
    {
        if (type == NetworkInterfaceType.Loopback)
        {
            return AdapterKind.Loopback;
        }

        var combined = $"{name ?? string.Empty} {description ?? string.Empty}".ToLowerInvariant();

        // Check VPN tunnel signatures before generic noise so Wintun/WireGuard/OpenVPN are recognized as VPNs.
        if (type == NetworkInterfaceType.Tunnel || type == NetworkInterfaceType.Ppp)
        {
            // Teredo / ISATAP / 6to4 are Windows transition tunnels, not user VPN tunnels.
            if (combined.Contains("teredo", StringComparison.Ordinal)
                || combined.Contains("isatap", StringComparison.Ordinal)
                || combined.Contains("6to4", StringComparison.Ordinal)
                || combined.Contains("ip-https", StringComparison.Ordinal))
            {
                return AdapterKind.IgnoredNoise;
            }
            return AdapterKind.VpnTunnel;
        }

        foreach (var vpnToken in VpnAdapterTokens)
        {
            if (combined.Contains(vpnToken, StringComparison.Ordinal))
            {
                return AdapterKind.VpnTunnel;
            }
        }

        if (IsIgnoredNoiseInterface(name, description, type))
        {
            return AdapterKind.IgnoredNoise;
        }

        if (type == NetworkInterfaceType.Wireless80211
            || (!string.IsNullOrWhiteSpace(configuredWifiIface)
                && string.Equals(name?.Trim(), configuredWifiIface.Trim(), StringComparison.OrdinalIgnoreCase)))
        {
            return AdapterKind.Wifi;
        }

        return AdapterKind.WiredPhysical;
    }

    /// <summary>
    /// F-14: Parses Windows WinINET registry values (ProxyEnable + ProxyServer) to extract loopback proxy ports.
    /// Supports both single-host ("127.0.0.1:7897") and per-protocol ("http=127.0.0.1:7890;socks=localhost:10808") forms.
    /// </summary>
    public static List<int> ParseWinInetLoopbackProxyPorts(bool proxyEnabled, string? proxyServerRaw)
    {
        if (!proxyEnabled || string.IsNullOrWhiteSpace(proxyServerRaw))
        {
            return new List<int>();
        }

        var ports = new SortedSet<int>();
        var segments = proxyServerRaw.Split(';', StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawSeg in segments)
        {
            var seg = rawSeg.Trim();
            var eqIdx = seg.IndexOf('=');
            if (eqIdx >= 0)
            {
                seg = seg[(eqIdx + 1)..].Trim();
            }

            if (!TryExtractLoopbackPort(seg, out var port))
            {
                continue;
            }
            ports.Add(port);
        }

        return ports.ToList();
    }

    private static bool TryExtractLoopbackPort(string endpoint, out int port)
    {
        port = 0;
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        string host;
        string portStr;
        if (endpoint.StartsWith("[::1]:", StringComparison.Ordinal))
        {
            host = "::1";
            portStr = endpoint["[::1]:".Length..];
        }
        else
        {
            var lastColon = endpoint.LastIndexOf(':');
            if (lastColon <= 0 || lastColon == endpoint.Length - 1)
            {
                return false;
            }
            host = endpoint[..lastColon].Trim();
            portStr = endpoint[(lastColon + 1)..].Trim();
        }

        if (!string.Equals(host, "127.0.0.1", StringComparison.Ordinal)
            && !string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(host, "::1", StringComparison.Ordinal))
        {
            return false;
        }

        return int.TryParse(portStr, out port) && port is > 0 and <= 65535;
    }

    /// <summary>
    /// F-14: Combines TUN routes, active loopback proxy ports, and Windows RAS VPN connections according to detectMode.
    /// </summary>
    public static VpnState EvaluateVpnState(
        IEnumerable<string> interfacesWithIp,
        IEnumerable<string> routedTuns,
        IEnumerable<int> openProxyPorts,
        IEnumerable<string> activeRasVpns,
        string detectMode = VpnDetectModes.Auto)
    {
        var checkTun = detectMode == VpnDetectModes.Auto || detectMode == VpnDetectModes.TunOnly;
        var checkPorts = detectMode == VpnDetectModes.Auto || detectMode == VpnDetectModes.PortsOnly;

        var ifaceList = checkTun ? interfacesWithIp.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToList() : new List<string>();
        var tunList = checkTun ? routedTuns.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToList() : new List<string>();
        var rasList = checkTun ? activeRasVpns.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToList() : new List<string>();
        var portList = checkPorts ? openProxyPorts.Distinct().OrderBy(x => x).ToList() : new List<int>();

        bool active = tunList.Count > 0 || rasList.Count > 0 || portList.Count > 0;
        var summaryParts = new List<string>();
        if (tunList.Count > 0)
        {
            summaryParts.Add($"TUN/VPN={string.Join(",", tunList)}");
        }
        if (rasList.Count > 0)
        {
            summaryParts.Add($"SysVPN={string.Join(",", rasList)}");
        }
        if (portList.Count > 0)
        {
            summaryParts.Add($"ProxyPort={string.Join(",", portList)}");
        }

        var summary = summaryParts.Count == 0
            ? "No active VPN/Proxy detected"
            : string.Join(" | ", summaryParts);

        return new VpnState
        {
            Active = active,
            Interfaces = ifaceList,
            RoutedTuns = tunList,
            ProxyPortsOpen = portList,
            ActiveRasVpns = rasList,
            Summary = summary
        };
    }

    public static bool IsProtectedSystemOrNetLockProcess(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return true;
        }
        var norm = Path.GetFileNameWithoutExtension(processName.Trim()).ToLowerInvariant();
        if (norm.Contains("netlock", StringComparison.Ordinal))
        {
            return true;
        }
        return ProtectedSystemProcessNames.Contains(norm, StringComparer.Ordinal);
    }

    public static bool IsKnownVpnProcessName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }
        var norm = Path.GetFileNameWithoutExtension(processName.Trim()).ToLowerInvariant();
        if (IsProtectedSystemOrNetLockProcess(norm))
        {
            return false;
        }
        return KnownVpnProcessTokens.Any(t => norm.Contains(t, StringComparison.Ordinal));
    }
}
