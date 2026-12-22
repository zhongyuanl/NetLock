using System.Diagnostics;
using System.Net.NetworkInformation;
using Microsoft.Win32;
using NetLockWin.Core;

namespace NetLockWin.Service;

/// <summary>
/// F-08: Captures original DNS (DHCP vs static) and IPv6 binding state before applying
/// NetLock DNS/IPv6 hardening, and restores them identically on disarm/exit/uninstall.
/// </summary>
public sealed class NetworkSnapshotManager
{
    private const string TcpipInterfacesKey = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";

    public NetworkSnapshot? SaveIfNeeded(ConfigStore store, string wifiIface)
    {
        var existing = store.LoadSnapshot();
        if (existing is not null)
        {
            return existing;
        }

        var snapshot = new NetworkSnapshot
        {
            CreatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
            WifiIface = wifiIface
        };

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            var kind = IpAndProcessRules.ClassifyNetworkAdapter(nic.Name, nic.Description, nic.NetworkInterfaceType, wifiIface);
            if (kind != AdapterKind.Wifi && kind != AdapterKind.WiredPhysical)
            {
                continue;
            }

            var (dnsDhcp, dnsServers) = ReadInterfaceDnsConfig(nic.Id);
            bool ipv6Enabled = nic.Supports(NetworkInterfaceComponent.IPv6);

            snapshot.Interfaces.Add(new InterfaceSnapshot
            {
                InterfaceName = nic.Name,
                InterfaceGuid = nic.Id,
                DnsDhcp = dnsDhcp,
                DnsServers = dnsServers,
                Ipv6Enabled = ipv6Enabled
            });
        }

        _ = store.SaveSnapshotIfNeeded(snapshot);
        return snapshot;
    }

    public void ApplyHardening(GuardConfig cfg, string wifiIface)
    {
        var targetDns = GuardStateMachine.ResolveTargetDns(cfg);
        if (targetDns.Count > 0)
        {
            RunNetsh($"interface ipv4 set dnsservers name=\"{EscapeArg(wifiIface)}\" static {targetDns[0]} primary no");
            for (int i = 1; i < targetDns.Count; i++)
            {
                RunNetsh($"interface ipv4 add dnsservers name=\"{EscapeArg(wifiIface)}\" {targetDns[i]} index={i + 1} no");
            }
        }

        if (cfg.DisableIpv6)
        {
            SetInterfaceIpv6Enabled(wifiIface, enabled: false);
        }
    }

    public NetworkSnapshot? Restore(ConfigStore store)
    {
        var snapshot = store.LoadSnapshot();
        if (snapshot is null)
        {
            return null;
        }

        bool dns53Alive = VpnAndProxyInspector.IsLocalDns53Listening();
        foreach (var iface in snapshot.Interfaces)
        {
            var (useDhcp, safeServers) = ProxyRecoveryRules.SanitizeRestoreDns(iface.DnsDhcp, iface.DnsServers, dns53Alive);
            ApplyAdapterDns(iface.InterfaceName, useDhcp, safeServers);
            SetInterfaceIpv6Enabled(iface.InterfaceName, iface.Ipv6Enabled);
        }

        store.DeleteSnapshot();
        return snapshot;
    }

    public static void ApplyAdapterDns(string interfaceName, bool useDhcp, IReadOnlyList<string> servers)
    {
        if (useDhcp || servers.Count == 0)
        {
            RunNetsh($"interface ipv4 set dnsservers name=\"{EscapeArg(interfaceName)}\" source=dhcp");
        }
        else
        {
            RunNetsh($"interface ipv4 set dnsservers name=\"{EscapeArg(interfaceName)}\" static {servers[0]} primary no");
            for (int i = 1; i < servers.Count; i++)
            {
                RunNetsh($"interface ipv4 add dnsservers name=\"{EscapeArg(interfaceName)}\" {servers[i]} index={i + 1} no");
            }
        }
    }

    public static (bool DnsDhcp, List<string> Servers) ReadInterfaceDnsConfig(string interfaceGuid)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"{TcpipInterfacesKey}\{interfaceGuid}", writable: false);
            if (key is null)
            {
                return (true, new List<string>());
            }

            var staticRaw = (key.GetValue("NameServer") as string ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(staticRaw))
            {
                return (true, new List<string>());
            }

            var servers = GuardStateMachine.ParseCustomDns(staticRaw);
            return (servers.Count == 0, servers);
        }
        catch
        {
            return (true, new List<string>());
        }
    }

    private static void SetInterfaceIpv6Enabled(string interfaceName, bool enabled)
    {
        var verb = enabled ? "Enable-NetAdapterBinding" : "Disable-NetAdapterBinding";
        _ = RunPowerShell($"{verb} -Name '{interfaceName.Replace("'", "''")}' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue");
    }

    private static void RunNetsh(string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            p?.WaitForExit(3000);
        }
        catch
        {
            // Best-effort network restoration.
        }
    }

    private static (int ExitCode, string Stdout) RunPowerShell(string command)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "powershell",
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{command.Replace("\"", "\\\"")}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (p is null) return (-1, string.Empty);
            var stdout = p.StandardOutput.ReadToEnd();
            p.WaitForExit(4000);
            return (p.ExitCode, stdout);
        }
        catch
        {
            return (-1, string.Empty);
        }
    }

    private static string EscapeArg(string s) => s.Replace("\"", string.Empty);
}
