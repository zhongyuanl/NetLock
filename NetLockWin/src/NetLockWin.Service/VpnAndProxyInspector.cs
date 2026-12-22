using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using NetLockWin.Core;

namespace NetLockWin.Service;

/// <summary>
/// F-14 / F-15:
/// Universal Windows VPN & proxy inspector and process-tree terminator.
/// Detects (1) routed VPN tunnel NICs, (2) WinINET loopback proxy settings across user hives,
/// (3) active local proxy TCP listeners, and (4) built-in Windows RAS VPN connections.
/// </summary>
public sealed class VpnAndProxyInspector
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_LISTENER = 3;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
    private const int INTERNET_OPTION_REFRESH = 37;

    public VpnState GetVpnState(
        IReadOnlyCollection<int> watchPorts,
        IReadOnlyCollection<string> expectedIfaces,
        string detectMode)
    {
        var checkTun = detectMode == VpnDetectModes.Auto || detectMode == VpnDetectModes.TunOnly;
        var checkPorts = detectMode == VpnDetectModes.Auto || detectMode == VpnDetectModes.PortsOnly;

        var ifaceWithIp = new HashSet<string>(StringComparer.Ordinal);
        var routedTuns = new HashSet<string>(StringComparer.Ordinal);
        var activeRas = new List<string>();

        if (checkTun)
        {
            var defaultRouteIndices = NativeWifiManager.GetDefaultRouteInterfaceIndices();
            var expectedSet = new HashSet<string>(expectedIfaces, StringComparer.OrdinalIgnoreCase);

            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                var kind = IpAndProcessRules.ClassifyNetworkAdapter(nic.Name, nic.Description, nic.NetworkInterfaceType);
                bool isExpected = expectedSet.Contains(nic.Name);
                if (kind != AdapterKind.VpnTunnel && !isExpected) continue;

                var ipProps = nic.GetIPProperties();
                bool hasIp = ipProps.UnicastAddresses.Any(u =>
                    u.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                    || (u.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && !u.Address.IsIPv6LinkLocal));
                if (!hasIp) continue;

                ifaceWithIp.Add(nic.Name);
                int? ifIndex = null;
                try { ifIndex = ipProps.GetIPv4Properties()?.Index; } catch { }

                if (isExpected || (ifIndex.HasValue && defaultRouteIndices.Contains(ifIndex.Value)))
                {
                    routedTuns.Add(nic.Name);
                }
            }

            activeRas = GetActiveRasVpns();
        }

        var openPorts = new List<int>();
        if (checkPorts)
        {
            var combined = new SortedSet<int>(watchPorts);
            if (detectMode == VpnDetectModes.Auto)
            {
                foreach (var p in DiscoverDynamicLoopbackProxyPorts()) combined.Add(p);
            }

            var listening = GetLoopbackListeningPortOwners();
            foreach (var port in combined)
            {
                if (listening.ContainsKey(port))
                {
                    openPorts.Add(port);
                }
            }
        }

        return IpAndProcessRules.EvaluateVpnState(ifaceWithIp, routedTuns, openPorts, activeRas, detectMode);
    }

    public List<string> StopAllVpnAndProxies(IReadOnlyCollection<int> watchPorts)
    {
        var stopped = new HashSet<string>(StringComparer.Ordinal);

        // 1. Disconnect all active Windows built-in RAS VPN connections (IKEv2 / L2TP / SSTP / PPTP)
        foreach (var ras in EnumerateRasConnections())
        {
            if (RasHangUp(ras.Handle) == 0)
            {
                stopped.Add(ras.EntryName);
            }
        }

        // 2. Discover PIDs owning open proxy ports + known VPN processes
        var effectivePorts = new SortedSet<int>(watchPorts);
        foreach (var p in DiscoverDynamicLoopbackProxyPorts()) effectivePorts.Add(p);

        var portOwners = GetLoopbackListeningPortOwners();
        var seedPids = new List<(int Pid, string Label)>();
        foreach (var port in effectivePorts)
        {
            if (portOwners.TryGetValue(port, out var pids))
            {
                foreach (var pid in pids)
                {
                    seedPids.Add((pid, $"端口 {port}"));
                }
            }
        }

        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (IpAndProcessRules.IsKnownVpnProcessName(proc.ProcessName))
                {
                    seedPids.Add((proc.Id, proc.ProcessName));
                }
            }
            catch
            {
                // Ignore inaccessible process.
            }
            finally
            {
                proc.Dispose();
            }
        }

        // 3. Walk parent chain up to 4 hops to locate owning GUI host process (so it won't respawn proxy core)
        var parentMap = BuildParentPidMap();
        var selfPid = Environment.ProcessId;
        var handledPids = new HashSet<int> { selfPid, 0, 4 };
        var guiHosts = new List<int>();
        var corePids = new List<int>();

        foreach (var seed in seedPids)
        {
            if (handledPids.Contains(seed.Pid)) continue;
            string? seedName = TryGetProcessName(seed.Pid);
            if (IpAndProcessRules.IsProtectedSystemOrNetLockProcess(seedName)) continue;

            int walkPid = seed.Pid;
            int? guiOwner = null;
            for (int hop = 0; hop < 4; hop++)
            {
                if (!parentMap.TryGetValue(walkPid, out int ppid) || ppid <= 4 || ppid == walkPid) break;
                string? pName = TryGetProcessName(ppid);
                if (IpAndProcessRules.IsProtectedSystemOrNetLockProcess(pName)) break;
                guiOwner = ppid;
                walkPid = ppid;
            }

            if (guiOwner.HasValue && handledPids.Add(guiOwner.Value))
            {
                guiHosts.Add(guiOwner.Value);
                stopped.Add(TryGetProcessName(guiOwner.Value) ?? seed.Label);
            }

            if (handledPids.Add(seed.Pid))
            {
                corePids.Add(seed.Pid);
                stopped.Add(seedName ?? seed.Label);
            }
        }

        foreach (var pid in guiHosts)
        {
            TerminateProcessCleanly(pid);
        }
        if (guiHosts.Count > 0)
        {
            Thread.Sleep(350);
        }
        foreach (var pid in corePids)
        {
            TerminateProcessCleanly(pid);
        }

        // 4. Disable stale loopback system proxy across logged-in user hives
        ClearStaleLoopbackWinInetProxy();

        return stopped.OrderBy(x => x, StringComparer.Ordinal).ToList();
    }

    public static List<int> DiscoverDynamicLoopbackProxyPorts()
    {
        var ports = new SortedSet<int>();
        foreach (var subPath in EnumerateInternetSettingsPaths())
        {
            try
            {
                using var key = subPath.Root.OpenSubKey(subPath.SubKey, writable: false);
                if (key is null) continue;
                var enableVal = key.GetValue("ProxyEnable");
                bool enabled = enableVal is int iv && iv == 1;
                var serverVal = key.GetValue("ProxyServer") as string;
                foreach (var p in IpAndProcessRules.ParseWinInetLoopbackProxyPorts(enabled, serverVal))
                {
                    ports.Add(p);
                }
            }
            catch
            {
                // Ignore inaccessible hive.
            }
        }
        return ports.ToList();
    }

    public static void ClearStaleLoopbackWinInetProxy()
    {
        _ = ReconcileImmediate(store: null, vpnActive: false, restoreBaselineProxies: false, wifiIface: "WLAN");
    }

    public static bool CaptureHealthyBaseline(ConfigStore store, string wifiIface)
    {
        var existing = store.LoadProxyBaseline() ?? new ProxyBaselineSnapshot();
        bool changed = false;

        foreach (var (root, subKey, label) in EnumerateInternetSettingsEntries())
        {
            try
            {
                using var key = root.OpenSubKey(subKey, writable: false);
                if (key is null) continue;
                bool enabled = key.GetValue("ProxyEnable") is int iv && iv == 1;
                string server = (key.GetValue("ProxyServer") as string ?? string.Empty).Trim();
                // Never record a loopback proxy as healthy baseline
                if (ProxyRecoveryRules.HasAnyLoopbackProxy(enabled, server)) continue;

                var entry = new WinInetProxyBaseline
                {
                    HiveKey = label,
                    ProxyEnable = enabled,
                    ProxyServer = server
                };
                if (!existing.WinInet.TryGetValue(label, out var prev)
                    || prev.ProxyEnable != entry.ProxyEnable
                    || !string.Equals(prev.ProxyServer, entry.ProxyServer, StringComparison.Ordinal))
                {
                    existing.WinInet[label] = entry;
                    changed = true;
                }
            }
            catch
            {
                // Ignore inaccessible hive.
            }
        }

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            var kind = IpAndProcessRules.ClassifyNetworkAdapter(nic.Name, nic.Description, nic.NetworkInterfaceType, wifiIface);
            if (kind != AdapterKind.Wifi && kind != AdapterKind.WiredPhysical) continue;

            var (dnsDhcp, dnsServers) = NetworkSnapshotManager.ReadInterfaceDnsConfig(nic.Id);
            if (!dnsDhcp && dnsServers.Any(s => ProxyRecoveryRules.IsLoopbackHost(s) || ProxyRecoveryRules.IsFakeIpDns(s)))
            {
                continue;
            }

            var entry = new AdapterDnsBaseline
            {
                InterfaceName = nic.Name,
                InterfaceGuid = nic.Id,
                DnsDhcp = dnsDhcp,
                DnsServers = dnsServers
            };
            if (!existing.Adapters.TryGetValue(nic.Id, out var prev)
                || prev.DnsDhcp != entry.DnsDhcp
                || !prev.DnsServers.SequenceEqual(entry.DnsServers, StringComparer.Ordinal))
            {
                existing.Adapters[nic.Id] = entry;
                changed = true;
            }
        }

        if (changed || !File.Exists(store.ProxyBaselinePath))
        {
            existing.SavedAt = DateTime.UtcNow.ToString("O");
            store.SaveProxyBaseline(existing);
        }
        return changed;
    }

    public static List<string> ReconcileImmediate(
        ConfigStore? store,
        bool vpnActive,
        bool restoreBaselineProxies,
        string wifiIface)
        => ReconcileProxyAndDns(store, vpnActive, debouncer: null, restoreBaselineProxies, wifiIface);

    /// <summary>
    /// Scans all logged-in user WinINET hives (HKCU + HKU\&lt;SID&gt;) and physical adapters for:
    /// (1) enabled loopback proxies whose port has no IPv4/IPv6 TCP listener (sets ProxyEnable=0 only, preserves ProxyServer),
    /// (2) dead loopback DNS (port 53 not listening) or fake-IP DNS (198.18.0.0/15 without active VPN),
    /// and optionally restores clean non-loopback baseline corporate proxies on explicit restore.
    /// </summary>
    public static List<string> ReconcileProxyAndDns(
        ConfigStore? store,
        bool vpnActive,
        DeadProxyDebouncer? debouncer,
        bool restoreBaselineProxies,
        string wifiIface)
    {
        var messages = new List<string>();
        var baseline = store?.LoadProxyBaseline();
        var listeningPorts = GetLoopbackListeningPortOwners();
        bool IsPortListening(int port) => listeningPorts.ContainsKey(port);
        bool? dns53AliveCache = null;
        bool IsDnsAlive() => dns53AliveCache ??= IsLocalDns53Listening();

        var deadProxies = new List<(RegistryKey Root, string SubKey, DeadProxyEntry Entry)>();
        var deadDns = new List<(NetworkInterface Nic, DeadDnsEntry Entry)>();

        var entries = EnumerateInternetSettingsEntries().ToList();
        foreach (var (root, subKey, label) in entries)
        {
            try
            {
                using var key = root.OpenSubKey(subKey, writable: false);
                if (key is null) continue;
                bool enabled = key.GetValue("ProxyEnable") is int iv && iv == 1;
                string? server = key.GetValue("ProxyServer") as string;
                var dead = ProxyRecoveryRules.EvaluateWinInetDeadTarget(label, enabled, server, IsPortListening);
                if (dead is not null)
                {
                    deadProxies.Add((root, subKey, dead));
                }
            }
            catch
            {
                // Ignore inaccessible hive.
            }
        }

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            var kind = IpAndProcessRules.ClassifyNetworkAdapter(nic.Name, nic.Description, nic.NetworkInterfaceType, wifiIface);
            if (kind != AdapterKind.Wifi && kind != AdapterKind.WiredPhysical) continue;

            var (dnsDhcp, dnsServers) = NetworkSnapshotManager.ReadInterfaceDnsConfig(nic.Id);
            if (dnsDhcp || dnsServers.Count == 0) continue;

            bool hasLoopback = dnsServers.Any(ProxyRecoveryRules.IsLoopbackHost);
            bool hasFakeIp = dnsServers.Any(ProxyRecoveryRules.IsFakeIpDns);
            bool unhealthy = (hasLoopback && !IsDnsAlive()) || (hasFakeIp && !vpnActive);
            if (unhealthy)
            {
                deadDns.Add((nic, new DeadDnsEntry(nic.Name, nic.Id, dnsServers)));
            }
        }

        var allDeadSigs = deadProxies.Select(d => d.Entry.Signature)
            .Concat(deadDns.Select(d => d.Entry.Signature))
            .ToList();

        HashSet<string> readySigs = debouncer is not null
            ? debouncer.Observe(allDeadSigs)
            : allDeadSigs.ToHashSet(StringComparer.OrdinalIgnoreCase);

        bool winInetChanged = false;
        foreach (var item in deadProxies)
        {
            if (!readySigs.Contains(item.Entry.Signature)) continue;
            try
            {
                using var key = item.Root.OpenSubKey(item.SubKey, writable: true);
                if (key is null) continue;
                key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                winInetChanged = true;
                messages.Add($"已自动关闭失效系统代理 ({item.Entry.HiveKey}: {item.Entry.ProxyServer})");
            }
            catch
            {
                // Ignore inaccessible hive.
            }
        }

        foreach (var item in deadDns)
        {
            if (!readySigs.Contains(item.Entry.Signature)) continue;
            var baseDns = baseline?.Adapters.TryGetValue(item.Entry.InterfaceGuid, out var baseEntry) == true && !baseEntry.DnsDhcp
                ? ProxyRecoveryRules.FilterHealthyDns(baseEntry.DnsServers)
                : new List<string>();
            bool useDhcp = baseDns.Count == 0;
            NetworkSnapshotManager.ApplyAdapterDns(item.Entry.InterfaceName, useDhcp, baseDns);
            string targetDesc = useDhcp ? "自动 DHCP" : string.Join(", ", baseDns);
            messages.Add($"已自动恢复 DNS 设置 ({item.Entry.InterfaceName}: {string.Join(", ", item.Entry.Servers)} -> {targetDesc})");
        }

        if (restoreBaselineProxies && baseline is not null)
        {
            foreach (var (root, subKey, label) in entries)
            {
                if (!baseline.WinInet.TryGetValue(label, out var baseProxy)
                    || !baseProxy.ProxyEnable
                    || string.IsNullOrWhiteSpace(baseProxy.ProxyServer))
                {
                    continue;
                }
                // Never restore a dead loopback proxy
                var baseLoopback = IpAndProcessRules.ParseWinInetLoopbackProxyPorts(true, baseProxy.ProxyServer);
                if (baseLoopback.Count > 0 && baseLoopback.All(p => !IsPortListening(p)))
                {
                    continue;
                }

                try
                {
                    using var key = root.OpenSubKey(subKey, writable: true);
                    if (key is null) continue;
                    bool curEnabled = key.GetValue("ProxyEnable") is int iv && iv == 1;
                    string curServer = (key.GetValue("ProxyServer") as string ?? string.Empty).Trim();
                    if (curEnabled && string.Equals(curServer, baseProxy.ProxyServer, StringComparison.Ordinal))
                    {
                        continue;
                    }
                    key.SetValue("ProxyServer", baseProxy.ProxyServer, RegistryValueKind.String);
                    key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                    winInetChanged = true;
                    messages.Add($"已从快照恢复代理设置 ({label}: {baseProxy.ProxyServer})");
                }
                catch
                {
                    // Ignore inaccessible hive.
                }
            }
        }

        if (winInetChanged)
        {
            _ = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
            _ = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
        }

        return messages;
    }

    public static bool IsLocalDns53Listening()
    {
        var tcp = GetLoopbackListeningPortOwners();
        if (tcp.ContainsKey(53)) return true;
        return HasLocalUdpPort(53, AF_INET) || HasLocalUdpPort(53, AF_INET6);
    }

    private static IEnumerable<(RegistryKey Root, string SubKey, string Label)> EnumerateInternetSettingsEntries()
    {
        const string rel = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        yield return (Registry.CurrentUser, rel, "HKCU");

        string[] sids;
        try
        {
            sids = Registry.Users.GetSubKeyNames();
        }
        catch
        {
            yield break;
        }

        foreach (var sid in sids)
        {
            if (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)
                || sid.Equals(".DEFAULT", StringComparison.OrdinalIgnoreCase)
                || sid.Equals("S-1-5-18", StringComparison.OrdinalIgnoreCase)
                || sid.Equals("S-1-5-19", StringComparison.OrdinalIgnoreCase)
                || sid.Equals("S-1-5-20", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            yield return (Registry.Users, $@"{sid}\{rel}", $@"HKU\{sid}");
        }
    }

    private static IEnumerable<(RegistryKey Root, string SubKey)> EnumerateInternetSettingsPaths()
        => EnumerateInternetSettingsEntries().Select(e => (e.Root, e.SubKey));

    private static Dictionary<int, List<int>> GetLoopbackListeningPortOwners()
    {
        var result = new Dictionary<int, List<int>>();
        CollectTcpListenersIPv4(result);
        CollectTcpListenersIPv6(result);
        return result;
    }

    private static void CollectTcpListenersIPv4(Dictionary<int, List<int>> result)
    {
        int bufferSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (bufferSize <= 0) return;

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint rc = GetExtendedTcpTable(buffer, ref bufferSize, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
            if (rc != 0) return;

            int numEntries = Marshal.ReadInt32(buffer, 0);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            IntPtr rowPtr = IntPtr.Add(buffer, 4);

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(IntPtr.Add(rowPtr, i * rowSize));
                int port = IPAddress.NetworkToHostOrder((short)row.dwLocalPort) & 0xFFFF;
                uint addr = row.dwLocalAddr;
                // 0.0.0.0 (0) or 127.0.0.1 (0x0100007F in little endian)
                if (addr == 0 || addr == 0x0100007Fu)
                {
                    AddPortOwner(result, port, (int)row.dwOwningPid);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static void CollectTcpListenersIPv6(Dictionary<int, List<int>> result)
    {
        int bufferSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (bufferSize <= 0) return;

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint rc = GetExtendedTcpTable(buffer, ref bufferSize, true, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0);
            if (rc != 0) return;

            int numEntries = Marshal.ReadInt32(buffer, 0);
            int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();
            IntPtr rowPtr = IntPtr.Add(buffer, 4);

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(IntPtr.Add(rowPtr, i * rowSize));
                var ip = new IPAddress(row.ucLocalAddr);
                if (ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.IPv6Loopback))
                {
                    int port = IPAddress.NetworkToHostOrder((short)row.dwLocalPort) & 0xFFFF;
                    AddPortOwner(result, port, (int)row.dwOwningPid);
                }
            }
        }
        catch
        {
            // Ignore IPv6 table unavailability.
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool HasLocalUdpPort(int targetPort, int af)
    {
        int bufferSize = 0;
        _ = GetExtendedUdpTable(IntPtr.Zero, ref bufferSize, true, af, UDP_TABLE_OWNER_PID, 0);
        if (bufferSize <= 0) return false;

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint rc = GetExtendedUdpTable(buffer, ref bufferSize, true, af, UDP_TABLE_OWNER_PID, 0);
            if (rc != 0) return false;

            int numEntries = Marshal.ReadInt32(buffer, 0);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            if (af == AF_INET)
            {
                int rowSize = Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();
                for (int i = 0; i < numEntries; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(IntPtr.Add(rowPtr, i * rowSize));
                    int port = IPAddress.NetworkToHostOrder((short)row.dwLocalPort) & 0xFFFF;
                    if (port == targetPort && (row.dwLocalAddr == 0 || row.dwLocalAddr == 0x0100007Fu))
                    {
                        return true;
                    }
                }
            }
            else
            {
                int rowSize = Marshal.SizeOf<MIB_UDP6ROW_OWNER_PID>();
                for (int i = 0; i < numEntries; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_UDP6ROW_OWNER_PID>(IntPtr.Add(rowPtr, i * rowSize));
                    int port = IPAddress.NetworkToHostOrder((short)row.dwLocalPort) & 0xFFFF;
                    if (port == targetPort)
                    {
                        var ip = new IPAddress(row.ucLocalAddr);
                        if (ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.IPv6Loopback))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        catch
        {
            // Ignore UDP query errors.
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return false;
    }

    private static void AddPortOwner(Dictionary<int, List<int>> result, int port, int pid)
    {
        if (!result.TryGetValue(port, out var pids))
        {
            pids = new List<int>();
            result[port] = pids;
        }
        if (!pids.Contains(pid))
        {
            pids.Add(pid);
        }
    }

    private static Dictionary<int, int> BuildParentPidMap()
    {
        var map = new Dictionary<int, int>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return map;

        try
        {
            var entry = new PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32>() };
            if (Process32First(snap, ref entry))
            {
                do
                {
                    map[(int)entry.th32ProcessID] = (int)entry.th32ParentProcessID;
                } while (Process32Next(snap, ref entry));
            }
        }
        finally
        {
            _ = CloseHandle(snap);
        }
        return map;
    }

    private static string? TryGetProcessName(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName;
        }
        catch
        {
            return null;
        }
    }

    private static void TerminateProcessCleanly(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            if (proc.HasExited) return;
            if (proc.MainWindowHandle != IntPtr.Zero)
            {
                _ = proc.CloseMainWindow();
                if (proc.WaitForExit(450)) return;
            }
            proc.Kill(entireProcessTree: true);
            _ = proc.WaitForExit(1000);
        }
        catch
        {
            // Process already exited or access denied.
        }
    }

    private static List<string> GetActiveRasVpns()
        => EnumerateRasConnections().Select(r => r.EntryName).Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToList();

    private static List<(IntPtr Handle, string EntryName)> EnumerateRasConnections()
    {
        var list = new List<(IntPtr, string)>();
        try
        {
            int structSize = Marshal.SizeOf<RASCONNW>();
            int bufSize = structSize * 16;
            IntPtr buf = Marshal.AllocHGlobal(bufSize);
            try
            {
                Marshal.WriteInt32(buf, 0, structSize);
                uint cb = (uint)bufSize;
                uint count = 0;
                uint rc = RasEnumConnectionsW(buf, ref cb, ref count);
                if (rc == 603 /* ERROR_BUFFER_TOO_SMALL */)
                {
                    Marshal.FreeHGlobal(buf);
                    buf = Marshal.AllocHGlobal((int)cb);
                    Marshal.WriteInt32(buf, 0, structSize);
                    rc = RasEnumConnectionsW(buf, ref cb, ref count);
                }

                if (rc == 0)
                {
                    for (int i = 0; i < (int)count; i++)
                    {
                        var conn = Marshal.PtrToStructure<RASCONNW>(IntPtr.Add(buf, i * structSize));
                        var name = (conn.szEntryName ?? string.Empty).Trim();
                        if (!string.IsNullOrEmpty(name))
                        {
                            list.Add((conn.hrasconn, name));
                        }
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        catch
        {
            // RAS API unavailable.
        }
        return list;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucRemoteAddr;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDPROW_OWNER_PID
    {
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RASCONNW
    {
        public int dwSize;
        public IntPtr hrasconn;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)]
        public string szEntryName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)]
        public string szDeviceType;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 129)]
        public string szDeviceName;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Process32First(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Process32Next(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("rasapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RasEnumConnectionsW(IntPtr lprasconn, ref uint lpcb, ref uint lpcConnections);

    [DllImport("rasapi32.dll")]
    private static extern uint RasHangUp(IntPtr hrasconn);

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
