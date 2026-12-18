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
    private const int TCP_TABLE_OWNER_PID_LISTENER = 3;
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
        bool changed = false;
        foreach (var subPath in EnumerateInternetSettingsPaths())
        {
            try
            {
                using var key = subPath.Root.OpenSubKey(subPath.SubKey, writable: true);
                if (key is null) continue;
                var enableVal = key.GetValue("ProxyEnable");
                bool enabled = enableVal is int iv && iv == 1;
                var serverVal = key.GetValue("ProxyServer") as string;
                var ports = IpAndProcessRules.ParseWinInetLoopbackProxyPorts(enabled, serverVal);
                if (ports.Count > 0)
                {
                    key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                    changed = true;
                }
            }
            catch
            {
                // Ignore inaccessible hive.
            }
        }

        if (changed)
        {
            _ = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
            _ = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
        }
    }

    private static IEnumerable<(RegistryKey Root, string SubKey)> EnumerateInternetSettingsPaths()
    {
        const string rel = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        yield return (Registry.CurrentUser, rel);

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
            yield return (Registry.Users, $@"{sid}\{rel}");
        }
    }

    private static Dictionary<int, List<int>> GetLoopbackListeningPortOwners()
    {
        var result = new Dictionary<int, List<int>>();
        int bufferSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (bufferSize <= 0) return result;

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint rc = GetExtendedTcpTable(buffer, ref bufferSize, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
            if (rc != 0) return result;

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
                    if (!result.TryGetValue(port, out var pids))
                    {
                        pids = new List<int>();
                        result[port] = pids;
                    }
                    if (!pids.Contains((int)row.dwOwningPid))
                    {
                        pids.Add((int)row.dwOwningPid);
                    }
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return result;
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
