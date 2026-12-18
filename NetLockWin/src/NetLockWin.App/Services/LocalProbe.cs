using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using NetLockWin.Core;

namespace NetLockWin.App.Services;

/// <summary>
/// Read-only local Wi-Fi and VPN probe for UI responsiveness (zero profile mutation).
/// </summary>
public static class LocalProbe
{
    private const int WLAN_API_VERSION_2_0 = 2;
    private const int WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7;
    private const int WLAN_INTERFACE_STATE_CONNECTED = 1;
    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_LISTENER = 3;

    public static List<string> GetSavedWifiProfiles()
    {
        var profiles = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        if (WlanOpenHandle(WLAN_API_VERSION_2_0, IntPtr.Zero, out _, out var client) != 0)
        {
            return profiles;
        }

        try
        {
            if (WlanEnumInterfaces(client, IntPtr.Zero, out var listPtr) != 0 || listPtr == IntPtr.Zero)
            {
                return profiles;
            }
            try
            {
                int count = Marshal.ReadInt32(listPtr, 0);
                int itemSize = Marshal.SizeOf<WLAN_INTERFACE_INFO>();
                IntPtr itemStart = IntPtr.Add(listPtr, 8);
                for (int i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<WLAN_INTERFACE_INFO>(IntPtr.Add(itemStart, i * itemSize));
                    if (IpAndProcessRules.IsIgnoredNoiseInterface(info.strInterfaceDescription, info.strInterfaceDescription)) continue;
                    if (WlanGetProfileList(client, in info.InterfaceGuid, IntPtr.Zero, out var pPtr) != 0 || pPtr == IntPtr.Zero) continue;
                    try
                    {
                        int pCount = Marshal.ReadInt32(pPtr, 0);
                        int pSize = Marshal.SizeOf<WLAN_PROFILE_INFO>();
                        IntPtr pStart = IntPtr.Add(pPtr, 8);
                        for (int j = 0; j < pCount; j++)
                        {
                            var pInfo = Marshal.PtrToStructure<WLAN_PROFILE_INFO>(IntPtr.Add(pStart, j * pSize));
                            var name = (pInfo.strProfileName ?? string.Empty).Trim();
                            if (!string.IsNullOrEmpty(name) && seen.Add(name)) profiles.Add(name);
                        }
                    }
                    finally { WlanFreeMemory(pPtr); }
                }
            }
            finally { WlanFreeMemory(listPtr); }
        }
        finally { _ = WlanCloseHandle(client, IntPtr.Zero); }

        return profiles;
    }

    public static WifiState GetCurrentWifiSnapshot(string configuredIface, string serviceName)
    {
        string? ssid = null;
        string? bssid = null;
        if (WlanOpenHandle(WLAN_API_VERSION_2_0, IntPtr.Zero, out _, out var client) == 0)
        {
            try
            {
                if (WlanEnumInterfaces(client, IntPtr.Zero, out var listPtr) == 0 && listPtr != IntPtr.Zero)
                {
                    try
                    {
                        int count = Marshal.ReadInt32(listPtr, 0);
                        int itemSize = Marshal.SizeOf<WLAN_INTERFACE_INFO>();
                        IntPtr itemStart = IntPtr.Add(listPtr, 8);
                        for (int i = 0; i < count; i++)
                        {
                            var info = Marshal.PtrToStructure<WLAN_INTERFACE_INFO>(IntPtr.Add(itemStart, i * itemSize));
                            if (IpAndProcessRules.IsIgnoredNoiseInterface(info.strInterfaceDescription, info.strInterfaceDescription)) continue;
                            if (info.isState != WLAN_INTERFACE_STATE_CONNECTED) continue;
                            if (WlanQueryInterface(client, in info.InterfaceGuid, WLAN_INTF_OPCODE_CURRENT_CONNECTION, IntPtr.Zero, out _, out var dPtr, out _) != 0 || dPtr == IntPtr.Zero) continue;
                            try
                            {
                                var attrs = Marshal.PtrToStructure<WLAN_CONNECTION_ATTRIBUTES>(dPtr);
                                int len = (int)Math.Min(attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength, 32u);
                                if (len > 0 && attrs.wlanAssociationAttributes.dot11Ssid.ucSSID is not null)
                                    ssid = Encoding.UTF8.GetString(attrs.wlanAssociationAttributes.dot11Ssid.ucSSID, 0, len);
                                if (string.IsNullOrWhiteSpace(ssid) && !string.IsNullOrWhiteSpace(attrs.strProfileName))
                                    ssid = attrs.strProfileName.Trim();
                                if (attrs.wlanAssociationAttributes.dot11Bssid is { Length: 6 } b)
                                    bssid = string.Join(":", b.Select(x => x.ToString("x2")));
                                break;
                            }
                            finally { WlanFreeMemory(dPtr); }
                        }
                    }
                    finally { WlanFreeMemory(listPtr); }
                }
            }
            finally { _ = WlanCloseHandle(client, IntPtr.Zero); }
        }

        var nics = NetworkInterface.GetAllNetworkInterfaces();
        var wifiNic = nics.FirstOrDefault(n =>
                n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
                && string.Equals(n.Name, configuredIface, StringComparison.OrdinalIgnoreCase)
                && !IpAndProcessRules.IsIgnoredNoiseInterface(n.Name, n.Description, n.NetworkInterfaceType))
            ?? nics.FirstOrDefault(n =>
                n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
                && !IpAndProcessRules.IsIgnoredNoiseInterface(n.Name, n.Description, n.NetworkInterfaceType));

        string? ip = null;
        string? routerIp = null;
        string? routerMac = null;
        bool linkUp = false;

        if (wifiNic is not null && wifiNic.OperationalStatus == OperationalStatus.Up)
        {
            var props = wifiNic.GetIPProperties();
            var v4 = props.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address));
            var gw = props.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(g.Address));
            if (v4 is not null)
            {
                ip = v4.Address.ToString();
                linkUp = true;
            }
            if (gw is not null)
            {
                routerIp = gw.Address.ToString();
                byte[] mac = new byte[6];
                uint len = 6;
                uint dst = BitConverter.ToUInt32(gw.Address.GetAddressBytes(), 0);
                uint src = v4 is not null ? BitConverter.ToUInt32(v4.Address.GetAddressBytes(), 0) : 0;
                if (SendARP(dst, src, mac, ref len) == 0 && len == 6)
                {
                    routerMac = string.Join(":", mac.Select(b => b.ToString("x2")));
                }
            }
        }

        var wiredAdapters = new List<WiredAdapterInfo>();
        foreach (var nic in nics)
        {
            var kind = IpAndProcessRules.ClassifyNetworkAdapter(nic.Name, nic.Description, nic.NetworkInterfaceType, wifiNic?.Name);
            if (kind != AdapterKind.WiredPhysical) continue;
            bool isUp = nic.OperationalStatus == OperationalStatus.Up;
            var props = nic.GetIPProperties();
            var v4 = props.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address));
            var gw = props.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(g.Address));
            string? wIp = v4?.Address.ToString();
            string? wGwIp = gw?.Address.ToString();
            string? wGwMac = null;
            if (isUp && gw is not null)
            {
                byte[] mac = new byte[6];
                uint len = 6;
                uint dst = BitConverter.ToUInt32(gw.Address.GetAddressBytes(), 0);
                uint src = v4 is not null ? BitConverter.ToUInt32(v4.Address.GetAddressBytes(), 0) : 0;
                if (SendARP(dst, src, mac, ref len) == 0 && len == 6)
                {
                    wGwMac = string.Join(":", mac.Select(b => b.ToString("x2")));
                }
            }
            if (isUp || !string.IsNullOrWhiteSpace(wIp))
            {
                wiredAdapters.Add(new WiredAdapterInfo
                {
                    Name = nic.Name,
                    InterfaceName = nic.Name,
                    HardwareName = nic.Description ?? string.Empty,
                    LinkUp = isUp && (!string.IsNullOrWhiteSpace(wIp) || !string.IsNullOrWhiteSpace(wGwIp)),
                    HasDefaultRoute = isUp && gw is not null,
                    IpAddress = wIp,
                    RouterIp = wGwIp,
                    RouterMac = wGwMac
                });
            }
        }

        return new WifiState
        {
            Interface = wifiNic?.Name ?? configuredIface,
            ServiceName = serviceName,
            LinkUp = linkUp,
            IpAddress = ip,
            RouterIp = routerIp,
            RouterMac = routerMac,
            Ssid = ssid,
            Bssid = bssid,
            WiredAdapters = wiredAdapters
        };
    }

    public static VpnState GetVpnQuickState(GuardConfig cfg)
    {
        bool checkTun = cfg.VpnDetectMode == VpnDetectModes.Auto || cfg.VpnDetectMode == VpnDetectModes.TunOnly;
        bool checkPorts = cfg.VpnDetectMode == VpnDetectModes.Auto || cfg.VpnDetectMode == VpnDetectModes.PortsOnly;

        var tuns = new List<string>();
        if (checkTun)
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                var kind = IpAndProcessRules.ClassifyNetworkAdapter(nic.Name, nic.Description, nic.NetworkInterfaceType);
                if (kind == AdapterKind.VpnTunnel || cfg.ExpectedVpnIfaces.Contains(nic.Name, StringComparer.OrdinalIgnoreCase))
                {
                    tuns.Add(nic.Name);
                }
            }
        }

        var openPorts = new List<int>();
        if (checkPorts)
        {
            var combined = new SortedSet<int>(cfg.WatchProxyPorts);
            if (cfg.VpnDetectMode == VpnDetectModes.Auto)
            {
                try
                {
                    using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", false);
                    bool en = key?.GetValue("ProxyEnable") is int iv && iv == 1;
                    var ps = key?.GetValue("ProxyServer") as string;
                    foreach (var p in IpAndProcessRules.ParseWinInetLoopbackProxyPorts(en, ps)) combined.Add(p);
                }
                catch { }
            }

            var listening = GetListeningLoopbackPorts();
            foreach (var p in combined)
            {
                if (listening.Contains(p)) openPorts.Add(p);
            }
        }

        return IpAndProcessRules.EvaluateVpnState(tuns, tuns, openPorts, Array.Empty<string>(), cfg.VpnDetectMode);
    }

    private static HashSet<int> GetListeningLoopbackPorts()
    {
        var set = new HashSet<int>();
        int size = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref size, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (size <= 0) return set;

        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) != 0) return set;
            int count = Marshal.ReadInt32(buf, 0);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            IntPtr rowPtr = IntPtr.Add(buf, 4);
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(IntPtr.Add(rowPtr, i * rowSize));
                if (row.dwLocalAddr == 0 || row.dwLocalAddr == 0x0100007Fu)
                {
                    set.Add(IPAddress.NetworkToHostOrder((short)row.dwLocalPort) & 0xFFFF);
                }
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return set;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WLAN_INTERFACE_INFO { public Guid InterfaceGuid; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strInterfaceDescription; public int isState; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WLAN_PROFILE_INFO { [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strProfileName; public uint dwFlags; }
    [StructLayout(LayoutKind.Sequential)]
    private struct DOT11_SSID { public uint uSSIDLength; [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] ucSSID; }
    [StructLayout(LayoutKind.Sequential)]
    private struct WLAN_ASSOCIATION_ATTRIBUTES { public DOT11_SSID dot11Ssid; public int dot11BssType; [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)] public byte[] dot11Bssid; public int dot11PhyType; public uint uDot11PhyIndex; public uint wlanSignalQuality; public uint ulRxRate; public uint ulTxRate; }
    [StructLayout(LayoutKind.Sequential)]
    private struct WLAN_SECURITY_ATTRIBUTES { public int bSecurityEnabled; public int bOneXEnabled; public int dot11AuthAlgorithm; public int dot11CipherAlgorithm; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WLAN_CONNECTION_ATTRIBUTES { public int isState; public int wlanConnectionMode; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strProfileName; public WLAN_ASSOCIATION_ATTRIBUTES wlanAssociationAttributes; public WLAN_SECURITY_ATTRIBUTES wlanSecurityAttributes; }
    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID { public uint dwState; public uint dwLocalAddr; public uint dwLocalPort; public uint dwRemoteAddr; public uint dwRemotePort; public uint dwOwningPid; }

    [DllImport("wlanapi.dll")] private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);
    [DllImport("wlanapi.dll")] private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);
    [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(IntPtr pMemory);
    [DllImport("wlanapi.dll")] private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);
    [DllImport("wlanapi.dll")] private static extern uint WlanGetProfileList(IntPtr hClientHandle, in Guid pInterfaceGuid, IntPtr pReserved, out IntPtr ppProfileList);
    [DllImport("wlanapi.dll")] private static extern uint WlanQueryInterface(IntPtr hClientHandle, in Guid pInterfaceGuid, int OpCode, IntPtr pReserved, out uint pdwDataSize, out IntPtr ppData, out int pWlanOpcodeValueType);
    [DllImport("iphlpapi.dll")] private static extern int SendARP(uint destIp, uint srcIp, byte[] pMacAddr, ref uint phyAddrLen);
    [DllImport("iphlpapi.dll")] private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);
}
