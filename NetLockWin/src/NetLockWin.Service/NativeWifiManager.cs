using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using NetLockWin.Core;

namespace NetLockWin.Service;

/// <summary>
/// F-02 / F-03 / F-09 / F-11 / Red Line #3:
/// Uses Windows Native Wifi API (wlanapi.dll) strictly for read-only enumeration,
/// live SSID/BSSID inspection, and passwordless profile connection (WlanConnect).
/// NEVER calls profile-deletion or profile-overwrite APIs.
/// </summary>
public sealed class NativeWifiManager
{
    private const int WLAN_API_VERSION_2_0 = 2;
    private const int WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7;
    private const int WLAN_CONNECTION_MODE_PROFILE = 0;
    private const int DOT11_BSS_TYPE_ANY = 3;
    private const int WLAN_INTERFACE_STATE_CONNECTED = 1;

    public (string IfaceName, string ServiceName) DetectWifiInterface()
    {
        var nics = NetworkInterface.GetAllNetworkInterfaces();
        var wifi = nics.FirstOrDefault(n =>
            n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
            && !IpAndProcessRules.IsIgnoredNoiseInterface(n.Name, n.Description, n.NetworkInterfaceType));

        if (wifi is not null)
        {
            return (wifi.Name, wifi.Name);
        }

        return ("WLAN", "WLAN");
    }

    public bool HasActiveOrConnectingWlan()
    {
        if (WlanOpenHandle(WLAN_API_VERSION_2_0, IntPtr.Zero, out _, out var client) != 0)
        {
            return false;
        }
        try
        {
            if (WlanEnumInterfaces(client, IntPtr.Zero, out var listPtr) != 0 || listPtr == IntPtr.Zero)
            {
                return false;
            }
            try
            {
                int count = Marshal.ReadInt32(listPtr, 0);
                int itemSize = Marshal.SizeOf<WLAN_INTERFACE_INFO>();
                IntPtr itemStart = IntPtr.Add(listPtr, 8);
                for (int i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<WLAN_INTERFACE_INFO>(IntPtr.Add(itemStart, i * itemSize));
                    if (IpAndProcessRules.IsIgnoredNoiseInterface(info.strInterfaceDescription, info.strInterfaceDescription))
                    {
                        continue;
                    }
                    // 1=connected, 5=associating, 6=discovering, 7=authenticating
                    if (info.isState is WLAN_INTERFACE_STATE_CONNECTED or 5 or 6 or 7)
                    {
                        return true;
                    }
                }
            }
            finally
            {
                WlanFreeMemory(listPtr);
            }
        }
        finally
        {
            _ = WlanCloseHandle(client, IntPtr.Zero);
        }
        return false;
    }

    public List<string> GetSavedProfiles()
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
                    if (IpAndProcessRules.IsIgnoredNoiseInterface(info.strInterfaceDescription, info.strInterfaceDescription))
                    {
                        continue;
                    }
                    if (WlanGetProfileList(client, in info.InterfaceGuid, IntPtr.Zero, out var profListPtr) != 0 || profListPtr == IntPtr.Zero)
                    {
                        continue;
                    }

                    try
                    {
                        int pCount = Marshal.ReadInt32(profListPtr, 0);
                        int pSize = Marshal.SizeOf<WLAN_PROFILE_INFO>();
                        IntPtr pStart = IntPtr.Add(profListPtr, 8);
                        for (int j = 0; j < pCount; j++)
                        {
                            var pInfo = Marshal.PtrToStructure<WLAN_PROFILE_INFO>(IntPtr.Add(pStart, j * pSize));
                            var name = (pInfo.strProfileName ?? string.Empty).Trim();
                            if (!string.IsNullOrEmpty(name) && seen.Add(name))
                            {
                                profiles.Add(name);
                            }
                        }
                    }
                    finally
                    {
                        WlanFreeMemory(profListPtr);
                    }
                }
            }
            finally
            {
                WlanFreeMemory(listPtr);
            }
        }
        finally
        {
            _ = WlanCloseHandle(client, IntPtr.Zero);
        }

        return profiles;
    }

    public (bool Ok, string Token, string Detail) ConnectToWifi(string ssid, string? preferredIfaceName = null)
    {
        if (string.IsNullOrWhiteSpace(ssid))
        {
            return (false, "ERROR:Empty SSID", "SSID 不能为空");
        }

        var targetProfile = ssid.Trim();
        if (WlanOpenHandle(WLAN_API_VERSION_2_0, IntPtr.Zero, out _, out var client) != 0)
        {
            return (false, "ERROR:WlanOpenHandleFailed", "无法打开系统 WLAN 服务");
        }

        try
        {
            if (WlanEnumInterfaces(client, IntPtr.Zero, out var listPtr) != 0 || listPtr == IntPtr.Zero)
            {
                return (false, "NOT_FOUND", "未检测到无线网卡");
            }

            try
            {
                int count = Marshal.ReadInt32(listPtr, 0);
                if (count <= 0)
                {
                    return (false, "NOT_FOUND", "未检测到无线网卡");
                }

                int itemSize = Marshal.SizeOf<WLAN_INTERFACE_INFO>();
                IntPtr itemStart = IntPtr.Add(listPtr, 8);
                WLAN_INTERFACE_INFO? chosen = null;

                string? preferredDesc = null;
                if (!string.IsNullOrWhiteSpace(preferredIfaceName))
                {
                    preferredDesc = NetworkInterface.GetAllNetworkInterfaces()
                        .FirstOrDefault(n => string.Equals(n.Name, preferredIfaceName, StringComparison.OrdinalIgnoreCase))
                        ?.Description;
                }

                for (int i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<WLAN_INTERFACE_INFO>(IntPtr.Add(itemStart, i * itemSize));
                    if (IpAndProcessRules.IsIgnoredNoiseInterface(info.strInterfaceDescription, info.strInterfaceDescription))
                    {
                        continue;
                    }
                    chosen ??= info;
                    if ((!string.IsNullOrWhiteSpace(preferredDesc)
                         && string.Equals(info.strInterfaceDescription, preferredDesc, StringComparison.OrdinalIgnoreCase))
                        || (!string.IsNullOrWhiteSpace(preferredIfaceName)
                            && string.Equals(info.strInterfaceDescription, preferredIfaceName, StringComparison.OrdinalIgnoreCase)))
                    {
                        chosen = info;
                        break;
                    }
                }

                if (chosen is null)
                {
                    return (false, "NOT_FOUND", "未找到可用无线网卡");
                }
                var targetIface = chosen.Value;

                var saved = GetSavedProfiles();
                if (!saved.Contains(targetProfile, StringComparer.Ordinal))
                {
                    return (false, "NOT_FOUND", $"系统未保存 {targetProfile} 的配置文件");
                }

                IntPtr profilePtr = Marshal.StringToHGlobalUni(targetProfile);
                try
                {
                    var connParams = new WLAN_CONNECTION_PARAMETERS
                    {
                        wlanConnectionMode = WLAN_CONNECTION_MODE_PROFILE,
                        strProfile = profilePtr,
                        pDot11Ssid = IntPtr.Zero,
                        pDesiredBssidList = IntPtr.Zero,
                        dot11BssType = DOT11_BSS_TYPE_ANY,
                        dwFlags = 0
                    };

                    uint rc = WlanConnect(client, in targetIface.InterfaceGuid, ref connParams, IntPtr.Zero);
                    if (rc == 0)
                    {
                        return (true, "OK", $"已发起切换到 {targetProfile}");
                    }
                    return (false, $"ERROR:0x{rc:X8}", $"WlanConnect 返回错误 0x{rc:X8}");
                }
                finally
                {
                    Marshal.FreeHGlobal(profilePtr);
                }
            }
            finally
            {
                WlanFreeMemory(listPtr);
            }
        }
        finally
        {
            _ = WlanCloseHandle(client, IntPtr.Zero);
        }
    }

    public WifiState GetWifiState(string configuredWifiIface, string serviceName)
    {
        var nics = NetworkInterface.GetAllNetworkInterfaces();
        var defaultRouteMetrics = GetDefaultRouteInterfaceMetrics();

        var wifiNic = nics.FirstOrDefault(n =>
                n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
                && string.Equals(n.Name, configuredWifiIface, StringComparison.OrdinalIgnoreCase)
                && !IpAndProcessRules.IsIgnoredNoiseInterface(n.Name, n.Description, n.NetworkInterfaceType))
            ?? nics.FirstOrDefault(n =>
                n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
                && !IpAndProcessRules.IsIgnoredNoiseInterface(n.Name, n.Description, n.NetworkInterfaceType));

        // Enumerate all active wired/USB physical adapters (e.g. ZTE F50 Pro over USB, RNDIS, Ethernet)
        var untrustedWired = new List<string>();
        var wiredAdapters = new List<WiredAdapterInfo>();
        string? primaryIface = null;
        uint bestMetric = uint.MaxValue;

        if (wifiNic is not null && wifiNic.OperationalStatus == OperationalStatus.Up)
        {
            int? wIdx = TryGetIpv4InterfaceIndex(wifiNic.GetIPProperties());
            if (wIdx.HasValue && defaultRouteMetrics.TryGetValue(wIdx.Value, out uint wMetric))
            {
                bestMetric = wMetric;
                primaryIface = wifiNic.Name;
            }
        }

        foreach (var nic in nics)
        {
            var kind = IpAndProcessRules.ClassifyNetworkAdapter(nic.Name, nic.Description, nic.NetworkInterfaceType, wifiNic?.Name);
            if (kind != AdapterKind.WiredPhysical) continue;

            bool isUp = nic.OperationalStatus == OperationalStatus.Up;
            var ipProps = nic.GetIPProperties();
            int? ifIndex = TryGetIpv4InterfaceIndex(ipProps);
            bool hasDefaultRoute = ifIndex.HasValue && defaultRouteMetrics.ContainsKey(ifIndex.Value);

            var v4 = ipProps.UnicastAddresses
                .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address));
            var gw = ipProps.GatewayAddresses
                .FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(g.Address));

            string? wIp = v4?.Address.ToString();
            string? wGwIp = gw?.Address.ToString();
            string? wGwMac = (isUp && gw is not null) ? ResolveGatewayMacViaArp(gw.Address, v4?.Address) : null;

            if (isUp && (hasDefaultRoute || gw is not null))
            {
                untrustedWired.Add(nic.Name);
                if (ifIndex.HasValue && defaultRouteMetrics.TryGetValue(ifIndex.Value, out uint m) && m < bestMetric)
                {
                    bestMetric = m;
                    primaryIface = nic.Name;
                }
                else
                {
                    primaryIface ??= nic.Name;
                }
            }

            if (isUp || hasDefaultRoute || !string.IsNullOrWhiteSpace(wIp))
            {
                wiredAdapters.Add(new WiredAdapterInfo
                {
                    Name = nic.Name,
                    InterfaceName = nic.Name,
                    HardwareName = nic.Description ?? string.Empty,
                    LinkUp = isUp && (!string.IsNullOrWhiteSpace(wIp) || !string.IsNullOrWhiteSpace(wGwIp)),
                    HasDefaultRoute = hasDefaultRoute,
                    IpAddress = wIp,
                    RouterIp = wGwIp,
                    RouterMac = wGwMac
                });
            }
        }

        string? ssid = null;
        string? bssid = null;
        bool wlanConnected = false;
        TryQueryCurrentWlanConnection(out wlanConnected, out ssid, out bssid);

        bool linkUp = false;
        string? ipAddress = null;
        string? routerIp = null;
        string? routerMac = null;

        if (wifiNic is not null && wifiNic.OperationalStatus == OperationalStatus.Up)
        {
            var props = wifiNic.GetIPProperties();
            var v4Addr = props.UnicastAddresses
                .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address));
            var gwAddr = props.GatewayAddresses
                .FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(g.Address));

            if (v4Addr is not null)
            {
                ipAddress = v4Addr.Address.ToString();
                linkUp = true;
            }
            if (gwAddr is not null)
            {
                routerIp = gwAddr.Address.ToString();
                routerMac = ResolveGatewayMacViaArp(gwAddr.Address, v4Addr?.Address);
            }

            if (primaryIface is null && linkUp)
            {
                primaryIface = wifiNic.Name;
            }
        }
        else if (wlanConnected && !string.IsNullOrWhiteSpace(ssid))
        {
            linkUp = true;
        }

        return new WifiState
        {
            Interface = wifiNic?.Name ?? configuredWifiIface,
            ServiceName = serviceName,
            LinkUp = linkUp,
            IpAddress = ipAddress,
            RouterIp = routerIp,
            RouterMac = routerMac,
            Ssid = ssid,
            Bssid = bssid,
            SsidRedacted = false,
            PrimaryInterface = primaryIface,
            UntrustedWiredIfaces = untrustedWired.OrderBy(x => x, StringComparer.Ordinal).ToList(),
            WiredAdapters = wiredAdapters
        };
    }

    private static void TryQueryCurrentWlanConnection(out bool connected, out string? ssid, out string? bssid)
    {
        connected = false;
        ssid = null;
        bssid = null;

        if (WlanOpenHandle(WLAN_API_VERSION_2_0, IntPtr.Zero, out _, out var client) != 0)
        {
            return;
        }

        try
        {
            if (WlanEnumInterfaces(client, IntPtr.Zero, out var listPtr) != 0 || listPtr == IntPtr.Zero)
            {
                return;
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
                    if (info.isState != WLAN_INTERFACE_STATE_CONNECTED) continue;

                    uint rc = WlanQueryInterface(
                        client,
                        in info.InterfaceGuid,
                        WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                        IntPtr.Zero,
                        out _,
                        out var dataPtr,
                        out _);
                    if (rc != 0 || dataPtr == IntPtr.Zero) continue;

                    try
                    {
                        var attrs = Marshal.PtrToStructure<WLAN_CONNECTION_ATTRIBUTES>(dataPtr);
                        connected = true;
                        int ssidLen = (int)Math.Min(attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength, 32u);
                        if (ssidLen > 0 && attrs.wlanAssociationAttributes.dot11Ssid.ucSSID is not null)
                        {
                            ssid = Encoding.UTF8.GetString(attrs.wlanAssociationAttributes.dot11Ssid.ucSSID, 0, ssidLen);
                        }
                        if (string.IsNullOrWhiteSpace(ssid) && !string.IsNullOrWhiteSpace(attrs.strProfileName))
                        {
                            ssid = attrs.strProfileName.Trim();
                        }
                        if (attrs.wlanAssociationAttributes.dot11Bssid is { Length: 6 } b)
                        {
                            bssid = string.Join(":", b.Select(x => x.ToString("x2")));
                        }
                        return;
                    }
                    finally
                    {
                        WlanFreeMemory(dataPtr);
                    }
                }
            }
            finally
            {
                WlanFreeMemory(listPtr);
            }
        }
        finally
        {
            _ = WlanCloseHandle(client, IntPtr.Zero);
        }
    }

    private static string? ResolveGatewayMacViaArp(IPAddress gatewayIp, IPAddress? sourceIp)
    {
        try
        {
            uint destIp = BitConverter.ToUInt32(gatewayIp.GetAddressBytes(), 0);
            uint srcIp = sourceIp is not null ? BitConverter.ToUInt32(sourceIp.GetAddressBytes(), 0) : 0;
            byte[] mac = new byte[6];
            uint len = (uint)mac.Length;
            int rc = SendARP(destIp, srcIp, mac, ref len);
            if (rc == 0 && len == 6)
            {
                return string.Join(":", mac.Select(b => b.ToString("x2")));
            }
        }
        catch
        {
            // Ignore ARP failure.
        }
        return null;
    }

    private static int? TryGetIpv4InterfaceIndex(IPInterfaceProperties props)
    {
        try
        {
            return props.GetIPv4Properties()?.Index;
        }
        catch
        {
            return null;
        }
    }

    public static HashSet<int> GetDefaultRouteInterfaceIndices()
        => new(GetDefaultRouteInterfaceMetrics().Keys);

    public static Dictionary<int, uint> GetDefaultRouteInterfaceMetrics()
    {
        var metrics = new Dictionary<int, uint>();
        if (GetIpForwardTable2(2 /* AF_INET */, out var tablePtr) != 0 || tablePtr == IntPtr.Zero)
        {
            return metrics;
        }

        try
        {
            uint numEntries = (uint)Marshal.ReadInt32(tablePtr, 0);
            int rowSize = Marshal.SizeOf<MIB_IPFORWARD_ROW2>();
            // MIB_IPFORWARD_TABLE2: ULONG NumEntries (4 bytes) + 4 bytes padding before MIB_IPFORWARD_ROW2 Table[ANY_SIZE]
            IntPtr rowStart = IntPtr.Add(tablePtr, 8);

            for (int i = 0; i < (int)numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_IPFORWARD_ROW2>(IntPtr.Add(rowStart, i * rowSize));
                byte prefixLen = row.DestinationPrefix.PrefixLength;
                // Default route 0.0.0.0/0 or split-tunnel 0.0.0.0/1, 128.0.0.0/1
                if (prefixLen == 0 || prefixLen == 1)
                {
                    int idx = (int)row.InterfaceIndex;
                    if (!metrics.TryGetValue(idx, out uint existing) || row.Metric < existing)
                    {
                        metrics[idx] = row.Metric;
                    }
                }
            }
        }
        finally
        {
            FreeMibTable(tablePtr);
        }

        return metrics;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WLAN_INTERFACE_INFO
    {
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strInterfaceDescription;
        public int isState;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WLAN_PROFILE_INFO
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strProfileName;
        public uint dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WLAN_CONNECTION_PARAMETERS
    {
        public int wlanConnectionMode;
        public IntPtr strProfile;
        public IntPtr pDot11Ssid;
        public IntPtr pDesiredBssidList;
        public int dot11BssType;
        public uint dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DOT11_SSID
    {
        public uint uSSIDLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] ucSSID;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WLAN_ASSOCIATION_ATTRIBUTES
    {
        public DOT11_SSID dot11Ssid;
        public int dot11BssType;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] dot11Bssid;
        public int dot11PhyType;
        public uint uDot11PhyIndex;
        public uint wlanSignalQuality;
        public uint ulRxRate;
        public uint ulTxRate;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WLAN_SECURITY_ATTRIBUTES
    {
        public int bSecurityEnabled;
        public int bOneXEnabled;
        public int dot11AuthAlgorithm;
        public int dot11CipherAlgorithm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WLAN_CONNECTION_ATTRIBUTES
    {
        public int isState;
        public int wlanConnectionMode;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strProfileName;
        public WLAN_ASSOCIATION_ATTRIBUTES wlanAssociationAttributes;
        public WLAN_SECURITY_ATTRIBUTES wlanSecurityAttributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SOCKADDR_INET_RAW
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 28)]
        public byte[] Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IP_ADDRESS_PREFIX
    {
        public SOCKADDR_INET_RAW Prefix;
        public byte PrefixLength;
        private byte _pad1;
        private short _pad2;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_IPFORWARD_ROW2
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public IP_ADDRESS_PREFIX DestinationPrefix;
        public SOCKADDR_INET_RAW NextHop;
        public byte SitePrefixLength;
        private byte _pad1;
        private short _pad2;
        public uint ValidLifetime;
        public uint PreferredLifetime;
        public uint Metric;
        public int Protocol;
        public byte Loopback;
        public byte AutoconfigureAddress;
        public byte Publish;
        public byte Immortal;
        public uint Age;
        public int Origin;
    }

    [DllImport("wlanapi.dll")]
    private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr pMemory);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanGetProfileList(IntPtr hClientHandle, in Guid pInterfaceGuid, IntPtr pReserved, out IntPtr ppProfileList);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanQueryInterface(
        IntPtr hClientHandle,
        in Guid pInterfaceGuid,
        int OpCode,
        IntPtr pReserved,
        out uint pdwDataSize,
        out IntPtr ppData,
        out int pWlanOpcodeValueType);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanConnect(IntPtr hClientHandle, in Guid pInterfaceGuid, ref WLAN_CONNECTION_PARAMETERS pConnectionParameters, IntPtr pReserved);

    [DllImport("iphlpapi.dll")]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] pMacAddr, ref uint phyAddrLen);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetIpForwardTable2(ushort family, out IntPtr table);

    [DllImport("iphlpapi.dll")]
    private static extern void FreeMibTable(IntPtr memory);
}
