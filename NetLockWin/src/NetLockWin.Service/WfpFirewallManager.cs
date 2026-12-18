using System.Net;
using System.Runtime.InteropServices;
using NetLockWin.Core;

namespace NetLockWin.Service;

/// <summary>
/// F-04 / F-07 / Red Line #2:
/// Manages an isolated Windows Filtering Platform (WFP) Provider + Sublayer dedicated solely to NetLock.
/// Never reads, modifies, or deletes any Windows Defender Firewall rules or other sublayers.
/// </summary>
public sealed class WfpFirewallManager
{
    private const uint RPC_C_AUTHN_WINNT = 10;
    private const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    private const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;
    private const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;
    private const uint FWP_E_IN_USE = 0x8032000D;

    private const uint FWP_ACTION_BLOCK = 0x00000001 | 0x00001000;
    private const uint FWP_ACTION_PERMIT = 0x00000002 | 0x00001000;

    private const int FWP_EMPTY = 0;
    private const int FWP_UINT8 = 1;
    private const int FWP_UINT16 = 2;
    private const int FWP_UINT32 = 3;
    private const int FWP_UINT64 = 4;

    private const uint FWP_MATCH_EQUAL = 0;
    private const uint FWP_MATCH_FLAGS_ALL_SET = 7;

    private const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001;
    private const byte IPPROTO_ICMP = 1;
    private const byte IPPROTO_UDP = 17;
    private const byte IPPROTO_ICMPV6 = 58;

    private static readonly Guid LayerAleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid LayerAleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid LayerAleAuthRecvAcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    private static readonly Guid LayerAleAuthRecvAcceptV6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");

    private static readonly Guid ConditionFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid ConditionIpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid ConditionIpRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid ConditionIpLocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    private static readonly Guid ConditionIpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");

    private static readonly Guid[] AllAleLayers =
    {
        LayerAleAuthConnectV4,
        LayerAleAuthConnectV6,
        LayerAleAuthRecvAcceptV4,
        LayerAleAuthRecvAcceptV6
    };

    private readonly object _sync = new();

    public (bool Ok, string Message) ApplyMode(PfMode mode, string? gatewayIpv4 = null)
    {
        lock (_sync)
        {
            if (mode is PfMode.Off or PfMode.Standby or PfMode.Trusted)
            {
                return ClearNetLockSublayer(removeProviderAndSublayer: mode == PfMode.Off, modeLabel: mode.ToWireString());
            }

            IntPtr engine = IntPtr.Zero;
            bool inTxn = false;
            var allocs = new List<IntPtr>();

            try
            {
                uint rc = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out engine);
                if (rc != 0)
                {
                    return (false, $"FwpmEngineOpen0 failed: 0x{rc:X8}");
                }

                rc = FwpmTransactionBegin0(engine, 0);
                if (rc != 0)
                {
                    return (false, $"FwpmTransactionBegin0 failed: 0x{rc:X8}");
                }
                inTxn = true;

                EnsureProviderAndSublayer(engine, allocs);
                DeleteFiltersInNetLockSublayer(engine);

                // Priority 100: Always PERMIT loopback on all 4 ALE layers so localhost IPC/UI/local proxies never deadlock.
                foreach (var layer in AllAleLayers)
                {
                    AddLoopbackPermitFilter(engine, layer, weightValue: 100, allocs);
                }

                if (mode == PfMode.ReconnectProbe)
                {
                    // F-07: Allow DHCPv4 (UDP 67/68), DHCPv6 (UDP 546/547), ICMP/NDP, and gateway reachability during handshake.
                    AddUdpPortPermitFilter(engine, LayerAleAuthConnectV4, ConditionIpRemotePort, 67, weightValue: 80, "NetLock Permit DHCP 67", allocs);
                    AddUdpPortPermitFilter(engine, LayerAleAuthConnectV4, ConditionIpLocalPort, 68, weightValue: 80, "NetLock Permit DHCP 68", allocs);
                    AddUdpPortPermitFilter(engine, LayerAleAuthRecvAcceptV4, ConditionIpRemotePort, 67, weightValue: 80, "NetLock Permit DHCP Resp 67", allocs);
                    AddUdpPortPermitFilter(engine, LayerAleAuthRecvAcceptV4, ConditionIpLocalPort, 68, weightValue: 80, "NetLock Permit DHCP Resp 68", allocs);
                    AddUdpPortPermitFilter(engine, LayerAleAuthConnectV6, ConditionIpRemotePort, 547, weightValue: 80, "NetLock Permit DHCPv6 547", allocs);
                    AddUdpPortPermitFilter(engine, LayerAleAuthConnectV6, ConditionIpLocalPort, 546, weightValue: 80, "NetLock Permit DHCPv6 546", allocs);
                    AddUdpPortPermitFilter(engine, LayerAleAuthRecvAcceptV6, ConditionIpRemotePort, 547, weightValue: 80, "NetLock Permit DHCPv6 Resp 547", allocs);
                    AddUdpPortPermitFilter(engine, LayerAleAuthRecvAcceptV6, ConditionIpLocalPort, 546, weightValue: 80, "NetLock Permit DHCPv6 Resp 546", allocs);
                    AddProtocolPermitFilter(engine, LayerAleAuthConnectV4, IPPROTO_ICMP, weightValue: 78, "NetLock Permit ICMPv4 Out", allocs);
                    AddProtocolPermitFilter(engine, LayerAleAuthRecvAcceptV4, IPPROTO_ICMP, weightValue: 78, "NetLock Permit ICMPv4 In", allocs);
                    AddProtocolPermitFilter(engine, LayerAleAuthConnectV6, IPPROTO_ICMPV6, weightValue: 78, "NetLock Permit ICMPv6 Out", allocs);
                    AddProtocolPermitFilter(engine, LayerAleAuthRecvAcceptV6, IPPROTO_ICMPV6, weightValue: 78, "NetLock Permit ICMPv6 In", allocs);

                    if (!string.IsNullOrWhiteSpace(gatewayIpv4) && IPAddress.TryParse(gatewayIpv4, out var gw) && gw.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    {
                        AddIpv4RemotePermitFilter(engine, LayerAleAuthConnectV4, gw, weightValue: 75, "NetLock Permit Gateway Probe", allocs);
                    }
                }

                // Priority 10: BLOCK all other IPv4 & IPv6 outbound/inbound connections across ALL physical & virtual NICs.
                foreach (var layer in AllAleLayers)
                {
                    AddBlockAllFilter(engine, layer, weightValue: 10, allocs);
                }

                rc = FwpmTransactionCommit0(engine);
                if (rc != 0)
                {
                    return (false, $"FwpmTransactionCommit0 failed: 0x{rc:X8}");
                }
                inTxn = false;
                return (true, $"WFP NetLock Sublayer switched to {mode.ToWireString()}");
            }
            catch (Exception ex)
            {
                return (false, $"WFP ApplyMode exception: {ex.Message}");
            }
            finally
            {
                if (inTxn && engine != IntPtr.Zero)
                {
                    _ = FwpmTransactionAbort0(engine);
                }
                if (engine != IntPtr.Zero)
                {
                    _ = FwpmEngineClose0(engine);
                }
                foreach (var ptr in allocs)
                {
                    Marshal.FreeHGlobal(ptr);
                }
            }
        }
    }

    public (bool Ok, string Message) RestoreDefault()
    {
        lock (_sync)
        {
            return ClearNetLockSublayer(removeProviderAndSublayer: true, modeLabel: "OFF");
        }
    }

    public int CountActiveNetLockFilters()
    {
        lock (_sync)
        {
            IntPtr engine = IntPtr.Zero;
            try
            {
                uint rc = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out engine);
                if (rc != 0) return -1;
                return EnumerateNetLockFilterIds(engine).Count;
            }
            finally
            {
                if (engine != IntPtr.Zero)
                {
                    _ = FwpmEngineClose0(engine);
                }
            }
        }
    }

    private static (bool Ok, string Message) ClearNetLockSublayer(bool removeProviderAndSublayer, string modeLabel)
    {
        IntPtr engine = IntPtr.Zero;
        bool inTxn = false;
        try
        {
            uint rc = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out engine);
            if (rc != 0)
            {
                return (false, $"FwpmEngineOpen0 failed: 0x{rc:X8}");
            }

            rc = FwpmTransactionBegin0(engine, 0);
            if (rc != 0)
            {
                return (false, $"FwpmTransactionBegin0 failed: 0x{rc:X8}");
            }
            inTxn = true;

            DeleteFiltersInNetLockSublayer(engine);

            if (removeProviderAndSublayer)
            {
                uint delSub = FwpmSubLayerDeleteByKey0(engine, NetLockConstants.WfpSublayerGuid);
                if (delSub != 0 && delSub != FWP_E_SUBLAYER_NOT_FOUND && delSub != FWP_E_IN_USE)
                {
                    // Non-fatal if sublayer wasn't present.
                }
                uint delProv = FwpmProviderDeleteByKey0(engine, NetLockConstants.WfpProviderGuid);
                if (delProv != 0 && delProv != FWP_E_PROVIDER_NOT_FOUND && delProv != FWP_E_IN_USE)
                {
                    // Non-fatal.
                }
            }

            rc = FwpmTransactionCommit0(engine);
            if (rc != 0)
            {
                return (false, $"FwpmTransactionCommit0 failed: 0x{rc:X8}");
            }
            inTxn = false;
            return (true, $"WFP NetLock Sublayer cleared ({modeLabel})");
        }
        catch (Exception ex)
        {
            return (false, $"WFP ClearNetLockSublayer exception: {ex.Message}");
        }
        finally
        {
            if (inTxn && engine != IntPtr.Zero)
            {
                _ = FwpmTransactionAbort0(engine);
            }
            if (engine != IntPtr.Zero)
            {
                _ = FwpmEngineClose0(engine);
            }
        }
    }

    private static void EnsureProviderAndSublayer(IntPtr engine, List<IntPtr> allocs)
    {
        var provider = new FWPM_PROVIDER0
        {
            providerKey = NetLockConstants.WfpProviderGuid,
            displayData = new FWPM_DISPLAY_DATA0
            {
                name = AllocUnicode(NetLockConstants.WfpProviderName, allocs),
                description = AllocUnicode("NetLock isolated anti-leak WFP provider", allocs)
            },
            flags = 0
        };
        uint rcProv = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
        if (rcProv != 0 && rcProv != FWP_E_ALREADY_EXISTS)
        {
            throw new InvalidOperationException($"FwpmProviderAdd0 failed: 0x{rcProv:X8}");
        }

        var provKeyPtr = AllocStruct(NetLockConstants.WfpProviderGuid, allocs);
        var sublayer = new FWPM_SUBLAYER0
        {
            subLayerKey = NetLockConstants.WfpSublayerGuid,
            displayData = new FWPM_DISPLAY_DATA0
            {
                name = AllocUnicode(NetLockConstants.WfpSublayerName, allocs),
                description = AllocUnicode("Isolated NetLock sublayer (zero Defender pollution)", allocs)
            },
            flags = 0,
            providerKey = provKeyPtr,
            weight = 0x7FFF
        };
        uint rcSub = FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero);
        if (rcSub != 0 && rcSub != FWP_E_ALREADY_EXISTS)
        {
            throw new InvalidOperationException($"FwpmSubLayerAdd0 failed: 0x{rcSub:X8}");
        }
    }

    private static List<ulong> EnumerateNetLockFilterIds(IntPtr engine)
    {
        var ids = new List<ulong>();
        uint rc = FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out var enumHandle);
        if (rc != 0 || enumHandle == IntPtr.Zero)
        {
            return ids;
        }

        try
        {
            while (true)
            {
                rc = FwpmFilterEnum0(engine, enumHandle, 128, out var entriesPtr, out var numEntries);
                if (rc != 0 || numEntries == 0 || entriesPtr == IntPtr.Zero)
                {
                    break;
                }

                try
                {
                    for (int i = 0; i < (int)numEntries; i++)
                    {
                        IntPtr itemPtr = Marshal.ReadIntPtr(entriesPtr, i * IntPtr.Size);
                        if (itemPtr == IntPtr.Zero) continue;
                        var filter = Marshal.PtrToStructure<FWPM_FILTER0>(itemPtr);
                        if (filter.subLayerKey == NetLockConstants.WfpSublayerGuid)
                        {
                            ids.Add(filter.filterId);
                        }
                    }
                }
                finally
                {
                    FwpmFreeMemory0(ref entriesPtr);
                }
            }
        }
        finally
        {
            _ = FwpmFilterDestroyEnumHandle0(engine, enumHandle);
        }

        return ids;
    }

    private static void DeleteFiltersInNetLockSublayer(IntPtr engine)
    {
        foreach (var id in EnumerateNetLockFilterIds(engine))
        {
            _ = FwpmFilterDeleteById0(engine, id);
        }
    }

    private static void AddLoopbackPermitFilter(IntPtr engine, Guid layerKey, ulong weightValue, List<IntPtr> allocs)
    {
        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = ConditionFlags,
            matchType = FWP_MATCH_FLAGS_ALL_SET,
            conditionValue = new FWP_VALUE0
            {
                type = FWP_UINT32,
                uintValue = FWP_CONDITION_FLAG_IS_LOOPBACK
            }
        };
        AddFilter(engine, layerKey, FWP_ACTION_PERMIT, weightValue, new[] { cond }, "NetLock Permit Loopback", allocs);
    }

    private static void AddUdpPortPermitFilter(IntPtr engine, Guid layerKey, Guid portFieldKey, ushort port, ulong weightValue, string name, List<IntPtr> allocs)
    {
        var condProto = new FWPM_FILTER_CONDITION0
        {
            fieldKey = ConditionIpProtocol,
            matchType = FWP_MATCH_EQUAL,
            conditionValue = new FWP_VALUE0
            {
                type = FWP_UINT8,
                uintValue = IPPROTO_UDP
            }
        };
        var condPort = new FWPM_FILTER_CONDITION0
        {
            fieldKey = portFieldKey,
            matchType = FWP_MATCH_EQUAL,
            conditionValue = new FWP_VALUE0
            {
                type = FWP_UINT16,
                uintValue = port
            }
        };
        AddFilter(engine, layerKey, FWP_ACTION_PERMIT, weightValue, new[] { condProto, condPort }, name, allocs);
    }

    private static void AddProtocolPermitFilter(IntPtr engine, Guid layerKey, byte ipProto, ulong weightValue, string name, List<IntPtr> allocs)
    {
        var condProto = new FWPM_FILTER_CONDITION0
        {
            fieldKey = ConditionIpProtocol,
            matchType = FWP_MATCH_EQUAL,
            conditionValue = new FWP_VALUE0
            {
                type = FWP_UINT8,
                uintValue = ipProto
            }
        };
        AddFilter(engine, layerKey, FWP_ACTION_PERMIT, weightValue, new[] { condProto }, name, allocs);
    }

    private static void AddIpv4RemotePermitFilter(IntPtr engine, Guid layerKey, IPAddress ipv4, ulong weightValue, string name, List<IntPtr> allocs)
    {
        byte[] bytes = ipv4.GetAddressBytes();
        uint hostOrderIp = (uint)((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]);
        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = ConditionIpRemoteAddress,
            matchType = FWP_MATCH_EQUAL,
            conditionValue = new FWP_VALUE0
            {
                type = FWP_UINT32,
                uintValue = hostOrderIp
            }
        };
        AddFilter(engine, layerKey, FWP_ACTION_PERMIT, weightValue, new[] { cond }, name, allocs);
    }

    private static void AddBlockAllFilter(IntPtr engine, Guid layerKey, ulong weightValue, List<IntPtr> allocs)
    {
        AddFilter(engine, layerKey, FWP_ACTION_BLOCK, weightValue, Array.Empty<FWPM_FILTER_CONDITION0>(), "NetLock Lockdown Block All", allocs);
    }

    private static void AddFilter(
        IntPtr engine,
        Guid layerKey,
        uint actionType,
        ulong weightValue,
        FWPM_FILTER_CONDITION0[] conditions,
        string name,
        List<IntPtr> allocs)
    {
        IntPtr condPtr = IntPtr.Zero;
        if (conditions.Length > 0)
        {
            int size = Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
            condPtr = Marshal.AllocHGlobal(size * conditions.Length);
            allocs.Add(condPtr);
            for (int i = 0; i < conditions.Length; i++)
            {
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(condPtr, i * size), false);
            }
        }

        IntPtr weightPtr = AllocStruct(weightValue, allocs);
        var filter = new FWPM_FILTER0
        {
            filterKey = Guid.NewGuid(),
            displayData = new FWPM_DISPLAY_DATA0
            {
                name = AllocUnicode(name, allocs),
                description = AllocUnicode("NetLock isolated sublayer filter", allocs)
            },
            flags = 0,
            providerKey = AllocStruct(NetLockConstants.WfpProviderGuid, allocs),
            layerKey = layerKey,
            subLayerKey = NetLockConstants.WfpSublayerGuid,
            weight = new FWP_VALUE0
            {
                type = FWP_UINT64,
                ptrValue = weightPtr
            },
            numFilterConditions = (uint)conditions.Length,
            filterCondition = condPtr,
            action = new FWPM_ACTION0
            {
                type = actionType,
                filterType = Guid.Empty
            }
        };

        uint rc = FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
        if (rc != 0)
        {
            throw new InvalidOperationException($"FwpmFilterAdd0 ({name}) failed: 0x{rc:X8}");
        }
    }

    private static IntPtr AllocUnicode(string s, List<IntPtr> allocs)
    {
        var ptr = Marshal.StringToHGlobalUni(s);
        allocs.Add(ptr);
        return ptr;
    }

    private static IntPtr AllocStruct<T>(T value, List<IntPtr> allocs) where T : struct
    {
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        Marshal.StructureToPtr(value, ptr, false);
        allocs.Add(ptr);
        return ptr;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FWPM_DISPLAY_DATA0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct FWP_VALUE0
    {
        [FieldOffset(0)] public int type;
        [FieldOffset(8)] public ulong uintValue;
        [FieldOffset(8)] public IntPtr ptrValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_PROVIDER0
    {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public FWP_BYTE_BLOB providerData;
        public IntPtr serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public ushort flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public uint matchType;
        public FWP_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct FWPM_FILTER_CONTEXT_UNION
    {
        [FieldOffset(0)] public ulong rawContext;
        [FieldOffset(0)] public Guid providerContextKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public FWPM_FILTER_CONTEXT_UNION context;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService,
        IntPtr authIdentity,
        IntPtr session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, in Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, in Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, IntPtr enumTemplate, out IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);
}
