using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using NetLockWin.Core;

namespace NetLockWin.Service;

public sealed record ServiceNetEvent(string Kind, string Detail, bool RequirePreLock);

/// <summary>
/// F-05 / F-06:
/// Monitors Windows network interface changes via NotifyIpInterfaceChange (iphlpapi.dll)
/// while filtering virtual/noise NICs via IpAndProcessRules.IsIgnoredNoiseInterface,
/// and exposes a hook for power suspend/resume pre-lock.
/// </summary>
public sealed class NetworkEventMonitor : IDisposable
{
    private const ushort AF_UNSPEC = 0;

    private delegate void IpInterfaceChangeCallback(IntPtr callerContext, IntPtr row, int notificationType);

    private readonly Action<ServiceNetEvent> _onEvent;
    private readonly IpInterfaceChangeCallback _pinnedCallback;
    private IntPtr _notifyHandle = IntPtr.Zero;
    private bool _disposed;

    public NetworkEventMonitor(Action<ServiceNetEvent> onEvent)
    {
        _onEvent = onEvent;
        _pinnedCallback = OnIpInterfaceChanged;
    }

    public void Start()
    {
        try
        {
            uint rc = NotifyIpInterfaceChange(AF_UNSPEC, _pinnedCallback, IntPtr.Zero, false, out _notifyHandle);
            if (rc != 0)
            {
                _notifyHandle = IntPtr.Zero;
            }
        }
        catch
        {
            _notifyHandle = IntPtr.Zero;
        }
    }

    public void NotifyPowerEvent(string detail)
    {
        _onEvent(new ServiceNetEvent("power_change", detail, RequirePreLock: true));
    }

    private void OnIpInterfaceChanged(IntPtr callerContext, IntPtr row, int notificationType)
    {
        if (_disposed) return;

        try
        {
            if (row != IntPtr.Zero)
            {
                // MIB_IPINTERFACE_ROW: Family (2B + 6B pad) + InterfaceLuid (8B) + InterfaceIndex (4B at offset 16)
                uint ifIndex = (uint)Marshal.ReadInt32(row, 16);
                var matchedNic = NetworkInterface.GetAllNetworkInterfaces()
                    .FirstOrDefault(n =>
                    {
                        try
                        {
                            return n.GetIPProperties().GetIPv4Properties()?.Index == (int)ifIndex;
                        }
                        catch
                        {
                            return false;
                        }
                    });

                if (matchedNic is not null)
                {
                    var kind = IpAndProcessRules.ClassifyNetworkAdapter(
                        matchedNic.Name,
                        matchedNic.Description,
                        matchedNic.NetworkInterfaceType);

                    if (kind == AdapterKind.IgnoredNoise || kind == AdapterKind.Loopback)
                    {
                        // F-06: Ignore Hyper-V/WSL/VMware/Bluetooth/Teredo/Loopback telemetry completely.
                        return;
                    }

                    if (kind == AdapterKind.VpnTunnel)
                    {
                        // Wake loop immediately without triggering a 2.2s Wi-Fi probe.
                        _onEvent(new ServiceNetEvent("vpn_iface_changed", $"{matchedNic.Name} ({notificationType})", RequirePreLock: false));
                        return;
                    }

                    _onEvent(new ServiceNetEvent("nic_changed", $"{matchedNic.Name} ({notificationType})", RequirePreLock: true));
                    return;
                }
            }

            _onEvent(new ServiceNetEvent("ip_change", $"type={notificationType}", RequirePreLock: true));
        }
        catch
        {
            // Keep callback resilient.
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_notifyHandle != IntPtr.Zero)
        {
            _ = CancelMibChangeNotify2(_notifyHandle);
            _notifyHandle = IntPtr.Zero;
        }
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint NotifyIpInterfaceChange(
        ushort family,
        IpInterfaceChangeCallback callback,
        IntPtr callerContext,
        bool initialNotification,
        out IntPtr notificationHandle);

    [DllImport("iphlpapi.dll")]
    private static extern uint CancelMibChangeNotify2(IntPtr notificationHandle);
}
