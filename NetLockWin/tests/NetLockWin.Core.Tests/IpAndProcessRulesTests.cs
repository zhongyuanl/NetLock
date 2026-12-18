using System.Net.NetworkInformation;
using NetLockWin.Core;
using Xunit;

namespace NetLockWin.Core.Tests;

public sealed class IpAndProcessRulesTests
{
    [Theory]
    [InlineData("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", NetworkInterfaceType.Ethernet)]
    [InlineData("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter #2", NetworkInterfaceType.Ethernet)]
    [InlineData("VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", NetworkInterfaceType.Ethernet)]
    [InlineData("VirtualBox Host-Only Network", "VirtualBox Host-Only Ethernet Adapter", NetworkInterfaceType.Ethernet)]
    [InlineData("Bluetooth Network Connection", "Bluetooth Device (Personal Area Network)", NetworkInterfaceType.Ethernet)]
    [InlineData("Local Area Connection* 10", "Microsoft Wi-Fi Direct Virtual Adapter", NetworkInterfaceType.Wireless80211)]
    [InlineData("Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter", NetworkInterfaceType.Tunnel)]
    [InlineData("Loopback Pseudo-Interface 1", "Software Loopback Interface 1", NetworkInterfaceType.Loopback)]
    public void ClassifyNetworkAdapter_FiltersVirtualAndBackgroundNoise(
        string name,
        string description,
        NetworkInterfaceType type)
    {
        // F-06
        var kind = IpAndProcessRules.ClassifyNetworkAdapter(name, description, type, "WLAN");
        Assert.True(kind == AdapterKind.IgnoredNoise || kind == AdapterKind.Loopback);
    }

    [Theory]
    [InlineData("Mihomo", "Wintun Userspace Tunnel", NetworkInterfaceType.Tunnel)]
    [InlineData("wg0", "WireGuard Tunnel", NetworkInterfaceType.Unknown)]
    [InlineData("OpenVPN TAP", "TAP-Windows Adapter V9", NetworkInterfaceType.Ethernet)]
    [InlineData("Tailscale", "Tailscale Tunnel", NetworkInterfaceType.Tunnel)]
    public void ClassifyNetworkAdapter_IdentifiesVpnTunnels(
        string name,
        string description,
        NetworkInterfaceType type)
    {
        // F-14
        var kind = IpAndProcessRules.ClassifyNetworkAdapter(name, description, type, "WLAN");
        Assert.Equal(AdapterKind.VpnTunnel, kind);
    }

    [Fact]
    public void ClassifyNetworkAdapter_DistinguishesWifiAndPhysicalWiredOrUsbEgress()
    {
        // F-03
        Assert.Equal(
            AdapterKind.Wifi,
            IpAndProcessRules.ClassifyNetworkAdapter("WLAN", "Intel(R) Wi-Fi 6E AX211 160MHz", NetworkInterfaceType.Wireless80211, "WLAN"));

        Assert.Equal(
            AdapterKind.WiredPhysical,
            IpAndProcessRules.ClassifyNetworkAdapter("Ethernet", "Realtek PCIe GbE Family Controller", NetworkInterfaceType.Ethernet, "WLAN"));

        Assert.Equal(
            AdapterKind.WiredPhysical,
            IpAndProcessRules.ClassifyNetworkAdapter("Ethernet 2", "Apple Mobile Device Ethernet", NetworkInterfaceType.Ethernet, "WLAN"));
    }

    [Fact]
    public void ParseWinInetLoopbackProxyPorts_ExtractsSingleAndPerProtocolLoopbackPortsOnly()
    {
        // F-14
        Assert.Empty(IpAndProcessRules.ParseWinInetLoopbackProxyPorts(false, "127.0.0.1:7897"));

        var single = IpAndProcessRules.ParseWinInetLoopbackProxyPorts(true, "127.0.0.1:7897");
        Assert.Equal(new[] { 7897 }, single);

        var multi = IpAndProcessRules.ParseWinInetLoopbackProxyPorts(
            true,
            "http=127.0.0.1:7890;https=localhost:7890;socks=[::1]:10808;ftp=10.0.0.5:2121");
        Assert.Equal(new[] { 7890, 10808 }, multi);
    }

    [Fact]
    public void EvaluateVpnState_RespectsDetectModesAndAggregatesSummary()
    {
        // F-14
        var autoState = IpAndProcessRules.EvaluateVpnState(
            interfacesWithIp: new[] { "Mihomo" },
            routedTuns: new[] { "Mihomo" },
            openProxyPorts: new[] { 7897 },
            activeRasVpns: new[] { "Work-IKEv2" },
            detectMode: VpnDetectModes.Auto);

        Assert.True(autoState.Active);
        Assert.Contains("TUN/VPN=Mihomo", autoState.Summary);
        Assert.Contains("SysVPN=Work-IKEv2", autoState.Summary);
        Assert.Contains("ProxyPort=7897", autoState.Summary);

        var tunOnlyOff = IpAndProcessRules.EvaluateVpnState(
            interfacesWithIp: Array.Empty<string>(),
            routedTuns: Array.Empty<string>(),
            openProxyPorts: new[] { 7897 },
            activeRasVpns: Array.Empty<string>(),
            detectMode: VpnDetectModes.TunOnly);
        Assert.False(tunOnlyOff.Active);

        var portsOnlyOn = IpAndProcessRules.EvaluateVpnState(
            interfacesWithIp: new[] { "Mihomo" },
            routedTuns: new[] { "Mihomo" },
            openProxyPorts: new[] { 10808 },
            activeRasVpns: Array.Empty<string>(),
            detectMode: VpnDetectModes.PortsOnly);
        Assert.True(portsOnlyOn.Active);
        Assert.Equal(new[] { 10808 }, portsOnlyOn.ProxyPortsOpen);
        Assert.Empty(portsOnlyOn.RoutedTuns);
    }

    [Fact]
    public void ProcessRules_NeverTargetsNetLockOrWindowsCoreProcesses()
    {
        Assert.True(IpAndProcessRules.IsProtectedSystemOrNetLockProcess("NetLock.exe"));
        Assert.True(IpAndProcessRules.IsProtectedSystemOrNetLockProcess("NetLockWin.Service"));
        Assert.True(IpAndProcessRules.IsProtectedSystemOrNetLockProcess("svchost.exe"));
        Assert.True(IpAndProcessRules.IsProtectedSystemOrNetLockProcess("lsass"));
        Assert.False(IpAndProcessRules.IsProtectedSystemOrNetLockProcess("clash-verge.exe"));
        Assert.True(IpAndProcessRules.IsKnownVpnProcessName("Clash Verge.exe"));
        Assert.True(IpAndProcessRules.IsKnownVpnProcessName("mihomo.exe"));
        Assert.False(IpAndProcessRules.IsKnownVpnProcessName("NetLock.exe"));
    }
}
