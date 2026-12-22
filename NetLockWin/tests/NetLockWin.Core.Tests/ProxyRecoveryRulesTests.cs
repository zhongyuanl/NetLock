using NetLockWin.Core;
using Xunit;

namespace NetLockWin.Core.Tests;

public sealed class ProxyRecoveryRulesTests
{
    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("localhost", true)]
    [InlineData("::1", true)]
    [InlineData("[::1]", true)]
    [InlineData("10.0.0.5", false)]
    [InlineData("114.114.114.114", false)]
    public void IsLoopbackHost_DetectsIPv4AndIPv6LoopbackOnly(string host, bool expected)
    {
        Assert.Equal(expected, ProxyRecoveryRules.IsLoopbackHost(host));
    }

    [Theory]
    [InlineData("198.18.0.2", true)]
    [InlineData("198.19.255.1", true)]
    [InlineData("223.5.5.5", false)]
    [InlineData("114.114.114.114", false)]
    public void IsFakeIpDns_MatchesRfc2544BenchmarkRange(string ip, bool expected)
    {
        Assert.Equal(expected, ProxyRecoveryRules.IsFakeIpDns(ip));
    }

    [Fact]
    public void EvaluateWinInetDeadTarget_IgnoresLiveAndCorporateProxies()
    {
        Assert.Null(ProxyRecoveryRules.EvaluateWinInetDeadTarget("HKCU", false, "127.0.0.1:17898", _ => false));
        Assert.Null(ProxyRecoveryRules.EvaluateWinInetDeadTarget("HKCU", true, "10.20.0.1:8080", _ => false));
        Assert.Null(ProxyRecoveryRules.EvaluateWinInetDeadTarget("HKCU", true, "127.0.0.1:7897", p => p == 7897));

        var dead = ProxyRecoveryRules.EvaluateWinInetDeadTarget("HKCU", true, "127.0.0.1:17898", _ => false);
        Assert.NotNull(dead);
        Assert.Equal(new[] { 17898 }, dead!.DeadPorts);

        var deadIpv6 = ProxyRecoveryRules.EvaluateWinInetDeadTarget("HKCU", true, "http=[::1]:17898;socks=localhost:17899", _ => false);
        Assert.NotNull(deadIpv6);
        Assert.Equal(new[] { 17898, 17899 }, deadIpv6!.DeadPorts);

        // If at least one loopback port is still alive, do not disable ProxyEnable
        Assert.Null(ProxyRecoveryRules.EvaluateWinInetDeadTarget("HKCU", true, "http=127.0.0.1:17898;socks=127.0.0.1:7897", p => p == 7897));
    }

    [Fact]
    public void DeadProxyDebouncer_RequiresThreeConsecutiveHitsAndResetsOnRecovery()
    {
        var debouncer = new DeadProxyDebouncer(requiredConsecutiveHits: 3);
        var sig = new[] { "HKCU|wininet|127.0.0.1:17898" };

        Assert.Empty(debouncer.Observe(sig));
        Assert.Equal(1, debouncer.PendingCount);
        Assert.Empty(debouncer.Observe(sig));

        // Recovered before 3rd check => reset
        Assert.Empty(debouncer.Observe(Array.Empty<string>()));
        Assert.Equal(0, debouncer.PendingCount);

        // 3 consecutive hits => ready
        Assert.Empty(debouncer.Observe(sig));
        Assert.Empty(debouncer.Observe(sig));
        var ready = debouncer.Observe(sig);
        Assert.Contains(sig[0], ready);
    }

    [Fact]
    public void SanitizeRestoreDns_RefusesDeadLoopbackAndFakeIpDns()
    {
        var fake = ProxyRecoveryRules.SanitizeRestoreDns(dnsDhcp: false, new[] { "198.18.0.2" }, isLocalDns53Alive: false);
        Assert.True(fake.UseDhcp);
        Assert.Empty(fake.DnsServers);

        var loopbackDead = ProxyRecoveryRules.SanitizeRestoreDns(dnsDhcp: false, new[] { "127.0.0.1" }, isLocalDns53Alive: false);
        Assert.True(loopbackDead.UseDhcp);

        var healthy = ProxyRecoveryRules.SanitizeRestoreDns(dnsDhcp: false, new[] { "114.114.114.114" }, isLocalDns53Alive: false);
        Assert.False(healthy.UseDhcp);
        Assert.Equal(new[] { "114.114.114.114" }, healthy.DnsServers);
    }

    [Fact]
    public void ConfigStore_ProxyBaselineRoundTripsCleanly()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"nlwin_base_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var store = new ConfigStore(tempRoot);
            var baseline = new ProxyBaselineSnapshot
            {
                SavedAt = "2026-12-22T08:00:00Z",
                WinInet = new Dictionary<string, WinInetProxyBaseline>(StringComparer.OrdinalIgnoreCase)
                {
                    ["HKCU"] = new WinInetProxyBaseline { HiveKey = "HKCU", ProxyEnable = true, ProxyServer = "10.0.0.5:8080" }
                },
                Adapters = new Dictionary<string, AdapterDnsBaseline>(StringComparer.OrdinalIgnoreCase)
                {
                    ["{guid-1}"] = new AdapterDnsBaseline
                    {
                        InterfaceName = "WLAN",
                        InterfaceGuid = "{guid-1}",
                        DnsDhcp = false,
                        DnsServers = new List<string> { "114.114.114.114" }
                    }
                }
            };
            store.SaveProxyBaseline(baseline);

            var loaded = store.LoadProxyBaseline();
            Assert.NotNull(loaded);
            Assert.Equal("10.0.0.5:8080", loaded!.WinInet["HKCU"].ProxyServer);
            Assert.Equal(new[] { "114.114.114.114" }, loaded.Adapters["{guid-1}"].DnsServers);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }
}
