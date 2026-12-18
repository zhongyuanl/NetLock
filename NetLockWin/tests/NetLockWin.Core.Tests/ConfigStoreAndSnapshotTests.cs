using NetLockWin.Core;
using Xunit;

namespace NetLockWin.Core.Tests;

public sealed class ConfigStoreAndSnapshotTests : IDisposable
{
    private readonly string _tempRoot;

    public ConfigStoreAndSnapshotTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"nlwin_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup failure in test teardown.
        }
    }

    [Fact]
    public void ConfigStore_RoundTripsConfigAndControlSignals()
    {
        var store = new ConfigStore(_tempRoot);
        var cfg = GuardConfig.MakeDefault("Wi-Fi", "WLAN");
        Assert.True(cfg.GuardEnabled);

        cfg.GuardEnabled = false;
        cfg.AllowedSsids.Add("MyRouter_5G");
        cfg.LastTrustedSsid = "MyRouter_5G";
        store.SaveConfig(cfg);

        var reloaded = store.LoadConfig();
        Assert.False(reloaded.GuardEnabled);
        Assert.Equal(new[] { "MyRouter_5G" }, reloaded.AllowedSsids);
        Assert.Equal("MyRouter_5G", reloaded.LastTrustedSsid);

        store.SendRestoreSignal();
        Assert.True(File.Exists(store.RestoreFlagPath));
        Assert.True(store.TryConsumeFlag(store.RestoreFlagPath, out var restoreVal));
        Assert.Equal("1", restoreVal);
        Assert.False(File.Exists(store.RestoreFlagPath));

        store.SendQuitVpnSignal();
        Assert.True(File.Exists(store.QuitVpnFlagPath));

        store.SendReconnectSignal("Personal-Hotspot");
        Assert.True(File.Exists(store.ReconnectFlagPath));
        Assert.True(store.TryConsumeFlag(store.ReconnectFlagPath, out var ssid));
        Assert.Equal("Personal-Hotspot", ssid);

        store.WriteReconnectResult("OK");
        Assert.Equal("OK", store.ReadReconnectResult());
    }

    [Fact]
    public void ConfigStore_HotSyncPreventsStaleFrontendFromOverwritingGuardEnabled()
    {
        // F-13: External service/watchdog sets guard_enabled=true on disk while frontend holds stale false.
        var frontendStore = new ConfigStore(_tempRoot);
        var initial = GuardConfig.MakeDefault();
        initial.GuardEnabled = false;
        frontendStore.SaveConfig(initial);

        var loadedByUi = frontendStore.LoadConfig();
        Assert.False(loadedByUi.GuardEnabled);

        // External writer updates guard_enabled=true on disk
        var serviceStore = new ConfigStore(_tempRoot);
        var diskCfg = serviceStore.LoadConfig();
        diskCfg.GuardEnabled = true;
        serviceStore.SaveConfig(diskCfg);

        // Frontend detects external change
        Assert.True(frontendStore.TryReloadIfChangedExternally(out var reloaded));
        Assert.NotNull(reloaded);
        Assert.True(reloaded!.GuardEnabled);

        // Even if frontend calls SaveConfigPreservingExternalGuard before reload, external guard_enabled=true is preserved
        var staleStore = new ConfigStore(_tempRoot);
        staleStore.SaveConfig(new GuardConfig { GuardEnabled = false });
        var staleDraft = staleStore.LoadConfig();
        // Now external sets true
        var ext = GuardConfig.MakeDefault();
        ext.GuardEnabled = true;
        serviceStore.SaveConfig(ext);

        staleDraft.AllowedSsids.Add("HomeNet");
        var merged = staleStore.SaveConfigPreservingExternalGuard(staleDraft, preserveExternalGuard: true);
        Assert.True(merged.GuardEnabled);
        Assert.Contains("HomeNet", merged.AllowedSsids);
    }

    [Fact]
    public void ConfigStore_SnapshotSavesOnceAndDeletesCleanlyAfterRestore()
    {
        // F-08
        var store = new ConfigStore(_tempRoot);
        var snap1 = new NetworkSnapshot
        {
            CreatedAt = "2026-12-17 23:00:00",
            WifiIface = "Wi-Fi",
            Interfaces = new List<InterfaceSnapshot>
            {
                new()
                {
                    InterfaceName = "Wi-Fi",
                    InterfaceGuid = "{11111111-2222-3333-4444-555555555555}",
                    DnsDhcp = false,
                    DnsServers = new List<string> { "192.168.1.1" },
                    Ipv6Enabled = true
                }
            }
        };

        Assert.True(store.SaveSnapshotIfNeeded(snap1));
        // Second call must NOT overwrite original snapshot
        var snap2 = new NetworkSnapshot { CreatedAt = "later", WifiIface = "Wi-Fi" };
        Assert.False(store.SaveSnapshotIfNeeded(snap2));

        var loaded = store.LoadSnapshot();
        Assert.NotNull(loaded);
        Assert.Single(loaded!.Interfaces);
        Assert.False(loaded.Interfaces[0].DnsDhcp);
        Assert.Equal(new[] { "192.168.1.1" }, loaded.Interfaces[0].DnsServers);
        Assert.True(loaded.Interfaces[0].Ipv6Enabled);

        store.DeleteSnapshot();
        Assert.Null(store.LoadSnapshot());
    }

    [Fact]
    public void ConfigStore_AppendLogAndLoadAuditRecordsOrderNewestFirst()
    {
        // F-30
        var store = new ConfigStore(_tempRoot);
        store.AppendLog("系统启动，开始护航", level: "info");
        store.AppendLog("检测到切入未允许网络，已阻断外网", level: "alert");

        var records = store.LoadAuditRecords(limit: 10);
        Assert.Equal(2, records.Count);
        Assert.Equal("alert", records[0].Level);
        Assert.Contains("已阻断外网", records[0].Message);
        Assert.Equal("info", records[1].Level);
    }
}
