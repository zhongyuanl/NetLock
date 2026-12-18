using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NetLockWin.Core;
using NetLockWin.Service;

if (args.Contains("--status", StringComparer.OrdinalIgnoreCase))
{
    var wifi = new NativeWifiManager();
    var vpn = new VpnAndProxyInspector();
    var wfp = new WfpFirewallManager();
    var store = new ConfigStore();
    var detected = wifi.DetectWifiInterface();
    var cfg = store.LoadConfig(detected.IfaceName, detected.ServiceName);
    var wifiState = wifi.GetWifiState(cfg.WifiIface, cfg.ServiceName);
    var vpnState = vpn.GetVpnState(cfg.WatchProxyPorts, cfg.ExpectedVpnIfaces, cfg.VpnDetectMode);
    var trust = GuardStateMachine.IsWifiTrusted(wifiState, cfg);
    var payload = new
    {
        service_version = NetLockConstants.ServiceVersion,
        wifi = wifiState,
        vpn = vpnState,
        trust,
        active_wfp_filters = wfp.CountActiveNetLockFilters(),
        saved_profiles = wifi.GetSavedProfiles()
    };
    Console.WriteLine(JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}

if (args.Contains("--restore", StringComparer.OrdinalIgnoreCase))
{
    var wfp = new WfpFirewallManager();
    var snap = new NetworkSnapshotManager();
    var store = new ConfigStore();
    var (ok, msg) = wfp.RestoreDefault();
    _ = snap.Restore(store);
    Console.WriteLine($"{(ok ? "[OK]" : "[FAIL]")} {msg}");
    return ok ? 0 : 1;
}

if (args.Contains("--wfp-lockdown-smoke", StringComparer.OrdinalIgnoreCase))
{
    // Safe bounded L3 verification test inside Parallels Windows 11 VM:
    // Applies LOCKDOWN to NetLock WFP Sublayer for N seconds, prints filter count, then ALWAYS restores OFF in finally.
    int seconds = 4;
    for (int i = 0; i < args.Length - 1; i++)
    {
        if (args[i].Equals("--wfp-lockdown-smoke", StringComparison.OrdinalIgnoreCase) && int.TryParse(args[i + 1], out int parsed))
        {
            seconds = Math.Clamp(parsed, 1, 15);
        }
    }

    var wfp = new WfpFirewallManager();
    try
    {
        var (ok, msg) = wfp.ApplyMode(PfMode.Lockdown);
        Console.WriteLine($"LOCKDOWN_APPLY: ok={ok} msg={msg} filters={wfp.CountActiveNetLockFilters()}");
        if (!ok) return 1;
        Thread.Sleep(seconds * 1000);
        return 0;
    }
    finally
    {
        var (rOk, rMsg) = wfp.RestoreDefault();
        Console.WriteLine($"LOCKDOWN_RESTORE: ok={rOk} msg={rMsg} filters={wfp.CountActiveNetLockFilters()}");
    }
}

int? testSeconds = null;
for (int i = 0; i < args.Length - 1; i++)
{
    if (args[i].Equals("--test-seconds", StringComparison.OrdinalIgnoreCase) && int.TryParse(args[i + 1], out int parsed))
    {
        testSeconds = Math.Clamp(parsed, 1, 120);
    }
}

bool consoleMode = args.Contains("--console", StringComparer.OrdinalIgnoreCase) || testSeconds.HasValue;

var builder = Host.CreateApplicationBuilder(args);
if (!consoleMode)
{
    builder.Services.AddWindowsService(options =>
    {
        options.ServiceName = NetLockConstants.ServiceName;
    });
}
builder.Services.AddHostedService(sp => new GuardWorker(sp.GetRequiredService<IHostApplicationLifetime>(), testSeconds));

using var host = builder.Build();
await host.RunAsync();
if (testSeconds.HasValue)
{
    Environment.Exit(0);
}
return 0;
