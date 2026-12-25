using System.Diagnostics;
using System.Net.NetworkInformation;
using Microsoft.Extensions.Hosting;
using Microsoft.Win32;
using NetLockWin.Core;

namespace NetLockWin.Service;

public sealed class GuardWorker : BackgroundService
{
    private readonly ConfigStore _store = new();
    private readonly WfpFirewallManager _wfp = new();
    private readonly NativeWifiManager _wifi = new();
    private readonly VpnAndProxyInspector _vpn = new();
    private readonly NetworkSnapshotManager _snapshot = new();
    private readonly AutoResetEvent _wakeSignal = new(false);
    private readonly object _lock = new();
    private readonly object _snapshotLock = new();

    private readonly IHostApplicationLifetime _lifetime;
    private readonly int? _testSeconds;
    private bool _pendingPreLock;
    private PfMode _currentMode = PfMode.Lockdown;
    private bool _sessionArmed;
    private bool _wakeGuardEnabled = true;
    private string _wifiIface = "WLAN";
    private string _serviceName = "WLAN";
    private string? _lastTrustedSsid;
    private readonly DeadProxyDebouncer _deadProxyDebouncer = new(requiredConsecutiveHits: 3);
    private readonly ConsecutiveConditionDebouncer _appMissingDebouncer = new(requiredConsecutiveHits: 3);
    private long _lastProbeTicks;
    private long _lastDhcpProbeTicks;
    private long _lastAutoReconnectTicks;
    private long _lastProxyHealTicks;
    private long _lastBaselineCaptureTicks;

    public GuardWorker(IHostApplicationLifetime lifetime, int? testSeconds = null)
    {
        _lifetime = lifetime;
        _testSeconds = testSeconds;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        var detected = _wifi.DetectWifiInterface();
        var cfg = _store.LoadConfig(detected.IfaceName, detected.ServiceName);
        (_wifiIface, _serviceName) = ResolveEffectiveWifiInterface(cfg, detected);
        _wakeGuardEnabled = cfg.WakeGuard;
        _lastTrustedSsid = cfg.LastTrustedSsid;

        _store.EnsureStateDir();
        try { File.WriteAllText(_store.PidPath, Environment.ProcessId.ToString()); } catch { }
        _store.ClearAllControlFlags();

        if (cfg.GuardEnabled)
        {
            _currentMode = PfMode.Lockdown;
            var (bootOk, bootMsg) = _wfp.ApplyMode(PfMode.Lockdown);
            if (!bootOk)
            {
                _store.AppendLog($"启动失败，无法加载 WFP 保护子层: {bootMsg}", "error");
                return;
            }
            var bootCfg = cfg;
            var bootIface = _wifiIface;
            _ = Task.Run(() =>
            {
                lock (_snapshotLock)
                {
                    _ = _snapshot.SaveIfNeeded(_store, bootIface);
                    _snapshot.ApplyHardening(bootCfg, bootIface);
                }
            }, stoppingToken);
        }
        else
        {
            _sessionArmed = false;
            _currentMode = PfMode.Off;
            _ = _wfp.RestoreDefault();
            lock (_snapshotLock)
            {
                _ = _snapshot.Restore(_store);
                var initVpn = _vpn.GetVpnState(cfg.WatchProxyPorts, cfg.ExpectedVpnIfaces, cfg.VpnDetectMode);
                foreach (var line in VpnAndProxyInspector.ReconcileImmediate(_store, initVpn.Active, restoreBaselineProxies: !initVpn.Active, _wifiIface))
                {
                    _store.AppendLog(line);
                }
            }
        }

        using var monitor = new NetworkEventMonitor(ev =>
        {
            lock (_lock)
            {
                if (ev.RequirePreLock)
                {
                    _pendingPreLock = true;
                    if (_sessionArmed && _wakeGuardEnabled && _currentMode != PfMode.Lockdown)
                    {
                        _ = _wfp.ApplyMode(PfMode.Lockdown);
                        _currentMode = PfMode.Lockdown;
                        _store.AppendLog($"事件触发 ({ev.Kind}: {ev.Detail})，立即先落锁 (LOCKDOWN)", "warn");
                    }
                }
            }
            _wakeSignal.Set();
        });
        monitor.Start();

        PowerModeChangedEventHandler powerHandler = (_, e) =>
        {
            if (e.Mode is PowerModes.Suspend or PowerModes.Resume)
            {
                monitor.NotifyPowerEvent($"PowerModes.{e.Mode}");
            }
        };
        try { SystemEvents.PowerModeChanged += powerHandler; } catch { }

        using var cfgWatcher = CreateWakeWatcher(_store.RootDir, "config.json");
        using var flagWatcher = CreateWakeWatcher(_store.StateDir, "*.flag");

        _store.AppendLog(cfg.GuardEnabled
            ? "NetLock 后台防护服务已启动（Fail-Closed 初始落锁；WFP 独立子层 + Native Wifi + 电源监听就绪）"
            : "NetLock 后台防护服务已常驻待命（当前保护开关关闭）");

        long startTicks = Environment.TickCount64;
        long prevMonoTicks = startTicks;
        double prevWallSec = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                if (_testSeconds.HasValue && (Environment.TickCount64 - startTicks) >= _testSeconds.Value * 1000L)
                {
                    _store.AppendLog($"已达到安全测试时限 ({_testSeconds.Value} 秒)，自动触发无损还原...", "info");
                    break;
                }

                bool preLockFlag;
                lock (_lock)
                {
                    preLockFlag = _pendingPreLock;
                    _pendingPreLock = false;
                }

                if (File.Exists(_store.ConfigPath))
                {
                    cfg = _store.LoadConfig(_wifiIface, _serviceName);
                    (_wifiIface, _serviceName) = ResolveEffectiveWifiInterface(cfg, detected);
                    _wakeGuardEnabled = cfg.WakeGuard;
                }

                bool restoreRequested = _store.TryConsumeFlag(_store.RestoreFlagPath, out _);

                // F-15: Always honor quit_vpn.flag even if GuardEnabled is false or UI is closed.
                if (_store.TryConsumeFlag(_store.QuitVpnFlagPath, out _))
                {
                    var stopped = _vpn.StopAllVpnAndProxies(cfg.WatchProxyPorts);
                    if (stopped.Count > 0)
                    {
                        _store.AppendLog($"已由服务权限停止 VPN/代理通道 ({string.Join(", ", stopped)})");
                    }

                    for (int i = 0; i < 8; i++)
                    {
                        var check = _vpn.GetVpnState(cfg.WatchProxyPorts, cfg.ExpectedVpnIfaces, cfg.VpnDetectMode);
                        if (!check.Active) break;
                        await Task.Delay(250, stoppingToken);
                    }

                    var finalVpn = _vpn.GetVpnState(cfg.WatchProxyPorts, cfg.ExpectedVpnIfaces, cfg.VpnDetectMode);
                    if (!finalVpn.Active)
                    {
                        _sessionArmed = false;
                        foreach (var line in VpnAndProxyInspector.ReconcileImmediate(_store, vpnActive: false, restoreBaselineProxies: false, _wifiIface))
                        {
                            _store.AppendLog(line);
                        }
                        _deadProxyDebouncer.Reset();
                        _lastBaselineCaptureTicks = 0;
                        _store.AppendLog("已确认 VPN/代理完全退出，自动解除本轮锁定并恢复正常上网");
                    }
                    else
                    {
                        _store.AppendLog($"请求退出 VPN 后仍检测到隧道在线 ({finalVpn.Summary})，保持拦截防泄漏", "warn");
                    }
                }

                bool appRunning = IsNetLockUiRunning();
                bool appConfirmedMissing = _appMissingDebouncer.Record(!appRunning);
                bool unprotectedMode = !cfg.GuardEnabled || appConfirmedMissing;

                if (restoreRequested || !cfg.GuardEnabled)
                {
                    if (!restoreRequested && _store.TryConsumeFlag(_store.ReconnectFlagPath, out var reqSsid))
                    {
                        if (!string.IsNullOrWhiteSpace(reqSsid) && reqSsid != "PROBE_ONLY")
                        {
                            var res = _wifi.ConnectToWifi(reqSsid, _wifiIface);
                            _store.WriteReconnectResult(res.Token);
                        }
                    }

                    var vpnOff = _vpn.GetVpnState(cfg.WatchProxyPorts, cfg.ExpectedVpnIfaces, cfg.VpnDetectMode);
                    var wifiOff = _wifi.GetWifiState(_wifiIface, _serviceName);
                    var trustOff = GuardStateMachine.IsWifiTrusted(wifiOff, cfg);
                    if (trustOff.Trusted && !string.IsNullOrWhiteSpace(trustOff.MatchedName))
                    {
                        _lastTrustedSsid = trustOff.MatchedName;
                    }

                    // F-21: Fail-closed zero-trust intercept if ANY VPN starts when protection is off.
                    if (!restoreRequested && cfg.WarnVpnWithoutGuard && vpnOff.Active)
                    {
                        if (_currentMode != PfMode.Lockdown)
                        {
                            var (lkOk, lkMsg) = _wfp.ApplyMode(PfMode.Lockdown);
                            if (lkOk)
                            {
                                _currentMode = PfMode.Lockdown;
                                _store.AppendLog($"警报! 未开启保护时检测到 VPN 启动 ({vpnOff.Summary})，已立即 WFP 断网防泄漏 (LOCKDOWN)", "alert");
                            }
                            else
                            {
                                _store.AppendLog($"未保护拦截落锁失败: {lkMsg}", "error");
                            }
                        }
                    }
                    else if (_currentMode != PfMode.Off || restoreRequested)
                    {
                        var (ok, msg) = _wfp.RestoreDefault();
                        if (!ok)
                        {
                            _store.AppendLog($"还原 WFP 子层异常: {msg}", "warn");
                        }
                        lock (_snapshotLock)
                        {
                            _ = _snapshot.Restore(_store);
                            foreach (var line in VpnAndProxyInspector.ReconcileImmediate(_store, vpnOff.Active, restoreBaselineProxies: !vpnOff.Active, _wifiIface))
                            {
                                _store.AppendLog(line);
                            }
                        }
                        _deadProxyDebouncer.Reset();
                        _lastBaselineCaptureTicks = 0;
                        _sessionArmed = false;
                        _currentMode = PfMode.Off;
                        _store.ClearAllControlFlags();
                        _store.AppendLog("已关闭保护并无损还原电脑默认网络（后台服务继续免密待命）");
                    }

                    RunPassiveProxyHealingIfDue(cfg, vpnOff.Active, Environment.TickCount64);

                    WriteStatus(wifiOff, vpnOff, trustOff,
                        _currentMode == PfMode.Lockdown ? "未开启 NetLock 保护时启动了 VPN，已立即断网拦截" : trustOff.Reason);

                    WaitForNextCycle(cfg.PollIntervalSec, stoppingToken);
                    continue;
                }

                if (_currentMode == PfMode.Off)
                {
                    var (engageOk, engageMsg) = _wfp.ApplyMode(PfMode.Lockdown);
                    if (!engageOk)
                    {
                        _store.AppendLog($"重新开启 WFP 保护失败: {engageMsg}", "error");
                    }
                    else
                    {
                        _currentMode = PfMode.Lockdown;
                        _store.AppendLog("保护开关已开启，NetLock 已接管防跳网防泄漏护航");
                        var snapCfg = cfg;
                        var snapIface = _wifiIface;
                        _ = Task.Run(() =>
                        {
                            lock (_snapshotLock)
                            {
                                _ = _snapshot.SaveIfNeeded(_store, snapIface);
                                _snapshot.ApplyHardening(snapCfg, snapIface);
                            }
                        }, stoppingToken);
                    }
                }

                // F-21: Fail-closed when NetLock UI was quit and any VPN starts
                if (unprotectedMode && cfg.warnVpnWithoutGuardOrDefault())
                {
                    var vpnCheck = _vpn.GetVpnState(cfg.WatchProxyPorts, cfg.ExpectedVpnIfaces, cfg.VpnDetectMode);
                    if (vpnCheck.Active)
                    {
                        if (_currentMode != PfMode.Lockdown)
                        {
                            var (lkOk, lkMsg) = _wfp.ApplyMode(PfMode.Lockdown);
                            if (lkOk)
                            {
                                _currentMode = PfMode.Lockdown;
                                _store.AppendLog($"警报! NetLock 未运行时检测到 VPN 启动 ({vpnCheck.Summary})，已立即 WFP 断网拦截 (LOCKDOWN)", "alert");
                            }
                            else
                            {
                                _store.AppendLog($"未运行拦截落锁失败: {lkMsg}", "error");
                            }
                        }
                        var wifiCheck = _wifi.GetWifiState(_wifiIface, _serviceName);
                        WriteStatus(wifiCheck, vpnCheck, new TrustEvaluation(false, null, "NetLock 未运行却启动了 VPN，已立即切断外网"),
                            "NetLock 未运行却启动了 VPN，已立即切断外网", PfMode.Lockdown);
                        WaitForNextCycle(cfg.PollIntervalSec, stoppingToken);
                        continue;
                    }
                }

                if (_store.TryConsumeFlag(_store.DisarmFlagPath, out _))
                {
                    if (_sessionArmed)
                    {
                        _sessionArmed = false;
                        _store.AppendLog("收到解除信号，已释放当前 VPN 会话锁定");
                    }
                }

                // F-07 / F-11: Manual Wi-Fi reconnect / probe handshake (opens DHCP window BEFORE connecting & polls until gateway ready)
                WifiState? probedWifi = null;
                if (_store.TryConsumeFlag(_store.ReconnectFlagPath, out var targetSsid))
                {
                    if (!string.IsNullOrWhiteSpace(targetSsid))
                    {
                        var preWifi = _wifi.GetWifiState(_wifiIface, _serviceName);
                        if (targetSsid == "PROBE_ONLY")
                        {
                            _store.AppendLog("收到重连探测请求，临时放行 DHCP/网关握手...", "info");
                            probedWifi = await RunReconnectProbeAsync(null, preWifi.RouterIp, preWifi.RouterMac, stoppingToken);
                        }
                        else
                        {
                            _store.AppendLog($"正在切换至允许的 Wi-Fi ({targetSsid})...", "info");
                            probedWifi = await RunReconnectProbeAsync(targetSsid, preWifi.RouterIp, preWifi.RouterMac, stoppingToken);
                        }
                        preLockFlag = false;
                    }
                }

                // F-05: Clock drift detection (> 1.5s wall vs monotonic clock jump indicates sleep/wake)
                long nowMonoTicks = Environment.TickCount64;
                double nowWallSec = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
                double monoDelta = (nowMonoTicks - prevMonoTicks) / 1000.0;
                double wallDelta = nowWallSec - prevWallSec;
                if (_wakeGuardEnabled && Math.Abs(wallDelta - monoDelta) > 1.5)
                {
                    preLockFlag = true;
                    _store.AppendLog($"检测到系统休眠/唤醒时钟跳变 (Δ={(wallDelta - monoDelta):F1}s)，触发先锁后验", "warn");
                }
                prevMonoTicks = nowMonoTicks;
                prevWallSec = nowWallSec;

                var wifi = probedWifi ?? _wifi.GetWifiState(_wifiIface, _serviceName);
                var vpn = _vpn.GetVpnState(cfg.WatchProxyPorts, cfg.ExpectedVpnIfaces, cfg.VpnDetectMode);

                // F-07 parity with macOS: If LOCKDOWN blocked DHCP renewal after user switched Wi-Fi or plugged in a USB/wired adapter,
                // briefly open ReconnectProbe (DHCPv4/v6 + ICMP only) so the new network can obtain its gateway IP/MAC.
                bool activeWiredMissingGw = wifi.WiredAdapters.Any(w => w.LinkUp && (string.IsNullOrWhiteSpace(w.RouterIp) || string.IsNullOrWhiteSpace(w.RouterMac)));
                bool activeWiredReady = wifi.WiredAdapters.Any(w => w.LinkUp && !string.IsNullOrWhiteSpace(w.RouterIp) && !string.IsNullOrWhiteSpace(w.RouterMac));
                bool wifiActiveOrSwitching = _wifi.HasActiveOrConnectingWlan() || wifi.LinkUp;
                bool missingGatewayOrLink = !wifi.LinkUp
                    || string.IsNullOrWhiteSpace(wifi.RouterIp)
                    || string.IsNullOrWhiteSpace(wifi.RouterMac);
                bool needsDhcpProbe = probedWifi is null && ((missingGatewayOrLink && wifiActiveOrSwitching && !activeWiredReady) || activeWiredMissingGw || preLockFlag);
                if (_currentMode == PfMode.Lockdown && needsDhcpProbe && (nowMonoTicks - _lastDhcpProbeTicks) >= 3500)
                {
                    _lastDhcpProbeTicks = nowMonoTicks;
                    _store.AppendLog("检测到 Wi-Fi 切换或地址未就绪，临时放行 DHCP 握手以便自动识别网络...", "info");
                    wifi = await RunReconnectProbeAsync(null, wifi.RouterIp, wifi.RouterMac, stoppingToken);
                    preLockFlag = false;
                }

                var trust = GuardStateMachine.IsWifiTrusted(wifi, cfg);

                if (trust.Trusted && !string.IsNullOrWhiteSpace(trust.MatchedName) && !trust.IsWired)
                {
                    _lastTrustedSsid = trust.MatchedName;
                }

                var step = GuardStateMachine.EvaluateStep(
                    _sessionArmed,
                    trust.Trusted,
                    vpn.Active,
                    preLockFlag,
                    _wakeGuardEnabled);

                if (step.ShouldPreLockFirst && _currentMode != PfMode.Lockdown && _currentMode != PfMode.ReconnectProbe)
                {
                    _ = _wfp.ApplyMode(PfMode.Lockdown);
                    _currentMode = PfMode.Lockdown;
                }

                if (step.DesiredMode != _currentMode)
                {
                    var (ok, msg) = _wfp.ApplyMode(step.DesiredMode, wifi.RouterIp);
                    if (ok)
                    {
                        var prevMode = _currentMode;
                        _currentMode = step.DesiredMode;
                        string lvl = step.DesiredMode == PfMode.Lockdown ? "alert" : "info";
                        _store.AppendLog($"状态切换: {prevMode.ToWireString()} -> {step.DesiredMode.ToWireString()} | {trust.Reason} | {vpn.Summary}", lvl);
                    }
                    else
                    {
                        _store.AppendLog($"WFP 状态切换失败 ({step.DesiredMode.ToWireString()}): {msg}", "error");
                    }
                }

                bool prevArmed = _sessionArmed;
                _sessionArmed = step.SessionArmed;
                if (!_sessionArmed && prevArmed)
                {
                    _lastProxyHealTicks = 0;
                }

                RunPassiveProxyHealingIfDue(cfg, vpn.Active, nowMonoTicks);

                // F-12: Auto-reconnect to last trusted Wi-Fi when locked down & enabled
                if (_currentMode == PfMode.Lockdown && cfg.AutoReconnectTrusted && (nowMonoTicks - _lastAutoReconnectTicks) >= 8000)
                {
                    var target = GuardStateMachine.ResolvePreferredReconnectSsid(cfg, new RuntimeStatus { LastTrustedSsid = _lastTrustedSsid });
                    if (!string.IsNullOrWhiteSpace(target) && !string.Equals(target, wifi.Ssid, StringComparison.Ordinal))
                    {
                        _lastAutoReconnectTicks = nowMonoTicks;
                        _store.AppendLog($"跳网自动切回: 尝试重连 {target}...", "info");
                        wifi = await RunReconnectProbeAsync(target, wifi.RouterIp, wifi.RouterMac, stoppingToken);
                        trust = GuardStateMachine.IsWifiTrusted(wifi, cfg);
                        step = GuardStateMachine.EvaluateStep(_sessionArmed, trust.Trusted, vpn.Active, false, _wakeGuardEnabled);
                        if (step.DesiredMode != _currentMode)
                        {
                            var (ok, _) = _wfp.ApplyMode(step.DesiredMode, wifi.RouterIp);
                            if (ok)
                            {
                                _currentMode = step.DesiredMode;
                            }
                        }
                        _sessionArmed = step.SessionArmed;
                    }
                }

                // Periodic probe log refresh guard
                if ((nowMonoTicks - _lastProbeTicks) >= 30000)
                {
                    _lastProbeTicks = nowMonoTicks;
                }

                WriteStatus(wifi, vpn, trust, trust.Reason);
                WaitForNextCycle(cfg.PollIntervalSec, stoppingToken);
            }
        }
        finally
        {
            try { SystemEvents.PowerModeChanged -= powerHandler; } catch { }
            monitor.Dispose();
            _store.AppendLog("正在退出 NetLock 后台服务并无损还原系统网络...");
            _ = _wfp.RestoreDefault();
            lock (_snapshotLock)
            {
                _ = _snapshot.Restore(_store);
                foreach (var line in VpnAndProxyInspector.ReconcileImmediate(_store, vpnActive: false, restoreBaselineProxies: true, _wifiIface))
                {
                    _store.AppendLog(line);
                }
            }
            _store.WriteStatus(new RuntimeStatus
            {
                Running = false,
                DaemonVersion = NetLockConstants.ServiceVersion,
                PfMode = "OFF",
                UpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
            });
            try { if (File.Exists(_store.PidPath)) File.Delete(_store.PidPath); } catch { }
            _store.AppendLog("NetLock 后台服务已安全退出。");
            if (_testSeconds.HasValue && !stoppingToken.IsCancellationRequested)
            {
                _lifetime.StopApplication();
            }
        }
    }

    private void WriteStatus(WifiState wifi, VpnState vpn, TrustEvaluation trust, string wifiReason, PfMode? modeOverride = null)
    {
        var mode = modeOverride ?? _currentMode;
        var activeWired = trust.IsWired
            ? wifi.WiredAdapters.FirstOrDefault(w => string.Equals(w.InterfaceName, trust.ActiveInterface, StringComparison.OrdinalIgnoreCase))
            : null;
        var activeDispName = trust.MatchedName ?? (trust.IsWired ? null : (wifi.SsidRedacted ? null : wifi.Ssid));

        _store.WriteStatus(new RuntimeStatus
        {
            Running = true,
            DaemonVersion = NetLockConstants.ServiceVersion,
            Pid = Environment.ProcessId,
            SessionArmed = _sessionArmed,
            PfMode = mode.ToWireString(),
            WifiOk = trust.Trusted,
            WifiReason = wifiReason,
            VpnActive = vpn.Active,
            VpnSummary = vpn.Summary,
            RouterIp = activeWired?.RouterIp ?? wifi.RouterIp,
            RouterMac = activeWired?.RouterMac ?? wifi.RouterMac,
            Ssid = wifi.SsidRedacted ? null : wifi.Ssid,
            MatchedNetworkName = trust.MatchedName,
            LastTrustedSsid = _lastTrustedSsid,
            PrimaryInterface = wifi.PrimaryInterface,
            UntrustedWiredIfaces = trust.UntrustedWiredIfaces is { Count: > 0 } ? new List<string>(trust.UntrustedWiredIfaces) : null,
            ActiveEgressInterface = trust.ActiveInterface,
            ActiveIsWired = trust.IsWired,
            ActiveNetworkName = activeDispName,
            WiredAdapters = wifi.WiredAdapters,
            UpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
        });
    }

    private void RunPassiveProxyHealingIfDue(GuardConfig cfg, bool vpnActive, long nowMonoTicks)
    {
        bool netlockOwnsDns = cfg.GuardEnabled && (cfg.LockDns || !string.Equals(cfg.DnsMode, DnsPresetModes.FollowVpn, StringComparison.OrdinalIgnoreCase));
        if (!vpnActive && !netlockOwnsDns && (_lastBaselineCaptureTicks == 0 || (nowMonoTicks - _lastBaselineCaptureTicks) >= 60_000))
        {
            _lastBaselineCaptureTicks = nowMonoTicks;
            _ = VpnAndProxyInspector.CaptureHealthyBaseline(_store, _wifiIface);
        }

        if (_lastProxyHealTicks != 0 && (nowMonoTicks - _lastProxyHealTicks) < 5_000)
        {
            return;
        }
        _lastProxyHealTicks = nowMonoTicks;

        var msgs = VpnAndProxyInspector.ReconcileProxyAndDns(_store, vpnActive, _deadProxyDebouncer, restoreBaselineProxies: false, _wifiIface);
        foreach (var line in msgs)
        {
            _store.AppendLog(line);
        }
        if (msgs.Count > 0 && !vpnActive && !netlockOwnsDns)
        {
            _lastBaselineCaptureTicks = 0;
        }
    }

    private void WaitForNextCycle(double pollIntervalSec, CancellationToken stoppingToken)
    {
        int ms = Math.Clamp((int)(pollIntervalSec * 1000.0), 300, 3000);
        WaitHandle.WaitAny(new[] { _wakeSignal, stoppingToken.WaitHandle }, ms);
    }

    private async Task<WifiState> RunReconnectProbeAsync(
        string? targetSsid,
        string? initialRouterIp,
        string? initialRouterMac,
        CancellationToken stoppingToken)
    {
        _ = _wfp.ApplyMode(PfMode.ReconnectProbe, initialRouterIp);
        _currentMode = PfMode.ReconnectProbe;

        if (!string.IsNullOrWhiteSpace(targetSsid))
        {
            var res = _wifi.ConnectToWifi(targetSsid, _wifiIface);
            _store.WriteReconnectResult(res.Token);
            if (!res.Ok)
            {
                lock (_lock) { _pendingPreLock = false; }
                return _wifi.GetWifiState(_wifiIface, _serviceName);
            }
        }
        else
        {
            await Task.Delay(600, stoppingToken);
        }

        int maxTicks = string.IsNullOrWhiteSpace(targetSsid) ? 10 : 16;
        WifiState latest = _wifi.GetWifiState(_wifiIface, _serviceName);
        for (int tick = 0; tick < maxTicks; tick++)
        {
            await Task.Delay(400, stoppingToken);
            latest = _wifi.GetWifiState(_wifiIface, _serviceName);
            bool ready = latest.LinkUp
                && !string.IsNullOrWhiteSpace(latest.RouterIp)
                && !string.IsNullOrWhiteSpace(latest.RouterMac);
            if (ready)
            {
                if (!string.IsNullOrWhiteSpace(targetSsid))
                {
                    if (string.Equals(latest.Ssid, targetSsid, StringComparison.Ordinal) || tick >= 8)
                    {
                        break;
                    }
                }
                else
                {
                    bool changedGateway = !string.Equals(latest.RouterIp, initialRouterIp, StringComparison.Ordinal)
                        || !string.Equals(latest.RouterMac, initialRouterMac, StringComparison.OrdinalIgnoreCase);
                    if (changedGateway || tick >= 5)
                    {
                        break;
                    }
                }
            }
        }

        lock (_lock)
        {
            _pendingPreLock = false;
        }
        return latest;
    }

    private FileSystemWatcher? CreateWakeWatcher(string directory, string filter)
    {
        try
        {
            if (!Directory.Exists(directory)) return null;
            var watcher = new FileSystemWatcher(directory, filter)
            {
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime,
                EnableRaisingEvents = true
            };
            watcher.Changed += (_, _) => _wakeSignal.Set();
            watcher.Created += (_, _) => _wakeSignal.Set();
            watcher.Renamed += (_, _) => _wakeSignal.Set();
            return watcher;
        }
        catch
        {
            return null;
        }
    }

    private static (string IfaceName, string ServiceName) ResolveEffectiveWifiInterface(
        GuardConfig cfg,
        (string IfaceName, string ServiceName) detected)
    {
        var nics = NetworkInterface.GetAllNetworkInterfaces();
        bool cfgIsRealWifi = nics.Any(n =>
            n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
            && string.Equals(n.Name, cfg.WifiIface, StringComparison.OrdinalIgnoreCase)
            && !IpAndProcessRules.IsIgnoredNoiseInterface(n.Name, n.Description, n.NetworkInterfaceType));
        if (cfgIsRealWifi)
        {
            return (cfg.WifiIface, cfg.ServiceName);
        }

        var firstRealWifi = nics.FirstOrDefault(n =>
            n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
            && !IpAndProcessRules.IsIgnoredNoiseInterface(n.Name, n.Description, n.NetworkInterfaceType));
        if (firstRealWifi is not null)
        {
            return (firstRealWifi.Name, firstRealWifi.Name);
        }

        return ("WLAN", "WLAN");
    }

    private static bool? HasRunningProcess(string processName)
    {
        Process[]? procs = null;
        try
        {
            procs = Process.GetProcessesByName(processName);
            return procs.Length > 0;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (procs is not null)
            {
                foreach (var p in procs)
                {
                    try { p.Dispose(); } catch { }
                }
            }
        }
    }

    private static bool IsNetLockUiRunning()
    {
        bool? primary = HasRunningProcess("NetLock");
        if (primary == true) return true;
        bool? legacy = HasRunningProcess("NetLockWin.App");
        if (legacy == true) return true;
        // Conservatively treat indeterminate query errors as running so transient OS hiccups never cause false lockdown.
        if (primary is null || legacy is null) return true;
        return false;
    }
}

internal static class GuardConfigExtensions
{
    public static bool warnVpnWithoutGuardOrDefault(this GuardConfig cfg) => cfg.WarnVpnWithoutGuard;
}
