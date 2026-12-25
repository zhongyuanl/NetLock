using System.Net;

namespace NetLockWin.Core;

public static class GuardStateMachine
{
    public static readonly IReadOnlyDictionary<string, string[]> DnsPresets =
        new Dictionary<string, string[]>(StringComparer.Ordinal)
        {
            [DnsPresetModes.FollowVpn] = Array.Empty<string>(),
            [DnsPresetModes.Auto] = new[] { "223.5.5.5", "1.1.1.1" },
            [DnsPresetModes.Cn] = new[] { "223.5.5.5", "119.29.29.29" },
            [DnsPresetModes.Global] = new[] { "1.1.1.1", "8.8.8.8" },
        };

    public static IReadOnlyList<string> ResolveTargetDns(GuardConfig cfg)
    {
        if (string.Equals(cfg.DnsMode, DnsPresetModes.FollowVpn, StringComparison.Ordinal) && !cfg.LockDns)
        {
            return Array.Empty<string>();
        }

        if (!string.Equals(cfg.DnsMode, DnsPresetModes.FollowVpn, StringComparison.Ordinal)
            && DnsPresets.TryGetValue(cfg.DnsMode, out var preset))
        {
            return preset;
        }

        if (string.Equals(cfg.DnsMode, DnsPresetModes.Custom, StringComparison.Ordinal) || cfg.LockDns)
        {
            return cfg.LockedDns;
        }

        return Array.Empty<string>();
    }

    public static List<string> ParseCustomDns(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new List<string>();
        }

        var parts = raw.Split(new[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in parts)
        {
            var trimmed = part.Trim();
            if (IPAddress.TryParse(trimmed, out var ip))
            {
                var normalized = ip.ToString();
                if (seen.Add(normalized))
                {
                    result.Add(normalized);
                }
            }
        }
        return result;
    }

    public static TrustEvaluation IsWifiTrusted(WifiState wifi, GuardConfig cfg)
    {
        var allowed = new HashSet<string>(cfg.AllowedSsids, StringComparer.Ordinal);
        var blocked = new HashSet<string>(cfg.BlockedSsids, StringComparer.Ordinal);
        var wiredSet = new HashSet<string>(cfg.KnownWiredNetworks, StringComparer.Ordinal);

        // 1. Strict Mode (Plan B): if Wi-Fi is still connected to any BLOCKED network,
        //    force LOCKDOWN even when a trusted USB/wired adapter (e.g. F50 Pro) is primary.
        if (wifi.LinkUp)
        {
            if (!string.IsNullOrWhiteSpace(wifi.Ssid) && !wifi.SsidRedacted)
            {
                var ssid = wifi.Ssid.Trim();
                if (blocked.Contains(ssid))
                {
                    return new TrustEvaluation(
                        false,
                        ssid,
                        $"当前仍连着禁止 Wi-Fi ({ssid})，请先断开该 Wi-Fi 再使用",
                        wifi.Interface,
                        IsWired: false);
                }
            }
            else if (!string.IsNullOrWhiteSpace(wifi.RouterIp) && !string.IsNullOrWhiteSpace(wifi.RouterMac))
            {
                var rIp = wifi.RouterIp.Trim();
                var rMac = wifi.RouterMac.Trim().ToLowerInvariant();
                bool matchedAllowed = cfg.TrustedFingerprints
                    .OrderBy(k => k.Key, StringComparer.Ordinal)
                    .Any(kv => !wiredSet.Contains(kv.Key)
                        && (allowed.Count == 0 || allowed.Contains(kv.Key))
                        && string.Equals(kv.Value.RouterIp, rIp, StringComparison.Ordinal)
                        && string.Equals(kv.Value.RouterMac, rMac, StringComparison.OrdinalIgnoreCase));
                if (!matchedAllowed)
                {
                    var blockedMatch = cfg.BlockedFingerprints
                        .OrderBy(k => k.Key, StringComparer.Ordinal)
                        .FirstOrDefault(kv => !wiredSet.Contains(kv.Key)
                            && string.Equals(kv.Value.RouterIp, rIp, StringComparison.Ordinal)
                            && string.Equals(kv.Value.RouterMac, rMac, StringComparison.OrdinalIgnoreCase));
                    if (!string.IsNullOrEmpty(blockedMatch.Key))
                    {
                        return new TrustEvaluation(
                            false,
                            blockedMatch.Key,
                            $"当前仍连着禁止 Wi-Fi ({blockedMatch.Key})，请先断开该 Wi-Fi 再使用",
                            wifi.Interface,
                            IsWired: false);
                    }
                }
            }
        }

        // 2. Evaluate active wired / USB physical adapters (e.g. ZTE F50 Pro over USB, RNDIS, Ethernet)
        var activeWired = wifi.WiredAdapters
            .Where(w => w.LinkUp && (w.HasDefaultRoute || !string.IsNullOrWhiteSpace(w.RouterIp)))
            .ToList();

        if (activeWired.Count == 0 && wifi.UntrustedWiredIfaces.Count > 0)
        {
            var list = string.Join(", ", wifi.UntrustedWiredIfaces);
            return new TrustEvaluation(
                false,
                null,
                $"检测到外接有线或共享网卡 ({list})，已禁止绕行",
                UntrustedWiredIfaces: wifi.UntrustedWiredIfaces);
        }

        if (activeWired.Count > 0)
        {
            var sortedWired = activeWired
                .OrderByDescending(w => string.Equals(w.InterfaceName, wifi.PrimaryInterface, StringComparison.OrdinalIgnoreCase) || w.HasDefaultRoute)
                .ThenBy(w => w.InterfaceName, StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (var adapter in sortedWired)
            {
                if (blocked.Contains(adapter.Name))
                {
                    return new TrustEvaluation(
                        false,
                        adapter.Name,
                        $"命中禁止有线/USB 网络 ({adapter.Name})",
                        adapter.InterfaceName,
                        IsWired: true,
                        UntrustedWiredIfaces: new[] { adapter.InterfaceName });
                }
                if (!allowed.Contains(adapter.Name))
                {
                    return new TrustEvaluation(
                        false,
                        adapter.Name,
                        $"检测到未允许的有线/USB 网络 ({adapter.Name})，请在列表设为允许或断开连接",
                        adapter.InterfaceName,
                        IsWired: true,
                        UntrustedWiredIfaces: new[] { adapter.InterfaceName });
                }

                var gwIp = (adapter.RouterIp ?? string.Empty).Trim();
                var gwMac = (adapter.RouterMac ?? string.Empty).Trim().ToLowerInvariant();
                if (cfg.TrustedFingerprints.TryGetValue(adapter.Name, out var fp))
                {
                    if (!string.IsNullOrEmpty(fp.RouterIp) && !string.Equals(gwIp, fp.RouterIp, StringComparison.Ordinal))
                    {
                        return new TrustEvaluation(
                            false,
                            adapter.Name,
                            $"有线/USB 网关 IP 异常 (当前={(string.IsNullOrEmpty(gwIp) ? "无" : gwIp)}, 预期={fp.RouterIp})",
                            adapter.InterfaceName,
                            IsWired: true,
                            UntrustedWiredIfaces: new[] { adapter.InterfaceName });
                    }
                    if (!string.IsNullOrEmpty(fp.RouterMac) && !string.Equals(gwMac, fp.RouterMac, StringComparison.OrdinalIgnoreCase))
                    {
                        return new TrustEvaluation(
                            false,
                            adapter.Name,
                            $"有线/USB 网关 MAC 异常 (当前={(string.IsNullOrEmpty(gwMac) ? "未解析" : gwMac)}, 预期={fp.RouterMac})",
                            adapter.InterfaceName,
                            IsWired: true,
                            UntrustedWiredIfaces: new[] { adapter.InterfaceName });
                    }
                }
            }

            var primaryWired = sortedWired[0];
            if (string.Equals(wifi.PrimaryInterface, wifi.Interface, StringComparison.OrdinalIgnoreCase) && wifi.LinkUp)
            {
                var wifiEval = EvaluateWifiOnly(wifi, cfg, allowed, blocked, wiredSet);
                if (!wifiEval.Trusted)
                {
                    return wifiEval;
                }
            }

            return new TrustEvaluation(
                true,
                primaryWired.Name,
                $"已验证允许的 USB/有线网络 ({primaryWired.Name})",
                primaryWired.InterfaceName,
                IsWired: true);
        }

        // 3. No active wired/USB adapter: evaluate Wi-Fi normally
        return EvaluateWifiOnly(wifi, cfg, allowed, blocked, wiredSet);
    }

    private static TrustEvaluation EvaluateWifiOnly(
        WifiState wifi,
        GuardConfig cfg,
        HashSet<string> allowed,
        HashSet<string> blocked,
        HashSet<string> wiredSet)
    {
        if (!wifi.LinkUp || string.IsNullOrWhiteSpace(wifi.RouterIp))
        {
            return new TrustEvaluation(false, null, "Wi-Fi 未连接或正在切换中", wifi.Interface);
        }

        var routerIp = wifi.RouterIp.Trim();

        if (!string.IsNullOrWhiteSpace(wifi.Ssid) && !wifi.SsidRedacted)
        {
            var ssid = wifi.Ssid.Trim();
            if (blocked.Contains(ssid))
            {
                return new TrustEvaluation(false, ssid, $"命中禁止 Wi-Fi ({ssid})", wifi.Interface);
            }
            if (allowed.Count == 0)
            {
                return new TrustEvaluation(false, ssid, "尚未设置允许的网络，已默认拦截", wifi.Interface);
            }
            if (!allowed.Contains(ssid))
            {
                return new TrustEvaluation(false, ssid, $"当前 Wi-Fi ({ssid}) 不在允许列表中", wifi.Interface);
            }

            if (cfg.TrustedFingerprints.TryGetValue(ssid, out var fp))
            {
                if (!string.IsNullOrEmpty(fp.RouterIp) && !string.Equals(routerIp, fp.RouterIp, StringComparison.Ordinal))
                {
                    return new TrustEvaluation(false, ssid, $"网关 IP 异常 (当前={routerIp}, 预期={fp.RouterIp})", wifi.Interface);
                }
                if (!string.IsNullOrEmpty(fp.RouterMac)
                    && !string.IsNullOrWhiteSpace(wifi.RouterMac)
                    && !string.Equals(wifi.RouterMac.Trim(), fp.RouterMac, StringComparison.OrdinalIgnoreCase))
                {
                    return new TrustEvaluation(false, ssid, $"网关 MAC 异常 (当前={wifi.RouterMac.Trim().ToLowerInvariant()}, 预期={fp.RouterMac})", wifi.Interface);
                }
            }

            return new TrustEvaluation(true, ssid, $"已验证允许的 Wi-Fi ({ssid})", wifi.Interface);
        }

        var curMac = (wifi.RouterMac ?? string.Empty).Trim().ToLowerInvariant();

        // Check explicitly allowed trusted fingerprints FIRST so a dual-band router
        // whose 5G/2.4G bands share the same gateway MAC is not falsely blocked by a stale sibling entry.
        if (!string.IsNullOrEmpty(curMac))
        {
            foreach (var kv in cfg.TrustedFingerprints.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                if (wiredSet.Contains(kv.Key))
                {
                    continue;
                }
                if (allowed.Count > 0 && !allowed.Contains(kv.Key))
                {
                    continue;
                }
                if (string.Equals(kv.Value.RouterIp, routerIp, StringComparison.Ordinal)
                    && string.Equals(kv.Value.RouterMac, curMac, StringComparison.OrdinalIgnoreCase))
                {
                    return new TrustEvaluation(true, kv.Key, $"网关指纹匹配允许网络 ({kv.Key})", wifi.Interface);
                }
            }

            foreach (var kv in cfg.BlockedFingerprints.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                if (wiredSet.Contains(kv.Key))
                {
                    continue;
                }
                if (string.Equals(kv.Value.RouterIp, routerIp, StringComparison.Ordinal)
                    && string.Equals(kv.Value.RouterMac, curMac, StringComparison.OrdinalIgnoreCase))
                {
                    return new TrustEvaluation(false, kv.Key, $"网关指纹命中禁止网络 ({kv.Key})", wifi.Interface);
                }
            }
        }

        if (cfg.TrustedFingerprints.Count == 0)
        {
            return new TrustEvaluation(false, null, "尚未记录允许网络的网关指纹", wifi.Interface);
        }
        if (string.IsNullOrEmpty(curMac))
        {
            return new TrustEvaluation(false, null, $"无法解析网关 {routerIp} 的 MAC 地址", wifi.Interface);
        }

        return new TrustEvaluation(false, null, $"当前网络 ({routerIp} / {curMac}) 不在允许列表中", wifi.Interface);
    }

    public static GuardStepEvaluation EvaluateStep(
        bool sessionArmed,
        bool wifiOk,
        bool vpnActive,
        bool eventRequiresPreLock = false,
        bool wakeGuard = true)
    {
        // Core invariant (Red Line #1 / F-01): prevent VPN traffic from flowing over untrusted/restricted Wi-Fi.
        // Once VPN is turned off, immediately disarm to STANDBY and allow normal internet access.
        _ = sessionArmed;
        bool armed = vpnActive;
        bool preLock = armed && wakeGuard && eventRequiresPreLock;
        PfMode mode = !vpnActive
            ? PfMode.Standby
            : (wifiOk ? PfMode.Trusted : PfMode.Lockdown);

        return new GuardStepEvaluation(armed, mode, preLock);
    }

    public static ProtectionUiState DeriveUiState(RuntimeStatus? status)
    {
        if (status is null || !status.Running)
        {
            return ProtectionUiState.Off;
        }
        return PfModeExtensions.ParsePfMode(status.PfMode) switch
        {
            PfMode.Off => ProtectionUiState.Off,
            PfMode.Lockdown or PfMode.ReconnectProbe => ProtectionUiState.Lockdown,
            PfMode.Trusted => ProtectionUiState.Trusted,
            _ => ProtectionUiState.Standby
        };
    }

    public static string? ResolvePreferredReconnectSsid(GuardConfig cfg, RuntimeStatus? status)
    {
        var wiredSet = new HashSet<string>(cfg.KnownWiredNetworks, StringComparer.Ordinal);
        var allowedWifi = cfg.AllowedSsids.Where(s => !wiredSet.Contains(s)).ToList();
        var allowed = new HashSet<string>(allowedWifi, StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(status?.LastTrustedSsid) && allowed.Contains(status.LastTrustedSsid))
        {
            return status.LastTrustedSsid;
        }
        if (!string.IsNullOrWhiteSpace(cfg.LastTrustedSsid) && allowed.Contains(cfg.LastTrustedSsid))
        {
            return cfg.LastTrustedSsid;
        }
        return allowedWifi.FirstOrDefault();
    }

    /// <summary>
    /// Updates allow/block lists and gateway fingerprints deterministically.
    /// Setting Allow also clears any conflicting blocked fingerprint sharing the same router MAC (dual-band router fix).
    /// </summary>
    public static void ApplyWifiRule(
        GuardConfig cfg,
        string ssid,
        WifiRule rule,
        string? currentSsid = null,
        string? routerIp = null,
        string? routerMac = null,
        bool isWired = false)
    {
        if (string.IsNullOrWhiteSpace(ssid))
        {
            return;
        }
        var target = ssid.Trim();
        var isCurrent = !string.IsNullOrWhiteSpace(currentSsid)
            && string.Equals(currentSsid.Trim(), target, StringComparison.Ordinal);
        var hasFp = !string.IsNullOrWhiteSpace(routerIp) && !string.IsNullOrWhiteSpace(routerMac);

        cfg.AllowedSsids.RemoveAll(s => string.Equals(s, target, StringComparison.Ordinal));
        cfg.BlockedSsids.RemoveAll(s => string.Equals(s, target, StringComparison.Ordinal));

        if (isWired && rule is WifiRule.Allow or WifiRule.Block)
        {
            if (!cfg.KnownWiredNetworks.Contains(target, StringComparer.Ordinal))
            {
                cfg.KnownWiredNetworks.Add(target);
            }
        }

        var wiredSet = new HashSet<string>(cfg.KnownWiredNetworks, StringComparer.Ordinal);

        switch (rule)
        {
            case WifiRule.Allow:
                cfg.AllowedSsids.Add(target);
                cfg.BlockedFingerprints.Remove(target);
                if (isCurrent && hasFp)
                {
                    var fp = new GatewayFingerprint(routerIp!, routerMac!);
                    cfg.TrustedFingerprints[target] = fp;
                    if (!isWired)
                    {
                        cfg.LastTrustedSsid = target;
                    }

                    // Remove conflicting blocked fingerprints sharing the exact same gateway IP+MAC (e.g., 2.4G/5G dual-band).
                    var conflicting = cfg.BlockedFingerprints
                        .Where(kv => string.Equals(kv.Value.RouterIp, fp.RouterIp, StringComparison.Ordinal)
                                  && string.Equals(kv.Value.RouterMac, fp.RouterMac, StringComparison.OrdinalIgnoreCase))
                        .Select(kv => kv.Key)
                        .ToList();
                    foreach (var key in conflicting)
                    {
                        cfg.BlockedFingerprints.Remove(key);
                    }
                }
                break;

            case WifiRule.Block:
                cfg.BlockedSsids.Add(target);
                cfg.TrustedFingerprints.Remove(target);
                if (string.Equals(cfg.LastTrustedSsid, target, StringComparison.Ordinal))
                {
                    cfg.LastTrustedSsid = cfg.AllowedSsids.FirstOrDefault(s => !wiredSet.Contains(s));
                }
                if (isCurrent && hasFp)
                {
                    cfg.BlockedFingerprints[target] = new GatewayFingerprint(routerIp!, routerMac!);
                }
                break;

            case WifiRule.None:
                cfg.TrustedFingerprints.Remove(target);
                cfg.BlockedFingerprints.Remove(target);
                if (string.Equals(cfg.LastTrustedSsid, target, StringComparison.Ordinal))
                {
                    cfg.LastTrustedSsid = cfg.AllowedSsids.FirstOrDefault(s => !wiredSet.Contains(s));
                }
                break;
        }
    }
}

public sealed class ConsecutiveConditionDebouncer
{
    public int RequiredConsecutiveHits { get; }
    public int ConsecutiveHits { get; private set; }

    public ConsecutiveConditionDebouncer(int requiredConsecutiveHits = 3)
    {
        RequiredConsecutiveHits = Math.Max(1, requiredConsecutiveHits);
    }

    public bool Record(bool conditionMet)
    {
        if (conditionMet)
        {
            ConsecutiveHits++;
            return ConsecutiveHits >= RequiredConsecutiveHits;
        }

        ConsecutiveHits = 0;
        return false;
    }

    public void Reset()
    {
        ConsecutiveHits = 0;
    }
}
