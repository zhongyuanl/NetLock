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
        if (wifi.UntrustedWiredIfaces.Count > 0)
        {
            var list = string.Join(", ", wifi.UntrustedWiredIfaces);
            return new TrustEvaluation(false, null, $"检测到外接有线或共享网卡 ({list})，已禁止绕行");
        }

        if (!wifi.LinkUp || string.IsNullOrWhiteSpace(wifi.RouterIp))
        {
            return new TrustEvaluation(false, null, "Wi-Fi 未连接或正在切换中");
        }

        var routerIp = wifi.RouterIp.Trim();
        var allowed = new HashSet<string>(cfg.AllowedSsids, StringComparer.Ordinal);
        var blocked = new HashSet<string>(cfg.BlockedSsids, StringComparer.Ordinal);

        if (!string.IsNullOrWhiteSpace(wifi.Ssid) && !wifi.SsidRedacted)
        {
            var ssid = wifi.Ssid.Trim();
            if (blocked.Contains(ssid))
            {
                return new TrustEvaluation(false, ssid, $"命中禁止 Wi-Fi ({ssid})");
            }
            if (allowed.Count == 0)
            {
                return new TrustEvaluation(false, ssid, "尚未设置允许的 Wi-Fi，已默认拦截");
            }
            if (!allowed.Contains(ssid))
            {
                return new TrustEvaluation(false, ssid, $"当前 Wi-Fi ({ssid}) 不在允许列表中");
            }

            if (cfg.TrustedFingerprints.TryGetValue(ssid, out var fp))
            {
                if (!string.IsNullOrEmpty(fp.RouterIp) && !string.Equals(routerIp, fp.RouterIp, StringComparison.Ordinal))
                {
                    return new TrustEvaluation(false, ssid, $"网关 IP 异常 (当前={routerIp}, 预期={fp.RouterIp})");
                }
                if (!string.IsNullOrEmpty(fp.RouterMac)
                    && !string.IsNullOrWhiteSpace(wifi.RouterMac)
                    && !string.Equals(wifi.RouterMac.Trim(), fp.RouterMac, StringComparison.OrdinalIgnoreCase))
                {
                    return new TrustEvaluation(false, ssid, $"网关 MAC 异常 (当前={wifi.RouterMac.Trim().ToLowerInvariant()}, 预期={fp.RouterMac})");
                }
            }

            return new TrustEvaluation(true, ssid, $"已验证允许的 Wi-Fi ({ssid})");
        }

        var curMac = (wifi.RouterMac ?? string.Empty).Trim().ToLowerInvariant();

        // Check explicitly allowed trusted fingerprints FIRST so a dual-band router
        // whose 5G/2.4G bands share the same gateway MAC is not falsely blocked by a stale sibling entry.
        if (!string.IsNullOrEmpty(curMac))
        {
            foreach (var kv in cfg.TrustedFingerprints.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                if (allowed.Count > 0 && !allowed.Contains(kv.Key))
                {
                    continue;
                }
                if (string.Equals(kv.Value.RouterIp, routerIp, StringComparison.Ordinal)
                    && string.Equals(kv.Value.RouterMac, curMac, StringComparison.OrdinalIgnoreCase))
                {
                    return new TrustEvaluation(true, kv.Key, $"网关指纹匹配允许网络 ({kv.Key})");
                }
            }

            foreach (var kv in cfg.BlockedFingerprints.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                if (string.Equals(kv.Value.RouterIp, routerIp, StringComparison.Ordinal)
                    && string.Equals(kv.Value.RouterMac, curMac, StringComparison.OrdinalIgnoreCase))
                {
                    return new TrustEvaluation(false, kv.Key, $"网关指纹命中禁止网络 ({kv.Key})");
                }
            }
        }

        if (cfg.TrustedFingerprints.Count == 0)
        {
            return new TrustEvaluation(false, null, "尚未记录允许网络的网关指纹");
        }
        if (string.IsNullOrEmpty(curMac))
        {
            return new TrustEvaluation(false, null, $"无法解析网关 {routerIp} 的 MAC 地址");
        }

        return new TrustEvaluation(false, null, $"当前网络 ({routerIp} / {curMac}) 不在允许列表中");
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
        var allowed = new HashSet<string>(cfg.AllowedSsids, StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(status?.LastTrustedSsid) && allowed.Contains(status.LastTrustedSsid))
        {
            return status.LastTrustedSsid;
        }
        if (!string.IsNullOrWhiteSpace(cfg.LastTrustedSsid) && allowed.Contains(cfg.LastTrustedSsid))
        {
            return cfg.LastTrustedSsid;
        }
        return cfg.AllowedSsids.FirstOrDefault();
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
        string? routerMac = null)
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

        switch (rule)
        {
            case WifiRule.Allow:
                cfg.AllowedSsids.Add(target);
                cfg.BlockedFingerprints.Remove(target);
                if (isCurrent && hasFp)
                {
                    var fp = new GatewayFingerprint(routerIp!, routerMac!);
                    cfg.TrustedFingerprints[target] = fp;
                    cfg.LastTrustedSsid = target;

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
                    cfg.LastTrustedSsid = cfg.AllowedSsids.FirstOrDefault();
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
                    cfg.LastTrustedSsid = cfg.AllowedSsids.FirstOrDefault();
                }
                break;
        }
    }
}
