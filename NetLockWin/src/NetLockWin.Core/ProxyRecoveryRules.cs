namespace NetLockWin.Core;

public sealed record DeadProxyEntry(string HiveKey, string ProxyServer, IReadOnlyList<int> DeadPorts)
{
    public string Signature => $"{HiveKey}|wininet|{ProxyServer.Trim().ToLowerInvariant()}";
}

public sealed record DeadDnsEntry(string InterfaceName, string InterfaceGuid, IReadOnlyList<string> Servers)
{
    public string Signature => $"{InterfaceGuid}|dns|{string.Join(",", Servers)}";
}

/// <summary>
/// Tracks consecutive dead-proxy / dead-DNS observations so transient client restarts (1-3s)
/// never trigger premature proxy cleanup.
/// </summary>
public sealed class DeadProxyDebouncer
{
    public int RequiredConsecutiveHits { get; }
    private Dictionary<string, int> _consecutiveHits = new(StringComparer.OrdinalIgnoreCase);

    public DeadProxyDebouncer(int requiredConsecutiveHits = 3)
    {
        RequiredConsecutiveHits = Math.Max(1, requiredConsecutiveHits);
    }

    public int PendingCount => _consecutiveHits.Count;

    public void Reset() => _consecutiveHits.Clear();

    public HashSet<string> Observe(IEnumerable<string> deadSignatures)
    {
        var current = deadSignatures
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (current.Count == 0)
        {
            _consecutiveHits.Clear();
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }

        var next = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var ready = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var sig in current)
        {
            int count = _consecutiveHits.TryGetValue(sig, out var prev) ? prev + 1 : 1;
            next[sig] = count;
            if (count >= RequiredConsecutiveHits)
            {
                ready.Add(sig);
            }
        }

        _consecutiveHits = next;
        return ready;
    }
}

/// <summary>
/// Cross-platform-parity rules for dead loopback system proxy cleanup and healthy DNS baseline recovery.
/// </summary>
public static class ProxyRecoveryRules
{
    public static bool IsLoopbackHost(string? rawHost)
    {
        if (string.IsNullOrWhiteSpace(rawHost))
        {
            return false;
        }
        var host = rawHost.Trim().ToLowerInvariant();
        if (host.StartsWith('[') && host.EndsWith(']') && host.Length >= 2)
        {
            host = host[1..^1];
        }
        return host is "127.0.0.1" or "localhost" or "::1" or "0:0:0:0:0:0:0:1";
    }

    /// <summary>
    /// Detects Mihomo/Clash/Sing-box fake-IP DNS addresses (198.18.0.0/15).
    /// </summary>
    public static bool IsFakeIpDns(string? rawServer)
    {
        if (string.IsNullOrWhiteSpace(rawServer))
        {
            return false;
        }
        var s = rawServer.Trim();
        return s.StartsWith("198.18.", StringComparison.Ordinal)
            || s.StartsWith("198.19.", StringComparison.Ordinal);
    }

    public static bool IsProblematicDnsServer(string? server, bool isLocalDns53Alive, bool vpnActive)
    {
        if (string.IsNullOrWhiteSpace(server))
        {
            return false;
        }
        if (IsLoopbackHost(server))
        {
            return !isLocalDns53Alive;
        }
        if (IsFakeIpDns(server))
        {
            return !vpnActive;
        }
        return false;
    }

    public static bool HasUnhealthyDns(IEnumerable<string> servers, bool isLocalDns53Alive, bool vpnActive)
        => servers.Any(s => IsProblematicDnsServer(s, isLocalDns53Alive, vpnActive));

    public static List<string> FilterHealthyDns(IEnumerable<string> servers)
        => servers
            .Select(s => s.Trim())
            .Where(s => !string.IsNullOrEmpty(s) && !IsLoopbackHost(s) && !IsFakeIpDns(s))
            .ToList();

    /// <summary>
    /// Prevents SnapshotManager from restoring dead loopback or fake-IP DNS entries back onto a network adapter.
    /// </summary>
    public static (bool UseDhcp, List<string> DnsServers) SanitizeRestoreDns(
        bool dnsDhcp,
        IReadOnlyList<string> dnsServers,
        bool isLocalDns53Alive)
    {
        if (dnsDhcp || dnsServers.Count == 0)
        {
            return (true, new List<string>());
        }

        bool unsafeDns = dnsServers.Any(s => IsLoopbackHost(s) || IsFakeIpDns(s));
        if (unsafeDns && !isLocalDns53Alive)
        {
            return (true, new List<string>());
        }

        return (false, dnsServers.ToList());
    }

    public static bool HasAnyLoopbackProxy(bool proxyEnabled, string? proxyServer)
        => IpAndProcessRules.ParseWinInetLoopbackProxyPorts(proxyEnabled, proxyServer).Count > 0;

    /// <summary>
    /// Returns a DeadProxyEntry only when a WinINET hive is enabled, points to one or more loopback ports,
    /// AND NONE of those loopback ports are currently listening. Non-loopback corporate proxies are never targeted.
    /// </summary>
    public static DeadProxyEntry? EvaluateWinInetDeadTarget(
        string hiveKey,
        bool proxyEnabled,
        string? proxyServer,
        Func<int, bool> isPortListening)
    {
        var loopbackPorts = IpAndProcessRules.ParseWinInetLoopbackProxyPorts(proxyEnabled, proxyServer);
        if (loopbackPorts.Count == 0)
        {
            return null;
        }

        var deadPorts = loopbackPorts.Where(p => !isPortListening(p)).ToList();
        if (deadPorts.Count == 0)
        {
            return null;
        }

        // Only disable ProxyEnable if all loopback endpoints in ProxyServer are dead.
        if (deadPorts.Count == loopbackPorts.Count)
        {
            return new DeadProxyEntry(hiveKey, proxyServer ?? string.Empty, deadPorts);
        }

        return null;
    }
}
