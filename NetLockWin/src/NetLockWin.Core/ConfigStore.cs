using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NetLockWin.Core;

public sealed class ConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private string? _lastConfigHash;

    public string RootDir { get; }
    public string ConfigPath { get; }
    public string StateDir { get; }
    public string StatusPath { get; }
    public string SnapshotPath { get; }
    public string ProxyBaselinePath { get; }
    public string SessionPath { get; }
    public string PidPath { get; }
    public string LogPath { get; }
    public string JsonlLogPath { get; }
    public string DisarmFlagPath { get; }
    public string ReconnectFlagPath { get; }
    public string ReconnectResultPath { get; }
    public string RestoreFlagPath { get; }
    public string QuitVpnFlagPath { get; }

    public ConfigStore(string? rootDir = null)
    {
        RootDir = !string.IsNullOrWhiteSpace(rootDir) ? rootDir : ResolveDefaultRoot();
        ConfigPath = Path.Combine(RootDir, "config.json");
        StateDir = Path.Combine(RootDir, ".state");
        StatusPath = Path.Combine(StateDir, "status.json");
        SnapshotPath = Path.Combine(StateDir, "snapshot.json");
        ProxyBaselinePath = Path.Combine(StateDir, "proxy_baseline.json");
        SessionPath = Path.Combine(StateDir, "session.json");
        PidPath = Path.Combine(StateDir, "daemon.pid");
        LogPath = Path.Combine(StateDir, "events.log");
        JsonlLogPath = Path.Combine(StateDir, "events.jsonl");
        DisarmFlagPath = Path.Combine(StateDir, "disarm.flag");
        ReconnectFlagPath = Path.Combine(StateDir, "reconnect.flag");
        ReconnectResultPath = Path.Combine(StateDir, "reconnect_result.txt");
        RestoreFlagPath = Path.Combine(StateDir, "restore.flag");
        QuitVpnFlagPath = Path.Combine(StateDir, "quit_vpn.flag");
    }

    public static string ResolveDefaultRoot()
    {
        var envRoot = Environment.GetEnvironmentVariable("NETLOCK_ROOT");
        if (!string.IsNullOrWhiteSpace(envRoot))
        {
            return envRoot;
        }

        if (OperatingSystem.IsWindows())
        {
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (!string.IsNullOrWhiteSpace(programData))
            {
                return Path.Combine(programData, NetLockConstants.BrandName);
            }
            return @"C:\ProgramData\NetLock";
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(string.IsNullOrWhiteSpace(localAppData) ? Path.GetTempPath() : localAppData, NetLockConstants.BrandName);
    }

    public void EnsureStateDir()
    {
        Directory.CreateDirectory(RootDir);
        Directory.CreateDirectory(StateDir);
    }

    public GuardConfig LoadConfig(string defaultWifiIface = "Wi-Fi", string defaultService = "WLAN")
    {
        try
        {
            if (!File.Exists(ConfigPath))
            {
                return GuardConfig.MakeDefault(defaultWifiIface, defaultService);
            }
            var bytes = StripUtf8Bom(ReadAllBytesShared(ConfigPath));
            _lastConfigHash = ComputeSha256Hex(bytes);
            var cfg = JsonSerializer.Deserialize<GuardConfig>(bytes, JsonOptions);
            return cfg ?? GuardConfig.MakeDefault(defaultWifiIface, defaultService);
        }
        catch
        {
            return GuardConfig.MakeDefault(defaultWifiIface, defaultService);
        }
    }

    public void SaveConfig(GuardConfig cfg)
    {
        Directory.CreateDirectory(RootDir);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(cfg, JsonOptions);
        WriteFileAtomically(ConfigPath, bytes);
        _lastConfigHash = ComputeSha256Hex(bytes);
    }

    /// <summary>
    /// F-13: Hot-sync helper for the UI/frontend. If an external writer (e.g., Service or Watchdog)
    /// changed config.json on disk since our last read/write, reload it so stale in-memory state
    /// never overwrites guard_enabled or trusted/blocked rules.
    /// </summary>
    public bool TryReloadIfChangedExternally(out GuardConfig? updatedConfig)
    {
        updatedConfig = null;
        try
        {
            if (!File.Exists(ConfigPath))
            {
                return false;
            }
            var bytes = StripUtf8Bom(ReadAllBytesShared(ConfigPath));
            var hash = ComputeSha256Hex(bytes);
            if (string.Equals(hash, _lastConfigHash, StringComparison.Ordinal))
            {
                return false;
            }
            var cfg = JsonSerializer.Deserialize<GuardConfig>(bytes, JsonOptions);
            if (cfg is null)
            {
                return false;
            }
            _lastConfigHash = hash;
            updatedConfig = cfg;
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// F-13: Saves UI config edits while optionally preserving an externally updated GuardEnabled flag
    /// if config.json changed on disk right before the save.
    /// </summary>
    public GuardConfig SaveConfigPreservingExternalGuard(GuardConfig draft, bool preserveExternalGuard)
    {
        var toSave = draft.DeepClone();
        if (preserveExternalGuard && File.Exists(ConfigPath))
        {
            try
            {
                var diskBytes = StripUtf8Bom(ReadAllBytesShared(ConfigPath));
                var diskHash = ComputeSha256Hex(diskBytes);
                if (!string.Equals(diskHash, _lastConfigHash, StringComparison.Ordinal))
                {
                    var diskCfg = JsonSerializer.Deserialize<GuardConfig>(diskBytes, JsonOptions);
                    if (diskCfg is not null)
                    {
                        toSave.GuardEnabled = diskCfg.GuardEnabled;
                    }
                }
            }
            catch
            {
                // Ignore read failure and fall back to draft.
            }
        }
        SaveConfig(toSave);
        return toSave;
    }

    public RuntimeStatus? LoadStatus()
    {
        try
        {
            if (!File.Exists(StatusPath))
            {
                return null;
            }
            var bytes = StripUtf8Bom(ReadAllBytesShared(StatusPath));
            return JsonSerializer.Deserialize<RuntimeStatus>(bytes, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    public void WriteStatus(RuntimeStatus status)
    {
        EnsureStateDir();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(status, JsonOptions);
        WriteFileAtomically(StatusPath, bytes);
    }

    public NetworkSnapshot? LoadSnapshot()
    {
        try
        {
            if (!File.Exists(SnapshotPath))
            {
                return null;
            }
            var bytes = StripUtf8Bom(ReadAllBytesShared(SnapshotPath));
            return JsonSerializer.Deserialize<NetworkSnapshot>(bytes, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    public bool SaveSnapshotIfNeeded(NetworkSnapshot snapshot)
    {
        if (File.Exists(SnapshotPath))
        {
            return false;
        }
        EnsureStateDir();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonOptions);
        WriteFileAtomically(SnapshotPath, bytes);
        return true;
    }

    public void DeleteSnapshot()
    {
        try
        {
            if (File.Exists(SnapshotPath))
            {
                File.Delete(SnapshotPath);
            }
        }
        catch
        {
            // Ignore cleanup failure.
        }
    }

    public ProxyBaselineSnapshot? LoadProxyBaseline()
    {
        try
        {
            if (!File.Exists(ProxyBaselinePath))
            {
                return null;
            }
            var bytes = StripUtf8Bom(ReadAllBytesShared(ProxyBaselinePath));
            return JsonSerializer.Deserialize<ProxyBaselineSnapshot>(bytes, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    public void SaveProxyBaseline(ProxyBaselineSnapshot snapshot)
    {
        EnsureStateDir();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonOptions);
        WriteFileAtomically(ProxyBaselinePath, bytes);
    }

    public void AppendLog(string message, string level = "info")
    {
        EnsureStateDir();
        var ts = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        var textLine = $"[{ts}] {message}{Environment.NewLine}";
        try
        {
            File.AppendAllText(LogPath, textLine, Encoding.UTF8);
        }
        catch
        {
            // Best-effort logging.
        }

        var rec = new AuditRecord(ts, level, message);
        try
        {
            var jsonLine = JsonSerializer.Serialize(rec) + Environment.NewLine;
            File.AppendAllText(JsonlLogPath, jsonLine, Encoding.UTF8);
        }
        catch
        {
            // Best-effort logging.
        }
    }

    public List<AuditRecord> LoadAuditRecords(int limit = 120)
    {
        if (limit <= 0)
        {
            return new List<AuditRecord>();
        }

        try
        {
            if (File.Exists(JsonlLogPath))
            {
                var lines = File.ReadAllLines(JsonlLogPath, Encoding.UTF8);
                var parsed = new List<AuditRecord>();
                foreach (var line in lines)
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        var rec = JsonSerializer.Deserialize<AuditRecord>(line);
                        if (rec is not null) parsed.Add(rec);
                    }
                    catch
                    {
                        // Skip malformed line.
                    }
                }
                return parsed.TakeLast(limit).Reverse().ToList();
            }

            if (File.Exists(LogPath))
            {
                var lines = File.ReadAllLines(LogPath, Encoding.UTF8);
                var parsed = new List<AuditRecord>();
                foreach (var line in lines)
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    if (line.StartsWith('[') && line.IndexOf(']') is int closeIdx && closeIdx > 1)
                    {
                        var ts = line[1..closeIdx];
                        var msg = line[(closeIdx + 1)..].Trim();
                        parsed.Add(new AuditRecord(ts, "info", msg));
                    }
                    else
                    {
                        parsed.Add(new AuditRecord(string.Empty, "info", line));
                    }
                }
                return parsed.TakeLast(limit).Reverse().ToList();
            }
        }
        catch
        {
            // Ignore read failure.
        }

        return new List<AuditRecord>();
    }

    public void SendDisarmSignal() => WriteFlag(DisarmFlagPath, "1");

    public void SendReconnectSignal(string ssid)
    {
        EnsureStateDir();
        TryDeleteFile(ReconnectResultPath);
        WriteFlag(ReconnectFlagPath, ssid ?? string.Empty);
    }

    public void WriteReconnectResult(string statusToken) => WriteFlag(ReconnectResultPath, statusToken ?? string.Empty);

    public string? ReadReconnectResult()
    {
        try
        {
            if (!File.Exists(ReconnectResultPath)) return null;
            var raw = File.ReadAllText(ReconnectResultPath, Encoding.UTF8).Trim();
            return string.IsNullOrEmpty(raw) ? null : raw;
        }
        catch
        {
            return null;
        }
    }

    public void SendRestoreSignal() => WriteFlag(RestoreFlagPath, "1");

    public void SendQuitVpnSignal() => WriteFlag(QuitVpnFlagPath, "1");

    public bool TryConsumeFlag(string path, out string content)
    {
        content = string.Empty;
        try
        {
            if (!File.Exists(path)) return false;
            content = File.ReadAllText(path, Encoding.UTF8).Trim();
            File.Delete(path);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void ClearAllControlFlags()
    {
        TryDeleteFile(DisarmFlagPath);
        TryDeleteFile(ReconnectFlagPath);
        TryDeleteFile(ReconnectResultPath);
        TryDeleteFile(RestoreFlagPath);
        TryDeleteFile(QuitVpnFlagPath);
    }

    private void WriteFlag(string path, string content)
    {
        EnsureStateDir();
        WriteFileAtomically(path, Encoding.UTF8.GetBytes(content));
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // Ignore.
        }
    }

    private static void WriteFileAtomically(string targetPath, byte[] bytes)
    {
        var dir = Path.GetDirectoryName(targetPath) ?? ".";
        Directory.CreateDirectory(dir);
        var tmpPath = Path.Combine(dir, $".{Path.GetFileName(targetPath)}.{Guid.NewGuid():N}.tmp");
        File.WriteAllBytes(tmpPath, bytes);
        if (File.Exists(targetPath))
        {
            try
            {
                File.Replace(tmpPath, targetPath, destinationBackupFileName: null, ignoreMetadataErrors: true);
                return;
            }
            catch
            {
                // Fallback to overwrite move if File.Replace is unsupported on a filesystem.
            }
        }
        File.Move(tmpPath, targetPath, overwrite: true);
    }

    private static ReadOnlySpan<byte> StripUtf8BomSpan(byte[] bytes)
        => bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
            ? bytes.AsSpan(3)
            : bytes.AsSpan();

    private static byte[] StripUtf8Bom(byte[] bytes)
        => bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
            ? bytes[3..]
            : bytes;

    private static byte[] ReadAllBytesShared(string path)
    {
        for (int attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var ms = new MemoryStream();
                fs.CopyTo(ms);
                return ms.ToArray();
            }
            catch (IOException) when (attempt < 3)
            {
                Thread.Sleep(10);
            }
            catch (UnauthorizedAccessException) when (attempt < 3)
            {
                Thread.Sleep(10);
            }
        }
        return File.ReadAllBytes(path);
    }

    private static string ComputeSha256Hex(byte[] bytes)
    {
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash);
    }
}
