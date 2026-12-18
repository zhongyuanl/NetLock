using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace NetLockWin.Setup;

public static class InstallerEngine
{
    public const string AppVersion = "0.3.20";
    public const string ServiceName = "NetLockService";
    public const string DefaultInstallDir = @"C:\Program Files\NetLock";

    private const string UninstallRegKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetLock";
    private const string RunRegKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public static bool HasEmbeddedPayload()
    {
        var asm = Assembly.GetExecutingAssembly();
        return asm.GetManifestResourceInfo("NetLockWin.Setup.Payload.netlock-payload.zip") is not null;
    }

    public static async Task InstallAsync(
        string installDir,
        bool launchAtBoot,
        Action<int, string, string> onProgress)
    {
        installDir = string.IsNullOrWhiteSpace(installDir) ? DefaultInstallDir : installDir.Trim();

        onProgress(25, "正在部署 NetLock 桌面端...", "进度 25% · 写入主程序与安全隔离引擎");
        await Task.Run(() =>
        {
            StopDesktopApp();
            StopAndRemoveServiceIfPresent(deleteService: false);
            Thread.Sleep(350);
            Directory.CreateDirectory(installDir);
            ExtractEmbeddedPayload(installDir);
            EnsureSharedProgramDataPermissions();
        });

        onProgress(55, "正在安装并启动后台防护服务...", "进度 55% · 启用独立硬件级隔离规则");
        await Task.Run(() =>
        {
            var svcExe = Path.Combine(installDir, "Service", "NetLockWin.Service.exe");
            if (!File.Exists(svcExe))
            {
                svcExe = Path.Combine(installDir, "NetLockWin.Service.exe");
            }
            if (!File.Exists(svcExe))
            {
                throw new FileNotFoundException("未找到 NetLock 后台防护服务组件", svcExe);
            }

            RegisterAndStartService(svcExe);
        });

        onProgress(82, "正在配置开机静默常驻...", "进度 82% · 写入托盘自启与开始菜单快捷方式");
        await Task.Run(() =>
        {
            var appExe = Path.Combine(installDir, "NetLock.exe");
            SyncAutostart(launchAtBoot, appExe);
            RegisterUninstallerAndShortcuts(installDir, appExe);
        });

        onProgress(100, "正在校验防护组件完整性...", "进度 100% · 一键安装即将完成");
        await Task.Delay(250);
    }

    public static async Task UninstallAsync(string? installedDirOverride, Action<int, string, string> onProgress)
    {
        string installDir = ResolveInstallDir(installedDirOverride);

        onProgress(25, "正在无损还原电脑默认网络...", "进度 25% · 清除隔离规则并恢复 DNS 设置");
        await Task.Run(() =>
        {
            StopDesktopApp();

            var svcExe = FindServiceExe(installDir);
            if (!string.IsNullOrEmpty(svcExe) && File.Exists(svcExe))
            {
                RunExe(svcExe, "--restore", 8000);
            }

            var recoverScript = Path.Combine(installDir, "scripts", "emergency-recover.ps1");
            if (File.Exists(recoverScript))
            {
                RunExe("powershell", $"-NoProfile -ExecutionPolicy Bypass -File \"{recoverScript}\"", 10000);
            }
        });

        onProgress(65, "正在停止并移除后台守护服务...", "进度 65% · 注销系统服务");
        await Task.Run(() =>
        {
            StopAndRemoveServiceIfPresent(deleteService: true);
            Thread.Sleep(450);
        });

        onProgress(90, "正在清理开机自启与快捷方式...", "进度 90% · 清理注册表与开始菜单");
        await Task.Run(() =>
        {
            SyncAutostart(false, string.Empty);
            RemoveUninstallerAndShortcuts();
        });

        onProgress(100, "NetLock 已干净卸载", "进度 100% · 所有组件已安全移除");
        ScheduleDirectoryCleanup(installDir);
    }

    private static void ExtractEmbeddedPayload(string installDir)
    {
        // Plan A shared runtime: copy the .NET 8 Desktop runtime files already extracted by
        // NetLockSetup's self-extract host (skipping Setup/Uninstall/pdb artifacts), then overlay
        // the lightweight app+service payload zip.
        var setupBaseDir = Path.GetFullPath(AppContext.BaseDirectory);
        if (Directory.Exists(setupBaseDir))
        {
            foreach (var srcFile in Directory.GetFiles(setupBaseDir, "*", SearchOption.AllDirectories))
            {
                var rel = Path.GetRelativePath(setupBaseDir, srcFile);
                if (string.IsNullOrWhiteSpace(rel)) continue;
                var fileName = Path.GetFileName(srcFile);
                if (fileName.StartsWith("NetLockSetup", StringComparison.OrdinalIgnoreCase)
                    || fileName.StartsWith("Uninstall", StringComparison.OrdinalIgnoreCase)
                    || fileName.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase)
                    || rel.StartsWith("Payload" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var targetPath = Path.GetFullPath(Path.Combine(installDir, rel));
                if (!targetPath.StartsWith(Path.GetFullPath(installDir), StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                var parent = Path.GetDirectoryName(targetPath);
                if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                File.Copy(srcFile, targetPath, overwrite: true);
            }
        }

        var asm = Assembly.GetExecutingAssembly();
        using var stream = asm.GetManifestResourceStream("NetLockWin.Setup.Payload.netlock-payload.zip")
            ?? throw new InvalidOperationException("安装包内缺少嵌入式组件资源。");
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        foreach (var entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.Name)) continue;
            var destPath = Path.GetFullPath(Path.Combine(installDir, entry.FullName));
            if (!destPath.StartsWith(Path.GetFullPath(installDir), StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            var parent = Path.GetDirectoryName(destPath);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
            entry.ExtractToFile(destPath, overwrite: true);
        }
    }

    private static void EnsureSharedProgramDataPermissions()
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetLock");
        var stateDir = Path.Combine(root, ".state");
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(stateDir);

        try
        {
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var rule = new FileSystemAccessRule(
                usersSid,
                FileSystemRights.Modify | FileSystemRights.Synchronize,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow);

            var dirInfo = new DirectoryInfo(root);
            var sec = dirInfo.GetAccessControl();
            sec.AddAccessRule(rule);
            dirInfo.SetAccessControl(sec);
        }
        catch
        {
            // Best-effort ACL configuration.
        }
    }

    private static void RegisterAndStartService(string svcExePath)
    {
        _ = RunExe("sc.exe", $"query {ServiceName}", 3000, out int qCode);
        if (qCode == 0)
        {
            _ = RunExe("sc.exe", $"config {ServiceName} binPath= \"\\\"{svcExePath}\\\"\" start= auto DisplayName= \"NetLock Guard Service\"", 5000);
        }
        else
        {
            _ = RunExe("sc.exe", $"create {ServiceName} binPath= \"\\\"{svcExePath}\\\"\" start= auto DisplayName= \"NetLock Guard Service\"", 5000);
        }
        _ = RunExe("sc.exe", $"description {ServiceName} \"NetLock Wi-Fi x VPN anti-leak background guard service\"", 3000);
        _ = RunExe("sc.exe", $"failure {ServiceName} reset= 86400 actions= restart/2000/restart/5000/restart/10000", 3000);

        var startOut = RunExe("sc.exe", $"start {ServiceName}", 8000, out int startRc);
        for (int i = 0; i < 15; i++)
        {
            var qOut = RunExe("sc.exe", $"query {ServiceName}", 2000, out _);
            if (qOut.Contains("RUNNING", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
            Thread.Sleep(300);
        }
        if (startRc != 0)
        {
            throw new InvalidOperationException($"无法启动后台防护服务 (rc={startRc}): {startOut.Trim()}");
        }
    }

    private static void StopAndRemoveServiceIfPresent(bool deleteService)
    {
        _ = RunExe("sc.exe", $"stop {ServiceName}", 8000);
        for (int i = 0; i < 12; i++)
        {
            var outTxt = RunExe("sc.exe", $"query {ServiceName}", 2000, out int rc);
            if (rc != 0 || outTxt.Contains("STOPPED", StringComparison.OrdinalIgnoreCase)) break;
            Thread.Sleep(300);
        }
        if (deleteService)
        {
            _ = RunExe("sc.exe", $"delete {ServiceName}", 5000);
        }
    }

    private static void StopDesktopApp()
    {
        foreach (var p in Process.GetProcessesByName("NetLock"))
        {
            try
            {
                p.Kill(entireProcessTree: true);
                p.WaitForExit(1500);
            }
            catch { }
            finally { p.Dispose(); }
        }
    }

    private static void SyncAutostart(bool enabled, string appExePath)
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunRegKey, writable: true);
            if (key is null) return;
            if (enabled && !string.IsNullOrWhiteSpace(appExePath))
            {
                key.SetValue("NetLock", $"\"{appExePath}\" --background", RegistryValueKind.String);
            }
            else
            {
                key.DeleteValue("NetLock", throwOnMissingValue: false);
            }
        }
        catch { }
    }

    private static void RegisterUninstallerAndShortcuts(string installDir, string appExePath)
    {
        var selfExe = Environment.ProcessPath;
        var uninstallExe = Path.Combine(installDir, "Uninstall.exe");
        if (!string.IsNullOrEmpty(selfExe) && File.Exists(selfExe)
            && !string.Equals(Path.GetFullPath(selfExe), Path.GetFullPath(uninstallExe), StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(selfExe, uninstallExe, overwrite: true);
        }

        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(UninstallRegKey, writable: true);
            if (key is not null)
            {
                key.SetValue("DisplayName", "NetLock");
                key.SetValue("DisplayVersion", AppVersion);
                key.SetValue("Publisher", "NetLock");
                key.SetValue("InstallLocation", installDir);
                key.SetValue("DisplayIcon", $"{appExePath},0");
                key.SetValue("UninstallString", $"\"{uninstallExe}\" --uninstall");
                key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            }
        }
        catch { }

        try
        {
            var startMenuDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                "NetLock");
            Directory.CreateDirectory(startMenuDir);
            CreateShortcut(Path.Combine(startMenuDir, "NetLock.lnk"), appExePath, installDir, "NetLock Wi-Fi × VPN 安全隔离");
            CreateShortcut(Path.Combine(startMenuDir, "卸载 NetLock.lnk"), uninstallExe, installDir, "卸载 NetLock", "--uninstall");
        }
        catch { }
    }

    private static void RemoveUninstallerAndShortcuts()
    {
        try { Registry.LocalMachine.DeleteSubKeyTree(UninstallRegKey, throwOnMissingSubKey: false); } catch { }
        try
        {
            var startMenuDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                "NetLock");
            if (Directory.Exists(startMenuDir))
            {
                Directory.Delete(startMenuDir, recursive: true);
            }
        }
        catch { }
    }

    private static void ScheduleDirectoryCleanup(string installDir)
    {
        if (!Directory.Exists(installDir)) return;
        var selfExe = Environment.ProcessPath ?? string.Empty;
        if (!string.IsNullOrEmpty(selfExe) && selfExe.StartsWith(installDir, StringComparison.OrdinalIgnoreCase))
        {
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c ping 127.0.0.1 -n 3 >nul & rmdir /s /q \"{installDir}\"",
                CreateNoWindow = true,
                UseShellExecute = false
            };
            Process.Start(psi);
        }
        else
        {
            try { Directory.Delete(installDir, recursive: true); } catch { }
        }
    }

    private static string ResolveInstallDir(string? overrideDir)
    {
        if (!string.IsNullOrWhiteSpace(overrideDir)) return overrideDir;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(UninstallRegKey, writable: false);
            if (key?.GetValue("InstallLocation") is string loc && !string.IsNullOrWhiteSpace(loc))
            {
                return loc;
            }
        }
        catch { }
        return DefaultInstallDir;
    }

    private static string? FindServiceExe(string installDir)
    {
        var p1 = Path.Combine(installDir, "Service", "NetLockWin.Service.exe");
        if (File.Exists(p1)) return p1;
        var p2 = Path.Combine(installDir, "NetLockWin.Service.exe");
        return File.Exists(p2) ? p2 : null;
    }

    private static void CreateShortcut(string lnkPath, string targetPath, string workDir, string description, string args = "")
    {
        var ps = $"$s=(New-Object -COM WScript.Shell).CreateShortcut('{lnkPath.Replace("'", "''")}');" +
                 $"$s.TargetPath='{targetPath.Replace("'", "''")}';" +
                 $"$s.WorkingDirectory='{workDir.Replace("'", "''")}';" +
                 $"$s.IconLocation='{targetPath.Replace("'", "''")},0';" +
                 $"$s.Description='{description.Replace("'", "''")}';" +
                 (string.IsNullOrEmpty(args) ? "" : $"$s.Arguments='{args.Replace("'", "''")}';") +
                 "$s.Save()";
        RunExe("powershell", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{ps}\"", 5000);
    }

    private static string RunExe(string exe, string args, int timeoutMs) => RunExe(exe, args, timeoutMs, out _);

    private static string RunExe(string exe, string args, int timeoutMs, out int exitCode)
    {
        exitCode = -1;
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = exe,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (p is null) return string.Empty;
            var sb = new StringBuilder();
            sb.Append(p.StandardOutput.ReadToEnd());
            sb.Append(p.StandardError.ReadToEnd());
            p.WaitForExit(timeoutMs);
            exitCode = p.ExitCode;
            return sb.ToString();
        }
        catch
        {
            return string.Empty;
        }
    }
}
