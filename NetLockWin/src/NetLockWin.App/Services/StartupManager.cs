using Microsoft.Win32;
using NetLockWin.Core;

namespace NetLockWin.App.Services;

/// <summary>
/// F-20: Manages HKCU Run entry so NetLock launches silently to tray (--background) on Windows logon.
/// </summary>
public static class StartupManager
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public static bool Sync(bool enabled, string? exePath = null)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true)
                ?? Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true);
            if (key is null) return false;

            if (!enabled)
            {
                if (key.GetValue(NetLockConstants.StartupRegistryValueName) is not null)
                {
                    key.DeleteValue(NetLockConstants.StartupRegistryValueName, throwOnMissingValue: false);
                }
                return true;
            }

            var resolvedExe = exePath ?? Environment.ProcessPath ?? string.Empty;
            if (string.IsNullOrWhiteSpace(resolvedExe)) return false;
            key.SetValue(NetLockConstants.StartupRegistryValueName, $"\"{resolvedExe}\" --background", RegistryValueKind.String);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static bool IsInstalled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            return key?.GetValue(NetLockConstants.StartupRegistryValueName) is string s && !string.IsNullOrWhiteSpace(s);
        }
        catch
        {
            return false;
        }
    }
}
