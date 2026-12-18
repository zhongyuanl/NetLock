using System.IO;
using Microsoft.Win32;

namespace NetLockWin.App.Services;

/// <summary>
/// F-23: Sends deduplicated Windows native tray/Toast notifications with NetLock's icon
/// without requiring the 25 MB Win10 WinRT SDK projection assembly.
/// </summary>
public static class ToastService
{
    private const string AppUserModelId = "NetLock.Desktop";

    private static Action<string, string, bool>? _notifier;
    private static string _lastTitle = string.Empty;
    private static string _lastBody = string.Empty;
    private static DateTime _lastSentAt = DateTime.MinValue;

    public static void SetNotifier(Action<string, string, bool>? notifier)
    {
        _notifier = notifier;
    }

    public static void EnsureRegistered()
    {
        try
        {
            var localDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "NetLock");
            var icoPath = Path.Combine(localDir, "NetLock.ico");
            if (!File.Exists(icoPath))
            {
                IconRenderer.SaveFullAppIcon(icoPath);
            }

            using var key = Registry.CurrentUser.CreateSubKey($@"Software\Classes\AppUserModelId\{AppUserModelId}", writable: true);
            key?.SetValue("DisplayName", "NetLock", RegistryValueKind.String);
            key?.SetValue("IconUri", icoPath, RegistryValueKind.String);
            key?.SetValue("ShowInSettings", 1, RegistryValueKind.DWord);
        }
        catch
        {
            // Best-effort registration.
        }
    }

    public static void ShowStatusNotification(string title, string body, bool isUrgent)
    {
        try
        {
            var now = DateTime.UtcNow;
            if (string.Equals(title, _lastTitle, StringComparison.Ordinal)
                && string.Equals(body, _lastBody, StringComparison.Ordinal)
                && (now - _lastSentAt).TotalSeconds < 2)
            {
                return;
            }
            _lastTitle = title;
            _lastBody = body;
            _lastSentAt = now;

            EnsureRegistered();
            _notifier?.Invoke(title, body, isUrgent);
        }
        catch
        {
            // Fallback silently in restricted headless sessions.
        }
    }
}
