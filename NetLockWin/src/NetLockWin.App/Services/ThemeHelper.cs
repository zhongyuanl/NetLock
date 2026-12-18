using Microsoft.Win32;
using NetLockWin.Core;

namespace NetLockWin.App.Services;

public static class ThemeHelper
{
    private const string PersonalizeKey = @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

    public static bool IsSystemTaskbarLight()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(PersonalizeKey, writable: false);
            if (key?.GetValue("SystemUsesLightTheme") is int v)
            {
                return v == 1;
            }
        }
        catch
        {
            // Fallback to dark taskbar default on Windows 11.
        }
        return false;
    }

    public static bool IsSystemAppsLight()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(PersonalizeKey, writable: false);
            if (key?.GetValue("AppsUseLightTheme") is int v)
            {
                return v == 1;
            }
        }
        catch
        {
            // Fallback to light apps default on Windows 11.
        }
        return true;
    }

    public static bool ResolveIsDark(string? appearanceMode) => (appearanceMode ?? AppearanceModes.System) switch
    {
        AppearanceModes.Dark => true,
        AppearanceModes.Light => false,
        _ => !IsSystemAppsLight()
    };
}
