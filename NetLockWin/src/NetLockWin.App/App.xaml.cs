using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Forms;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using NetLockWin.App.Services;
using NetLockWin.App.ViewModels;
using NetLockWin.App.Views;
using NetLockWin.Core;
using Application = System.Windows.Application;

namespace NetLockWin.App;

public partial class App : Application
{
    private const string SingleInstanceMutexName = @"Local\NetLock_Desktop_SingleInstance";
    private const string WakeWindowEventName = @"Local\NetLock_Desktop_WakeMainWindow";

    private Mutex? _singleInstanceMutex;
    private EventWaitHandle? _wakeEvent;
    private NotifyIcon? _trayIcon;
    private Icon? _currentTrayDrawingIcon;
    private MainViewModel? _vm;
    private MainWindow? _mainWindow;
    private TrayFlyoutWindow? _flyoutWindow;
    private WatchdogAlertWindow? _activeWatchdogWindow;
    private ProtectionUiState _lastIconState = ProtectionUiState.Off;
    private bool _lastTaskbarLight;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        string? captureDir = null;
        for (int i = 0; i < e.Args.Length - 1; i++)
        {
            if (e.Args[i].Equals("--demo-capture", StringComparison.OrdinalIgnoreCase))
            {
                captureDir = e.Args[i + 1];
            }
        }

        if (!string.IsNullOrWhiteSpace(captureDir))
        {
            RunDemoCaptureSuite(captureDir);
            return;
        }

        bool isBackground = e.Args.Contains("--background", StringComparer.OrdinalIgnoreCase);

        _singleInstanceMutex = new Mutex(true, SingleInstanceMutexName, out bool createdNew);
        if (!createdNew)
        {
            if (!isBackground)
            {
                try
                {
                    using var evt = EventWaitHandle.OpenExisting(WakeWindowEventName);
                    evt.Set();
                }
                catch { }
            }
            Shutdown(0);
            return;
        }

        _wakeEvent = new EventWaitHandle(false, EventResetMode.AutoReset, WakeWindowEventName);
        StartWakeListener();

        ToastService.EnsureRegistered();
        _vm = new MainViewModel();
        _vm.StateVisualChanged += UpdateTrayIconAppearance;
        _vm.LockdownPopupRequested += () => Dispatcher.Invoke(ShowTrayFlyout);
        _vm.WatchdogAlertRequested += (title, body, onPrimary, onSecondary) =>
        {
            Dispatcher.Invoke(() =>
            {
                if (_activeWatchdogWindow is { IsVisible: true })
                {
                    _activeWatchdogWindow.Activate();
                    return;
                }
                var alert = new WatchdogAlertWindow(
                    title,
                    body,
                    onSecondary is null ? "确认并继续" : "打开 NetLock 开启保护",
                    onSecondary is null ? "取消" : "关闭当前 VPN 并恢复上网",
                    _vm.IsDarkTheme,
                    onPrimary,
                    onSecondary);
                _activeWatchdogWindow = alert;
                alert.Closed += (_, _) =>
                {
                    if (ReferenceEquals(_activeWatchdogWindow, alert))
                    {
                        _activeWatchdogWindow = null;
                    }
                };
                alert.Show();
                alert.Activate();
            });
        };

        InitTrayIcon();
        SystemEvents.UserPreferenceChanged += OnUserPreferenceChanged;

        _mainWindow = new MainWindow(_vm);
        _mainWindow.ShowInTaskbar = !_vm.Config.HideTaskbarIcon;
        _flyoutWindow = new TrayFlyoutWindow(_vm, ShowMainWindow, PerformFullExit);

        if (!isBackground)
        {
            ShowMainWindow();
        }
    }

    private void StartWakeListener()
    {
        var t = new Thread(() =>
        {
            while (_wakeEvent is not null)
            {
                try
                {
                    if (_wakeEvent.WaitOne())
                    {
                        Dispatcher.BeginInvoke(ShowMainWindow);
                    }
                }
                catch
                {
                    break;
                }
            }
        })
        {
            IsBackground = true
        };
        t.Start();
    }

    private void InitTrayIcon()
    {
        _lastIconState = _vm?.UiState ?? ProtectionUiState.Off;
        _lastTaskbarLight = ThemeHelper.IsSystemTaskbarLight();
        _currentTrayDrawingIcon = IconRenderer.CreateTrayIcon(_lastIconState, _lastTaskbarLight);

        _trayIcon = new NotifyIcon
        {
            Text = GetTrayTooltip(_lastIconState),
            Icon = _currentTrayDrawingIcon,
            Visible = true
        };
        ToastService.SetNotifier((title, body, isUrgent) =>
        {
            Dispatcher.BeginInvoke(() =>
            {
                try
                {
                    _trayIcon?.ShowBalloonTip(
                        5000,
                        title,
                        body,
                        isUrgent ? ToolTipIcon.Warning : ToolTipIcon.Info);
                }
                catch { }
            });
        });

        _trayIcon.MouseClick += (_, args) =>
        {
            if (args.Button == MouseButtons.Left || args.Button == MouseButtons.Right)
            {
                Dispatcher.Invoke(ToggleTrayFlyout);
            }
        };
        _trayIcon.DoubleClick += (_, _) => Dispatcher.Invoke(ShowMainWindow);
    }

    private void UpdateTrayIconAppearance()
    {
        if (_trayIcon is null || _vm is null) return;
        var ui = _vm.UiState;
        bool taskbarLight = ThemeHelper.IsSystemTaskbarLight();
        if (ui == _lastIconState && taskbarLight == _lastTaskbarLight) return;

        _lastIconState = ui;
        _lastTaskbarLight = taskbarLight;
        var next = IconRenderer.CreateTrayIcon(ui, taskbarLight);
        var prev = _currentTrayDrawingIcon;
        _currentTrayDrawingIcon = next;
        _trayIcon.Icon = next;
        _trayIcon.Text = GetTrayTooltip(ui);
        prev?.Dispose();
    }

    private static string GetTrayTooltip(ProtectionUiState state) => state switch
    {
        ProtectionUiState.Lockdown => "NetLock · 已暂停联网防泄漏",
        ProtectionUiState.Trusted => "NetLock · 防跳网保护中",
        ProtectionUiState.Standby => "NetLock · 待命中（当前未开 VPN）",
        _ => "NetLock · 防跳网保护已关闭"
    };

    private void OnUserPreferenceChanged(object sender, UserPreferenceChangedEventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            _vm?.RefreshTheme();
            UpdateTrayIconAppearance();
        });
    }

    private void ToggleTrayFlyout()
    {
        if (_flyoutWindow is null) return;
        // Guard against Deactivated->Hide racing immediately before NotifyIcon.MouseClick
        if ((DateTime.UtcNow - _flyoutWindow.LastDeactivatedUtc).TotalMilliseconds < 250)
        {
            return;
        }
        if (_flyoutWindow.IsVisible)
        {
            _flyoutWindow.Hide();
        }
        else
        {
            ShowTrayFlyout();
        }
    }

    private void ShowTrayFlyout()
    {
        if (_flyoutWindow is null) return;
        _flyoutWindow.ShowAtTray();
    }

    private void ShowMainWindow()
    {
        if (_mainWindow is null || _vm is null) return;
        if (_flyoutWindow is { IsVisible: true })
        {
            _flyoutWindow.Hide();
        }
        _mainWindow.ShowInTaskbar = !_vm.Config.HideTaskbarIcon;
        if (!_mainWindow.IsVisible)
        {
            _mainWindow.Show();
        }
        if (_mainWindow.WindowState == WindowState.Minimized)
        {
            _mainWindow.WindowState = WindowState.Normal;
        }
        _mainWindow.Activate();
    }

    private void PerformFullExit()
    {
        _trayIcon?.Dispose();
        _trayIcon = null;
        _currentTrayDrawingIcon?.Dispose();
        _mainWindow?.ForceCloseWindow();
        _flyoutWindow?.Close();
        Shutdown(0);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { SystemEvents.UserPreferenceChanged -= OnUserPreferenceChanged; } catch { }
        _trayIcon?.Dispose();
        _currentTrayDrawingIcon?.Dispose();
        _wakeEvent?.Dispose();
        _wakeEvent = null;
        _singleInstanceMutex?.Dispose();
        base.OnExit(e);
    }

    private void RunDemoCaptureSuite(string outDir)
    {
        Directory.CreateDirectory(outDir);

        Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, async () =>
        {
            try
            {
                var vm1 = new MainViewModel(demoState: ProtectionUiState.Trusted, forceDark: false);
                var fly1 = new TrayFlyoutWindow(vm1, () => { }, () => { }, captureStandalone: true);
                fly1.ShowAtTray(keepOpen: true);
                await Task.Delay(300);
                RenderElementToPng(fly1.RootHost, Path.Combine(outDir, "01_tray_light_normal.png"));
                fly1.Close();

                var vm2 = new MainViewModel(demoState: ProtectionUiState.Lockdown, forceDark: true);
                var fly2 = new TrayFlyoutWindow(vm2, () => { }, () => { }, captureStandalone: true);
                fly2.ShowAtTray(keepOpen: true);
                await Task.Delay(300);
                RenderElementToPng(fly2.RootHost, Path.Combine(outDir, "02_tray_dark_lockdown.png"));
                fly2.Close();

                var vm3 = new MainViewModel(demoState: ProtectionUiState.Trusted, forceDark: false)
                {
                    FlyoutShowingWifiPicker = true
                };
                var fly3 = new TrayFlyoutWindow(vm3, () => { }, () => { }, captureStandalone: true);
                fly3.ShowAtTray(keepOpen: true);
                await Task.Delay(300);
                RenderElementToPng(fly3.RootHost, Path.Combine(outDir, "03_tray_wifi_picker.png"));
                fly3.Close();

                var vm4 = new MainViewModel(demoState: ProtectionUiState.Trusted, forceDark: false);
                var mainWin = new MainWindow(vm4);
                mainWin.Show();
                await Task.Delay(350);
                RenderElementToPng(mainWin.RootBorder, Path.Combine(outDir, "04_main_window.png"));

                vm4.ApplyDemoState(ProtectionUiState.Lockdown, dark: false);
                await Task.Delay(300);
                RenderElementToPng(mainWin.RootBorder, Path.Combine(outDir, "04b_main_window_lockdown.png"));

                vm4.ApplyDemoState(ProtectionUiState.Trusted, dark: false);
                vm4.ActiveDrawer = ActiveDrawer.Settings;
                mainWin.SyncAllVisuals();
                await Task.Delay(300);
                RenderElementToPng(mainWin.RootBorder, Path.Combine(outDir, "05_settings_drawer.png"));

                vm4.ApplyDemoState(ProtectionUiState.Trusted, dark: true);
                vm4.ActiveDrawer = ActiveDrawer.Settings;
                mainWin.SyncAllVisuals();
                await Task.Delay(300);
                RenderElementToPng(mainWin.RootBorder, Path.Combine(outDir, "05b_settings_dark.png"));

                vm4.ApplyDemoState(ProtectionUiState.Trusted, dark: false);
                vm4.ActiveDrawer = ActiveDrawer.Logs;
                mainWin.SyncAllVisuals();
                await Task.Delay(300);
                RenderElementToPng(mainWin.RootBorder, Path.Combine(outDir, "05c_logs_drawer.png"));
                mainWin.ForceCloseWindow();

                RenderTrayIconStrip(Path.Combine(outDir, "09_tray_icons_strip.png"));
            }
            catch (Exception ex)
            {
                File.WriteAllText(Path.Combine(outDir, "capture_error.txt"), ex.ToString());
            }
            finally
            {
                Shutdown(0);
            }
        });
    }

    private static void RenderTrayIconStrip(string filePath)
    {
        var states = new[]
        {
            ProtectionUiState.Trusted,
            ProtectionUiState.Standby,
            ProtectionUiState.Off,
            ProtectionUiState.Lockdown
        };
        using var strip = new Bitmap(360, 160, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(strip))
        {
            g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.NearestNeighbor;
            using (var lightBg = new SolidBrush(System.Drawing.Color.FromArgb(255, 240, 243, 248)))
                g.FillRectangle(lightBg, 0, 0, 360, 80);
            using (var darkBg = new SolidBrush(System.Drawing.Color.FromArgb(255, 28, 30, 38)))
                g.FillRectangle(darkBg, 0, 80, 360, 80);

            for (int i = 0; i < states.Length; i++)
            {
                int x = 26 + i * 84;
                using var icoLight = IconRenderer.RenderTrayIconBitmap(32, states[i], taskbarIsLight: true);
                g.DrawImage(icoLight, new Rectangle(x, 12, 56, 56));
                using var icoDark = IconRenderer.RenderTrayIconBitmap(32, states[i], taskbarIsLight: false);
                g.DrawImage(icoDark, new Rectangle(x, 92, 56, 56));
            }
        }
        strip.Save(filePath, System.Drawing.Imaging.ImageFormat.Png);
    }

    private static void RenderElementToPng(FrameworkElement element, string filePath)
    {
        element.Measure(new System.Windows.Size(double.PositiveInfinity, double.PositiveInfinity));
        var w = Math.Max(1, (int)Math.Ceiling(element.ActualWidth > 0 ? element.ActualWidth : element.DesiredSize.Width));
        var h = Math.Max(1, (int)Math.Ceiling(element.ActualHeight > 0 ? element.ActualHeight : element.DesiredSize.Height));
        var rtb = new RenderTargetBitmap(w * 2, h * 2, 192, 192, PixelFormats.Pbgra32);
        rtb.Render(element);
        var enc = new PngBitmapEncoder();
        enc.Frames.Add(BitmapFrame.Create(rtb));
        using var fs = new FileStream(filePath, FileMode.Create, FileAccess.Write);
        enc.Save(fs);
    }
}
