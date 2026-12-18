using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using Microsoft.Win32;
using Brushes = System.Windows.Media.Brushes;
using Color = System.Windows.Media.Color;
using MessageBox = System.Windows.MessageBox;

namespace NetLockWin.Setup;

public partial class MainWindow : Window
{
    private readonly bool _isUninstallMode;
    private string _installDir = InstallerEngine.DefaultInstallDir;
    private bool _finishedUninstall;

    public MainWindow(bool isUninstallMode = false)
    {
        _isUninstallMode = isUninstallMode;
        InitializeComponent();

        string arch = RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant();
        TxtTopVersion.Text = $"NetLock 安装程序 · v{InstallerEngine.AppVersion} ({arch})";

        ApplySystemTheme();

        if (_isUninstallMode)
        {
            TxtTopVersion.Text = $"NetLock 卸载程序 · v{InstallerEngine.AppVersion}";
            BtnPrimaryInstallText.Text = "确认卸载 NetLock";
            ShieldIconBox.Visibility = Visibility.Collapsed;
            ChkBootGuard.Visibility = Visibility.Collapsed;
            BtnChangePath.Visibility = Visibility.Collapsed;
            SharedStripBar.Visibility = Visibility.Collapsed;
            TxtInstallPath.Text = "将先无损还原网络与 WFP 规则，再安全卸载全部组件";
        }
    }

    private void ApplySystemTheme()
    {
        bool isDark = false;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", false);
            if (key?.GetValue("AppsUseLightTheme") is int v) isDark = (v == 0);
        }
        catch { }

        if (!isDark) return;

        var ink = Brushes.White;
        var sub = new SolidColorBrush(Color.FromArgb(184, 255, 255, 255));
        BgStop0.Color = Color.FromRgb(22, 27, 38);
        BgStop1.Color = Color.FromRgb(29, 34, 46);
        BgStop2.Color = Color.FromRgb(19, 23, 32);
        RootFrame.BorderBrush = new SolidColorBrush(Color.FromArgb(36, 255, 255, 255));

        TxtTopVersion.Foreground = sub;
        IconMinimize.Stroke = sub;
        IconClose.Stroke = sub;
        TxtBrand.Foreground = ink;
        TxtTagline.Foreground = sub;
        ChkBootGuard.Foreground = ink;
        TxtInstallPath.Foreground = sub;

        ProgressHeading.Foreground = ink;
        ProgressTagline.Foreground = sub;
        ProgressTrack.Background = new SolidColorBrush(Color.FromArgb(36, 255, 255, 255));
        ProgressStageText.Foreground = ink;
        ProgressSubText.Foreground = sub;

        SharedStripBar.Background = new SolidColorBrush(Color.FromArgb(200, 34, 40, 54));
        SharedStripBar.BorderBrush = new SolidColorBrush(Color.FromArgb(30, 255, 255, 255));
        StripText1.Foreground = ink;
        StripText2.Foreground = ink;
        StripText3.Foreground = ink;

        CompleteTitle.Foreground = ink;
        CompleteSub.Foreground = sub;
        TrayGuideCardShadow.Background = new SolidColorBrush(Color.FromRgb(36, 42, 56));
        TrayGuideCard.Background = new SolidColorBrush(Color.FromArgb(205, 36, 42, 56));
        TrayGuideCard.BorderBrush = new SolidColorBrush(Color.FromArgb(88, 64, 156, 255));
        GuideTitleText.Foreground = ink;
        GuideBodyText.Foreground = sub;
        GuideTaskbarBg.Fill = new SolidColorBrush(Color.FromArgb(46, 255, 255, 255));
        GuideChevron.Stroke = sub;

        BtnFinishOnly.Background = new SolidColorBrush(Color.FromArgb(26, 255, 255, 255));
        BtnFinishOnly.BorderBrush = new SolidColorBrush(Color.FromArgb(40, 255, 255, 255));
        BtnFinishOnlyText.Foreground = ink;
    }

    private void OnDragWindow(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed && e.ChangedButton == MouseButton.Left)
        {
            try { DragMove(); } catch (InvalidOperationException) { }
        }
    }

    private void OnMinimizeClick(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();

    private void OnChangePathClick(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog
        {
            Title = "选择 NetLock 安装目录",
            InitialDirectory = _installDir
        };
        if (dlg.ShowDialog(this) == true && !string.IsNullOrWhiteSpace(dlg.FolderName))
        {
            _installDir = dlg.FolderName;
            TxtInstallPath.Text = $"安装位置：{_installDir}";
        }
    }

    private async void OnStartInstallClick(object sender, RoutedEventArgs e)
    {
        StepWelcome.Visibility = Visibility.Collapsed;
        StepProgress.Visibility = Visibility.Visible;

        try
        {
            if (_isUninstallMode)
            {
                ProgressHeading.Text = "正在卸载 NetLock";
                ProgressTagline.Text = "无损还原系统网络并清理后台组件，请稍候…";
                await InstallerEngine.UninstallAsync(null, UpdateProgress);
                _finishedUninstall = true;
                CompleteTitle.Text = "NetLock 已干净卸载";
                CompleteSub.Text = "所有防护规则已清除，系统默认网络已无损还原";
                TrayGuideCard.Visibility = Visibility.Collapsed;
                BtnFinishOnly.Visibility = Visibility.Collapsed;
                BtnLaunchNowText.Text = "完成并关闭";
            }
            else
            {
                await InstallerEngine.InstallAsync(_installDir, ChkBootGuard.IsChecked == true, UpdateProgress);
            }

            SharedStripBar.Visibility = Visibility.Collapsed;
            StepProgress.Visibility = Visibility.Collapsed;
            StepComplete.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"操作未完成：{ex.Message}", "NetLock 安装程序", MessageBoxButton.OK, MessageBoxImage.Error);
            StepProgress.Visibility = Visibility.Collapsed;
            StepWelcome.Visibility = Visibility.Visible;
        }
    }

    public void ShowDemoStepForCapture(int step)
    {
        StepWelcome.Visibility = step == 1 ? Visibility.Visible : Visibility.Collapsed;
        StepProgress.Visibility = step == 2 ? Visibility.Visible : Visibility.Collapsed;
        StepComplete.Visibility = step == 3 ? Visibility.Visible : Visibility.Collapsed;
        SharedStripBar.Visibility = (step == 1 || step == 2) ? Visibility.Visible : Visibility.Collapsed;
        if (step == 2)
        {
            ProgressFill.Width = 340 * 0.55;
            ProgressStageText.Text = "正在安装并启动后台防护服务...";
            ProgressSubText.Text = "进度 55% · 启用独立硬件级隔离规则";
        }
    }

    private void UpdateProgress(int percent, string stageTitle, string subText)
    {
        Dispatcher.Invoke(() =>
        {
            double targetW = Math.Clamp(percent, 5, 100) / 100.0 * 340.0;
            var anim = new DoubleAnimation(targetW, TimeSpan.FromMilliseconds(240))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            };
            ProgressFill.BeginAnimation(WidthProperty, anim);
            ProgressStageText.Text = stageTitle;
            ProgressSubText.Text = subText;
        });
    }

    private void OnLaunchNowClick(object sender, RoutedEventArgs e)
    {
        if (!_finishedUninstall && !_isUninstallMode)
        {
            var appExe = Path.Combine(_installDir, "NetLock.exe");
            if (File.Exists(appExe))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = appExe,
                    WorkingDirectory = _installDir,
                    UseShellExecute = true
                });
            }
        }
        Close();
    }

    private void OnFinishOnlyClick(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
