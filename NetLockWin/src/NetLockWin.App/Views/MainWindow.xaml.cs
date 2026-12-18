using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Shapes;
using NetLockWin.App.Controls;
using NetLockWin.App.ViewModels;
using NetLockWin.Core;
using Brush = System.Windows.Media.Brush;
using Brushes = System.Windows.Media.Brushes;
using Button = System.Windows.Controls.Button;
using Color = System.Windows.Media.Color;
using KeyEventArgs = System.Windows.Input.KeyEventArgs;
using MouseEventArgs = System.Windows.Input.MouseEventArgs;
using Orientation = System.Windows.Controls.Orientation;

namespace NetLockWin.App.Views;

public partial class MainWindow : Window
{
    private const int DWMWA_WINDOW_CORNER_PREFERENCE = 33;
    private const int DWMWCP_ROUND = 2;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    private readonly MainViewModel _vm;
    private bool _allowRealClose;
    private bool _suppressComboEvents;

    public MainWindow(MainViewModel vm)
    {
        _vm = vm;
        InitializeComponent();

        SourceInitialized += (_, _) => ApplyWindows11RoundCorners();

        _vm.PropertyChanged += OnVmPropertyChanged;
        _vm.StateVisualChanged += SyncStatusAndChrome;
        _vm.NetworkListsChanged += OnNetworkListsChanged;

        SyncAllVisuals();
        SyncSettingsControls();
    }

    private void ApplyWindows11RoundCorners()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd != IntPtr.Zero)
            {
                int pref = DWMWCP_ROUND;
                _ = DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ref pref, sizeof(int));
            }
        }
        catch
        {
            // Windows 10 ignores DWMWA_WINDOW_CORNER_PREFERENCE gracefully
        }
    }

    public void ForceCloseWindow()
    {
        _allowRealClose = true;
        Close();
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (!_allowRealClose && _vm.Config.KeepRunningOnClose)
        {
            e.Cancel = true;
            Hide();
            if (_vm.Config.HideTaskbarIcon)
            {
                ShowInTaskbar = false;
            }
        }
    }

    private void OnVmPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(MainViewModel.ActiveDrawer))
        {
            SyncDrawerVisibility();
            if (_vm.ActiveDrawer == ActiveDrawer.Logs) RebuildLogsList();
        }
        else if (e.PropertyName is nameof(MainViewModel.ToastMessage))
        {
            UpdateToast();
        }
    }

    private void OnNetworkListsChanged()
    {
        SyncNetworkSection();
    }

    public void SyncAllVisuals()
    {
        SyncStatusAndChrome();
        SyncNetworkSection();
        if (_vm.ActiveDrawer == ActiveDrawer.Logs)
        {
            RebuildLogsList();
        }
    }

    private void SyncStatusAndChrome()
    {
        bool dark = _vm.IsDarkTheme;
        var winBg = new SolidColorBrush(dark ? Color.FromRgb(28, 29, 33) : Color.FromRgb(245, 246, 250));
        var cardBg = new SolidColorBrush(dark ? Color.FromRgb(40, 42, 48) : Colors.White);
        var cardBorder = new SolidColorBrush(dark ? Color.FromArgb(24, 255, 255, 255) : Color.FromArgb(20, 0, 0, 0));
        var btnOutlineBg = new SolidColorBrush(dark ? Color.FromRgb(51, 54, 63) : Colors.White);
        var btnOutlineBorder = new SolidColorBrush(dark ? Color.FromArgb(42, 255, 255, 255) : Color.FromArgb(36, 0, 0, 0));
        var backBtnBg = new SolidColorBrush(dark ? Color.FromRgb(44, 46, 53) : Colors.White);
        var inkBrush = new SolidColorBrush(dark ? Color.FromRgb(245, 245, 247) : Color.FromRgb(28, 28, 30));
        var secBrush = new SolidColorBrush(dark ? Color.FromRgb(154, 160, 173) : Color.FromRgb(110, 110, 115));
        var divBrush = new SolidColorBrush(dark ? Color.FromArgb(18, 255, 255, 255) : Color.FromArgb(15, 0, 0, 0));
        var alertBrush = new SolidColorBrush(dark ? Color.FromRgb(255, 69, 58) : Color.FromRgb(255, 59, 48));

        // Update dynamic resources for themed ComboBoxes, ScrollBars, and hover states
        Resources["ThemeInkBrush"] = inkBrush;
        Resources["ThemeSecBrush"] = secBrush;
        Resources["ThemeComboBgBrush"] = new SolidColorBrush(dark ? Color.FromRgb(51, 54, 63) : Color.FromRgb(249, 250, 251));
        Resources["ThemeComboBorderBrush"] = btnOutlineBorder;
        Resources["ThemePopupBgBrush"] = new SolidColorBrush(dark ? Color.FromRgb(42, 44, 52) : Colors.White);
        Resources["ThemeHoverBgBrush"] = new SolidColorBrush(dark ? Color.FromArgb(26, 255, 255, 255) : Color.FromArgb(15, 0, 0, 0));
        Resources["ThemeSelectedBgBrush"] = new SolidColorBrush(Color.FromArgb(32, 0, 122, 255));
        Resources["ThemeScrollThumbBrush"] = new SolidColorBrush(dark ? Color.FromArgb(68, 255, 255, 255) : Color.FromArgb(52, 0, 0, 0));

        Background = winBg;
        RootGrid.Background = winBg;
        RootBorder.BorderBrush = new SolidColorBrush(dark ? Color.FromArgb(36, 255, 255, 255) : Color.FromArgb(28, 0, 0, 0));

        HeaderBrandText.Foreground = inkBrush;
        HeaderLogo.IsAlert = _vm.IsAlertState;
        GearPath.Stroke = secBrush;
        GearCenter.Stroke = secBrush;

        // Status Hero Card (neutral card in Trusted/Standby/Off; red tint only in Lockdown)
        var ui = _vm.UiState;
        if (ui == ProtectionUiState.Lockdown)
        {
            StatusHeroCard.Background = new SolidColorBrush(Color.FromArgb(26, 255, 59, 48));
            StatusHeroCard.BorderBrush = new SolidColorBrush(Color.FromArgb(82, 255, 59, 48));
            StatusBadgeBorder.Background = alertBrush;
            HeroShieldPath.Stroke = Brushes.White;
            HeroShieldCheckPath.Visibility = Visibility.Collapsed;
            HeroShieldBangLine.Stroke = Brushes.White;
            HeroShieldBangLine.Visibility = Visibility.Visible;
            HeroShieldBangDot.Fill = Brushes.White;
            HeroShieldBangDot.Visibility = Visibility.Visible;
            HeroTitleText.Foreground = alertBrush;
        }
        else if (ui == ProtectionUiState.Trusted)
        {
            StatusHeroCard.Background = cardBg;
            StatusHeroCard.BorderBrush = cardBorder;
            StatusBadgeBorder.Background = new SolidColorBrush(Color.FromArgb(36, 21, 191, 107));
            var greenBrush = new SolidColorBrush(Color.FromRgb(21, 191, 107));
            HeroShieldPath.Stroke = greenBrush;
            HeroShieldCheckPath.Stroke = greenBrush;
            HeroShieldCheckPath.Visibility = Visibility.Visible;
            HeroShieldBangLine.Visibility = Visibility.Collapsed;
            HeroShieldBangDot.Visibility = Visibility.Collapsed;
            HeroTitleText.Foreground = inkBrush;
        }
        else
        {
            StatusHeroCard.Background = cardBg;
            StatusHeroCard.BorderBrush = cardBorder;
            StatusBadgeBorder.Background = new SolidColorBrush(Color.FromArgb(36, 128, 128, 140));
            var grayBrush = new SolidColorBrush(Color.FromRgb(142, 142, 147));
            HeroShieldPath.Stroke = grayBrush;
            HeroShieldCheckPath.Visibility = Visibility.Collapsed;
            HeroShieldBangLine.Visibility = Visibility.Collapsed;
            HeroShieldBangDot.Visibility = Visibility.Collapsed;
            HeroTitleText.Foreground = inkBrush;
        }

        HeroTitleText.Text = _vm.StatusTitle;
        HeroSubText.Foreground = secBrush;
        HeroSubText.Text = _vm.StatusSubtitle;

        bool isLockdown = ui == ProtectionUiState.Lockdown;
        var reconnectLabel = _vm.MainReconnectButtonText;
        HeroReconnectBtn.Visibility = (isLockdown && !string.IsNullOrWhiteSpace(reconnectLabel))
            ? Visibility.Visible
            : Visibility.Collapsed;
        if (!string.IsNullOrWhiteSpace(reconnectLabel))
        {
            HeroReconnectText.Text = reconnectLabel;
        }

        HeroQuitVpnBtn.Visibility = isLockdown ? Visibility.Visible : Visibility.Collapsed;
        HeroQuitVpnBtn.Background = btnOutlineBg;
        HeroQuitVpnBtn.BorderBrush = btnOutlineBorder;
        HeroQuitVpnText.Foreground = inkBrush;
        HeroQuitVpnText.Text = _vm.IsQuittingVpn ? "正在退出 VPN..." : "退出 VPN 并上网";

        HeroMasterSwitch.IsDark = dark;
        HeroMasterSwitch.IsOn = _vm.IsMasterSwitchOn;

        // Toolbar Chrome & Search Box
        WifiListHeading.Foreground = secBrush;
        SegBar.Background = new SolidColorBrush(dark ? Color.FromArgb(24, 255, 255, 255) : Color.FromArgb(15, 0, 0, 0));
        StyleSegment(SegAllBtn, SegAllText, _vm.Filter == WifiFilterOption.All, dark, inkBrush, secBrush);
        StyleSegment(SegAllowBtn, SegAllowText, _vm.Filter == WifiFilterOption.Allow, dark, inkBrush, secBrush);
        StyleSegment(SegBlockBtn, SegBlockText, _vm.Filter == WifiFilterOption.Block, dark, inkBrush, secBrush);

        SearchBoxBorder.Background = cardBg;
        SearchBoxBorder.BorderBrush = new SolidColorBrush(dark ? Color.FromArgb(30, 255, 255, 255) : Color.FromArgb(23, 0, 0, 0));
        SearchGlassCircle.Stroke = secBrush;
        SearchGlassHandle.Stroke = secBrush;
        SearchInputBox.Foreground = inkBrush;
        SearchInputBox.CaretBrush = inkBrush;
        SearchPlaceholder.Foreground = secBrush;
        SearchPlaceholder.Visibility = string.IsNullOrEmpty(SearchInputBox.Text) ? Visibility.Visible : Visibility.Collapsed;

        MainRefreshPath.Stroke = secBrush;

        WifiListCard.Background = cardBg;
        WifiListCard.BorderBrush = cardBorder;

        FooterSummaryText.Foreground = secBrush;
        FooterSummaryText.Text = _vm.WifiSummaryText;
        RestoreHintPopup.Background = new SolidColorBrush(dark ? Color.FromRgb(44, 46, 53) : Colors.White);
        RestoreHintPopup.BorderBrush = btnOutlineBorder;
        RestoreHintText.Foreground = inkBrush;

        // Settings & Logs Drawers Chrome
        StyleDrawerChrome(dark, cardBg, cardBorder, backBtnBg, btnOutlineBorder, inkBrush, secBrush, divBrush);
        SyncDrawerVisibility();
        UpdateToast();

        if (_vm.ActiveDrawer == ActiveDrawer.Logs)
        {
            RebuildLogsList();
        }
    }

    private void SyncNetworkSection()
    {
        bool dark = _vm.IsDarkTheme;
        var inkBrush = new SolidColorBrush(dark ? Color.FromRgb(245, 245, 247) : Color.FromRgb(28, 28, 30));
        var secBrush = new SolidColorBrush(dark ? Color.FromRgb(154, 160, 173) : Color.FromRgb(110, 110, 115));
        var divBrush = new SolidColorBrush(dark ? Color.FromArgb(18, 255, 255, 255) : Color.FromArgb(15, 0, 0, 0));

        SegBar.Background = new SolidColorBrush(dark ? Color.FromArgb(24, 255, 255, 255) : Color.FromArgb(15, 0, 0, 0));
        StyleSegment(SegAllBtn, SegAllText, _vm.Filter == WifiFilterOption.All, dark, inkBrush, secBrush);
        StyleSegment(SegAllowBtn, SegAllowText, _vm.Filter == WifiFilterOption.Allow, dark, inkBrush, secBrush);
        StyleSegment(SegBlockBtn, SegBlockText, _vm.Filter == WifiFilterOption.Block, dark, inkBrush, secBrush);

        FooterSummaryText.Text = _vm.WifiSummaryText;
        RebuildMainWifiList(dark, inkBrush, secBrush, divBrush);
    }

    private void StyleDrawerChrome(
        bool dark,
        Brush cardBg,
        Brush cardBorder,
        Brush backBtnBg,
        Brush btnOutlineBorder,
        Brush inkBrush,
        Brush secBrush,
        Brush divBrush)
    {
        SettingsBackBtn.Background = backBtnBg;
        SettingsBackBtn.BorderBrush = btnOutlineBorder;
        SettingsBackArrow.Stroke = inkBrush;
        SettingsBackLabel.Foreground = inkBrush;
        SettingsTitleText.Foreground = inkBrush;

        LogsBackBtn.Background = backBtnBg;
        LogsBackBtn.BorderBrush = btnOutlineBorder;
        LogsBackArrow.Stroke = inkBrush;
        LogsBackLabel.Foreground = inkBrush;
        LogsTitleText.Foreground = inkBrush;

        GroupLeakLabel.Foreground = secBrush;
        GroupGuardLabel.Foreground = secBrush;
        GroupGenLabel.Foreground = secBrush;
        GroupLeakCard.Background = cardBg; GroupLeakCard.BorderBrush = cardBorder;
        GroupGuardCard.Background = cardBg; GroupGuardCard.BorderBrush = cardBorder;
        GroupGenCard.Background = cardBg; GroupGenCard.BorderBrush = cardBorder;
        LogsCard.Background = cardBg; LogsCard.BorderBrush = cardBorder;

        foreach (var d in new[] { Div1, Div2, Div3, Div4, Div5, Div6, Div7, Div8 }) d.Background = divBrush;

        foreach (var t in new[]
        {
            SetWakeTitle, SetAutoTitle, SetDnsTitle, SetIpv6Title,
            SetBootTitle, SetHideTitle, SetWarnTitle, SetLogTitle,
            SetVpnTitle, SetAppTitle, SetVerTitle
        }) t.Foreground = inkBrush;

        foreach (var s in new[]
        {
            SetWakeSub, SetAutoSub, SetDnsSub, SetIpv6Sub,
            SetBootSub, SetHideSub, SetWarnSub, SetLogSub,
            SetVpnSub, SetAppSub, SetVerSub, SetVerRight
        }) s.Foreground = secBrush;

        SetVerSub.Text = _vm.ServiceVersionDisplay;
        SetVerRight.Text = $"{_vm.AppVersionText} (Windows)";

        CustomDnsBorder.Background = new SolidColorBrush(dark ? Color.FromRgb(51, 54, 63) : Color.FromRgb(249, 250, 251));
        CustomDnsBorder.BorderBrush = btnOutlineBorder;
        TxtCustomDns.Foreground = inkBrush;
        TxtCustomDns.CaretBrush = inkBrush;
        CustomDnsPlaceholder.Foreground = secBrush;
        CustomDnsPlaceholder.Visibility = string.IsNullOrEmpty(TxtCustomDns.Text) ? Visibility.Visible : Visibility.Collapsed;

        foreach (var sw in new[] { SwWakeGuard, SwAutoReconnect, SwDisableIpv6, SwLaunchAtBoot, SwHideTaskbar, SwWarnVpn })
        {
            sw.IsDark = dark;
        }
    }

    private void SyncSettingsControls()
    {
        _suppressComboEvents = true;
        try
        {
            SwWakeGuard.IsOn = _vm.Config.WakeGuard;
            SwAutoReconnect.IsOn = _vm.Config.AutoReconnectTrusted;
            SwDisableIpv6.IsOn = _vm.Config.DisableIpv6;
            SwLaunchAtBoot.IsOn = _vm.Config.LaunchAtBoot;
            SwHideTaskbar.IsOn = _vm.Config.HideTaskbarIcon;
            SwWarnVpn.IsOn = _vm.Config.WarnVpnWithoutGuard;

            SelectComboByTag(ComboDnsMode, _vm.Config.DnsMode);
            TxtCustomDns.Text = _vm.CustomDnsText;
            CustomDnsBorder.Visibility = _vm.Config.DnsMode == DnsPresetModes.Custom ? Visibility.Visible : Visibility.Collapsed;
            CustomDnsPlaceholder.Visibility = string.IsNullOrEmpty(TxtCustomDns.Text) ? Visibility.Visible : Visibility.Collapsed;

            SelectComboByTag(ComboVpnMode, _vm.Config.VpnDetectMode);
            SelectComboByTag(ComboAppearance, _vm.Config.Appearance);
        }
        finally
        {
            _suppressComboEvents = false;
        }
    }

    private static void SelectComboByTag(System.Windows.Controls.ComboBox combo, string tag)
    {
        foreach (ComboBoxItem item in combo.Items)
        {
            if (string.Equals(item.Tag as string, tag, StringComparison.Ordinal))
            {
                combo.SelectedItem = item;
                return;
            }
        }
        if (combo.Items.Count > 0) combo.SelectedIndex = 0;
    }

    private void SyncDrawerVisibility()
    {
        SettingsGearBtn.Visibility = _vm.ActiveDrawer == ActiveDrawer.None ? Visibility.Visible : Visibility.Hidden;
        MainPageGrid.Visibility = _vm.ActiveDrawer == ActiveDrawer.None ? Visibility.Visible : Visibility.Collapsed;
        SettingsDrawerGrid.Visibility = _vm.ActiveDrawer == ActiveDrawer.Settings ? Visibility.Visible : Visibility.Collapsed;
        LogsDrawerGrid.Visibility = _vm.ActiveDrawer == ActiveDrawer.Logs ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RebuildMainWifiList(bool dark, Brush inkBrush, Brush secBrush, Brush divBrush)
    {
        MainWifiListHost.Children.Clear();
        if (_vm.FilteredNetworks.Count == 0)
        {
            var emptyBox = new StackPanel
            {
                HorizontalAlignment = System.Windows.HorizontalAlignment.Center,
                Margin = new Thickness(0, 62, 0, 62)
            };
            var vb = new Viewbox { Width = 24, Height = 24, HorizontalAlignment = System.Windows.HorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 8) };
            var cvs = new Canvas { Width = 24, Height = 24 };
            cvs.Children.Add(new System.Windows.Shapes.Path { Data = Geometry.Parse("M 1.42,9 A 16,16 0 0 1 22.58,9 M 5,12.55 A 11,11 0 0 1 19,12.55 M 8.53,16.11 A 6,6 0 0 1 15.47,16.11"), Stroke = secBrush, StrokeThickness = 1.9, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, Opacity = 0.65 });
            cvs.Children.Add(new Line { X1 = 2, Y1 = 2, X2 = 22, Y2 = 22, Stroke = secBrush, StrokeThickness = 2.0, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round });
            vb.Child = cvs;
            emptyBox.Children.Add(vb);
            emptyBox.Children.Add(new TextBlock
            {
                Text = "没有匹配的已知网络",
                FontSize = 13,
                Foreground = secBrush,
                HorizontalAlignment = System.Windows.HorizontalAlignment.Center
            });
            MainWifiListHost.Children.Add(emptyBox);
            return;
        }

        for (int i = 0; i < _vm.FilteredNetworks.Count; i++)
        {
            var item = _vm.FilteredNetworks[i];
            var row = new Grid { Margin = new Thickness(16, 10, 16, 10) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            bool isAllowed = item.Rule == WifiRule.Allow;
            var iconBrush = isAllowed
                ? new SolidColorBrush(Color.FromRgb(21, 191, 107))
                : new SolidColorBrush(Color.FromRgb(142, 142, 147));

            var vb = new Viewbox { Width = 16, Height = 16, Margin = new Thickness(0, 0, 12, 0), VerticalAlignment = VerticalAlignment.Center };
            var cvs = new Canvas { Width = 24, Height = 24 };
            if (item.IsWired)
            {
                // Pure vector USB / Ethernet cable plug glyph
                cvs.Children.Add(new System.Windows.Shapes.Path { Data = Geometry.Parse("M 9,2 L 9,7 M 15,2 L 15,7 M 6,7 L 18,7 L 18,13 C 18,16 15.5,18 12,18 C 8.5,18 6,16 6,13 Z M 12,18 L 12,22"), Stroke = iconBrush, StrokeThickness = 2.0, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round });
            }
            else
            {
                cvs.Children.Add(new System.Windows.Shapes.Path { Data = Geometry.Parse("M 1.42,9 A 16,16 0 0 1 22.58,9"), Stroke = iconBrush, StrokeThickness = 2.2, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round });
                cvs.Children.Add(new System.Windows.Shapes.Path { Data = Geometry.Parse("M 5,12.55 A 11,11 0 0 1 19,12.55"), Stroke = iconBrush, StrokeThickness = 2.2, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round });
                cvs.Children.Add(new System.Windows.Shapes.Path { Data = Geometry.Parse("M 8.53,16.11 A 6,6 0 0 1 15.47,16.11"), Stroke = iconBrush, StrokeThickness = 2.2, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round });
                cvs.Children.Add(new Ellipse { Width = 2.4, Height = 2.4, Fill = iconBrush, Margin = new Thickness(10.8, 18.8, 0, 0) });
            }
            vb.Child = cvs;
            Grid.SetColumn(vb, 0);
            row.Children.Add(vb);

            var nameGrid = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };

            var ssidText = new TextBlock
            {
                Text = item.Ssid,
                FontSize = 14,
                FontWeight = FontWeights.Medium,
                Foreground = inkBrush,
                TextTrimming = TextTrimming.CharacterEllipsis,
                MaxWidth = 310,
                VerticalAlignment = VerticalAlignment.Center
            };
            nameGrid.Children.Add(ssidText);

            if (item.IsWired)
            {
                nameGrid.Children.Add(new Border
                {
                    CornerRadius = new CornerRadius(10),
                    Background = new SolidColorBrush(dark ? Color.FromArgb(28, 255, 255, 255) : Color.FromArgb(18, 0, 0, 0)),
                    Padding = new Thickness(6, 2, 6, 2),
                    Margin = new Thickness(8, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = new TextBlock
                    {
                        Text = item.IsConnected ? "USB/有线" : "USB/有线 · 未插入",
                        FontSize = 10.5,
                        FontWeight = FontWeights.Medium,
                        Foreground = secBrush
                    }
                });
            }

            if (item.IsCurrent)
            {
                var curPill = new Border
                {
                    CornerRadius = new CornerRadius(10),
                    Background = new SolidColorBrush(Color.FromArgb(36, 0, 122, 255)),
                    Padding = new Thickness(7, 2, 7, 2),
                    Margin = new Thickness(8, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = new TextBlock
                    {
                        Text = "当前在用",
                        FontSize = 11,
                        FontWeight = FontWeights.SemiBold,
                        Foreground = new SolidColorBrush(Color.FromRgb(0, 122, 255))
                    }
                };
                nameGrid.Children.Add(curPill);
            }

            Grid.SetColumn(nameGrid, 1);
            row.Children.Add(nameGrid);

            var sw = new GlassToggleSwitch
            {
                IsDark = dark,
                IsCompact = true,
                IsOn = isAllowed,
                VerticalAlignment = VerticalAlignment.Center
            };
            var capturedSsid = item.Ssid;
            sw.Toggled += (_, nextOn) => _vm.SetWifiAllowed(capturedSsid, nextOn);
            Grid.SetColumn(sw, 2);
            row.Children.Add(sw);

            MainWifiListHost.Children.Add(row);

            if (i < _vm.FilteredNetworks.Count - 1)
            {
                MainWifiListHost.Children.Add(new Border
                {
                    Height = 1,
                    Background = divBrush
                });
            }
        }
    }

    private void RebuildLogsList()
    {
        bool dark = _vm.IsDarkTheme;
        var inkBrush = new SolidColorBrush(dark ? Color.FromRgb(245, 245, 247) : Color.FromRgb(28, 28, 30));
        var secBrush = new SolidColorBrush(dark ? Color.FromRgb(154, 160, 173) : Color.FromRgb(110, 110, 115));
        var divBrush = new SolidColorBrush(dark ? Color.FromArgb(18, 255, 255, 255) : Color.FromArgb(15, 0, 0, 0));
        var alertColor = dark ? Color.FromRgb(255, 69, 58) : Color.FromRgb(255, 59, 48);

        LogsListHost.Children.Clear();
        if (_vm.AuditRecords.Count == 0)
        {
            LogsListHost.Children.Add(new TextBlock
            {
                Text = "暂无拦截或状态记录",
                FontSize = 13,
                Foreground = secBrush,
                HorizontalAlignment = System.Windows.HorizontalAlignment.Center,
                Margin = new Thickness(0, 60, 0, 60)
            });
            return;
        }

        for (int i = 0; i < _vm.AuditRecords.Count; i++)
        {
            var rec = _vm.AuditRecords[i];
            var g = new Grid { Margin = new Thickness(16, 10, 16, 10) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var msgText = new TextBlock
            {
                Text = rec.Message,
                FontSize = 13,
                TextWrapping = TextWrapping.Wrap,
                Foreground = string.Equals(rec.Level, "alert", StringComparison.OrdinalIgnoreCase)
                    ? new SolidColorBrush(alertColor)
                    : inkBrush,
                Margin = new Thickness(0, 0, 12, 0)
            };
            Grid.SetColumn(msgText, 0);
            g.Children.Add(msgText);

            var tsText = new TextBlock
            {
                Text = rec.Ts,
                FontSize = 11.5,
                Foreground = secBrush,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(tsText, 1);
            g.Children.Add(tsText);

            LogsListHost.Children.Add(g);
            if (i < _vm.AuditRecords.Count - 1)
            {
                LogsListHost.Children.Add(new Border { Height = 1, Background = divBrush });
            }
        }
    }

    private static void StyleSegment(Button btn, TextBlock txt, bool active, bool dark, Brush inkBrush, Brush secBrush)
    {
        btn.Background = active
            ? new SolidColorBrush(dark ? Color.FromRgb(58, 61, 70) : Colors.White)
            : Brushes.Transparent;
        txt.Foreground = active ? inkBrush : secBrush;
        txt.FontWeight = active ? FontWeights.SemiBold : FontWeights.Medium;
    }

    private void UpdateToast()
    {
        var msg = _vm.ToastMessage;
        MainToastBanner.Visibility = string.IsNullOrWhiteSpace(msg) ? Visibility.Collapsed : Visibility.Visible;
        MainToastBanner.Background = new SolidColorBrush(Color.FromArgb(214, 0, 0, 0));
        MainToastText.Text = msg ?? string.Empty;
    }

    private void OnRoundedClipSizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (sender is FrameworkElement fe && e.NewSize.Width > 0 && e.NewSize.Height > 0)
        {
            double radius = ReferenceEquals(fe, WifiListScroll) ? 13 : 11;
            fe.Clip = new RectangleGeometry(new Rect(0, 0, e.NewSize.Width, e.NewSize.Height), radius, radius);
        }
    }

    private void OnMinimizeWindowClick(object sender, RoutedEventArgs e)
        => WindowState = WindowState.Minimized;

    private void OnCloseCaptionClick(object sender, RoutedEventArgs e)
        => Close();

    private void OnHeroSwitchToggled(object? sender, bool _) => _vm.ToggleMasterSwitch();
    private void OnHeroReconnectClick(object sender, RoutedEventArgs e) => _vm.ReconnectAllowedOrOpenPicker();
    private void OnHeroQuitVpnClick(object sender, RoutedEventArgs e) => _vm.QuitVpnNow();
    private void OnFilterAllClick(object sender, RoutedEventArgs e) => _vm.Filter = WifiFilterOption.All;
    private void OnFilterAllowClick(object sender, RoutedEventArgs e) => _vm.Filter = WifiFilterOption.Allow;
    private void OnFilterBlockClick(object sender, RoutedEventArgs e) => _vm.Filter = WifiFilterOption.Block;

    private void OnSearchTextChanged(object sender, TextChangedEventArgs e)
    {
        SearchPlaceholder.Visibility = string.IsNullOrEmpty(SearchInputBox.Text) ? Visibility.Visible : Visibility.Collapsed;
        _vm.SearchQuery = SearchInputBox.Text;
    }

    private void OnMainRefreshClick(object sender, RoutedEventArgs e)
    {
        _vm.RefreshNetworkLists();
        _vm.ShowToast("已刷新系统已知网络列表");
    }

    private void OnRestoreHoverEnter(object sender, MouseEventArgs e) => RestoreHintPopup.Visibility = Visibility.Visible;
    private void OnRestoreHoverLeave(object sender, MouseEventArgs e) => RestoreHintPopup.Visibility = Visibility.Collapsed;
    private void OnMainRestoreClick(object sender, RoutedEventArgs e) => _vm.TurnOffGuardAndRestore(isRestoreDefaults: true);

    private void OnOpenSettingsClick(object sender, RoutedEventArgs e)
    {
        SyncSettingsControls();
        _vm.ActiveDrawer = ActiveDrawer.Settings;
    }

    private void OnSettingsBackClick(object sender, RoutedEventArgs e)
    {
        CommitCustomDns(showToastIfSaved: false);
        _vm.SaveSettings();
        _vm.ActiveDrawer = ActiveDrawer.None;
    }

    private void OnOpenLogsClick(object sender, RoutedEventArgs e)
    {
        _vm.RefreshAuditLogs();
        RebuildLogsList();
        _vm.ActiveDrawer = ActiveDrawer.Logs;
    }

    private void OnLogsBackClick(object sender, RoutedEventArgs e) => _vm.ActiveDrawer = ActiveDrawer.Settings;

    private void OnExportLogsClick(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "导出 NetLock 安全记录",
            Filter = "日志文件 (*.log;*.txt)|*.log;*.txt|所有文件 (*.*)|*.*",
            FileName = $"NetLock-Security-Log-{DateTime.Now:yyyyMMdd-HHmmss}.log"
        };
        if (dlg.ShowDialog(this) == true)
        {
            _vm.ExportAuditLogs(dlg.FileName);
        }
    }

    private void OnSettingToggleChanged(object? sender, bool _)
    {
        if (_suppressComboEvents) return;
        _vm.Config.WakeGuard = SwWakeGuard.IsOn;
        _vm.Config.AutoReconnectTrusted = SwAutoReconnect.IsOn;
        _vm.Config.DisableIpv6 = SwDisableIpv6.IsOn;
        _vm.Config.HideTaskbarIcon = SwHideTaskbar.IsOn;
        _vm.Config.WarnVpnWithoutGuard = SwWarnVpn.IsOn;
        _vm.SaveSettings();
        ShowInTaskbar = !_vm.Config.HideTaskbarIcon;
        _vm.ShowToast("设置已保存");
    }

    private void OnLaunchAtBootToggled(object? sender, bool enabled)
    {
        if (_suppressComboEvents) return;
        _vm.SetLaunchAtBoot(enabled);
    }

    private void OnComboDnsChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressComboEvents) return;
        if (ComboDnsMode.SelectedItem is ComboBoxItem item && item.Tag is string mode)
        {
            _vm.Config.DnsMode = mode;
            _vm.Config.LockDns = mode != DnsPresetModes.FollowVpn;
            CustomDnsBorder.Visibility = mode == DnsPresetModes.Custom ? Visibility.Visible : Visibility.Collapsed;
            _vm.SaveSettings();
            _vm.ShowToast("已更新防地址篡改方案");
        }
    }

    private void OnCustomDnsTextChanged(object sender, TextChangedEventArgs e)
    {
        CustomDnsPlaceholder.Visibility = string.IsNullOrEmpty(TxtCustomDns.Text) ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnCustomDnsKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            CommitCustomDns(showToastIfSaved: true);
            Keyboard.ClearFocus();
            e.Handled = true;
        }
    }

    private void OnCustomDnsLostFocus(object sender, RoutedEventArgs e)
    {
        CommitCustomDns(showToastIfSaved: true);
    }

    private void CommitCustomDns(bool showToastIfSaved)
    {
        if (_vm.Config.DnsMode != DnsPresetModes.Custom) return;
        var next = TxtCustomDns.Text?.Trim() ?? string.Empty;
        if (string.Equals(_vm.CustomDnsText, next, StringComparison.Ordinal)) return;

        var parsed = GuardStateMachine.ParseCustomDns(next);
        if (parsed.Count == 0)
        {
            if (showToastIfSaved)
            {
                _vm.ShowToast("请输入有效的 IPv4 地址，例如 223.5.5.5, 1.1.1.1");
            }
            return;
        }

        _vm.CustomDnsText = string.Join(", ", parsed);
        TxtCustomDns.Text = _vm.CustomDnsText;
        _vm.SaveSettings();
        if (showToastIfSaved)
        {
            _vm.ShowToast("已保存自定义解析地址");
        }
    }

    private void OnComboVpnChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressComboEvents) return;
        if (ComboVpnMode.SelectedItem is ComboBoxItem item && item.Tag is string mode)
        {
            _vm.Config.VpnDetectMode = mode;
            _vm.SaveSettings();
            _vm.ShowToast("已切换 VPN 识别模式");
        }
    }

    private void OnComboAppearanceChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressComboEvents) return;
        if (ComboAppearance.SelectedItem is ComboBoxItem item && item.Tag is string mode)
        {
            _vm.Config.Appearance = mode;
            _vm.SaveSettings();
            _vm.ShowToast("外观设置已更新");
        }
    }
}
