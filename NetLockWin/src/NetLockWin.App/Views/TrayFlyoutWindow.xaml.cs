using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Shapes;
using NetLockWin.App.ViewModels;
using NetLockWin.Core;
using Brush = System.Windows.Media.Brush;
using Brushes = System.Windows.Media.Brushes;
using Button = System.Windows.Controls.Button;
using Color = System.Windows.Media.Color;
using Cursors = System.Windows.Input.Cursors;
using Orientation = System.Windows.Controls.Orientation;

namespace NetLockWin.App.Views;

public partial class TrayFlyoutWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly Action _openMainWindow;
    private readonly Action _exitApp;
    private bool _suppressDeactivateClose;
    private DateTime _lastShownUtc = DateTime.MinValue;
    public DateTime LastDeactivatedUtc { get; private set; } = DateTime.MinValue;

    public TrayFlyoutWindow(MainViewModel vm, Action openMainWindow, Action exitApp, bool captureStandalone = false)
    {
        _vm = vm;
        _openMainWindow = openMainWindow;
        _exitApp = exitApp;
        _suppressDeactivateClose = captureStandalone;

        InitializeComponent();

        _vm.PropertyChanged += OnVmPropertyChanged;
        _vm.StateVisualChanged += SyncStatusVisuals;
        _vm.NetworkListsChanged += SyncPickerRowsIfVisible;
        SizeChanged += (_, _) =>
        {
            if (!_suppressDeactivateClose && IsVisible) PositionNearTray();
        };

        SyncStatusVisuals();
    }

    public void ShowAtTray(bool keepOpen = false)
    {
        _suppressDeactivateClose = keepOpen;
        _lastShownUtc = DateTime.UtcNow;
        SyncStatusVisuals();
        if (_vm.FlyoutShowingWifiPicker) RebuildPickerRows();
        if (!IsVisible) Show();
        UpdateLayout();
        PositionNearTray();

        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd != IntPtr.Zero)
        {
            _ = SetForegroundWindow(hwnd);
        }
        Activate();
    }

    public void PositionNearTray()
    {
        var wa = SystemParameters.WorkArea;
        double w = Width;
        double h = ActualHeight > 10 ? ActualHeight : 180;
        Left = Math.Max(wa.Left + 4, wa.Right - w + 4);
        Top = Math.Max(wa.Top + 4, wa.Bottom - h - 2);
    }

    private void OnVmPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(MainViewModel.FlyoutInlineMessage))
        {
            UpdateInlineBanners();
        }
        else if (e.PropertyName is nameof(MainViewModel.FlyoutShowingWifiPicker))
        {
            SyncStatusVisuals();
            if (_vm.FlyoutShowingWifiPicker) RebuildPickerRows();
        }
    }

    private void SyncPickerRowsIfVisible()
    {
        if (_vm.FlyoutShowingWifiPicker)
        {
            RebuildPickerRows();
        }
    }

    public void SyncStatusVisuals()
    {
        bool dark = _vm.IsDarkTheme;
        bool isAlert = _vm.IsAlertState;
        bool showPicker = _vm.FlyoutShowingWifiPicker;

        SummaryStack.Visibility = showPicker ? Visibility.Collapsed : Visibility.Visible;
        WifiPickerPanel.Visibility = showPicker ? Visibility.Visible : Visibility.Collapsed;
        NormalTopSection.Visibility = isAlert ? Visibility.Collapsed : Visibility.Visible;
        LockdownSection.Visibility = isAlert ? Visibility.Visible : Visibility.Collapsed;

        // Mist backdrop (#F0F5FF light / #0D121F dark)
        MistStop0.Color = dark ? Color.FromArgb(148, 13, 18, 31) : Color.FromArgb(128, 240, 245, 255);
        MistStop1.Color = dark ? Color.FromArgb(86, 13, 18, 31) : Color.FromArgb(77, 240, 245, 255);
        MistStop2.Color = dark ? Color.FromArgb(28, 13, 18, 31) : Color.FromArgb(26, 240, 245, 255);

        var inkBrush = new SolidColorBrush(dark ? Colors.White : Color.FromRgb(28, 28, 30));
        var secBrush = new SolidColorBrush(dark ? Color.FromArgb(194, 255, 255, 255) : Color.FromRgb(92, 92, 102));
        var rimBrush = new SolidColorBrush(dark ? Color.FromArgb(56, 255, 255, 255) : Color.FromArgb(215, 255, 255, 255));
        var accentBlue = new SolidColorBrush(Color.FromRgb(0, 122, 255));

        Brush cardBg = dark
            ? new LinearGradientBrush(Color.FromArgb(216, 36, 40, 52), Color.FromArgb(198, 26, 30, 40), 45)
            : new LinearGradientBrush(Color.FromArgb(232, 255, 255, 255), Color.FromArgb(208, 246, 249, 255), 45);

        // Normal Layer 1
        Card1Header.Background = cardBg;
        Card1Header.BorderBrush = rimBrush;
        HeaderLogo.IsAlert = false;
        BrandTitleText.Foreground = inkBrush;
        StatusSubText.Foreground = secBrush;
        StatusSubText.Text = _vm.TrayStatusSubtitle;
        StatusDot.Fill = _vm.UiState == ProtectionUiState.Trusted
            ? new SolidColorBrush(Color.FromRgb(21, 191, 107))
            : secBrush;
        MasterSwitch.IsDark = dark;
        MasterSwitch.IsOn = _vm.IsMasterSwitchOn;

        // Normal Layer 2
        Card2NormalWifi.Background = cardBg;
        Card2NormalWifi.BorderBrush = rimBrush;
        WifiCardTitleText.Foreground = inkBrush;
        WifiCardTitleText.Text = $"{(_vm.IsActiveWired ? "USB/有线" : "Wi-Fi")} · {_vm.TrayWifiTitle}";
        WifiCardSubText.Foreground = secBrush;
        WifiChevron.Stroke = secBrush;

        var wifiGlyphBrush = _vm.UiState == ProtectionUiState.Trusted ? accentBlue : secBrush;
        WifiIconArc1.Stroke = wifiGlyphBrush;
        WifiIconArc2.Stroke = wifiGlyphBrush;
        WifiIconArc3.Stroke = wifiGlyphBrush;
        WifiIconDot.Fill = wifiGlyphBrush;

        // Lockdown 4-Layer Mode
        if (isAlert)
        {
            Card2RedAlert.Background = dark
                ? new LinearGradientBrush(Color.FromArgb(234, 92, 28, 28), Color.FromArgb(220, 64, 20, 22), 45)
                : new LinearGradientBrush(Color.FromArgb(238, 255, 236, 235), Color.FromArgb(222, 255, 222, 220), 45);
            Card2RedAlert.BorderBrush = new SolidColorBrush(Color.FromArgb(146, 255, 95, 88));
            AlertTitleText.Foreground = inkBrush;
            AlertSubText.Foreground = new SolidColorBrush(dark ? Color.FromRgb(255, 189, 184) : Color.FromRgb(184, 26, 26));
            AlertDetailText.Foreground = dark ? new SolidColorBrush(Color.FromArgb(236, 255, 255, 255)) : new SolidColorBrush(Color.FromRgb(75, 28, 28));
            AlertDetailText.Text = _vm.LockdownDetailReason;
            LockdownMasterSwitch.IsDark = dark;
            LockdownMasterSwitch.IsOn = _vm.IsMasterSwitchOn;

            ReconnectActionText.Text = _vm.ReconnectButtonText;
            QuitVpnActionBtn.Background = cardBg;
            QuitVpnActionBtn.BorderBrush = rimBrush;
            QuitVpnActionText.Foreground = inkBrush;
            QuitVpnActionText.Text = _vm.IsQuittingVpn ? "正在退出 VPN..." : "退出 VPN 并恢复普通上网";
        }

        // Bottom Twin Buttons: CornerRadius 18 in Normal, 16 in Lockdown
        string bottomRadius = isAlert ? "16" : "18";
        var shadowRadius = new CornerRadius(isAlert ? 16 : 18);
        RestoreShadow.CornerRadius = shadowRadius;
        ExitShadow.CornerRadius = shadowRadius;
        RestoreDefaultBtn.Tag = bottomRadius;
        ExitAppBtn.Tag = bottomRadius;

        RestoreDefaultBtn.Background = cardBg;
        RestoreDefaultBtn.BorderBrush = rimBrush;
        RestoreBtnText.Foreground = inkBrush;
        RestoreIconPath.Stroke = inkBrush;

        ExitAppBtn.Background = cardBg;
        ExitAppBtn.BorderBrush = rimBrush;
        ExitBtnText.Foreground = inkBrush;
        ExitIconPath1.Stroke = inkBrush;
        ExitIconPath2.Stroke = inkBrush;

        // Picker Chrome
        if (showPicker)
        {
            var chipBg = new SolidColorBrush(dark ? Color.FromArgb(36, 255, 255, 255) : Color.FromArgb(16, 0, 0, 0));
            var chipBorder = new SolidColorBrush(dark ? Color.FromArgb(56, 255, 255, 255) : Color.FromArgb(36, 0, 0, 0));
            WifiPickerBorder.Background = dark
                ? new SolidColorBrush(Color.FromArgb(236, 28, 32, 42))
                : new SolidColorBrush(Color.FromArgb(238, 248, 250, 254));
            WifiPickerBorder.BorderBrush = rimBrush;
            PickerBackBtn.Background = chipBg;
            PickerBackBtn.BorderBrush = chipBorder;
            PickerBackArrow.Stroke = inkBrush;
            PickerBackText.Foreground = inkBrush;
            PickerHeaderTitle.Foreground = inkBrush;
            PickerRefreshBtn.Background = chipBg;
            PickerRefreshBtn.BorderBrush = chipBorder;
            PickerRefreshIcon.Stroke = inkBrush;
            PickerHeaderDivider.Background = new SolidColorBrush(dark ? Color.FromArgb(36, 255, 255, 255) : Color.FromArgb(24, 0, 0, 0));
        }

        UpdateInlineBanners();
    }

    private void UpdateInlineBanners()
    {
        bool dark = _vm.IsDarkTheme;
        var msg = _vm.FlyoutInlineMessage;
        bool hasMsg = !string.IsNullOrWhiteSpace(msg);
        var fg = new SolidColorBrush(dark ? Colors.White : Color.FromRgb(28, 28, 30));

        if (_vm.FlyoutShowingWifiPicker)
        {
            SummaryInlineBanner.Visibility = Visibility.Collapsed;
            PickerInlineBanner.Visibility = hasMsg ? Visibility.Visible : Visibility.Collapsed;
            PickerInlineBanner.Background = new SolidColorBrush(dark ? Color.FromArgb(24, 255, 255, 255) : Color.FromArgb(13, 0, 0, 0));
            PickerInlineText.Foreground = fg;
            PickerInlineText.Text = msg ?? string.Empty;
        }
        else
        {
            PickerInlineBanner.Visibility = Visibility.Collapsed;
            SummaryInlineBanner.Visibility = hasMsg ? Visibility.Visible : Visibility.Collapsed;
            SummaryInlineBanner.Background = new SolidColorBrush(dark ? Color.FromArgb(215, 34, 40, 52) : Color.FromArgb(228, 255, 255, 255));
            SummaryInlineBanner.BorderBrush = new SolidColorBrush(dark ? Color.FromArgb(50, 255, 255, 255) : Color.FromArgb(30, 0, 0, 0));
            SummaryInlineText.Foreground = fg;
            SummaryInlineText.Text = msg ?? string.Empty;
        }
    }

    public void RebuildPickerRows()
    {
        bool dark = _vm.IsDarkTheme;
        var inkBrush = new SolidColorBrush(dark ? Colors.White : Color.FromRgb(28, 28, 30));
        var secBrush = new SolidColorBrush(dark ? Color.FromArgb(194, 255, 255, 255) : Color.FromRgb(92, 92, 102));
        var divBrush = new SolidColorBrush(dark ? Color.FromArgb(36, 255, 255, 255) : Color.FromArgb(24, 0, 0, 0));
        bool canRemoveAllowed = _vm.AllowedPickerNetworks.Count > 1;

        PickerListHost.Children.Clear();

        void AddSectionHeader(string title)
        {
            PickerListHost.Children.Add(new TextBlock
            {
                Text = title,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                Foreground = secBrush,
                Margin = new Thickness(12, 4, 12, 3)
            });
        }

        if (_vm.AllowedPickerNetworks.Count > 0)
        {
            AddSectionHeader("允许网络");
            foreach (var item in _vm.AllowedPickerNetworks)
            {
                PickerListHost.Children.Add(BuildPickerRow(item, isAllowedGroup: true, canRemoveAllowed, dark, inkBrush, secBrush));
            }
        }

        if (_vm.AllowedPickerNetworks.Count > 0 && _vm.OtherPickerNetworks.Count > 0)
        {
            PickerListHost.Children.Add(new Border
            {
                Height = 1,
                Margin = new Thickness(8, 5, 8, 5),
                Background = divBrush
            });
        }

        if (_vm.OtherPickerNetworks.Count > 0)
        {
            AddSectionHeader("已拦截");
            foreach (var item in _vm.OtherPickerNetworks)
            {
                PickerListHost.Children.Add(BuildPickerRow(item, isAllowedGroup: false, canRemoveAllowed, dark, inkBrush, secBrush));
            }
        }

        if (_vm.AllowedPickerNetworks.Count == 0 && _vm.OtherPickerNetworks.Count == 0)
        {
            PickerListHost.Children.Add(new TextBlock
            {
                Text = "未发现可用网络",
                FontSize = 12,
                Foreground = secBrush,
                HorizontalAlignment = System.Windows.HorizontalAlignment.Center,
                Margin = new Thickness(0, 44, 0, 0)
            });
        }
    }

    private UIElement BuildPickerRow(
        WifiNetworkItem item,
        bool isAllowedGroup,
        bool canRemoveAllowed,
        bool dark,
        Brush inkBrush,
        Brush secBrush)
    {
        bool blockedCurrent = item.IsCurrent && item.Rule == WifiRule.Block;
        var restBg = new SolidColorBrush(item.IsCurrent
            ? (dark ? Color.FromArgb(20, 255, 255, 255) : Color.FromArgb(10, 0, 0, 0))
            : Colors.Transparent);
        var hoverBg = new SolidColorBrush(dark ? Color.FromArgb(28, 255, 255, 255) : Color.FromArgb(15, 0, 0, 0));

        // Borderless transparent row (NO ugly rectangular box around every row!)
        var rowCard = new Border
        {
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(10, 6, 10, 6),
            Margin = new Thickness(2, 0, 2, 2),
            Background = restBg
        };
        rowCard.MouseEnter += (_, _) => rowCard.Background = hoverBg;
        rowCard.MouseLeave += (_, _) => rowCard.Background = restBg;

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        // Left interactive area (icon + SSID) — clicking allowed non-current connects
        var leftContent = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

        var iconCircle = new Border
        {
            Width = 26,
            Height = 26,
            CornerRadius = new CornerRadius(13),
            Background = new SolidColorBrush(blockedCurrent
                ? Color.FromArgb(51, 255, 59, 48)
                : (item.IsCurrent
                    ? Color.FromRgb(0, 122, 255)
                    : (dark ? Color.FromArgb(28, 255, 255, 255) : Color.FromArgb(18, 0, 0, 0)))),
            Margin = new Thickness(0, 0, 9, 0),
            VerticalAlignment = VerticalAlignment.Center
        };
        var stroke = blockedCurrent
            ? new SolidColorBrush(Color.FromRgb(255, 59, 48))
            : (item.IsCurrent ? Brushes.White : inkBrush);
        var vb = new Viewbox { Width = 12, Height = 12 };
        var cvs = new Canvas { Width = 24, Height = 24 };
        if (item.IsWired)
        {
            cvs.Children.Add(new Path { Data = Geometry.Parse("M 9,2 L 9,7 M 15,2 L 15,7 M 6,7 L 18,7 L 18,13 C 18,16 15.5,18 12,18 C 8.5,18 6,16 6,13 Z M 12,18 L 12,22"), Stroke = stroke, StrokeThickness = 2.2, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round });
        }
        else
        {
            cvs.Children.Add(new Path { Data = Geometry.Parse("M 2,8.8 C 7.5,3.5 16.5,3.5 22,8.8"), Stroke = stroke, StrokeThickness = 2.4, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round });
            cvs.Children.Add(new Path { Data = Geometry.Parse("M 5.5,12.5 C 9.1,9 14.9,9 18.5,12.5"), Stroke = stroke, StrokeThickness = 2.4, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round });
            cvs.Children.Add(new Ellipse { Width = 3, Height = 3, Fill = stroke, Margin = new Thickness(10.5, 16.5, 0, 0) });
        }
        vb.Child = cvs;
        iconCircle.Child = vb;
        leftContent.Children.Add(iconCircle);

        var txtStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        txtStack.Children.Add(new TextBlock
        {
            Text = item.Ssid,
            FontSize = 12.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = inkBrush,
            TextTrimming = TextTrimming.CharacterEllipsis
        });
        if (blockedCurrent)
        {
            txtStack.Children.Add(new TextBlock
            {
                Text = item.IsWired ? "USB/有线 · 当前正在使用 · 已拦截" : "当前正在使用 · 已拦截",
                FontSize = 10,
                FontWeight = FontWeights.SemiBold,
                Foreground = new SolidColorBrush(Color.FromRgb(255, 59, 48))
            });
        }
        else if (item.IsCurrent)
        {
            txtStack.Children.Add(new TextBlock
            {
                Text = item.IsWired ? "USB/有线 · 当前正在使用" : "当前正在使用",
                FontSize = 10,
                FontWeight = FontWeights.SemiBold,
                Foreground = new SolidColorBrush(Color.FromRgb(0, 122, 255))
            });
        }
        else if (item.IsWired)
        {
            txtStack.Children.Add(new TextBlock
            {
                Text = item.IsConnected ? "USB/有线 · 已连接" : "USB/有线 · 未插入",
                FontSize = 10,
                FontWeight = FontWeights.Medium,
                Foreground = secBrush
            });
        }
        leftContent.Children.Add(txtStack);

        if (isAllowedGroup && !item.IsCurrent && !item.IsWired)
        {
            var leftBtn = new Button
            {
                Style = (Style)FindResource("FlyoutHotspotButton"),
                Padding = new Thickness(0),
                Content = leftContent,
                HorizontalContentAlignment = System.Windows.HorizontalAlignment.Left
            };
            var captured = item.Ssid;
            leftBtn.Click += (_, _) => _vm.ConnectToWifi(captured);
            Grid.SetColumn(leftBtn, 0);
            grid.Children.Add(leftBtn);
        }
        else
        {
            Grid.SetColumn(leftContent, 0);
            grid.Children.Add(leftContent);
        }

        // Right action pills
        var actions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 0, 0) };
        var neutralPillBg = dark ? Color.FromArgb(34, 255, 255, 255) : Color.FromArgb(18, 0, 0, 0);
        var neutralPillBorder = dark ? Color.FromArgb(52, 255, 255, 255) : Color.FromArgb(26, 0, 0, 0);

        if (isAllowedGroup)
        {
            if (item.IsCurrent || item.IsWired)
            {
                actions.Children.Add(new Border
                {
                    CornerRadius = new CornerRadius(10),
                    Padding = new Thickness(9, 3, 9, 3),
                    Background = new SolidColorBrush(Color.FromArgb(36, 21, 191, 107)),
                    BorderThickness = new Thickness(1),
                    BorderBrush = new SolidColorBrush(Color.FromArgb(115, 21, 191, 107)),
                    Child = new TextBlock
                    {
                        Text = "已允许",
                        FontSize = 10.5,
                        FontWeight = FontWeights.SemiBold,
                        Foreground = new SolidColorBrush(dark ? Color.FromRgb(92, 230, 143) : Color.FromRgb(14, 138, 76))
                    }
                });
            }
            else
            {
                var captured = item.Ssid;
                actions.Children.Add(MakeRealPillButton("切换", neutralPillBg, neutralPillBorder, inkBrush, () => _vm.ConnectToWifi(captured)));
            }

            if (canRemoveAllowed)
            {
                var captured = item.Ssid;
                var rmBtn = MakeCircleRemoveButton(dark, secBrush, () => _vm.SetWifiRule(captured, WifiRule.Block));
                rmBtn.Margin = new Thickness(6, 0, 0, 0);
                actions.Children.Add(rmBtn);
            }
        }
        else
        {
            var captured = item.Ssid;
            actions.Children.Add(MakeRealPillButton("设为允许", neutralPillBg, neutralPillBorder, inkBrush, () => _vm.SetWifiRule(captured, WifiRule.Allow)));
        }

        Grid.SetColumn(actions, 1);
        grid.Children.Add(actions);

        rowCard.Child = grid;
        return rowCard;
    }

    private Button MakeRealPillButton(string text, Color bg, Color border, Brush fg, Action onClick)
    {
        var btn = new Button
        {
            Style = (Style)FindResource("FlyoutCardButton"),
            Tag = "10",
            Background = new SolidColorBrush(bg),
            BorderBrush = new SolidColorBrush(border),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(9, 3, 9, 3),
            Content = new TextBlock
            {
                Text = text,
                FontSize = 10.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = fg
            }
        };
        btn.Click += (_, _) => onClick();
        return btn;
    }

    private Button MakeCircleRemoveButton(bool dark, Brush strokeBrush, Action onClick)
    {
        var vb = new Viewbox { Width = 10, Height = 10 };
        var cvs = new Canvas { Width = 10, Height = 10 };
        cvs.Children.Add(new Path { Data = Geometry.Parse("M 2,2 L 8,8 M 8,2 L 2,8"), Stroke = strokeBrush, StrokeThickness = 1.6, StrokeStartLineCap = PenLineCap.Round });
        vb.Child = cvs;

        var btn = new Button
        {
            Style = (Style)FindResource("FlyoutCardButton"),
            Tag = "10",
            Width = 20,
            Height = 20,
            Background = new SolidColorBrush(dark ? Color.FromArgb(30, 255, 255, 255) : Color.FromArgb(16, 0, 0, 0)),
            BorderThickness = new Thickness(0),
            Content = vb,
            ToolTip = "移出允许名单"
        };
        btn.Click += (_, _) => onClick();
        return btn;
    }

    private void OnWindowDeactivated(object? sender, EventArgs e)
    {
        if (_suppressDeactivateClose) return;
        if ((DateTime.UtcNow - _lastShownUtc).TotalMilliseconds < 150) return;

        LastDeactivatedUtc = DateTime.UtcNow;
        _vm.FlyoutShowingWifiPicker = false;
        Hide();
    }

    private void OnWindowKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            if (_vm.FlyoutShowingWifiPicker)
            {
                _vm.FlyoutShowingWifiPicker = false;
            }
            else if (!_suppressDeactivateClose)
            {
                Hide();
            }
        }
    }

    private void OnOpenMainWindowClick(object sender, RoutedEventArgs e)
    {
        if (!_suppressDeactivateClose) Hide();
        _openMainWindow();
    }

    private void OnMasterSwitchToggled(object? sender, bool _) => _vm.ToggleMasterSwitch();

    private void OnOpenWifiPickerClick(object sender, RoutedEventArgs e)
    {
        _vm.RefreshNetworkLists();
        _vm.FlyoutShowingWifiPicker = true;
    }

    private void OnPickerBackClick(object sender, RoutedEventArgs e) => _vm.FlyoutShowingWifiPicker = false;

    private void OnPickerRefreshClick(object sender, RoutedEventArgs e)
    {
        _vm.RefreshNetworkLists();
        _vm.ShowFlyoutInline("已刷新已知 Wi-Fi 列表");
    }

    private void OnReconnectActionClick(object sender, RoutedEventArgs e) => _vm.ReconnectAllowedOrOpenPicker();
    private void OnQuitVpnActionClick(object sender, RoutedEventArgs e) => _vm.QuitVpnNow();
    private void OnRestoreDefaultClick(object sender, RoutedEventArgs e) => _vm.TurnOffGuardAndRestore(isRestoreDefaults: true);
    private void OnExitAppClick(object sender, RoutedEventArgs e) => _vm.RequestExitApp(_exitApp);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);
}
