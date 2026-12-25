using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows.Threading;
using NetLockWin.App.Services;
using NetLockWin.Core;

namespace NetLockWin.App.ViewModels;

public enum WifiFilterOption
{
    All,
    Allow,
    Block
}

public enum ActiveDrawer
{
    None,
    Settings,
    Logs
}

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly ConfigStore _store;
    private readonly DispatcherTimer _pollTimer;
    private readonly bool _isDemoMode;
    private int _pollTick;
    private ProtectionUiState _previousUiState = ProtectionUiState.Off;
    private bool _didAlertLockdown;
    private bool _lastWatchdogVpnEdge;
    private readonly ConsecutiveConditionDebouncer _watchdogDebouncer = new(requiredConsecutiveHits: 3);
    private DateTime _lastWatchdogAlertAt = DateTime.MinValue;
    private DateTime _manualSwitchGraceUntil = DateTime.MinValue;
    private List<string> _cachedProfiles = new();
    private string _lastNetworkSignature = string.Empty;
    private string _lastStatusSignature = string.Empty;

    private GuardConfig _config;
    private RuntimeStatus _status;
    private WifiState _currentWifi = new();
    private VpnState _vpnState = new();
    private WifiFilterOption _filter = WifiFilterOption.All;
    private string _searchQuery = string.Empty;
    private ActiveDrawer _activeDrawer = ActiveDrawer.None;
    private string? _toastMessage;
    private string _customDnsText = "223.5.5.5, 1.1.1.1";
    private bool _isQuittingVpn;
    private string? _connectingWifiSsid;
    private bool _flyoutShowingWifiPicker;
    private string? _flyoutInlineMessage;
    private bool _isDarkTheme;

    public event PropertyChangedEventHandler? PropertyChanged;
    public event Action? StateVisualChanged;
    public event Action? NetworkListsChanged;
    public event Action? LockdownPopupRequested;
    public event Action<string, string, Action, Action?>? WatchdogAlertRequested;

    public ObservableCollection<WifiNetworkItem> FilteredNetworks { get; } = new();
    public ObservableCollection<WifiNetworkItem> AllowedPickerNetworks { get; } = new();
    public ObservableCollection<WifiNetworkItem> OtherPickerNetworks { get; } = new();
    public ObservableCollection<AuditRecord> AuditRecords { get; } = new();

    public MainViewModel(ConfigStore? store = null, ProtectionUiState? demoState = null, bool? forceDark = null)
    {
        _store = store ?? new ConfigStore();
        _config = _store.LoadConfig();
        _customDnsText = string.Join(", ", _config.LockedDns);
        _status = _store.LoadStatus() ?? new RuntimeStatus { Running = false, PfMode = "OFF" };
        _isDarkTheme = forceDark ?? ThemeHelper.ResolveIsDark(_config.Appearance);

        _pollTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        _pollTimer.Tick += (_, _) => OnPollTick();

        if (demoState.HasValue)
        {
            _isDemoMode = true;
            ApplyDemoState(demoState.Value, forceDark);
        }
        else
        {
            RefreshAll(initial: true);
            _pollTimer.Start();
        }
    }

    public GuardConfig Config => _config;
    public RuntimeStatus Status => _status;
    public bool IsDemoMode => _isDemoMode;

    public bool IsDarkTheme
    {
        get => _isDarkTheme;
        private set
        {
            if (_isDarkTheme != value)
            {
                _isDarkTheme = value;
                OnPropertyChanged();
                StateVisualChanged?.Invoke();
                NetworkListsChanged?.Invoke();
            }
        }
    }

    public ProtectionUiState UiState => GuardStateMachine.DeriveUiState(_status);

    public bool IsMasterSwitchOn => _isDemoMode ? UiState != ProtectionUiState.Off : (_config.GuardEnabled && UiState != ProtectionUiState.Off);
    public bool IsAlertState => UiState == ProtectionUiState.Lockdown;

    public WifiFilterOption Filter
    {
        get => _filter;
        set
        {
            if (_filter == value) return;
            _filter = value;
            OnPropertyChanged();
            RebuildNetworkCollections(force: true);
        }
    }

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            var next = value ?? string.Empty;
            if (string.Equals(_searchQuery, next, StringComparison.Ordinal)) return;
            _searchQuery = next;
            OnPropertyChanged();
            RebuildNetworkCollections(force: true);
        }
    }

    public ActiveDrawer ActiveDrawer
    {
        get => _activeDrawer;
        set
        {
            if (_activeDrawer == value) return;
            _activeDrawer = value;
            OnPropertyChanged();
        }
    }

    public string? ToastMessage
    {
        get => _toastMessage;
        private set { _toastMessage = value; OnPropertyChanged(); }
    }

    public string CustomDnsText
    {
        get => _customDnsText;
        set { _customDnsText = value ?? string.Empty; OnPropertyChanged(); }
    }

    public bool IsQuittingVpn
    {
        get => _isQuittingVpn;
        private set { _isQuittingVpn = value; OnPropertyChanged(); }
    }

    public string? ConnectingWifiSsid
    {
        get => _connectingWifiSsid;
        private set { _connectingWifiSsid = value; OnPropertyChanged(); }
    }

    public bool FlyoutShowingWifiPicker
    {
        get => _flyoutShowingWifiPicker;
        set
        {
            if (_flyoutShowingWifiPicker == value) return;
            _flyoutShowingWifiPicker = value;
            OnPropertyChanged();
            StateVisualChanged?.Invoke();
        }
    }

    public string? FlyoutInlineMessage
    {
        get => _flyoutInlineMessage;
        private set { _flyoutInlineMessage = value; OnPropertyChanged(); }
    }

    public string AppVersionText => $"v{NetLockConstants.AppVersion}";

    public string ServiceVersionDisplay
    {
        get
        {
            if (_isDemoMode) return "后台保护运行正常";
            if (!_status.Running) return "后台守护未开启";
            if (!string.IsNullOrEmpty(_status.DaemonVersion) && _status.DaemonVersion != NetLockConstants.ServiceVersion)
            {
                return "后台守护待同步，开关一次保护即可完成更新";
            }
            return "后台保护运行正常";
        }
    }

    private WiredAdapterInfo? ActiveWiredAdapter
    {
        get
        {
            var adapters = _currentWifi.WiredAdapters.Count > 0
                ? _currentWifi.WiredAdapters
                : (_status.WiredAdapters ?? new List<WiredAdapterInfo>());
            var active = adapters.Where(w => w.LinkUp && (w.HasDefaultRoute || !string.IsNullOrWhiteSpace(w.RouterIp))).ToList();
            if (active.Count == 0) return null;
            var prim = _currentWifi.PrimaryInterface ?? _status.PrimaryInterface;
            return active.FirstOrDefault(w => string.Equals(w.InterfaceName, prim, StringComparison.OrdinalIgnoreCase) || w.HasDefaultRoute)
                ?? active[0];
        }
    }

    public bool IsActiveWired
    {
        get
        {
            if (_status.ActiveIsWired == true) return true;
            var w = ActiveWiredAdapter;
            if (w is not null)
            {
                var prim = _currentWifi.PrimaryInterface ?? _status.PrimaryInterface;
                if (string.Equals(prim, w.InterfaceName, StringComparison.OrdinalIgnoreCase) || !_currentWifi.LinkUp)
                {
                    return true;
                }
            }
            return false;
        }
    }

    public string CurrentNetworkDisplayName
    {
        get
        {
            var w = ActiveWiredAdapter;
            if (w is not null && IsActiveWired) return w.Name;
            if (!string.IsNullOrWhiteSpace(_status.ActiveNetworkName)) return _status.ActiveNetworkName!;
            if (!string.IsNullOrWhiteSpace(_currentWifi.Ssid)) return _currentWifi.Ssid!;
            if (!string.IsNullOrWhiteSpace(_status.MatchedNetworkName)) return _status.MatchedNetworkName!;
            if (!string.IsNullOrWhiteSpace(_status.Ssid)) return _status.Ssid!;
            return "当前未识别网络";
        }
    }

    public string TrayWifiTitle
    {
        get
        {
            var w = ActiveWiredAdapter;
            if (w is not null && IsActiveWired) return w.Name;
            if (!string.IsNullOrWhiteSpace(_status.ActiveNetworkName)) return _status.ActiveNetworkName!;
            if (!string.IsNullOrWhiteSpace(_currentWifi.Ssid)) return _currentWifi.Ssid!;
            if (!string.IsNullOrWhiteSpace(_status.MatchedNetworkName)) return _status.MatchedNetworkName!;
            if (!string.IsNullOrWhiteSpace(_status.Ssid)) return _status.Ssid!;
            if (!string.IsNullOrWhiteSpace(_currentWifi.RouterIp ?? _status.RouterIp))
                return $"未知网络 ({_currentWifi.RouterIp ?? _status.RouterIp})";
            return "未连接";
        }
    }

    public string TrayStatusSubtitle => UiState switch
    {
        ProtectionUiState.Trusted => "防跳网保护已开启",
        ProtectionUiState.Lockdown => (_status.VpnActive == false ? "已断开" : "已拦截"),
        ProtectionUiState.Standby => "待命中 · 正常放行",
        _ => "防跳网保护已关闭"
    };

    public string StatusTitle => UiState switch
    {
        ProtectionUiState.Off => "防跳网保护未开启",
        ProtectionUiState.Standby => "待命中 · 当前未开 VPN，正常上网",
        ProtectionUiState.Trusted => "已开启保护，防止误切未允许网络",
        ProtectionUiState.Lockdown => "已暂停联网，防止走未允许网络",
        _ => "防跳网保护未开启"
    };

    public string StatusSubtitle => UiState switch
    {
        ProtectionUiState.Off => "打开右侧开关后，一旦使用 VPN 就会自动保护",
        ProtectionUiState.Standby => $"正在使用「{CurrentNetworkDisplayName}」；一旦检测到开启 VPN，将自动保护",
        ProtectionUiState.Trusted => $"当前正在用「{CurrentNetworkDisplayName}」配合 VPN 安全上网",
        ProtectionUiState.Lockdown => string.IsNullOrWhiteSpace(_status.WifiReason)
            ? "当前网络不在允许名单，已暂停联网防止泄漏"
            : _status.WifiReason!,
        _ => string.Empty
    };

    public string LockdownDetailReason
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(_status.WifiReason))
            {
                return _status.WifiReason!;
            }
            return "当前连接了未允许网络，已暂停全部外网连接";
        }
    }

    public string? PreferredReconnectSsid => GuardStateMachine.ResolvePreferredReconnectSsid(_config, _status);

    public string ReconnectButtonText
        => string.IsNullOrWhiteSpace(PreferredReconnectSsid)
            ? "去切换允许的网络"
            : $"切回允许的 {PreferredReconnectSsid}";

    public string? MainReconnectButtonText
        => string.IsNullOrWhiteSpace(PreferredReconnectSsid)
            ? null
            : $"切回 {PreferredReconnectSsid}";

    public string WifiSummaryText
    {
        get
        {
            int total = _cachedProfiles.Count;
            if (_config.AllowedSsids.Count == 0)
            {
                return total == 0
                    ? "允许：暂未选择"
                    : $"允许：暂未选择 · 拦截：全部 {total} 个网络";
            }
            var allowedDesc = string.Join("、", _config.AllowedSsids.Take(2));
            if (_config.AllowedSsids.Count > 2) allowedDesc += $" 等 {_config.AllowedSsids.Count} 个";
            int rest = Math.Max(0, total - _config.AllowedSsids.Count);
            return $"允许：{allowedDesc} · 拦截：其余 {rest} 个";
        }
    }

    public void RefreshTheme()
    {
        IsDarkTheme = ThemeHelper.ResolveIsDark(_config.Appearance);
    }

    public void RefreshAll(bool initial = false)
    {
        if (_isDemoMode) return;
        RefreshStatusQuickly();
        RefreshNetworkLists();
        RefreshAuditLogs();
        if (initial)
        {
            RefreshTheme();
        }
    }

    private void OnPollTick()
    {
        if (_isDemoMode) return;
        _pollTick++;

        if (_store.TryReloadIfChangedExternally(out var extCfg) && extCfg is not null)
        {
            _config = extCfg;
            _customDnsText = string.Join(", ", _config.LockedDns);
            RefreshTheme();
            RebuildNetworkCollections(force: false);
            RaiseAllComputedIfChanged(force: true);
        }

        RefreshStatusQuickly();

        if (_pollTick % 6 == 0)
        {
            RefreshNetworkLists();
        }
        if (_pollTick % 6 == 0 && ActiveDrawer == ActiveDrawer.Logs)
        {
            RefreshAuditLogs();
        }
    }

    private void RefreshStatusQuickly()
    {
        var loaded = _store.LoadStatus();
        if (loaded is not null)
        {
            _status = loaded;
        }
        else if (!File.Exists(_store.StatusPath))
        {
            _status = new RuntimeStatus { Running = false, PfMode = "OFF" };
        }
        _vpnState = LocalProbe.GetVpnQuickState(_config);

        var curUi = UiState;
        if (curUi != _previousUiState)
        {
            if (curUi == ProtectionUiState.Lockdown && !_didAlertLockdown)
            {
                _didAlertLockdown = true;
                ToastService.ShowStatusNotification(
                    "已暂停联网，防止走未允许网络",
                    LockdownDetailReason,
                    isUrgent: true);
                LockdownPopupRequested?.Invoke();
            }
            else if (curUi == ProtectionUiState.Trusted && _previousUiState == ProtectionUiState.Lockdown)
            {
                _didAlertLockdown = false;
                ToastService.ShowStatusNotification(
                    "已恢复安全联网",
                    $"当前使用「{CurrentNetworkDisplayName}」配合 VPN 保护中",
                    isUrgent: false);
            }
            else if (curUi is ProtectionUiState.Standby or ProtectionUiState.Off)
            {
                _didAlertLockdown = false;
            }

            _previousUiState = curUi;
        }

        CheckWatchdogCondition();
        RaiseAllComputedIfChanged(force: false);
    }

    public void RefreshNetworkLists()
    {
        if (_isDemoMode) return;
        _currentWifi = LocalProbe.GetCurrentWifiSnapshot(_config.WifiIface, _config.ServiceName);
        var saved = LocalProbe.GetSavedWifiProfiles();
        var merged = new List<string>();
        var liveWired = _currentWifi.WiredAdapters.Count > 0
            ? _currentWifi.WiredAdapters
            : (_status.WiredAdapters ?? new List<WiredAdapterInfo>());

        foreach (var w in liveWired.Where(x => x.LinkUp))
        {
            if (!merged.Contains(w.Name, StringComparer.Ordinal)) merged.Add(w.Name);
        }
        if (!string.IsNullOrWhiteSpace(_currentWifi.Ssid) && !merged.Contains(_currentWifi.Ssid!, StringComparer.Ordinal))
        {
            merged.Add(_currentWifi.Ssid!);
        }
        if (!string.IsNullOrWhiteSpace(_status.Ssid) && !merged.Contains(_status.Ssid!, StringComparer.Ordinal))
        {
            merged.Add(_status.Ssid!);
        }
        foreach (var s in _config.AllowedSsids.Concat(_config.BlockedSsids).Concat(_config.KnownWiredNetworks))
        {
            if (!merged.Contains(s, StringComparer.Ordinal)) merged.Add(s);
        }
        foreach (var w in liveWired)
        {
            if (!merged.Contains(w.Name, StringComparer.Ordinal)) merged.Add(w.Name);
        }
        foreach (var s in saved)
        {
            if (!merged.Contains(s, StringComparer.Ordinal)) merged.Add(s);
        }
        _cachedProfiles = merged;
        RebuildNetworkCollections(force: false);
        RaiseAllComputedIfChanged(force: false);
    }

    public void RefreshAuditLogs()
    {
        if (_isDemoMode) return;
        var fresh = _store.LoadAuditRecords(150);
        if (fresh.Count == AuditRecords.Count
            && fresh.FirstOrDefault()?.Ts == AuditRecords.FirstOrDefault()?.Ts
            && fresh.FirstOrDefault()?.Message == AuditRecords.FirstOrDefault()?.Message)
        {
            return;
        }
        AuditRecords.Clear();
        foreach (var rec in fresh)
        {
            AuditRecords.Add(rec);
        }
    }

    private void RebuildNetworkCollections(bool force)
    {
        var allowedSet = new HashSet<string>(_config.AllowedSsids, StringComparer.Ordinal);
        var blockedSet = new HashSet<string>(_config.BlockedSsids, StringComparer.Ordinal);
        var liveWired = _currentWifi.WiredAdapters.Count > 0
            ? _currentWifi.WiredAdapters
            : (_status.WiredAdapters ?? new List<WiredAdapterInfo>());
        var wiredByName = new Dictionary<string, WiredAdapterInfo>(StringComparer.Ordinal);
        foreach (var w in liveWired)
        {
            wiredByName.TryAdd(w.Name, w);
        }
        var wiredNames = new HashSet<string>(_config.KnownWiredNetworks, StringComparer.Ordinal);
        foreach (var w in liveWired) wiredNames.Add(w.Name);

        var curSsid = !string.IsNullOrWhiteSpace(_currentWifi.Ssid)
            ? _currentWifi.Ssid!
            : (!string.IsNullOrWhiteSpace(_status.Ssid) ? _status.Ssid! : (_status.MatchedNetworkName ?? string.Empty));
        var q = _searchQuery.Trim();

        string sig = string.Join("|",
            _filter,
            q,
            curSsid,
            string.Join(",", liveWired.Select(w => $"{w.Name}:{w.LinkUp}:{w.HasDefaultRoute}")),
            string.Join(",", _cachedProfiles),
            string.Join(",", _config.AllowedSsids),
            string.Join(",", _config.BlockedSsids),
            string.Join(",", _config.KnownWiredNetworks));

        if (!force && string.Equals(sig, _lastNetworkSignature, StringComparison.Ordinal))
        {
            return;
        }
        _lastNetworkSignature = sig;

        var allItems = new List<WifiNetworkItem>();
        foreach (var ssid in _cachedProfiles)
        {
            WifiRule rule = allowedSet.Contains(ssid)
                ? WifiRule.Allow
                : (blockedSet.Contains(ssid) ? WifiRule.Block : WifiRule.None);
            bool hasFp = _config.TrustedFingerprints.ContainsKey(ssid) || _config.BlockedFingerprints.ContainsKey(ssid);
            bool isWired = wiredNames.Contains(ssid);
            if (isWired)
            {
                wiredByName.TryGetValue(ssid, out var adapter);
                bool connected = adapter?.LinkUp == true;
                bool isCur = connected && (
                    adapter?.HasDefaultRoute == true
                    || !string.IsNullOrWhiteSpace(adapter?.RouterIp)
                    || (_status.ActiveIsWired == true && string.Equals(_status.ActiveNetworkName, ssid, StringComparison.Ordinal)));
                string sub = connected
                    ? (string.IsNullOrWhiteSpace(adapter?.HardwareName) ? $"USB / 有线 · {adapter?.InterfaceName}" : $"USB / 有线 · {adapter!.HardwareName}")
                    : "USB / 有线 · 未插入";
                allItems.Add(new WifiNetworkItem(ssid, rule, isCur, hasFp, IsWired: true, IsConnected: connected, HardwareSubtitle: sub));
            }
            else
            {
                bool isCur = !string.IsNullOrWhiteSpace(curSsid) && string.Equals(curSsid, ssid, StringComparison.Ordinal);
                allItems.Add(new WifiNetworkItem(ssid, rule, isCur, hasFp, IsWired: false, IsConnected: isCur));
            }
        }

        FilteredNetworks.Clear();
        foreach (var item in allItems)
        {
            if (_filter == WifiFilterOption.Allow && item.Rule != WifiRule.Allow) continue;
            if (_filter == WifiFilterOption.Block && item.Rule != WifiRule.Block) continue;
            if (!string.IsNullOrEmpty(q) && !item.Ssid.Contains(q, StringComparison.OrdinalIgnoreCase)) continue;
            FilteredNetworks.Add(item);
        }

        AllowedPickerNetworks.Clear();
        OtherPickerNetworks.Clear();
        foreach (var item in allItems)
        {
            if (item.Rule == WifiRule.Allow) AllowedPickerNetworks.Add(item);
            else OtherPickerNetworks.Add(item);
        }

        OnPropertyChanged(nameof(WifiSummaryText));
        NetworkListsChanged?.Invoke();
    }

    public void ToggleMasterSwitch()
    {
        if (_isDemoMode)
        {
            var next = IsMasterSwitchOn ? ProtectionUiState.Off : ProtectionUiState.Trusted;
            ApplyDemoState(next, _isDarkTheme);
            return;
        }

        if (IsMasterSwitchOn)
        {
            TurnOffGuardAndRestore(isRestoreDefaults: false);
        }
        else
        {
            _config.GuardEnabled = true;
            _store.SaveConfig(_config);
            ShowToast("已开启防跳网防泄漏保护");
            RefreshStatusQuickly();
        }
    }

    public void TurnOffGuardAndRestore(bool isRestoreDefaults)
    {
        if (_isDemoMode)
        {
            ApplyDemoState(ProtectionUiState.Off, _isDarkTheme);
            return;
        }

        var vpn = LocalProbe.GetVpnQuickState(_config);
        if (vpn.Active || _status.VpnActive == true)
        {
            string title = isRestoreDefaults ? "恢复默认设置前需要关闭 VPN" : "关闭保护前需要关闭 VPN";
            string body = "检测到 VPN 仍在运行。为防止关闭保护后流量误入未允许网络（如公司网、校园网或公共 Wi-Fi）导致泄漏，需要先退出当前 VPN 再恢复默认网络。\n\n是否退出当前 VPN 并继续？";
            WatchdogAlertRequested?.Invoke(
                title,
                body,
                () =>
                {
                    _config.GuardEnabled = false;
                    _store.SaveConfig(_config);
                    _store.SendQuitVpnSignal();
                    _store.SendRestoreSignal();
                    ShowToast(isRestoreDefaults ? "已退出 VPN 并恢复电脑默认网络" : "已退出 VPN 并关闭防跳网保护");
                    RefreshStatusQuickly();
                },
                null);
            return;
        }

        _config.GuardEnabled = false;
        _store.SaveConfig(_config);
        _store.SendRestoreSignal();
        ShowToast(isRestoreDefaults ? "已关闭保护并还原电脑默认上网设置，不删 Wi-Fi 名单" : "已关闭防跳网保护");
        RefreshStatusQuickly();
    }

    public void RequestExitApp(Action performExit)
    {
        if (_isDemoMode)
        {
            performExit();
            return;
        }

        var vpn = LocalProbe.GetVpnQuickState(_config);
        if (vpn.Active || _status.VpnActive == true)
        {
            WatchdogAlertRequested?.Invoke(
                "退出 NetLock 前是否同时关闭 VPN？",
                "检测到当前 VPN 仍在运行。如果直接退出 NetLock 且继续开着 VPN，后台会继续防止流量泄漏。\n\n建议选择「退出并关闭 VPN」，安全恢复普通上网。",
                () =>
                {
                    _store.SendQuitVpnSignal();
                    performExit();
                },
                null);
            return;
        }

        performExit();
    }

    public void QuitVpnNow()
    {
        if (_isDemoMode)
        {
            ApplyDemoState(ProtectionUiState.Standby, _isDarkTheme);
            ShowFlyoutInline("已退出 VPN，恢复正常上网");
            return;
        }

        IsQuittingVpn = true;
        StateVisualChanged?.Invoke();
        _store.SendQuitVpnSignal();
        ShowFlyoutInline("正在退出 VPN 并恢复普通上网...");
        Task.Run(async () =>
        {
            await Task.Delay(1200);
            System.Windows.Application.Current?.Dispatcher.Invoke(() =>
            {
                IsQuittingVpn = false;
                StateVisualChanged?.Invoke();
                RefreshStatusQuickly();
            });
        });
    }

    public void SetWifiAllowed(string ssid, bool allowed)
    {
        SetWifiRule(ssid, allowed ? WifiRule.Allow : WifiRule.Block);
    }

    public void SetWifiRule(string ssid, WifiRule rule)
    {
        if (string.IsNullOrWhiteSpace(ssid)) return;
        var liveWired = _currentWifi.WiredAdapters.Count > 0
            ? _currentWifi.WiredAdapters
            : (_status.WiredAdapters ?? new List<WiredAdapterInfo>());
        var wiredAdapter = liveWired.FirstOrDefault(w => string.Equals(w.Name, ssid, StringComparison.Ordinal));
        bool isWiredDevice = wiredAdapter is not null
            || _config.KnownWiredNetworks.Contains(ssid, StringComparer.Ordinal)
            || FilteredNetworks.Any(n => n.IsWired && string.Equals(n.Ssid, ssid, StringComparison.Ordinal));

        string? curName = isWiredDevice ? (wiredAdapter?.LinkUp == true ? wiredAdapter.Name : null) : (_currentWifi.Ssid ?? _status.Ssid);
        string? curIp = isWiredDevice ? wiredAdapter?.RouterIp : (_currentWifi.RouterIp ?? _status.RouterIp);
        string? curMac = isWiredDevice ? wiredAdapter?.RouterMac : (_currentWifi.RouterMac ?? _status.RouterMac);

        if (_isDemoMode)
        {
            GuardStateMachine.ApplyWifiRule(_config, ssid, rule, curName, curIp, curMac, isWiredDevice);
            RebuildNetworkCollections(force: true);
            RaiseAllComputedIfChanged(force: true);
            ShowFlyoutInline(rule == WifiRule.Allow ? $"已将「{ssid}」设为允许" : $"已将「{ssid}」移出允许名单");
            return;
        }

        GuardStateMachine.ApplyWifiRule(_config, ssid, rule, curName, curIp, curMac, isWiredDevice);

        _config = _store.SaveConfigPreservingExternalGuard(_config, preserveExternalGuard: true);
        if (rule == WifiRule.Allow && _config.GuardEnabled
            && (_status.PfMode is "LOCKDOWN" or "RECONNECT_PROBE")
            && string.IsNullOrWhiteSpace(curIp))
        {
            _store.SendReconnectSignal("PROBE_ONLY");
        }
        RebuildNetworkCollections(force: true);
        RaiseAllComputedIfChanged(force: true);

        string msg = rule switch
        {
            WifiRule.Allow => isWiredDevice ? $"已将有线/USB 网络「{ssid}」设为允许并绑定指纹" : $"已允许连接「{ssid}」",
            WifiRule.Block => $"已拦截「{ssid}」",
            _ => $"已将「{ssid}」移出允许名单"
        };
        ShowToast(msg);
        ShowFlyoutInline(msg);
    }

    public void ConnectToWifi(string ssid)
    {
        if (string.IsNullOrWhiteSpace(ssid)) return;
        if (_isDemoMode)
        {
            _currentWifi = _currentWifi with { Ssid = ssid };
            ApplyDemoState(ProtectionUiState.Trusted, _isDarkTheme);
            ShowFlyoutInline($"已切换到允许网络「{ssid}」");
            FlyoutShowingWifiPicker = false;
            return;
        }

        _manualSwitchGraceUntil = DateTime.UtcNow.AddSeconds(8);
        ConnectingWifiSsid = ssid;
        _store.SendReconnectSignal(ssid);
        ShowFlyoutInline($"正在免密切换到「{ssid}」...");

        Task.Run(async () =>
        {
            for (int i = 0; i < 12; i++)
            {
                await Task.Delay(350);
                var tok = _store.ReadReconnectResult();
                if (!string.IsNullOrEmpty(tok))
                {
                    System.Windows.Application.Current?.Dispatcher.Invoke(() =>
                    {
                        ConnectingWifiSsid = null;
                        if (tok == "OK")
                        {
                            ShowFlyoutInline($"已连接到「{ssid}」");
                            FlyoutShowingWifiPicker = false;
                        }
                        else if (tok == "NOT_FOUND")
                        {
                            ShowFlyoutInline($"未找到系统已保存的「{ssid}」配置");
                        }
                        else
                        {
                            ShowFlyoutInline($"切换失败：{tok}");
                        }
                        RefreshAll();
                    });
                    return;
                }
            }
            System.Windows.Application.Current?.Dispatcher.Invoke(() =>
            {
                ConnectingWifiSsid = null;
                RefreshAll();
            });
        });
    }

    public void ReconnectAllowedOrOpenPicker()
    {
        var target = PreferredReconnectSsid;
        if (!string.IsNullOrWhiteSpace(target))
        {
            ConnectToWifi(target);
        }
        else
        {
            FlyoutShowingWifiPicker = true;
        }
    }

    public void SaveSettings()
    {
        if (_config.DnsMode == DnsPresetModes.Custom)
        {
            var parsed = GuardStateMachine.ParseCustomDns(_customDnsText);
            if (parsed.Count > 0)
            {
                _config.LockedDns = parsed;
            }
        }
        _config = _store.SaveConfigPreservingExternalGuard(_config, preserveExternalGuard: true);
        RefreshTheme();
        RaiseAllComputedIfChanged(force: true);
    }

    public void SetLaunchAtBoot(bool enabled)
    {
        _config.LaunchAtBoot = enabled;
        _ = StartupManager.Sync(enabled);
        SaveSettings();
        ShowToast(enabled ? "已开启开机静默常驻托盘" : "已关闭开机自启");
    }

    public bool ExportAuditLogs(string targetFilePath)
    {
        try
        {
            var lines = AuditRecords.Select(r => $"[{r.Ts}] [{r.Level}] {r.Message}");
            File.WriteAllLines(targetFilePath, lines);
            ShowToast("安全记录导出成功");
            return true;
        }
        catch
        {
            ShowToast("安全记录导出失败");
            return false;
        }
    }

    private void CheckWatchdogCondition()
    {
        if (!_config.WarnVpnWithoutGuard) return;
        if (!_vpnState.Active)
        {
            _lastWatchdogVpnEdge = false;
            _watchdogDebouncer.Reset();
            return;
        }
        if (_config.GuardEnabled)
        {
            _lastWatchdogVpnEdge = true;
            _watchdogDebouncer.Reset();
            return;
        }

        if (!_watchdogDebouncer.Record(true)) return;

        bool isNewEdge = !_lastWatchdogVpnEdge;
        _lastWatchdogVpnEdge = true;
        if (!isNewEdge && (DateTime.UtcNow - _lastWatchdogAlertAt).TotalSeconds < 35) return;
        _lastWatchdogAlertAt = DateTime.UtcNow;

        bool serviceLocked = _status.Running
            && string.Equals(_status.PfMode, "LOCKDOWN", StringComparison.OrdinalIgnoreCase);

        string title = serviceLocked
            ? "已切断联网：请先开启 NetLock 防跳网保护"
            : "安全提醒：请先开启 NetLock 防跳网保护";
        string body = serviceLocked
            ? "检测到 VPN 已启动，但 NetLock 防跳网保护当前处于关闭状态。\n\n为防止 VPN 流量误入未允许网络（如公司网、校园网或公共 Wi-Fi）导致泄漏，系统已第一时间切断全部外网连接。请立即开启保护，或关闭当前 VPN 恢复普通上网。"
            : "检测到 VPN 已启动，但 NetLock 防跳网保护当前处于关闭状态。\n\n为防止 VPN 流量误入未允许网络（如公司网、校园网或公共 Wi-Fi）导致泄漏，请开启保护，或关闭当前 VPN 恢复普通上网。";

        WatchdogAlertRequested?.Invoke(
            title,
            body,
            () =>
            {
                _config.GuardEnabled = true;
                _store.SaveConfig(_config);
                _watchdogDebouncer.Reset();
                RefreshStatusQuickly();
            },
            () =>
            {
                _store.SendQuitVpnSignal();
                _lastWatchdogVpnEdge = false;
                _watchdogDebouncer.Reset();
                RefreshStatusQuickly();
            });
    }

    public void ShowToast(string message)
    {
        ToastMessage = message;
        Task.Run(async () =>
        {
            await Task.Delay(2600);
            System.Windows.Application.Current?.Dispatcher.Invoke(() =>
            {
                if (ToastMessage == message) ToastMessage = null;
            });
        });
    }

    public void ShowFlyoutInline(string message)
    {
        FlyoutInlineMessage = message;
        Task.Run(async () =>
        {
            await Task.Delay(2800);
            System.Windows.Application.Current?.Dispatcher.Invoke(() =>
            {
                if (FlyoutInlineMessage == message) FlyoutInlineMessage = null;
            });
        });
    }

    public void ApplyDemoState(ProtectionUiState state, bool? dark = null)
    {
        if (dark.HasValue) IsDarkTheme = dark.Value;
        _config = GuardConfig.MakeDefault("WLAN", "WLAN");
        _config.GuardEnabled = state != ProtectionUiState.Off;
        _config.AllowedSsids = new List<string> { "MyRouter_5G", "Personal-Hotspot" };
        _config.BlockedSsids = new List<string> { "Corp-WiFi", "Campus-5G" };
        _config.LastTrustedSsid = "MyRouter_5G";
        _cachedProfiles = new List<string> { "MyRouter_5G", "Personal-Hotspot", "Corp-WiFi", "Campus-5G", "Guest-WiFi" };

        if (state == ProtectionUiState.Lockdown)
        {
            _currentWifi = new WifiState { LinkUp = true, Ssid = "Corp-WiFi", RouterIp = "172.18.0.1", RouterMac = "02:00:00:00:00:02" };
            _vpnState = new VpnState { Active = true, Summary = "TUN/VPN=Mihomo | ProxyPort=7897" };
            _status = new RuntimeStatus
            {
                Running = true,
                DaemonVersion = NetLockConstants.ServiceVersion,
                PfMode = "LOCKDOWN",
                WifiOk = false,
                WifiReason = "命中禁止 Wi-Fi (Corp-WiFi)，已切断全部外网防止泄漏",
                VpnActive = true,
                Ssid = "Corp-WiFi",
                LastTrustedSsid = "MyRouter_5G",
                UpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
            };
        }
        else if (state == ProtectionUiState.Trusted)
        {
            _currentWifi = new WifiState { LinkUp = true, Ssid = "MyRouter_5G", RouterIp = "192.168.0.1", RouterMac = "02:00:00:00:00:01" };
            _vpnState = new VpnState { Active = true, Summary = "TUN/VPN=Mihomo | ProxyPort=7897" };
            _status = new RuntimeStatus
            {
                Running = true,
                DaemonVersion = NetLockConstants.ServiceVersion,
                PfMode = "TRUSTED",
                WifiOk = true,
                WifiReason = "已验证允许的 Wi-Fi (MyRouter_5G)",
                VpnActive = true,
                Ssid = "MyRouter_5G",
                MatchedNetworkName = "MyRouter_5G",
                LastTrustedSsid = "MyRouter_5G",
                UpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
            };
        }
        else if (state == ProtectionUiState.Standby)
        {
            _currentWifi = new WifiState { LinkUp = true, Ssid = "MyRouter_5G", RouterIp = "192.168.0.1" };
            _vpnState = new VpnState { Active = false };
            _status = new RuntimeStatus
            {
                Running = true,
                DaemonVersion = NetLockConstants.ServiceVersion,
                PfMode = "STANDBY",
                WifiOk = true,
                VpnActive = false,
                Ssid = "MyRouter_5G",
                MatchedNetworkName = "MyRouter_5G",
                LastTrustedSsid = "MyRouter_5G",
                UpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
            };
        }
        else
        {
            _currentWifi = new WifiState { LinkUp = true, Ssid = "MyRouter_5G" };
            _vpnState = new VpnState { Active = false };
            _status = new RuntimeStatus { Running = false, PfMode = "OFF" };
        }

        AuditRecords.Clear();
        AuditRecords.Add(new AuditRecord("2026-12-18 00:45:12", "alert", "命中禁止 Wi-Fi (Corp-WiFi)，已切断全部外网防泄漏"));
        AuditRecords.Add(new AuditRecord("2026-12-18 00:43:08", "info", "已验证允许的 Wi-Fi (MyRouter_5G)，进入安全保护"));
        AuditRecords.Add(new AuditRecord("2026-12-18 00:40:01", "info", "NetLock 后台防护服务已启动"));

        RebuildNetworkCollections(force: true);
        RaiseAllComputedIfChanged(force: true);
    }

    private void RaiseAllComputedIfChanged(bool force)
    {
        string sig = string.Join("|",
            _status.Running,
            _status.DaemonVersion ?? "",
            _status.PfMode,
            _status.WifiOk,
            _status.WifiReason ?? "",
            _status.VpnActive,
            _status.Ssid ?? "",
            _status.MatchedNetworkName ?? "",
            _status.LastTrustedSsid ?? "",
            _config.GuardEnabled,
            _vpnState.Active,
            _currentWifi.Ssid ?? "",
            _currentWifi.RouterIp ?? "",
            PreferredReconnectSsid ?? "",
            _cachedProfiles.Count,
            _config.AllowedSsids.Count);

        if (!force && string.Equals(sig, _lastStatusSignature, StringComparison.Ordinal))
        {
            return;
        }
        _lastStatusSignature = sig;

        OnPropertyChanged(nameof(UiState));
        OnPropertyChanged(nameof(IsMasterSwitchOn));
        OnPropertyChanged(nameof(IsAlertState));
        OnPropertyChanged(nameof(CurrentNetworkDisplayName));
        OnPropertyChanged(nameof(TrayWifiTitle));
        OnPropertyChanged(nameof(TrayStatusSubtitle));
        OnPropertyChanged(nameof(StatusTitle));
        OnPropertyChanged(nameof(StatusSubtitle));
        OnPropertyChanged(nameof(LockdownDetailReason));
        OnPropertyChanged(nameof(PreferredReconnectSsid));
        OnPropertyChanged(nameof(ReconnectButtonText));
        OnPropertyChanged(nameof(MainReconnectButtonText));
        OnPropertyChanged(nameof(ServiceVersionDisplay));
        OnPropertyChanged(nameof(WifiSummaryText));
        StateVisualChanged?.Invoke();
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
