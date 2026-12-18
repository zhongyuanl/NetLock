// [Decision: D-UI-01 | Pitfall: P-UI-01]

import NetLockCore
import SwiftUI

public struct MainWindowView: View {
    @Bindable public var vm: NetLockViewModel
    @Environment(\.colorScheme) private var systemScheme
    @State private var hoveringRestoreHint: Bool

    public init(vm: NetLockViewModel, initialHoverRestoreHint: Bool = false) {
        self.vm = vm
        _hoveringRestoreHint = State(initialValue: initialHoverRestoreHint)
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Color(nsColor: .windowBackgroundColor)
                .ignoresSafeArea()

            VStack(spacing: 0) {
                headerBar

                ZStack {
                    mainContent
                        .opacity(vm.activeDrawer == .none ? 1 : 0)
                        .allowsHitTesting(vm.activeDrawer == .none)

                    if vm.activeDrawer == .settings {
                        settingsDrawer
                            .transition(.move(edge: .trailing).combined(with: .opacity))
                    } else if vm.activeDrawer == .logs {
                        logsDrawer
                            .transition(.move(edge: .trailing).combined(with: .opacity))
                    }
                }
                .animation(.easeInOut(duration: 0.18), value: vm.activeDrawer)
            }

            if hoveringRestoreHint && vm.activeDrawer == .none {
                restoreHintTooltip
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomTrailing)
                    .padding(.trailing, 22)
                    .padding(.bottom, 44)
                    .allowsHitTesting(false)
                    .transition(.opacity)
            }

            if let toast = vm.toastMessage {
                Text(toast)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(Capsule().fill(Color.black.opacity(0.84)))
                    .padding(.bottom, 44)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .frame(minWidth: 680, idealWidth: 680, minHeight: 600, idealHeight: 600)
        .preferredColorScheme(vm.preferredColorScheme)
        .onAppear {
            vm.requestLocationPermissionIfNeeded()
        }
        .sheet(isPresented: $vm.showingBatchWifiPasswordSheet) {
            batchWifiPasswordSheet
        }
    }

    private var headerBar: some View {
        HStack {
            Spacer()
            HStack(spacing: 7) {
                NetLockLogoView(size: 18)
                Text("NetLock")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.primary)
            }
            Spacer()
        }
        .overlay(alignment: .trailing) {
            if vm.activeDrawer == .none {
                Button {
                    vm.activeDrawer = .settings
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("保护细节与高级设置")
                .padding(.trailing, 14)
            }
        }
        .frame(height: 44)
    }

    private var mainContent: some View {
        VStack(spacing: 16) {
            statusCard
            wifiSection
            footerBar
        }
        .padding(.horizontal, 22)
        .padding(.top, 4)
        .padding(.bottom, 16)
    }

    private var statusCard: some View {
        let isAlert = vm.uiState == .lockdown
        let isTrusted = vm.uiState == .trusted

        let circleBg: Color = isAlert ? .red : (isTrusted ? Color.green.opacity(0.14) : Color.secondary.opacity(0.14))
        let circleFg: Color = isAlert ? .white : (isTrusted ? .green : .secondary)
        let cardBg: Color = isAlert ? Color.red.opacity(0.10) : Color(nsColor: .controlBackgroundColor)
        let cardBorder: Color = isAlert ? Color.red.opacity(0.32) : Color.primary.opacity(0.08)
        let iconName: String = isAlert ? "exclamationmark.shield.fill" : (isTrusted ? "checkmark.shield.fill" : "shield")

        return HStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(circleBg)
                    .frame(width: 44, height: 44)
                Image(systemName: iconName)
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundStyle(circleFg)
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(vm.statusTitle)
                    .font(.system(size: 15, weight: .bold))
                    .foregroundStyle(isAlert ? Color.red : Color.primary)
                    .fixedSize(horizontal: false, vertical: true)
                Text(vm.statusSubtitle)
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 8)

            HStack(spacing: 8) {
                if isAlert && vm.needsFingerprintBinding && vm.canBindCurrentRouter,
                   let unboundSsid = vm.firstUnboundAllowedSsid {
                    Button("绑定当前为 \(unboundSsid)") {
                        vm.bindCurrentRouterToAllowed(ssid: unboundSsid)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .fixedSize(horizontal: true, vertical: false)
                } else if isAlert {
                    if let allowed = vm.preferredReconnectSsid {
                        Button("切回 \(allowed)") {
                            vm.reconnectAllowedWifi()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                    }
                    Button(vm.isQuittingVpn ? "正在退出 VPN..." : "退出 VPN 并上网") {
                        vm.disarmSession()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(vm.isQuittingVpn)
                    .fixedSize(horizontal: true, vertical: false)
                }

                Toggle("", isOn: Binding(
                    get: { vm.isMasterSwitchOn },
                    set: { _ in vm.toggleMasterSwitch() }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .tint(.green)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 16)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(cardBg)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(cardBorder, lineWidth: 1)
        )
    }

    private var wifiSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text("选择哪些网络可以连")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.secondary)

                Spacer()

                HStack(spacing: 2) {
                    ForEach(WifiFilterOption.allCases) { opt in
                        let isSel = vm.filter == opt
                        Button {
                            vm.filter = opt
                        } label: {
                            Text(opt.rawValue)
                                .font(.system(size: 11, weight: isSel ? .semibold : .medium))
                                .foregroundStyle(isSel ? .primary : .secondary)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 3)
                                .background(
                                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                                        .fill(isSel ? Color(nsColor: .controlBackgroundColor) : .clear)
                                )
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(2)
                .background(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(Color.primary.opacity(0.06))
                )

                HStack(spacing: 5) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    TextField("搜索 Wi-Fi 或 USB 设备...", text: $vm.searchQuery)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12))
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .frame(width: 145)
                .background(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .stroke(Color.primary.opacity(0.09), lineWidth: 1)
                )

                Button {
                    vm.refreshAll()
                    vm.showToast("已刷新系统已知网络列表")
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                        .frame(width: 26, height: 26)
                }
                .buttonStyle(.plain)
                .help("刷新列表")
            }

            ScrollView {
                LazyVStack(spacing: 0) {
                    let rows = vm.filteredNetworks
                    if rows.isEmpty {
                        VStack(spacing: 8) {
                            Image(systemName: "wifi.slash")
                                .font(.system(size: 24))
                                .foregroundStyle(.tertiary)
                            Text("没有匹配的已知网络")
                                .font(.system(size: 13))
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 48)
                    } else {
                        ForEach(Array(rows.enumerated()), id: \.element.id) { index, item in
                            wifiRow(item)
                            if index < rows.count - 1 {
                                Divider()
                                    .padding(.leading, 42)
                            }
                        }
                    }
                }
            }
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(Color.primary.opacity(0.08), lineWidth: 1)
            )
        }
    }

    private func wifiRow(_ item: WifiNetworkItem) -> some View {
        let isAllowed = item.rule == .allow
        let iconColor: Color = isAllowed ? .green : .secondary
        let symbolName = item.isWired ? "cable.connector" : "wifi"

        return HStack(spacing: 12) {
            Image(systemName: symbolName)
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(iconColor)
                .frame(width: 18)

            HStack(spacing: 8) {
                Text(item.ssid)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(.primary)
                if item.isWired {
                    Text(item.isConnected ? "USB/有线" : "USB/有线 · 未插入")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.primary.opacity(0.07)))
                }
                if item.isCurrent {
                    Text("当前在用")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(Color.accentColor)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.accentColor.opacity(0.14)))
                }
            }

            Spacer()

            Toggle("", isOn: Binding(
                get: { isAllowed },
                set: { vm.setAllowed(ssid: item.ssid, allowed: $0) }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .tint(.green)
            .controlSize(.small)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var footerBar: some View {
        HStack {
            Text(vm.wifiSummaryText)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer()
            Button {
                vm.restoreDefaults()
            } label: {
                HStack(spacing: 4) {
                    Text("恢复默认")
                    Image(systemName: "questionmark.circle")
                        .font(.system(size: 11))
                }
            }
            .buttonStyle(.plain)
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(Color.accentColor)
            .onHover { hoveringRestoreHint = $0 }
            .help("关闭保护并还原电脑默认上网设置，不删 Wi-Fi 名单")
        }
        .padding(.horizontal, 2)
    }

    private var restoreHintTooltip: some View {
        let isDark = (vm.preferredColorScheme ?? systemScheme) == .dark
        return Text("关闭保护并还原电脑默认上网设置，不删除你勾选的 Wi-Fi 名单；适合遇到异常断网或准备卸载前使用。")
            .font(.system(size: 12, weight: .regular))
            .lineSpacing(3)
            .foregroundStyle(isDark ? Color.primary : Color.black)
            .multilineTextAlignment(.leading)
            .fixedSize(horizontal: false, vertical: true)
            .frame(width: 280, alignment: .leading)
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(isDark ? Color(nsColor: .controlBackgroundColor) : Color.white)
                    .shadow(color: .black.opacity(0.16), radius: 12, x: 0, y: 4)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(Color.primary.opacity(0.14), lineWidth: 1)
            )
    }

    private var batchWifiPasswordSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Image(systemName: "key.fill")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
                Text("一次性预设允许网络的 Wi-Fi 密码")
                    .font(.system(size: 15, weight: .semibold))
                Spacer()
            }

            Text("填写后将采用硬件加密保存在您本机，以后在菜单栏切换任意允许网络、跳网自动回连或更新软件时均可一键直连，不再弹出系统密码框。")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)

            ScrollView {
                VStack(spacing: 10) {
                    ForEach(vm.config.allowedSsids, id: \.self) { ssid in
                        let alreadySaved = vm.hasSavedWifiPassword(for: ssid)
                        HStack(spacing: 12) {
                            HStack(spacing: 6) {
                                Image(systemName: "wifi")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(Color.accentColor)
                                Text(ssid)
                                    .font(.system(size: 13, weight: .medium))
                                    .lineLimit(1)
                            }
                            .frame(width: 150, alignment: .leading)

                            SecureField(
                                alreadySaved ? "已保存（留空保持不变）" : "请输入 Wi-Fi 密码",
                                text: Binding(
                                    get: { vm.batchPasswordInputs[ssid] ?? "" },
                                    set: { vm.batchPasswordInputs[ssid] = $0 }
                                )
                            )
                            .textFieldStyle(.roundedBorder)

                            if alreadySaved {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.system(size: 13))
                                    .foregroundStyle(.green)
                                    .help("已加密保存密码")
                            }
                        }
                    }
                }
                .padding(.vertical, 4)
            }
            .frame(maxHeight: 220)

            HStack {
                Spacer()
                Button("稍后再说") {
                    vm.showingBatchWifiPasswordSheet = false
                }
                .buttonStyle(.bordered)

                Button("全部保存") {
                    vm.saveBatchWifiPasswords()
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 460)
    }

    private var settingsDrawer: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                drawerBackButton(title: "返回") {
                    vm.saveSettings()
                    vm.activeDrawer = .none
                }

                Text("设置")
                    .font(.system(size: 15, weight: .bold))
                Spacer()
            }
            .padding(.horizontal, 22)
            .padding(.top, 4)
            .padding(.bottom, 10)

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {

                drawerLabel("防泄漏")
                drawerCard {
                    drawerToggleRow(
                        title: "唤醒先锁后验",
                        subtitle: "合盖唤醒时防止后台切入未允许网络",
                        isOn: Binding(
                            get: { vm.config.wakeGuard },
                            set: { vm.config.wakeGuard = $0; vm.saveSettings(); vm.showToast("已保存唤醒保护设置") }
                        )
                    )
                    Divider()
                    drawerToggleRow(
                        title: "跳网自动切回",
                        subtitle: "切到拦截网络时自动重连允许的 Wi-Fi",
                        isOn: Binding(
                            get: { vm.config.autoReconnectTrusted },
                            set: { vm.config.autoReconnectTrusted = $0; vm.saveSettings(); vm.showToast("已保存自动切回设置") }
                        )
                    )
                    Divider()
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("防地址篡改")
                                .font(.system(size: 13, weight: .semibold))
                            Text("自动使用可信解析，无需手动填写")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        HStack(spacing: 8) {
                            Picker("", selection: Binding(
                                get: { DnsPresetOption(rawValue: vm.config.dnsMode) ?? .followVpn },
                                set: {
                                    vm.config.dnsMode = $0.rawValue
                                    vm.config.lockDns = ($0 != .followVpn)
                                    vm.saveSettings()
                                    vm.showToast("已更新防地址篡改方案")
                                }
                            )) {
                                ForEach(DnsPresetOption.allCases) { opt in
                                    Text(opt.displayName).tag(opt)
                                }
                            }
                            .pickerStyle(.menu)
                            .labelsHidden()
                            .fixedSize()

                            if vm.config.dnsMode == "custom" {
                                TextField("223.5.5.5, 1.1.1.1", text: $vm.customDnsText)
                                    .textFieldStyle(.roundedBorder)
                                    .frame(width: 120)
                                    .onSubmit { vm.saveSettings() }
                            }
                        }
                    }
                    .padding(.vertical, 10)
                    Divider()
                    drawerToggleRow(
                        title: "封堵备用通道",
                        subtitle: "临时禁用多余通道，防止绕开 VPN",
                        isOn: Binding(
                            get: { vm.config.disableIpv6 },
                            set: { vm.config.disableIpv6 = $0; vm.saveSettings(); vm.showToast("已更新防漏流设置") }
                        )
                    )
                }

                drawerLabel("守护")
                drawerCard {
                    drawerToggleRow(
                        title: "开机自启",
                        subtitle: "开机后台静默常驻菜单栏，开启 VPN 即接管",
                        isOn: Binding(
                            get: { vm.config.launchAtBoot },
                            set: { vm.setLaunchAtBoot($0) }
                        )
                    )
                    Divider()
                    drawerToggleRow(
                        title: "隐藏程序坞图标",
                        subtitle: "仅保留在顶部菜单栏，避免误关",
                        isOn: Binding(
                            get: { vm.config.keepRunningOnClose },
                            set: { vm.config.keepRunningOnClose = $0; vm.saveSettings(); vm.showToast("已更新后台驻留设置") }
                        )
                    )
                    Divider()
                    drawerToggleRow(
                        title: "裸奔提醒",
                        subtitle: "未开保护却开启 VPN 时弹窗提示",
                        isOn: Binding(
                            get: { vm.config.warnVpnWithoutGuard },
                            set: { vm.config.warnVpnWithoutGuard = $0; vm.saveSettings(); vm.showToast("已更新裸奔提醒设置") }
                        )
                    )
                    Divider()
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("安全记录")
                                .font(.system(size: 13, weight: .semibold))
                            Text("查看拦截记录与守护日志")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("查看") {
                            vm.refreshRuntimeOnly()
                            vm.activeDrawer = .logs
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(Color.accentColor)
                    }
                    .padding(.vertical, 10)
                }

                drawerLabel("通用")
                drawerCard {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("VPN 识别")
                                .font(.system(size: 13, weight: .semibold))
                            Text("自动兼容主流代理客户端与系统 VPN")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker("", selection: Binding(
                            get: { VpnDetectOption(rawValue: vm.config.vpnDetectMode) ?? .auto },
                            set: { vm.config.vpnDetectMode = $0.rawValue; vm.saveSettings(); vm.showToast("已切换 VPN 识别模式") }
                        )) {
                            ForEach(VpnDetectOption.allCases) { opt in
                                Text(opt.displayName).tag(opt)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                        .fixedSize()
                    }
                    .padding(.vertical, 10)
                    Divider()
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("外观")
                                .font(.system(size: 13, weight: .semibold))
                            Text("跟随系统浅色或深色")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker("", selection: Binding(
                            get: { AppearanceOption(rawValue: vm.config.appearance) ?? .system },
                            set: { vm.config.appearance = $0.rawValue; vm.saveSettings() }
                        )) {
                            ForEach(AppearanceOption.allCases) { opt in
                                Text(opt.displayName).tag(opt)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                        .fixedSize()
                    }
                    .padding(.vertical, 10)
                    Divider()
                    HStack {
                        let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.3.20"
                        VStack(alignment: .leading, spacing: 2) {
                            Text("当前版本")
                                .font(.system(size: 13, weight: .semibold))
                            Text(vm.daemonVersionDisplay)
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text("v\(appVersion)")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 10)
                }
            }
            .padding(.horizontal, 22)
            .padding(.top, 2)
            .padding(.bottom, 20)
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var logsDrawer: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                drawerBackButton(title: "返回设置") {
                    vm.activeDrawer = .settings
                }

                Text("拦截与安全记录")
                    .font(.system(size: 15, weight: .bold))
                Spacer()

                Button("导出") {
                    vm.exportLogs()
                }
                .buttonStyle(.plain)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundStyle(Color.accentColor)
            }

            ScrollView {
                LazyVStack(spacing: 0) {
                    if vm.auditRecords.isEmpty {
                        Text("暂无拦截或状态记录")
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 48)
                    } else {
                        ForEach(Array(vm.auditRecords.enumerated()), id: \.element.id) { index, rec in
                            HStack(alignment: .top, spacing: 12) {
                                Text(rec.message)
                                    .font(.system(size: 13))
                                    .foregroundStyle(rec.level == "alert" ? Color.red : Color.primary)
                                Spacer()
                                Text(rec.ts)
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 10)
                            if index < vm.auditRecords.count - 1 {
                                Divider()
                            }
                        }
                    }
                }
            }
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(Color.primary.opacity(0.08), lineWidth: 1)
            )
        }
        .padding(.horizontal, 22)
        .padding(.top, 8)
        .padding(.bottom, 18)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func drawerBackButton(title: String, action: @escaping () -> Void) -> some View {
        let isDark = (vm.preferredColorScheme ?? systemScheme) == .dark
        return Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: "arrow.left")
                    .font(.system(size: 13, weight: .bold))
                Text(title)
                    .font(.system(size: 12.5, weight: .semibold))
            }
            .foregroundStyle(isDark ? Color.primary : Color.black)
            .padding(.horizontal, 11)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(isDark ? Color(nsColor: .controlBackgroundColor) : Color.white)
                    .shadow(color: .black.opacity(0.06), radius: 2, x: 0, y: 1)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(Color.primary.opacity(0.14), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    private func drawerLabel(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.top, 4)
            .padding(.horizontal, 4)
    }

    private func drawerCard<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(spacing: 0) {
            content()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 2)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private func drawerToggleRow(title: String, subtitle: String, isOn: Binding<Bool>) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                Text(subtitle)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Toggle("", isOn: isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .tint(.green)
        }
        .padding(.vertical, 10)
    }
}
