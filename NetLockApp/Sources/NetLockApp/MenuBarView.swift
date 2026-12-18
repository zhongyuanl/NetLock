// [Decision: D-UI-01 | Pitfall: P-UI-01]
// [Decision: D-NET-01 | Pitfall: P-NET-02]

import AppKit
import NetLockCore
import SwiftUI

private struct NetLockCaptureModeKey: EnvironmentKey {
    static let defaultValue: Bool = false
}

extension EnvironmentValues {
    public var netLockCaptureMode: Bool {
        get { self[NetLockCaptureModeKey.self] }
        set { self[NetLockCaptureModeKey.self] = newValue }
    }
}

private final class FeatheredBlurNSView: NSVisualEffectView {
    private var lastMaskSize: NSSize = .zero

    override func layout() {
        super.layout()
        let size = bounds.size
        guard size.width > 8, size.height > 8 else { return }
        if abs(size.width - lastMaskSize.width) > 0.5 || abs(size.height - lastMaskSize.height) > 0.5 {
            lastMaskSize = size
            maskImage = Self.makeFeatheredMaskImage(size: size)
        }
    }

    private static func makeFeatheredMaskImage(size: NSSize) -> NSImage? {
        let w = max(1, Int(ceil(size.width)))
        let h = max(1, Int(ceil(size.height)))
        var pixels = [UInt8](repeating: 0, count: w * h * 4)

        for y in 0..<h {
            let dy = (Float(y) - Float(h) * 0.47) / max(1.0, Float(h) * 0.50)
            for x in 0..<w {
                let dx = (Float(x) - Float(w) * 0.50) / max(1.0, Float(w) * 0.50)
                let r = sqrt(dx * dx + dy * dy)
                let falloff: Float = r >= 1.0 ? 0.0 : pow(0.5 * (1.0 + cos(Float.pi * r)), 1.35)
                let a = UInt8(max(0, min(255, Int((falloff * 235.0).rounded()))))
                let idx = (y * w + x) * 4
                pixels[idx] = a
                pixels[idx + 1] = a
                pixels[idx + 2] = a
                pixels[idx + 3] = a
            }
        }

        let colorSpace = CGColorSpaceCreateDeviceRGB()
        guard let provider = CGDataProvider(data: Data(pixels) as CFData),
              let cg = CGImage(
                  width: w,
                  height: h,
                  bitsPerComponent: 8,
                  bitsPerPixel: 32,
                  bytesPerRow: w * 4,
                  space: colorSpace,
                  bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue),
                  provider: provider,
                  decode: nil,
                  shouldInterpolate: true,
                  intent: .defaultIntent
              ) else {
            return nil
        }
        return NSImage(cgImage: cg, size: size)
    }
}

private struct FeatheredVisualEffectBlurView: NSViewRepresentable {
    var material: NSVisualEffectView.Material = .hudWindow
    var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow

    func makeNSView(context: Context) -> FeatheredBlurNSView {
        let view = FeatheredBlurNSView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = .active
        return view
    }

    func updateNSView(_ nsView: FeatheredBlurNSView, context: Context) {
        nsView.material = material
        nsView.blendingMode = blendingMode
        nsView.state = .active
    }
}

private struct VisualEffectBlurView: NSViewRepresentable {
    var material: NSVisualEffectView.Material = .hudWindow
    var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow

    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = .active
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = material
        nsView.blendingMode = blendingMode
        nsView.state = .active
    }
}

private struct LiquidGlassModifier<S: InsettableShape>: ViewModifier {
    let shape: S
    let tint: Color?
    let interactive: Bool
    let isHighlighted: Bool
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.netLockCaptureMode) private var isCaptureMode

    func body(content: Content) -> some View {
        let hoverOverlay = isHighlighted
            ? (colorScheme == .dark ? Color.white.opacity(0.14) : Color.black.opacity(0.06))
            : Color.clear
        let rimGradient = LinearGradient(
            colors: [
                Color.white.opacity(isHighlighted ? 0.72 : (colorScheme == .dark ? 0.34 : 0.85)),
                Color.white.opacity(colorScheme == .dark ? 0.08 : 0.30),
                Color.white.opacity(isHighlighted ? 0.48 : (colorScheme == .dark ? 0.18 : 0.55)),
            ],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )

        if #available(macOS 26.0, *), !isCaptureMode {
            let effectiveTint: Color? = {
                if let tint { return tint }
                if isHighlighted {
                    return colorScheme == .dark ? Color.white.opacity(0.18) : Color.white.opacity(0.32)
                }
                return colorScheme == .dark ? Color.white.opacity(0.07) : Color.white.opacity(0.20)
            }()
            let glass: Glass = {
                var g = Glass.regular
                if let effectiveTint { g = g.tint(effectiveTint) }
                if interactive { g = g.interactive() }
                return g
            }()
            content
                .overlay(shape.fill(hoverOverlay).allowsHitTesting(false))
                .overlay(
                    shape.strokeBorder(
                        LinearGradient(
                            colors: [
                                Color.white.opacity(isHighlighted ? 0.62 : (colorScheme == .dark ? 0.28 : 0.68)),
                                Color.white.opacity(0.06),
                                Color.white.opacity(isHighlighted ? 0.42 : (colorScheme == .dark ? 0.16 : 0.42)),
                            ],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: 1
                    )
                    .allowsHitTesting(false)
                )
                .glassEffect(glass, in: shape)
                .shadow(
                    color: Color.black.opacity(colorScheme == .dark ? 0.38 : 0.14),
                    radius: 12,
                    x: 0,
                    y: 6
                )
        } else {
            let fallbackFill = colorScheme == .dark
                ? LinearGradient(colors: [Color.white.opacity(0.16), Color.white.opacity(0.06)], startPoint: .topLeading, endPoint: .bottomTrailing)
                : LinearGradient(colors: [Color.white.opacity(0.68), Color.white.opacity(0.48)], startPoint: .topLeading, endPoint: .bottomTrailing)
            content
                .background {
                    ZStack {
                        VisualEffectBlurView(material: .hudWindow, blendingMode: .behindWindow)
                        fallbackFill
                        if let tint { tint }
                        hoverOverlay
                    }
                    .clipShape(shape)
                }
                .overlay(
                    shape.strokeBorder(rimGradient, lineWidth: isHighlighted ? 1.2 : 1)
                )
                .shadow(
                    color: Color.black.opacity(colorScheme == .dark ? 0.34 : 0.12),
                    radius: 12,
                    x: 0,
                    y: 6
                )
        }
    }
}

private struct GlassPressButtonStyle: ButtonStyle {
    var onHoverScale: CGFloat = 1.0
    var hovered: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.965 : (hovered ? onHoverScale : 1.0))
            .brightness(configuration.isPressed ? 0.06 : 0.0)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
            .animation(.easeOut(duration: 0.12), value: hovered)
    }
}

private extension View {
    func liquidGlass<S: InsettableShape>(
        in shape: S,
        tint: Color? = nil,
        interactive: Bool = false,
        highlighted: Bool = false
    ) -> some View {
        modifier(LiquidGlassModifier(shape: shape, tint: tint, interactive: interactive, isHighlighted: highlighted))
    }
}

private struct GlassMasterSwitch: View {
    let isOn: Bool
    let accentColor: Color
    let onToggle: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        Button(action: onToggle) {
            ZStack(alignment: isOn ? .trailing : .leading) {
                Capsule()
                    .fill(
                        isOn
                            ? accentColor
                            : (colorScheme == .dark ? Color.white.opacity(0.24) : Color.black.opacity(0.18))
                    )
                    .frame(width: 38, height: 22)
                Circle()
                    .fill(Color.white)
                    .frame(width: 18, height: 18)
                    .padding(2)
                    .shadow(color: Color.black.opacity(0.20), radius: 2, x: 0, y: 1)
            }
            .animation(.spring(response: 0.22, dampingFraction: 0.8), value: isOn)
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("防跳网保护开关")
    }
}

public struct MenuBarPopoverView: View {
    @Bindable public var vm: NetLockViewModel
    public var openMainWindow: () -> Void
    public var closePopover: () -> Void = {}
    public var onLayoutChanged: ((CGFloat) -> Void)? = nil

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.netLockCaptureMode) private var isCaptureMode
    @State private var hoverTarget: String? = nil

    private var desiredPanelHeight: CGFloat {
        if vm.menuBarShowingWifiPicker { return 348 }
        if vm.uiState == .lockdown { return 230 }
        return 172
    }

    private var featheredMistBackdrop: some View {
        let baseColor = colorScheme == .dark
            ? Color(red: 0.05, green: 0.07, blue: 0.12)
            : Color(red: 0.94, green: 0.96, blue: 1.0)
        let peakOpacity: Double = colorScheme == .dark ? 0.56 : 0.50
        return ZStack {
            if !isCaptureMode {
                VisualEffectBlurView(material: .hudWindow, blendingMode: .behindWindow)
                    .mask(
                        EllipticalGradient(
                            stops: [
                                .init(color: .white, location: 0.0),
                                .init(color: .white.opacity(0.75), location: 0.45),
                                .init(color: .white.opacity(0.25), location: 0.78),
                                .init(color: .clear, location: 1.0),
                            ],
                            center: .init(x: 0.5, y: 0.46),
                            startRadiusFraction: 0.0,
                            endRadiusFraction: 0.50
                        )
                    )
            }
            EllipticalGradient(
                stops: [
                    .init(color: baseColor.opacity(peakOpacity), location: 0.0),
                    .init(color: baseColor.opacity(peakOpacity * 0.60), location: 0.46),
                    .init(color: baseColor.opacity(peakOpacity * 0.22), location: 0.76),
                    .init(color: .clear, location: 1.0),
                ],
                center: .init(x: 0.5, y: 0.46),
                startRadiusFraction: 0.0,
                endRadiusFraction: 0.50
            )
        }
        .allowsHitTesting(false)
    }

    public init(
        vm: NetLockViewModel,
        openMainWindow: @escaping () -> Void,
        closePopover: @escaping () -> Void = {},
        initialShowWifiPicker: Bool = false,
        onLayoutChanged: ((CGFloat) -> Void)? = nil
    ) {
        self.vm = vm
        self.openMainWindow = openMainWindow
        self.closePopover = closePopover
        if initialShowWifiPicker {
            vm.menuBarShowingWifiPicker = true
        }
        self.onLayoutChanged = onLayoutChanged
    }

    private var primaryInk: Color {
        colorScheme == .dark ? Color.white : Color(red: 0.11, green: 0.11, blue: 0.12)
    }

    private var secondaryInk: Color {
        colorScheme == .dark ? Color.white.opacity(0.76) : Color(red: 0.36, green: 0.36, blue: 0.40)
    }

    private var brandBlue: Color { Color(red: 0.0, green: 0.48, blue: 1.0) }
    private var brandGreen: Color { Color(red: 0.08, green: 0.75, blue: 0.42) }
    private var brandRed: Color { Color(red: 1.0, green: 0.24, blue: 0.20) }

    private var heroSubtitle: String {
        switch vm.uiState {
        case .trusted: return "防跳网保护已开启"
        case .lockdown: return "已暂停联网防泄漏"
        case .standby: return "待命中 · 正常放行"
        case .off: return "防跳网保护已关闭"
        }
    }

    private var statusDotColor: Color {
        switch vm.uiState {
        case .trusted: return brandGreen
        case .lockdown: return brandRed
        case .standby: return secondaryInk.opacity(0.75)
        case .off: return secondaryInk.opacity(0.55)
        }
    }

    public var body: some View {
        VStack(spacing: 7) {
            if vm.menuBarShowingWifiPicker {
                wifiPickerSubpage
            } else if vm.uiState == .lockdown {
                lockdownContent
            } else {
                optionASymmetricContent
            }
        }
        .padding(.horizontal, 24)
        .padding(.top, 4)
        .padding(.bottom, 22)
        .frame(width: 334)
        .frame(maxHeight: .infinity, alignment: .top)
        .background(featheredMistBackdrop)
        .animation(.easeOut(duration: 0.12), value: hoverTarget)
        .onAppear {
            onLayoutChanged?(desiredPanelHeight)
        }
        .onChange(of: vm.menuBarShowingWifiPicker) { _, _ in
            let targetH = desiredPanelHeight
            onLayoutChanged?(targetH)
            DispatchQueue.main.async { onLayoutChanged?(targetH) }
        }
        .onChange(of: vm.uiState) { _, _ in
            let targetH = desiredPanelHeight
            onLayoutChanged?(targetH)
            DispatchQueue.main.async { onLayoutChanged?(targetH) }
        }
    }

    // 方案 3 · 286px 齐边三层独立玻璃（全带清晰标签，边缘严丝合缝对齐）
    private var optionASymmetricContent: some View {
        let cardShape = RoundedRectangle(cornerRadius: 18, style: .continuous)
        return VStack(spacing: 7) {
            // Layer 1: Hero card (left clicks to open main window; right is always-green custom switch)
            HStack(spacing: 6) {
                Button {
                    closePopover()
                    openMainWindow()
                } label: {
                    HStack(spacing: 8) {
                        NetLockLogoView(size: 26)

                        VStack(alignment: .leading, spacing: 1.5) {
                            Text("NetLock")
                                .font(.system(size: 12.5, weight: .bold))
                                .foregroundStyle(primaryInk)
                            HStack(spacing: 4.5) {
                                Circle()
                                    .fill(statusDotColor)
                                    .frame(width: 5.5, height: 5.5)
                                Text(heroSubtitle)
                                    .font(.system(size: 10.5, weight: .medium))
                                    .foregroundStyle(secondaryInk)
                                    .lineLimit(1)
                            }
                        }

                        Spacer(minLength: 2)
                    }
                    .padding(.leading, 4)
                    .padding(.trailing, 6)
                    .padding(.vertical, 4)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous).fill(
                            hoverTarget == "home"
                                ? (colorScheme == .dark ? Color.white.opacity(0.10) : Color.black.opacity(0.05))
                                : Color.clear
                        )
                    )
                    .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .buttonStyle(GlassPressButtonStyle(onHoverScale: 1.01, hovered: hoverTarget == "home"))
                .onHover { hoverTarget = $0 ? "home" : (hoverTarget == "home" ? nil : hoverTarget) }
                .help("点击打开主窗口")

                GlassMasterSwitch(isOn: vm.isMasterSwitchOn, accentColor: brandGreen) {
                    vm.toggleMasterSwitch()
                }
            }
            .padding(.leading, 7)
            .padding(.trailing, 11)
            .frame(height: 48)
            .frame(maxWidth: .infinity)
            .liquidGlass(in: cardShape, interactive: true)

            // Layer 2: Full-width Wi-Fi card
            Button {
                vm.refreshAll()
                vm.menuBarShowingWifiPicker = true
                onLayoutChanged?(348)
            } label: {
                HStack(spacing: 9) {
                    Image(systemName: vm.isActiveWired ? "cable.connector" : "wifi")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(vm.uiState == .trusted ? brandBlue : secondaryInk)
                        .frame(width: 20, height: 20)

                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(vm.isActiveWired ? "USB/有线" : "Wi-Fi") · \(vm.menuBarWifiTitle)")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundStyle(primaryInk)
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Text("点击切换允许连接的网络")
                            .font(.system(size: 10))
                            .foregroundStyle(secondaryInk)
                            .lineLimit(1)
                    }

                    Spacer(minLength: 4)

                    Image(systemName: "chevron.right")
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundStyle(hoverTarget == "wifi" ? primaryInk : secondaryInk)
                }
                .padding(.horizontal, 12)
                .frame(height: 46)
                .frame(maxWidth: .infinity)
                .liquidGlass(in: cardShape, interactive: true, highlighted: hoverTarget == "wifi")
            }
            .buttonStyle(GlassPressButtonStyle(onHoverScale: 1.015, hovered: hoverTarget == "wifi"))
            .onHover { hoverTarget = $0 ? "wifi" : (hoverTarget == "wifi" ? nil : hoverTarget) }
            .help("选择允许连接的 Wi-Fi")

            // Layer 3: Symmetrical 1:1 utility row aligned flush with top two cards
            scheme3BottomUtilityRow(cornerRadius: 18)
        }
    }

    private var wifiPickerSubpage: some View {
        let allowedItems = vm.wifiNetworks.filter { $0.rule == .allow }
        let blockedItems = vm.wifiNetworks.filter { $0.rule != .allow }
        let chipBg = colorScheme == .dark ? Color.white.opacity(0.14) : Color.black.opacity(0.06)
        let chipBorder = colorScheme == .dark ? Color.white.opacity(0.22) : Color.black.opacity(0.14)

        return VStack(spacing: 0) {
            HStack(spacing: 8) {
                Button {
                    vm.menuBarShowingWifiPicker = false
                    onLayoutChanged?(vm.uiState == .lockdown ? 230 : 172)
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "arrow.left")
                            .font(.system(size: 11.5, weight: .bold))
                        Text("返回")
                            .font(.system(size: 12, weight: .semibold))
                    }
                    .foregroundStyle(primaryInk)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 6)
                    .background(Capsule().fill(hoverTarget == "back" ? chipBg.opacity(1.5) : chipBg))
                    .overlay(Capsule().stroke(chipBorder, lineWidth: 1))
                }
                .buttonStyle(GlassPressButtonStyle(onHoverScale: 1.02, hovered: hoverTarget == "back"))
                .onHover { hoverTarget = $0 ? "back" : (hoverTarget == "back" ? nil : hoverTarget) }

                Spacer()

                Text("可用网络")
                    .font(.system(size: 13.5, weight: .bold))
                    .foregroundStyle(primaryInk)

                Spacer()

                Button {
                    vm.refreshAll()
                    vm.showToast("已刷新网络列表")
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(primaryInk)
                        .frame(width: 28, height: 28)
                        .background(Circle().fill(hoverTarget == "refresh" ? chipBg.opacity(1.5) : chipBg))
                        .overlay(Circle().stroke(chipBorder, lineWidth: 1))
                }
                .buttonStyle(GlassPressButtonStyle(onHoverScale: 1.04, hovered: hoverTarget == "refresh"))
                .onHover { hoverTarget = $0 ? "refresh" : (hoverTarget == "refresh" ? nil : hoverTarget) }
            }
            .padding(.horizontal, 14)
            .padding(.top, 12)
            .padding(.bottom, 10)

            Divider()
                .opacity(colorScheme == .dark ? 0.24 : 0.45)
                .padding(.horizontal, 12)

            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    if vm.wifiNetworks.isEmpty {
                        Text("暂无已保存的 Wi-Fi")
                            .font(.system(size: 12))
                            .foregroundStyle(secondaryInk)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 36)
                    } else {
                        if !allowedItems.isEmpty {
                            Text("允许网络")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(secondaryInk)
                                .padding(.horizontal, 12)
                                .padding(.top, 4)
                                .padding(.bottom, 2)

                            ForEach(allowedItems) { item in
                                wifiAllowedRow(item, canRemove: allowedItems.count > 1)
                                    .id("allow-\(item.ssid)")
                            }
                        }

                        if !allowedItems.isEmpty && !blockedItems.isEmpty {
                            Divider()
                                .opacity(colorScheme == .dark ? 0.22 : 0.45)
                                .padding(.vertical, 6)
                                .padding(.horizontal, 10)
                        }

                        if !blockedItems.isEmpty {
                            Text("已拦截")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(secondaryInk)
                                .padding(.horizontal, 12)
                                .padding(.top, 2)
                                .padding(.bottom, 2)

                            ForEach(blockedItems) { item in
                                wifiBlockedRow(item)
                                    .id("block-\(item.ssid)")
                            }
                        }
                    }
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 8)
            }

            if let toast = vm.toastMessage, !toast.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "info.circle.fill")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(brandBlue)
                    Text(toast)
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(primaryInk)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(colorScheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.05))
                .transition(.opacity)
            }
        }
        .frame(height: 318)
        .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
        .liquidGlass(in: RoundedRectangle(cornerRadius: 22, style: .continuous))
    }

    private func wifiAllowedRow(_ item: WifiNetworkItem, canRemove: Bool) -> some View {
        let rowKey = "allow-\(item.ssid)"
        let isConnecting = vm.connectingWifiSsid == item.ssid
        let statusSkyBlue = colorScheme == .dark ? Color(red: 0.42, green: 0.76, blue: 1.0) : brandBlue
        let allowInkGreen = colorScheme == .dark ? Color(red: 0.36, green: 0.90, blue: 0.56) : brandGreen
        let iconBg = item.isCurrent
            ? brandBlue
            : (colorScheme == .dark ? Color.white.opacity(0.16) : Color.black.opacity(0.08))
        let rowHoverBg = hoverTarget == rowKey
            ? (colorScheme == .dark ? Color.white.opacity(0.10) : Color.black.opacity(0.05))
            : (item.isCurrent ? (colorScheme == .dark ? Color.white.opacity(0.07) : Color.black.opacity(0.03)) : Color.clear)
        let actionFill = colorScheme == .dark ? Color.white.opacity(0.12) : Color.black.opacity(0.06)
        let actionStroke = colorScheme == .dark ? Color.white.opacity(0.22) : Color.black.opacity(0.14)

        return HStack(spacing: 10) {
            Button {
                if item.isCurrent {
                    vm.showToast("当前正在使用「\(item.ssid)」")
                } else if item.isWired {
                    vm.showToast("有线/USB 设备插入后将自动识别放行")
                } else {
                    vm.connectToWifi(ssid: item.ssid)
                }
            } label: {
                HStack(spacing: 10) {
                    ZStack {
                        Circle()
                            .fill(iconBg)
                            .frame(width: 26, height: 26)
                        Image(systemName: item.isWired ? "cable.connector" : "wifi")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(item.isCurrent ? Color.white : primaryInk)
                    }

                    VStack(alignment: .leading, spacing: 1) {
                        Text(item.ssid)
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(primaryInk)
                            .lineLimit(1)
                        if isConnecting {
                            Text("正在切换...")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(statusSkyBlue)
                        } else if item.isCurrent {
                            Text(item.isWired ? "USB/有线 · 当前正在使用" : "当前正在使用")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(statusSkyBlue)
                        } else if item.isWired {
                            Text(item.isConnected ? "USB/有线 · 已连接" : "USB/有线 · 未插入")
                                .font(.system(size: 10, weight: .medium))
                                .foregroundStyle(secondaryInk)
                        }
                    }
                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if item.isCurrent || item.isWired {
                Text("已允许")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(allowInkGreen)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(Capsule().fill(brandGreen.opacity(0.18)))
                    .overlay(Capsule().stroke(allowInkGreen.opacity(0.45), lineWidth: 1))
            } else {
                Button {
                    vm.connectToWifi(ssid: item.ssid)
                } label: {
                    Text("切换")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(primaryInk)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(Capsule().fill(actionFill))
                        .overlay(Capsule().stroke(actionStroke, lineWidth: 1))
                }
                .buttonStyle(.plain)
            }

            if canRemove {
                Button {
                    vm.setAllowed(ssid: item.ssid, allowed: false)
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(secondaryInk)
                        .frame(width: 20, height: 20)
                        .background(Circle().fill(colorScheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.05)))
                }
                .buttonStyle(.plain)
                .help("移出允许名单")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(rowHoverBg))
        .onHover { hoverTarget = $0 ? rowKey : (hoverTarget == rowKey ? nil : hoverTarget) }
    }

    private func wifiBlockedRow(_ item: WifiNetworkItem) -> some View {
        let rowKey = "block-\(item.ssid)"
        let iconBg = item.isCurrent
            ? brandRed.opacity(0.20)
            : (colorScheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.05))
        let actionFill = colorScheme == .dark ? Color.white.opacity(0.12) : Color.black.opacity(0.06)
        let actionStroke = colorScheme == .dark ? Color.white.opacity(0.22) : Color.black.opacity(0.14)
        let rowHoverBg = hoverTarget == rowKey
            ? (colorScheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.04))
            : Color.clear

        return HStack(spacing: 10) {
            ZStack {
                Circle()
                    .fill(iconBg)
                    .frame(width: 26, height: 26)
                Image(systemName: item.isWired ? "cable.connector" : "wifi")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(item.isCurrent ? brandRed : secondaryInk)
            }

            VStack(alignment: .leading, spacing: 1) {
                Text(item.ssid)
                    .font(.system(size: 12.5, weight: item.isCurrent ? .semibold : .medium))
                    .foregroundStyle(item.isCurrent ? primaryInk : secondaryInk)
                    .lineLimit(1)
                if item.isCurrent {
                    Text(item.isWired ? "USB/有线 · 当前正在使用 · 已拦截" : "当前正在使用 · 已拦截")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(brandRed)
                } else if item.isWired {
                    Text(item.isConnected ? "USB/有线 · 已插入" : "USB/有线 · 未插入")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(secondaryInk)
                }
            }

            Spacer(minLength: 6)

            Button {
                vm.setAllowed(ssid: item.ssid, allowed: true)
            } label: {
                Text("设为允许")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(primaryInk)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(Capsule().fill(actionFill))
                    .overlay(Capsule().stroke(actionStroke, lineWidth: 1))
                    .contentShape(Capsule())
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(rowHoverBg))
        .onHover { hoverTarget = $0 ? rowKey : (hoverTarget == rowKey ? nil : hoverTarget) }
    }

    private var lockdownContent: some View {
        let subtitleRed = colorScheme == .dark
            ? Color(red: 1.0, green: 0.74, blue: 0.72)
            : Color(red: 0.72, green: 0.10, blue: 0.10)
        let actionShape = RoundedRectangle(cornerRadius: 16, style: .continuous)

        return VStack(spacing: 7) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Button {
                        closePopover()
                        openMainWindow()
                    } label: {
                        HStack(spacing: 8) {
                            // Keep exact same padlock+Wi-Fi icon shape as normal mode, tinted alert red
                            NetLockLogoView(size: 26, isAlert: true)

                            VStack(alignment: .leading, spacing: 1) {
                                Text("已暂停联网防泄漏")
                                    .font(.system(size: 12.5, weight: .bold))
                                    .foregroundStyle(primaryInk)
                                Text("已切断外网，防止走未允许网络")
                                    .font(.system(size: 10.5, weight: .semibold))
                                    .foregroundStyle(subtitleRed)
                            }
                        }
                        .padding(.trailing, 4)
                        .background(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .fill(hoverTarget == "home" ? Color.black.opacity(colorScheme == .dark ? 0.14 : 0.05) : Color.clear)
                        )
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .onHover { hoverTarget = $0 ? "home" : (hoverTarget == "home" ? nil : hoverTarget) }
                    .help("点击打开主窗口")

                    Spacer()

                    GlassMasterSwitch(isOn: vm.isMasterSwitchOn, accentColor: brandGreen) {
                        vm.toggleMasterSwitch()
                    }
                }

                Text(vm.statusSubtitle)
                    .font(.system(size: 10.5))
                    .foregroundStyle(primaryInk.opacity(0.92))
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9)
            .frame(maxWidth: .infinity, alignment: .leading)
            .liquidGlass(
                in: RoundedRectangle(cornerRadius: 18, style: .continuous),
                tint: Color(red: 0.90, green: 0.20, blue: 0.18).opacity(colorScheme == .dark ? 0.44 : 0.20)
            )

            if let allowed = vm.preferredReconnectSsid {
                Button {
                    vm.reconnectAllowedWifi()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "wifi")
                            .font(.system(size: 12.5, weight: .semibold))
                        Text(vm.connectingWifiSsid == allowed ? "正在切换至 \(allowed)..." : "切回允许的 \(allowed)")
                            .font(.system(size: 12, weight: .semibold))
                            .lineLimit(1)
                    }
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity)
                    .frame(height: 36)
                    .background(
                        actionShape
                            .fill(
                                LinearGradient(
                                    colors: [
                                        Color(red: 0.10, green: 0.54, blue: 1.0),
                                        Color(red: 0.0, green: 0.42, blue: 0.92),
                                    ],
                                    startPoint: .top,
                                    endPoint: .bottom
                                )
                            )
                    )
                    .clipShape(actionShape)
                    .overlay(
                        actionShape
                            .strokeBorder(Color.white.opacity(hoverTarget == "reconnect" ? 0.72 : 0.42), lineWidth: 1)
                    )
                    .compositingGroup()
                    .shadow(color: brandBlue.opacity(hoverTarget == "reconnect" ? 0.44 : 0.30), radius: 8, x: 0, y: 3)
                }
                .buttonStyle(GlassPressButtonStyle(onHoverScale: 1.015, hovered: hoverTarget == "reconnect"))
                .onHover { hoverTarget = $0 ? "reconnect" : (hoverTarget == "reconnect" ? nil : hoverTarget) }
            }

            Button {
                vm.disarmSession()
            } label: {
                Text(vm.isQuittingVpn ? "正在退出 VPN..." : "退出 VPN 并恢复普通上网")
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(primaryInk)
                    .frame(maxWidth: .infinity)
                    .frame(height: 36)
                    .liquidGlass(in: actionShape, interactive: true, highlighted: hoverTarget == "quitvpn")
            }
            .buttonStyle(GlassPressButtonStyle(onHoverScale: 1.015, hovered: hoverTarget == "quitvpn"))
            .disabled(vm.isQuittingVpn)
            .onHover { hoverTarget = $0 ? "quitvpn" : (hoverTarget == "quitvpn" ? nil : hoverTarget) }

            scheme3BottomUtilityRow(cornerRadius: 16)
        }
    }

    private func scheme3BottomUtilityRow(cornerRadius: CGFloat) -> some View {
        let btnShape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        return HStack(spacing: 7) {
            Button {
                vm.restoreDefaults()
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "arrow.counterclockwise")
                        .font(.system(size: 11.5, weight: .semibold))
                    Text("恢复默认")
                        .font(.system(size: 11.5, weight: .semibold))
                }
                .foregroundStyle(primaryInk)
                .frame(maxWidth: .infinity)
                .frame(height: 36)
                .liquidGlass(in: btnShape, interactive: true, highlighted: hoverTarget == "restore")
            }
            .buttonStyle(GlassPressButtonStyle(onHoverScale: 1.02, hovered: hoverTarget == "restore"))
            .onHover { hoverTarget = $0 ? "restore" : (hoverTarget == "restore" ? nil : hoverTarget) }
            .help("退出当前 VPN、关闭保护并还原电脑默认上网设置")

            Button {
                closePopover()
                NSApplication.shared.terminate(nil)
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "power")
                        .font(.system(size: 11.5, weight: .semibold))
                    Text("退出")
                        .font(.system(size: 11.5, weight: .semibold))
                }
                .foregroundStyle(primaryInk)
                .frame(maxWidth: .infinity)
                .frame(height: 36)
                .liquidGlass(in: btnShape, interactive: true, highlighted: hoverTarget == "quit")
            }
            .buttonStyle(GlassPressButtonStyle(onHoverScale: 1.02, hovered: hoverTarget == "quit"))
            .onHover { hoverTarget = $0 ? "quit" : (hoverTarget == "quit" ? nil : hoverTarget) }
            .help("退出 NetLock 并同步关闭当前 VPN")
        }
    }
}

/// Safe transparent NSPanel status-bar controller:
/// Uses a non-resizing container NSView + `NSHostingView.sizingOptions = []` so SwiftUI never mutates window
/// constraints during `NSDisplayCycleFlush -> layoutIfNeeded` (preventing NSGenericException crashes).
@MainActor
public final class StatusBarPopoverController: NSObject {
    private let vm: NetLockViewModel
    private let openMainWindow: () -> Void
    private let statusItem: NSStatusItem
    private var lastForcedHeight: CGFloat?
    private lazy var hostingView: NSHostingView<MenuBarPopoverView> = {
        let content = MenuBarPopoverView(
            vm: vm,
            openMainWindow: openMainWindow,
            closePopover: { [weak self] in self?.closePanel() },
            onLayoutChanged: { [weak self] targetHeight in
                DispatchQueue.main.async { [weak self] in
                    self?.repositionAndResizePanel(forcedHeight: targetHeight)
                }
            }
        )
        let hv = NSHostingView(rootView: content)
        hv.sizingOptions = []
        hv.wantsLayer = true
        hv.layer?.backgroundColor = NSColor.clear.cgColor
        hv.autoresizingMask = [.width, .height]
        return hv
    }()
    private var panel: NSPanel?
    nonisolated(unsafe) private var globalMonitor: Any?
    nonisolated(unsafe) private var localMonitor: Any?
    nonisolated(unsafe) private var iconTimer: Timer?
    private var lastRenderedState: ProtectionUiState?
    private var lastShownAt: CFAbsoluteTime = 0

    public init(vm: NetLockViewModel, openMainWindow: @escaping () -> Void) {
        self.vm = vm
        self.openMainWindow = openMainWindow
        self.statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        super.init()

        if let btn = statusItem.button {
            btn.target = self
            btn.action = #selector(togglePanel)
            btn.sendAction(on: [.leftMouseDown, .rightMouseDown])
            updateIcon(force: true)
        }
        iconTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.updateIcon(force: false)
            }
        }
        vm.onRequestCloseMenuBar = { [weak self] in
            self?.closePanel()
        }
        vm.onStateTransitionAlert = { [weak self] _, newState in
            guard let self else { return }
            self.updateIcon(force: true)
            if newState == .lockdown {
                if self.panel?.isVisible != true {
                    self.showPanel()
                } else {
                    self.repositionAndResizePanel()
                }
            } else if self.panel?.isVisible == true {
                self.repositionAndResizePanel()
            }
        }
    }

    deinit {
        if let gm = globalMonitor { NSEvent.removeMonitor(gm) }
        if let lm = localMonitor { NSEvent.removeMonitor(lm) }
        iconTimer?.invalidate()
    }

    private func updateIcon(force: Bool) {
        let cur = vm.uiState
        guard force || cur != lastRenderedState else { return }
        lastRenderedState = cur
        statusItem.button?.image = MenuBarIconRenderer.makeTemplateIcon(state: cur)
    }

    @objc private func togglePanel() {
        if let panel, panel.isVisible {
            closePanel()
        } else {
            showPanel()
        }
    }

    public func showPanel() {
        lastShownAt = CFAbsoluteTimeGetCurrent()
        vm.refreshStatusQuickly()
        vm.triggerBackgroundProbe(full: false)

        let p: NSPanel
        if let existing = panel {
            p = existing
        } else {
            p = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 334, height: 172),
                styleMask: [.borderless, .nonactivatingPanel],
                backing: .buffered,
                defer: false
            )
            p.isOpaque = false
            p.backgroundColor = .clear
            p.hasShadow = false
            p.level = .popUpMenu
            p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
            p.isFloatingPanel = true
            p.hidesOnDeactivate = false

            let container = NSView(frame: NSRect(x: 0, y: 0, width: 334, height: 172))
            container.wantsLayer = true
            container.layer?.backgroundColor = NSColor.clear.cgColor
            hostingView.frame = container.bounds
            container.addSubview(hostingView)
            p.contentView = container
            panel = p
        }

        repositionAndResizePanel()
        p.orderFrontRegardless()
        DispatchQueue.main.async { [weak self] in
            self?.statusItem.button?.highlight(true)
        }
        installMonitors()
    }

    private func repositionAndResizePanel(forcedHeight: CGFloat? = nil) {
        guard let panel else { return }
        if let forcedHeight {
            lastForcedHeight = forcedHeight
        }
        let stateH: CGFloat = vm.menuBarShowingWifiPicker ? 348 : (vm.uiState == .lockdown ? 230 : 172)
        let w: CGFloat = 334
        let h = forcedHeight ?? stateH

        if let btn = statusItem.button, let btnWin = btn.window {
            let btnRect = btnWin.convertToScreen(btn.convert(btn.bounds, to: nil))
            var x = btnRect.midX - w / 2
            if let screenFrame = btnWin.screen?.visibleFrame {
                x = min(max(x, screenFrame.minX + 2), screenFrame.maxX - w - 2)
            }
            let y = btnRect.minY - h + 2
            let target = NSRect(x: x, y: y, width: w, height: h)
            if panel.frame != target {
                panel.setFrame(target, display: true)
            }
            let localBounds = NSRect(origin: .zero, size: target.size)
            panel.contentView?.frame = localBounds
            hostingView.frame = localBounds
        }
    }

    public func closePanel() {
        vm.menuBarShowingWifiPicker = false
        statusItem.button?.highlight(false)
        panel?.orderOut(nil)
        if let gm = globalMonitor {
            NSEvent.removeMonitor(gm)
            globalMonitor = nil
        }
        if let lm = localMonitor {
            NSEvent.removeMonitor(lm)
            localMonitor = nil
        }
    }

    private func installMonitors() {
        if let gm = globalMonitor { NSEvent.removeMonitor(gm); globalMonitor = nil }
        if let lm = localMonitor { NSEvent.removeMonitor(lm); localMonitor = nil }

        globalMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, let panel = self.panel, panel.isVisible else { return }
                if CFAbsoluteTimeGetCurrent() - self.lastShownAt < 0.2 { return }
                let mouseLoc = NSEvent.mouseLocation
                if let btn = self.statusItem.button, let btnWin = btn.window {
                    let btnRect = btnWin.convertToScreen(btn.convert(btn.bounds, to: nil))
                    if btnRect.contains(mouseLoc) { return }
                }
                let cardSafeRect = NSRect(
                    x: panel.frame.minX + 18,
                    y: panel.frame.minY + 14,
                    width: panel.frame.width - 36,
                    height: panel.frame.height - 16
                )
                if !cardSafeRect.contains(mouseLoc) {
                    self.closePanel()
                }
            }
        }

        localMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown]) { [weak self] event in
            if event.keyCode == 53 {
                self?.closePanel()
                return nil
            }
            return event
        }
    }
}
