// [Decision: D-UI-01 | Pitfall: P-UI-01]

import AppKit
import NetLockCore
import SwiftUI

/// Pure-vector SwiftUI replica of design/netlock-logo.svg (方案 1 · 信号进锁).
public struct NetLockLogoView: View {
    public var size: CGFloat = 18
    public var isAlert: Bool = false

    public init(size: CGFloat = 18, isAlert: Bool = false) {
        self.size = size
        self.isAlert = isAlert
    }

    public var body: some View {
        Canvas { ctx, canvasSize in
            let s = min(canvasSize.width, canvasSize.height) / 1024.0
            ctx.scaleBy(x: s, y: s)

            // Scheme A full-bleed squircle background (0..1024, zero margin, zero white border)
            let bgRect = CGRect(x: 0, y: 0, width: 1024, height: 1024)
            let bgPath = Path(roundedRect: bgRect, cornerRadius: 228)
            let bgColors = isAlert
                ? [Color(red: 1.0, green: 0.30, blue: 0.25), Color(red: 0.84, green: 0.12, blue: 0.10)]
                : [Color(red: 0.133, green: 0.569, blue: 1.0), Color(red: 0.0, green: 0.314, blue: 0.816)]
            ctx.fill(
                bgPath,
                with: .linearGradient(
                    Gradient(colors: bgColors),
                    startPoint: CGPoint(x: 0, y: 0),
                    endPoint: CGPoint(x: 1024, y: 1024)
                )
            )

            // Padlock shackle
            var shackle = Path()
            shackle.move(to: CGPoint(x: 354, y: 446))
            shackle.addLine(to: CGPoint(x: 354, y: 346))
            shackle.addCurve(
                to: CGPoint(x: 512, y: 186),
                control1: CGPoint(x: 354, y: 248),
                control2: CGPoint(x: 424, y: 186)
            )
            shackle.addCurve(
                to: CGPoint(x: 670, y: 346),
                control1: CGPoint(x: 600, y: 186),
                control2: CGPoint(x: 670, y: 248)
            )
            shackle.addLine(to: CGPoint(x: 670, y: 446))
            ctx.stroke(
                shackle,
                with: .color(.white),
                style: StrokeStyle(lineWidth: 70, lineCap: .round)
            )

            // Solid white lock body
            let bodyPath = Path(roundedRect: CGRect(x: 252, y: 434, width: 520, height: 394), cornerRadius: 92)
            ctx.fill(bodyPath, with: .color(.white))

            // 3-arc Wi-Fi signal inside lock body (emerald normally, alert red in lockdown)
            let emerald = isAlert
                ? Color(red: 0.92, green: 0.18, blue: 0.16)
                : Color(red: 0.063, green: 0.725, blue: 0.506)
            var arc1 = Path()
            arc1.move(to: CGPoint(x: 376, y: 576))
            arc1.addCurve(
                to: CGPoint(x: 648, y: 576),
                control1: CGPoint(x: 440, y: 512),
                control2: CGPoint(x: 584, y: 512)
            )
            ctx.stroke(arc1, with: .color(emerald), style: StrokeStyle(lineWidth: 38, lineCap: .round))

            var arc2 = Path()
            arc2.move(to: CGPoint(x: 424, y: 626))
            arc2.addCurve(
                to: CGPoint(x: 600, y: 626),
                control1: CGPoint(x: 468, y: 582),
                control2: CGPoint(x: 556, y: 582)
            )
            ctx.stroke(arc2, with: .color(emerald), style: StrokeStyle(lineWidth: 38, lineCap: .round))

            let dot = Path(ellipseIn: CGRect(x: 484, y: 702, width: 56, height: 56))
            ctx.fill(dot, with: .color(emerald))
        }
        .frame(width: size, height: size)
    }
}

/// Menu bar NSImage generator for the 3 states (待命 / 保护中 / 已熔断).
/// Uses monochrome template rendering normally, and vivid Alert Red (non-template) with the same padlock+Wi-Fi shape during lockdown.
public enum MenuBarIconRenderer {
    @MainActor
    public static func makeTemplateIcon(state: ProtectionUiState) -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let isLockdown = (state == .lockdown)
        let primaryColor: NSColor = isLockdown
            ? NSColor(calibratedRed: 1.0, green: 0.27, blue: 0.23, alpha: 1.0)
            : NSColor.labelColor

        let image = NSImage(size: size, flipped: false) { rect in
            let s = min(rect.width, rect.height) / 18.0
            NSGraphicsContext.current?.imageInterpolation = .high

            primaryColor.setStroke()
            primaryColor.setFill()

            // Balanced macOS menu-bar proportions (~12.8x14.3pt optical box inside 18x18 canvas)
            let shackle = NSBezierPath()
            shackle.lineWidth = 1.7 * s
            shackle.lineCapStyle = .round
            shackle.move(to: NSPoint(x: 5.7 * s, y: 10.2 * s))
            shackle.line(to: NSPoint(x: 5.7 * s, y: 12.7 * s))
            shackle.curve(
                to: NSPoint(x: 9.0 * s, y: 15.4 * s),
                controlPoint1: NSPoint(x: 5.7 * s, y: 14.3 * s),
                controlPoint2: NSPoint(x: 7.1 * s, y: 15.4 * s)
            )
            shackle.curve(
                to: NSPoint(x: 12.3 * s, y: 12.7 * s),
                controlPoint1: NSPoint(x: 10.9 * s, y: 15.4 * s),
                controlPoint2: NSPoint(x: 12.3 * s, y: 14.3 * s)
            )
            if state != .off {
                shackle.line(to: NSPoint(x: 12.3 * s, y: 10.2 * s))
            }
            shackle.stroke()

            // Lock body (keep identical padlock + Wi-Fi shape across states; lockdown changes color to Alert Red)
            let bodyRect = NSRect(x: 2.6 * s, y: 2.0 * s, width: 12.8 * s, height: 8.6 * s)
            if state == .trusted || isLockdown {
                let body = NSBezierPath(roundedRect: bodyRect, xRadius: 2.3 * s, yRadius: 2.3 * s)
                body.fill()
                NSColor.clear.setStroke()
                NSGraphicsContext.current?.compositingOperation = .destinationOut
                let cutColor = NSColor.black
                cutColor.setStroke()
                cutColor.setFill()
            } else {
                let strokeRect = bodyRect.insetBy(dx: 0.7 * s, dy: 0.7 * s)
                let body = NSBezierPath(roundedRect: strokeRect, xRadius: 1.9 * s, yRadius: 1.9 * s)
                body.lineWidth = 1.65 * s
                body.stroke()
            }

            let dot = NSBezierPath(ovalIn: NSRect(x: 8.1 * s, y: 3.4 * s, width: 1.8 * s, height: 1.8 * s))
            dot.fill()
            let arc = NSBezierPath()
            arc.lineWidth = 1.45 * s
            arc.lineCapStyle = .round
            arc.move(to: NSPoint(x: 6.1 * s, y: 6.7 * s))
            arc.curve(
                to: NSPoint(x: 11.9 * s, y: 6.7 * s),
                controlPoint1: NSPoint(x: 7.6 * s, y: 8.2 * s),
                controlPoint2: NSPoint(x: 10.4 * s, y: 8.2 * s)
            )
            arc.stroke()

            NSGraphicsContext.current?.compositingOperation = .sourceOver
            return true
        }
        image.isTemplate = !isLockdown
        return image
    }
}
