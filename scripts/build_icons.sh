#!/usr/bin/env bash
# [Decision: D-UI-01 | Pitfall: P-UI-01]
# Rasterize design/netlock-logo.svg (方案 A · 无边零留白圆角) into macOS AppIcon.icns
# with TRUE transparent Alpha=0 corners (never qlmanage opaque white fill).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_SVG="$ROOT/design/netlock-logo.svg"
OUT_DIR="$ROOT/NetLockApp/Resources"
mkdir -p "$OUT_DIR"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

BASE_PNG="$TMP_DIR/netlock_1024.png"
cat <<'SWIFT' > "$TMP_DIR/render_svg.swift"
import AppKit
import WebKit

@MainActor
final class TransparentSvgRenderer: NSObject, WKNavigationDelegate {
    let webView: WKWebView
    let outPath: String

    init(svgPath: String, outPath: String) {
        self.outPath = outPath
        let cfg = WKWebViewConfiguration()
        self.webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 1024, height: 1024), configuration: cfg)
        self.webView.setValue(false, forKey: "drawsBackground")
        super.init()
        self.webView.navigationDelegate = self
        let svgContent = (try? String(contentsOfFile: svgPath, encoding: .utf8)) ?? ""
        let html = """
        <!DOCTYPE html>
        <html>
        <head><style>
        html, body { margin: 0; padding: 0; width: 1024px; height: 1024px; background: transparent !important; overflow: hidden; }
        svg { display: block; width: 1024px; height: 1024px; }
        </style></head>
        <body>\(svgContent)</body>
        </html>
        """
        self.webView.loadHTMLString(html, baseURL: nil)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
            let snapCfg = WKSnapshotConfiguration()
            snapCfg.rect = NSRect(x: 0, y: 0, width: 1024, height: 1024)
            snapCfg.snapshotWidth = 1024
            webView.takeSnapshot(with: snapCfg) { image, _ in
                if let image,
                   let tiff = image.tiffRepresentation,
                   let rep = NSBitmapImageRep(data: tiff),
                   let png = rep.representation(using: .png, properties: [:]) {
                    try? png.write(to: URL(fileURLWithPath: self.outPath))
                }
                NSApp.terminate(nil)
            }
        }
    }
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let r = TransparentSvgRenderer(svgPath: CommandLine.arguments[1], outPath: CommandLine.arguments[2])
    withExtendedLifetime(r) {
        app.run()
    }
}
SWIFT

swift -framework AppKit -framework WebKit "$TMP_DIR/render_svg.swift" "$SRC_SVG" "$BASE_PNG"
if [[ ! -f "$BASE_PNG" ]]; then
  echo "Failed to rasterize $SRC_SVG with transparent alpha" >&2
  exit 1
fi

ICONSET="$TMP_DIR/AppIcon.iconset"
mkdir -p "$ICONSET"

for sz in 16 32 128 256 512; do
  sips -z "$sz" "$sz" "$BASE_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  sips -z "$sz2" "$sz2" "$BASE_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done

iconutil -c icns "$ICONSET" -o "$OUT_DIR/AppIcon.icns"
echo "[OK] Generated transparent-corner edgeless $OUT_DIR/AppIcon.icns"
