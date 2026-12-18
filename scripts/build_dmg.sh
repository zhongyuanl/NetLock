#!/usr/bin/env bash
# [Decision: D-UI-01 | Pitfall: P-UI-01]
# Build NetLock.dmg with Scheme A edgeless AppIcon.icns and custom Retina Finder installer background.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT/dist"
ARCHIVE_DIR="$DIST_DIR/archive"
APP_VERSION="$(plutil -extract CFBundleShortVersionString raw "$ROOT/NetLockApp/Resources/Info.plist")"
OUT_DMG="$DIST_DIR/NetLock-v${APP_VERSION}.dmg"
ARCHIVE_DMG="$ARCHIVE_DIR/NetLock-v${APP_VERSION}.dmg"
VOL_NAME="NetLock v${APP_VERSION}"

# Ensure no stale volume with this exact version name is mounted before staging
if [[ -d "/Volumes/$VOL_NAME" ]]; then
  hdiutil detach "/Volumes/$VOL_NAME" -quiet >/dev/null 2>&1 || true
fi

mkdir -p "$DIST_DIR" "$ARCHIVE_DIR"
TS="$(date +%Y%m%d-%H%M%S)"

# Move superseded top-level DMGs into dist/archive/ without overwriting existing archives.
for existing_dmg in "$DIST_DIR"/NetLock*.dmg; do
  [[ -e "$existing_dmg" ]] || continue
  base_name="$(basename "$existing_dmg")"
  if [[ "$existing_dmg" == "$OUT_DMG" ]]; then
    # Preserve prior build of the same version before regenerating OUT_DMG.
    backup_target="$ARCHIVE_DIR/NetLock-v${APP_VERSION}-prev-${TS}.dmg"
    mv "$existing_dmg" "$backup_target"
    echo "[archive] Preserved previous build of v${APP_VERSION} -> dist/archive/$(basename "$backup_target")"
  elif [[ -e "$ARCHIVE_DIR/$base_name" ]]; then
    if cmp -s "$existing_dmg" "$ARCHIVE_DIR/$base_name"; then
      rm -f "$existing_dmg"
      echo "[archive] Removed superseded top-level $base_name (already archived in dist/archive/)"
    else
      mv "$existing_dmg" "$ARCHIVE_DIR/${base_name%.dmg}-${TS}.dmg"
      echo "[archive] Archived superseded installer -> dist/archive/${base_name%.dmg}-${TS}.dmg"
    fi
  else
    mv "$existing_dmg" "$ARCHIVE_DIR/$base_name"
    echo "[archive] Archived superseded installer -> dist/archive/$base_name"
  fi
done

echo "[1/5] Building Scheme A edgeless icon & NetLock.app..."
bash "$ROOT/scripts/build_icons.sh"
bash "$ROOT/scripts/build_app.sh"

TMP_DIR="$(mktemp -d)"
cleanup() {
  if [[ -n "${MOUNT_DEV:-}" ]]; then
    hdiutil detach "$MOUNT_DEV" -quiet >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "[2/5] Rendering Retina DMG installer background (680x450 @1x/@2x)..."
cat <<'SWIFT' > "$TMP_DIR/render_bg.swift"
import AppKit
import WebKit

@MainActor
final class BgRenderer: NSObject, WKNavigationDelegate {
    let webView: WKWebView
    let out1x: String
    let out2x: String

    init(htmlURL: URL, out1x: String, out2x: String) {
        self.out1x = out1x
        self.out2x = out2x
        self.webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 680, height: 450))
        super.init()
        self.webView.navigationDelegate = self
        self.webView.loadFileURL(htmlURL, allowingReadAccessTo: htmlURL.deletingLastPathComponent())
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
            let cfg1 = WKSnapshotConfiguration()
            cfg1.rect = NSRect(x: 0, y: 0, width: 680, height: 450)
            cfg1.snapshotWidth = 680
            webView.takeSnapshot(with: cfg1) { img1, _ in
                if let img1, let tiff = img1.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff),
                   let png = rep.representation(using: .png, properties: [:]) {
                    try? png.write(to: URL(fileURLWithPath: self.out1x))
                }
                let cfg2 = WKSnapshotConfiguration()
                cfg2.rect = NSRect(x: 0, y: 0, width: 680, height: 450)
                cfg2.snapshotWidth = 1360
                webView.takeSnapshot(with: cfg2) { img2, _ in
                    if let img2, let tiff = img2.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff),
                       let png = rep.representation(using: .png, properties: [:]) {
                        try? png.write(to: URL(fileURLWithPath: self.out2x))
                    }
                    NSApp.terminate(nil)
                }
            }
        }
    }
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let htmlURL = URL(fileURLWithPath: CommandLine.arguments[1])
    let r = BgRenderer(htmlURL: htmlURL, out1x: CommandLine.arguments[2], out2x: CommandLine.arguments[3])
    withExtendedLifetime(r) {
        app.run()
    }
}
SWIFT

BG_1X="$TMP_DIR/bg_1x.png"
BG_2X="$TMP_DIR/bg_2x.png"
BG_TIFF="$TMP_DIR/background.tiff"
swift -framework AppKit -framework WebKit "$TMP_DIR/render_bg.swift" "$ROOT/design/dmg-background.html" "$BG_1X" "$BG_2X"
sips -z 450 680 -s dpiWidth 72 -s dpiHeight 72 "$BG_1X" >/dev/null
sips -z 900 1360 -s dpiWidth 144 -s dpiHeight 144 "$BG_2X" >/dev/null
tiffutil -cathidpicheck "$BG_1X" "$BG_2X" -out "$BG_TIFF"

echo "[3/5] Creating staging DMG image..."
STAGE_DIR="$TMP_DIR/stage"
mkdir -p "$STAGE_DIR/.background"
cp -R "$ROOT/build/NetLock.app" "$STAGE_DIR/NetLock.app"
ln -s /Applications "$STAGE_DIR/Applications"
cp "$BG_TIFF" "$STAGE_DIR/.background/background.tiff"
cp "$ROOT/NetLockApp/Resources/AppIcon.icns" "$STAGE_DIR/.VolumeIcon.icns"

RW_DMG="$TMP_DIR/NetLock-rw.dmg"
mkdir -p "$DIST_DIR"
rm -f "$OUT_DMG"
hdiutil create -srcfolder "$STAGE_DIR" -volname "$VOL_NAME" -fs HFS+ -fsargs "-c c=64,a=16,e=16" -format UDRW -size 120m "$RW_DMG" >/dev/null

echo "[4/5] Writing deterministic Finder DMG layout & Retina background (.DS_Store)..."
ATTACH_OUT="$(hdiutil attach -readwrite -noverify -noautoopen "$RW_DMG")"
MOUNT_DEV="$(echo "$ATTACH_OUT" | awk '/^\/dev\// {print $1; exit}')"
MOUNT_POINT="$(echo "$ATTACH_OUT" | awk -F'\t' '/\/Volumes\// {print $NF; exit}')"

/opt/homebrew/bin/python3 - "$MOUNT_POINT" "$MOUNT_POINT/.background/background.tiff" <<'PY'
import sys
from pathlib import Path
from ds_store import DSStore
from mac_alias import Alias

mount = Path(sys.argv[1])
bg = Path(sys.argv[2])
alias_bytes = Alias.for_file(str(bg)).to_bytes()

ds_path = mount / ".DS_Store"
with DSStore.open(str(ds_path), "w+") as d:
    d["."]["vstl"] = ("type", b"icnv")
    d["."]["bwsp"] = {
        "ContainerShowSidebar": False,
        "ShowPathbar": False,
        "ShowSidebar": False,
        "ShowStatusBar": False,
        "ShowTabView": False,
        "ShowToolbar": False,
        "WindowBounds": "{{200, 250}, {680, 518}}",
    }
    d["."]["icvp"] = {
        "arrangeBy": "none",
        "backgroundColorBlue": 1.0,
        "backgroundColorGreen": 1.0,
        "backgroundColorRed": 1.0,
        "backgroundImageAlias": alias_bytes,
        "backgroundType": 2,
        "gridOffsetX": 0.0,
        "gridOffsetY": 0.0,
        "gridSpacing": 100.0,
        "iconSize": 104.0,
        "labelOnBottom": True,
        "scrollPositionX": 0.0,
        "scrollPositionY": 0.0,
        "showIconPreview": True,
        "showItemInfo": False,
        "textSize": 13.0,
        "viewOptionsVersion": 1,
    }
    d["NetLock.app"]["Iloc"] = (165, 200)
    d["Applications"]["Iloc"] = (515, 200)
    d[".background"]["Iloc"] = (800, 800)
    d[".VolumeIcon.icns"]["Iloc"] = (800, 800)
    d[".DS_Store"]["Iloc"] = (800, 800)
PY

if command -v SetFile >/dev/null 2>&1; then
  SetFile -a C "$MOUNT_POINT" || true
  SetFile -a V "$MOUNT_POINT/.background" || true
fi

sync
hdiutil detach "$MOUNT_DEV" -quiet
MOUNT_DEV=""

echo "[5/5] Compressing final read-only UDZO DMG..."
hdiutil convert "$RW_DMG" -format UDZO -imagekey zlib-level=9 -o "$OUT_DMG" >/dev/null
hdiutil verify "$OUT_DMG" >/dev/null
if [[ -e "$ARCHIVE_DMG" ]]; then
  mv "$ARCHIVE_DMG" "$ARCHIVE_DIR/NetLock-v${APP_VERSION}-${TS}.dmg"
fi
cp -p "$OUT_DMG" "$ARCHIVE_DMG"
echo "[OK] Built verified DMG: $OUT_DMG ($(du -sh "$OUT_DMG" | awk '{print $1}'))"
echo "[OK] Archived release copy: $ARCHIVE_DMG"
