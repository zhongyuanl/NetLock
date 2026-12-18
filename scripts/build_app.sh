#!/usr/bin/env bash
# [Decision: D-UI-01 | Pitfall: P-UI-01]
# [Decision: D-NET-01 | Pitfall: P-NET-02]
# Build release NetLock.app bundle, NetLockDaemon, and NetLockWatchdog (zero-privilege).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKG="$ROOT/NetLockApp"
OUT="$ROOT/build"
APP="$OUT/NetLock.app"
CONTENTS="$APP/Contents"
MACOS="$CONTENTS/MacOS"
RES="$CONTENTS/Resources"

if [[ ! -f "$PKG/Resources/AppIcon.icns" ]]; then
  bash "$ROOT/scripts/build_icons.sh"
fi

echo "[1/3] Compiling Swift 6 release binaries..."
swift build --package-path "$PKG" -c release

BIN_DIR="$(swift build --package-path "$PKG" -c release --show-bin-path)"
HELPERS="$CONTENTS/Helpers"
mkdir -p "$MACOS" "$RES" "$HELPERS"

cp "$BIN_DIR/NetLockApp" "$MACOS/NetLockApp"
cp "$BIN_DIR/NetLockDaemon" "$OUT/NetLockDaemon"
cp "$BIN_DIR/NetLockWatchdog" "$OUT/NetLockWatchdog"
cp "$BIN_DIR/NetLockDaemon" "$HELPERS/com.netlock.daemon"
cp "$BIN_DIR/NetLockWatchdog" "$HELPERS/com.netlock.watchdog"
cp "$ROOT/packaging/com.netlock.daemon.plist" "$HELPERS/com.netlock.daemon.plist"
cp "$ROOT/packaging/com.netlock.watchdog.plist" "$HELPERS/com.netlock.watchdog.plist"
cp "$PKG/Resources/Info.plist" "$CONTENTS/Info.plist"
cp "$PKG/Resources/AppIcon.icns" "$RES/AppIcon.icns"
cp "$ROOT/design/netlock-logo.svg" "$RES/netlock-logo.svg"

echo "[2/3] Codesigning NetLock.app & helper binaries..."
codesign --force --sign - --identifier com.netlock.daemon "$OUT/NetLockDaemon"
codesign --force --sign - --identifier com.netlock.watchdog "$OUT/NetLockWatchdog"
codesign --force --sign - --identifier com.netlock.daemon "$HELPERS/com.netlock.daemon"
codesign --force --sign - --identifier com.netlock.watchdog "$HELPERS/com.netlock.watchdog"
codesign --force --deep --sign - --identifier com.netlock.app "$APP"

echo "[3/3] Build complete:"
echo "  App Bundle : $APP"
echo "  Daemon     : $OUT/NetLockDaemon"
echo "  Watchdog   : $OUT/NetLockWatchdog"
