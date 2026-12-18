#!/usr/bin/env bash
# [Decision: D-NET-01 | Pitfall: P-NET-02]
# Stage 3 Installer: installs NetLockDaemon & NetLockWatchdog to /Library/PrivilegedHelperTools,
# copies NetLock.app to /Applications, and registers launchd KeepAlive services.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "请使用 sudo 运行安装脚本: sudo bash $0" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/build"
SUPPORT_DIR="/Library/Application Support/NetLock"
HELPER_DIR="/Library/PrivilegedHelperTools"
DAEMON_DEST="$HELPER_DIR/com.netlock.daemon"
WATCHDOG_DEST="$HELPER_DIR/com.netlock.watchdog"
DAEMON_PLIST="/Library/LaunchDaemons/com.netlock.daemon.plist"
WATCHDOG_PLIST="/Library/LaunchAgents/com.netlock.watchdog.plist"

if [[ ! -d "$OUT/NetLock.app" || ! -f "$OUT/NetLockDaemon" || ! -f "$OUT/NetLockWatchdog" ]]; then
  echo "未找到编译产物，请先在普通用户下执行: bash scripts/build_app.sh" >&2
  exit 1
fi

echo "[1/5] 初始化系统级配置目录 $SUPPORT_DIR ..."
mkdir -p "$SUPPORT_DIR/.state"
if [[ -f "$ROOT/config.json" && ! -f "$SUPPORT_DIR/config.json" ]]; then
  cp "$ROOT/config.json" "$SUPPORT_DIR/config.json"
fi
chown -R root:admin "$SUPPORT_DIR"
chmod 775 "$SUPPORT_DIR" "$SUPPORT_DIR/.state"
[[ -f "$SUPPORT_DIR/config.json" ]] && chmod 664 "$SUPPORT_DIR/config.json" || true

echo "[2/5] 安装特权守护与看门狗至 $HELPER_DIR ..."
mkdir -p "$HELPER_DIR"
install -o root -g wheel -m 0755 "$OUT/NetLockDaemon" "$DAEMON_DEST"
install -o root -g wheel -m 0755 "$OUT/NetLockWatchdog" "$WATCHDOG_DEST"
codesign --force --sign - --identifier com.netlock.daemon "$DAEMON_DEST"
codesign --force --sign - --identifier com.netlock.watchdog "$WATCHDOG_DEST"

echo "[3/5] 安装 NetLock.app 至 /Applications/NetLock.app ..."
rm -rf /Applications/NetLock.app
cp -R "$OUT/NetLock.app" /Applications/NetLock.app
chown -R root:wheel /Applications/NetLock.app

echo "[4/5] 注册 launchd 开机自启守护与看门狗..."
launchctl bootout system/com.netlock.daemon 2>/dev/null || true
for _ in $(seq 1 15); do
  launchctl print system/com.netlock.daemon >/dev/null 2>&1 || break
  sleep 0.2
done
install -o root -g wheel -m 0644 "$ROOT/packaging/com.netlock.daemon.plist" "$DAEMON_PLIST"
launchctl bootstrap system "$DAEMON_PLIST" || {
  sleep 1
  launchctl bootstrap system "$DAEMON_PLIST"
}

CONSOLE_UID="$(stat -f%u /dev/console || true)"
install -o root -g wheel -m 0644 "$ROOT/packaging/com.netlock.watchdog.plist" "$WATCHDOG_PLIST"
if [[ -n "$CONSOLE_UID" && "$CONSOLE_UID" -gt 0 ]]; then
  launchctl bootout "gui/$CONSOLE_UID/com.netlock.watchdog" 2>/dev/null || true
  launchctl bootstrap "gui/$CONSOLE_UID" "$WATCHDOG_PLIST" || true
fi

echo "[5/5] 安装完成！状态校验："
"$DAEMON_DEST" --root "$SUPPORT_DIR" --status
