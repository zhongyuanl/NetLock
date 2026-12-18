#!/usr/bin/env bash
# [Decision: D-NET-01 | Pitfall: P-NET-02]
# Cleanly unloads launchd services, restores PF/DNS/IPv6 snapshot, and removes /Library/PrivilegedHelperTools helpers.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "请使用 sudo 运行卸载脚本: sudo bash $0" >&2
  exit 1
fi

SUPPORT_DIR="/Library/Application Support/NetLock"
DAEMON_DEST="/Library/PrivilegedHelperTools/com.netlock.daemon"
WATCHDOG_DEST="/Library/PrivilegedHelperTools/com.netlock.watchdog"
DAEMON_PLIST="/Library/LaunchDaemons/com.netlock.daemon.plist"
WATCHDOG_PLIST="/Library/LaunchAgents/com.netlock.watchdog.plist"

echo "[1/3] 停止并卸载 launchd 服务..."
launchctl bootout system/com.netlock.daemon 2>/dev/null || true
CONSOLE_UID="$(stat -f%u /dev/console || true)"
if [[ -n "$CONSOLE_UID" && "$CONSOLE_UID" -gt 0 ]]; then
  launchctl bootout "gui/$CONSOLE_UID/com.netlock.watchdog" 2>/dev/null || true
fi

echo "[2/3] 清空 PF 子锚点并无损还原网络快照..."
if [[ -x "$DAEMON_DEST" ]]; then
  "$DAEMON_DEST" --root "$SUPPORT_DIR" --restore || true
fi
pfctl -a com.apple/000.NetGate -F all 2>/dev/null || true
if [[ -f /tmp/netgate.pf.token ]]; then
  TOKEN="$(cat /tmp/netgate.pf.token 2>/dev/null || true)"
  [[ -n "$TOKEN" ]] && pfctl -X "$TOKEN" 2>/dev/null || true
fi
rm -f /tmp/netgate.anchor.conf /tmp/netgate.pf.token

echo "[3/3] 移除 plist 与特权二进制..."
rm -f "$DAEMON_PLIST" "$WATCHDOG_PLIST" "$DAEMON_DEST" "$WATCHDOG_DEST"
if [[ -n "$CONSOLE_UID" && "$CONSOLE_UID" -gt 0 ]]; then
  CONSOLE_USER="$(stat -f%Su /dev/console || true)"
  if [[ -n "$CONSOLE_USER" && "$CONSOLE_USER" != "root" ]]; then
    USER_HOME="$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}' || true)"
    [[ -n "$USER_HOME" ]] && rm -f "$USER_HOME/Library/LaunchAgents/com.netlock.app.plist"
  fi
fi
echo "卸载并恢复完成。"
