#!/usr/bin/env bash
# [Decision: D-NET-01 | Pitfall: P-NET-02]
# Stage 3 Live L3 Verification Runner (uses --test-duration 60 dead-man switch for宿主机安全).
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "请使用 sudo 在本地终端运行真机 5 场景验收: sudo bash $0" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DAEMON="${1:-$ROOT/build/NetLockDaemon}"
if [[ ! -x "$DAEMON" ]]; then
  DAEMON="/Library/PrivilegedHelperTools/com.netlock.daemon"
fi

echo "=== NetLock 阶段 3 · 5 大场景真机 L3 验收引导（含 60 秒自动回滚） ==="
echo "请确认已先配置好允许 Wi-Fi (例如 ./campus_guard.py init-trust --ssid MyRouter_5G)"
echo ""
echo "场景 A (允许 Wi-Fi + VPN 在线正常上网) & 场景 B (切 Wi-Fi / 插有线瞬时熔断) & 场景 C (断 VPN 立即熔断):"
echo "  即将启动 60 秒防锁死测试守护，60 秒后自动清空 PF 并精确还原 DNS/IPv6。"
echo "  可在另一终端实时查看状态与日志:"
echo "    tail -f '$ROOT/.state/events.log'"
echo "    cat '$ROOT/.state/status.json'"
echo ""
"$DAEMON" --root "$ROOT" --daemon --test-duration 60

echo ""
echo "=== 场景 E 检查：验证 PF 子锚点已清空、快照已还原 ==="
RULES="$(pfctl -a com.apple/000.NetGate -sr 2>/dev/null || true)"
if [[ -z "$RULES" ]]; then
  echo "[PASS] PF 子锚点 com.apple/000.NetGate 已清空"
else
  echo "[WARN] PF 子锚点仍有残留规则: $RULES"
fi
/usr/bin/python3 "$ROOT/campus_guard.py" status
