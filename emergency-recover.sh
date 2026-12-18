#!/usr/bin/env bash
# [Decision: D-NET-01 | Pitfall: P-MAC-02]
# [Decision: D-NET-01 | Pitfall: P-NET-02]
set -euo pipefail

echo "=== NetGate 紧急逃生恢复脚本 ==="
if [[ $EUID -ne 0 ]]; then
  echo "请使用 sudo 运行: sudo $0"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "[1/3] 清空 com.apple/000.NetGate 子锚点并释放 PF 引用令牌..."
pfctl -a com.apple/000.NetGate -F all 2>/dev/null || true
pfctl -a campus_guard -F all 2>/dev/null || true
if [[ -f /tmp/netgate.pf.token ]]; then
  TOKEN="$(cat /tmp/netgate.pf.token 2>/dev/null || true)"
  if [[ -n "$TOKEN" ]]; then
    pfctl -X "$TOKEN" 2>/dev/null || true
  fi
fi
rm -f /tmp/netgate.anchor.conf /tmp/netgate.pf.token /tmp/campus_guard_main.pf.conf /tmp/campus_guard.anchor.conf

echo "[2/3] 从快照无损恢复原始 DNS 与 IPv6 状态..."
if [[ -f "$SCRIPT_DIR/.state/snapshot.json" ]]; then
  /usr/bin/python3 "$SCRIPT_DIR/campus_guard.py" disable || true
fi

echo "[3/3] 恢复完成！当前网络状态："
/usr/bin/python3 "$SCRIPT_DIR/campus_guard.py" status
