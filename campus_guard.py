#!/usr/bin/python3
# [Decision: D-NET-01 | Pitfall: P-MAC-02]
# [Decision: D-NET-01 | Pitfall: P-NET-02]
"""NetGate (CampusGuard): macOS Wi-Fi + VPN Dual-Factor Isolation Engine.

Key safety invariants:
  1. Fail-closed on startup, wake, and any untrusted state (`block drop quick all`).
  2. NEVER deletes or mutates macOS saved Wi-Fi profiles/passwords.
  3. DNS override defaults to OFF (`follow_vpn`) so it does not fight TUN proxies.
  4. Exact IPv6 mode restoration (`Off`, `Automatic`, `LinkLocal`) + `--test-duration`
     dead-man's auto-rollback switch for safe live testing.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from datetime import datetime
from pathlib import Path

from net_events import NetworkEventMonitor
from net_probe import (
    detect_wifi_interface,
    get_boot_id,
    get_dns_servers,
    get_ipv6_mode,
    get_preferred_networks,
    get_vpn_state,
    get_wifi_state,
    run_cmd,
)
from pf_manager import PfMode, apply_mode, get_anchor_rules, restore_default_pf

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
STATE_DIR = BASE_DIR / ".state"
SNAPSHOT_PATH = STATE_DIR / "snapshot.json"
STATUS_PATH = STATE_DIR / "status.json"
SESSION_PATH = STATE_DIR / "session.json"
PID_PATH = STATE_DIR / "daemon.pid"
LOG_PATH = STATE_DIR / "events.log"
JSONL_LOG_PATH = STATE_DIR / "events.jsonl"

DNS_PRESETS: dict[str, list[str]] = {
    "follow_vpn": [],
    "auto": ["223.5.5.5", "1.1.1.1"],
    "cn": ["223.5.5.5", "119.29.29.29"],
    "global": ["1.1.1.1", "8.8.8.8"],
}


def log_event(message: str, level: str = "info") -> None:
    """Append a timestamped event to stdout, .state/events.log, and .state/events.jsonl."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {message}"
    print(line, flush=True)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    with JSONL_LOG_PATH.open("a", encoding="utf-8") as jf:
        jf.write(json.dumps({"ts": ts, "level": level, "message": message}, ensure_ascii=False) + "\n")


def notify_macos(title: str, message: str, sound: str = "Basso") -> None:
    """Send a native macOS notification (best-effort)."""
    safe_title = title.replace('"', '\\"')
    safe_msg = message.replace('"', '\\"')
    script = f'display notification "{safe_msg}" with title "{safe_title}" sound name "{sound}"'
    run_cmd(["osascript", "-e", script], timeout=2.0)


def write_runtime_status(payload: dict) -> None:
    """Atomically write live daemon state for the GUI dashboard."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATUS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(STATUS_PATH)


def require_root() -> None:
    if os.geteuid() != 0:
        print("错误: 此操作需要 root 权限，请使用 sudo 运行，例如:", file=sys.stderr)
        print(f"  sudo {Path(__file__).name} {' '.join(sys.argv[1:])}", file=sys.stderr)
        sys.exit(1)


def default_config(wifi_iface: str = "en0", service_name: str = "Wi-Fi") -> dict:
    return {
        "wifi_iface": wifi_iface,
        "service_name": service_name,
        "allowed_ssids": [],
        "blocked_ssids": [],
        "trusted_fingerprints": {},
        "blocked_fingerprints": {},
        "expected_vpn_ifaces": [],
        "watch_proxy_ports": [7890, 7897, 6152, 1080, 10808],
        "vpn_detect_mode": "auto",
        "dns_mode": "follow_vpn",
        "lock_dns": False,
        "locked_dns": ["223.5.5.5", "1.1.1.1"],
        "disable_ipv6": True,
        "wake_guard": True,
        "auto_reconnect_trusted": False,
        "launch_at_boot": True,
        "keep_running_on_close": True,
        "warn_vpn_without_guard": True,
        "appearance": "system",
        "poll_interval_sec": 0.5,
    }


def load_config() -> dict:
    if not CONFIG_PATH.exists():
        print(f"未找到配置文件 {CONFIG_PATH}。请先在界面中选择允许的 Wi-Fi 或运行 init-trust。", file=sys.stderr)
        sys.exit(1)
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    if "allowed_ssids" not in cfg:
        cfg["allowed_ssids"] = [cfg["trusted_ssid"]] if cfg.get("trusted_ssid") else []
    if "trusted_fingerprints" not in cfg:
        cfg["trusted_fingerprints"] = {}
        if cfg.get("trusted_router_ip") and cfg.get("trusted_router_mac"):
            key = cfg.get("trusted_ssid") or "default"
            cfg["trusted_fingerprints"][key] = {
                "router_ip": cfg["trusted_router_ip"],
                "router_mac": cfg["trusted_router_mac"].lower(),
            }
    cfg.setdefault("blocked_ssids", [])
    cfg.setdefault("blocked_fingerprints", {})
    cfg.setdefault("vpn_detect_mode", "auto")
    cfg.setdefault("dns_mode", "follow_vpn")
    cfg.setdefault("lock_dns", False)
    cfg.setdefault("wake_guard", True)
    return cfg


def is_wifi_trusted(wifi, cfg: dict) -> tuple[bool, str]:
    """Verify physical Wi-Fi against whitelist SSIDs, gateway fingerprints, and wired bypasses."""
    wired = getattr(wifi, "untrusted_wired_ifaces", None) or []
    if wired:
        return False, f"检测到非允许有线或外接网卡 ({', '.join(wired)})，禁止绕行"

    if not wifi.link_up or not wifi.router_ip:
        return False, "Wi-Fi 未连接或正在切换中"

    allowed_ssids = set(cfg.get("allowed_ssids") or [])
    blocked_ssids = set(cfg.get("blocked_ssids") or [])
    trusted_fps: dict = cfg.get("trusted_fingerprints") or {}
    blocked_fps: dict = cfg.get("blocked_fingerprints") or {}

    if wifi.ssid and not wifi.ssid_redacted:
        if wifi.ssid in blocked_ssids:
            return False, f"命中禁止 Wi-Fi ({wifi.ssid})"
        if allowed_ssids and wifi.ssid not in allowed_ssids:
            return False, f"当前 Wi-Fi ({wifi.ssid}) 不在允许列表中"
        fp = trusted_fps.get(wifi.ssid)
        if fp:
            exp_ip = fp.get("router_ip")
            exp_mac = (fp.get("router_mac") or "").lower()
            if exp_ip and wifi.router_ip != exp_ip:
                return False, f"网关 IP 异常 (当前={wifi.router_ip}, 预期={exp_ip})"
            if exp_mac and wifi.router_mac and wifi.router_mac.lower() != exp_mac:
                return False, f"网关 MAC 异常 (当前={wifi.router_mac}, 预期={exp_mac})"
        return True, f"已验证允许的 Wi-Fi ({wifi.ssid})"

    cur_mac = (wifi.router_mac or "").lower()
    for b_ssid, fp in blocked_fps.items():
        if fp.get("router_ip") == wifi.router_ip and (fp.get("router_mac") or "").lower() == cur_mac and cur_mac:
            return False, f"网关指纹命中禁止网络 ({b_ssid}: {wifi.router_ip})"

    if not trusted_fps:
        return False, "尚未记录允许网络的网关指纹"

    if not cur_mac:
        return False, f"无法解析网关 {wifi.router_ip} 的 MAC 地址"

    for t_ssid, fp in trusted_fps.items():
        if allowed_ssids and t_ssid not in allowed_ssids:
            continue
        if fp.get("router_ip") == wifi.router_ip and (fp.get("router_mac") or "").lower() == cur_mac:
            return True, f"网关指纹匹配允许网络 ({t_ssid}: {wifi.router_ip})"

    return False, f"当前网络 ({wifi.router_ip} / {cur_mac}) 不在允许列表中"


def save_snapshot(wifi_iface: str, service_name: str) -> None:
    """Save pre-isolation DNS and exact IPv6 state (never mutates saved Wi-Fi profiles)."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if SNAPSHOT_PATH.exists():
        return
    snapshot = {
        "saved_at": datetime.now().isoformat(),
        "wifi_iface": wifi_iface,
        "service_name": service_name,
        "dns_servers": get_dns_servers(service_name),
        "ipv6_mode": get_ipv6_mode(service_name),
    }
    SNAPSHOT_PATH.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
    log_event(f"已保存系统网络快照到 {SNAPSHOT_PATH} (原始 IPv6={snapshot['ipv6_mode']})")


def resolve_target_dns(cfg: dict) -> list[str]:
    """Return DNS servers to apply, or [] when following VPN (default)."""
    mode = cfg.get("dns_mode", "follow_vpn")
    if mode == "follow_vpn" and not cfg.get("lock_dns", False):
        return []
    if mode in DNS_PRESETS and mode != "follow_vpn":
        return DNS_PRESETS[mode]
    if mode == "custom" or cfg.get("lock_dns", False):
        return cfg.get("locked_dns", [])
    return []


def apply_hardening(cfg: dict, service_name: str) -> None:
    """Apply optional DNS preset and IPv6 off without touching saved Wi-Fi profiles."""
    target_dns = resolve_target_dns(cfg)
    if target_dns:
        rc, _, err = run_cmd(["networksetup", "-setdnsservers", service_name, *target_dns])
        if rc == 0:
            log_event(f"DNS 已按预设锁定为: {', '.join(target_dns)}")
        else:
            log_event(f"警告: DNS 锁定失败 ({err})")

    if cfg.get("disable_ipv6", True):
        rc, _, err = run_cmd(["networksetup", "-setv6off", service_name])
        if rc == 0:
            log_event(f"已关闭 {service_name} IPv6 防旁路")
        else:
            log_event(f"警告: 关闭 IPv6 失败 ({err})")


def restore_from_snapshot() -> None:
    """Restore exact pre-isolation DNS and IPv6 mode from snapshot."""
    if not SNAPSHOT_PATH.exists():
        log_event("未找到快照文件，跳过系统配置还原。")
        return

    snap = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    service_name = snap.get("service_name", "Wi-Fi")

    orig_dns = snap.get("dns_servers") or ["Empty"]
    run_cmd(["networksetup", "-setdnsservers", service_name, *orig_dns])
    log_event(f"已还原原始 DNS 配置: {orig_dns}")

    orig_v6 = (snap.get("ipv6_mode") or "").strip()
    if orig_v6 == "Automatic":
        run_cmd(["networksetup", "-setv6automatic", service_name])
        log_event("已还原 IPv6 为 Automatic")
    elif orig_v6 == "Off":
        run_cmd(["networksetup", "-setv6off", service_name])
        log_event("已保持原始 IPv6 Off 状态")
    elif orig_v6 in {"Link-local only", "LinkLocal"}:
        run_cmd(["networksetup", "-setv6linklocal", service_name])
        log_event("已还原 IPv6 为 Link-local")

    SNAPSHOT_PATH.unlink(missing_ok=True)


def load_persisted_session() -> bool:
    """Restore session_armed across launchd KeepAlive restarts within the same macOS boot."""
    if not SESSION_PATH.exists():
        return False
    try:
        data = json.loads(SESSION_PATH.read_text(encoding="utf-8"))
        if data.get("boot_id") == get_boot_id() and bool(data.get("session_armed")):
            return True
    except (json.JSONDecodeError, OSError):
        pass
    return False


def save_persisted_session(armed: bool) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = SESSION_PATH.with_suffix(".tmp")
    tmp.write_text(
        json.dumps({"boot_id": get_boot_id(), "session_armed": armed}, ensure_ascii=False),
        encoding="utf-8",
    )
    tmp.replace(SESSION_PATH)


def evaluate_guard_state(
    *,
    session_armed: bool,
    wifi_ok: bool,
    vpn_active: bool,
    event_requires_pre_lock: bool = False,
    wake_guard: bool = True,
) -> tuple[bool, PfMode, bool]:
    """Pure state-machine evaluation for NetLock / NetGate.

    Returns (new_session_armed, desired_pf_mode, should_pre_lock_first).
    """
    new_armed = bool(vpn_active)
    pre_lock = bool(new_armed and wake_guard and event_requires_pre_lock)
    if not vpn_active:
        desired: PfMode = "STANDBY"
    elif wifi_ok:
        desired = "TRUSTED"
    else:
        desired = "LOCKDOWN"
    return new_armed, desired, pre_lock


def cmd_status(_args: argparse.Namespace) -> None:
    wifi_iface, service_name = detect_wifi_interface()
    wifi = get_wifi_state(wifi_iface, service_name)
    cfg = load_config() if CONFIG_PATH.exists() else {}
    vpn = get_vpn_state(
        watch_ports=cfg.get("watch_proxy_ports"),
        expected_ifaces=cfg.get("expected_vpn_ifaces"),
        detect_mode=cfg.get("vpn_detect_mode", "auto"),
    )
    dns = get_dns_servers(service_name)
    v6 = get_ipv6_mode(service_name)

    print("=== NetGate 网络状态检查 ===")
    print(f"Wi-Fi 接口     : {wifi.interface} ({wifi.service_name})")
    print(f"主路由出口     : {wifi.primary_interface or '未知'}")
    if wifi.untrusted_wired_ifaces:
        print(f"外接有线旁路   : {', '.join(wifi.untrusted_wired_ifaces)} (警告)")
    print(f"本机 IP        : {wifi.ip_address or '未连接'}")
    print(f"网关 IP        : {wifi.router_ip or '无'}")
    print(f"网关 MAC       : {wifi.router_mac or '无'}")
    if wifi.ssid_redacted:
        print("当前 SSID      : <macOS 已隐私脱敏，使用网关 IP+MAC 指纹识别>")
    else:
        print(f"当前 SSID      : {wifi.ssid or '无'}")
    print(f"VPN/隧道状态   : {vpn.summary}")
    print(f"DNS 设置       : {', '.join(dns) if dns else 'DHCP / 跟随 VPN'}")
    print(f"IPv6 模式      : {v6}")

    if cfg:
        ok, reason = is_wifi_trusted(wifi, cfg)
        print(f"允许列表       : {cfg.get('allowed_ssids', [])}")
        print(f"禁止列表       : {cfg.get('blocked_ssids', [])}")
        print(f"可信网络校验   : {'[PASS] ' if ok else '[FAIL] '}{reason}")
        if ok and vpn.active:
            print("综合安全判定   : SAFE (允许的物理网络 + VPN 在线)")
        else:
            print("综合安全判定   : UNSAFE / 需要阻断 (若开启守护将全接口熔断)")
    else:
        print("配置文件       : 尚未初始化")

    if os.geteuid() == 0:
        print(f"PF 子锚点规则  :\n{get_anchor_rules()}")


def cmd_init_trust(args: argparse.Namespace) -> None:
    wifi_iface, service_name = detect_wifi_interface()
    wifi = get_wifi_state(wifi_iface, service_name)
    if not wifi.link_up or not wifi.router_ip or not wifi.router_mac:
        print("错误: 当前 Wi-Fi 未连接或无法获取网关 IP/MAC。", file=sys.stderr)
        sys.exit(1)

    preferred = get_preferred_networks(wifi_iface)
    vpn = get_vpn_state()
    trusted_ssid = args.ssid or wifi.ssid or (preferred[0] if preferred else "TrustedWiFi")

    cfg = load_config() if CONFIG_PATH.exists() else default_config(wifi_iface, service_name)
    if trusted_ssid not in cfg["allowed_ssids"]:
        cfg["allowed_ssids"].append(trusted_ssid)
    if trusted_ssid in cfg["blocked_ssids"]:
        cfg["blocked_ssids"].remove(trusted_ssid)
    cfg["trusted_fingerprints"][trusted_ssid] = {
        "router_ip": wifi.router_ip,
        "router_mac": wifi.router_mac,
    }
    for b in args.block or []:
        if b not in cfg["blocked_ssids"] and b not in cfg["allowed_ssids"]:
            cfg["blocked_ssids"].append(b)
    if vpn.routed_tuns:
        cfg["expected_vpn_ifaces"] = sorted(set(cfg.get("expected_vpn_ifaces", [])) | set(vpn.routed_tuns))

    CONFIG_PATH.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"已更新可信网络配置: {CONFIG_PATH}")
    print(json.dumps(cfg, indent=2, ensure_ascii=False))


def _attempt_reconnect_trusted(wifi_iface: str, target_ssid: str, active_vpns: list[str]) -> None:
    """Switch back to an allowed Wi-Fi using DHCP-only RECONNECT_PROBE then re-lock."""
    log_event(f"尝试切回允许的 Wi-Fi: {target_ssid} (仅放行 DHCP 握手，绝不放行普通流量)...")
    apply_mode("RECONNECT_PROBE", wifi_iface=wifi_iface, vpn_ifaces=active_vpns)
    run_cmd(["networksetup", "-setairportnetwork", wifi_iface, target_ssid], timeout=10.0)
    time.sleep(2.0)
    apply_mode("LOCKDOWN", wifi_iface=wifi_iface, vpn_ifaces=active_vpns)


def cmd_guard(args: argparse.Namespace) -> None:
    require_root()
    cfg = load_config()
    wifi_iface = cfg.get("wifi_iface", "en0")
    service_name = cfg.get("service_name", "Wi-Fi")
    interval = float(args.interval or cfg.get("poll_interval_sec", 0.5))
    test_duration = float(args.test_duration) if args.test_duration else None

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    PID_PATH.write_text(str(os.getpid()), encoding="utf-8")

    save_snapshot(wifi_iface, service_name)

    disarm_flag = STATE_DIR / "disarm.flag"
    reconnect_flag = STATE_DIR / "reconnect.flag"
    disarm_flag.unlink(missing_ok=True)
    reconnect_flag.unlink(missing_ok=True)

    # Fail-Closed on boot: ALWAYS load LOCKDOWN first, then evaluate STANDBY vs TRUSTED
    session_armed = load_persisted_session()
    current_pf_mode: PfMode = "LOCKDOWN"
    ok_boot, msg_boot = apply_mode("LOCKDOWN", wifi_iface=wifi_iface, initial_load=True)
    if not ok_boot:
        log_event(f"启动失败，无法加载 PF 保护锚点: {msg_boot}", level="error")
        sys.exit(1)

    apply_hardening(cfg, service_name)

    monitor = NetworkEventMonitor(BASE_DIR)
    caps = monitor.start()
    log_event(
        f"事件驱动底座已就绪 (SCDynamicStore={caps['sc_dynamic_store']}, "
        f"SwiftCW/Sleep={caps['swift_cw_workspace']}, 启动初始态=LOCKDOWN)"
    )

    stop_requested = False

    def _handle_signal(_signum, _frame):
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    start_mono = time.monotonic()
    prev_wall = time.time()
    prev_mono = start_mono
    pending_pre_lock = False

    if test_duration:
        log_event(f"NetGate 已启动【{int(test_duration)} 秒防锁死测试模式】，到期将自动恢复默认网络...")
    else:
        log_event("NetGate 守护已启动（启动即落锁验真；未开 VPN 自动进 STANDBY，开 VPN 即刻锁存防跳网）...")

    try:
        while not stop_requested:
            if test_duration and (time.monotonic() - start_mono) >= test_duration:
                log_event(f"已达到测试时限 ({int(test_duration)} 秒)，自动触发安全回滚...")
                break

            if CONFIG_PATH.exists():
                cfg = load_config()

            if disarm_flag.exists():
                disarm_flag.unlink(missing_ok=True)
                if session_armed:
                    session_armed = False
                    save_persisted_session(False)
                    log_event("用户确认已退出 VPN，解除本轮锁定并恢复正常放行 (STANDBY)")

            now_wall = time.time()
            now_mono = time.monotonic()
            drift_wake = (now_wall - prev_wall) - (now_mono - prev_mono) > 1.5
            prev_wall, prev_mono = now_wall, now_mono

            wake_guard = bool(cfg.get("wake_guard", True))
            if (pending_pre_lock or drift_wake) and session_armed and wake_guard and current_pf_mode != "LOCKDOWN":
                reason_tag = "系统休眠/唤醒" if drift_wake else "网络/睡眠事件"
                log_event(f"检测到{reason_tag}，执行先锁后验 (LOCKDOWN)...", level="warn")
                apply_mode("LOCKDOWN", wifi_iface=wifi_iface)
                current_pf_mode = "LOCKDOWN"
            pending_pre_lock = False

            wifi = get_wifi_state(wifi_iface, service_name)
            vpn = get_vpn_state(
                watch_ports=cfg.get("watch_proxy_ports"),
                expected_ifaces=cfg.get("expected_vpn_ifaces"),
                detect_mode=cfg.get("vpn_detect_mode", "auto"),
            )
            wifi_ok, wifi_reason = is_wifi_trusted(wifi, cfg)

            prev_armed = session_armed
            session_armed, desired_mode, _ = evaluate_guard_state(
                session_armed=session_armed,
                wifi_ok=wifi_ok,
                vpn_active=vpn.active,
                wake_guard=wake_guard,
            )
            if session_armed and not prev_armed:
                save_persisted_session(True)
                log_event(f"检测到 VPN 启动 ({vpn.summary})，已自动开启防跳网锁定！")

            active_vpns = sorted(set(vpn.routed_tuns) | set(cfg.get("expected_vpn_ifaces", [])))

            if reconnect_flag.exists():
                target_req = reconnect_flag.read_text(encoding="utf-8").strip()
                reconnect_flag.unlink(missing_ok=True)
                allowed_list = cfg.get("allowed_ssids") or []
                target_ssid = target_req if target_req in allowed_list else (allowed_list[0] if allowed_list else "")
                if target_ssid:
                    _attempt_reconnect_trusted(wifi_iface, target_ssid, active_vpns)
                    current_pf_mode = "LOCKDOWN"
                    continue

            if desired_mode != current_pf_mode:
                ok, msg = apply_mode(
                    desired_mode,
                    wifi_iface=wifi_iface,
                    vpn_ifaces=active_vpns,
                    initial_load=False,
                )
                if not ok:
                    log_event(f"严重错误: {msg}", level="error")
                else:
                    current_pf_mode = desired_mode
                    if desired_mode == "STANDBY":
                        log_event("状态 -> STANDBY (未开 VPN，正常放行)")
                    elif desired_mode == "TRUSTED":
                        log_event(f"状态 -> TRUSTED (放行): {wifi_reason} | {vpn.summary}")
                        notify_macos("防跳网保护已生效", "检测到 VPN 在线，已锁定仅允许安全 Wi-Fi")
                    else:
                        reason = wifi_reason if not wifi_ok else "VPN 隧道已断开"
                        log_event(f"警报! 状态 -> LOCKDOWN (全接口熔断): {reason}", level="alert")
                        notify_macos(
                            "已为你暂停联网防泄漏",
                            f"检测到异常（{reason}），已切断全部外网连接。",
                        )

                        allowed_list = cfg.get("allowed_ssids") or []
                        if not wifi_ok and cfg.get("auto_reconnect_trusted") and allowed_list:
                            _attempt_reconnect_trusted(wifi_iface, allowed_list[0], active_vpns)

            write_runtime_status(
                {
                    "running": True,
                    "pid": os.getpid(),
                    "session_armed": session_armed,
                    "pf_mode": current_pf_mode,
                    "wifi_ok": wifi_ok,
                    "wifi_reason": wifi_reason,
                    "vpn_active": vpn.active,
                    "vpn_summary": vpn.summary,
                    "router_ip": wifi.router_ip,
                    "router_mac": wifi.router_mac,
                    "ssid": None if wifi.ssid_redacted else wifi.ssid,
                    "primary_interface": wifi.primary_interface,
                    "untrusted_wired_ifaces": wifi.untrusted_wired_ifaces,
                    "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
            )
            ev = monitor.wait_event(timeout=interval)
            if ev.kind != "tick" and ev.require_pre_lock:
                pending_pre_lock = True
                if session_armed and wake_guard and current_pf_mode != "LOCKDOWN":
                    log_event(f"事件触发 ({ev.kind}: {ev.detail})，立即先落锁 (LOCKDOWN)...", level="warn")
                    apply_mode("LOCKDOWN", wifi_iface=wifi_iface)
                    current_pf_mode = "LOCKDOWN"
    finally:
        monitor.stop()
        log_event("正在退出 NetGate 并无损还原系统网络...")
        ok, msg = restore_default_pf()
        log_event(msg if ok else f"PF 还原异常: {msg}")
        restore_from_snapshot()
        save_persisted_session(False)
        write_runtime_status({"running": False, "pf_mode": "OFF", "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
        PID_PATH.unlink(missing_ok=True)
        log_event("NetGate 已安全退出。")


def cmd_disarm(_args: argparse.Namespace) -> None:
    """Signal the running daemon to clear the VPN session latch back to STANDBY."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    (STATE_DIR / "disarm.flag").write_text("1", encoding="utf-8")
    print("已发送解除本轮 VPN 锁定信号，等待守护恢复待命放行 (STANDBY)。")


def cmd_reconnect(args: argparse.Namespace) -> None:
    """Signal the running daemon to switch back to an allowed Wi-Fi."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    (STATE_DIR / "reconnect.flag").write_text(args.ssid or "", encoding="utf-8")
    print("已发送切回允许 Wi-Fi 信号。")


def cmd_stop(_args: argparse.Namespace) -> None:
    require_root()
    if PID_PATH.exists():
        try:
            pid = int(PID_PATH.read_text(encoding="utf-8").strip())
            os.kill(pid, signal.SIGTERM)
            for _ in range(20):
                try:
                    os.kill(pid, 0)
                    time.sleep(0.25)
                except ProcessLookupError:
                    break
            log_event(f"已停止后台守护进程 (PID={pid})")
            return
        except (ValueError, ProcessLookupError, OSError):
            PID_PATH.unlink(missing_ok=True)
    cmd_disable(_args)


def cmd_lockdown(args: argparse.Namespace) -> None:
    require_root()
    cfg = load_config() if CONFIG_PATH.exists() else {}
    wifi_iface = cfg.get("wifi_iface", "en0")
    ok, msg = apply_mode("LOCKDOWN", wifi_iface=wifi_iface, initial_load=True)
    log_event(msg)
    if not ok:
        sys.exit(1)
    if args.test_duration:
        log_event(f"将在 {int(args.test_duration)} 秒后自动解除熔断恢复网络...")
        time.sleep(float(args.test_duration))
        cmd_disable(args)


def cmd_disable(_args: argparse.Namespace) -> None:
    require_root()
    ok, msg = restore_default_pf()
    log_event(msg)
    restore_from_snapshot()
    write_runtime_status({"running": False, "pf_mode": "OFF", "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
    PID_PATH.unlink(missing_ok=True)
    if not ok:
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="NetGate macOS 双因子防跳网隔离引擎")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="查看当前 Wi-Fi 指纹、VPN 与隔离状态（无需 sudo）")

    p_init = sub.add_parser("init-trust", help="将当前连接的网络加入允许列表并记录指纹")
    p_init.add_argument("--ssid", help="显式指定允许的 Wi-Fi 名称")
    p_init.add_argument("--block", nargs="*", help="同时标记为禁止的受限网络 SSID 列表")

    p_guard = sub.add_parser("guard", help="启动双因子隔离与实时防跳网熔断守护（需 sudo）")
    p_guard.add_argument("--interval", type=float, default=0.5, help="兜底巡检间隔（秒），默认 0.5")
    p_guard.add_argument("--test-duration", type=float, help="安全测试模式：运行指定秒数（如 60）后自动恢复原网络")

    sub.add_parser("disarm", help="用户确认已退出 VPN 时，解除本轮锁定并恢复待命放行 (STANDBY)")
    p_rec = sub.add_parser("reconnect", help="请求守护进程切回指定允许的 Wi-Fi")
    p_rec.add_argument("--ssid", help="目标允许 Wi-Fi 名称")
    sub.add_parser("stop", help="优雅停止后台守护进程并还原网络（需 sudo）")

    p_lock = sub.add_parser("lockdown", help="手动进入全接口 PF 熔断状态（需 sudo）")
    p_lock.add_argument("--test-duration", type=float, default=60.0, help="防锁死自动恢复秒数，默认 60 秒")

    sub.add_parser("disable", help="退出隔离并无损恢复 PF 锚点、DNS 与 IPv6（需 sudo）")

    args = parser.parse_args()
    dispatch = {
        "status": cmd_status,
        "init-trust": cmd_init_trust,
        "guard": cmd_guard,
        "disarm": cmd_disarm,
        "reconnect": cmd_reconnect,
        "stop": cmd_stop,
        "lockdown": cmd_lockdown,
        "disable": cmd_disable,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
