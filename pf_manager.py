#!/usr/bin/python3
# [Decision: D-NET-01 | Pitfall: P-HARNESS-02]
# [Decision: D-NET-01 | Pitfall: P-NET-02]
"""Isolated macOS PF sub-anchor manager for NetGate (CampusGuard).

Uses `com.apple/000.NetGate` (evaluated first under `/etc/pf.conf`'s wildcard
`anchor "com.apple/*"` without replacing the root ruleset or clobbering
other VPN/proxy rules) and `pfctl -E` / `pfctl -X <token>` reference counting.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Literal

ANCHOR_PF_PATH = Path("/tmp/netgate.anchor.conf")
TOKEN_PATH = Path("/tmp/netgate.pf.token")
ANCHOR_NAME = "com.apple/000.NetGate"

PfMode = Literal["STANDBY", "TRUSTED", "LOCKDOWN", "RECONNECT_PROBE"]


def _run_pfctl(args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        ["pfctl", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def build_anchor_rules(
    mode: PfMode,
    wifi_iface: str = "en0",
    vpn_ifaces: list[str] | None = None,
) -> str:
    """Build PF sub-anchor rules.

    - TRUSTED: do not interfere with compliant traffic on trusted Wi-Fi + VPN
      (pass lo0, trusted Wi-Fi, and active VPN tunnel interfaces).
    - RECONNECT_PROBE: allow lo0 and DHCP handshake on Wi-Fi only; block drop
      quick ALL other traffic across ALL interfaces (Ethernet, USB, IPv4/IPv6).
    - LOCKDOWN: allow lo0 only; `block drop quick all` across ALL interfaces.
    """
    vpn_ifaces = vpn_ifaces or []
    lines = [
        f"# NetGate PF sub-anchor rules (mode={mode})",
        "pass quick on lo0 all",
    ]

    if mode == "STANDBY":
        # No VPN session armed yet -> pass traffic normally without blocking
        lines.append("pass quick all")
    elif mode == "TRUSTED":
        lines.append(f"pass quick on {wifi_iface} all")
        for iface in vpn_ifaces:
            lines.append(f"pass quick on {iface} all")
    elif mode == "RECONNECT_PROBE":
        lines.append(f"pass quick on {wifi_iface} inet proto udp from any port 68 to any port 67")
        lines.append(f"pass quick on {wifi_iface} inet proto udp from any port 67 to any port 68")
        lines.append("block drop quick all")
    else:  # LOCKDOWN — seal every physical/virtual egress interface
        lines.append("block drop quick all")

    return "\n".join(lines) + "\n"


def _acquire_pf_token() -> None:
    """Enable PF via reference-counted `pfctl -E` and persist token if new."""
    if TOKEN_PATH.exists() and TOKEN_PATH.read_text(encoding="utf-8").strip():
        return
    _, out, err = _run_pfctl(["-E"])
    combined = f"{out}\n{err}"
    m = re.search(r"Token\s*:\s*(\S+)", combined)
    if m:
        TOKEN_PATH.write_text(m.group(1).strip(), encoding="utf-8")


def _release_pf_token() -> None:
    """Release our PF enable reference token via `pfctl -X <token>`."""
    if not TOKEN_PATH.exists():
        return
    token = TOKEN_PATH.read_text(encoding="utf-8").strip()
    if token:
        _run_pfctl(["-X", token])
    TOKEN_PATH.unlink(missing_ok=True)


def apply_mode(
    mode: PfMode,
    wifi_iface: str = "en0",
    vpn_ifaces: list[str] | None = None,
    initial_load: bool = False,
) -> tuple[bool, str]:
    """Atomically apply rules into `com.apple/000.NetGate` without flushing root PF."""
    ANCHOR_PF_PATH.write_text(
        build_anchor_rules(mode=mode, wifi_iface=wifi_iface, vpn_ifaces=vpn_ifaces),
        encoding="utf-8",
    )
    if initial_load:
        _acquire_pf_token()

    rc, out, err = _run_pfctl(["-a", ANCHOR_NAME, "-f", str(ANCHOR_PF_PATH)])
    if rc != 0:
        return False, f"pfctl sub-anchor load failed: {err or out}"
    return True, f"PF sub-anchor ({ANCHOR_NAME}) switched to {mode}"


def verify_syntax(wifi_iface: str = "en0", vpn_ifaces: list[str] | None = None) -> tuple[bool, str]:
    """Dry-run PF syntax check using `pfctl -nf` on all 4 modes without loading."""
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".conf", encoding="utf-8", delete=True) as tmp:
        tmp_path = Path(tmp.name)
        for test_mode in ("STANDBY", "LOCKDOWN", "RECONNECT_PROBE", "TRUSTED"):
            tmp_path.write_text(
                build_anchor_rules(mode=test_mode, wifi_iface=wifi_iface, vpn_ifaces=vpn_ifaces),
                encoding="utf-8",
            )
            rc, out, err = _run_pfctl(["-nf", str(tmp_path)])
            if rc != 0:
                return False, f"{test_mode} syntax error: {err or out}"
    return True, "PF sub-anchor syntax check passed (all 4 modes)"


def restore_default_pf() -> tuple[bool, str]:
    """Flush `com.apple/000.NetGate` sub-anchor and release our PF token."""
    rc, out, err = _run_pfctl(["-a", ANCHOR_NAME, "-F", "all"])
    _release_pf_token()
    ANCHOR_PF_PATH.unlink(missing_ok=True)
    if rc != 0:
        return False, f"Failed to flush {ANCHOR_NAME}: {err or out}"
    return True, f"Flushed {ANCHOR_NAME} and released PF reference token"


def get_anchor_rules() -> str:
    """Return currently active rules in `com.apple/000.NetGate` (requires root)."""
    rc, out, err = _run_pfctl(["-a", ANCHOR_NAME, "-sr"])
    if rc != 0:
        return f"(unavailable: {err or out})"
    return out or "(empty)"
