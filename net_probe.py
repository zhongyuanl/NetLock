#!/usr/bin/python3
# [Decision: D-NET-01 | Pitfall: P-MAC-01]
# [Decision: D-NET-01 | Pitfall: P-NET-01]
"""Read-only macOS network inspection helpers for CampusGuard."""

from __future__ import annotations

import re
import socket
import subprocess
from dataclasses import dataclass, field


def run_cmd(cmd: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    """Run a subprocess and return (returncode, stdout, stderr)."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "Command timed out"
    except OSError as exc:
        return 127, "", str(exc)


@dataclass
class WifiState:
    interface: str = "en0"
    service_name: str = "Wi-Fi"
    link_up: bool = False
    ip_address: str | None = None
    router_ip: str | None = None
    router_mac: str | None = None
    ssid: str | None = None
    ssid_redacted: bool = False
    primary_interface: str | None = None
    untrusted_wired_ifaces: list[str] = field(default_factory=list)


@dataclass
class VpnState:
    active: bool = False
    interfaces: list[str] = field(default_factory=list)
    routed_tuns: list[str] = field(default_factory=list)
    proxy_ports_open: list[int] = field(default_factory=list)
    summary: str = "No VPN detected"


def detect_wifi_interface() -> tuple[str, str]:
    """Detect the primary Wi-Fi BSD device name and Network Service name."""
    rc, out, _ = run_cmd(["networksetup", "-listallhardwareports"])
    if rc == 0:
        blocks = out.split("\n\n")
        for block in blocks:
            if "Hardware Port: Wi-Fi" in block or "Hardware Port: AirPort" in block:
                port_match = re.search(r"Hardware Port:\s*(.+)", block)
                dev_match = re.search(r"Device:\s*(\S+)", block)
                if dev_match:
                    service = port_match.group(1).strip() if port_match else "Wi-Fi"
                    return dev_match.group(1).strip(), service
    return "en0", "Wi-Fi"


def detect_primary_and_wired_egress(wifi_iface: str = "en0") -> tuple[str | None, list[str]]:
    """Inspect Global IPv4 PrimaryInterface and default gateway routes for non-Wi-Fi physical interfaces."""
    primary_iface: str | None = None
    wired_ifaces: set[str] = set()

    try:
        proc = subprocess.run(
            ["scutil"],
            input="show State:/Network/Global/IPv4\n",
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            pm = re.search(r"PrimaryInterface\s*:\s*(\S+)", proc.stdout)
            if pm:
                primary_iface = pm.group(1).strip()
                if primary_iface != wifi_iface and not re.match(r"^(?:utun|ppp|ipsec|lo)\d*$", primary_iface):
                    wired_ifaces.add(primary_iface)
    except (subprocess.TimeoutExpired, OSError):
        pass

    rc_rt, rt_out, _ = run_cmd(["netstat", "-rn", "-f", "inet"], timeout=2.0)
    if rc_rt == 0 and rt_out:
        for line in rt_out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "default":
                flags, netif = parts[2], parts[3]
                if "G" in flags and netif != wifi_iface and not re.match(r"^(?:utun|ppp|ipsec|lo|bridge)\d*$", netif):
                    wired_ifaces.add(netif)

    return primary_iface, sorted(wired_ifaces)


def get_boot_id() -> str:
    """Return kernel boottime string to distinguish launchd restarts from clean macOS reboots."""
    rc, out, _ = run_cmd(["sysctl", "-n", "kern.boottime"], timeout=2.0)
    return out.strip() if rc == 0 and out else "unknown"


def get_wifi_state(interface: str = "en0", service_name: str = "Wi-Fi") -> WifiState:
    """Inspect current Wi-Fi association, IP, gateway IP, gateway MAC, and wired bypass state."""
    state = WifiState(interface=interface, service_name=service_name)

    rc, summary, _ = run_cmd(["ipconfig", "getsummary", interface])
    if rc == 0 and summary:
        router_m = re.search(r"^\s*Router\s*:\s*(\S+)", summary, re.MULTILINE)
        ssid_m = re.search(r"^\s*SSID\s*:\s*(.+)$", summary, re.MULTILINE)
        if router_m:
            state.router_ip = router_m.group(1).strip()
        if ssid_m:
            raw_ssid = ssid_m.group(1).strip()
            if raw_ssid == "<redacted>":
                state.ssid_redacted = True
            else:
                state.ssid = raw_ssid

    rc_ip, ip_out, _ = run_cmd(["ipconfig", "getifaddr", interface])
    if rc_ip == 0 and ip_out:
        state.ip_address = ip_out.strip()
        state.link_up = True

    if state.router_ip:
        arp_pattern = (
            r"\(" + re.escape(state.router_ip) + r"\)\s+at\s+([0-9a-fA-F:]{11,17})\s+on\s+" + re.escape(interface)
        )
        rc_arp, arp_out, _ = run_cmd(["arp", "-an"])
        mac_m = re.search(arp_pattern, arp_out) if rc_arp == 0 else None
        if not mac_m:
            # Refresh local ARP cache on the physical Wi-Fi interface (bypassing utun)
            run_cmd(["ping", "-c", "1", "-W", "300", "-b", interface, state.router_ip], timeout=1.5)
            rc_arp, arp_out, _ = run_cmd(["arp", "-an"])
            mac_m = re.search(arp_pattern, arp_out) if rc_arp == 0 else None
        if mac_m:
            state.router_mac = mac_m.group(1).lower()

    # Fallback SSID check if unredacted via networksetup
    if state.ssid is None and not state.ssid_redacted:
        rc_ns, ns_out, _ = run_cmd(["networksetup", "-getairportnetwork", interface])
        if rc_ns == 0 and "Current Wi-Fi Network:" in ns_out:
            state.ssid = ns_out.split("Current Wi-Fi Network:", 1)[1].strip()

    state.primary_interface, state.untrusted_wired_ifaces = detect_primary_and_wired_egress(interface)
    return state


def get_vpn_state(
    watch_ports: list[int] | None = None,
    expected_ifaces: list[str] | None = None,
    detect_mode: str = "auto",
) -> VpnState:
    """Detect active VPN tunnels (utun/ppp/ipsec with routes) or local proxy ports."""
    watch_ports = watch_ports or [7890, 7897, 6152, 1080, 10808]
    expected_ifaces = expected_ifaces or []
    check_tun = detect_mode in {"auto", "tun_only"}
    check_ports = detect_mode in {"auto", "ports_only"}

    iface_with_ip: set[str] = set()
    routed_tuns: set[str] = set()
    if check_tun:
        # 1. Inspect utun/ppp/ipsec interfaces that have assigned IPv4/IPv6 addresses
        rc_if, if_out, _ = run_cmd(["ifconfig"])
        if rc_if == 0:
            current_iface = None
            for line in if_out.splitlines():
                hdr = re.match(r"^((?:utun|ppp|ipsec)\d+):", line)
                if hdr:
                    current_iface = hdr.group(1)
                elif line and not line[0].isspace():
                    current_iface = None
                elif current_iface and ("inet " in line or "inet6 " in line):
                    # Ignore link-local fe80:: only interfaces
                    if "inet " in line or ("inet6 " in line and "fe80:" not in line):
                        iface_with_ip.add(current_iface)

        # 2. Check routing table to distinguish real VPN tunnels from VM/bridge utuns
        rc_rt, rt_out, _ = run_cmd(["netstat", "-rn", "-f", "inet"])
        if rc_rt == 0:
            tun_dests = {
                "default", "0/1", "0.0.0.0/1", "128.0/1", "128.0.0.0/1",
                "1", "2/7", "4/6", "8/5", "8/7", "16/4", "32/3", "64/2", "64/3",
            }
            for line in rt_out.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    dest, netif = parts[0], parts[3]
                    if netif in iface_with_ip and dest in tun_dests:
                        routed_tuns.add(netif)

        # Include explicitly expected interfaces if they have an IP
        for exp in expected_ifaces:
            if exp in iface_with_ip:
                routed_tuns.add(exp)

    # 3. Check local proxy ports if configured
    open_ports: list[int] = []
    if check_ports:
        for port in watch_ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    open_ports.append(port)

    active = bool(routed_tuns) or bool(open_ports)
    parts: list[str] = []
    if routed_tuns:
        parts.append(f"TUN/VPN={','.join(sorted(routed_tuns))}")
    if open_ports:
        parts.append(f"ProxyPort={','.join(str(p) for p in open_ports)}")
    summary = " | ".join(parts) if parts else "No active VPN/Proxy detected"

    return VpnState(
        active=active,
        interfaces=sorted(iface_with_ip),
        routed_tuns=sorted(routed_tuns),
        proxy_ports_open=open_ports,
        summary=summary,
    )


def get_preferred_networks(interface: str = "en0") -> list[str]:
    """Return macOS preferred Wi-Fi SSIDs in priority order."""
    rc, out, _ = run_cmd(["networksetup", "-listpreferredwirelessnetworks", interface])
    if rc != 0:
        return []
    lines = [line.strip() for line in out.splitlines()[1:] if line.strip()]
    return lines


def get_dns_servers(service_name: str = "Wi-Fi") -> list[str]:
    """Return configured DNS servers for the Wi-Fi service (Empty if DHCP default)."""
    rc, out, _ = run_cmd(["networksetup", "-getdnsservers", service_name])
    if rc != 0:
        return []
    if "There aren't any DNS Servers set" in out:
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


def get_ipv6_mode(service_name: str = "Wi-Fi") -> str:
    """Return IPv6 configuration mode for the Wi-Fi service."""
    rc, out, _ = run_cmd(["networksetup", "-getinfo", service_name])
    if rc != 0:
        return "Unknown"
    for line in out.splitlines():
        if line.startswith("IPv6:"):
            return line.split(":", 1)[1].strip()
    return "Unknown"
