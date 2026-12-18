#!/usr/bin/python3
# [Decision: D-NET-01 | Pitfall: P-NET-02]
# [Decision: D-HARNESS-02 | Pitfall: P-HARNESS-02]
"""Stage 1 unit test suite for NetLock / NetGate (100% mocked, zero host side effects)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import campus_guard  # noqa: E402
import net_events  # noqa: E402
import net_probe  # noqa: E402
import pf_manager  # noqa: E402


class TestPfRules(unittest.TestCase):
    def test_standby_rules(self) -> None:
        rules = pf_manager.build_anchor_rules("STANDBY", wifi_iface="en0")
        self.assertIn("pass quick on lo0 all", rules)
        self.assertIn("pass quick all", rules)
        self.assertNotIn("block drop quick all", rules)

    def test_trusted_rules(self) -> None:
        rules = pf_manager.build_anchor_rules("TRUSTED", wifi_iface="en0", vpn_ifaces=["utun6"])
        self.assertIn("pass quick on lo0 all", rules)
        self.assertIn("pass quick on en0 all", rules)
        self.assertIn("pass quick on utun6 all", rules)
        self.assertNotIn("block drop quick all", rules)

    def test_lockdown_seals_all_interfaces(self) -> None:
        rules = pf_manager.build_anchor_rules("LOCKDOWN", wifi_iface="en0", vpn_ifaces=["utun6"])
        self.assertIn("pass quick on lo0 all", rules)
        self.assertIn("block drop quick all", rules)
        self.assertNotIn("block drop quick on en0", rules)

    def test_reconnect_probe_dhcp_only_then_block_all(self) -> None:
        rules = pf_manager.build_anchor_rules("RECONNECT_PROBE", wifi_iface="en0")
        self.assertIn("pass quick on en0 inet proto udp from any port 68 to any port 67", rules)
        self.assertIn("pass quick on en0 inet proto udp from any port 67 to any port 68", rules)
        self.assertIn("block drop quick all", rules)

    def test_pfctl_dry_run_syntax_all_modes(self) -> None:
        ok, msg = pf_manager.verify_syntax("en0", ["utun6"])
        self.assertTrue(ok, msg)


class TestSnapshotAndNoWifiMutation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_state_dir = campus_guard.STATE_DIR
        self._orig_snap_path = campus_guard.SNAPSHOT_PATH
        self._orig_log_path = campus_guard.LOG_PATH
        self._orig_jsonl_path = campus_guard.JSONL_LOG_PATH
        tmp = Path(self._tmpdir.name)
        campus_guard.STATE_DIR = tmp
        campus_guard.SNAPSHOT_PATH = tmp / "snapshot.json"
        campus_guard.LOG_PATH = tmp / "events.log"
        campus_guard.JSONL_LOG_PATH = tmp / "events.jsonl"

    def tearDown(self) -> None:
        campus_guard.STATE_DIR = self._orig_state_dir
        campus_guard.SNAPSHOT_PATH = self._orig_snap_path
        campus_guard.LOG_PATH = self._orig_log_path
        campus_guard.JSONL_LOG_PATH = self._orig_jsonl_path
        self._tmpdir.cleanup()

    def test_exact_ipv6_and_dns_restore_off_and_empty(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], timeout: float = 5.0):
            calls.append(cmd)
            return 0, "", ""

        with mock.patch.object(campus_guard, "get_dns_servers", return_value=[]), \
             mock.patch.object(campus_guard, "get_ipv6_mode", return_value="Off"), \
             mock.patch.object(campus_guard, "run_cmd", side_effect=fake_run):
            campus_guard.save_snapshot("en0", "Wi-Fi")
            self.assertTrue(campus_guard.SNAPSHOT_PATH.exists())
            saved = json.loads(campus_guard.SNAPSHOT_PATH.read_text(encoding="utf-8"))
            self.assertEqual(saved["ipv6_mode"], "Off")
            self.assertEqual(saved["dns_servers"], [])

            campus_guard.restore_from_snapshot()

        self.assertIn(["networksetup", "-setdnsservers", "Wi-Fi", "Empty"], calls)
        self.assertIn(["networksetup", "-setv6off", "Wi-Fi"], calls)
        self.assertFalse(campus_guard.SNAPSHOT_PATH.exists())
        for cmd in calls:
            joined = " ".join(cmd)
            self.assertNotIn("removepreferredwirelessnetwork", joined)
            self.assertNotIn("addpreferredwirelessnetworkatindex", joined)

    def test_exact_ipv6_restore_automatic_and_link_local(self) -> None:
        for mode, expected_flag in (("Automatic", "-setv6automatic"), ("Link-local only", "-setv6linklocal")):
            calls: list[list[str]] = []
            snap = {
                "saved_at": "2026-12-16T20:00:00",
                "wifi_iface": "en0",
                "service_name": "Wi-Fi",
                "dns_servers": ["223.5.5.5"],
                "ipv6_mode": mode,
            }
            campus_guard.SNAPSHOT_PATH.write_text(json.dumps(snap), encoding="utf-8")
            with mock.patch.object(campus_guard, "run_cmd", side_effect=lambda c, timeout=5.0: calls.append(c) or (0, "", "")):
                campus_guard.restore_from_snapshot()
            self.assertIn(["networksetup", "-setdnsservers", "Wi-Fi", "223.5.5.5"], calls)
            self.assertIn(["networksetup", expected_flag, "Wi-Fi"], calls)

    def test_never_mutates_preferred_wifi_profiles_in_source(self) -> None:
        for fname in ("campus_guard.py", "net_probe.py", "pf_manager.py", "net_events.py"):
            src = (ROOT / fname).read_text(encoding="utf-8")
            self.assertNotIn("removepreferredwirelessnetwork", src)
            self.assertNotIn("addpreferredwirelessnetworkatindex", src)


class TestDualFactorAndStateMachine(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = {
            "allowed_ssids": ["MyRouter_5G"],
            "blocked_ssids": ["Corp-WiFi"],
            "trusted_fingerprints": {
                "MyRouter_5G": {"router_ip": "192.168.0.1", "router_mac": "02:00:00:00:00:01"},
            },
            "blocked_fingerprints": {
                "Corp-WiFi": {"router_ip": "192.168.31.1", "router_mac": "02:00:00:00:00:02"},
            },
            "dns_mode": "follow_vpn",
            "lock_dns": False,
        }

    def test_default_dns_follows_vpn(self) -> None:
        self.assertEqual(campus_guard.resolve_target_dns(self.cfg), [])
        self.assertEqual(campus_guard.resolve_target_dns({"dns_mode": "auto"}), ["223.5.5.5", "1.1.1.1"])

    def test_redacted_ssid_fingerprint_match_and_block(self) -> None:
        trusted_wifi = net_probe.WifiState(
            interface="en0",
            link_up=True,
            ip_address="192.168.0.63",
            router_ip="192.168.0.1",
            router_mac="02:00:00:00:00:01",
            ssid=None,
            ssid_redacted=True,
        )
        ok, _ = campus_guard.is_wifi_trusted(trusted_wifi, self.cfg)
        self.assertTrue(ok)

        blocked_wifi = net_probe.WifiState(
            interface="en0",
            link_up=True,
            ip_address="192.168.31.10",
            router_ip="192.168.31.1",
            router_mac="02:00:00:00:00:02",
            ssid=None,
            ssid_redacted=True,
        )
        ok_b, reason_b = campus_guard.is_wifi_trusted(blocked_wifi, self.cfg)
        self.assertFalse(ok_b)
        self.assertIn("禁止", reason_b)

    def test_untrusted_wired_bypass_triggers_fail(self) -> None:
        wired_wifi = net_probe.WifiState(
            interface="en0",
            link_up=True,
            ip_address="192.168.0.63",
            router_ip="192.168.0.1",
            router_mac="02:00:00:00:00:01",
            ssid="MyRouter_5G",
            ssid_redacted=False,
            primary_interface="en5",
            untrusted_wired_ifaces=["en5"],
        )
        ok, reason = campus_guard.is_wifi_trusted(wired_wifi, self.cfg)
        self.assertFalse(ok)
        self.assertIn("en5", reason)

    def test_session_latch_state_machine_and_pre_lock(self) -> None:
        # 1. No VPN -> STANDBY
        armed, mode, pre_lock = campus_guard.evaluate_guard_state(
            session_armed=False, wifi_ok=False, vpn_active=False
        )
        self.assertFalse(armed)
        self.assertEqual(mode, "STANDBY")
        self.assertFalse(pre_lock)

        # 2. VPN turns on on trusted Wi-Fi -> armed + TRUSTED
        armed, mode, _ = campus_guard.evaluate_guard_state(
            session_armed=armed, wifi_ok=True, vpn_active=True
        )
        self.assertTrue(armed)
        self.assertEqual(mode, "TRUSTED")

        # 3. VPN active on untrusted Wi-Fi -> armed + LOCKDOWN (Fail-Closed!)
        armed, mode, _ = campus_guard.evaluate_guard_state(
            session_armed=armed, wifi_ok=False, vpn_active=True
        )
        self.assertTrue(armed)
        self.assertEqual(mode, "LOCKDOWN")

        # 4. VPN closes -> immediately disarm and return to STANDBY normal internet
        armed, mode, _ = campus_guard.evaluate_guard_state(
            session_armed=armed, wifi_ok=False, vpn_active=False
        )
        self.assertFalse(armed)
        self.assertEqual(mode, "STANDBY")

        # 5. Sleep/wake/SCDynamicStore event while VPN active -> requires pre_lock BEFORE verify
        armed, mode, pre_lock = campus_guard.evaluate_guard_state(
            session_armed=True, wifi_ok=True, vpn_active=True, event_requires_pre_lock=True, wake_guard=True
        )
        self.assertTrue(pre_lock)
        self.assertEqual(mode, "TRUSTED")

    def test_sc_dynamic_store_watcher_smoke(self) -> None:
        mon = net_events.NetworkEventMonitor(ROOT)
        caps = mon.start()
        try:
            self.assertTrue(caps["sc_dynamic_store"])
            ev = mon.wait_event(0.05)
            self.assertIsNotNone(ev)
        finally:
            mon.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
