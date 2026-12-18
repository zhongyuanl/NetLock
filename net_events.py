#!/usr/bin/python3
# [Decision: D-NET-01 | Pitfall: P-MAC-02]
# [Decision: D-NET-01 | Pitfall: P-NET-02]
"""Event-driven macOS network & sleep/wake monitor for NetGate / NetLock.

Combines:
  1. SystemConfiguration `SCDynamicStore` notifications (IPv4/IPv6/DNS/Link/AirPort)
     via Apple-signed CoreFoundation/SystemConfiguration frameworks (`ctypes`).
  2. Optional native Swift helper event stream (`willSleep`, `didWake`, `CoreWLAN`
     `CWEventDelegate`) when built in `build/NetLockEventBridge` or `/Library/PrivilegedHelperTools`.
  3. Monotonic vs wall-clock sleep/wake drift detection fallback.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
import queue
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

kCFStringEncodingUTF8 = 0x08000100


@dataclass(frozen=True)
class NetworkEvent:
    kind: str  # "sc_changed" | "wifi_changed" | "will_sleep" | "did_wake" | "tick"
    detail: str = ""
    require_pre_lock: bool = True


class SCDynamicStoreWatcher:
    """Native macOS SCDynamicStore CFRunLoop watcher using ctypes."""

    def __init__(self, on_change: Callable[[str], None]) -> None:
        self._on_change = on_change
        self._thread: threading.Thread | None = None
        self._run_loop = None
        self._ready = threading.Event()
        self._stop_requested = False
        self._available = False
        self._callback_ref = None

    @property
    def available(self) -> bool:
        return self._available

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return self._available
        self._stop_requested = False
        self._ready.clear()
        self._thread = threading.Thread(target=self._run, name="netgate-sc-watcher", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=2.0)
        return self._available

    def stop(self) -> None:
        self._stop_requested = True
        if self._run_loop:
            try:
                cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
                cf.CFRunLoopStop.argtypes = [ctypes.c_void_p]
                cf.CFRunLoopStop.restype = None
                cf.CFRunLoopStop(self._run_loop)
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)

    def _run(self) -> None:
        try:
            cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
            sc = ctypes.CDLL("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration")

            c_void_p = ctypes.c_void_p
            c_long = ctypes.c_long
            c_int = ctypes.c_int
            c_uint32 = ctypes.c_uint32
            c_char_p = ctypes.c_char_p

            cf.CFStringCreateWithCString.argtypes = [c_void_p, c_char_p, c_uint32]
            cf.CFStringCreateWithCString.restype = c_void_p

            cf.CFArrayCreate.argtypes = [c_void_p, ctypes.POINTER(c_void_p), c_long, c_void_p]
            cf.CFArrayCreate.restype = c_void_p

            cf.CFArrayGetCount.argtypes = [c_void_p]
            cf.CFArrayGetCount.restype = c_long

            cf.CFArrayGetValueAtIndex.argtypes = [c_void_p, c_long]
            cf.CFArrayGetValueAtIndex.restype = c_void_p

            cf.CFStringGetCString.argtypes = [c_void_p, ctypes.c_char_p, c_long, c_uint32]
            cf.CFStringGetCString.restype = ctypes.c_bool

            cf.CFRunLoopGetCurrent.argtypes = []
            cf.CFRunLoopGetCurrent.restype = c_void_p

            cf.CFRunLoopAddSource.argtypes = [c_void_p, c_void_p, c_void_p]
            cf.CFRunLoopAddSource.restype = None

            cf.CFRunLoopRun.argtypes = []
            cf.CFRunLoopRun.restype = None

            cf.CFRelease.argtypes = [c_void_p]
            cf.CFRelease.restype = None

            kCFRunLoopDefaultMode = c_void_p.in_dll(cf, "kCFRunLoopDefaultMode")
            kCFTypeArrayCallBacks = ctypes.addressof(c_void_p.in_dll(cf, "kCFTypeArrayCallBacks"))

            CallbackType = ctypes.CFUNCTYPE(None, c_void_p, c_void_p, c_void_p)
            sc.SCDynamicStoreCreate.argtypes = [c_void_p, c_void_p, CallbackType, c_void_p]
            sc.SCDynamicStoreCreate.restype = c_void_p

            sc.SCDynamicStoreSetNotificationKeys.argtypes = [c_void_p, c_void_p, c_void_p]
            sc.SCDynamicStoreSetNotificationKeys.restype = ctypes.c_bool

            sc.SCDynamicStoreCreateRunLoopSource.argtypes = [c_void_p, c_void_p, c_long]
            sc.SCDynamicStoreCreateRunLoopSource.restype = c_void_p

            def _cfstr(text: str) -> int:
                return cf.CFStringCreateWithCString(None, text.encode("utf-8"), kCFStringEncodingUTF8)

            def _to_py_str(cf_str: int) -> str:
                buf = ctypes.create_string_buffer(512)
                if cf.CFStringGetCString(cf_str, buf, 512, kCFStringEncodingUTF8):
                    return buf.value.decode("utf-8", errors="replace")
                return "sc_key"

            def _callback(_store, changed_keys, _info):
                keys = []
                if changed_keys:
                    cnt = cf.CFArrayGetCount(changed_keys)
                    for i in range(cnt):
                        item = cf.CFArrayGetValueAtIndex(changed_keys, i)
                        if item:
                            keys.append(_to_py_str(item))
                self._on_change(",".join(keys) if keys else "network_state_changed")

            self._callback_ref = CallbackType(_callback)
            name = _cfstr("com.netlock.scwatcher")
            store = sc.SCDynamicStoreCreate(None, name, self._callback_ref, None)
            cf.CFRelease(name)
            if not store:
                self._ready.set()
                return

            exact_keys = [
                _cfstr("State:/Network/Global/IPv4"),
                _cfstr("State:/Network/Global/IPv6"),
                _cfstr("State:/Network/Global/DNS"),
            ]
            patterns = [
                _cfstr(r"State:/Network/Interface/.*/Link"),
                _cfstr(r"State:/Network/Interface/.*/IPv4"),
                _cfstr(r"State:/Network/Interface/.*/AirPort"),
            ]
            exact_arr = cf.CFArrayCreate(
                None, (c_void_p * len(exact_keys))(*exact_keys), len(exact_keys), kCFTypeArrayCallBacks
            )
            pat_arr = cf.CFArrayCreate(
                None, (c_void_p * len(patterns))(*patterns), len(patterns), kCFTypeArrayCallBacks
            )
            for ptr in exact_keys + patterns:
                cf.CFRelease(ptr)

            ok = sc.SCDynamicStoreSetNotificationKeys(store, exact_arr, pat_arr)
            cf.CFRelease(exact_arr)
            cf.CFRelease(pat_arr)
            if not ok:
                cf.CFRelease(store)
                self._ready.set()
                return

            rls = sc.SCDynamicStoreCreateRunLoopSource(None, store, 0)
            if not rls:
                cf.CFRelease(store)
                self._ready.set()
                return

            self._run_loop = cf.CFRunLoopGetCurrent()
            cf.CFRunLoopAddSource(self._run_loop, rls, kCFRunLoopDefaultMode)
            self._available = True
            self._ready.set()

            if not self._stop_requested:
                cf.CFRunLoopRun()

            cf.CFRelease(rls)
            cf.CFRelease(store)
        except Exception:
            self._available = False
            self._ready.set()


class NetworkEventMonitor:
    """Combines SCDynamicStore + optional Swift CoreWLAN/NSWorkspace bridge + fallback polling."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self._events: queue.Queue[NetworkEvent] = queue.Queue()
        self._sc = SCDynamicStoreWatcher(self._on_sc_change)
        self._bridge_proc: subprocess.Popen[str] | None = None
        self._bridge_thread: threading.Thread | None = None
        self._base_dir = base_dir or Path(__file__).resolve().parent

    def _on_sc_change(self, detail: str) -> None:
        self._events.put(NetworkEvent(kind="sc_changed", detail=detail, require_pre_lock=True))

    def _find_event_bridge(self) -> list[str] | None:
        candidates = [
            Path("/Library/PrivilegedHelperTools/com.netlock.daemon"),
            self._base_dir / "build" / "NetLockDaemon",
            self._base_dir / "NetLockApp" / ".build" / "release" / "NetLockDaemon",
            self._base_dir / "NetLockApp" / ".build" / "debug" / "NetLockDaemon",
        ]
        for cand in candidates:
            if cand.is_file() and os.access(cand, os.X_OK):
                return [str(cand), "--events-only"]
        return None

    def _run_bridge(self, cmd: list[str]) -> None:
        try:
            self._bridge_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
            assert self._bridge_proc.stdout is not None
            for line in self._bridge_proc.stdout:
                raw = line.strip()
                if not raw:
                    continue
                try:
                    data = json.loads(raw)
                    self._events.put(
                        NetworkEvent(
                            kind=data.get("kind", "wifi_changed"),
                            detail=data.get("detail", ""),
                            require_pre_lock=bool(data.get("require_pre_lock", True)),
                        )
                    )
                except json.JSONDecodeError:
                    self._events.put(NetworkEvent(kind="wifi_changed", detail=raw, require_pre_lock=True))
        except Exception:
            pass

    def start(self) -> dict[str, bool]:
        sc_ok = self._sc.start()
        bridge_bin = self._find_event_bridge()
        bridge_ok = False
        if bridge_bin is not None:
            self._bridge_thread = threading.Thread(
                target=self._run_bridge, args=(bridge_bin,), name="netgate-swift-events", daemon=True
            )
            self._bridge_thread.start()
            bridge_ok = True
        return {"sc_dynamic_store": sc_ok, "swift_cw_workspace": bridge_ok}

    def wait_event(self, timeout: float = 0.5) -> NetworkEvent:
        try:
            ev = self._events.get(timeout=timeout)
            # Coalesce rapid bursts while keeping highest-priority pre-lock flag
            require_lock = ev.require_pre_lock
            details = [f"{ev.kind}:{ev.detail}" if ev.detail else ev.kind]
            kind = ev.kind
            while True:
                try:
                    nxt = self._events.get_nowait()
                    require_lock = require_lock or nxt.require_pre_lock
                    if nxt.kind in {"will_sleep", "did_wake"}:
                        kind = nxt.kind
                    details.append(f"{nxt.kind}:{nxt.detail}" if nxt.detail else nxt.kind)
                except queue.Empty:
                    break
            return NetworkEvent(kind=kind, detail="; ".join(details[:5]), require_pre_lock=require_lock)
        except queue.Empty:
            return NetworkEvent(kind="tick", detail="", require_pre_lock=False)

    def stop(self) -> None:
        self._sc.stop()
        if self._bridge_proc and self._bridge_proc.poll() is None:
            self._bridge_proc.terminate()
            try:
                self._bridge_proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self._bridge_proc.kill()
