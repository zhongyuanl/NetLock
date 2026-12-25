<p align="center">
  <img src="design/netlock-logo.svg" width="96" height="96" alt="NetLock Logo" />
</p>

<h1 align="center">NetLock</h1>

<p align="center">
  <strong>A Network-Aware VPN Kill Switch for macOS &amp; Windows</strong><br />
  Bind your VPN / proxy traffic to trusted physical Wi-Fi fingerprints (Gateway IP + MAC) via OS kernel firewalls — stopping silent background network switches from leaking traffic onto corporate, campus, metered, or untrusted Wi-Fi.
</p>

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-14.0%2B%20(Swift%206)-000000?logo=apple&logoColor=white" alt="macOS 14+" />
  <img src="https://img.shields.io/badge/Windows-10%2F11%20x64%20%26%20ARM64%20(.NET%208)-0078D4?logo=windows&logoColor=white" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/License-GPL--3.0-blue.svg" alt="GPL-3.0 License" />
</p>

---

## Why NetLock?

Traditional VPN kill switches only watch whether a virtual tunnel (`utun` / `Wintun`) exists. They fail in one of the most common real-world leak scenarios:

> Your laptop wakes from sleep or experiences a brief Wi-Fi drop. The OS **silently roams to a restricted or untrusted Wi-Fi** (such as a corporate office network, campus Wi-Fi, public hotspot, or metered mobile tether), and your VPN / proxy client diligently auto-reconnects.
>
> **Result:** Traditional kill switches see an active VPN and stay silent — while your encrypted/proxy traffic is now actively flowing out through a monitored or restricted physical gateway.

**NetLock closes this blind spot** with **Dual-Factor Physical Network × VPN Binding**:

> **Outbound Traffic Allowed** $\iff$ **(Physical Wi-Fi Gateway IP + Gateway MAC matches an Allowed Network)** $\land$ **(VPN / Proxy is Active)**

- When your VPN is **OFF**, NetLock automatically stays in `STANDBY` — normal internet access works without interruption.
- When your VPN is **ON**, if your laptop switches to any unallowed / blocked Wi-Fi (or plugs in an unallowed Ethernet cable), NetLock triggers a **kernel-level fail-closed lockdown** in milliseconds, blocking all outbound traffic until you switch back to an allowed network or turn off the VPN.

---

## Key Use Cases

1. **Corporate / Enterprise Networks (Anti-Audit & Policy Compliance)** — Prevent personal VPN or proxy traffic from accidentally leaking onto monitored office Wi-Fi when a portable hotspot drops or wakes from sleep.
2. **Campus & Research Networks** — Stop silent roaming back to authenticated campus Wi-Fi while using research or personal proxy tools.
3. **Metered Mobile Hotspot Protection** — Block background large downloads over VPN from draining mobile data if your home Wi-Fi flickers and falls back to a phone tether.
4. **Public & Client-Site Wi-Fi Isolation** — Restrict VPN/proxy usage strictly to your own trusted travel router or home network, blocking untrusted hotel, cafe, or client networks.
5. **Client-Agnostic Universal Guard** — Works seamlessly with WireGuard, OpenVPN, Clash / Mihomo, Sing-box, Surge, v2ray, system proxies, and native OS VPNs — no client plugin required.

---

## Core Features

| Feature | macOS (`NetLockApp/`) | Windows (`NetLockWin/`) |
| :--- | :--- | :--- |
| **Kernel-Level Firewall** | Isolated `pf` sub-anchor (`com.apple/000.NetGate`), never modifies `/etc/pf.conf` | Native Windows Filtering Platform (**WFP**) sublayer |
| **Physical Fingerprint Binding** | Gateway IP + Gateway MAC (`arp`), defeats SSID spoofing & macOS redacted SSIDs | Gateway IP + Gateway MAC (`GetIpNetTable2` / `WlanApi`), defeats evil-twin SSIDs |
| **USB Tether & Wired Guard** | Detects & manages USB CPEs (e.g. 5G dongles) / Ethernet by gateway IP + MAC; blocks unallowed cables & enforces strict blocked-Wi-Fi veto | Detects & manages USB RNDIS / Ethernet adapters by gateway IP + MAC; blocks unallowed cables & enforces strict blocked-Wi-Fi veto |
| **Universal VPN / Proxy Detection** | Routed `utun*`, `scutil --nc`, `scutil --proxy` dynamic ports, `utun_control` owner PID tracing | Wintun / WireGuard / TAP / PPP adapters, WinINET system proxy, active proxy ports |
| **Sleep / Wake Pre-Lock** | Pre-locks on wake / route change before validating physical gateway | Pre-locks on power resume / network change before validating physical gateway |
| **Unprotected VPN Watchdog** | Instant kernel lockdown + floating alert if VPN launches while NetLock is closed or disabled | Background Windows Service (`NetLockService`) instant lockdown + urgent alert |
| **Auto-Reconnect & Safe Restore** | Auto-reconnects to allowed Wi-Fi (local AES-256-GCM vault / System Keychain); lossless network snapshot restore | Auto-reconnects to allowed Wi-Fi profile; lossless DNS/IPv6 snapshot restore |
| **Zero-Friction UI** | Native Swift 6 + SwiftUI menu bar & settings console, silent launch at login | Native .NET 8 WPF tray flyout & desktop console, single-file self-contained installer |

---

## Installation

Download the latest installers from [**GitHub Releases**](https://github.com/zhongyuanl/NetLock/releases):

### macOS (macOS 14.0+ / Apple Silicon & Intel)
1. Download `NetLock-v0.3.22.dmg` and drag **NetLock** into `/Applications`.
2. Because the app is open-source and not Apple-notarized yet, clear the quarantine attribute before first launch:
   ```bash
   xattr -cr /Applications/NetLock.app
   ```
3. Launch **NetLock**, mark your trusted Wi-Fi(s) as **Allowed**, and authorize the background helper once when prompted.

### Windows (Windows 10 / 11 — x64 & ARM64)
1. Download `NetLock-Setup-v0.3.22-x64.exe` (Intel/AMD) or `NetLock-Setup-v0.3.22-arm64.exe` (ARM64).
2. Double-click the self-contained installer (no separate .NET runtime required) and approve the UAC prompt to install the WFP background service (`NetLockService`).
3. Launch **NetLock**, mark your trusted Wi-Fi(s) as **Allowed**, and toggle protection ON.

---

## Emergency Recovery

If you ever need to immediately clear all NetLock firewall rules and restore original DNS / IPv6 settings:

- **macOS:**
  ```bash
  sudo ./emergency-recover.sh
  ```
- **Windows (Run PowerShell as Administrator):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\NetLockWin\scripts\emergency-recover.ps1
  ```

---

## Building from Source

### macOS
Requirements: macOS 14+, Xcode Command Line Tools (Swift 6).
```bash
# Run unit tests (Swift + Python)
swift run --package-path NetLockApp NetLockCoreTests
/usr/bin/python3 -m unittest discover -s tests

# Build NetLock.app + DMG installer
bash scripts/build_dmg.sh
```

### Windows
Requirements: Windows 10/11, [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0).
```powershell
# Run core unit tests
dotnet test NetLockWin\tests\NetLockWin.Core.Tests\NetLockWin.Core.Tests.csproj -c Release

# Build self-contained x64 & ARM64 single-file installers
powershell -ExecutionPolicy Bypass -File NetLockWin\scripts\build-win.ps1 -Version 0.3.22
```

---

## Project Structure

```text
NetLock/
├── NetLockApp/          # Native macOS app (Swift 6 + SwiftUI + PF Daemon + Watchdog)
├── NetLockWin/          # Native Windows app (.NET 8 WPF + WFP Service + Self-Contained Setup)
├── design/              # Vector SVG logo & UI prototypes
├── packaging/           # macOS launchd plist definitions
├── scripts/             # Build, packaging, helper install/uninstall & regression scripts
├── tests/               # Python stage-1 engine unit tests
├── campus_guard.py      # Lightweight macOS CLI prototype (Python stdlib)
├── emergency-recover.sh # macOS one-click firewall & network recovery script
└── LICENSE              # GNU General Public License v3.0
```

---

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see the [LICENSE](LICENSE) file for details.
