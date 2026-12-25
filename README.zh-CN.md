<p align="center">
  <img src="design/netlock-logo.svg" width="96" height="96" alt="NetLock Logo" />
</p>

<h1 align="center">NetLock</h1>

<p align="center">
  <strong>macOS &amp; Windows 物理网络感知型 VPN 硬件熔断器</strong><br />
  通过系统内核级防火墙将 VPN / 代理流量与可信物理 Wi-Fi 指纹（网关 IP + MAC）强绑定，<br />
  彻底杜绝电脑后台静默跳网导致的流量误入公司网、校园网、热点或公共 Wi-Fi。
</p>

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-14.0%2B%20(Swift%206)-000000?logo=apple&logoColor=white" alt="macOS 14+" />
  <img src="https://img.shields.io/badge/Windows-10%2F11%20x64%20%26%20ARM64%20(.NET%208)-0078D4?logo=windows&logoColor=white" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/License-GPL--3.0-blue.svg" alt="GPL-3.0 License" />
</p>

---

## 为什么需要 NetLock？

传统的 VPN 断网开关（Kill Switch）只检查虚拟网卡（`utun` / `Wintun`）存不存在，却有一个极易踩坑的盲区：

> 当笔记本**合盖唤醒**或随身 Wi-Fi 信号波动时，系统在后台**悄悄切回了你不希望跑代理的 Wi-Fi**（例如公司内网、校园网、公共 Wi-Fi 或手机热点），而你的 VPN / 代理客户端又非常勤快地自动重连了。
>
> **结果**：传统 Kill Switch 看到 VPN 仍然在线，完全不会报警——你的代理流量已在不知情中源源不断地流向受监控或受限的物理网络！

**NetLock 用「物理网络指纹 × VPN 状态」双因子强绑定补齐了这块防线**：

> **允许联网** $\iff$ **（当前物理 Wi-Fi 的网关 IP + 网关 MAC 命中允许列表）** $\land$ **（VPN / 代理在线）**

- **平时不开 VPN**：自动处于待命放行（`STANDBY`），任何 Wi-Fi 正常直连上网，零打扰。
- **只要开着 VPN**：一旦底层跳入「未允许 / 禁止」的 Wi-Fi 或插入未允许的网线，系统内核级防火墙毫秒级**全量熔断（Fail-Closed Lockdown）**，彻底切断全部外网，直到切回允许的 Wi-Fi 或关闭 VPN。

---

## 核心适用场景

1. **公司 / 政企办公网防审计**：平时用随身 Wi-Fi 办公，防止信号闪断或合盖唤醒时自动回连公司 Wi-Fi，导致个人 VPN/代理特征触发内网安全告警。
2. **高校校园网隔离**：防止宿舍路由器或热点波动时后台静默切回实名校园网。
3. **防手机热点偷跑流量**：防止连着代理跑大文件下载或同步时，Wi-Fi 闪断切到手机热点瞬间跑光流量。
4. **出差 / 客户现场 / 公共 Wi-Fi 隔离**：只允许在自己的随身路由器或家庭网络下走代理，杜绝在酒店、咖啡馆、客户内网中意外暴露。
5. **不挑客户端的统一兜底防线**：无需任何插件，原生兼容 Clash / Mihomo / Sing-box / Surge / WireGuard / OpenVPN / 系统代理等各类客户端。

---

## 核心特性对比

| 核心能力 | macOS 版（`NetLockApp/`） | Windows 版（`NetLockWin/`） |
| :--- | :--- | :--- |
| **内核级硬件熔断** | 独立 `pf` 子锚点（`com.apple/000.NetGate`），绝不改写 `/etc/pf.conf` | 原生 Windows Filtering Platform（**WFP**）过滤子层 |
| **物理指纹防伪造** | 校验网关 IP + 网关 MAC（`arp`），防同名钓鱼热点，兼容 macOS SSID 脱敏 | 校验网关 IP + 网关 MAC（`GetIpNetTable2` / `WlanApi`），防同名伪造 |
| **USB 直连与有线网卡纳管** | 自动识别 USB 随身 5G 设备/有线网卡并支持按网关指纹设为「允许」或「拦截」；未允许网线自动熔断，仍连禁止 Wi-Fi 时强制一并拦截 | 自动识别 USB RNDIS/有线网卡并支持按网关指纹设为「允许」或「拦截」；未允许网线自动熔断，仍连禁止 Wi-Fi 时强制一并拦截 |
| **通用 VPN / 代理识别** | 路由级 `utun*`、`scutil --nc`、`scutil --proxy`、内核 `utun_control` 属主反查 | Wintun / WireGuard / TAP / PPP 网卡、系统代理、活跃代理端口识别 |
| **唤醒先锁后验** | 合盖唤醒或网络切换瞬间先锁死防火墙，校验通过后再放行 | 电源恢复或网络变化瞬间先锁死，验证物理网关通过后再放行 |
| **防裸奔看门狗** | 未启动 NetLock 或关闭保护时只要启动 VPN，内核立刻断网并置顶强提醒 | 后台 Windows 服务（`NetLockService`）毫秒级拦截并弹窗接管 |
| **自动回连与无损还原** | 支持跳网自动切回允许的 Wi-Fi（本地 AES-256-GCM 加密存储）；关闭保护无损还原网络快照 | 支持跳网自动回连允许的 Wi-Fi；关闭保护无损还原 DNS/IPv6 快照 |
| **原生轻量体验** | 原生 Swift 6 + SwiftUI，菜单栏常驻，支持开机静默自启 | 原生 .NET 8 WPF，系统托盘常驻，免环境单文件一键安装包 |

---

## 下载与安装

请前往 [**GitHub Releases**](https://github.com/zhongyuanl/NetLock/releases) 下载对应系统的安装包：

### macOS（macOS 14.0+，支持 Apple Silicon 与 Intel）
1. 下载 `NetLock-v0.3.22.dmg`，打开并将 **NetLock** 拖入 `Applications（应用程序）` 文件夹。
2. 因开源版本暂未购买 Apple 开发者公证，首次打开前请在终端执行一次解除隔离属性命令：
   ```bash
   xattr -cr /Applications/NetLock.app
   ```
3. 打开 **NetLock**，将信任的 Wi-Fi 设为 **「允许」**，按提示完成一次后台守护授权即可生效。

### Windows（Windows 10 / 11，提供 x64 与 ARM64 版本）
1. 普通 Intel / AMD 电脑下载 `NetLock-Setup-v0.3.22-x64.exe`；ARM 架构电脑（如骁龙本 / Parallels ARM 虚拟机）下载 `NetLock-Setup-v0.3.22-arm64.exe`。
2. 双击运行单文件安装包（已内置运行环境，无需额外安装 .NET），通过 UAC 管理员授权自动安装后台服务（`NetLockService`）。
3. 打开 **NetLock**，将信任的 Wi-Fi 设为 **「允许」**，开启保护开关即可。

---

## 紧急恢复（一键逃生）

如遇任何异常需要一键清空 NetLock 防火墙规则并恢复系统原始 DNS / IPv6 设置：

- **macOS：**
  ```bash
  sudo ./emergency-recover.sh
  ```
- **Windows（以管理员身份运行 PowerShell）：**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\NetLockWin\scripts\emergency-recover.ps1
  ```

---

## 从源码构建

### macOS
环境要求：macOS 14+、Xcode Command Line Tools（Swift 6）。
```bash
# 运行全部单元测试（Swift + Python）
swift run --package-path NetLockApp NetLockCoreTests
/usr/bin/python3 -m unittest discover -s tests

# 编译并打包 NetLock.app 与 DMG 安装包
bash scripts/build_dmg.sh
```

### Windows
环境要求：Windows 10/11、[.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)。
```powershell
# 运行核心单元测试
dotnet test NetLockWin\tests\NetLockWin.Core.Tests\NetLockWin.Core.Tests.csproj -c Release

# 编译打包 x64 与 ARM64 单文件安装包
powershell -ExecutionPolicy Bypass -File NetLockWin\scripts\build-win.ps1 -Version 0.3.22
```

---

## 目录结构

```text
NetLock/
├── NetLockApp/          # macOS 原生客户端（Swift 6 + SwiftUI + PF 特权守护 + 看门狗）
├── NetLockWin/          # Windows 原生客户端（.NET 8 WPF + WFP 后台服务 + 单文件安装程序）
├── design/              # 纯矢量 SVG 图标与 UI 交互原型
├── packaging/           # macOS launchd 服务配置
├── scripts/             # 构建、打包、守护安装卸载与回归测试脚本
├── tests/               # Python 核心引擎单元测试
├── campus_guard.py      # macOS 轻量级 CLI 验证引擎（纯 Python 标准库）
├── emergency-recover.sh # macOS 一键清空防火墙与还原网络逃生脚本
└── LICENSE              # GNU General Public License v3.0 开源协议
```

---

## 开源协议

本项目基于 **GNU General Public License v3.0 (GPL-3.0)** 协议开源，详见 [LICENSE](LICENSE) 文件。任何修改和二次分发均需遵守 GPL-3.0 协议并保持开源。
