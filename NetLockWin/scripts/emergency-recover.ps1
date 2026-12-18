#Requires -RunAsAdministrator
<#
.SYNOPSIS
    NetLock Windows Emergency Network Recovery Script (F-18 / Red Line #6)
.DESCRIPTION
    Immediately removes the isolated NetLock WFP Sublayer and Provider (without touching
    Windows Defender Firewall rules) and restores original DNS/IPv6 settings from snapshot.json.
#>

$ErrorActionPreference = "Continue"
Write-Host "=== NetLock Emergency Network Recovery ===" -ForegroundColor Cyan

$wfpCSharp = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class NetLockWfpEmergency {
    private const uint RPC_C_AUTHN_WINNT = 10;
    private static readonly Guid ProviderGuid = new Guid("8C4F3E10-9B2A-4D17-A3E8-71C2F4901B01");
    private static readonly Guid SublayerGuid = new Guid("8C4F3E10-9B2A-4D17-A3E8-71C2F4901B02");

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_DISPLAY_DATA0 { public IntPtr name; public IntPtr description; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_BYTE_BLOB { public uint size; public IntPtr data; }
    [StructLayout(LayoutKind.Explicit)]
    private struct FWP_VALUE0 { [FieldOffset(0)] public int type; [FieldOffset(8)] public ulong uintValue; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_ACTION0 { public uint type; public Guid filterType; }
    [StructLayout(LayoutKind.Explicit)]
    private struct FWPM_FILTER_CONTEXT_UNION {
        [FieldOffset(0)] public ulong rawContext;
        [FieldOffset(0)] public Guid providerContextKey;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER0 {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public FWPM_FILTER_CONTEXT_UNION context;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineOpen0([MarshalAs(UnmanagedType.LPWStr)] string serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, IntPtr enumTemplate, out IntPtr enumHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);

    public static int Recover() {
        IntPtr engine = IntPtr.Zero;
        bool inTxn = false;
        int deleted = 0;
        try {
            uint rc = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out engine);
            if (rc != 0) throw new InvalidOperationException("FwpmEngineOpen0 failed: 0x" + rc.ToString("X8"));
            rc = FwpmTransactionBegin0(engine, 0);
            if (rc != 0) throw new InvalidOperationException("FwpmTransactionBegin0 failed: 0x" + rc.ToString("X8"));
            inTxn = true;

            IntPtr enumHandle;
            rc = FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out enumHandle);
            if (rc == 0 && enumHandle != IntPtr.Zero) {
                var toDelete = new List<ulong>();
                try {
                    while (true) {
                        IntPtr entries;
                        uint count;
                        rc = FwpmFilterEnum0(engine, enumHandle, 128, out entries, out count);
                        if (rc != 0 || count == 0 || entries == IntPtr.Zero) break;
                        try {
                            for (int i = 0; i < (int)count; i++) {
                                IntPtr itemPtr = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                                if (itemPtr == IntPtr.Zero) continue;
                                var filter = Marshal.PtrToStructure<FWPM_FILTER0>(itemPtr);
                                if (filter.subLayerKey == SublayerGuid) {
                                    toDelete.Add(filter.filterId);
                                }
                            }
                        } finally {
                            FwpmFreeMemory0(ref entries);
                        }
                    }
                } finally {
                    FwpmFilterDestroyEnumHandle0(engine, enumHandle);
                }
                foreach (var id in toDelete) {
                    if (FwpmFilterDeleteById0(engine, id) == 0) deleted++;
                }
            }

            Guid sub = SublayerGuid;
            Guid prov = ProviderGuid;
            FwpmSubLayerDeleteByKey0(engine, ref sub);
            FwpmProviderDeleteByKey0(engine, ref prov);

            rc = FwpmTransactionCommit0(engine);
            if (rc != 0) throw new InvalidOperationException("FwpmTransactionCommit0 failed: 0x" + rc.ToString("X8"));
            inTxn = false;
            return deleted;
        } finally {
            if (inTxn && engine != IntPtr.Zero) FwpmTransactionAbort0(engine);
            if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
        }
    }
}
"@

try {
    if (-not ([System.Management.Automation.PSTypeName]'NetLockWfpEmergency').Type) {
        Add-Type -TypeDefinition $wfpCSharp -Language CSharp
    }
    $removedCount = [NetLockWfpEmergency]::Recover()
    Write-Host "[OK] Removed $removedCount NetLock WFP filter(s) and cleared NetLock Sublayer." -ForegroundColor Green
} catch {
    Write-Host "[WARN] WFP cleanup reported: $($_.Exception.Message)" -ForegroundColor Yellow
}

# 2. Restore DNS and IPv6 from snapshot.json (or fall back cleanly)
$stateDir = Join-Path $env:ProgramData "NetLock\.state"
$snapPath = Join-Path $stateDir "snapshot.json"
if (Test-Path $snapPath) {
    try {
        $snap = Get-Content $snapPath -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($iface in $snap.interfaces) {
            if ($iface.dns_dhcp -or -not $iface.dns_servers -or $iface.dns_servers.Count -eq 0) {
                netsh interface ipv4 set dnsservers name="$($iface.interface_name)" source=dhcp | Out-Null
            } else {
                netsh interface ipv4 set dnsservers name="$($iface.interface_name)" static $($iface.dns_servers[0]) primary no | Out-Null
                for ($i = 1; $i -lt $iface.dns_servers.Count; $i++) {
                    netsh interface ipv4 add dnsservers name="$($iface.interface_name)" $($iface.dns_servers[$i]) index=$($i + 1) no | Out-Null
                }
            }
            if ($iface.ipv6_enabled) {
                Enable-NetAdapterBinding -Name $iface.interface_name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
            } else {
                Disable-NetAdapterBinding -Name $iface.interface_name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
            }
        }
        Remove-Item $snapPath -Force -ErrorAction SilentlyContinue
        Write-Host "[OK] Restored original DNS and IPv6 bindings from snapshot.json." -ForegroundColor Green
    } catch {
        Write-Host "[WARN] Snapshot restore error: $($_.Exception.Message)" -ForegroundColor Yellow
    }
} else {
    Write-Host "[INFO] No snapshot.json found; skipping DNS/IPv6 snapshot rollback." -ForegroundColor Gray
}

# 3. Clear stale loopback WinINET proxy if currently pointing to 127.0.0.1/localhost
try {
    $inetKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    if (Test-Path $inetKey) {
        $proxyServer = (Get-ItemProperty -Path $inetKey -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer
        if ($proxyServer -match "127\.0\.0\.1|localhost|::1") {
            Set-ItemProperty -Path $inetKey -Name ProxyEnable -Value 0 -ErrorAction SilentlyContinue
            Write-Host "[OK] Disabled stale loopback system proxy ($proxyServer)." -ForegroundColor Green
        }
    }
} catch { }

Write-Host "=== Recovery Complete ===" -ForegroundColor Cyan
