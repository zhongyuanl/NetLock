<#
.SYNOPSIS
    Builds and packages NetLock Windows binaries and Plan-A compressed single-file installers (win-x64 and win-arm64).
    Shares all managed .NET 8 Desktop runtime assemblies across Setup, App, and Service (~75 MB instead of ~260 MB) with zero prerequisites.
#>
param(
    [string]$Version = "0.3.22",
    [string[]]$Runtimes = @("win-x64", "win-arm64"),
    [string]$OutDistDir = ""
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$winRoot = Split-Path -Parent $scriptDir
$repoRoot = Split-Path -Parent $winRoot
if ([string]::IsNullOrWhiteSpace($OutDistDir)) {
    $OutDistDir = Join-Path $repoRoot "dist"
}
New-Item -ItemType Directory -Force -Path $OutDistDir | Out-Null

$payloadDir = Join-Path $winRoot "src\NetLockWin.Setup\Payload"
$payloadZip = Join-Path $payloadDir "netlock-payload.zip"

function Test-IsManagedAssembly([string]$path) {
    try {
        [void][System.Reflection.AssemblyName]::GetAssemblyName($path)
        return $true
    }
    catch {
        return $false
    }
}

foreach ($rid in $Runtimes) {
    $archSuffix = if ($rid -eq "win-x64") { "x64" } elseif ($rid -eq "win-arm64") { "arm64" } else { $rid }
    Write-Host "=== Publishing NetLock Plan A ($rid) ===" -ForegroundColor Cyan

    $stage = Join-Path $env:TEMP "nl_stage_$rid"
    $setupBase = Join-Path $env:TEMP "nl_setup_base_$rid"
    $setupStage = Join-Path $env:TEMP "nl_setup_out_$rid"
    Remove-Item $stage, $setupBase, $setupStage, $payloadZip -Recurse -Force -ErrorAction SilentlyContinue

    $scriptsStage = Join-Path $stage "scripts"
    New-Item -ItemType Directory -Force -Path $stage, $scriptsStage | Out-Null

    # 1. Publish App & Service into the same directory (shared runtime, no PDBs)
    dotnet publish (Join-Path $winRoot "src\NetLockWin.App\NetLockWin.App.csproj") `
        -c Release -r $rid --self-contained true `
        -p:PublishSingleFile=false -p:DebugType=none -p:DebugSymbols=false `
        -o $stage | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "App publish failed ($rid)" }

    dotnet publish (Join-Path $winRoot "src\NetLockWin.Service\NetLockWin.Service.csproj") `
        -c Release -r $rid --self-contained true `
        -p:PublishSingleFile=false -p:DebugType=none -p:DebugSymbols=false `
        -o $stage | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Service publish failed ($rid)" }

    Copy-Item (Join-Path $winRoot "scripts\emergency-recover.ps1") $scriptsStage -Force

    # 2. Inventory Setup's extracted managed runtime assemblies so they aren't duplicated in payload zip.
    #    Keep native CLR host DLLs (coreclr/hostfxr/hostpolicy/clrjit/etc.) since SingleFile apphost
    #    embeds them statically rather than extracting all of them to AppContext.BaseDirectory.
    dotnet publish (Join-Path $winRoot "src\NetLockWin.Setup\NetLockWin.Setup.csproj") `
        -c Release -r $rid --self-contained true `
        -p:PublishSingleFile=false -p:DebugType=none -p:DebugSymbols=false `
        -o $setupBase | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Setup inventory publish failed ($rid)" }

    $setupMap = @{}
    $setupRootNorm = $setupBase.TrimEnd('\', '/')
    foreach ($f in (Get-ChildItem $setupBase -Recurse -File)) {
        $rel = $f.FullName.Substring($setupRootNorm.Length + 1)
        if ($rel -like "NetLockSetup*") { continue }
        $setupMap[$rel] = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
    }

    $stageRootNorm = $stage.TrimEnd('\', '/')
    $dedupCount = 0
    $keptCount = 0
    foreach ($f in (Get-ChildItem $stage -Recurse -File)) {
        $rel = $f.FullName.Substring($stageRootNorm.Length + 1)
        $name = $f.Name
        if ($f.Extension -ieq ".pdb" -or $name -ieq "createdump.exe" `
            -or $name -like "Microsoft.DiaSymReader.Native.*.dll" `
            -or $name -like "mscordaccore*.dll" -or $name -ieq "mscordbi.dll") {
            Remove-Item $f.FullName -Force
            continue
        }

        $isAppOrServiceOwned = $rel -like "NetLock*" -or $rel -like "scripts\*"
        $isManaged = ($f.Extension -ieq ".dll" -and (Test-IsManagedAssembly $f.FullName))
        if (-not $isAppOrServiceOwned -and $isManaged -and $setupMap.ContainsKey($rel)) {
            $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
            if ($h -eq $setupMap[$rel]) {
                Remove-Item $f.FullName -Force
                $dedupCount++
                continue
            }
        }
        $keptCount++
    }
    Write-Host "[Plan A] Deduplicated $dedupCount shared managed assemblies; kept $keptCount files for payload." -ForegroundColor DarkCyan

    New-Item -ItemType Directory -Force -Path $payloadDir | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path $payloadZip) { Remove-Item $payloadZip -Force }
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $payloadZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    Write-Host "[Plan A] Payload zip size: $((Get-Item $payloadZip).Length) bytes" -ForegroundColor DarkCyan

    # 3. Publish compressed SingleFile Setup embedding the slim payload zip
    dotnet publish (Join-Path $winRoot "src\NetLockWin.Setup\NetLockWin.Setup.csproj") `
        -c Release -r $rid --self-contained true `
        -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true `
        -p:IncludeNativeLibrariesForSelfExtract=true -p:IncludeAllContentForSelfExtract=true `
        -p:DebugType=none -p:DebugSymbols=false `
        -o $setupStage | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Setup compressed single-file publish failed ($rid)" }

    $targetExe = Join-Path $OutDistDir "NetLock-Setup-v$Version-$archSuffix.exe"
    Copy-Item (Join-Path $setupStage "NetLockSetup.exe") $targetExe -Force
    Write-Host "[OK] Produced $targetExe ($((Get-Item $targetExe).Length) bytes)" -ForegroundColor Green

    Remove-Item $stage, $setupBase, $setupStage, $payloadZip -Recurse -Force -ErrorAction SilentlyContinue
}
