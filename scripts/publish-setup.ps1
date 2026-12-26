# SPDX-License-Identifier: GPL-3.0-or-later
<#
.SYNOPSIS
    Publishes the single-file LockTier Setup executable with an embedded desktop/service payload.

.DESCRIPTION
    First publishes the self-contained desktop and service, then embeds them into LockTier.Setup.exe (internal executable name).
    The resulting setup EXE needs no .NET runtime and installs the application per user.
#>
param(
    [string]$OutputDir = "",
    [switch]$ReusePayload
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dotnet = (Get-Command dotnet -ErrorAction SilentlyContinue).Source
if ($dotnet) {
    $sdks = & $dotnet --list-sdks 2>$null
    if (-not $sdks) { $dotnet = $null }
}
if (-not $dotnet) {
    foreach ($candidate in @(
        (Join-Path $env:USERPROFILE ".dotnet-sdk\dotnet.exe"),
        (Join-Path $env:USERPROFILE ".dotnet\dotnet.exe")
    )) {
        if (Test-Path $candidate) { $dotnet = $candidate; break }
    }
}
if (-not $dotnet) { throw "dotnet CLI not found. Install the .NET 10 SDK." }

if (-not $OutputDir) {
    $OutputDir = Join-Path $root "artifacts\publish\setup"
}

$resolvedOutput = [IO.Path]::GetFullPath($OutputDir)
$artifactsRoot = [IO.Path]::GetFullPath((Join-Path $root "artifacts"))
if (-not ($resolvedOutput -eq $artifactsRoot -or
          $resolvedOutput.StartsWith($artifactsRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase))) {
    throw "OutputDir must stay inside $artifactsRoot."
}
$OutputDir = $resolvedOutput

$desktopOut = Join-Path $root "artifacts\publish\win-x64"
$serviceOut = Join-Path $root "artifacts\publish\service"
$payloadOut = Join-Path $root "artifacts\publish\setup-payload"
$setupProject = Join-Path $root "src\LockTier.Setup\LockTier.Setup.csproj"

if (-not $ReusePayload) {
    # Publish locks from an earlier run would be checked as if they came from this one.
    Get-ChildItem -Path (Join-Path $root "src") -Recurse -File -Filter "publish.packages.lock.json" |
        Where-Object { $_.Directory.Name -eq "obj" } | Remove-Item -Force
    Write-Host "Publishing desktop payload..." -ForegroundColor Cyan
    & $dotnet publish (Join-Path $root "src\LockTier.Desktop.Avalonia.Windows\LockTier.Desktop.Avalonia.Windows.csproj") `
        -c Release -p:PublishProfile=win-x64-selfcontained `
        -p:RestoreLockedMode=false -p:RestorePackagesWithLockFile=true -p:NuGetLockFilePath=obj/publish.packages.lock.json
    if ($LASTEXITCODE -ne 0) { throw "Desktop publish failed." }

    Write-Host "Publishing service payload..." -ForegroundColor Cyan
    Remove-Item $serviceOut -Recurse -Force -ErrorAction SilentlyContinue
    & $dotnet publish (Join-Path $root "src\LockTier.Service\LockTier.Service.csproj") `
        -c Release -f net10.0-windows -r win-x64 --self-contained true `
        -p:RestoreLockedMode=false -p:RestorePackagesWithLockFile=true -p:NuGetLockFilePath=obj/publish.packages.lock.json `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=false `
        -p:EnableCompressionInSingleFile=false `
        -p:DebugType=None -p:DebugSymbols=false `
        -p:AllowedReferenceRelatedFileExtensions=none -o $serviceOut
    if ($LASTEXITCODE -ne 0) { throw "Service publish failed." }
}

Remove-Item $payloadOut -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $payloadOut | Out-Null
Copy-Item (Join-Path $desktopOut "LockTier.Desktop.exe") $payloadOut -Force
Copy-Item (Join-Path $serviceOut "LockTier.Service.exe") $payloadOut -Force
Get-ChildItem -Path $serviceOut -Filter "*.dll" -File -ErrorAction SilentlyContinue | ForEach-Object {
    Copy-Item $_.FullName $payloadOut -Force
}
Copy-Item (Join-Path $desktopOut "community") $payloadOut -Recurse -Force
$companionsOut = Join-Path $root "artifacts\publish\companions"
if (Test-Path $companionsOut) {
    foreach ($companion in "locktier-neurald.exe", "locktier.exe", "onnxruntime.dll", "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "msvcp140_1.dll", "LockTier.McpGuard.exe", "membridged.exe", "membridge-mcp.exe") {
        $companionPath = Join-Path $companionsOut $companion
        if (Test-Path $companionPath) {
            Copy-Item $companionPath $payloadOut -Force
            Write-Host "Bundled companion binary: $companion" -ForegroundColor Cyan
        }
    }

    # Ensure Microsoft Visual C++ App-Local CRT DLLs are always shipped next to onnxruntime.dll
    # so locktier-neurald runs out-of-the-box on clean Windows 10/11 systems without VC++ Redist installed.
    if (Test-Path (Join-Path $payloadOut "onnxruntime.dll")) {
        $vsRedistDirs = @(
            Get-ChildItem -Path "C:\Program Files\Microsoft Visual Studio","C:\Program Files (x86)\Microsoft Visual Studio" -Recurse -Directory -Filter "Microsoft.VC*.CRT" -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\' } |
                Sort-Object FullName -Descending |
                Select-Object -ExpandProperty FullName
        )
        $crtSearchDirs = @($companionsOut) + $vsRedistDirs + @(Join-Path $env:SystemRoot "System32")
        foreach ($crtDll in "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "msvcp140_1.dll") {
            $dest = Join-Path $payloadOut $crtDll
            if (Test-Path $dest) { continue }
            $found = $null
            foreach ($dir in $crtSearchDirs) {
                $cand = Join-Path $dir $crtDll
                if (Test-Path $cand) { $found = $cand; break }
            }
            if ($found) {
                Copy-Item $found $dest -Force
                Write-Host "Bundled app-local VC++ CRT runtime for ONNX Runtime: $crtDll" -ForegroundColor Cyan
            }
            else {
                Write-Warning "Could not locate app-local VC++ CRT DLL '$crtDll' for onnxruntime.dll."
            }
        }
    }
}
# Setup installs these into <install folder>\licenses.
$payloadLicenses = Join-Path $payloadOut "licenses"
& (Join-Path $PSScriptRoot "collect-dotnet-licenses.ps1") `
    -Program (Join-Path $payloadOut "LockTier.Desktop.exe"), (Join-Path $payloadOut "LockTier.Service.exe") `
    -OutputDir $payloadLicenses
foreach ($document in "LICENSE", "NOTICE", "AUTHORS.md", "THIRD_PARTY_NOTICES.md") {
    Copy-Item (Join-Path $root $document) $payloadLicenses -Force
}

$payloadZip = Join-Path $root "artifacts\publish\setup-payload.zip"
Remove-Item $payloadZip -Force -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $payloadOut,
    $payloadZip,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false)
$zipSize = [math]::Round((Get-Item $payloadZip).Length / 1MB, 1)
Write-Host "Compressed payload archive: $payloadZip ($zipSize MB)" -ForegroundColor Cyan

# Embedded integrity manifest: Setup verifies every extracted payload file against these hashes.
# It must be generated over the exact payload tree that was zipped and embedded in Setup.exe.
$payloadManifest = Join-Path $root "artifacts\publish\payload-sha256.json"
Remove-Item $payloadManifest -Force -ErrorAction SilentlyContinue
$payloadHashes = [ordered]@{}
$payloadBase = (Resolve-Path -LiteralPath $payloadOut).Path.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
Get-ChildItem -Path $payloadOut -Recurse -File -Force | Sort-Object FullName | ForEach-Object {
    $relative = $_.FullName.Substring($payloadBase.Length).Replace('\', '/')
    $payloadHashes[$relative] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
}
if ($payloadHashes.Count -eq 0) { throw "Payload tree is empty; refusing to publish Setup." }
$payloadHashes | ConvertTo-Json | Set-Content -LiteralPath $payloadManifest -Encoding utf8
if (-not (Test-Path $payloadManifest)) { throw "Payload SHA-256 manifest was not written." }

Remove-Item $OutputDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Publishing setup EXE..." -ForegroundColor Cyan
& $dotnet publish $setupProject `
    -c Release -r win-x64 --self-contained true `
    -p:RestoreLockedMode=false -p:RestorePackagesWithLockFile=true -p:NuGetLockFilePath=obj/publish.packages.lock.json `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true -p:DebugType=None -p:DebugSymbols=false `
    -p:AllowedReferenceRelatedFileExtensions=none `
    -p:LockTierPayloadZip="$payloadZip" -p:LockTierPayloadHashManifest="$payloadManifest" -o $OutputDir
if ($LASTEXITCODE -ne 0) { throw "Setup publish failed." }

# Runtime-specific publishes cannot restore in locked mode; prove they resolved the tested versions.
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "verify-publish-locks.ps1") -Root $root
if ($LASTEXITCODE -ne 0) { throw "Publish lock verification failed." }

$setupExe = Join-Path $OutputDir "LockTier.Setup.exe"
if (-not (Test-Path $setupExe)) { throw "Setup executable not found: $setupExe" }

& (Join-Path $PSScriptRoot "verify-publish-natives.ps1") -PublishDir $desktopOut, $serviceOut, $OutputDir

$size = [math]::Round((Get-Item $setupExe).Length / 1MB, 1)
Write-Host "Done: $setupExe ($size MB, self-contained single-file setup)" -ForegroundColor Green
