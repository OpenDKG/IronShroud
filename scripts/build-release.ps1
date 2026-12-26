# SPDX-License-Identifier: GPL-3.0-or-later
<#
.SYNOPSIS
    Builds the portable LockTier release archive and checksum file.

.DESCRIPTION
    Publishes the standalone Windows x64 desktop and service builds, packs both executables with the
    license and notice files, and writes SHA256SUMS.txt. No network upload, signing or installer is
    performed.

.PARAMETER Version
    Release version. Defaults to the Version property in Directory.Build.props.

.PARAMETER OutputDir
    Release output directory. Defaults to artifacts\release.

.EXAMPLE
    .\scripts\build-release.ps1

.EXAMPLE
    .\scripts\build-release.ps1 -Version 0.4.21
#>
param(
    [string]$Version = "",
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

function Resolve-Dotnet {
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
    return $dotnet
}

if (-not $Version) {
    $props = Get-Content (Join-Path $root "Directory.Build.props") -Raw
    $match = [regex]::Match($props, "<Version>([^<]+)</Version>")
    if (-not $match.Success) { throw "Could not read Version from Directory.Build.props." }
    $Version = $match.Groups[1].Value.Trim()
}

if (-not $OutputDir) {
    $OutputDir = Join-Path $root "artifacts\release"
}

$headCommit = ((& git -C $root rev-parse HEAD 2>$null) | Out-String).Trim()
$highestTag = $null
$existingTags = & git -C $root tag --list "v*" 2>$null
foreach ($tag in $existingTags) {
    if ($tag -eq "v$Version" -and $headCommit) {
        $tagCommit = ((& git -C $root rev-parse "$tag^{commit}" 2>$null) | Out-String).Trim()
        if ($tagCommit -eq $headCommit) {
            continue
        }
    }

    $candidate = $tag.TrimStart("v")
    $parsed = $null
    if ([version]::TryParse($candidate, [ref]$parsed) -and
        (-not $highestTag -or $parsed -gt $highestTag)) {
        $highestTag = $parsed
    }
}

$currentVersion = $null
if ([version]::TryParse($Version, [ref]$currentVersion) -and
    $highestTag -and $currentVersion -le $highestTag) {
    throw "Version $Version is not greater than existing release tag v$highestTag. GitHub sorts releases by semantic version, so a reset would hide the new release below older ones. Bump above v$highestTag."
}

$dotnet = Resolve-Dotnet
# Publish locks from an earlier run would be checked as if they came from this one.
Get-ChildItem -Path (Join-Path $root "src") -Recurse -File -Filter "publish.packages.lock.json" |
    Where-Object { $_.Directory.Name -eq "obj" } | Remove-Item -Force
$project = Join-Path $root "src\LockTier.Desktop.Avalonia.Windows\LockTier.Desktop.Avalonia.Windows.csproj"
$serviceProject = Join-Path $root "src\LockTier.Service\LockTier.Service.csproj"

Write-Host "Publishing LockTier $Version (win-x64)..." -ForegroundColor Cyan
& $dotnet publish $project -c Release -p:PublishProfile=win-x64-selfcontained `
    -p:RestoreLockedMode=false -p:RestorePackagesWithLockFile=true -p:NuGetLockFilePath=obj/publish.packages.lock.json
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE." }

Write-Host "Publishing LockTier service $Version (win-x64, self-contained)..." -ForegroundColor Cyan
$serviceOutput = Join-Path $root "artifacts\publish\service"
Remove-Item $serviceOutput -Recurse -Force -ErrorAction SilentlyContinue
& $dotnet publish $serviceProject -c Release -f net10.0-windows -r win-x64 --self-contained true `
    -p:RestoreLockedMode=false -p:RestorePackagesWithLockFile=true -p:NuGetLockFilePath=obj/publish.packages.lock.json `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=false `
    -p:EnableCompressionInSingleFile=false `
    -p:DebugType=None -p:DebugSymbols=false `
    -p:AllowedReferenceRelatedFileExtensions=none `
    -o $serviceOutput
if ($LASTEXITCODE -ne 0) { throw "dotnet publish (service) failed with exit code $LASTEXITCODE." }

$exe = Join-Path $root "artifacts\publish\win-x64\LockTier.Desktop.exe"
if (-not (Test-Path $exe)) { throw "Published executable not found: $exe" }

$serviceExe = Join-Path $serviceOutput "LockTier.Service.exe"
if (-not (Test-Path $serviceExe)) { throw "Published service not found: $serviceExe" }

Write-Host "Publishing single-file LockTier Setup..." -ForegroundColor Cyan
$setupScript = Join-Path $PSScriptRoot "publish-setup.ps1"
$setupOutput = Join-Path $root "artifacts\publish\setup"
& powershell -NoProfile -ExecutionPolicy Bypass -File $setupScript -OutputDir $setupOutput -ReusePayload
if ($LASTEXITCODE -ne 0) { throw "Setup publish failed with exit code $LASTEXITCODE." }

# Runtime-specific publishes cannot restore in locked mode; prove they resolved the tested versions.
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "verify-publish-locks.ps1") -Root $root
if ($LASTEXITCODE -ne 0) { throw "Publish lock verification failed." }

$setupExe = Join-Path $setupOutput "LockTier.Setup.exe"
if (-not (Test-Path $setupExe)) { throw "Published setup not found: $setupExe" }

$communityDir = Join-Path $root "artifacts\publish\win-x64\community"
$communityFeed = Join-Path $communityDir "feed.json"
if (-not (Test-Path $communityFeed)) { throw "Bundled community feed not found: $communityFeed" }

# Stop on any native binary without a recorded license, then gather the .NET license texts.
& (Join-Path $PSScriptRoot "verify-publish-natives.ps1") -PublishDir (Split-Path -Parent $exe), $serviceOutput, $setupOutput
$licensesDir = Join-Path $root "artifacts\publish\licenses"
Remove-Item $licensesDir -Recurse -Force -ErrorAction SilentlyContinue
& (Join-Path $PSScriptRoot "collect-dotnet-licenses.ps1") -Program $exe, $serviceExe, $setupExe -OutputDir $licensesDir

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$zipName = "LockTier-$Version-win-x64.zip"
$zipPath = Join-Path $OutputDir $zipName
$publicSetupExe = Join-Path $OutputDir "LockTier-Setup.exe"
Copy-Item $setupExe $publicSetupExe -Force

# Keep the portable ZIP separate from LockTier-Setup.exe so the archive does not duplicate the
# embedded Desktop and Service executables.
$serviceNativeDlls = @(Get-ChildItem -Path $serviceOutput -Filter "*.dll" -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
$companionsDir = Join-Path $root "artifacts\publish\companions"
$companionFiles = @()
if (Test-Path $companionsDir) {
    foreach ($companion in "locktier-neurald.exe", "locktier.exe", "onnxruntime.dll", "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "msvcp140_1.dll") {
        $cand = Join-Path $companionsDir $companion
        if (Test-Path $cand) { $companionFiles += $cand }
    }
}
$files = @(
    $exe,
    $serviceExe
) + $serviceNativeDlls + $companionFiles + @(
    $communityDir,
    $licensesDir,
    (Join-Path $root "LICENSE"),
    (Join-Path $root "NOTICE"),
    (Join-Path $root "AUTHORS.md"),
    (Join-Path $root "THIRD_PARTY_NOTICES.md"),
    (Join-Path $root "scripts\install-portable.ps1"),
    (Join-Path $root "scripts\uninstall-portable.ps1"),
    (Join-Path $root "scripts\install-from-github.ps1")
) | Where-Object { Test-Path $_ }

if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path $files -DestinationPath $zipPath -Force

$hash = (Get-FileHash $zipPath -Algorithm SHA256).Hash
$setupHash = (Get-FileHash $publicSetupExe -Algorithm SHA256).Hash
$checksumPath = Join-Path $OutputDir "SHA256SUMS.txt"
@(
    "$hash  $zipName",
    "$setupHash  LockTier-Setup.exe"
) | Set-Content $checksumPath -Encoding ASCII

Write-Host "Release: $zipPath" -ForegroundColor Green
Write-Host "Checksum: $checksumPath"
Write-Host "  $hash  $zipName"
