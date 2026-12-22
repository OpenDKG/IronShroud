# SPDX-License-Identifier: GPL-3.0-or-later
param(
    [string]$Repo = 'OpenDKG/LockTier',
    [string]$Version = 'latest',
    [ValidateSet('standard', 'ai-only', 'ai-devsecops', 'web3', 'web3-shield')]
    [string]$Profile = 'standard',
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'LockTier\bin')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$apiUrl = if ($Version -eq 'latest') {
    "https://api.github.com/repos/$Repo/releases/latest"
} else {
    $tag = if ($Version.StartsWith('v')) { $Version } else { "v$Version" }
    "https://api.github.com/repos/$Repo/releases/tags/$tag"
}

Write-Host "[LockTier CLI] Fetching release metadata from $Repo ($Version)..." -ForegroundColor Cyan
$headers = @{ 'User-Agent' = 'LockTier-CLI-Installer/2.0' }
$release = Invoke-RestMethod -Uri $apiUrl -Headers $headers
$asset = $release.assets | Where-Object { $_.name -eq 'locktier-cli-win-x64.zip' } | Select-Object -First 1
if (-not $asset) {
    throw "Release $($release.tag_name) does not contain locktier-cli-win-x64.zip."
}

$sumsAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("locktier-cli-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $zipPath = Join-Path $tmpDir $asset.name
    Write-Host "[LockTier CLI] Downloading $($asset.name) ($($release.tag_name))..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zipPath -Headers $headers

    if (-not $sumsAsset) {
        throw "Release $($release.tag_name) is missing SHA256SUMS.txt. Refusing unverified install."
    }

    $sumsPath = Join-Path $tmpDir 'SHA256SUMS.txt'
    Invoke-WebRequest -Uri $sumsAsset.browser_download_url -OutFile $sumsPath -Headers $headers
    $expectedLine = Get-Content $sumsPath | Where-Object { $_ -match '\s+locktier-cli-win-x64\.zip$' } | Select-Object -First 1
    if (-not $expectedLine) {
        throw "SHA256SUMS.txt does not contain a checksum entry for $($asset.name). Refusing unverified install."
    }

    $expectedHash = ($expectedLine -split '\s+')[0].Trim().ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch for $($asset.name): expected $expectedHash, got $actualHash"
    }
    Write-Host "[LockTier CLI] SHA-256 verified ($actualHash)." -ForegroundColor Green

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Expand-Archive -Path $zipPath -DestinationPath $InstallDir -Force

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { $userPath = '' }
    $entries = $userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    if (-not ($entries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
        $newPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "[LockTier CLI] Added $InstallDir to your User PATH." -ForegroundColor Green
    }

    $exePath = Join-Path $InstallDir 'locktier.exe'
    Write-Host "[LockTier CLI] Installed to $exePath (profile=$Profile)" -ForegroundColor Green
    & $exePath version
    if ($Profile -in @('ai-only', 'ai-devsecops')) {
        Write-Host "[LockTier AI DevSecOps] Zero-conflict AI-only profile ready (OS Firewall & DNS untouched)." -ForegroundColor Cyan
        Write-Host "Next steps: locktier scan-org .  |  locktier vault list  |  locktier gateway --redact --pii-dlp" -ForegroundColor Cyan
    } elseif ($Profile -in @('web3', 'web3-shield')) {
        Write-Host "[LockTier Web3 Shield] Endpoint & Vault CLI profile ready." -ForegroundColor Cyan
        Write-Host "Next steps: locktier clipboard-check  |  locktier harden  |  locktier vault list" -ForegroundColor Cyan
    } else {
        Write-Host "Run 'locktier --help' to get started (open a new terminal if 'locktier' is not yet in PATH)." -ForegroundColor Cyan
    }
}
finally {
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
}
