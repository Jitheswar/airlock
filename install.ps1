<#
.SYNOPSIS
  Install a verified Airlock release on Windows.

.DESCRIPTION
  AIRLOCK_VERSION selects a release tag or main to build from source.
  AIRLOCK_INSTALL_DIR overrides the installation directory.
  AIRLOCK_UNINSTALL=1 removes the managed release and its PATH entry.
#>
$ErrorActionPreference = 'Stop'
$Repo = 'Jitheswar/airlock'
$Version = if ($env:AIRLOCK_VERSION) { $env:AIRLOCK_VERSION } else { 'latest' }
$Install = if ($env:AIRLOCK_INSTALL_DIR) { $env:AIRLOCK_INSTALL_DIR } else { "$env:LOCALAPPDATA\Programs\airlock" }
$Install = [IO.Path]::GetFullPath($Install)
$Releases = Join-Path $Install 'releases'
$Launcher = Join-Path $Install 'airlock.cmd'
$VersionFile = Join-Path $Install 'current-version.txt'

function Set-AirlockPath([bool]$Enabled) {
  $Current = [Environment]::GetEnvironmentVariable('Path', 'User')
  $Directories = @($Current -split ';' | Where-Object { $_ -and $_ -ne $Install })
  if ($Enabled) { $Directories += $Install }
  [Environment]::SetEnvironmentVariable('Path', ($Directories -join ';'), 'User')
}

function Publish-AirlockFile([string]$Staged, [string]$Destination) {
  if ([IO.File]::Exists($Destination)) {
    $Backup = "$Staged.backup"
    [IO.File]::Replace($Staged, $Destination, $Backup)
    Remove-Item -LiteralPath $Backup -Force
  } else {
    [IO.File]::Move($Staged, $Destination)
  }
}

if (Test-Path -LiteralPath $Launcher) {
  $ExistingLauncher = Get-Content -LiteralPath $Launcher -Raw
  if ($ExistingLauncher -notmatch 'set /p AIRLOCK_VER=.*current-version\.txt') {
    throw "Another program owns $Launcher. Choose AIRLOCK_INSTALL_DIR or move it."
  }
}

if ($env:AIRLOCK_UNINSTALL -eq '1') {
  foreach ($Item in @($Launcher, $VersionFile, $Releases)) {
    if (Test-Path -LiteralPath $Item) { Remove-Item -LiteralPath $Item -Recurse -Force }
  }
  Set-AirlockPath $false
  Write-Host 'Managed Airlock install removed.'
  return
}

if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -and $env:PROCESSOR_ARCHITEW6432 -ne 'AMD64') {
  throw 'The Windows release requires x86-64.'
}
if ($Version -eq 'latest') {
  $Metadata = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'airlock-installer' }
  $Version = $Metadata.tag_name
}
$Temporary = Join-Path ([IO.Path]::GetTempPath()) ("airlock-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $Temporary | Out-Null
try {
  if ($Version -eq 'main') {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Rust and Cargo are required to build from source.' }
    $Source = Join-Path $Temporary 'source.zip'
    Write-Host 'Building Airlock from source.'
    Invoke-WebRequest -Uri "https://github.com/$Repo/archive/refs/heads/main.zip" -OutFile $Source -UseBasicParsing
    Expand-Archive -LiteralPath $Source -DestinationPath $Temporary
    $Workspace = Join-Path $Temporary 'airlock-main'
    Push-Location $Workspace
    try {
      & cargo build --release --locked
      if ($LASTEXITCODE -ne 0) { throw 'cargo build failed.' }
    } finally { Pop-Location }
    $Binary = Join-Path $Workspace 'target\release\airlock.exe'
    $Output = & $Binary --version
    if ($LASTEXITCODE -ne 0 -or $Output -notmatch '^airlock (\S+)$') { throw 'Built Airlock failed its version check.' }
    $Version = 'v' + $Matches[1]
  } else {
    if ($Version -notmatch '^v\d[0-9A-Za-z.+-]*$') { throw "Invalid release version '$Version'." }
    $Asset = 'airlock-windows-x86_64.zip'
    $Archive = Join-Path $Temporary $Asset
    $ReleaseUrl = "https://github.com/$Repo/releases/download/$Version"
    Write-Host "Downloading Airlock $Version for Windows."
    Invoke-WebRequest -Uri "$ReleaseUrl/$Asset" -OutFile $Archive -UseBasicParsing
    $Sums = Invoke-WebRequest -Uri "$ReleaseUrl/SHA256SUMS" -UseBasicParsing
    $Pattern = '^([a-fA-F0-9]{64})\s+\*?' + [Regex]::Escape($Asset) + '\s*$'
    $MatchesForAsset = @($Sums.Content -split "`n" | ForEach-Object {
      if ($_ -match $Pattern) { $Matches[1] }
    })
    if ($MatchesForAsset.Count -ne 1) { throw "Missing or invalid checksum for $Asset." }
    if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $MatchesForAsset[0]) {
      throw "SHA-256 mismatch for $Asset."
    }
    Expand-Archive -LiteralPath $Archive -DestinationPath $Temporary
    $Binary = Join-Path $Temporary 'airlock.exe'
  }

  if ($Version -notmatch '^v\d[0-9A-Za-z.+-]*$') { throw 'Invalid built version.' }
  $Expected = $Version.Substring(1)
  $Output = & $Binary --version
  if ($LASTEXITCODE -ne 0 -or $Output -cne "airlock $Expected") { throw "Expected airlock $Expected. Got '$Output'." }

  $Destination = Join-Path $Releases $Version
  New-Item -ItemType Directory -Force -Path $Destination | Out-Null
  $StagedBinary = Join-Path $Destination ("binary-" + [Guid]::NewGuid())
  Copy-Item -LiteralPath $Binary -Destination $StagedBinary
  Publish-AirlockFile $StagedBinary (Join-Path $Destination 'airlock.exe')
  $StagedLauncher = Join-Path $Install ("launcher-" + [Guid]::NewGuid())
  @(
    '@echo off',
    'setlocal',
    'set /p AIRLOCK_VER=<"%~dp0current-version.txt"',
    '"%~dp0releases\%AIRLOCK_VER%\airlock.exe" %*'
  ) | Set-Content -LiteralPath $StagedLauncher -Encoding ASCII
  Publish-AirlockFile $StagedLauncher $Launcher
  $StagedVersion = Join-Path $Install ("version-" + [Guid]::NewGuid())
  [IO.File]::WriteAllText($StagedVersion, $Version, [Text.Encoding]::ASCII)
  Publish-AirlockFile $StagedVersion $VersionFile
  Set-AirlockPath $true
  Write-Host "Airlock $Expected installed at $Launcher. Open a new terminal to use airlock by name."
} finally {
  Remove-Item -LiteralPath $Temporary -Recurse -Force
}
