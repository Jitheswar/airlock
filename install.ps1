<#
.SYNOPSIS
  Install, update or uninstall Airlock on Windows.

.DESCRIPTION
  Run .\install.ps1 in a terminal to open the menu.
  AIRLOCK_VERSION selects a release tag or main to build from source.
  AIRLOCK_INSTALL_DIR overrides the installation directory.
  Use -Uninstall to remove the managed release and its PATH entry.
  Settings and sessions are kept. Use the same install directory override
  that you used during installation.

.PARAMETER Menu
  Always show the menu.

.PARAMETER Install
  Install or update without prompting.

.PARAMETER Uninstall
  Remove the managed installation.

.PARAMETER Help
  Show installer help.
#>
[CmdletBinding(DefaultParameterSetName='Install')]
param(
  [Parameter(ParameterSetName='Menu')][switch]$Menu,
  [Parameter(ParameterSetName='Install')][Alias('Update')][switch]$Install,
  [Parameter(ParameterSetName='Uninstall')][switch]$Uninstall,
  [Alias('h')][switch]$Help
)

if ($Help) {
  Get-Help $PSCommandPath -Detailed
  return
}

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
$Repo = 'Jitheswar/airlock'
$Version = if ($env:AIRLOCK_VERSION) { $env:AIRLOCK_VERSION } else { 'latest' }
$InstallDir = if ($env:AIRLOCK_INSTALL_DIR) { $env:AIRLOCK_INSTALL_DIR } else { "$env:LOCALAPPDATA\Programs\airlock" }
$InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\', '/')
$Releases = Join-Path $InstallDir 'releases'
$Launcher = Join-Path $InstallDir 'airlock.cmd'
$VersionFile = Join-Path $InstallDir 'current-version.txt'

function Show-AirlockMenu {
  Write-Host 'Airlock setup'
  Write-Host "  Command  $Launcher"
  if (Test-Path -LiteralPath $VersionFile -PathType Leaf) {
    $Current = Get-Content -LiteralPath $VersionFile -TotalCount 1
    if ($Current -match '^v[0-9][0-9A-Za-z.+-]*$') { Write-Host "  Installed  $Current" }
  }
  Write-Host ''
  Write-Host '  1) Install or update Airlock'
  Write-Host '  2) Uninstall Airlock'
  Write-Host '  3) Exit'
  Write-Host ''
  while ($true) {
    Write-Host 'Choose [1-3]  ' -NoNewline
    $Choice = [Console]::ReadLine()
    if ($null -eq $Choice) { return 'exit' }
    switch -Regex ($Choice.Trim()) {
      '^(1|i|install|update)$' { return 'install' }
      '^(2|u|uninstall)$' {
        Write-Host 'Remove managed binaries and keep settings and sessions? [y/N]  ' -NoNewline
        $Confirm = [Console]::ReadLine()
        if ($null -ne $Confirm -and $Confirm.Trim() -match '^y(es)?$') { return 'uninstall' }
        Write-Host '  Nothing removed'
        return 'exit'
      }
      '^(3|q|quit|exit)$' { return 'exit' }
      default { Write-Host '  Enter 1, 2, or 3.' }
    }
  }
}

$Action = 'install'
$Interactive = -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected
if ($Menu) {
  $Action = Show-AirlockMenu
} elseif ($Uninstall -or (-not $Install -and $env:AIRLOCK_UNINSTALL -eq '1')) {
  $Action = 'uninstall'
} elseif (-not $Install -and $Interactive) {
  $Action = Show-AirlockMenu
}
if ($Action -eq 'exit') { return }

function Set-AirlockPath([bool]$Enabled) {
  $NormalizedTarget = $InstallDir.TrimEnd('\', '/')
  if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) {
    $RegKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    if ($null -eq $RegKey) {
      $RegKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    }
    try {
      $Raw = $RegKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
      $Directories = @("$Raw" -split ';' | Where-Object { $_ -and $_.TrimEnd('\', '/') -ine $NormalizedTarget })
      if ($Enabled) { $Directories += $NormalizedTarget }
      $RegKey.SetValue('Path', ($Directories -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally {
      $RegKey.Dispose()
    }
    return
  }
  $Current = [Environment]::GetEnvironmentVariable('Path', 'User')
  $Directories = @($Current -split ';' | Where-Object { $_ -and $_.TrimEnd('\', '/') -ne $NormalizedTarget })
  if ($Enabled) { $Directories += $NormalizedTarget }
  [Environment]::SetEnvironmentVariable('Path', ($Directories -join ';'), 'User')
}

function Publish-AirlockFile([string]$Staged, [string]$Destination) {
  if ([IO.File]::Exists($Destination)) {
    $Backup = "$Staged.backup"
    [IO.File]::Replace($Staged, $Destination, $Backup)
    try { Remove-Item -LiteralPath $Backup -Force } catch {}
  } else {
    [IO.File]::Move($Staged, $Destination)
  }
}

function Remove-EmptyAirlockDirectory([string]$Directory) {
  if (-not (Get-ChildItem -LiteralPath $Directory -Force | Select-Object -First 1)) {
    [IO.Directory]::Delete($Directory)
  }
}

if (Test-Path -LiteralPath $Launcher) {
  if (-not (Test-Path -LiteralPath $Launcher -PathType Leaf)) {
    throw "Another program or directory owns $Launcher. Choose AIRLOCK_INSTALL_DIR or move it."
  }
  $ExistingLauncher = Get-Content -LiteralPath $Launcher -Raw
  if ($ExistingLauncher -notmatch 'set /p AIRLOCK_VER=.*current-version\.txt') {
    throw "Another program owns $Launcher. Choose AIRLOCK_INSTALL_DIR or move it."
  }
}

if ($Action -eq 'uninstall') {
  Write-Host 'Airlock uninstall'
  if (Test-Path -LiteralPath $Launcher -PathType Leaf) {
    # A custom installation directory can also contain unrelated releases.
    if (Test-Path -LiteralPath $Releases -PathType Container) {
      if ((Get-Item -LiteralPath $Releases -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to remove binaries through a linked directory at $Releases"
      }
      foreach ($Dir in Get-ChildItem -LiteralPath $Releases -Directory -Force) {
        if ($Dir.Name -notmatch '^v[0-9][0-9A-Za-z.+-]*$' -or
            ($Dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        $Binary = Join-Path $Dir.FullName 'airlock.exe'
        if (Test-Path -LiteralPath $Binary -PathType Leaf) { Remove-Item -LiteralPath $Binary -Force }
        Remove-EmptyAirlockDirectory $Dir.FullName
      }
      Remove-EmptyAirlockDirectory $Releases
    }
    foreach ($Item in @($VersionFile, $Launcher)) {
      if (Test-Path -LiteralPath $Item -PathType Leaf) { Remove-Item -LiteralPath $Item -Force }
    }
    Set-AirlockPath $false
    Write-Host "  Removed managed binaries from $InstallDir"
  } else {
    Write-Host '  No managed binaries found'
  }
  Write-Host '  Settings and sessions kept'
  return
}

if ($Version -ne 'main' -and $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -and $env:PROCESSOR_ARCHITEW6432 -ne 'AMD64') {
  throw 'Prebuilt Windows binaries require x86-64. Set AIRLOCK_VERSION=main to build from source.'
}
Write-Host 'Installing Airlock'
if ($Version -eq 'latest') {
  Write-Host '  Finding the latest release'
  try {
    $Metadata = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'airlock-installer' }
  } catch {
    throw "Could not fetch the latest published release. Retry or set AIRLOCK_VERSION=main to build from source. $_"
  }
  $Version = $Metadata.tag_name
  if ($Version -notmatch '^v\d[0-9A-Za-z.+-]*$') { throw 'Invalid latest release metadata.' }
}
$Temporary = Join-Path ([IO.Path]::GetTempPath()) ("airlock-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $Temporary | Out-Null
try {
  if ($Version -eq 'main') {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Rust and Cargo are required to build from source.' }
    $Source = Join-Path $Temporary 'source.zip'
    Write-Host '  Building from source'
    Invoke-WebRequest -Uri "https://github.com/$Repo/archive/refs/heads/main.zip" -OutFile $Source -UseBasicParsing
    Expand-Archive -LiteralPath $Source -DestinationPath $Temporary
    $Workspace = Join-Path $Temporary 'airlock-main'
    Push-Location $Workspace
    try {
      & cargo build --release --locked --target-dir target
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
    Write-Host "  Downloading $Version for Windows/x86-64"
    Invoke-WebRequest -Uri "$ReleaseUrl/$Asset" -OutFile $Archive -UseBasicParsing
    $Sums = Join-Path $Temporary 'SHA256SUMS'
    Invoke-WebRequest -Uri "$ReleaseUrl/SHA256SUMS" -OutFile $Sums -UseBasicParsing
    $Pattern = '^([a-fA-F0-9]{64})\s+\*?' + [Regex]::Escape($Asset) + '\s*$'
    $MatchesForAsset = @(Get-Content -LiteralPath $Sums | ForEach-Object {
      if ($_ -match $Pattern) { $Matches[1] }
    })
    if ($MatchesForAsset.Count -ne 1) { throw "Missing or invalid checksum for $Asset." }
    Write-Host '  Verifying the download'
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
  $StagedLauncher = Join-Path $InstallDir ("launcher-" + [Guid]::NewGuid())
  @(
    '@echo off',
    'setlocal',
    'set /p AIRLOCK_VER=<"%~dp0current-version.txt"',
    'echo %AIRLOCK_VER%| findstr /r "^v[0-9][0-9A-Za-z._+-]*$" >nul || exit /b 1',
    '"%~dp0releases\%AIRLOCK_VER%\airlock.exe" %*'
  ) | Set-Content -LiteralPath $StagedLauncher -Encoding ASCII
  Publish-AirlockFile $StagedLauncher $Launcher
  $StagedVersion = Join-Path $InstallDir ("version-" + [Guid]::NewGuid())
  [IO.File]::WriteAllText($StagedVersion, $Version, [Text.Encoding]::ASCII)
  Publish-AirlockFile $StagedVersion $VersionFile
  Set-AirlockPath $true
  Write-Host "  Installed Airlock $Expected at $Launcher"
  Write-Host '  Open a new terminal and run airlock to get started'
} finally {
  if (Test-Path -LiteralPath $InstallDir) {
    Get-ChildItem -LiteralPath $InstallDir -Filter '*.backup' -File -ErrorAction SilentlyContinue | ForEach-Object {
      try { Remove-Item -LiteralPath $_.FullName -Force } catch {}
    }
  }
  Remove-Item -LiteralPath $Temporary -Recurse -Force
}
