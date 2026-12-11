<#
.SYNOPSIS
  airlock installer for Windows.

.EXAMPLE
  irm https://raw.githubusercontent.com/Jitheswar/airlock/main/install.ps1 | iex
  # uninstall later:
  irm https://raw.githubusercontent.com/Jitheswar/airlock/main/install.ps1 | iex; Uninstall-Airlock

.DESCRIPTION
  Downloads the latest prebuilt airlock.exe from GitHub releases into a
  managed install (%LOCALAPPDATA%\Programs\airlock\releases\<version>\) with
  a launcher (airlock.cmd) that `airlock update` flips between versions.
  Falls back to building from source with cargo. Verifies the staged binary
  with --version before activating it.

  Overrides:
    $env:AIRLOCK_VERSION     = 'v1.2.3'
    $env:AIRLOCK_INSTALL_DIR = 'C:\tools\airlock'
#>
$ErrorActionPreference = 'Stop'
$Repo = 'Jitheswar/airlock'

function Say([string]$Message) { Write-Host $Message }

$Version    = if ($env:AIRLOCK_VERSION)     { $env:AIRLOCK_VERSION }     else { 'latest' }
$InstallDir = if ($env:AIRLOCK_INSTALL_DIR) { $env:AIRLOCK_INSTALL_DIR } else { "$env:LOCALAPPDATA\Programs\airlock" }
$ReleaseRoot = Join-Path $InstallDir 'releases'
$Launcher    = Join-Path $InstallDir 'airlock.cmd'

function Test-IsManaged([string]$Path) {
  if (-not $Path) { return $false }
  $resolved = $Path
  try { $resolved = (Get-Item $Path -ErrorAction Stop).FullName } catch { return $false }
  return $resolved.StartsWith($InstallDir)
}

# Animated step (uninstall parity with install.sh's spinner): runs the
# step, cycles spinner frames for a minimum beat so quick removals still
# read as progress, then settles on a ✓ line.
function Invoke-AnimateStep([string]$Label, [scriptblock]$Action) {
  $esc = [char]27
  & $Action
  $frames = @('⠋','⠙','⠹','⠸','⠼','⠴','⠦','⠧','⠇','⠏')
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $i = 0
  try { [Console]::CursorVisible = $false } catch {}
  try {
    while ($sw.ElapsedMilliseconds -lt 350) {
      Write-Host -NoNewline "`r$esc[K  $($frames[$i % $frames.Length]) $Label…"
      $i++
      Start-Sleep -Milliseconds 90
    }
  } finally {
    try { [Console]::CursorVisible = $true } catch {}
  }
  Say "  ✓ $Label"
}

function Uninstall-Airlock {
  Say ""
  Say "uninstalling airlock…"
  Invoke-AnimateStep "removing launcher" {
    if (Test-Path $Launcher) { Remove-Item $Launcher -Force }
  }
  Invoke-AnimateStep "removing version pointer" {
    $current = Join-Path $InstallDir 'current-version.txt'
    if (Test-Path $current) { Remove-Item $current -Force }
  }
  Invoke-AnimateStep "removing installed releases" {
    if (Test-Path $ReleaseRoot) { Remove-Item $ReleaseRoot -Recurse -Force }
  }
  Say "`nairlock was uninstalled successfully (from $InstallDir)."
  Say "kept: your config/history and any workspace .airlock sessions."
}

function Read-MenuKey {
  try {
    $key = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
    return $key.Character.ToString()
  } catch {
    return (Read-Host)
  }
}

function Invoke-AirlockInstaller {
  $Arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { 'x86_64' }
    'ARM64' { 'aarch64' }
    default { throw "unsupported architecture '$env:PROCESSOR_ARCHITECTURE'" }
  }
  $AssetName = "airlock-windows-$Arch.zip"

  Say ""
  Say "  airlock installer"
  Say "  one exec tool, zero ambient authority"
  Say ""

  # --- existing install? -----------------------------------------------------
  $Existing = (Get-Command airlock -ErrorAction SilentlyContinue | Select-Object -First 1).Source
  $Managed = Test-IsManaged $Existing
  $Interactive = -not [Console]::IsInputRedirected
  if ($Existing) { Say "airlock is already installed at:`n`n  $Existing`n" }
  if ($Interactive) {
    if ($Managed) {
      Say "  y  Reinstall / update airlock (default)"
      Say "  u  Uninstall airlock"
    } elseif ($Existing) {
      Say "  y  Install airlock alongside it"
    } else {
      Say "  y  Install airlock (default)"
    }
    Say "  n  Do nothing"
    Say "  (single keypress — no Enter needed)`n"
    $Key = Read-MenuKey
    switch ($Key) {
      'u' { if ($Managed) { Uninstall-Airlock; return }; break }
      'n' { Say "Chose to do nothing. Exiting."; return }
      default { break }
    }
  } elseif ($Existing -and -not $Managed) {
    throw "another airlock is on PATH at $Existing and this installer did not install it — remove it first, then re-run."
  }

  $Tmp = Join-Path $env:TEMP "airlock-install-$PID"
  New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
  try {
    # --- resolve latest release ---------------------------------------------
    $AssetUrl = $null
    $Headers = @{ 'User-Agent' = 'airlock-installer'; 'Accept' = 'application/vnd.github+json' }
    if ($Version -eq 'latest') {
      $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $Headers
      $Version = $Release.tag_name
      $Asset = $Release.assets | Where-Object { $_.name -eq $AssetName } | Select-Object -First 1
      if ($Asset) { $AssetUrl = $Asset.browser_download_url }
      Say "latest release: $Version"
    } else {
      Say "installing airlock $Version"
      $AssetUrl = "https://github.com/$Repo/releases/download/$Version/$AssetName"
    }

    $Staged = $null

    # --- prebuilt binary (with checksum when available) ----------------------
    if ($AssetUrl) {
      $Zip = Join-Path $Tmp $AssetName
      try {
        Invoke-WebRequest -Uri $AssetUrl -OutFile $Zip -UseBasicParsing
        try {
          $Sums = Invoke-WebRequest -Uri "https://github.com/$Repo/releases/download/$Version/SHA256SUMS" -UseBasicParsing -ErrorAction Stop
          $Line = ($Sums.Content -split "`n" | Where-Object { $_ -match [regex]::Escape($AssetName) } | Select-Object -First 1)
          if ($Line) {
            $Expected = ($Line -split '\s+')[0].Trim().ToLower()
            $Actual = (Get-FileHash $Zip -Algorithm SHA256).Hash.ToLower()
            if ($Actual -ne $Expected) { throw "checksum mismatch for $AssetName — refusing to install" }
            Say "✓ checksum verified"
          }
        } catch { if ($_.Exception.Message -match 'checksum') { throw } }
        Expand-Archive -LiteralPath $Zip -DestinationPath $Tmp -Force
        $Candidate = Join-Path $Tmp 'airlock.exe'
        if (Test-Path $Candidate) { $Staged = $Candidate }
      } catch {
        if ($_.Exception.Message -match 'checksum') { throw }
        Say "prebuilt download unavailable ($($_.Exception.Message)) — building from source…"
        $Staged = $null
      }
    }

    # --- fall back to building from source ------------------------------------
    if (-not $Staged) {
      $CargoBin = Join-Path $HOME '.cargo\bin'
      if (Test-Path $CargoBin) { $env:Path = "$CargoBin;$env:Path" }
      if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo not found and no prebuilt binary matched. Install Rust from https://rustup.rs, then re-run this installer."
      }
      $Src = Join-Path $Tmp 'src'
      $ArchiveUrl = if ($Version -like 'v*') {
        "https://github.com/$Repo/archive/refs/tags/$Version.zip"
      } else {
        "https://github.com/$Repo/archive/refs/heads/$Version.zip"
      }
      $Zip = Join-Path $Tmp 'src.zip'
      Invoke-WebRequest -Uri $ArchiveUrl -OutFile $Zip -UseBasicParsing
      Expand-Archive -LiteralPath $Zip -DestinationPath $Src -Force
      $SrcRoot = Get-ChildItem $Src -Directory | Select-Object -First 1
      Push-Location $SrcRoot.FullName
      try {
        cargo build --release --locked
        if ($LASTEXITCODE -ne 0) { cargo build --release }
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
      } finally { Pop-Location }
      $Staged = Join-Path $SrcRoot.FullName 'target\release\airlock.exe'
      if ($Version -notlike 'v*') {
        $CargoToml = Get-Content (Join-Path $SrcRoot.FullName 'Cargo.toml') -Raw
        if ($CargoToml -match 'version\s*=\s*"([^"]+)"') { $Version = 'v' + $Matches[1] }
      }
    }

    # --- activate managed release ---------------------------------------------
    $ReleaseDir = Join-Path $ReleaseRoot $Version
    New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null
    $DestExe = Join-Path $ReleaseDir 'airlock.exe'
    Copy-Item -LiteralPath $Staged -Destination $DestExe -Force

    $ExpectedVersion = $Version.TrimStart('v')
    $Smoke = & $DestExe --version 2>&1 | Out-String
    if ($Smoke -notmatch [regex]::Escape($ExpectedVersion)) {
      Remove-Item $ReleaseDir -Recurse -Force -ErrorAction SilentlyContinue
      throw "staged binary failed its --version smoke test (expected $ExpectedVersion, got: $Smoke)"
    }

    Set-Content -Path (Join-Path $InstallDir 'current-version.txt') -Value $Version -NoNewline
    @(
      '@echo off',
      'setlocal',
      'set /p AIRLOCK_VER=<"%~dp0current-version.txt"',
      '"%~dp0releases\%AIRLOCK_VER%\airlock.exe" %*'
    ) | Set-Content -Path $Launcher -Encoding ASCII

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($UserPath -split ';') -notcontains $InstallDir) {
      [Environment]::SetEnvironmentVariable('Path', "$UserPath;$InstallDir", 'User')
      Say "added $InstallDir to your PATH (restart your terminal to pick it up)"
    }
    $env:Path = "$InstallDir;$env:Path"

    Say ""
    Say "✓ airlock $ExpectedVersion installed successfully."
    Say ""
    Say "Update later with: airlock update"
    Say "Run it with: airlock"

    if ($Interactive) {
      $Answer = Read-Host "`nStart airlock now? [Y/n]"
      if ($Answer -notmatch '^(n|no)$') { & $Launcher }
    }
  }
  finally {
    Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
  }
}

Invoke-AirlockInstaller
