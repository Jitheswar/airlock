<#
.SYNOPSIS
  airlock installer for Windows.

.EXAMPLE
  irm https://raw.githubusercontent.com/Jitheswar/airlock/main/install.ps1 | iex

.DESCRIPTION
  Downloads the latest prebuilt airlock.exe from GitHub releases and puts it
  on your PATH. If no prebuilt binary matches, builds from source with cargo.
  Overrides: $env:AIRLOCK_VERSION = 'v1.2.3';  $env:AIRLOCK_INSTALL_DIR = 'C:\tools\airlock'
#>
$ErrorActionPreference = 'Stop'
$Repo = 'Jitheswar/airlock'

function Say([string]$Message) { Write-Host $Message }

$Version    = if ($env:AIRLOCK_VERSION)     { $env:AIRLOCK_VERSION }     else { 'latest' }
$InstallDir = if ($env:AIRLOCK_INSTALL_DIR) { $env:AIRLOCK_INSTALL_DIR } else { "$env:LOCALAPPDATA\Programs\airlock" }

$Arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'x86_64' }
  'ARM64' { 'aarch64' }
  default { throw "unsupported architecture '$env:PROCESSOR_ARCHITECTURE'" }
}
$AssetName = "airlock-windows-$Arch.zip"

$Tmp = Join-Path $env:TEMP "airlock-install-$PID"
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null

try {
  # --- resolve latest release ---------------------------------------------
  $AssetUrl = $null
  if ($Version -eq 'latest') {
    $Headers = @{ 'User-Agent' = 'airlock-installer'; 'Accept' = 'application/vnd.github+json' }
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

  # --- prebuilt binary ------------------------------------------------------
  if ($AssetUrl) {
    $Zip = Join-Path $Tmp $AssetName
    try {
      Invoke-WebRequest -Uri $AssetUrl -OutFile $Zip -UseBasicParsing
      Expand-Archive -LiteralPath $Zip -DestinationPath $Tmp -Force
      $Candidate = Join-Path $Tmp 'airlock.exe'
      if (Test-Path $Candidate) { $Staged = $Candidate }
    } catch {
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
  }

  # --- install ----------------------------------------------------------------
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  Copy-Item -LiteralPath $Staged -Destination (Join-Path $InstallDir 'airlock.exe') -Force

  $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (($UserPath -split ';') -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable('Path', "$UserPath;$InstallDir", 'User')
    Say "added $InstallDir to your PATH (restart your terminal to pick it up)"
  }
  $env:Path = "$InstallDir;$env:Path"

  Say ""
  Say "✓ installed $(& (Join-Path $InstallDir 'airlock.exe') --version)"
  Say ""
  Say "next steps:"
  Say "  airlock login anthropic    # save your API key (or set ANTHROPIC_API_KEY)"
  Say "  cd your-project; airlock   # start an interactive session"
  Say ""
  Say "update anytime with:  airlock update"
}
finally {
  Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
}
