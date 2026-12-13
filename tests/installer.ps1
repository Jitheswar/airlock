# Exercise the Windows installer offline using the binary the CI job just tested.
param([Parameter(Mandatory)][string]$Binary)
$ErrorActionPreference = 'Stop'
$InstallerScript = Join-Path $PSScriptRoot '../install.ps1'
$Fixture = Join-Path ([IO.Path]::GetTempPath()) ("airlock fixture " + [Guid]::NewGuid())
$OnWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or [bool]$IsWindows
$PriorPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$PriorInput = [Console]::In

function Invoke-WebRequest([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing) {
  Copy-Item -LiteralPath (Join-Path $Fixture (Split-Path $Uri -Leaf)) -Destination $OutFile
}

function Invoke-InstallerMenu([string]$Keys) {
  [Console]::SetIn([IO.StringReader]::new($Keys))
  & $InstallerScript -Menu
}

try {
  New-Item -ItemType Directory -Path $Fixture | Out-Null
  $env:AIRLOCK_INSTALL_DIR = Join-Path $Fixture 'my programs'
  $LauncherPath = Join-Path $env:AIRLOCK_INSTALL_DIR 'airlock.cmd'
  $VersionText = & $Binary --version
  $env:AIRLOCK_VERSION = $VersionText.Replace('airlock ', 'v')
  $Package = 'airlock-windows-x86_64.zip'
  $Zip = Join-Path $Fixture $Package
  $Checksums = Join-Path $Fixture 'SHA256SUMS'
  $Program = Join-Path $Fixture 'airlock.exe'
  Copy-Item -LiteralPath $Binary -Destination $Program
  if ($OnWindows) {
    Compress-Archive -LiteralPath $Program -DestinationPath $Zip -CompressionLevel NoCompression
  } else {
    # Preserve the Unix executable bit when testing with PowerShell on Linux.
    & zip -j -0 -q $Zip $Program
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the test archive' }
  }
  ("0" * 64 + "  $Package") | Set-Content -LiteralPath $Checksums -Encoding ASCII
  Invoke-InstallerMenu "invalid`n3`n"
  Invoke-InstallerMenu ''
  try {
    & $InstallerScript -Install
    throw 'Installer accepted a bad checksum'
  } catch {
    if ($_.Exception.Message -notmatch 'SHA-256 mismatch') { throw }
  }
  if (Test-Path -LiteralPath $LauncherPath) { throw 'Unverified launcher created' }
  ((Get-FileHash -LiteralPath $Zip).Hash + "  $Package") | Set-Content -LiteralPath $Checksums -Encoding ASCII
  Invoke-InstallerMenu "1`n"
  & $InstallerScript -Install
  if ($OnWindows -and (& $LauncherPath --version) -ne $VersionText) { throw 'Launcher failed' }
  $ReleaseDir = Join-Path $env:AIRLOCK_INSTALL_DIR "releases/$env:AIRLOCK_VERSION"
  $Unrelated = Join-Path $ReleaseDir 'keep.txt'
  Set-Content -LiteralPath $Unrelated -Value 'untouched'
  Invoke-InstallerMenu "2`nn`n"
  if (-not (Test-Path -LiteralPath $LauncherPath)) { throw 'Declined removal changed the install' }
  Invoke-InstallerMenu "2`ny`n"
  if ((Test-Path -LiteralPath $LauncherPath) -or (Test-Path -LiteralPath (Join-Path $ReleaseDir 'airlock.exe'))) {
    throw 'Uninstall left a managed binary'
  }
  if ((Get-Content -LiteralPath $Unrelated) -ne 'untouched') { throw 'Uninstall changed unrelated files' }
  & $InstallerScript -Uninstall
  Write-Host 'Installer checks passed'
} finally {
  [Console]::SetIn($PriorInput)
  if ($OnWindows) { [Environment]::SetEnvironmentVariable('Path', $PriorPath, 'User') }
  if (Test-Path -LiteralPath $Fixture) { Remove-Item -LiteralPath $Fixture -Recurse -Force }
}
