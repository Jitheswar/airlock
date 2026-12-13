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

$Esc = [char]27
$Script:UiLines = 0
$Script:UiCursorHidden = $false
$Script:UiOrigEncoding = $null
$Script:UiInteractive = (-not ([Console]::In -is [IO.StringReader])) -and (-not [Console]::IsInputRedirected) -and (-not [Console]::IsOutputRedirected)
$Script:UiAnimated = (-not [Console]::IsOutputRedirected) -and ($env:TERM -ne 'dumb')
$Script:UseStreamingDownload = $Script:UiAnimated -and ((Get-Command Invoke-WebRequest -ErrorAction SilentlyContinue).CommandType -eq 'Cmdlet')

function Enable-AirlockVt {
  if ($PSVersionTable.PSEdition -ne 'Desktop' -and (-not $IsWindows)) {
    return $true
  }
  if ($env:WT_SESSION -or $env:ANSICON) {
    return $true
  }
  try {
    if (-not ('AirlockVtHelper' -as [type])) {
      Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AirlockVtHelper {
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern IntPtr GetStdHandle(int nStdHandle);
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
  public static bool Enable() {
    IntPtr h = GetStdHandle(-11);
    if (h == IntPtr.Zero || h == new IntPtr(-1)) return false;
    uint mode;
    if (!GetConsoleMode(h, out mode)) return false;
    if ((mode & 0x0004) != 0) return true;
    return SetConsoleMode(h, mode | 0x0004);
  }
}
'@ -ErrorAction Stop
    }
    return [AirlockVtHelper]::Enable()
  } catch {
    return $false
  }
}

$Script:UiVt = $false
if ($Script:UiAnimated) {
  $Script:UiVt = Enable-AirlockVt
  if (-not $Script:UiVt) {
    $Script:UiAnimated = $false
    $Script:UseStreamingDownload = $false
  }
}

$Script:UiColor = $Script:UiAnimated -and (-not $env:NO_COLOR)
$Script:UiTrueColor = $Script:UiColor -and (($env:COLORTERM -match 'truecolor|24bit') -or [bool]$env:WT_SESSION)
if ($Script:UiAnimated) {
  try {
    if ([Console]::OutputEncoding.CodePage -ne 65001 -and ($Script:UiInteractive -or $env:WT_SESSION)) {
      $Script:UiOrigEncoding = [Console]::OutputEncoding
      [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    }
  } catch {}
}
$Script:UiUnicode = $false
try { $Script:UiUnicode = ([Console]::OutputEncoding.CodePage -eq 65001) } catch {}

$Script:UiCols = 72
$Script:UiWinRows = 24
if ($Script:UiAnimated) {
  try {
    if ([Console]::WindowWidth -gt 0) { $Script:UiCols = [Console]::WindowWidth }
    if ([Console]::WindowHeight -gt 0) { $Script:UiWinRows = [Console]::WindowHeight }
  } catch {}
}
$Script:UiBoxW = if ($Script:UiCols -ge 66) { 60 } elseif ($Script:UiCols -ge 44) { $Script:UiCols - 4 } else { $Script:UiCols - 2 }
if ($Script:UiBoxW -lt 36) { $Script:UiBoxW = 36 }
$Script:UiInner = $Script:UiBoxW - 4
$Script:UiCompact = ($Script:UiCols -lt 48) -or ($Script:UiWinRows -lt 18)

$Script:SyncOn = "$Esc[?2026h"
$Script:SyncOff = "$Esc[?2026l"

if ($Script:UiTrueColor) {
  $Script:CAccent = "$Esc[38;2;56;189;248m"
  $Script:CAmber  = "$Esc[38;2;251;191;36m"
  $Script:COk     = "$Esc[38;2;52;211;153m"
  $Script:CErr    = "$Esc[38;2;248;113;113m"
  $Script:CBorder = "$Esc[38;2;71;85;105m"
  $Script:CTrack  = "$Esc[38;2;51;65;85m"
  $Script:CMuted  = "$Esc[38;2;148;163;184m"
  $Script:CText   = "$Esc[38;2;241;245;249m"
  $Script:CSelBg  = "$Esc[48;2;30;41;59m"
  $Script:CBtnOk  = "$Esc[48;2;52;211;153m$Esc[38;2;15;23;42m$Esc[1m"
  $Script:CBtnWrn = "$Esc[48;2;251;191;36m$Esc[38;2;15;23;42m$Esc[1m"
  $Script:CBtnOff = "$Esc[48;2;51;65;85m$Esc[38;2;203;213;225m"
  $Script:CBold   = "$Esc[1m"
  $Script:CRst    = "$Esc[0m"
} elseif ($Script:UiColor) {
  $Script:CAccent = "$Esc[36m"
  $Script:CAmber  = "$Esc[33m"
  $Script:COk     = "$Esc[32m"
  $Script:CErr    = "$Esc[31m"
  $Script:CBorder = "$Esc[90m"
  $Script:CTrack  = "$Esc[90m"
  $Script:CMuted  = "$Esc[2m"
  $Script:CText   = ''
  $Script:CSelBg  = "$Esc[7m"
  $Script:CBtnOk  = "$Esc[7m$Esc[1m"
  $Script:CBtnWrn = "$Esc[7m$Esc[1m"
  $Script:CBtnOff = "$Esc[2m"
  $Script:CBold   = "$Esc[1m"
  $Script:CRst    = "$Esc[0m"
} else {
  $Script:CAccent = ''
  $Script:CAmber  = ''
  $Script:COk     = ''
  $Script:CErr    = ''
  $Script:CBorder = ''
  $Script:CTrack  = ''
  $Script:CMuted  = ''
  $Script:CText   = ''
  $Script:CSelBg  = "$Esc[7m"
  $Script:CBtnOk  = "$Esc[7m"
  $Script:CBtnWrn = "$Esc[7m"
  $Script:CBtnOff = ''
  $Script:CBold   = "$Esc[1m"
  $Script:CRst    = "$Esc[0m"
}

if ($Script:UiUnicode) {
  $Script:GTl = [string][char]0x256D; $Script:GTr = [string][char]0x256E
  $Script:GBl = [string][char]0x2570; $Script:GBr = [string][char]0x256F
  $Script:GHz = [string][char]0x2500; $Script:GVt = [string][char]0x2502
  $Script:GLt = [string][char]0x251C; $Script:GRt = [string][char]0x2524
  $Script:GDm = [string][char]0x25C6; $Script:GOk = [string][char]0x2713
  $Script:GErr = [string][char]0x2716; $Script:GDot = [string][char]0x25CF
  $Script:GCirc = [string][char]0x25CB; $Script:GPtr = [string][char]0x203A
  $Script:GBf = [string][char]0x2588; $Script:GBt = [string][char]0x2591
  $Script:GSpinner = @(
    ([string][char]0x280B), ([string][char]0x2819), ([string][char]0x2839),
    ([string][char]0x2838), ([string][char]0x283C), ([string][char]0x2834),
    ([string][char]0x2826), ([string][char]0x2827), ([string][char]0x2807),
    ([string][char]0x280F)
  )
  $Script:GEighths = @(
    '', ([string][char]0x258F), ([string][char]0x258E), ([string][char]0x258D),
    ([string][char]0x258C), ([string][char]0x258B), ([string][char]0x258A),
    ([string][char]0x2589)
  )
} else {
  $Script:GTl = '+'; $Script:GTr = '+'; $Script:GBl = '+'; $Script:GBr = '+'
  $Script:GHz = '-'; $Script:GVt = '|'; $Script:GLt = '+'; $Script:GRt = '+'
  $Script:GDm = '*'; $Script:GOk = '+'; $Script:GErr = 'x'; $Script:GDot = '*'
  $Script:GCirc = 'o'; $Script:GPtr = '>'; $Script:GBf = '#'; $Script:GBt = '-'
  $Script:GSpinner = @('|', '/', '-', '\')
  $Script:GEighths = @('', '', '', '', '', '', '', '')
}

function Hide-AirlockCursor {
  if ($Script:UiAnimated -and (-not $Script:UiCursorHidden)) {
    try {
      [Console]::CursorVisible = $false
      $Script:UiCursorHidden = $true
    } catch {}
  }
}

function Restore-AirlockCursor {
  if ($Script:UiCursorHidden) {
    try {
      [Console]::Write("$Esc[0m")
      [Console]::CursorVisible = $true
    } catch {}
    $Script:UiCursorHidden = $false
  }
}

function Clip-AirlockText([string]$Text, [int]$MaxLen) {
  if ($MaxLen -le 0) { return '' }
  if ($Text.Length -le $MaxLen) { return $Text }
  if ($MaxLen -le 3) { return $Text.Substring(0, $MaxLen) }
  return $Text.Substring(0, $MaxLen - 3) + '...'
}

function Format-AirlockBar([int]$Pct, [int]$Width, [string]$Color) {
  if ($Pct -lt 0) { $Pct = 0 }
  if ($Pct -gt 100) { $Pct = 100 }
  if ($Script:UiUnicode) {
    $Units = [int][Math]::Floor(($Pct * $Width * 8) / 100)
    $Full = [int][Math]::Floor($Units / 8)
    $Rem = $Units % 8
  } else {
    $Full = [int][Math]::Floor(($Pct * $Width) / 100)
    $Rem = 0
  }
  if ($Full -gt $Width) { $Full = $Width }
  $Empty = $Width - $Full
  $Frac = ''
  if ($Full -lt $Width -and $Rem -gt 0) {
    $Frac = $Script:GEighths[$Rem]
    $Empty--
  }
  $FillStr = $Script:GBf * $Full
  $TrackStr = $Script:GBt * $Empty
  return "$Color$FillStr$Frac$($Script:CTrack)$TrackStr$($Script:CRst)"
}

function Format-AirlockBytes([long]$Bytes) {
  if ($Bytes -ge 1048576) {
    return ('{0:N1} MB' -f ($Bytes / 1048576.0))
  }
  if ($Bytes -ge 1024) {
    return ('{0} KB' -f [int]($Bytes / 1024))
  }
  if ($Bytes -gt 0) {
    return "$Bytes B"
  }
  return ''
}

function Format-AirlockSpeed([long]$Bytes, [long]$Ms) {
  if ($Ms -lt 50 -or $Bytes -le 0) { return '' }
  $Rate = ($Bytes / 1048576.0) / ($Ms / 1000.0)
  return ('{0:N1} MB/s' -f $Rate)
}

function Add-AirlockBoxRow([Text.StringBuilder]$Sb, [int]$VisibleLen, [string]$Content) {
  $Pad = $Script:UiInner - $VisibleLen
  if ($Pad -lt 0) { $Pad = 0 }
  $null = $Sb.Append($Script:CBorder).Append($Script:GVt).Append($Script:CRst).Append(' ')
  $null = $Sb.Append($Content)
  if ($Pad -gt 0) { $null = $Sb.Append(' ', $Pad) }
  $null = $Sb.Append(' ').Append($Script:CBorder).Append($Script:GVt).Append($Script:CRst).Append("$Esc[K`n")
}

function Add-AirlockHeader([Text.StringBuilder]$Sb, [string]$Color, [string]$Title, [string]$Badge) {
  $LeftLen = 2 + $Title.Length
  if ($Badge -and ($LeftLen + 1 + $Badge.Length) -le $Script:UiInner) {
    $Gap = $Script:UiInner - $LeftLen - $Badge.Length
    $Content = "$Color$($Script:GDm)$($Script:CRst) $($Script:CBold)$($Script:CText)$Title$($Script:CRst)$(' ' * $Gap)$($Script:CMuted)$Badge$($Script:CRst)"
    Add-AirlockBoxRow $Sb $Script:UiInner $Content
  } else {
    $Content = "$Color$($Script:GDm)$($Script:CRst) $($Script:CBold)$($Script:CText)$Title$($Script:CRst)"
    Add-AirlockBoxRow $Sb $LeftLen $Content
  }
}

function Add-AirlockKvRow([Text.StringBuilder]$Sb, [string]$Key, [string]$Icon, [string]$Val, [string]$ValColor) {
  $KPad = 10 - $Key.Length
  if ($KPad -lt 1) { $KPad = 1 }
  $IconW = if ($Icon) { 2 } else { 0 }
  $IconPrefix = if ($Icon) { "$Icon " } else { '' }
  $MaxV = $Script:UiInner - $Key.Length - $KPad - $IconW
  $Clipped = Clip-AirlockText $Val $MaxV
  $VLen = $Key.Length + $KPad + $IconW + $Clipped.Length
  $Content = "$($Script:CMuted)$Key$($Script:CRst)$(' ' * $KPad)$ValColor$IconPrefix$Clipped$($Script:CRst)"
  Add-AirlockBoxRow $Sb $VLen $Content
}

function Write-AirlockFrame([Text.StringBuilder]$Sb, [int]$LineCount) {
  $null = $Sb.Append($Script:CBorder).Append($Script:GBl).Append(($Script:GHz * ($Script:UiBoxW - 2))).Append($Script:GBr).Append($Script:CRst).Append("$Esc[K`n$Esc[J").Append($Script:SyncOff)
  [Console]::Write($Sb.ToString())
  $Script:UiLines = $LineCount + 1
}

function New-AirlockFrameBuilder([string]$Color, [string]$Title, [string]$Badge, [ref]$LinesRef) {
  $Sb = [Text.StringBuilder]::new(1536)
  $null = $Sb.Append($Script:SyncOn)
  if ($Script:UiLines -gt 0) {
    $null = $Sb.Append("$Esc[$($Script:UiLines)A`r")
  }
  $HLine = $Script:GHz * ($Script:UiBoxW - 2)
  $null = $Sb.Append($Script:CBorder).Append($Script:GTl).Append($HLine).Append($Script:GTr).Append($Script:CRst).Append("$Esc[K`n")
  Add-AirlockHeader $Sb $Color $Title $Badge
  $null = $Sb.Append($Script:CBorder).Append($Script:GLt).Append($HLine).Append($Script:GRt).Append($Script:CRst).Append("$Esc[K`n")
  $LinesRef.Value = 3
  return $Sb
}

$Script:StgTitle = ''
$Script:StgBadge = ''
$Script:StgColor = ''
$Script:StgLabels = @()
$Script:StgActive = 0
$Script:StgPct = 0
$Script:StgDetail = ''
$Script:StgErr = $false
$Script:StgDone = $false
$Script:StgTick = 0
$Script:StgFoot1Icon = ''
$Script:StgFoot1 = ''
$Script:StgFoot1Col = ''
$Script:StgFoot2 = ''
$Script:StgFoot3 = ''

function Set-AirlockStageConfig([string]$Title, [string]$Badge, [string]$Color, [string[]]$Labels) {
  $Script:StgTitle = $Title
  $Script:StgBadge = $Badge
  $Script:StgColor = $Color
  $Script:StgLabels = $Labels
  $Script:StgActive = 0
  $Script:StgPct = 0
  $Script:StgDetail = ''
  $Script:StgErr = $false
  $Script:StgDone = $false
  $Script:StgTick = 0
  $Script:StgFoot1Icon = ''
  $Script:StgFoot1 = ''
  $Script:StgFoot1Col = $Script:COk
  $Script:StgFoot2 = ''
  $Script:StgFoot3 = ''
}

function Render-AirlockProgress {
  if (-not $Script:UiAnimated) { return }
  Hide-AirlockCursor
  $Lines = 0
  $Sb = New-AirlockFrameBuilder $Script:StgColor $Script:StgTitle $Script:StgBadge ([ref]$Lines)

  $BarW = if ($Script:UiInner -lt 42) { 18 } else { 28 }
  $BarCol = if ($Script:StgErr) { $Script:CErr } elseif ($Script:StgDone) { $Script:COk } else { $Script:StgColor }
  $Bar = Format-AirlockBar $Script:StgPct $BarW $BarCol
  $PctStr = ('{0,3}%' -f $Script:StgPct)
  if ($Script:StgDetail -and (-not $Script:UiCompact)) {
    $DetMax = $Script:UiInner - $BarW - 7
    if ($DetMax -ge 4) {
      $ClipDet = Clip-AirlockText $Script:StgDetail $DetMax
      Add-AirlockBoxRow $Sb ($BarW + 7 + $ClipDet.Length) "$Bar $($Script:CBold)$($Script:CText)$PctStr$($Script:CRst)  $($Script:CMuted)$ClipDet$($Script:CRst)"
    } else {
      Add-AirlockBoxRow $Sb ($BarW + 5) "$Bar $($Script:CBold)$($Script:CText)$PctStr$($Script:CRst)"
    }
  } else {
    Add-AirlockBoxRow $Sb ($BarW + 5) "$Bar $($Script:CBold)$($Script:CText)$PctStr$($Script:CRst)"
  }
  $Lines++
  Add-AirlockBoxRow $Sb 0 ''
  $Lines++

  $Spin = $Script:GSpinner[$Script:StgTick % $Script:GSpinner.Count]
  for ($i = 0; $i -lt $Script:StgLabels.Count; $i++) {
    $Lbl = Clip-AirlockText $Script:StgLabels[$i] ($Script:UiInner - 2)
    if ($i -lt $Script:StgActive -or $Script:StgDone) {
      Add-AirlockBoxRow $Sb (2 + $Lbl.Length) "$($Script:COk)$($Script:GOk)$($Script:CRst) $Lbl"
    } elseif ($i -eq $Script:StgActive) {
      if ($Script:StgErr) {
        Add-AirlockBoxRow $Sb (2 + $Lbl.Length) "$($Script:CErr)$($Script:GErr)$($Script:CRst) $($Script:CBold)$($Script:CErr)$Lbl$($Script:CRst)"
      } else {
        Add-AirlockBoxRow $Sb (2 + $Lbl.Length) "$($Script:StgColor)$Spin$($Script:CRst) $($Script:CBold)$($Script:CText)$Lbl$($Script:CRst)"
      }
    } else {
      Add-AirlockBoxRow $Sb (2 + $Lbl.Length) "$($Script:CMuted)$($Script:GCirc) $Lbl$($Script:CRst)"
    }
    $Lines++
  }

  if ($Script:StgFoot1) {
    Add-AirlockBoxRow $Sb 0 ''
    $Lines++
    if ($Script:StgFoot1Icon) {
      $F1 = Clip-AirlockText $Script:StgFoot1 ($Script:UiInner - 2)
      Add-AirlockBoxRow $Sb (2 + $F1.Length) "$($Script:StgFoot1Col)$($Script:StgFoot1Icon) $F1$($Script:CRst)"
    } else {
      $F1 = Clip-AirlockText $Script:StgFoot1 $Script:UiInner
      Add-AirlockBoxRow $Sb $F1.Length "$($Script:StgFoot1Col)$F1$($Script:CRst)"
    }
    $Lines++
  }
  if ($Script:StgFoot2) {
    $F2 = Clip-AirlockText $Script:StgFoot2 $Script:UiInner
    Add-AirlockBoxRow $Sb $F2.Length "$($Script:CMuted)$F2$($Script:CRst)"
    $Lines++
  }
  if ($Script:StgFoot3) {
    $F3 = Clip-AirlockText $Script:StgFoot3 $Script:UiInner
    Add-AirlockBoxRow $Sb $F3.Length "$($Script:CMuted)$F3$($Script:CRst)"
    $Lines++
  }

  Write-AirlockFrame $Sb $Lines
}

function Step-AirlockEase([int]$FromPct, [int]$ToPct) {
  if (-not $Script:UiAnimated) { return }
  for ($k = 1; $k -le 4; $k++) {
    $Script:StgPct = $FromPct + [int][Math]::Floor((($ToPct - $FromPct) * $k) / 4)
    $Script:StgTick++
    Render-AirlockProgress
    if ($k -lt 4) { Start-Sleep -Milliseconds 30 }
  }
  $Script:StgPct = $ToPct
}

function Invoke-AirlockDownload([string]$Uri, [string]$OutFile, [int]$StartPct, [int]$EndPct) {
  if ($Uri -notmatch '^https://') { throw 'Download URL must use HTTPS.' }
  if (-not $Script:UseStreamingDownload) {
    Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing
    Step-AirlockEase $StartPct $EndPct
    return
  }

  $Script:StgPct = $StartPct
  $Script:StgDetail = ''
  Render-AirlockProgress

  $Req = [Net.HttpWebRequest]::Create($Uri)
  $Req.Method = 'GET'
  $Req.UserAgent = 'airlock-installer'
  $Req.AllowAutoRedirect = $true
  $Resp = $Req.GetResponse()
  try {
    [long]$Total = $Resp.ContentLength
    $Stream = $Resp.GetResponseStream()
    try {
      $OutStream = [IO.File]::Create($OutFile)
      try {
        $Buffer = New-Object byte[] 32768
        [long]$Received = 0
        $Sw = [Diagnostics.Stopwatch]::StartNew()
        [long]$LastDraw = -100
        while (($Read = $Stream.Read($Buffer, 0, $Buffer.Length)) -gt 0) {
          $OutStream.Write($Buffer, 0, $Read)
          $Received += $Read
          $NowMs = $Sw.ElapsedMilliseconds
          if (($NowMs - $LastDraw) -ge 33) {
            $LastDraw = $NowMs
            $Span = $EndPct - $StartPct
            if ($Total -gt 0) {
              $Clamped = [Math]::Min($Received, $Total)
              $Script:StgPct = $StartPct + [int][Math]::Floor(([double]$Clamped * $Span) / [double]$Total)
              $Speed = Format-AirlockSpeed $Received $NowMs
              $Script:StgDetail = if ($Speed) { "$(Format-AirlockBytes $Received) / $(Format-AirlockBytes $Total)  $Speed" } else { "$(Format-AirlockBytes $Received) / $(Format-AirlockBytes $Total)" }
            } else {
              $Script:StgPct = $StartPct + [int][Math]::Floor((($Span - 2) * $Received) / ($Received + 2000000))
              $Speed = Format-AirlockSpeed $Received $NowMs
              $Script:StgDetail = if ($Speed) { "$(Format-AirlockBytes $Received)  $Speed" } else { "$(Format-AirlockBytes $Received)" }
            }
            $Script:StgTick++
            Render-AirlockProgress
          }
        }
        $Script:StgDetail = Format-AirlockBytes $Received
      } finally {
        $OutStream.Dispose()
      }
    } finally {
      $Stream.Dispose()
    }
  } finally {
    $Resp.Dispose()
  }
  Step-AirlockEase $Script:StgPct $EndPct
}

function Render-AirlockMenu([int]$Idx, [bool]$Confirm, [int]$DelIdx, [string]$InstalledVer) {
  $Lines = 0
  $Sb = New-AirlockFrameBuilder $Script:CAccent 'Airlock Setup' 'windows/x86-64' ([ref]$Lines)
  Add-AirlockKvRow $Sb 'Command' '' $Launcher $Script:CText
  if ($InstalledVer) {
    Add-AirlockKvRow $Sb 'Status' $Script:GDot "Installed $InstalledVer" $Script:COk
  } else {
    Add-AirlockKvRow $Sb 'Status' $Script:GCirc 'Not installed' $Script:CMuted
  }
  Add-AirlockBoxRow $Sb 0 ''
  $Lines += 3

  if (-not $Confirm) {
    $Items = @(
      @('Install or update Airlock', 'Download verified release & configure PATH'),
      @('Uninstall Airlock', 'Remove binaries, keep settings & sessions'),
      @('Exit', 'Cancel without making changes')
    )
    for ($i = 0; $i -lt $Items.Count; $i++) {
      $Num = $i + 1
      $Title = Clip-AirlockText $Items[$i][0] ($Script:UiInner - 5)
      $Label = "$Num  $Title"
      if ($i -eq $Idx) {
        $PadN = $Script:UiInner - 2 - $Label.Length
        if ($PadN -lt 0) { $PadN = 0 }
        Add-AirlockBoxRow $Sb $Script:UiInner "$($Script:CSelBg)$($Script:CAccent)$($Script:GPtr) $($Script:CBold)$($Script:CText)$Label$(' ' * $PadN)$($Script:CRst)"
      } else {
        Add-AirlockBoxRow $Sb (2 + $Label.Length) "  $($Script:CMuted)$Num$($Script:CRst)  $($Script:CText)$Title$($Script:CRst)"
      }
      $Lines++
      if (-not $Script:UiCompact) {
        $Sub = Clip-AirlockText $Items[$i][1] ($Script:UiInner - 5)
        Add-AirlockBoxRow $Sb (5 + $Sub.Length) "     $($Script:CMuted)$Sub$($Script:CRst)"
        $Lines++
      }
    }
    Add-AirlockBoxRow $Sb 0 ''
    $Lines++
    if ((-not $Script:UiCompact) -and $Script:UiInner -ge 46) {
      if ($Script:UiUnicode) {
        $Hint = "$([char]0x2191)/$([char]0x2193) Move $([char]0x00B7) Enter Select $([char]0x00B7) 1-3 Pick $([char]0x00B7) Esc Quit"
        Add-AirlockBoxRow $Sb 45 "$($Script:CMuted)$Hint$($Script:CRst)"
      } else {
        Add-AirlockBoxRow $Sb 49 "$($Script:CMuted)Up/Down Move - Enter Select - 1-3 Pick - Esc Quit$($Script:CRst)"
      }
    } else {
      $H = Clip-AirlockText '1-3 / Enter / Esc' $Script:UiInner
      Add-AirlockBoxRow $Sb $H.Length "$($Script:CMuted)$H$($Script:CRst)"
    }
    $Lines++
  } else {
    $WarnT = 'Remove managed binaries?'
    Add-AirlockBoxRow $Sb $WarnT.Length "$($Script:CAmber)$($Script:CBold)$WarnT$($Script:CRst)"
    $M1 = Clip-AirlockText 'Managed binaries and PATH entry will be removed.' $Script:UiInner
    Add-AirlockBoxRow $Sb $M1.Length "$($Script:CText)$M1$($Script:CRst)"
    $M2 = Clip-AirlockText 'Settings, credentials, and sessions will be kept.' $Script:UiInner
    Add-AirlockBoxRow $Sb $M2.Length "$($Script:COk)$M2$($Script:CRst)"
    Add-AirlockBoxRow $Sb 0 ''
    $BKeep = '[ Keep Airlock ]'
    $BRem = '[ Remove binaries ]'
    $BtnStr = if ($DelIdx -eq 0) {
      "$($Script:CBtnOk) $BKeep $($Script:CRst)   $($Script:CBtnOff) $BRem $($Script:CRst)"
    } else {
      "$($Script:CBtnOff) $BKeep $($Script:CRst)   $($Script:CBtnWrn) $BRem $($Script:CRst)"
    }
    $BLen = 7 + $BKeep.Length + $BRem.Length
    if ($BLen -le $Script:UiInner) {
      Add-AirlockBoxRow $Sb $BLen $BtnStr
    } else {
      $CompactBtn = if ($DelIdx -eq 0) {
        "$($Script:CBtnOk) Keep [N] $($Script:CRst)  $($Script:CBtnOff) Remove [y] $($Script:CRst)"
      } else {
        "$($Script:CBtnOff) Keep [n] $($Script:CRst)  $($Script:CBtnWrn) Remove [Y] $($Script:CRst)"
      }
      Add-AirlockBoxRow $Sb 24 $CompactBtn
    }
    Add-AirlockBoxRow $Sb 0 ''
    if ((-not $Script:UiCompact) -and $Script:UiInner -ge 44) {
      if ($Script:UiUnicode) {
        $Hint = "$([char]0x2190)/$([char]0x2192) Choose $([char]0x00B7) Enter Confirm $([char]0x00B7) y/n $([char]0x00B7) Esc Back"
        Add-AirlockBoxRow $Sb 43 "$($Script:CMuted)$Hint$($Script:CRst)"
      } else {
        Add-AirlockBoxRow $Sb 47 "$($Script:CMuted)Left/Right Choose - Enter Confirm - y/n - Back$($Script:CRst)"
      }
    } else {
      $H = Clip-AirlockText 'y/n / Enter / Esc' $Script:UiInner
      Add-AirlockBoxRow $Sb $H.Length "$($Script:CMuted)$H$($Script:CRst)"
    }
    $Lines += 7
  }
  Write-AirlockFrame $Sb $Lines
}

function Show-AirlockMenu {
  $Current = ''
  if (Test-Path -LiteralPath $VersionFile -PathType Leaf) {
    $Raw = Get-Content -LiteralPath $VersionFile -TotalCount 1
    if ($Raw -match '^v[0-9][0-9A-Za-z.+-]*$') { $Current = $Raw }
  }

  if (-not $Script:UiInteractive) {
    Write-Host 'Airlock setup'
    Write-Host "  Command  $Launcher"
    if ($Current) { Write-Host "  Installed  $Current" }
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

  $Idx = 0
  $ConfirmMode = $false
  $DelIdx = 0
  $Script:UiLines = 0
  Hide-AirlockCursor
  Render-AirlockMenu $Idx $ConfirmMode $DelIdx $Current

  while ($true) {
    $Key = [Console]::ReadKey($true)
    $Ch = $Key.KeyChar
    if (-not $ConfirmMode) {
      if ($Key.Key -eq [ConsoleKey]::UpArrow -or $Ch -eq 'k' -or $Ch -eq 'K') {
        $Idx = ($Idx + 2) % 3
      } elseif ($Key.Key -eq [ConsoleKey]::DownArrow -or $Ch -eq 'j' -or $Ch -eq 'J') {
        $Idx = ($Idx + 1) % 3
      } elseif ($Ch -eq '1' -or $Ch -eq 'i' -or $Ch -eq 'I') {
        return 'install'
      } elseif ($Ch -eq '2' -or $Ch -eq 'u' -or $Ch -eq 'U') {
        $Idx = 1; $ConfirmMode = $true; $DelIdx = 0
      } elseif ($Ch -eq '3' -or $Ch -eq 'q' -or $Ch -eq 'Q' -or $Key.Key -eq [ConsoleKey]::Escape) {
        return 'exit'
      } elseif ($Key.Key -eq [ConsoleKey]::Enter) {
        if ($Idx -eq 0) { return 'install' }
        if ($Idx -eq 1) { $ConfirmMode = $true; $DelIdx = 0 }
        else { return 'exit' }
      }
    } else {
      if ($Key.Key -in @([ConsoleKey]::LeftArrow, [ConsoleKey]::RightArrow, [ConsoleKey]::Tab) -or $Ch -in @('h', 'H', 'l', 'L')) {
        $DelIdx = 1 - $DelIdx
      } elseif ($Ch -eq 'y' -or $Ch -eq 'Y') {
        return 'uninstall'
      } elseif ($Ch -eq 'n' -or $Ch -eq 'N' -or $Key.Key -eq [ConsoleKey]::Escape) {
        $ConfirmMode = $false
      } elseif ($Ch -eq 'q' -or $Ch -eq 'Q') {
        return 'exit'
      } elseif ($Key.Key -eq [ConsoleKey]::Enter) {
        if ($DelIdx -eq 1) { return 'uninstall' }
        Restore-AirlockCursor
        Write-Host '  Nothing removed'
        return 'exit'
      }
    }
    Render-AirlockMenu $Idx $ConfirmMode $DelIdx $Current
  }
}

$Action = 'install'
try {
  if ($Menu) {
    $Action = Show-AirlockMenu
  } elseif ($Uninstall -or (-not $Install -and $env:AIRLOCK_UNINSTALL -eq '1')) {
    $Action = 'uninstall'
  } elseif (-not $Install -and $Script:UiInteractive) {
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
    if (-not $Script:UiAnimated) { Write-Host 'Airlock uninstall' }
    Set-AirlockStageConfig 'Airlock Uninstall' 'cleanup' $Script:CAmber @(
      'Inspect managed installation',
      'Remove managed releases & launcher',
      'Update user PATH',
      'Preserve settings and sessions'
    )
    $Script:StgActive = 0
    Step-AirlockEase 0 25

    $RemovedAny = $false
    if (Test-Path -LiteralPath $Launcher -PathType Leaf) {
      $Script:StgActive = 1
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
      Step-AirlockEase 25 60

      $Script:StgActive = 2
      Set-AirlockPath $false
      $RemovedAny = $true
      Step-AirlockEase 60 85
      if (-not $Script:UiAnimated) { Write-Host "  Removed managed binaries from $InstallDir" }
    } else {
      $Script:StgActive = 1
      Step-AirlockEase 25 60
      $Script:StgActive = 2
      Step-AirlockEase 60 85
      if (-not $Script:UiAnimated) { Write-Host '  No managed binaries found' }
    }

    $Script:StgActive = 3
    Step-AirlockEase 85 100
    $Script:StgDone = $true
    if ($RemovedAny) {
      $Script:StgFoot1Icon = $Script:GOk
      $Script:StgFoot1 = 'Removed managed binaries'
      $Script:StgFoot1Col = $Script:COk
    } else {
      $Script:StgFoot1Icon = $Script:GCirc
      $Script:StgFoot1 = 'No managed binaries found'
      $Script:StgFoot1Col = $Script:CMuted
    }
    $Script:StgFoot2 = 'Settings and sessions kept'
    Render-AirlockProgress
    if (-not $Script:UiAnimated) { Write-Host '  Settings and sessions kept' }
    return
  }

  if ($Version -ne 'main' -and $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -and $env:PROCESSOR_ARCHITEW6432 -ne 'AMD64') {
    throw 'Prebuilt Windows binaries require x86-64. Set AIRLOCK_VERSION=main to build from source.'
  }

  if (-not $Script:UiAnimated) { Write-Host 'Installing Airlock' }
  $InstallLabels = if ($Version -eq 'main') {
    @(
      'Check Rust toolchain',
      'Download & build from source',
      'Prepare built binary',
      'Smoke check binary',
      'Activate launcher & PATH'
    )
  } else {
    @(
      'Resolve release',
      'Download package',
      'Verify SHA-256 & extract',
      'Smoke check binary',
      'Activate launcher & PATH'
    )
  }
  Set-AirlockStageConfig 'Airlock Install' 'windows/x86-64' $Script:CAccent $InstallLabels

  $Script:StgActive = 0
  if ($Version -eq 'latest') {
    if (-not $Script:UiAnimated) { Write-Host '  Finding the latest release' }
    Step-AirlockEase 0 6
    try {
      $Metadata = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'airlock-installer' }
    } catch {
      throw "Could not fetch the latest published release. Retry or set AIRLOCK_VERSION=main to build from source. $_"
    }
    $Version = $Metadata.tag_name
    if ($Version -notmatch '^v\d[0-9A-Za-z.+-]*$') { throw 'Invalid latest release metadata.' }
    Step-AirlockEase 6 15
  } else {
    Step-AirlockEase 0 15
  }
  if ($Version -ne 'main') {
    $Script:StgBadge = "$Version  windows/x86-64"
  }

  $Temporary = Join-Path ([IO.Path]::GetTempPath()) ("airlock-" + [Guid]::NewGuid())
  New-Item -ItemType Directory -Path $Temporary | Out-Null
  try {
    $Script:StgActive = 1
    if ($Version -eq 'main') {
      if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Rust and Cargo are required to build from source.' }
      $Source = Join-Path $Temporary 'source.zip'
      if (-not $Script:UiAnimated) { Write-Host '  Building from source' }
      Invoke-AirlockDownload "https://github.com/$Repo/archive/refs/heads/main.zip" $Source 15 35
      Expand-Archive -LiteralPath $Source -DestinationPath $Temporary
      $Workspace = Join-Path $Temporary 'airlock-main'
      $Script:StgDetail = 'cargo build'
      Render-AirlockProgress
      Push-Location $Workspace
      try {
        & cargo build --release --locked --target-dir target
        if ($LASTEXITCODE -ne 0) { throw 'cargo build failed.' }
      } finally { Pop-Location }
      $Binary = Join-Path $Workspace 'target\release\airlock.exe'
      $Output = & $Binary --version
      if ($LASTEXITCODE -ne 0 -or $Output -notmatch '^airlock (\S+)$') { throw 'Built Airlock failed its version check.' }
      $Version = 'v' + $Matches[1]
      $Script:StgBadge = "$Version  windows/x86-64"
      $Script:StgDetail = ''
      Step-AirlockEase 35 78
    } else {
      if ($Version -notmatch '^v\d[0-9A-Za-z.+-]*$') { throw "Invalid release version '$Version'." }
      $Asset = 'airlock-windows-x86_64.zip'
      $Archive = Join-Path $Temporary $Asset
      $ReleaseUrl = "https://github.com/$Repo/releases/download/$Version"
      if (-not $Script:UiAnimated) { Write-Host "  Downloading $Version for Windows/x86-64" }
      Invoke-AirlockDownload "$ReleaseUrl/$Asset" $Archive 15 62

      $Script:StgActive = 2
      $Script:StgDetail = 'SHA-256'
      $Sums = Join-Path $Temporary 'SHA256SUMS'
      Invoke-AirlockDownload "$ReleaseUrl/SHA256SUMS" $Sums 62 70
      $Pattern = '^([a-fA-F0-9]{64})\s+\*?' + [Regex]::Escape($Asset) + '\s*$'
      $MatchesForAsset = @(Get-Content -LiteralPath $Sums | ForEach-Object {
        if ($_ -match $Pattern) { $Matches[1] }
      })
      if ($MatchesForAsset.Count -ne 1) { throw "Missing or invalid checksum for $Asset." }
      if (-not $Script:UiAnimated) { Write-Host '  Verifying the download' }
      if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $MatchesForAsset[0]) {
        throw "SHA-256 mismatch for $Asset."
      }
      Expand-Archive -LiteralPath $Archive -DestinationPath $Temporary
      $Binary = Join-Path $Temporary 'airlock.exe'
      Step-AirlockEase 70 78
    }

    $Script:StgActive = 3
    $Script:StgDetail = ''
    if ($Version -notmatch '^v\d[0-9A-Za-z.+-]*$') { throw 'Invalid built version.' }
    $Expected = $Version.Substring(1)
    $Output = & $Binary --version
    if ($LASTEXITCODE -ne 0 -or $Output -cne "airlock $Expected") { throw "Expected airlock $Expected. Got '$Output'." }
    Step-AirlockEase 78 90

    $Script:StgActive = 4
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

    Step-AirlockEase 90 100
    $Script:StgDone = $true
    $Script:StgFoot1Icon = $Script:GOk
    $Script:StgFoot1 = "Installed Airlock $Expected"
    $Script:StgFoot1Col = $Script:COk
    $Script:StgFoot2 = "Command  $Launcher"
    $Script:StgFoot3 = 'Open a new terminal and run airlock to get started'
    Render-AirlockProgress
    if (-not $Script:UiAnimated) {
      Write-Host "  Installed Airlock $Expected at $Launcher"
      Write-Host '  Open a new terminal and run airlock to get started'
    }
  } finally {
    if (Test-Path -LiteralPath $InstallDir) {
      Get-ChildItem -LiteralPath $InstallDir -Filter '*.backup' -File -ErrorAction SilentlyContinue | ForEach-Object {
        try { Remove-Item -LiteralPath $_.FullName -Force } catch {}
      }
    }
    Remove-Item -LiteralPath $Temporary -Recurse -Force
  }
} catch {
  if ($Script:UiAnimated -and $Script:StgLabels.Count -gt 0 -and (-not $Script:StgErr)) {
    $Script:StgErr = $true
    Render-AirlockProgress
  }
  throw
} finally {
  Restore-AirlockCursor
  if ($null -ne $Script:UiOrigEncoding) {
    try { [Console]::OutputEncoding = $Script:UiOrigEncoding } catch {}
  }
}
