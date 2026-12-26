<# Automatic recovery for the Stealth 700 silent-audio dropouts. Swarm II must be running.

Every recorded dropout followed a transmitter/headset connection rebuild while
audio was playing; Swarm logs it as {"UP":"TX","KVP":{"410":"2"}}. Afterwards:
  - usually the transmitter keeps sending but the headset stays silent until an
    EQ change (incidents 1 and 4, reproduced 22 Sep 21:11): the watchdog switches
    the EQ preset away and back ~3 s after the rebuild (two voice prompts);
  - sometimes the transmitter stops sending although Windows keeps streaming
    (incident 5; the headset then sends "UP BT 320" idle-link reports during
    playback): the watchdog restarts the USB stream by toggling the Windows
    device format (24-bit -> 16-bit -> 24-bit).
Detection is passive (Windows peak meter + Swarm log). Events are logged to
evidence\watchdog\watchdog-YYYYMMDD.jsonl.

  .\Start-Audio-Watchdog.ps1                     # run in this window (Ctrl+C stops)
  .\Start-Audio-Watchdog.ps1 -DetectOnly         # log what it would do, change nothing
  .\Start-Audio-Watchdog.ps1 -NudgeNow           # one manual EQ nudge, then exit
  .\Start-Audio-Watchdog.ps1 -RestartNow         # one manual USB stream restart, then exit
  .\Start-Audio-Watchdog.ps1 -ArmOnIdleReconnect # also nudge at the first playback after an idle rebuild
  .\Start-Audio-Watchdog.ps1 -InstallStartup     # start hidden at every logon (same switches are kept)
  .\Start-Audio-Watchdog.ps1 -UninstallStartup
#>
[CmdletBinding()]
param(
    [switch]$DetectOnly,
    [switch]$NudgeNow,
    [switch]$RestartNow,
    [switch]$ArmOnIdleReconnect,
    [double]$DurationSeconds = 0,
    [switch]$InstallStartup,
    [switch]$UninstallStartup
)
$ErrorActionPreference = 'Stop'
$shortcut = Join-Path ([Environment]::GetFolderPath('Startup')) 'Stealth 700 audio watchdog.lnk'
$python = (Get-Command python.exe).Source
$nudgeScript = Join-Path $PSScriptRoot 'stealth_eq_nudge.py'

if ($UninstallStartup) {
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut; "Removed $shortcut" } else { 'No startup shortcut installed.' }
    return
}
if ($InstallStartup) {
    $arguments = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
    if ($DetectOnly) { $arguments += ' -DetectOnly' }
    if ($ArmOnIdleReconnect) { $arguments += ' -ArmOnIdleReconnect' }
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($shortcut)
    $link.TargetPath = (Get-Process -Id $PID).Path
    $link.Arguments = $arguments
    $link.WorkingDirectory = $PSScriptRoot
    $link.Description = 'Recovers Stealth 700 audio after transmitter/headset connection rebuilds'
    $link.Save()
    "Installed $shortcut (starts hidden at logon; log in evidence\watchdog)."
    return
}
if ($NudgeNow) {
    & $python $nudgeScript --apply --reason manual
    exit $LASTEXITCODE
}

if (-not ('StealthWatchdog.Watchdog' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'analysis\StealthAudioWatchdog.cs')
}
$options = [StealthWatchdog.Options]::new()
$options.SwarmLogDirectory = Join-Path $env:APPDATA 'Turtle Beach\Swarm II\Log\STEALTH_700'
$options.EventLogPath = Join-Path $PSScriptRoot ('evidence\watchdog\watchdog-' + (Get-Date -Format 'yyyyMMdd') + '.jsonl')
$options.PendingRestorePath = Join-Path $PSScriptRoot 'evidence\watchdog\pending-format-restore.txt'
$options.DetectOnly = [bool]$DetectOnly
$options.ArmOnIdleReconnect = [bool]$ArmOnIdleReconnect
$options.DurationSeconds = $DurationSeconds
$options.PythonPath = $python
$options.NudgeScript = $nudgeScript
$options.WorkingDirectory = $PSScriptRoot
$watchdog = [StealthWatchdog.Watchdog]::new($options)

if ($RestartNow) {
    $watchdog.RestorePending()
    if (-not $watchdog.RestartStream('manual')) { exit 1 }
    return
}

$mutex = [Threading.Mutex]::new($false, 'Local\Stealth700AudioWatchdog')
if (-not $mutex.WaitOne(0)) { throw 'Another audio watchdog is already running.' }
try { $watchdog.Run() } finally { $mutex.ReleaseMutex(); $mutex.Dispose() }
