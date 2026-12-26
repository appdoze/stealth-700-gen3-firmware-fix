<# Bounded background USB statistics + circular USB ETW. No audio files saved.
Explicit validated driver bus/address required. No startup task or service.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateRange(1,99)][int]$BusNumber,
    [Parameter(Mandatory)][ValidateRange(1,127)][int]$DeviceAddress,
    [ValidateRange(10,21600)][int]$DurationSeconds = 7200
)
$ErrorActionPreference = 'Stop'
$pointer = Join-Path $PSScriptRoot 'active-dropout-watch.json'
if (Test-Path -LiteralPath $pointer) {
    $previous = Get-Content -LiteralPath $pointer -Raw | ConvertFrom-Json
    foreach ($oldId in @($previous.MonitorProcessId,$previous.EtwProcessId)) {
        if ($oldId) {
            $oldProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $oldId"
            if ($oldProcess -and ($oldProcess.CommandLine -like '*watch-usb-activity.py*' -or $oldProcess.CommandLine -like '*capture-usb-etw.ps1*')) {
                throw 'A previous watch is still running. Use stop-dropout-watch.ps1 before starting another.'
            }
        }
    }
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Administrator PowerShell is required for USB capture.' }
$outDir = Join-Path $PSScriptRoot ('evidence\' + (Get-Date -Format 'yyyyMMdd_HHmmss_fff') + '_dropout_watch')
New-Item -ItemType Directory -Path $outDir | Out-Null
$stopFile = Join-Path $outDir 'stop.request'
$pythonPath = (Get-Command python.exe).Source
$shellPath = (Get-Process -Id $PID).Path
$monitorArgs = @('-u',('"' + (Join-Path $PSScriptRoot 'watch-usb-activity.py') + '"'),
    '--bus',[string]$BusNumber,'--address',[string]$DeviceAddress,'--seconds',[string]$DurationSeconds,
    '--output',('"' + $outDir + '"'))
$monitor = $null
$etw = $null
try {
    $monitor = Start-Process -FilePath $pythonPath -ArgumentList $monitorArgs -WorkingDirectory $PSScriptRoot `
        -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $outDir 'monitor-stdout.txt') `
        -RedirectStandardError (Join-Path $outDir 'monitor-stderr.txt')
    $etwArgs = @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"' + (Join-Path $PSScriptRoot 'capture-usb-etw.ps1') + '"'),
        '-DurationSeconds',[string]$DurationSeconds,'-Label','dropout_watch_etw','-StopFile',('"' + $stopFile + '"'))
    $etw = Start-Process -FilePath $shellPath -ArgumentList $etwArgs -WorkingDirectory $PSScriptRoot `
        -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $outDir 'etw-stdout.txt') `
        -RedirectStandardError (Join-Path $outDir 'etw-stderr.txt')
    [ordered]@{StartedAt=[DateTimeOffset]::Now.ToString('o');ExpectedStopAt=[DateTimeOffset]::Now.AddSeconds($DurationSeconds).ToString('o');
        OutputDirectory=$outDir;StopFile=$stopFile;MonitorProcessId=$monitor.Id;EtwProcessId=$etw.Id;
        DurationSeconds=$DurationSeconds;BusNumber=$BusNumber;DeviceAddress=$DeviceAddress;
        Note='USB statistics and structured control metadata only; USB ETW circular file capped at 64 MB. No raw audio file. Stop with stop-dropout-watch.ps1.'} |
        ConvertTo-Json | Set-Content -LiteralPath $pointer
    Start-Sleep -Seconds 2
    if ($monitor.HasExited -and $monitor.ExitCode -ne 0) { throw "USB statistics monitor failed; inspect $outDir" }
    if ($etw.HasExited -and $etw.ExitCode -ne 0) { throw "USB ETW helper failed; inspect $outDir" }
    Write-Output "Started bounded watch: $outDir"
    Write-Output "Duration $DurationSeconds seconds. Stop early: .\stop-dropout-watch.ps1"
} catch {
    # Both owned helpers honor this flag and their independent time limits.
    'startup_failure' | Set-Content -LiteralPath $stopFile
    throw
}
