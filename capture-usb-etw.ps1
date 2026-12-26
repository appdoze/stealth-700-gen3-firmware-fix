<# Bounded USB power/state trace. Uses Windows' built-in Logman and TraceRpt.
No bus-data keywords are enabled. This records metadata for the USB3 driver
stack's devices, not just the headset. It does not change USB power policy.
#>
[CmdletBinding()]
param(
    [ValidateRange(5,21600)][int]$DurationSeconds = 60,
    [ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Label = 'usb_power',
    [switch]$Decode,
    [string]$StopFile
)
$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'USB ETW capture requires an Administrator PowerShell window.' }
$out = Join-Path $PSScriptRoot ('evidence\' + (Get-Date -Format 'yyyyMMdd_HHmmss_fff') + '_' + $Label)
New-Item -ItemType Directory -Path $out | Out-Null
$sessionName = 'Stealth700_' + [guid]::NewGuid().ToString('N').Substring(0,12)
$providerFile = Join-Path $out 'providers.txt'
# Default + USBError + Power + PnP + StateMachine + Enumeration + Rundown.
# Deliberately excludes HeadersBusTrace, PartialDataBusTrace, FullDataBusTrace.
@(
    '"{30E1D284-5D88-459C-83FD-6345B39B19EC}" 0x861B 5',
    '"{36DA592D-E43A-4E28-AF6F-4BC57C5A11E8}" 0x861B 5',
    '"{AC52AD17-CC01-4F85-8DF5-4DCE4333C99B}" 0x861B 5'
) | Set-Content -LiteralPath $providerFile -Encoding ascii
$context = [ordered]@{
    StartedAt = (Get-Date).ToString('o'); Session = $sessionName
    RequestedSeconds = $DurationSeconds; MaximumMegabytes = 64; KeywordMask = '0x861B'
    StopFile = $StopFile
    Note = 'USB driver metadata; no bus payload keywords. Includes other devices on this USB stack.'
}
$target = @(Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'USB\VID_10F5&PID_2262\*')
$target | Select-Object Status,Class,FriendlyName,InstanceId | ConvertTo-Json | Set-Content (Join-Path $out 'headset-device.json')
$context | ConvertTo-Json | Set-Content (Join-Path $out 'context.json')
$created = $false
$started = $false
function Invoke-TraceCommand([string[]]$Arguments) {
    $message = & logman.exe @Arguments 2>&1
    $message | Add-Content -LiteralPath (Join-Path $out 'logman.txt')
    if ($LASTEXITCODE -ne 0) { throw "Logman failed: $message" }
}
try {
    # The data collector also has a run limit if this shell is interrupted.
    $runLimit = [TimeSpan]::FromSeconds($DurationSeconds).ToString('hh\:mm\:ss')
    Invoke-TraceCommand @('create','trace',$sessionName,'-o',(Join-Path $out 'usb.etl'),
        '-pf',$providerFile,'-f','bincirc','-max','64','-bs','64','-nb','16','64','-rf',$runLimit)
    $created = $true
    Invoke-TraceCommand @('start',$sessionName)
    $started = $true
    Write-Output "USB ETW recording for $DurationSeconds seconds; session $sessionName; output $out"
    $stopAt = [DateTime]::UtcNow.AddSeconds($DurationSeconds)
    while ([DateTime]::UtcNow -lt $stopAt) {
        if ($StopFile -and (Test-Path -LiteralPath $StopFile)) {
            $context['StopReason'] = 'stop_file'
            break
        }
        Start-Sleep -Milliseconds 500
    }
}
finally {
    if ($started) {
        # It may already have stopped at the configured run limit.
        & logman.exe stop $sessionName 2>&1 | Add-Content -LiteralPath (Join-Path $out 'logman.txt')
    }
    if ($created) {
        & logman.exe delete $sessionName 2>&1 | Add-Content -LiteralPath (Join-Path $out 'logman.txt')
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not remove collector $sessionName; inspect logman.txt." }
    }
    $context['StoppedAt'] = (Get-Date).ToString('o')
    $context | ConvertTo-Json | Set-Content (Join-Path $out 'context.json')
}
$etlFiles = @(Get-ChildItem -LiteralPath $out -Filter '*.etl')
if (-not $etlFiles) { throw "No ETL output found in $out" }
if ($Decode) {
    foreach ($etl in $etlFiles) {
        & tracerpt.exe $etl.FullName -o (Join-Path $out ($etl.BaseName + '.xml')) -of XML -y `
            -summary (Join-Path $out ($etl.BaseName + '-summary.txt')) 2>&1 |
            Set-Content -LiteralPath (Join-Path $out 'tracerpt.txt')
        if ($LASTEXITCODE -ne 0) { throw 'TraceRpt conversion failed; raw ETL is retained.' }
    }
}
Write-Output "Saved and stopped: $out"
