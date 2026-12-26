<#
Headset-only capture preparation. Defaults to preview; -Start records USB packets.
Validate the CURRENT capture-driver mapping before relying on a failure capture.
After sleep/hibernate it can differ from the address shown by enumeration.
This address is not the USB PID (2262), endpoint number, or Windows instance ID.
The capture may contain microphone/playback data. Use controlled test audio.
No HID commands, firmware writes, device restarts, or settings changes are made.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateRange(1,99)][int]$BusNumber,
    [Parameter(Mandatory)][ValidateRange(1,127)][int]$DeviceAddress,
    [switch]$Start,
    [ValidateRange(5,600)][int]$DurationSeconds = 180,
    [ValidateRange(8,512)][int]$MaximumMegabytes = 256,
    [ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Label = 'usb',
    [switch]$InjectDescriptors,
    [string]$MappingNote = 'Operator must validate the mapping; enumeration alone can be stale relative to USBPcap'
)
$ErrorActionPreference = 'Stop'
$captureExe = 'C:\Program Files\USBPcap\USBPcapCMD.exe'
if (-not (Test-Path -LiteralPath $captureExe)) { throw "Missing USBPcapCMD: $captureExe" }
$captureDevice = '\\.\USBPcap' + $BusNumber
$outDir = Join-Path $PSScriptRoot ('evidence\' + (Get-Date -Format 'yyyyMMdd_HHmmss_fff') + '_' + $Label)
$outFile = Join-Path $outDir 'headset.pcap'
$captureArgs = @('-d', $captureDevice, '--devices', [string]$DeviceAddress,
    '-s', '65535', '-b', '1048576', '-o', $outFile)
if ($InjectDescriptors) { $captureArgs += '--inject-descriptors' }
Write-Output "Capture device: $captureDevice; only USB address: $DeviceAddress"
Write-Output 'Verify live endpoint shapes for Stealth 700PC Gen 3 (VID 10F5 / PID 2262).'
Write-Output "Output: $outFile"
Write-Output "Limit: $DurationSeconds seconds or $MaximumMegabytes MB. Mapping: $MappingNote"
if (-not $Start) {
    Write-Output 'Preview only. Add -Start with the verified CURRENT bus/address to capture.'
    return
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this capture in an Administrator PowerShell window.' }
New-Item -ItemType Directory -Path $outDir | Out-Null
$context = [ordered]@{
    StartedAt = (Get-Date).ToString('o')
    CaptureDevice = $captureDevice
    DeviceAddress = $DeviceAddress
    ExpectedHardware = 'USB VID_10F5 PID_2262'
    MappingNote = $MappingNote
    RequestedSeconds = $DurationSeconds
    MaximumMegabytes = $MaximumMegabytes
    InjectedDescriptors = [bool]$InjectDescriptors
    Note = 'USB packets may include sound. Bounded worker; saved packets are validated after stopping.'
}
$process = [System.Diagnostics.Process]::new()
$process.StartInfo.FileName = $captureExe
$process.StartInfo.UseShellExecute = $false
$process.StartInfo.CreateNoWindow = $true
$process.StartInfo.RedirectStandardInput = $true
$process.StartInfo.RedirectStandardOutput = $true
$process.StartInfo.RedirectStandardError = $true
foreach ($argument in $captureArgs) { $process.StartInfo.ArgumentList.Add($argument) }
$started = $false
try {
    if (-not $process.Start()) { throw 'USBPcap failed to start.' }
    $started = $true
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $context['ProcessId'] = $process.Id
    $context | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $outDir 'capture-context.json')
    Write-Output "Recording with process $($process.Id); bounded to $DurationSeconds seconds."
    $deadline = [DateTime]::UtcNow.AddSeconds($DurationSeconds)
    $context['StopReason'] = 'time_limit'
    while (-not $process.HasExited -and [DateTime]::UtcNow -lt $deadline) {
        $currentFile = Get-Item -LiteralPath $outFile -ErrorAction SilentlyContinue
        if ($currentFile -and $currentFile.Length -ge $MaximumMegabytes * 1MB) {
            $context['StopReason'] = 'size_limit'
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if ($process.HasExited) { $context['StopReason'] = 'worker_exited' }
} finally {
    if ($started) {
        # USBPcap's q handler requires ReadConsoleInput, not a redirected pipe.
        # Terminate only this owned worker; validate saved record boundaries below.
        # Buffered trailing packets may be omitted; do not claim a lossless capture.
        $context['WorkerTerminatedByHelper'] = -not $process.HasExited
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $stdout.GetAwaiter().GetResult() | Set-Content -LiteralPath (Join-Path $outDir 'stdout.txt')
        $stderr.GetAwaiter().GetResult() | Set-Content -LiteralPath (Join-Path $outDir 'stderr.txt')
        $context['ExitCode'] = $process.ExitCode
    }
    $context['StoppedAt'] = [DateTimeOffset]::Now.ToString('o')
    $context | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $outDir 'capture-context.json')
    $process.Dispose()
}
if (-not (Test-Path -LiteralPath $outFile)) { throw "No capture saved; inspect $outDir" }
& python (Join-Path $PSScriptRoot 'validate-usb-capture.py') $outFile --bus $BusNumber --address $DeviceAddress
if ($LASTEXITCODE -ne 0) {
    Write-Warning 'Capture validation did not pass. Do not interpret missing audio as a headset failure; inspect the saved validation report and mapping.'
}
Write-Output "Saved and stopped: $outDir"
