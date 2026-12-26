<# On-demand EQ refresh using verified normal headset commands.
Reads settings by default. -Apply briefly changes preset and restores it.
Requires Swarm II running. A short passive watch is started if none is active.
#>
[CmdletBinding()]
param([switch]$Apply)
$ErrorActionPreference = 'Stop'
$ownedWatch = $false
$resultCode = 1
try {
    $active = $false
    $pointerPath = Join-Path $PSScriptRoot 'active-dropout-watch.json'
    if (Test-Path -LiteralPath $pointerPath) {
        $pointer = Get-Content -LiteralPath $pointerPath -Raw | ConvertFrom-Json
        $statusPath = Join-Path $pointer.OutputDirectory 'status.json'
        if (Test-Path -LiteralPath $statusPath) {
            $state = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
            $age = [DateTimeOffset]::UtcNow - [DateTimeOffset]$state.heartbeat_utc
            $active = $state.running -and $age.TotalSeconds -lt 5
        }
    }
    if (-not $active) {
        # Use the last independently validated mapping, which can change after
        # reconnect. The monitor and fresh token-matched replies recheck it.
        $captureTarget = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'capture-target.json') -Raw | ConvertFrom-Json
        $captureBus = [int]$captureTarget.usbpcap_number
        $captureAddress = [int]$captureTarget.validated_capture_driver_address
        if ($captureBus -lt 1 -or $captureBus -gt 99 -or $captureAddress -lt 1 -or $captureAddress -gt 127) {
            throw 'No valid saved capture mapping. Revalidate the transmitter before recovery.'
        }
        & (Join-Path $PSScriptRoot 'start-dropout-watch.ps1') -BusNumber $captureBus -DeviceAddress $captureAddress -DurationSeconds 90
        $ownedWatch = $true
        $pointer = Get-Content -LiteralPath $pointerPath -Raw | ConvertFrom-Json
        $deadline = [DateTime]::UtcNow.AddSeconds(28)
        do {
            Start-Sleep -Milliseconds 500
            $state = Get-Content -LiteralPath (Join-Path $pointer.OutputDirectory 'status.json') -Raw | ConvertFrom-Json
            if (-not $state.running) { throw 'Monitor stopped before device validation. Check the capture mapping and Swarm II.' }
        } until ($state.validated_endpoint_layout -or $state.recognized_control_protocol -or [DateTime]::UtcNow -ge $deadline)
        if (-not ($state.validated_endpoint_layout -or $state.recognized_control_protocol)) {
            throw 'Could not validate the live transmitter capture. No settings changed.'
        }
    }
    $script = Join-Path $PSScriptRoot 'stealth_recovery.py'
    if ($Apply) {
        & (Join-Path $PSScriptRoot 'mark-dropout.ps1') -Label eq_changed -Note 'On-demand recovery helper invoked; transaction file records actual EQ command times. This marker alone does not confirm a dropout or audible recovery.'
        & python.exe $script --apply
    } else {
        & python.exe $script
    }
    $resultCode = $LASTEXITCODE
} catch {
    Write-Host ('Recovery stopped: ' + $_.Exception.Message)
} finally {
    if ($ownedWatch) {
        # Stop only our own short watch, even if the global pointer changed.
        $evidenceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'evidence')) + [IO.Path]::DirectorySeparatorChar
        $stopTarget = [IO.Path]::GetFullPath($pointer.StopFile)
        if ($stopTarget.StartsWith($evidenceRoot,[StringComparison]::OrdinalIgnoreCase)) {
            'recovery_helper_finished' | Set-Content -LiteralPath $stopTarget
        }
    }
}
exit $resultCode
