<# Bounded read-only TX + headset master (rx_master) internal-state snapshot.
No EQ, firmware, RAM, volume, AT, or sleep writes.
Reuses a healthy current format-4 watch; otherwise resolves the capture route and
starts a 60-second owned watch which is stopped in finally. Keep Swarm II running.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 5)][int]$Samples = 2,
    [switch]$SramOnly,
    [switch]$ForceAfeMmio,
    [switch]$SkipTx
)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
$owned = $false
try {
    $usable = $false
    $pointerPath = Join-Path $PSScriptRoot 'active-dropout-watch.json'
    if (Test-Path -LiteralPath $pointerPath) {
        $pointer = Get-Content -LiteralPath $pointerPath -Raw | ConvertFrom-Json
        $statusPath = Join-Path $pointer.OutputDirectory 'status.json'
        if (Test-Path -LiteralPath $statusPath) {
            $status = $null
            for ($attempt = 0; $attempt -lt 6; $attempt++) {
                try { $status = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json; break }
                catch { if ($attempt -eq 5) { throw }; Start-Sleep -Milliseconds 50 }
            }
            $age = ([DateTimeOffset]::UtcNow - [DateTimeOffset]$status.heartbeat_utc).TotalSeconds
            $usable = $status.running -and $age -lt 5 -and $status.format_version -ge 4 -and
                ($status.recognized_control_protocol -or $status.validated_endpoint_layout) -and
                -not (Test-Path -LiteralPath (Join-Path $pointer.OutputDirectory 'stop.request'))
        }
    }
    if (-not $usable) {
        if ($pointer) {
            foreach ($oldId in @($pointer.MonitorProcessId, $pointer.EtwProcessId)) {
                if ($oldId) {
                    $oldProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $oldId"
                    if ($oldProcess -and ($oldProcess.CommandLine -like '*watch-usb-activity.py*' -or $oldProcess.CommandLine -like '*capture-usb-etw.ps1*')) {
                        throw 'An existing watch is running but is not ready for inspection. Stop it and allow cleanup before trying again.'
                    }
                }
            }
        }
        & python (Join-Path $PSScriptRoot 'analysis\resolve-capture-address.py')
        if ($LASTEXITCODE -ne 0) { throw 'Could not verify headset capture routing' }
        $route = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'analysis\current-capture-route.json') -Raw | ConvertFrom-Json
        & (Join-Path $PSScriptRoot 'start-dropout-watch.ps1') -BusNumber $route.bus -DeviceAddress $route.driver_address -DurationSeconds 60
        $owned = $true
    }
    if (-not $SkipTx) {
        Write-Host '=== TX internal state ==='
        & python (Join-Path $PSScriptRoot 'Read-Headset-State.py') --run --samples $Samples --interval 0.5
        if ($LASTEXITCODE -ne 0) { throw 'TX internal-state inspection stopped; see the printed evidence directory' }
    }
    Write-Host '=== Headset master (rx_master) internal state ==='
    $rxArgs = @((Join-Path $PSScriptRoot 'Read-Headset-Master-State.py'), '--run', '--samples', "$Samples", '--interval', '0.5')
    if ($SramOnly) { $rxArgs += '--sram-only' }
    if ($ForceAfeMmio) { $rxArgs += '--force-afe-mmio' }
    & python @rxArgs
    if ($LASTEXITCODE -ne 0) { throw 'rx_master internal-state inspection stopped; see the printed evidence directory' }
} finally {
    if ($owned) { & (Join-Path $PSScriptRoot 'stop-dropout-watch.ps1') }
    Pop-Location
}
