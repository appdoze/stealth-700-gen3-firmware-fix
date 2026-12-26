<# Strictly read-only NOR flash backup for TX dongle (4 MiB full or essential) and headset
master (rx_master: essential boot+NVDM1+NVDM2 or full 8 MiB).
Keep Swarm II running and run as Administrator. Never writes or flashes anything.
#>
[CmdletBinding()]
param(
    [switch]$TxOnly,
    [switch]$RxOnly,
    [switch]$EssentialTx,
    [switch]$FullRx,
    [string]$ResumeDir = ''
)

$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        throw 'Administrator privileges are required for USBPcap passive observation. Right-click "Backup flash.cmd" and choose Run as administrator.'
    }

    # Refuse to collide with an active watch on USBPcap.
    $pointerPath = Join-Path $PSScriptRoot 'active-dropout-watch.json'
    if (Test-Path -LiteralPath $pointerPath) {
        $pointer = Get-Content -LiteralPath $pointerPath -Raw | ConvertFrom-Json
        foreach ($oldId in @($pointer.MonitorProcessId, $pointer.EtwProcessId)) {
            if ($oldId) {
                $oldProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $oldId" -ErrorAction SilentlyContinue
                if ($oldProcess -and ($oldProcess.CommandLine -like '*watch-usb-activity.py*' -or $oldProcess.CommandLine -like '*capture-usb-etw.ps1*')) {
                    throw 'An existing USBPcap watch is running. Stop it with stop-dropout-watch.ps1 before running flash backup.'
                }
            }
        }
    }

    Write-Host '======================================================================' -ForegroundColor Cyan
    Write-Host ' Turtle Beach Stealth 700PC Gen 3 - Strictly Read-Only Flash Backup' -ForegroundColor Cyan
    Write-Host ' Uses ONLY CoAP Inf + RACE 0x0201 + RACE 0x0403. Zero writes/flashing.' -ForegroundColor Cyan
    Write-Host '======================================================================' -ForegroundColor Cyan
    Write-Host ''

    Write-Host 'Resolving current TX USBPcap route...'
    & python (Join-Path $PSScriptRoot 'analysis\resolve-capture-address.py')
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify headset capture routing (is Swarm II running and TX plugged in?)' }
    $route = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'analysis\current-capture-route.json') -Raw | ConvertFrom-Json

    $pyArgs = @(
        '-B',
        (Join-Path $PSScriptRoot 'Backup-Device-Flash.py'),
        '--run',
        '--bus', "$($route.bus)",
        '--address', "$($route.driver_address)"
    )
    if ($TxOnly) { $pyArgs += '--tx-only' }
    if ($RxOnly) { $pyArgs += '--rx-only' }
    if ($EssentialTx) { $pyArgs += @('--tx-mode', 'essential') } else { $pyArgs += @('--tx-mode', 'full') }
    if ($FullRx) { $pyArgs += @('--rx-mode', 'full') } else { $pyArgs += @('--rx-mode', 'essential') }
    if ($ResumeDir) { $pyArgs += @('--resume-dir', $ResumeDir) }

    Write-Host "Starting strictly read-only flash backup on USBPcap$($route.bus) addr $($route.driver_address)..."
    & python @pyArgs
    if ($LASTEXITCODE -ne 0) { throw 'Flash backup failed or was interrupted; you can resume with -ResumeDir <folder>.' }
    Write-Host "`nRead-only flash backup completed cleanly!" -ForegroundColor Green
} finally {
    Pop-Location
}
