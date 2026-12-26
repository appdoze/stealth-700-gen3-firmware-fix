<# Read-only low-flash dump (0x08000000..0x08012FFF: partition table, security header, bootloader)
for TX dongle and headset master (rx_master). Keep Swarm II running and run as Administrator.
Refuses to start if another USBPcap watch is currently running.
#>
[CmdletBinding()]
param(
    [switch]$TxOnly,
    [switch]$RxOnly
)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        throw 'Administrator privileges are required for USBPcap passive observation. Right-click Inspect bootloader.cmd and choose Run as administrator.'
    }

    # Refuse to collide with an active watch on USBPcap1.
    $pointerPath = Join-Path $PSScriptRoot 'active-dropout-watch.json'
    if (Test-Path -LiteralPath $pointerPath) {
        $pointer = Get-Content -LiteralPath $pointerPath -Raw | ConvertFrom-Json
        foreach ($oldId in @($pointer.MonitorProcessId, $pointer.EtwProcessId)) {
            if ($oldId) {
                $oldProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $oldId" -ErrorAction SilentlyContinue
                if ($oldProcess -and ($oldProcess.CommandLine -like '*watch-usb-activity.py*' -or $oldProcess.CommandLine -like '*capture-usb-etw.ps1*')) {
                    throw 'An existing USBPcap watch is running. Stop it with stop-dropout-watch.ps1 before dumping bootloader flash.'
                }
            }
        }
    }

    Write-Host 'Resolving current TX USBPcap route...'
    & python (Join-Path $PSScriptRoot 'analysis\resolve-capture-address.py')
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify headset capture routing (is Swarm II running and TX plugged in?)' }
    $route = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'analysis\current-capture-route.json') -Raw | ConvertFrom-Json

    $pyArgs = @(
        (Join-Path $PSScriptRoot 'Read-Bootloader-Flash.py'),
        '--run',
        '--bus', "$($route.bus)",
        '--address', "$($route.driver_address)"
    )
    if ($TxOnly) { $pyArgs += '--tx-only' }
    if ($RxOnly) { $pyArgs += '--rx-only' }

    Write-Host "Reading 0x08000000..0x08012FFF (76 KiB XIP NOR flash, read-only) on USBPcap$($route.bus) addr $($route.driver_address)..."
    & python @pyArgs
    if ($LASTEXITCODE -ne 0) { throw 'Bootloader flash dump failed; see output above.' }
} finally {
    Pop-Location
}
