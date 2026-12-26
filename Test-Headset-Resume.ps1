<# Read-only enumeration/format query by default. -Run plays a ~33-second
targeted diagnostic: 1 beep, silence, 2 beeps, client closed, 3 beeps.
Pause other PC media before -Run. No EQ, volume, services or firmware changes.
#>
[CmdletBinding()]
param([switch]$Run, [switch]$Silent)
$ErrorActionPreference = 'Stop'
if (-not ('HeadsetResumeProbe' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'analysis\HeadsetResumeProbe.cs')
}
$preview = [HeadsetResumeProbe]::Preview()
if ($Silent) { $preview.Tone = 'Digital zeros only; no tones or audibility test' }
$preview | ConvertTo-Json
if (-not $Run) {
    Write-Output 'Preview only: no playback handle opened and no tone played. Add -Run after pausing other PC media.'
    return
}
$probeDirectory = Join-Path $PSScriptRoot ('evidence\' + (Get-Date -Format 'yyyyMMdd_HHmmss_fff') + '_resume_probe')
New-Item -ItemType Directory -Path $probeDirectory | Out-Null
$preview | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $probeDirectory 'target.json') -Encoding UTF8
$pointer = Join-Path $PSScriptRoot 'active-dropout-watch.json'
if (Test-Path -LiteralPath $pointer) {
    Copy-Item -LiteralPath $pointer -Destination (Join-Path $probeDirectory 'watch-pointer-at-start.json')
    $watch = Get-Content -LiteralPath $pointer -Raw | ConvertFrom-Json
    $watchStatus = Join-Path $watch.OutputDirectory 'status.json'
    if (Test-Path -LiteralPath $watchStatus) {
        Copy-Item -LiteralPath $watchStatus -Destination (Join-Path $probeDirectory 'watch-status-at-start.json')
    }
}
Write-Output ('Starting probe; log: ' + $probeDirectory)
if ($Silent) {
    [HeadsetResumeProbe]::RunSilent((Join-Path $probeDirectory 'events.jsonl'))
    Write-Output 'Silent playback transitions finished; no audibility inference.'
} else {
    [HeadsetResumeProbe]::Run((Join-Path $probeDirectory 'events.jsonl'))
    Write-Output 'Playback calls finished. Record which beep groups you heard; completion does not prove audibility.'
}
