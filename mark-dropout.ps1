<# Add a local timestamp to the active monitor without changing any device. #>
[CmdletBinding()]
param(
    [ValidateSet('watch_started','dropout','recovered','paused','resumed','eq_changed')][string]$Label = 'dropout',
    [string]$Note = ''
)
$ErrorActionPreference = 'Stop'
$watch = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'active-dropout-watch.json') -Raw | ConvertFrom-Json
$evidenceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'evidence')) + [IO.Path]::DirectorySeparatorChar
$directory = [IO.Path]::GetFullPath($watch.OutputDirectory)
if (-not $directory.StartsWith($evidenceRoot,[StringComparison]::OrdinalIgnoreCase)) { throw 'Watch directory outside workspace evidence.' }
$status = Get-Content -LiteralPath (Join-Path $directory 'status.json') -Raw | ConvertFrom-Json
if (-not $status.running) { Write-Warning 'The recorded watch has already stopped. This marker will not have live capture coverage.' }
[ordered]@{Time=[DateTimeOffset]::Now.ToString('o');Label=$Label;Note=$Note;MonitorRunning=$status.running} |
    ConvertTo-Json -Compress | Add-Content -LiteralPath (Join-Path $directory 'markers.jsonl')
Write-Output "Marked $Label in $directory"
