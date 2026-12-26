<# Signal only the monitor identified by the workspace's active-watch pointer. #>
$ErrorActionPreference = 'Stop'
$pointer = Join-Path $PSScriptRoot 'active-dropout-watch.json'
if (-not (Test-Path -LiteralPath $pointer)) { Write-Output 'No saved watch session.'; return }
$watch = Get-Content -LiteralPath $pointer -Raw | ConvertFrom-Json
$evidenceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'evidence')) + [IO.Path]::DirectorySeparatorChar
$target = [IO.Path]::GetFullPath($watch.StopFile)
if (-not $target.StartsWith($evidenceRoot,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($target) -ne 'stop.request') {
    throw 'Saved stop-file path is outside the investigation evidence directory.'
}
[DateTimeOffset]::Now.ToString('o') | Set-Content -LiteralPath $target
Write-Output 'Stop requested. Both owned helpers should finish within a few seconds.'
Write-Output "Evidence: $($watch.OutputDirectory)"
