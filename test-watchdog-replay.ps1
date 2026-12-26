<# Offline replay of the watchdog's decision logic (detect-only; no audio device, EQ or format changes).
Drives Watchdog.Step with synthetic meter readings and Swarm log lines at 4 ticks per second.
Idle-report offsets in "25 Sep 22:50" are the real ones from that night's Swarm log.
  pwsh -NoProfile -File .\test-watchdog-replay.ps1
#>
$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'analysis\StealthAudioWatchdog.cs')

$rebuildLine = '20260925_22:50:22:398 device_data_library::cb_coapresource:{"UP":"TX","KVP":{"410":"2"}}'
$idleLine = '20260925_22:50:29:435 device_data_library::cb_coapresource:{"UP":"BT","KVP":{"320":"-53"}}'
$tonightReports = 7.0, 9.6, 17.1, 19.6, 27.1, 29.6
$pairsEvery10s = 0..8 | ForEach-Object { 20 + 10 * $_; 22.5 + 10 * $_ }

function Invoke-Replay([scriptblock]$Audible, [double[]]$Reports, [bool]$Rebuild = $true, [double]$WatchSeconds = 90, [double]$Until = 60) {
    $log = Join-Path ([IO.Path]::GetTempPath()) ("watchdog-replay-" + [guid]::NewGuid() + '.jsonl')
    $o = [StealthWatchdog.Options]::new()
    $o.DetectOnly = $true
    $o.EventLogPath = $log
    $o.RebuildWatchSeconds = $WatchSeconds
    $w = [StealthWatchdog.Watchdog]::new($o)
    $t0 = [datetime]'2026-09-25T22:50:22'
    $pending = [Collections.Generic.List[double]]::new([double[]]@($Reports | Sort-Object))
    $console = [Console]::Out
    [Console]::SetOut([IO.StringWriter]::new())
    try {
        for ($s = -30.0; $s -le $Until; $s += 0.25) {
            $lines = [Collections.Generic.List[string]]::new()
            if ($Rebuild -and $s -eq 0) { $lines.Add($rebuildLine) }
            while ($pending.Count -and $pending[0] -le $s) { $lines.Add($idleLine); $pending.RemoveAt(0) }
            $w.Step($t0.AddSeconds($s), $(if (& $Audible $s) { 0.2 } else { 0.0 }), $lines)
        }
    } finally { [Console]::SetOut($console) }
    $events = Get-Content $log | ForEach-Object { ($_ | ConvertFrom-Json).event }
    Remove-Item $log
    return $events
}

$cases = @(
    @{ Name = '25 Sep 22:50: transmitter silent, audio with pauses'; Expect = 'would_restart'
       Audible = { param($s) -not (($s -ge 2 -and $s -lt 6) -or ($s -ge 12 -and $s -lt 15.5) -or ($s -ge 21 -and $s -lt 24.5) -or ($s -ge 30 -and $s -lt 33.5)) -and $s -lt 40 }
       Reports = $tonightReports },
    @{ Name = 'same timeline with the post-rebuild rule off (previous behaviour)'; Expect = $null; WatchSeconds = 0
       Audible = { param($s) -not (($s -ge 2 -and $s -lt 6) -or ($s -ge 12 -and $s -lt 15.5) -or ($s -ge 21 -and $s -lt 24.5) -or ($s -ge 30 -and $s -lt 33.5)) -and $s -lt 40 }
       Reports = $tonightReports },
    @{ Name = 'headset silent (22 Sep 21:11, incidents 1 and 4): no idle reports'; Expect = $null
       Audible = { param($s) $true }; Reports = @() },
    @{ Name = 'user pauses 1 s after the rebuild; normal idle reports'; Expect = $null
       Audible = { param($s) $s -lt 1 }; Reports = $tonightReports },
    @{ Name = 'single transition report 0.2 s after a healthy rebuild'; Expect = $null
       Audible = { param($s) $true }; Reports = @(0.2) },
    @{ Name = 'transmitter silent during continuous audio, no rebuild seen (sustained rule)'; Expect = 'would_restart'; Rebuild = $false
       Audible = { param($s) $true }; Reports = $pairsEvery10s },
    @{ Name = 'idle rebuild, then idle reports with no audio'; Expect = $null
       Audible = { param($s) $false }; Reports = $tonightReports }
)

$failed = 0
foreach ($c in $cases) {
    $rebuildArg = if ($c.ContainsKey('Rebuild')) { $c.Rebuild } else { $true }
    $watch = if ($c.ContainsKey('WatchSeconds')) { $c.WatchSeconds } else { 90 }
    $events = Invoke-Replay -Audible $c.Audible -Reports $c.Reports -Rebuild $rebuildArg -WatchSeconds $watch
    $restarted = $events -contains 'would_restart'
    $ok = if ($c.Expect) { $restarted } else { -not $restarted }
    if (-not $ok) { $failed++ }
    '{0}  {1}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $c.Name
    '      ' + (($events | Where-Object { $_ -notin 'idle_after_rebuild', 'audio_start', 'audio_stop' }) -join ', ')
}
if ($failed) { "$failed case(s) failed"; exit 1 }
'All cases passed'
