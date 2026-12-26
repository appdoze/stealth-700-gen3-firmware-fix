<# Read-only Core Audio session metadata; no audio recording or settings writes. #>
$ErrorActionPreference = 'Stop'
$endpoint = '{0.0.0.00000000}.{9343231b-9d6b-4da1-865f-304fe63e9713}'
$device = Get-PnpDevice -InstanceId "SWD\MMDEVAPI\$endpoint"
if ($device.FriendlyName -ne 'Speakers (Stealth 700PC Gen 3)') { throw 'Endpoint identity changed' }
if (-not ('StealthDiagnostics.Snapshot' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'analysis\AudioSessionSnapshot.cs')
}
$result = [ordered]@{ CapturedAt=[DateTimeOffset]::Now.ToString('o'); Endpoint=$endpoint;
    StateLegend='0 inactive, 1 active, 2 expired; active does not prove nonzero samples or audibility';
    Sessions=@([StealthDiagnostics.Snapshot]::Read($endpoint)) }
$output = Join-Path $PSScriptRoot ('evidence\'+(Get-Date -Format 'yyyyMMdd_HHmmss_fff')+'_audio_sessions.json')
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $output -Encoding UTF8
$result | ConvertTo-Json -Depth 5
