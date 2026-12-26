param([string]$Label = 'baseline')
$ErrorActionPreference = 'Stop'
$safeLabel = $Label -replace '[^a-zA-Z0-9_-]', '_'
$out = Join-Path $PSScriptRoot ('evidence\' + (Get-Date -Format 'yyyyMMdd_HHmmss_fff') + '_' + $safeLabel)
New-Item -ItemType Directory -Path $out -Force | Out-Null
$devices = @(Get-PnpDevice -PresentOnly | Where-Object {
    $_.InstanceId -match 'VID_10F5|WAVESAPO' -or $_.FriendlyName -match 'Stealth|Turtle Beach'
})
$devices | Select-Object Status,Class,FriendlyName,InstanceId | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $out 'devices.json')
Get-CimInstance Win32_PnPSignedDriver | Where-Object {
    $_.DeviceID -match 'VID_10F5|WAVESAPO'
} | Select-Object DeviceName,DriverProviderName,DriverVersion,InfName,DeviceID |
    ConvertTo-Json -Depth 5 | Set-Content (Join-Path $out 'drivers.json')
$endpoints = @{}
foreach ($device in $devices | Where-Object Class -eq 'AudioEndpoint') {
    $guid = [regex]::Match($device.InstanceId, '\{[0-9a-fA-F-]{36}\}$').Value
    foreach ($flow in 'Render','Capture') {
        $key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\$flow\$guid"
        if (Test-Path -LiteralPath $key) {
            $values = @{}
            foreach ($sub in 'Properties','FxProperties') {
                if (Test-Path -LiteralPath "$key\$sub") {
                    $props = Get-ItemProperty -LiteralPath "$key\$sub"
                    $data = @{}
                    foreach ($p in $props.PSObject.Properties | Where-Object Name -notmatch '^PS') {
                        $data[$p.Name] = $p.Value
                    }
                    $values[$sub] = $data
                }
            }
            $endpoints[$device.FriendlyName] = $values
        }
    }
}
$endpoints | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $out 'audio-endpoint-properties.json')
$swarm = Join-Path $env:APPDATA 'Turtle Beach\Swarm II'
$latest = Get-ChildItem -LiteralPath (Join-Path $swarm 'Log\STEALTH_700') -File -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($latest) {
    Copy-Item -LiteralPath $latest.FullName -Destination (Join-Path $out 'swarm-stealth700.log')
}
foreach ($relative in 'Update\Update.ini','Setting\STEALTH_700.ini') {
    $source = Join-Path $swarm $relative
    if (Test-Path -LiteralPath $source) { Copy-Item -LiteralPath $source -Destination $out }
}
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
[ordered]@{
    CapturedAt = (Get-Date).ToString('o')
    Label = $Label
    WindowsBuild = "$($os.CurrentBuild).$($os.UBR)"
    DisplayVersion = $os.DisplayVersion
    Note = 'Read-only snapshot; no sound recording, USB capture, settings changes, or device restart.'
} | ConvertTo-Json | Set-Content (Join-Path $out 'snapshot.json')
Write-Output "Saved evidence: $out"
