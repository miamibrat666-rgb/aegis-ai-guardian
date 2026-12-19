# AEGIS Windows/IIS read-only telemetry collector
# Run only on Windows systems you own or are explicitly authorized to monitor.
# Reads selected Windows event metadata and sends normalized event categories.
# Never executes commands, changes settings, scans networks, or uploads raw logs.

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ApiKey = $env:AEGIS_API_KEY
$SourceToken = $env:AEGIS_MONITOR_SOURCE_TOKEN
$SourceId = if ($env:AEGIS_MONITOR_SOURCE_ID) { $env:AEGIS_MONITOR_SOURCE_ID } else { "windows-iis-collector" }
$AssetRef = $env:AEGIS_ASSET_REF
$Sector = if ($env:AEGIS_SECTOR) { $env:AEGIS_SECTOR } else { "other" }
$Endpoint = "https://aegis-ai-guardian-api.onrender.com/v1/monitor/events"

if ([string]::IsNullOrWhiteSpace($ApiKey) -or $ApiKey.Length -lt 32) { throw "AEGIS_API_KEY must be configured in an approved local secret store." }
if ([string]::IsNullOrWhiteSpace($SourceToken) -or $SourceToken.Length -lt 32) { throw "AEGIS_MONITOR_SOURCE_TOKEN must be configured in an approved local secret store." }
if ([string]::IsNullOrWhiteSpace($AssetRef) -or $AssetRef -notmatch '^[A-Za-z0-9._:-]{2,64}$') { throw "Set AEGIS_ASSET_REF to an opaque, non-identifying asset reference (2-64 safe characters)." }
if ($SourceId -notmatch '^[A-Za-z0-9._:-]{2,64}$') { throw "AEGIS_MONITOR_SOURCE_ID contains unsupported characters." }
if ($Sector -notin @("electricity","water","healthcare","telecommunications","transportation","fuel","emergency_services","cloud_support","other")) { throw "AEGIS_SECTOR is not a supported AEGIS sector." }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Headers = @{ Authorization = "Bearer $ApiKey"; "X-AEGIS-Source-Token" = $SourceToken }
$Since = (Get-Date).AddMinutes(-5)
$Sent = 0
$Skipped = 0
$MaxPerRun = 200

function Get-EventDataMap {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Record)
    $Map = @{}
    [xml]$Xml = $Record.ToXml()
    foreach ($Node in $Xml.Event.EventData.Data) {
        if ($Node.Name) { $Map[[string]$Node.Name] = [string]$Node.'#text' }
    }
    return $Map
}

function Send-AegisEvent {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Record, [string]$EventType)
    if ($script:Sent -ge $script:MaxPerRun) { $script:Skipped++; return }
    $SafeLog = ($Record.LogName -replace '[^A-Za-z0-9._:-]', '_')
    $EventId = ("win-{0}-{1}" -f $SafeLog, $Record.RecordId)
    if ($EventId.Length -gt 64) { $EventId = $EventId.Substring(0,64) }
    $Payload = @{
        event_id = $EventId
        source_id = $script:SourceId
        sector = $script:Sector
        asset_ref = $script:AssetRef
        event_type = $EventType
        occurred_at = $Record.TimeCreated.ToUniversalTime().ToString("o")
    } | ConvertTo-Json -Compress
    # No usernames, IP addresses, command lines, file paths, or raw event XML are sent.
    Invoke-RestMethod -Method Post -Uri $script:Endpoint -Headers $script:Headers -ContentType "application/json" -Body $Payload -TimeoutSec 10 | Out-Null
    $script:Sent++
}

Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4625; StartTime = $Since } -MaxEvents $MaxPerRun -ErrorAction SilentlyContinue | ForEach-Object {
    Send-AegisEvent -Record $_ -EventType "auth_failure"
}
# Account creation and security-group membership changes. These may be legitimate;
# AEGIS reports a review signal only and never transmits account/group names.
Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = @(4720, 4728, 4732, 4756); StartTime = $Since } -MaxEvents 200 -ErrorAction SilentlyContinue | ForEach-Object {
    Send-AegisEvent -Record $_ -EventType "identity_privilege_change"
}

Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 1102; StartTime = $Since } -MaxEvents 20 -ErrorAction SilentlyContinue | ForEach-Object {
    Send-AegisEvent -Record $_ -EventType "security_control_disabled"
}
Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 7045; StartTime = $Since } -MaxEvents 50 -ErrorAction SilentlyContinue | ForEach-Object {
    Send-AegisEvent -Record $_ -EventType "unauthorized_config_change"
}
Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; Id = 1116; StartTime = $Since } -MaxEvents 50 -ErrorAction SilentlyContinue | ForEach-Object {
    Send-AegisEvent -Record $_ -EventType "malware_detected"
}

# Event 4688 is read only. Flag selected child-process names of IIS worker w3wp.exe.
# Do not transmit process names, paths, command lines, or account names.
$ReviewChildren = @("cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe","certutil.exe","bitsadmin.exe","whoami.exe","nltest.exe","schtasks.exe","sc.exe")
Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688; StartTime = $Since } -MaxEvents 200 -ErrorAction SilentlyContinue | ForEach-Object {
    $Data = Get-EventDataMap -Record $_
    $Parent = [System.IO.Path]::GetFileName([string]$Data["ParentProcessName"])
    $Child = [System.IO.Path]::GetFileName([string]$Data["NewProcessName"])
    if ($Parent -ieq "w3wp.exe" -and $Child -and ($ReviewChildren -contains $Child.ToLowerInvariant())) {
        Send-AegisEvent -Record $_ -EventType "web_server_process_anomaly"
    }
}
Write-Output ("AEGIS collector finished. Events sent: {0}; skipped by per-run cap: {1}." -f $Sent, $Skipped)
