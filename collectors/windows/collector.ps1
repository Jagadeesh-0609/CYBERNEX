[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateRange(1, 2147483647)]
    [int]$CollectorId,

    [ValidateRange(5, 300)]
    [int]$PollSeconds = 10,

    [string[]]$Channels = @("System", "Security"),

    [switch]$NetworkMonitoring,

    [string]$ImportSuricataEvePath,

    [ValidateLength(1,255)]
    [string]$SuricataSensor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ApiBase = "http://127.0.0.1:8001/api/v1"
$BatchSize = 50

$ProjectRoot = (
    Resolve-Path (Join-Path $PSScriptRoot "..\..")
).Path

$SecretsDirectory = Join-Path $ProjectRoot "backend\.secrets"

$KeyFile = Join-Path $SecretsDirectory `
    "windows-collector-$CollectorId.dpapi"

$StateFile = Join-Path $SecretsDirectory `
    "windows-collector-$CollectorId-state.json"

$Checkpoints = @{}
$TcpSeen = @{}
$TcpPending = @()

$AllowedFields = @(
    "TargetUserName",
    "TargetDomainName",
    "SubjectUserName",
    "IpAddress",
    "IpPort",
    "LogonType",
    "Status",
    "SubStatus",
    "ProcessName",
    "AuthenticationPackageName",
    "ServiceName"
)

function Write-CollectorLog {
    param(
        [string]$Message,
        [string]$Color = "White"
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    Write-Host "[$timestamp] $Message" -ForegroundColor $Color
}

function Save-Checkpoints {
    $temporaryFile = "$StateFile.tmp"
    $backupFile = "$StateFile.bak"

    $Checkpoints |
        ConvertTo-Json -Depth 4 -Compress |
        Set-Content -LiteralPath $temporaryFile -Encoding UTF8

    if (Test-Path -LiteralPath $StateFile) {

        [System.IO.File]::Replace(
            $temporaryFile,
            $StateFile,
            $backupFile
        )

        Remove-Item -LiteralPath $backupFile `
            -Force `
            -ErrorAction SilentlyContinue
    }
    else {
        Move-Item -LiteralPath $temporaryFile `
            -Destination $StateFile `
            -ErrorAction Stop
    }
}

function Get-NewWindowsEvents {
    param(
        [string]$Channel
    )

    try {
        if ($Checkpoints.ContainsKey($Channel)) {
            $cursor = [long]$Checkpoints[$Channel]

            $latest = Get-WinEvent `
                -LogName $Channel `
                -MaxEvents 1 `
                -ErrorAction Stop

            if ([long]$latest.RecordId -lt $cursor) {
                Write-CollectorLog `
                    "Possible log reset detected: $Channel" Yellow

                return @(
                    Get-WinEvent `
                        -LogName $Channel `
                        -MaxEvents $BatchSize |
                    Sort-Object RecordId
                )
            }

            $xpath = "*[System[EventRecordID > $cursor]]"

            return @(
                Get-WinEvent `
                    -LogName $Channel `
                    -FilterXPath $xpath `
                    -Oldest `
                    -MaxEvents $BatchSize `
                    -ErrorAction Stop
            )
        }

        return @(
            Get-WinEvent `
                -LogName $Channel `
                -MaxEvents $BatchSize `
                -ErrorAction Stop |
            Sort-Object RecordId
        )
    }
    catch {
        if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {
            return @()
        }

        throw
    }
}

function Convert-WindowsEvent {
    param(
        $Event
    )

    $eventData = @{}

    [xml]$xml = $Event.ToXml()

    $nodes = $xml.SelectNodes(
        "//*[local-name()='EventData']/*[local-name()='Data']"
    )

    $eventFields = $AllowedFields
    if ($Event.LogName -eq "Security" -and
        $Event.ProviderName -eq "Microsoft-Windows-Security-Auditing" -and
        $Event.Id -in @(5152,5156,5157)) {
        $eventFields += @("SourceAddress","SourcePort","DestAddress","DestPort","Protocol","Direction")
    }
    if ($Event.LogName -eq "Microsoft-Windows-DNS-Client/Operational" -and
        $Event.ProviderName -eq "Microsoft-Windows-DNS-Client" -and $Event.Id -eq 3008) {
        $eventFields += @("QueryName","QueryStatus","QueryType")
    }
    foreach ($node in $nodes) {
        $name = [string]$node.GetAttribute("Name")

        if ($eventFields -contains $name) {
            $value = [string]$node.InnerText

            if ($value.Length -gt 1024) {
                $value = $value.Substring(0, 1024)
            }

            $eventData[$name] = $value
        }
    }

    return @{
        event_id   = [int]$Event.Id
        record_id  = [long]$Event.RecordId
        channel    = [string]$Event.LogName
        provider   = [string]$Event.ProviderName
        computer   = [string]$Event.MachineName
        level      = [int]$Event.Level
        event_time = $Event.TimeCreated.ToUniversalTime().ToString("o")
        event_data = $eventData
    }
}


function Invoke-NetworkBatch {
    param([string]$Route, [hashtable]$Payload)
    $body = [System.Text.Encoding]::UTF8.GetBytes(
        ($Payload | ConvertTo-Json -Depth 8 -Compress)
    )
    return Invoke-RestMethod -Uri "$ApiBase/$Route" -Method Post -Headers $Headers `
        -ContentType "application/json; charset=utf-8" -Body $body -TimeoutSec 15 -ErrorAction Stop
}

function Send-TcpObservations {
    # Read-only sampling. A local/remote tuple does not tell us the initiator.
    if ($script:TcpPending.Count -eq 0) {
        $active = @{}
        $now = [DateTime]::UtcNow
        $n = 0
        $fresh = @()
        try { $connections = @(Get-NetTCPConnection -State Established -ErrorAction Stop) }
        catch {
            if ($_.FullyQualifiedErrorId -like "CmdletizationQuery_NotFound*") { $connections = @() }
            else { throw }
        }
        foreach ($c in $connections) {
            $local = [string]$c.LocalAddress
            $remote = [string]$c.RemoteAddress
            if ($remote -in @("127.0.0.1","::1","0.0.0.0","::") -or
                $local -in @("127.0.0.1","::1")) { continue }
            $key = "$local|$($c.LocalPort)|$remote|$($c.RemotePort)|$($c.OwningProcess)"
            $active[$key] = $true
            if ($script:TcpSeen.ContainsKey($key) -or $fresh.Count -ge 25) { continue }
            $fresh += @{
                key = $key
                event = @{
                    event_id = 65000
                    record_id = [long]($now.Ticks + $n)
                    channel = "CYBERNEX/Network"
                    provider = "CYBERNEX-TCP"
                    computer = $env:COMPUTERNAME
                    level = 0
                    event_time = $now.ToString("o")
                    event_data = @{
                        LocalAddress = $local
                        LocalPort = [string]$c.LocalPort
                        RemoteAddress = $remote
                        RemotePort = [string]$c.RemotePort
                        OwningProcess = [string]$c.OwningProcess
                    }
                }
            }
            $n++
        }
        foreach ($key in @($script:TcpSeen.Keys)) {
            if (-not $active.ContainsKey($key)) { $script:TcpSeen.Remove($key) }
        }
        $script:TcpPending = @($fresh)
    }
    if ($script:TcpPending.Count -eq 0) {
        Write-CollectorLog "TCP : No newly observed connections" DarkGray
        return
    }
    # Keep the exact pending batch on transport failure; retries deduplicate.
    $events = @($script:TcpPending | ForEach-Object { $_.event })
    $result = Invoke-NetworkBatch -Route "events/batch" -Payload @{events=$events}
    if (([int]$result.accepted + [int]$result.duplicates) -ne $events.Count) {
        throw "TCP batch acknowledgement mismatch."
    }
    foreach ($record in $script:TcpPending) { $script:TcpSeen[$record.key] = $true }
    $script:TcpPending = @()
    Write-CollectorLog "TCP : Accepted=$($result.accepted), Duplicates=$($result.duplicates)" Green
}

function Find-JsonProperty {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $null
}

function Send-EveBatch {
    param([object[]]$Batch)
    $result = Invoke-NetworkBatch -Route "network/ids/import" -Payload @{alerts=@($Batch)}
    if (([int]$result.accepted + [int]$result.duplicates) -ne $Batch.Count) {
        throw "IDS batch acknowledgement mismatch."
    }
    Write-CollectorLog "IDS : Accepted=$($result.accepted), Duplicates=$($result.duplicates)" Green
}

function Import-EveAlerts {
    param([string]$Path, [string]$Sensor)
    if ([string]::IsNullOrWhiteSpace($Sensor)) { throw "Specify -SuricataSensor for the recorded sensor name." }
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Length -gt 10MB) {
        throw "Select a local EVE JSON-lines file (maximum 10 MB)."
    }
    $reader = [IO.File]::OpenText($file.FullName)
    $batch = @()
    $lines = 0
    $skipped = 0
    $alerts = 0
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            $lines++
            if ($line.Length -gt 65536) { $skipped++; continue }
            try {
                $raw = ConvertFrom-Json -InputObject $line -ErrorAction Stop
                if ((Find-JsonProperty $raw "event_type") -ne "alert") { $skipped++; continue }
                $a = Find-JsonProperty $raw "alert"
                $signature = [string](Find-JsonProperty $a "signature")
                $src = [string](Find-JsonProperty $raw "src_ip")
                $dst = [string](Find-JsonProperty $raw "dest_ip")
                $timestamp = [string](Find-JsonProperty $raw "timestamp")
                $proto = [string](Find-JsonProperty $raw "proto")
                $severity = [int](Find-JsonProperty $a "severity")
                $sid = [long](Find-JsonProperty $a "signature_id")
                $ip = $null
                $other = $null
                $parsed = [DateTimeOffset]::MinValue
                if ([string]::IsNullOrWhiteSpace($signature) -or $signature.Length -gt 512 -or
                    $severity -notin @(1,2,3,4) -or $sid -lt 1 -or $sid -gt 4294967295 -or
                    -not [System.Net.IPAddress]::TryParse($src,[ref]$ip) -or
                    -not [System.Net.IPAddress]::TryParse($dst,[ref]$other) -or
                    $timestamp -notmatch '(Z|[+-]\d{2}:?\d{2})$' -or
                    -not [DateTimeOffset]::TryParse($timestamp,[ref]$parsed) -or
                    [string]::IsNullOrWhiteSpace($proto) -or $proto.Length -gt 24) {
                    $skipped++; continue
                }
                $item = @{
                    timestamp = $parsed.ToUniversalTime().ToString("o")
                    sensor = $Sensor
                    src_ip = $src
                    dest_ip = $dst
                    proto = $proto
                    signature = $signature
                    signature_id = $sid
                    severity = $severity
                }
                foreach ($name in @("src_port","dest_port")) {
                    $value = Find-JsonProperty $raw $name
                    if ($null -ne $value) {
                        $port = [int]$value
                        if ($port -lt 0 -or $port -gt 65535) { throw "Bad port" }
                        $item[$name] = $port
                    }
                }
                $flow = [string](Find-JsonProperty $raw "flow_id")
                if ($flow -match '^\d{1,32}$') { $item.flow_id = $flow }
            }
            catch { $skipped++; continue }
            $batch += $item
            $alerts++
            if ($batch.Count -eq 50) { Send-EveBatch -Batch $batch; $batch = @() }
        }
        if ($batch.Count -gt 0) { Send-EveBatch -Batch $batch }
        Write-CollectorLog "IDS import complete: lines=$lines, submitted=$alerts, skipped(non-alert or invalid)=$skipped" Green
    }
    finally { $reader.Dispose() }
}

if (-not (Test-Path $KeyFile)) {
    throw "Encrypted collector credential not found: $KeyFile"
}

if (Test-Path $StateFile) {
    $savedState = Get-Content $StateFile -Raw |
        ConvertFrom-Json

    foreach ($property in $savedState.PSObject.Properties) {
        $Checkpoints[$property.Name] = [long]$property.Value
    }
}

$encryptedKey = (
    Get-Content -LiteralPath $KeyFile -Raw
).Trim()

$secureKey = ConvertTo-SecureString `
    -String $encryptedKey

Remove-Variable encryptedKey

$collectorKey = [System.Net.NetworkCredential]::new(
    "", $secureKey
).Password

$Headers = @{
    "X-CYBERNEX-Collector-Key" = $collectorKey
}

try {
    if ($collectorKey -cnotmatch '\Acnx_[A-Za-z0-9_-]{43}\z') {
        throw "Invalid collector credential format."
    }

    if ($ImportSuricataEvePath) {
        Import-EveAlerts -Path $ImportSuricataEvePath -Sensor $SuricataSensor
        return
    }
    if ($NetworkMonitoring) {
        $dns = "Microsoft-Windows-DNS-Client/Operational"
        try {
            $log = Get-WinEvent -ListLog $dns -ErrorAction Stop
            if ($log.IsEnabled -and $Channels -notcontains $dns) { $Channels += $dns }
            if (-not $log.IsEnabled) { Write-CollectorLog "DNS Operational log disabled; not enabled by CYBERNEX." Yellow }
        }
        catch { Write-CollectorLog "DNS channel unavailable; no configuration changes." Yellow }
    }

    Write-Host ""
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host " CYBERNEX WINDOWS EVENT COLLECTOR" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host " Collector ID : $CollectorId"
    Write-Host " Endpoint     : $env:COMPUTERNAME"
    Write-Host " Channels     : $($Channels -join ', ')"
    Write-Host " Interval     : $PollSeconds seconds"
    Write-Host " TCP monitoring: $NetworkMonitoring"
    Write-Host " Press Ctrl+C to stop"
    Write-Host ""

    while ($true) {
        try {
            $heartbeat = Invoke-RestMethod `
                -Uri "$ApiBase/collectors/heartbeat" `
                -Method Post `
                -Headers $Headers `
                -TimeoutSec 15 `
                -ErrorAction Stop

            Write-CollectorLog `
                "Heartbeat: $($heartbeat.status)" Green
        }
        catch {
            $response = $_.Exception.Response

            if (
                $null -ne $response -and
                [int]$response.StatusCode -in @(401, 403)
            ) {
                Write-CollectorLog `
                    "Collector authentication rejected. Stopping." Red

                break
            }

            Write-CollectorLog `
                "Heartbeat failed. Retrying..." Red

            Start-Sleep -Seconds $PollSeconds
            continue
        }

        foreach ($channel in $Channels) {
            try {
                $records = @(
                    Get-NewWindowsEvents -Channel $channel
                )

                if ($records.Count -eq 0) {
                    Write-CollectorLog `
                        "$channel : No new events" DarkGray

                    continue
                }

                $events = @(
                    foreach ($record in $records) {
                        Convert-WindowsEvent -Event $record
                    }
                )

                $payload = @{
                    events = $events
                } | ConvertTo-Json -Depth 8 -Compress

                $body = [System.Text.Encoding]::UTF8.GetBytes(
                    $payload
                )

                $result = Invoke-RestMethod `
                    -Uri "$ApiBase/events/batch" `
                    -Method Post `
                    -Headers $Headers `
                    -ContentType "application/json; charset=utf-8" `
                    -Body $body `
                    -TimeoutSec 15 `
                    -ErrorAction Stop

                $processed = [int]$result.accepted +
                             [int]$result.duplicates

                if ($processed -ne $events.Count) {
                    throw "Batch acknowledgement count mismatch."
                }

                $lastRecord = (
                    $records |
                    Measure-Object -Property RecordId -Maximum
                ).Maximum

                $Checkpoints[$channel] = [long]$lastRecord

                Save-Checkpoints

                Write-CollectorLog (
                    "$channel : " +
                    "Accepted=$($result.accepted), " +
                    "Duplicates=$($result.duplicates), " +
                    "Checkpoint=$lastRecord"
                ) Green
            }
            catch {
                Write-CollectorLog `
                    "$channel : $($_.Exception.Message)" Yellow
            }
        }

        if ($NetworkMonitoring) {
            try { Send-TcpObservations }
            catch { Write-CollectorLog "TCP : Collection or upload unavailable; will retry." Yellow }
        }
        Start-Sleep -Seconds $PollSeconds
    }
}
finally {
    $secureKey.Dispose()

    Remove-Variable secureKey, collectorKey, Headers `
        -ErrorAction SilentlyContinue

    Write-CollectorLog "CYBERNEX collector stopped." Cyan
}