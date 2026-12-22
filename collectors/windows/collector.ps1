[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateRange(1, 2147483647)]
    [int]$CollectorId,

    [ValidateRange(5, 300)]
    [int]$PollSeconds = 10,

    [string[]]$Channels = @("System", "Security")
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

    foreach ($node in $nodes) {
        $name = [string]$node.GetAttribute("Name")

        if ($AllowedFields -contains $name) {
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

    Write-Host ""
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host " CYBERNEX WINDOWS EVENT COLLECTOR" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host " Collector ID : $CollectorId"
    Write-Host " Endpoint     : $env:COMPUTERNAME"
    Write-Host " Channels     : $($Channels -join ', ')"
    Write-Host " Interval     : $PollSeconds seconds"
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

        Start-Sleep -Seconds $PollSeconds
    }
}
finally {
    $secureKey.Dispose()

    Remove-Variable secureKey, collectorKey, Headers `
        -ErrorAction SilentlyContinue

    Write-CollectorLog "CYBERNEX collector stopped." Cyan
}