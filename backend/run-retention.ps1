[CmdletBinding()]
param(
    [ValidateSet("preview","export","verify")] [string]$Mode = "preview",
    [ValidateRange(1,3650)] [int]$Days = 90,
    [string]$CutoffUtc,
    [ValidateRange(1,100000)] [int]$Limit = 10000,
    [long]$AfterId = 0,
    [long]$ThroughId = 0,
    [string]$OutputDirectory,
    [string]$Archive,
    [switch]$ConfirmCopy
)
$ErrorActionPreference = "Stop"
$previous = [Environment]::GetEnvironmentVariable("CYBERNEX_DB_PASSWORD", "Process")
$credential = $null
Push-Location $PSScriptRoot
try {
    $arguments = @("-m", "app.scripts.retention", $Mode)
    if ($Mode -eq "verify") {
        if (-not $Archive) { throw "Supply -Archive path." }
        $arguments += @("--archive", $Archive)
    } else {
        if ($Mode -eq "preview") {
            if ($CutoffUtc) { throw "Preview uses -Days." }
            $arguments += @("--days", "$Days")
        } else {
            if (-not $OutputDirectory -or -not $ConfirmCopy) {
                throw "Supply -OutputDirectory and -ConfirmCopy to authorize copying sensitive local evidence."
            }
            if ($CutoffUtc -and $PSBoundParameters.ContainsKey("Days")) { throw "Use -Days or -CutoffUtc, not both." }
            if ($AfterId -lt 0 -or $ThroughId -lt 0) { throw "Invalid ID range." }
            if ($CutoffUtc) { $arguments += @("--cutoff-utc", $CutoffUtc) }
            else { $arguments += @("--days", "$Days") }
            $arguments += @("--output-dir", $OutputDirectory, "--limit", "$Limit", "--after-id", "$AfterId", "--confirm-copy")
            if ($PSBoundParameters.ContainsKey("ThroughId")) { $arguments += @("--through-id", "$ThroughId") }
        }
        if (-not $previous) {
            if (-not (Test-Path -LiteralPath ".secrets\mysql.dpapi" -PathType Leaf)) {
                throw "Application database credential not found. Configure the normal CYBERNEX app credential first."
            }
            $credential = ConvertTo-SecureString -String ((Get-Content -LiteralPath ".secrets\mysql.dpapi" -Raw).Trim())
            $env:CYBERNEX_DB_PASSWORD = [System.Net.NetworkCredential]::new("", $credential).Password
        }
    }
    & .\.venv\Scripts\python.exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "Retention operation exited with code $LASTEXITCODE." }
}
finally {
    [Environment]::SetEnvironmentVariable("CYBERNEX_DB_PASSWORD", $previous, "Process")
    if ($null -ne $credential) { $credential.Dispose() }
    Pop-Location
}
