[CmdletBinding()]
param([switch]$VirusTotal, [switch]$AbuseIPDB, [switch]$Watch)
$ErrorActionPreference = "Stop"
if (-not ($VirusTotal -or $AbuseIPDB)) {
    throw "Choose -VirusTotal and/or -AbuseIPDB after reviewing provider terms."
}
$names = @("CYBERNEX_DB_PASSWORD","CYBERNEX_REPUTATION_ENABLED","CYBERNEX_VIRUSTOTAL_API_KEY","CYBERNEX_ABUSEIPDB_API_KEY")
$previous = @{}
foreach ($name in $names) { $previous[$name] = [Environment]::GetEnvironmentVariable($name,"Process") }
$credential = $null
$vt = $null
$ab = $null
Push-Location $PSScriptRoot
try {
    $credential = ConvertTo-SecureString -String ((Get-Content -LiteralPath '.secrets\mysql.dpapi' -Raw).Trim())
    $env:CYBERNEX_DB_PASSWORD = [System.Net.NetworkCredential]::new("",$credential).Password
    Remove-Item Env:CYBERNEX_VIRUSTOTAL_API_KEY -ErrorAction SilentlyContinue
    Remove-Item Env:CYBERNEX_ABUSEIPDB_API_KEY -ErrorAction SilentlyContinue
    if ($VirusTotal) {
        $vt = Read-Host "VirusTotal API key (licensed for your intended use)" -AsSecureString
        $env:CYBERNEX_VIRUSTOTAL_API_KEY = [System.Net.NetworkCredential]::new("",$vt).Password
    }
    if ($AbuseIPDB) {
        $ab = Read-Host "AbuseIPDB API key" -AsSecureString
        $env:CYBERNEX_ABUSEIPDB_API_KEY = [System.Net.NetworkCredential]::new("",$ab).Password
    }
    $env:CYBERNEX_REPUTATION_ENABLED = "1"
    $arguments = @("-m","app.scripts.reputation")
    if ($Watch) { $arguments += "--watch" }
    & .\.venv\Scripts\python.exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "Reputation worker exited with code $LASTEXITCODE." }
}
finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name,$previous[$name],"Process") }
    foreach ($secret in @($credential,$vt,$ab)) { if ($null -ne $secret) { $secret.Dispose() } }
    Pop-Location
}
