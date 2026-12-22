[CmdletBinding()]
param([switch]$Watch)
$ErrorActionPreference = "Stop"
$credential = $null
$previous = $env:CYBERNEX_DB_PASSWORD
Push-Location $PSScriptRoot
try {
    $credential = ConvertTo-SecureString -String (
        Get-Content -LiteralPath '.secrets\mysql.dpapi' -Raw
    ).Trim()
    $env:CYBERNEX_DB_PASSWORD = [System.Net.NetworkCredential]::new("", $credential).Password
    $arguments = @("-m", "app.scripts.detect")
    if ($Watch) { $arguments += "--watch" }
    & .\.venv\Scripts\python.exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "Detector exited with code $LASTEXITCODE." }
}
finally {
    $env:CYBERNEX_DB_PASSWORD = $previous
    if ($null -ne $credential) { $credential.Dispose() }
    Pop-Location
}
