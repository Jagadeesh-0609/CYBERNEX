[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("run","status","stop")] [string]$Mode,
    [Parameter(Mandatory=$true)]
    [ValidateSet("stack","collector")] [string]$Profile,
    [ValidateRange(1,2147483647)] [int]$CollectorId,
    [switch]$NetworkMonitoring
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location (Join-Path $root "backend")
try {
    $arguments = @("-m", "app.scripts.local_stack", $Mode, "--profile", $Profile)
    if ($PSBoundParameters.ContainsKey("CollectorId")) { $arguments += @("--collector-id", "$CollectorId") }
    if ($NetworkMonitoring) { $arguments += "--network-monitoring" }
    & .\.venv\Scripts\python.exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "Local supervision exited with code $LASTEXITCODE." }
}
finally { Pop-Location }
