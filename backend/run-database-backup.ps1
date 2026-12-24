[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("backup","verify","restore","compare","check-source")]
    [string]$Mode,
    [Parameter(Mandatory=$true)] [string]$Directory,
    [string]$MySqlBin,
    [string]$SourceUser = "root",
    [ValidateRange(1,65535)] [int]$Port = 3306,
    [switch]$ConfirmBackup
)
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    $arguments = @("-m", "app.scripts.database_backup", $Mode,
        "--directory", $Directory, "--port", "$Port", "--source-user", $SourceUser)
    if ($Mode -in @("backup","restore")) {
        if (-not $MySqlBin) {
            $candidate = Join-Path $env:ProgramFiles "MySQL\MySQL Server 8.0\bin"
            if ((Test-Path (Join-Path $candidate "mysqldump.exe")) -and
                (Test-Path (Join-Path $candidate "mysql.exe"))) {
                $MySqlBin = $candidate
            } else {
                $client = Get-Command mysql.exe -ErrorAction SilentlyContinue
                if ($client) { $MySqlBin = Split-Path -Parent $client.Source }
            }
        }
        if (-not $MySqlBin) { throw "Supply -MySqlBin with the MySQL Server 8.0 bin directory." }
        $arguments += @("--mysql-bin", $MySqlBin)
    }
    if ($ConfirmBackup) { $arguments += "--confirm-backup" }
    & .\.venv\Scripts\python.exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "Database backup/validation exited with code $LASTEXITCODE." }
}
finally {
    Pop-Location
}
