param(
    [switch]$ResetPassword
)

$ErrorActionPreference = "Stop"

$backendPath = $PSScriptRoot
$pythonPath = Join-Path $backendPath ".venv\Scripts\python.exe"
$secretDirectory = Join-Path $backendPath ".secrets"
$secretFile = Join-Path $secretDirectory "mysql.dpapi"

if (-not (Test-Path $pythonPath)) {
    throw "Python virtual environment was not found."
}

Push-Location $backendPath

try {
    if ($ResetPassword) {
        $securePassword = Read-Host `
            "Enter CYBERNEX database password" -AsSecureString
    }
    elseif (Test-Path $secretFile) {
        $securePassword = (
            Get-Content $secretFile -Raw
        ).Trim() | ConvertTo-SecureString
    }
    elseif ($env:CYBERNEX_DB_PASSWORD) {
        $securePassword = ConvertTo-SecureString `
            $env:CYBERNEX_DB_PASSWORD -AsPlainText -Force
    }
    else {
        $securePassword = Read-Host `
            "Enter CYBERNEX database password" -AsSecureString
    }

    $env:CYBERNEX_DB_PASSWORD = (
        [System.Net.NetworkCredential]::new(
            "", $securePassword
        )
    ).Password

    Write-Host "Checking database connection..." `
        -ForegroundColor Cyan

    & $pythonPath -c "from app.core.database import check_database; raise SystemExit(0 if check_database() else 1)"

    if ($LASTEXITCODE -ne 0) {
        throw "Database connection failed."
    }

    if ($ResetPassword -or -not (Test-Path $secretFile)) {
        New-Item -ItemType Directory `
            -Path $secretDirectory -Force | Out-Null

        $securePassword |
            ConvertFrom-SecureString |
            Set-Content $secretFile -Encoding ASCII
    }

    Write-Host "Database connected successfully." `
        -ForegroundColor Green

    Write-Host "Starting CYBERNEX API..." `
        -ForegroundColor Cyan

    & $pythonPath -m uvicorn app.main:app `
        --reload --host 127.0.0.1 --port 8000
}
finally {
    Remove-Item Env:CYBERNEX_DB_PASSWORD `
        -ErrorAction SilentlyContinue

    if ($securePassword) {
        $securePassword.Dispose()
    }

    Pop-Location
}