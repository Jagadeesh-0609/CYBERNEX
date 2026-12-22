param(
    [switch]$ResetPassword,
    [int]$Port = 8001
)

$ErrorActionPreference = "Stop"

$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$secretDir = Join-Path $PSScriptRoot ".secrets"
$dbFile = Join-Path $secretDir "mysql.dpapi"
$jwtFile = Join-Path $secretDir "jwt.dpapi"

$dbPassword = $null
$jwtSecret = $null

Push-Location $PSScriptRoot

try {
    if (-not (Test-Path $python)) {
        throw "Python virtual environment not found."
    }

    $listener = Get-NetTCPConnection `
        -LocalPort $Port `
        -State Listen `
        -ErrorAction SilentlyContinue

    if ($listener) {
        throw "Port $Port is already in use. Stop the existing server first."
    }

    New-Item -ItemType Directory `
        -Path $secretDir -Force | Out-Null

    if ($ResetPassword -or -not (Test-Path $dbFile)) {
        $dbPassword = Read-Host `
            "Enter CYBERNEX database password" -AsSecureString
    }
    else {
        $dbPassword = (
            Get-Content $dbFile -Raw
        ).Trim() | ConvertTo-SecureString
    }

    $env:CYBERNEX_DB_PASSWORD = (
        [System.Net.NetworkCredential]::new(
            "", $dbPassword
        )
    ).Password

    & $python -c "from app.core.database import check_database; assert check_database(); print('Database preflight: PASS')"

    if ($LASTEXITCODE -ne 0) {
        throw "Database verification failed."
    }

    if ($ResetPassword -or -not (Test-Path $dbFile)) {
        $dbPassword |
            ConvertFrom-SecureString |
            Set-Content $dbFile -Encoding ASCII
    }

    if (-not (Test-Path $jwtFile)) {
        $generated = & $python -c "import secrets; print(secrets.token_urlsafe(32))"

        if ($LASTEXITCODE -ne 0 -or -not $generated) {
            throw "JWT secret generation failed."
        }

        $jwtSecret = ConvertTo-SecureString `
            $generated -AsPlainText -Force

        $jwtSecret |
            ConvertFrom-SecureString |
            Set-Content $jwtFile -Encoding ASCII

        Remove-Variable generated
    }
    else {
        $jwtSecret = (
            Get-Content $jwtFile -Raw
        ).Trim() | ConvertTo-SecureString
    }

    $env:CYBERNEX_JWT_SECRET = (
        [System.Net.NetworkCredential]::new(
            "", $jwtSecret
        )
    ).Password

    & $python -c "from app.core.auth import create_access_token, decode_access_token; assert decode_access_token(create_access_token(1)) == 1; print('JWT preflight: PASS')"

    if ($LASTEXITCODE -ne 0) {
        throw "JWT verification failed."
    }

    Write-Host "CYBERNEX configuration verified." `
        -ForegroundColor Green

    Write-Host "Swagger: http://127.0.0.1:$Port/docs" `
        -ForegroundColor Cyan

    & $python -m uvicorn app.main:app `
        --host 127.0.0.1 --port $Port
}
finally {
    Remove-Item Env:CYBERNEX_DB_PASSWORD `
        -ErrorAction SilentlyContinue

    Remove-Item Env:CYBERNEX_JWT_SECRET `
        -ErrorAction SilentlyContinue

    if ($dbPassword) {
        $dbPassword.Dispose()
    }

    if ($jwtSecret) {
        $jwtSecret.Dispose()
    }

    Pop-Location
}