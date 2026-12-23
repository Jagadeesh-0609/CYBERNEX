[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateRange(1,2147483647)]
    [int]$CollectorId,
    [Parameter(Mandatory=$true)]
    [ValidateLength(4,1024)]
    [string]$Path
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Explicit, single local file only. No recursion, wildcard expansion, file
# execution, upload, installation, or Windows configuration changes.
$maxBytes = 100MB
if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':')) {
    throw "Supply an absolute local drive path, not a share, device path or alternate data stream."
}
$full = [System.IO.Path]::GetFullPath($Path)
$root = [System.IO.Path]::GetPathRoot($full)
$drive = [System.IO.DriveInfo]::new($root)
if ($drive.DriveType -ne [System.IO.DriveType]::Fixed -or $full -eq $root) {
    throw "Only an explicitly selected file on a fixed local drive is supported."
}

# Walk each path component before opening the file. Never intentionally
# traverse symbolic links, junctions or other reparse points.
$current = $root
$parts = @($full.Substring($root.Length) -split '\\')
for ($n = 0; $n -lt $parts.Count; $n++) {
    $current = Join-Path $current $parts[$n]
    $item = Get-Item -LiteralPath $current -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Reparse points are not supported."
    }
    if ($n -lt ($parts.Count - 1) -and -not ($item -is [System.IO.DirectoryInfo])) {
        throw "Invalid path component."
    }
}
if (-not ($item -is [System.IO.FileInfo])) {
    throw "Select one regular file, not a directory."
}
if ($item.Length -gt $maxBytes) {
    throw "Selected file exceeds the 100 MiB limit."
}
$name = $item.Name
if ($name.Length -gt 255 -or $name -match '[<>:"/\\|?*\x00-\x1f\x7f]') {
    throw "Invalid file basename."
}
$project = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$keyFile = Join-Path $project "backend\.secrets\windows-collector-$CollectorId.dpapi"
if (-not (Test-Path -LiteralPath $keyFile -PathType Leaf)) {
    throw "Existing encrypted collector credential not found."
}

# A read-only handle denies concurrent writers/deletion on Windows while
# hashing. Release it before the network request.
$stream = [System.IO.File]::Open($full, [System.IO.FileMode]::Open,
    [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
try {
    $size = $stream.Length
    if ($size -gt $maxBytes) { throw "Selected file exceeds the 100 MiB limit." }
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = [System.BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace("-","").ToLowerInvariant()
    }
    finally { $algorithm.Dispose() }
    if ($stream.Length -ne $size -or $stream.Position -ne $size) {
        throw "File length changed or file was not fully read."
    }
    $now = [DateTime]::UtcNow
}
finally { $stream.Dispose() }
$observation = @{
    event_id = 65002
    record_id = [long]$now.Ticks
    channel = "CYBERNEX/File"
    provider = "CYBERNEX-FileHash"
    computer = $env:COMPUTERNAME
    level = 0
    event_time = $now.ToString("o")
    event_data = @{
        Sha256 = $hash
        FileName = $name
        SizeBytes = $size.ToString([System.Globalization.CultureInfo]::InvariantCulture)
        CollectionMethod = "explicit-local-file"
    }
}

$secure = $null
$key = $null
$headers = $null
try {
    $secure = ConvertTo-SecureString -String ((Get-Content -LiteralPath $keyFile -Raw).Trim())
    $key = [System.Net.NetworkCredential]::new("",$secure).Password
    if ($key -cnotmatch '\Acnx_[A-Za-z0-9_-]{43}\z') { throw "Invalid collector credential format." }
    $headers = @{"X-CYBERNEX-Collector-Key" = $key}
    $json = @{events = @($observation)} | ConvertTo-Json -Depth 6 -Compress
    $body = [System.Text.Encoding]::UTF8.GetBytes($json)
    try {
        $result = Invoke-RestMethod -Uri "http://127.0.0.1:8001/api/v1/events/batch" `
            -Method Post -UseBasicParsing -Headers $headers -Body $body `
            -ContentType "application/json; charset=utf-8" -TimeoutSec 15 -MaximumRedirection 0
    }
    catch { throw "File hash submission failed. Check local backend and collector authorization." }
    if ($result.collector_id -ne $CollectorId -or ($result.accepted + $result.duplicates) -ne 1) {
        throw "Unexpected collector response; review backend before retrying."
    }
    Write-Host "File hash observation: $name"
    Write-Host "SHA256: $hash"
    Write-Host "Size: $size bytes"
    Write-Host "Accepted=$($result.accepted), Duplicates=$($result.duplicates)"
}
finally {
    if ($headers) { $headers.Clear() }
    $key = $null
    if ($secure) { $secure.Dispose() }
}
