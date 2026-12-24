[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("register","status","remove")] [string]$Mode,
    [switch]$ConfirmChange
)
$ErrorActionPreference = "Stop"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principalCheck = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principalCheck.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Use a normal non-elevated terminal. No elevated logon tasks are supported."
}
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$backend = Join-Path $root "backend"
$python = Join-Path $backend ".venv\Scripts\python.exe"
$arguments = "-m app.scripts.local_stack run --profile stack"
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $bytes = [Text.Encoding]::UTF8.GetBytes($root.ToLowerInvariant() + "|" + $identity.User.Value)
    $name = "CYBERNEX-LocalStack-" + [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace("-","").Substring(0,16).ToLowerInvariant()
}
finally { $sha.Dispose() }
$path = "\"
$task = Get-ScheduledTask -TaskName $name -TaskPath $path -ErrorAction SilentlyContinue
if ($Mode -eq "status") {
    if (-not $task) { Write-Output ("Not registered: " + $name); return }
    $task | Select-Object TaskName, State, @{Name="RunLevel";Expression={$_.Principal.RunLevel}}, @{Name="LogonType";Expression={$_.Principal.LogonType}}
    return
}
if (-not $ConfirmChange) { throw "Explicitly supply -ConfirmChange to register or remove the limited logon task." }
if ($Mode -eq "register") {
    if ($task) { throw "A task with this exact name already exists; no task overwritten." }
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw "Existing CYBERNEX venv not found." }
    $action = New-ScheduledTaskAction -Execute $python -Argument $arguments -WorkingDirectory $backend
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
    $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
    Register-ScheduledTask -TaskName $name -TaskPath $path -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description "CYBERNEX local stack only; existing interactive Windows user; no collector elevation." | Out-Null
    Write-Output ("Registered limited stack logon task: " + $name)
    Write-Output "Not started by registration. No stored password or elevated collector task."
    return
}
if (-not $task) { Write-Output ("Not registered: " + $name); return }
if ($task.State -eq "Running") { throw "Stop the stack supervisor normally and wait before removing the task." }
[xml]$definition = Export-ScheduledTask -TaskName $name -TaskPath $path
$registeredPrincipals = @($definition.Task.Principals.Principal)
$sameUser = ($registeredPrincipals.Count -eq 1 -and
    [string]$registeredPrincipals[0].UserId -eq $identity.User.Value)
if (@($task.Actions).Count -ne 1 -or $task.Actions[0].Execute -ne $python -or
    $task.Actions[0].Arguments -ne $arguments -or $task.Actions[0].WorkingDirectory -ne $backend -or
    (-not $sameUser) -or $task.Principal.RunLevel -ne "Limited" -or $task.Principal.LogonType -ne "Interactive") {
    throw "Unexpected existing task definition. No task removed."
}
Unregister-ScheduledTask -TaskName $name -TaskPath $path -Confirm:$false
Write-Output ("Removed limited logon task: " + $name)
