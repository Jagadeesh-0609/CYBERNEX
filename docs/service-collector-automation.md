# Local service and collector automation

The local Windows development installation now has a supervisor for existing
CYBERNEX processes. It does not install a Windows Service, modify MySQL,
change firewall/security policy, create a collector, rotate a credential,
change ports, or configure another endpoint. The database revision remains
0012. This is a local operator tool, not a remotely accessible control API.

## Profiles and privileges

| Profile | Components | Windows identity |
| --- | --- | --- |
| stack | Existing backend startup, Node dashboard, existing detector watch loop | Normal (not elevated) terminal |
| collector | Existing Windows collector, using its issued ID and DPAPI key | Elevated terminal of the same Windows user for Security logs |

The stack refuses elevated execution. The collector does not prompt for a
different account or decrypt a credential on behalf of another user. No
automatic privileged collector task is registered. Use a trusted checkout
and private LocalAppData on the same Windows account. This is not an
enterprise privilege boundary: do not run elevated scripts from shared or
untrusted directories. Logs and runtime metadata may contain sensitive
operational information; keep them off Git and do not share full logs.

Prerequisites: Windows 10/11 with the current Python venv, existing
`backend/start-dev.ps1`, `backend/run-detection.ps1`, Node,
`collectors/windows/collector.ps1`, and previously configured database,
JWT and collector credentials. Leave MySQL running. The stack only
accepts the original local `cybernex_db` / `cybernex_app` configuration
on port 3306, not a recovery schema or root credentials.

## 1. Stop the manual processes first

Use Ctrl+C in every previously launched CYBERNEX backend, frontend, detector,
Windows collector and any optional workers. Keep MySQL80 running. This is
mandatory: an interactive command typed into a long-lived terminal might
not be visible in its OS process command line. The supervisor refuses an
occupied initial port (8001 or 5173) and checks visible detector/collector
commands; it does not adopt or terminate unrelated processes. This is not
a system-wide singleton across different user accounts or different checkouts.
Do not run a managed and a manually started copy concurrently, especially
collectors sharing a checkpoint. The runtime lock is per checkout, user and
profile; the collector profile supports one Windows collector per checkout.

## 2. Start the application stack

From a normal PowerShell terminal:

```powershell
Set-Location E:\CYBERNEX
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode run -Profile stack
```

The supervisor launches the existing backend first, probes its exact
loopback readiness endpoint, then launches the Node dashboard and detector.
It checks HTTP readiness for backend/frontend. The detector's process state
is not proof that rules are running successfully. Inspect its latest log
and application evidence. Startup and prolonged HTTP health failures have a
60-second readiness deadline; exited or repeatedly unready owned processes
have at most three restarts after their initial launch, with delay. Failure
to create a safe process job or write its log stops the profile instead of
falling back to unmanaged processes. An exhausted budget stops all owned
processes in that profile. Correct the issue before starting again.

## 3. Start the collector

After the backend is ready, from a separate elevated PowerShell terminal of
the same Windows user:

```powershell
Set-Location E:\CYBERNEX
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode run -Profile collector -CollectorId 7 -NetworkMonitoring
```

Use your actual active collector ID. Network monitoring is explicit opt-in;
omit the switch to collect only the existing default Windows channels.
The collector waits for backend readiness before initial launch, uses the
existing DPAPI credential and checkpoints, and retains its own retry
behavior. No Suricata import, external reputation worker, audit policy
change or synthetic evidence is started by this supervisor. Reputation
providers still require their existing explicit consent and credentials.

## 4. Inspect status and logs

From another terminal of the same user:

```powershell
Set-Location E:\CYBERNEX
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode status -Profile stack
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode status -Profile collector
Invoke-RestMethod http://127.0.0.1:8001/api/v1/health/ready
```

Status includes the active lock, run identity, owning process IDs, latest
observed health, restart counts, and log paths. The lock distinguishes
active supervision from stale historical status. `running_unverified`
means only the owned process is alive; it does not imply a successful
collector heartbeat, ingestion, or detection. Check recent collector logs
for actual heartbeats and accepted/duplicate counts, the collector UI, and
detector logs for real CNX rules. Use Get-Content -Tail 30 on the printed
paths; do not hold logs open with an exclusive reader. Logs rotate at 2 MiB
with one previous segment per component. They live under private
`%LOCALAPPDATA%\CYBERNEX\supervision`, not in the repo. A stale log from a
prior run is not current evidence; compare timestamps and status.

## 5. Stop

Request collector shutdown first, then the stack:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode stop -Profile collector
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode status -Profile collector
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode stop -Profile stack
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\run-local-stack.ps1 -Mode status -Profile stack
```

Wait for each profile's active flag to become false. Ctrl+C in its supervisor
terminal is also supported. Stop requests identify the active run, never
arbitrary PIDs. Windows Job Objects own each process tree before it runs;
the supervisor attempts a console-group break where a shared console
exists, waits briefly, and closes only its own jobs to finish shutdown.
A forced job close can interrupt an in-flight operation; use normal
shutdown/checkpoint behavior when possible. No unrelated process is killed
and MySQL stays running. Closing the supervisor unexpectedly also closes its
non-inherited job handles. Do not use taskkill /IM or Stop-Process -Name to
stop CYBERNEX.

## 6. Optional logon automation (stack only)

Perform **after** the manual supervised run and stop pass. This is explicit
opt-in, not installed by the package. From a normal non-elevated terminal:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\manage-stack-logon.ps1 -Mode register -ConfirmChange
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\manage-stack-logon.ps1 -Mode status
```

The task is scoped to the current Windows user and checkout. It starts the
stack at future interactive logons using limited privileges, keeps the
same DPAPI user, does not store a password, and refuses to overwrite an
existing task. Registered does not mean running. Default Task Scheduler
battery conditions may prevent or stop an automatic run; check the task
status and start the stack manually if needed. No auto-start of MySQL,
collector, reputation service or machine-wide service is included.
Do not configure automatic elevated execution from a user-writable
checkout. Start the supervised collector manually from an elevated
terminal when needed. If Windows refuses limited task registration,
stop and review Task Scheduler permissions; do not escalate the task.

To remove the optional logon configuration, first stop the stack and
verify inactive status. Then:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\ops\manage-stack-logon.ps1 -Mode remove -ConfirmChange
```

Removal refuses running or unexpectedly reconfigured tasks. This does not
remove any database, log, collector credential or checkpoint.

## Validation and limitations

`python -m pytest tests/test_local_supervision.py -q` tests simulated
ordering, failure/restart, stop requests, credential isolation, logging,
and, on Windows, real Job Object launch/descendant termination and
cross-process locking. Non-Windows execution skips native Windows tests.
The application regression suites are unchanged. Actual Windows DPAPI,
launch scripts, health, collector heartbeat, detector logs and optional
Task Scheduler integration must be exercised on the operator's installation.
This does not prove unattended recovery, system boot startup, continuous
collection across reboots, high availability, Windows Service Control
Manager integration or multi-endpoint coverage.

References:
- https://learn.microsoft.com/windows/win32/procthread/job-objects
- https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
- https://learn.microsoft.com/windows/console/generateconsolectrlevent
- https://learn.microsoft.com/powershell/module/scheduledtasks/new-scheduledtask
