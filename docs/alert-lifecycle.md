# CYBERNEX alert workflow

Install on feature/alert-lifecycle after PR #3. Stop the local API and detector before
installing. Pause the Windows collector while the API is down. Work from backend.

    .\.venv\Scripts\python.exe -m pytest tests/test_alert_lifecycle.py -q
    .\.venv\Scripts\python.exe -m pytest tests -q
    .\.venv\Scripts\python.exe -m alembic heads

Expected 26 new cases and one head 0005. Back up cybernex_db and confirm the target
schema in the migration settings. After tests pass and you have checked the head, apply
the following block once in a fresh PowerShell terminal in backend. MySQL DDL can persist
partially on failure. If this occurs inspect the schema before retrying. Do not stamp a
partially applied revision. Downgrading drops all workflow history and state.

```powershell
$pw = Read-Host "Migration password" -AsSecureString
try {
    $env:CYBERNEX_MIGRATION_PASSWORD = [System.Net.NetworkCredential]::new("", $pw).Password
    $rev = & .\.venv\Scripts\python.exe -m alembic current
    if ($LASTEXITCODE -ne 0 -or ($rev -join " ").Trim() -ne "0004") {
        throw "Expected current revision 0004. Stopped before upgrade."
    }
    & .\.venv\Scripts\python.exe -m alembic upgrade 0005
    if ($LASTEXITCODE -ne 0) { throw "Upgrade failed. Review the database." }
    & .\.venv\Scripts\python.exe -m alembic check
    if ($LASTEXITCODE -ne 0) { throw "Check schema differences." }
    & .\.venv\Scripts\python.exe -m alembic current
} finally {
    Remove-Item Env:CYBERNEX_MIGRATION_PASSWORD -ErrorAction SilentlyContinue
    $pw.Dispose()
}
```

Existing and new alerts default to open, unassigned, version 0. The API account needs
SELECT and UPDATE on detection_alerts and SELECT and INSERT on alert_activity, in
addition to its existing permissions. Keep migration credentials separate. Restart the API,
collector, and a single six-rule detector after migration. Review /docs on port 8001.

## Endpoints

All paths below follow /api/v1/alerts. Admins, analysts and viewers can read alerts,
including notes and evidence. Store no secrets in notes. Treat all text as untrusted in the UI.

- GET the collection with optional status, severity, rule_id, asset_id, assignee_id, limit and offset.
- GET /assignees returns active analysts and admins to writers.
- GET /{id} for current state and version.
- GET /{id}/evidence returns ordered event details and missing_ids. Events are restricted to the alert asset.
- GET /{id}/history returns analyst actions oldest first with limit and offset. Detection time is on the alert itself.
- POST /{id}/actions requires the current integer version. Use the version returned by each success.
  HTTP 409 means refresh or check the transition. A missing alert returns 404. Invalid input returns 422.

Admins assign and reassign. Analysts can claim unassigned alerts, or work on their own.
An action on another analyst's alert requires an admin. Acknowledging an unassigned alert
claims it. Notes and severity changes on unassigned alerts do not claim them.
Each accepted action increments version and appends actor ID, UTC time, before and
after state, and optional note in the same transaction. History has no edit/delete API.
Database admins can still change the records. Actor and assignee IDs are application
references. Use account deactivation in preference to deletion.

## Example sequence on an authorized development alert

Use one JSON body per request. Replace example versions with the current value.

    {"action":"acknowledge","version":0}
    {"action":"investigate","version":1}
    {"action":"note","version":2,"note":"Reviewed associated events."}
    {"action":"severity","version":3,"severity":"high","note":"Confirmed expanded impact."}
    {"action":"resolve","version":4,"note":"Confirmed true positive and documented remediation."}
    {"action":"reopen","version":5,"note":"New evidence warrants review."}

Use false_positive with a reason instead of resolve for a false positive. Both require
investigating status and an owner. Closed and resolved alerts only accept reopen, which
clears classification and ownership. Use assign with assignee_id, or unassign, on active
alerts. Allowed severities are low, medium, high and critical. The isolated test suite
exercises these paths even when the live alert list is empty.
