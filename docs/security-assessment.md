# CYBERNEX focused security assessment and remediation

Baseline: multi-endpoint validation, main merge a317a43 (PR 22).
Scope: reviewed available source files for the loopback FastAPI application,
local frontend proxy, authentication and authorization, ingestion and lab
relay. This is a targeted development review, not an independent audit,
penetration-test certification, or complete vulnerability scan of the full
GitHub repository or installed operating system.

## Findings and remediation

| ID | Finding | Evidence | Remediation |
| --- | --- | --- | --- |
| CNX-SEC-01 | No consistent application-layer byte/time ceiling before API schema validation | Baseline accepted delivery of an 8,193-byte malformed login body into validation and returned 422; schema field counts did not cap the transport body. | Route-specific byte budgets, 30-second absolute body-read deadline, count actual streamed bytes; reject malformed or ambiguous framing, compressed bodies and duplicate credential headers before routing. |
| CNX-SEC-02 | Direct API security headers not applied consistently | Baseline GET / had neither Cache-Control nor X-Content-Type-Options; login and selected routes already set no-store, but not every API response. | Set no-store, nosniff, no-referrer and DENY framing on direct HTTP responses, including guard errors; return generic protected 500 response. |
| CNX-SEC-03 | Validation errors returned caller-controlled location keys and unbounded error lists | The previous global handler included every validation error location; mapping/extra field names can be supplied by the caller. | Return source category only, error type and a maximum of 20 entries, with errors_truncated; no field names, input values or exception contexts. |

Design classification: defense-in-depth and local resource/exposure
hardening. No actual unauthorized access, credential disclosure or exploitation
has been observed. These are not assigned CVSS scores without a production
threat model.

## API transport limits

| Route | Maximum request bytes |
| --- | ---: |
| /api/v1/auth/login | 8 KiB |
| /api/v1/events/batch | 8 MiB |
| /api/v1/network/ids/import | 1 MiB |
| /api/v1/threat-intelligence/import | 4 MiB |
| Other requests | 128 KiB |

The body is bounded before FastAPI validation and database/auth route
dependencies. Empty POST bodies remain valid for bodyless actions such as
heartbeat/revoke. Nonempty request bodies must use JSON (application/json or
application/*+json); compressed encodings are rejected. GET/HEAD/OPTIONS
must not carry a body. Oversized requests get 413; malformed framing and
duplicate identity headers get 400; invalid content encoding/type gets
415; incomplete body reads exceeding 30 seconds get 408. The byte ceiling
is an operational contract in addition to schema limits; very large
schema-valid ingestion batches must be split. The existing remote relay
retains its smaller 128 KiB cap and its exact peer, key, path and TLS controls.

The guard applies to direct API and proxied API requests. It does not prevent
all DoS: Uvicorn/Node parser and header limits, connection concurrency, slow
headers, aggregate memory across concurrent requests, upstream response
bounds, and the relay's single-worker availability need separate deployment
design. No external access, change to port binding, key rotation, database
migration, new privileges or internet-facing service is introduced.

No-store on direct responses is a caching directive, not secure erasure or
encryption. Swagger still uses its existing resources; no new CSP is added
to the direct API. Existing role enforcement and authentication behavior
remains unchanged. A generic 500 handler avoids returning exception details;
server-side diagnostics still require appropriate private log handling.

## Verification

Run only isolated fixture tests before starting the actual stack:

```powershell
Set-Location E:\CYBERNEX\backend
.\.venv\Scripts\python.exe -m pytest tests/test_request_guard.py -q
.\.venv\Scripts\python.exe -m pytest tests -q
Set-Location ..
node --test .\frontend\network.test.mjs .\frontend\report.test.mjs .\frontend\login.test.mjs .\frontend\notifications.test.mjs .\frontend\escalations.test.mjs .\frontend\hunting.test.mjs .\frontend\retention.test.mjs
```

The focused suite checks declared and streamed oversize bodies,
non-JSON/unsupported encodings, ambiguous framing, duplicate credential
headers, read deadline, disconnect, complete replay, legitimate authenticated
ingestion, role/key isolation, redacted validation and protected responses.
All inputs are synthetic test fixtures. Native Windows tests must be
confirmed on the user's Windows machine. No test is run against the live
database by the installer.

### Read-only dependency inventory

```powershell
Set-Location E:\CYBERNEX\backend
.\.venv\Scripts\python.exe --version
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pip list --format=freeze
Set-Location ..
node --version
npm --version
git ls-files '*requirements*.txt' '*lock*' 'pyproject.toml' 'package.json' 'package-lock.json'
```

These commands report installed versions and dependency consistency, not
known-vulnerability status. Review actual installed dependency versions using
a trusted advisory source or an authorized dependency audit before release.
Do not claim all dependencies secure based on pip check. Do not blindly
upgrade packages in the application venv; review advisories, compatibility,
and rerun regressions. The reviewed source mirror does not contain the full
repository dependency manifests or current Windows package inventory.

### Live local checks (after starting the normal stack)

- Readiness returns 200 with no-store, nosniff, no-referrer and DENY.
- Unauthenticated protected read returns 401 with the same headers.
- A single deliberately oversized malformed login body (8,193 ASCII bytes)
  returns 413 before login handling; no real credential is submitted.
- Existing authorized login, dashboard, Windows collector and MySQL rollup
  remain functional. No attack is launched against external systems.
- Database schema stays 0012; raw event count equals aggregate count.

## Follow-up and scope boundary

Formal repository scan, full dependency vulnerability audit, OS/network
assessment, security review of all operations, transport hardening for a
production deployment, load testing and independent penetration testing
remain separate from this focused patch. Existing role management, login
throttle, collector revocation, threat hunting validation, report escaping,
network helper authorization, relay TLS and peer isolation have existing
regression evidence, but that is not an exhaustive review. Record identified
dependency findings and disposition before the final release; do not claim
that the platform is vulnerability-free.
