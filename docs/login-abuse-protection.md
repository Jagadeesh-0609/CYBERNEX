# Operational security hardening: login abuse protection

This change protects the existing local `POST /api/v1/auth/login` endpoint. It does not change authorization, JWT lifetime, password hashing, collector keys, detection, analytics or database schema. Migration 0011 remains head.

## Admission policy

| Control | Default |
| --- | --- |
| Normalized email | Five admitted requests per rolling 60 seconds |
| API-wide login budget | 60 admitted requests per rolling 60 seconds |
| Concurrent authentication | Four active login operations per API process |

Email normalization follows the existing lowercased validated login identifier. Existing accounts, unknown accounts, inactive accounts, and wrong passwords share the same policy; both successful and unsuccessful admitted attempts count. Refusals do not consume another attempt or extend the window. The password verification, database query and token creation are skipped on a throttled request. The account lookup additionally requires the normalized stored email to match the normalized submitted email, preventing database collation aliases from bypassing the identifier limit. Existing tokens are not revoked by throttling.

The guard uses a monotonic clock, one lock for check/reservation, and a bounded queue of at most 60 admitted attempts. It stores only process-keyed HMAC digests of the identifiers and attempt timestamps, not raw emails, passwords or tokens; expired attempts are pruned on admission. One context manager guarantees concurrent-slot release on exceptions. Nothing is written to the database or disk. Untrusted address headers are not used for admission decisions, including when the console reverse proxy is used.

The API returns HTTP 429 with a generic message, `Retry-After` in seconds and `Cache-Control: no-store`. The console forwards only a valid bounded retry interval and displays it in a generic login notice. Existing failed-credential responses stay generic (401). Successful sign-in continues to return the normal 15-minute access token.

## Scope and limitations

- Designed for the documented local, single-worker, loopback-bound development instance. Restarting the backend clears the guard. Separate API processes have separate budgets. Do not describe this as distributed or persistent rate limiting.
- Counts all admitted login requests, even from legitimate users. A short temporary lockout for one identifier or all sign-ins is possible; callers should wait rather than repeatedly retry. Existing authenticated sessions and collector operations are not throttled by this guard.
- Only valid-shaped parsed login requests enter this budget. Other routes, malformed HTTP bodies, connection limits and denial-of-service protections are outside this feature. No MFA, account recovery, IP reputation, new audit storage or permanent account lockout is introduced.
- These local defaults are engineering choices for CYBERNEX, not quantitative requirements from OWASP or a certification claim. Multi-worker/remote deployment requires a shared limiter, trusted proxy and service-level request controls, independently tested.

Reference: OWASP Authentication Cheat Sheet, Login Throttling and Authentication Error Messages (`https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html`).

## Validation

Run isolated regression tests from the configured venv:

```powershell
Set-Location E:\CYBERNEX\backend
.\.venv\Scripts\python.exe -m pytest tests/test_login_abuse.py tests/test_auth.py tests/test_user_management.py -q
.\.venv\Scripts\python.exe -m pytest tests -q
Set-Location E:\CYBERNEX
node --test .\frontend\network.test.mjs .\frontend\report.test.mjs .\frontend\login.test.mjs
```

For an authorized local smoke test, start one FastAPI and one console process using the existing runbook. Send five wrong-password requests through the console (`http://127.0.0.1:5173/api/v1/auth/login`, Origin `http://127.0.0.1:5173`) using a unique **unregistered** `@example.com` email. Expect five HTTP 401 responses, then a 429 on the sixth request and a positive `Retry-After` header. Wait for the indicated retry interval plus one second; the same nonexistent user should again receive 401. Do not test against an existing user or use real credentials. Log in normally through the browser with an authorized account, and verify the overview and live collector remain available. Avoid repeated parallel smoke runs. No database migration or new external dependency is required.
