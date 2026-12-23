# CYBERNEX account administration

## Access model

- Administrators can list accounts, create accounts with an explicit role, change other accounts' roles and active status, and review successful account administration changes in **Administration → Admin audit**.
- Analysts retain event, asset, alert and analytics access and can perform existing investigation actions within assignment constraints. Viewers have read-only access to monitored data and cannot submit alert actions or manage accounts.
- The Users, Admin audit and Analyst activity navigation is administrator-only; existing API-side authorization remains authoritative. Endpoint annotation editing is administrator-only in the UI. Existing annotations remain browser/account-specific and are not shared database records.
- An administrator cannot change their own role or active status. Account writes serialize through the administrator role row and recheck the actor's active role and token version. Changing another account requires the latest version, invalidates previously issued tokens, and keeps historical alert assignments. Administrators can reassign alerts from inactive operators through existing alert actions.
- New passwords use existing 15–128-character validation and Argon2id hashing. No password, hash or token is returned by the account management endpoints or saved in audit records. No default credentials, automatic accounts or direct SQL credential changes are introduced. Initial passwords are set by the requesting administrator; distribute them securely. Password reset is not part of this module.
- Existing tokens issued without a version claim are treated as version 0 until expiration or account access change. Restarting after the migration does not force existing active accounts to be recreated.

## Endpoints

| Method | Route | Access |
|---|---|---|
| GET | /api/v1/users | Admin |
| POST | /api/v1/users | Admin |
| POST | /api/v1/users/{user_id}/access | Admin |
| GET | /api/v1/users/activity | Admin |

Successful account creation and role/active status changes are written to an append-only-by-API audit table within the same transaction. This is a user-administration audit, not a full authentication/session access log or tamper-proof external log. No API permits deleting users or audit records. Audit and user lists are paginated. API rejection attempts are not included.

## Database deployment

Back up the existing MySQL database with a trusted local administrative backup workflow before proceeding. Stop the CYBERNEX API, collector, detection worker and frontend; leave MySQL running. The installer only installs source files and retains originals in CYBERNEX_BACKUPS outside the repository. It does not migrate a database, change OS configuration or modify credentials.

With the existing migration role and database environment, verify Alembic is at 0005, then run `python -m alembic upgrade 0006` using the backend virtual environment. Revision 0006 adds the users.version column (default zero) and user_activity table; it does not remove existing accounts, password hashes, alerts or events. Verify revision 0006 before restarting the API. If preflight or migration fails, stop and review the error; do not downgrade blindly. Downgrading would discard the new audit data and token revocation counters. Verify the existing application DB account has access to the new table via the project's existing database privilege model; do not grant broad privileges merely to make an error disappear.

## Verification

Run `python -m pytest tests/test_user_management.py -v` then the full backend test suite and existing frontend tests. Use separate test accounts through the new Users screen to verify a login for each role, read-only viewer UI, analyst assignment constraints, account modification and the Admin audit record. Keep the existing administrator account intact; test users can be disabled after validation. Automated tests run against isolated SQLite, not the user's live MySQL schema. No public release or visibility change is performed.

### Package validation

- Full backend suite: 240 passed (including 14 new account-management tests).
- Existing frontend suite: 14 passed.
- JavaScript syntax check passed.
- Isolated browser smoke: real API using disposable SQLite; create an analyst, change to viewer, inspect audit, login as viewer and analyst, verify restricted navigation.
- Migration test preserved an existing identity record in SQLite. MySQL DDL compiled successfully; live MySQL execution remains to be verified locally.
