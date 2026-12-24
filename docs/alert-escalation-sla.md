# Alert escalation and SLA tracking

The Escalations page under Monitor displays the current active alert work queue. It uses the existing detection and lifecycle tables, not synthetic alerts or a second alert state machine. An escalation means queue priority because a local deadline is overdue; it does not send email, SMS or webhooks, change severity, assign ownership, or alter alert lifecycle or classification.

## Local policy (cnx-local-sla-v1)

| Severity | Acknowledge within | Resolve within |
| --- | --- | --- |
| Critical | 15 minutes | 4 hours |
| High | 30 minutes | 8 hours |
| Medium | 2 hours | 24 hours |
| Low | 4 hours | 72 hours |

These are local operational targets, not contractual SLA commitments. Time is continuous UTC elapsed wall-clock time (not business hours). Both deadlines start at detection or the most recent audited reopen by lifecycle version. Assignment, comments, acknowledgement and personal notification reads do not reset either deadline. Targets use current severity. Reopening starts a new cycle. Resolved and closed alerts are excluded.

An open alert still needs acknowledgement. Acknowledged or investigating alerts no longer have a pending acknowledgement; this is not evidence that the acknowledgement happened on time. Resolution remains pending for all active alerts. A target is overdue at its exact deadline and due soon in the preceding 5 minutes for acknowledgement or 60 minutes for resolution. Future or inconsistent cycle timestamps and unknown severity are unavailable rather than overdue. No historical SLA attainment is calculated.

## API and console

Authenticated admin, analyst and viewer roles can GET `/api/v1/escalations`. Optional `state` (overdue, due_soon, on_track, unavailable), `severity`, `limit` (1–100), and `offset` (0–100000) filter the list. The summary covers all active alerts independently of filters; individual acknowledgement and resolution overdue counts may overlap. All timestamps are returned in UTC. The console displays local time. Results order overdue, due soon, unavailable, on track; then highest severity, oldest cycle, ID. The query uses bounded SQL pagination and a correlated lookup against existing alert activity versions. No raw event payload or credentials are returned. Use Refresh to recompute deadlines and current statuses. The review button opens the existing authorized alert details; all writes remain in the existing lifecycle workflow.

No new dependencies, migration or database configuration. Alembic head stays 0012.

## Verification

- Automated tests: exact policy boundaries, warning windows, current severity, reopen version ordering, active/terminal status, invalid clocks, filters, pagination, RBAC, no mutation, MySQL SQL compilation, safe rendering, empty states, navigation target.
- From an authenticated console, open Monitor → Escalations, compare the queue to existing alert statuses. Use Overdue and severity filters, review an existing alert, close the dialog, and refresh. Check that no alert history or status changes just from viewing this page. The existing resolved alerts should not appear. Do not generate an artificial alert or change a live alert just to verify the feature.
- On MySQL, confirm database revision and raw/rollup counts if needed. This feature does not write database rows. Live MySQL execution and browser verification must be performed in the deployed environment.
