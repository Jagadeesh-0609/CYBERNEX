# Alert notifications — personal operator inbox

## Scope and behavior

The console now includes a Notifications page and a header unread count. The inbox represents actual stored detection alerts from the last seven days of detection time (UTC), inclusive of the lower boundary and excluding future-dated records. There is one derived notification per eligible alert; no new alert or synthetic event is created by listing notifications. Existing recent alerts initially appear unread for each operator. Titles and severity/status reflect the current alert record, not a separate immutable notification snapshot.

The header polls unread counts every five seconds while the authenticated page is visible; it refreshes on tab visibility change. The inbox supports all/unread-only filters, 25-item pages and direct alert review. Read status is an explicit personal action, not the alert acknowledgement workflow. Users can sign out and sign in without losing receipts. Each operator has an independent read state; all three existing roles may mark their own notifications read. Users cannot specify another user's ID or timestamp. No target, IP, raw event evidence, tokens or password material is included in notification summaries.

## Storage

Alembic revision 0012 creates only `alert_notification_reads`, with primary key `(user_id, alert_id)`, foreign keys referencing users and alerts, and a UTC read timestamp. The receipt table starts empty. No data backfill, change to detection alerts, or modification of the event rollups is required. Database-specific idempotent upserts preserve the first read timestamp on retries and concurrent requests. The isolated benchmark now applies revision 0012 so its schema matches the current application.

## API

- `GET /api/v1/notifications/unread-count`: count of the requesting operator's unread eligible alerts.
- `GET /api/v1/notifications?limit=25&offset=0&unread_only=false`: bounded page ordered by detected time then alert ID, newest first. Returns a count, has_more and minimal alert summaries.
- `POST /api/v1/notifications/{alert_id}/read` with body `{}`: idempotently mark the caller's eligible alert notification as read. Out-of-window or absent alerts return 404. Personal receipt IDs/timestamps are not accepted as input.

All routes require the existing bearer authentication. No alert status, classification, owner, audit timeline or evidence changes occur when reading notifications. Separate pagination/count queries may observe a changing live window, and the console refreshes rather than claiming a fixed snapshot across requests.

## Operational validation

1. Run targeted backend notifications/alert lifecycle/benchmark tests, the full backend suite and the frontend four-suite regression on isolated fixtures.
2. Stop CYBERNEX application writers. Back up the operational schema and confirm revision 0011. Upgrade to 0012 with the migration account using the existing documented process. Verify revision 0012, the new initially empty receipt table, and unchanged raw/rollup event totals. Do not reset the operational database.
3. Start one backend and console. Sign in, open Notifications, and verify the count matches eligible existing alerts. Mark one unread item read. The count should decrement; the original alert's status and version must stay unchanged. Refresh and sign in again to verify persistence. If another authorized account is available, verify its read state is separate. Inspect an alert through Review alert.
4. Marking an existing notification read is only a personal preference update. No attack simulation, credentials reset, synthetic production alerts or additional network access are needed.

Scope limitations: this is an in-app polling inbox, not email/SMS/desktop push, offline delivery, a background escalation service, or a multi-tenant notification routing system. Receipts remain in storage after their alerts leave the rolling window; future retention work should preserve or explicitly archive them. Existing authorized alert readers have identical visibility of eligible alerts. Delivery and escalation policies are separate roadmap work.
