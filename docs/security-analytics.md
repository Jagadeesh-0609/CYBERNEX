# CYBERNEX security analytics

These five GET routes use the existing bearer token and database session. The baseline is merge 7e9aa2e with Alembic 0005. No new migration or dependency is needed. The API returns aggregates without raw event data or investigation notes.

## Routes under /api/v1/analytics

| Route | Access | Meaning |
| --- | --- | --- |
| /overview | Admin, analyst, viewer | Current assets, collectors, all stored events, latest receipt and outstanding alerts |
| /events?hours=24&interval=hour | Admin, analyst, viewer | Event volume, logons, channel totals, UTC timeline and ten most frequent channel, provider and event ID combinations |
| /alerts?hours=24 | Admin, analyst, viewer | Alerts detected in the period grouped by current severity, status, classification and rule |
| /response?hours=24 | Admin, analyst, viewer | Average seconds to first acknowledgement and first true-positive resolution |
| /analysts?hours=24 | Admin only | Action counts per actor ID, including administrators, grouped by action time |

The four time-filtered routes accept integer hours from 1 through 720, defaulting to 24. Each request uses its own UTC clock. The start is inclusive and the end exclusive. Results may differ slightly across requests as data arrives.

## Interpretation

- Overview counts each active asset with at least one online collector once. An active collector is online when its last contact was between zero and 120 seconds ago. Future timestamps indicate clock skew. Revoked collectors take precedence over every other state.
- Outstanding alerts include open, acknowledged and investigating alerts regardless of age. Current severity and assignment can change. Unclassified alerts are omitted from classification totals only.
- Events use event_time. Late arrivals can change past buckets. The timeline fills empty buckets and clips partial UTC hours or days at both ends. A rolling 24-hour period may contain 25 entries. Use interval=day for longer periods. Logons count Security events from Microsoft-Windows-Security-Auditing with IDs 4624 and 4625. These counts include service logons. Each stored row counts once, including copies from different collectors.
- Response uses detected_at to select alerts. The first valid acknowledge or resolve action per alert contributes one sample per metric. Reopening does not reset the first response. False-positive closure contributes no resolution sample. Missing samples yield null seconds and zero samples. Actions before detection or at or after the query cutoff are ignored.
- Analyst activity includes actions on older alerts. An actor without actions has no entry. Counts alone do not measure analyst effectiveness.
- Counts are computed on demand. Measure query latency on representative MySQL data before choosing a dashboard refresh rate.

## Verification

From the backend directory run the two commands separately.

~~~powershell
.\.venv\Scripts\python.exe -m pytest tests/test_analytics.py -q
.\.venv\Scripts\python.exe -m pytest tests -q
~~~

Restart the development API and authorize in Swagger. Check the five routes as an administrator. Expect 401 without credentials, 403 for non-admin access to analyst activity, and 422 for hours=0 on the events route with valid credentials.

Compare overview against these read-only queries in Workbench. If ingestion is running, check the timestamps for arrivals between requests.

~~~sql
USE cybernex_db;
SELECT COUNT(*) AS stored_events, MAX(received_at) AS last_received_utc
FROM security_events;
SELECT COUNT(*) AS outstanding FROM detection_alerts
WHERE status IN ('open', 'acknowledged', 'investigating');
~~~

For the events route, compare the sum of timeline events and the sum of by_channel values against totals.events. The top ten list can omit lower-frequency events. On an empty alert table expect zero outstanding alerts and no response time samples.
