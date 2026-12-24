# Threat hunting and advanced event search

Monitor → Threat hunting searches actual stored security events. The existing Event Explorer and authenticated ingestion APIs are unchanged. This is a passive investigation capability: the console does not execute commands on endpoints, contact external services, change events, create alerts or change alert state.

## Search

Choose Last hour, Last 24 hours (default), Last 7 days, Last 30 days or a custom local-time range. Start is inclusive, end exclusive; the browser converts local time to UTC. A positive range of at most 30 elapsed days is required. All supplied metadata filters (event ID, asset ID, collector ID, channel, provider, computer and event level) combine with AND. String metadata filters use whole-value matching. The event level is the recorded numeric event level, not detection severity.

Select a preset (failed/successful logons, account creation/deletion, audit log clearing, TCP observations, IDS observations, DNS queries, file hash observations) to populate channel, provider and event ID; the preset is an editable shortcut, not a detection conclusion.

Optional Search value searches *literal stored values* within a selected group. Contains matches a substring; Exact matches a whole value. Wildcards, SQL, regex and arbitrary JSON paths are not supported. Percent, underscore and the escape character are ordinary literal characters. Matching is case-insensitive through database lowercase comparison; Unicode/accents can vary with database collation. IP search compares recorded strings, not canonicalized network addresses, and does not infer source or destination.

| Scope | Searchable fields |
| --- | --- |
| Metadata | Computer, channel, provider |
| Account/domain | TargetUserName, SubjectUserName, TargetDomainName, SubjectDomainName |
| Recorded IP | IpAddress, SourceAddress, DestAddress, LocalAddress, RemoteAddress, src_ip, dest_ip, SourceIp, SourceIPAddress, ClientAddress |
| DNS | QueryName |
| File | FileName, Sha256 |
| Process | ProcessName, NewProcessName, ParentProcessName, Image, OwningProcess |
| IDS | signature |
| All supported fields | All of the above |

Other event data remains available in the escaped Review event dialog; arbitrary raw JSON is not searched. File observations are not evidence of execution or maliciousness. An empty search is not proof that an activity did not occur.

## API and performance

Authenticated admin, analyst and viewer roles can POST `/api/v1/events/hunt`. POST keeps search values out of query-string URLs; the endpoint is read-only. Example isolated query body: `{"start_utc":"2026-12-23T00:00:00Z","end_utc":"2026-12-24T00:00:00Z","event_id":4625,"channel":"Security","provider":"Microsoft-Windows-Security-Auditing","limit":25}`.

The response contains normalized UTC boundaries, up to 25 events by default (maximum 100), a page cursor and a nullable next cursor. Results are ordered by event time descending, then database row ID descending. Cursors bind the normalized search definition and hold the first request's maximum stored ID. Subsequent pages, including returning to page one, exclude IDs above that watermark. This is not a transactional snapshot across requests (late commits with lower IDs or concurrent deletions can still affect results). Starting a new search/Refresh re-evaluates ranges and captures a new watermark. The UI shows the size of the current page, not an expensive global count.

Time bounds use existing event-time indexes; the query uses bound parameters and allowlisted JSON string expressions. The MySQL statement requests a 5-second execution-time limit via optimizer hint where supported. A large keyword search may still require scanning the selected range; narrow filters/time if needed. No new database indexes, dependencies, migration or system configuration. Alembic head remains 0012.

## Verification

Automated tests use isolated collector-authenticated ingestion, role checks, exact time boundaries and timezone conversion, combined filters, scoped and hostile literal search values, cursor order, watermark, validation failures, legacy event compatibility and unchanged raw/rollup counts and alert state. Frontend tests exercise preset definitions, time conversion, filtering, result rendering and safe evidence display. SQL compilation verifies the MySQL JSON expressions and literal bound patterns. Live MySQL and browser verification are required in the deployed environment.

For live verification use a 7-day range and existing stored records. Select User account created (4720) or User account deleted (4726) and Search events; review evidence and confirm channel, provider and event ID. Try a computer or account value observed in a real matching record and an impossible filter to check the empty state. Reset and browse Next/Previous if enough records exist. No new synthetic events should be injected into the live database just for verification. Compare raw and aggregate counts and alert versions before/after if collectors are stopped; if collectors are active, counts can legitimately grow.
