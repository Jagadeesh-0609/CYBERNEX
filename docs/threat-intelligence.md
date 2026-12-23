# Threat intelligence (local IOC matching)

## Scope

The CYBERNEX console now supports exact IP and DNS-domain indicators of
compromise (IOCs) supplied by an authorized operator. No external requests,
reputation API key, DNS resolution, OS configuration change, audit policy
change, or blocking is performed. A watchlist entry is a review lead,
not independently verified maliciousness. A negative local lookup does not
establish safety.

- Admin: create or import reviewed indicators, view provenance, deactivate or
  reactivate. Analyst and Viewer: read-only watchlist and exact lookup.
- Each entry has normalized value, source/provenance, operator-supplied confidence
  (low/medium/high), optional internal note, creator, latest changer, state,
  activation time and optimistic version. Provenance is immutable; duplicate
  imports skip existing entries, including inactive ones. An existing entry can
  be reactivated. State changes retain the latest changer, not a full historical
  audit log.
- A reviewed third-party or internal feed can be converted to a JSON array and
  imported locally (1–100 entries per batch). There is no automatic provider
  synchronization, reputation verdict, STIX/TAXII or hash matching. Never put
  tokens or passwords in source/notes. Check feed permission before using or
  redistributing it.

The Threat intelligence tab supports add, batch import, exact lookup, and details.
For example, to validate the UI without contacting any endpoint, import:
```json
[
  {"kind":"ip","value":"192.0.2.45","source":"Authorized UI validation (not malicious)","confidence":"low"},
  {"kind":"domain","value":"example.invalid","source":"Authorized UI validation (not malicious)","confidence":"low"}
]
```
These are documentation/test values, not actual threat intel. Look them up in
the tab or inspect the IP using the top bar. Deactivate both afterward. Do not
attempt to connect to them or insert fake events into live MySQL to make alerts.

## Detection rule CNX-008

The existing single detection worker evaluates currently active indicators
against the latest hour of event time, only for events observed at or after
the indicator's activation. Future events and older events are not matched.
A late event within this window is eligible; an event arriving beyond this
window can be missed. A reactivated indicator starts a new matching period.
Only exact normalized IP or ASCII DNS domain values are supported (including
already-encoded IDNA names); IPv4-mapped IPv6 addresses normalize to IPv4.
Wildcards, CIDR, URLs, loopback, unspecified and multicast addresses are not
accepted as indicators. A domain does not implicitly match its subdomains.

Eligible fields and source semantics:

| Event | Matched evidence |
|---|---|
| Windows Security 4624/4625 | Recorded IpAddress (logon source) |
| Windows Security 5152/5156/5157 | Recorded SourceAddress and DestAddress |
| CYBERNEX TCP 65000 | RemoteAddress, never presumed to be the source or initiator |
| DNS Client Operational 3008 | QueryName; no inferred IP |
| Imported Suricata EVE 65001 | Recorded src_ip and dest_ip |

Only the registered event channel/provider/type combinations are considered.
An alert's severity starts at the highest matched operator confidence, not a
confirmed attack risk rating. Repeated observations with the same indicator/
field set on the same asset in a fixed 15-minute UTC bucket are grouped into
one alert; replay of an already-triggered event is also suppressed. Multiple
distinct matching fields on the same event are preserved in a single snapshot.
The alert's source uses only the documented source field, not a TCP remote
endpoint or the monitored asset's inventory address.

The immutable match snapshot retains indicator ID, value, field/role, source,
confidence and activation time at detection. It stays with the alert when an
indicator is deactivated. Review the linked event and the snapshot in the
alert detail and PDF report. The existing alert lifecycle, analytics and
incident linking continue to work. Match evidence is not a verdict, nor does
it claim any mitigation has occurred. Existing network observations expose
direct trigger alert links; the ordinary near-time IP correlation remains
unchanged. DNS visibility and remote endpoint sampling depend on telemetry
already available under the existing collector configuration.

## Database and local validation

Back up the existing schema/data outside the repository, stop application
processes before applying Alembic 0008 (previous head 0007), and restart them
afterward. Migration adds `threat_indicators` and `threat_matches` only.
No existing data is dropped on upgrade. Keep existing migration/application
credentials and permissions; investigate any migration or access error without
opening network ports or changing OS policy. A downgrade drops the new tables
and loses their records; do not use it as a casual rollback.

```powershell
Set-Location E:\CYBERNEX\backend
.\.venv\Scripts\python.exe -m pytest tests/test_threat_intelligence.py -v
.\.venv\Scripts\python.exe -m pytest tests -q
Set-Location E:\CYBERNEX
node --test .\frontend\network.test.mjs .\frontend\report.test.mjs
```

The isolated suite validates exact matching, normalization, authorization,
duplicate suppression, timing, scope, immutable snapshots, and additive
migration. Frontend tests cover the PDF snapshot; an isolated browser smoke
test exercised admin add/lookup/deactivate, viewer read-only, alert review,
IP inspection and PDF export. No live malicious traffic or real threat feed
has been asserted. With no active indicator or relevant observed event,
CNX-008 reporting zero created alerts is expected.
