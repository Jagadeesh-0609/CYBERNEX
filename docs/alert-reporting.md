# Alert PDF reporting

Open Alerts, select an alert's Details (or Review in the live feed), then select Download PDF report. The PDF is saved by the browser as CYBERNEX_Alert_<id>_v<version>.pdf. Use a completed investigation for an escalation report when possible. This is a per-alert report, not a bulk incident register.

The export retrieves the current alert, evidence references and complete versioned analyst history through existing authenticated endpoints. If the alert changes or history is incomplete, retry; no stale or partial history is silently exported. Up to 10,100 actions are supported; larger histories are refused. The existing viewer/analyst/admin alert-read permissions apply. Actor names are resolved where allowed, otherwise IDs are shown.

The report includes severity, status, classification, target, monitored host, available origin and country/scope, rule-derived potential attack type, timing in UTC, Windows event type and record ID, evidence availability, recorded analyst observations and action history, and potential mitigation recommendations for all six existing rules. The PDF does not infer malicious intent, invent a source location, or claim mitigation has been performed. IP country information is provided by the existing local DB-IP dataset and is approximate. Local/private addresses receive scope labels, not invented countries.

No raw event payloads or tokens are exported. Review analyst notes and identifiers before sending the confidential PDF to approved recipients. The report is not digitally signed or encrypted. The small built-in PDF renderer uses English/ASCII text and standard fonts; unsupported characters are explicitly represented with [U+...] code points. The dashboard's full original notes remain available.

No MySQL migration, Python package, Node package, firewall, collector, detection worker or system configuration change is needed. The installer only updates the documented frontend files and adds this documentation and a Node test file. Existing modified versions are rejected rather than overwritten. It saves the previous files in a unique sibling CYBERNEX_BACKUPS folder.

After stopping only the Node dashboard, install the upgrade, then run:
```powershell
node --test .\frontend\report.test.mjs
node --test .\frontend\network.test.mjs
node .\frontend\server.mjs
```
Open an alert, download a report and inspect the PDF. If the installer stops due to a mismatch, do not overwrite local changes. To roll back, stop Node, restore the files marked restore in the installer backup and remove only the files marked new in changes.txt.
