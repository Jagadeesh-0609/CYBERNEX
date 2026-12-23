# Dashboard presentation refinements

This patch keeps the existing Atlas dashboard, offline location lookup, detection engine, alert lifecycle and PDF export. No database or service configuration changes.

- Alert queue shows the detection rule ID and descriptive title, source IP and explicit country estimate or private network classification.
- Alert review panel is wider, with status/severity, classification and owner, separate event and detection times, evidence labels and readable investigation timeline. Source provenance and missing evidence references remain explicit.
- Response metrics show compact durations with exact seconds in hover tooltips.
- High and critical alerts are visually distinct.

Existing role checks, API calls, actions, report content and source IP resolution are preserved. The rule titles reuse the report catalog. Browser verification should be done after installation with both alert statuses and the Analytics page, including responsive resizing and both themes.

Stop only the Node frontend. Run the provided installer from an extracted folder outside the repository. It validates known source versions and creates an external backup before changing files. Run the existing report and network tests, restart Node, and review the alert details and PDF download. If the installer rejects modified local files, do not overwrite them. Roll back by restoring files marked restore and removing the new files listed in the installer backup's changes.txt.
