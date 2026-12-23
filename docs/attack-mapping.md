# Enterprise MITRE ATT&CK rule associations

CYBERNEX mapping revision `CNX-ATTACK-1`; Enterprise ATT&CK **v20.1**.
This is a curated local rule catalogue, not a live ATT&CK data feed or a technique
classifier. No new database migration, API key, external data submission, collector
change, or operating-system setting is required. Database revision 0009 remains head.

## Associations

| Rule | Association | Technique | Selected tactic |
| --- | --- | --- | --- |
| CNX-001 | Candidate | T1110.001 Password Guessing | Credential Access |
| CNX-002 | Candidate | T1110.001 Password Guessing | Credential Access |
| CNX-002 | Context only | T1078 Valid Accounts | Initial Access |
| CNX-003 | Candidate | T1136 Create Account | Persistence |
| CNX-004 | Candidate | T1531 Account Access Removal | Impact |
| CNX-005 | Context only | T1531 Account Access Removal | Impact |
| CNX-006 | Candidate | T1685.005 Clear Windows Event Logs | Defense Impairment |
| CNX-007 | Unmapped | Generic IDS alert | None |
| CNX-008 | Unmapped | Generic IOC match | None |

Candidates are rule-level behavioral associations requiring investigation; they do
not assert intent, adversary presence or compromise. Context-only associations
are weaker review prompts. CNX-002 successful authentication does not establish
initial access or any other attacker objective. CNX-003 uses the parent technique
because the rule does not distinguish local and domain accounts. CNX-005 lockout
alone does not demonstrate intentional deprivation. CNX-007 requires a reviewed
signature-specific mapping before a technique can be assigned. CNX-008 IP, domain
and hash matches do not establish techniques or file execution. Unknown rules
remain unmapped.

ATT&CK v20 changed Windows event-log clearance to T1685.005 under Defense
Impairment; the older T1070.001 mapping is not used here.

## API and UI

- `GET /api/v1/alerts/{id}` includes `attack`, a versioned read-time rule association
  with zero or more technique records, rationale and expected-trigger check.
  For mapped rules, the referenced trigger must be in the alert evidence IDs and
  belong to the same asset; the event ID, channel and provider must agree with
  the rule. This checks the trigger metadata only, not the full correlated
  sequence, integrity of original collection, or malicious intent.
- `GET /api/v1/analytics/attack?hours=24` accepts 1–720 hours. Uses
  `detected_at` in the half-open rolling UTC window; aggregates alert counts
  by rule with one grouped query. Candidate, context-only and unmapped alert
  totals are mutually exclusive; a candidate rule with an additional context
  association is counted once in candidate totals. Tactic counts include each
  associated rule once per tactic, but may overlap between tactics.
- Admin, analyst and viewer can read both endpoints; unauthenticated requests
  are rejected. No write endpoint or change in role privileges.
- ATT&CK coverage (Insights) shows all 15 Enterprise tactics and the eight
  known rules, plus any uncatalogued rules observed in the period. These counts
  describe registered rules, not a percentage of all ATT&CK techniques or
  independently validated detection effectiveness.
- Alert details and local PDF exports include the current mapping version,
  rationale, association and trigger check. PDF reports remain read-only.
  Existing alert status, analyst classification and evidence history are unchanged.
  Mappings are calculated from the catalogue at review/export time, including
  historical alerts. No immutable detection-time ATT&CK snapshot exists.

## Reproduce validation

1. Run `python -m pytest tests/test_attack.py -v`, then the entire backend suite.
2. Run `node --test frontend/network.test.mjs frontend/report.test.mjs`.
3. Restart the existing backend and frontend.
4. Inspect the existing CNX-003 account creation and CNX-004 deletion alerts;
   verify their technique/tactic and rationale. The controlled authorized test
   is not a malicious incident.
5. Inspect the existing CNX-008 SHA-256 alert. It must remain unmapped, with
   existing file evidence and cached external reputation unchanged.
6. Open ATT&CK coverage, choose a period containing existing alerts, and verify
   the totals and all 15 tactic rows. A tactic with no associations is expected.
7. Export an existing mapped alert PDF; verify the version and technique.
   Verify the viewer can read results without gaining administrative actions.
   Do not clear Windows logs or create attacks to test the mapping.

## Reference catalogue

- https://attack.mitre.org/resources/versions/
- https://attack.mitre.org/tactics/enterprise/
- https://attack.mitre.org/techniques/T1110/001/
- https://attack.mitre.org/techniques/T1078/
- https://attack.mitre.org/techniques/T1136/
- https://attack.mitre.org/techniques/T1531/
- https://attack.mitre.org/techniques/T1685/005/

Production-scale performance validation remains a separate milestone.
