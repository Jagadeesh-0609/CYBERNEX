# CYBERNEX v1.0.0 — local SOC milestone

Prepared 23 December 2026. Version tag and release are proposed; publish only after the final pull request is reviewed and merged.

## Included

- Windows collection and event storage with authentication, collector heartbeat and deduplication.
- Six detection rules for failed/successful authentication correlation, account creation/deletion/lockout and audit-log clearance.
- Versioned analyst workflow, supporting evidence and audit history.
- Security analytics, event trends, coverage, severity, MTTA/MTTR and analyst actions.
- Interactive endpoint map and registered topology; light/dark dashboard.
- Source attribution from matching evidence and offline country/scope labels.
- Single-alert confidential PDF snapshot with recommended mitigation and analyst history.
- 226 passing backend and 14 passing frontend test cases in the documented local regression.

## Known limitations

Live remote-origin alert validation is not claimed. Source extraction and geolocation passed isolated integration. IP estimates are country-level and approximate. The map is a configured asset visualization. The full-history detector is intended for a local, single-worker development instance. No penetration test, production load test, automatic response, or enterprise deployment certification is asserted. Existing test-client deprecation warning remains. PDF output uses English-oriented standard fonts; unsupported characters are shown as code points. PDFs are not digitally signed or encrypted.

## Release review

- Verify current branch and review staged files, including new frontend files and third-party license notices.
- Ensure no credential, key, database backup, collector checkpoint, raw log or confidential PDF is staged.
- Verify the regression results and read the validation record.
- Review the root README and original setup reference.
- Open a pull request targeting main and review its changed files.
- After merge and fast-forward sync to local main, tag the reviewed commit as v1.0.0 if the version does not already exist.

The milestone is a functional professional-style educational SOC platform for the verified local workflow, not a claim of unrestricted enterprise readiness.
