"""Isolated source-IP pipeline check. No real logon, MySQL writes or network probes."""
import json
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.detection import PROVIDER, scan
from app.models import SecurityEvent


FRONTEND = Path(__file__).resolve().parents[2] / "frontend"

VERIFY_EXPORT = r"""
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { lookup } from './network.mjs';
import { createAlertPdf } from './public/report.mjs';

const { alert, evidence, expected } = JSON.parse(fs.readFileSync(0, 'utf8'));
const ip = alert.origin.ip;
const result = lookup(ip);
assert.equal(ip, expected.ip);
assert.equal(result.normalized, expected.ip);
assert.equal(result.scope, expected.scope);
assert.equal(result.cc, expected.cc);
const country = result.cc
  ? new Intl.DisplayNames(['en'], { type: 'region' }).of(result.cc)
  : null;
const pdf = Buffer.from(createAlertPdf({
  alert, evidence, history: [],
  operator: { full_name: 'Isolated test analyst' },
  location: { scope: result.scope, country },
  demo: true
})).toString('ascii');
assert.ok(pdf.startsWith('%PDF-1.4'));
assert.ok(pdf.includes(expected.ip));
assert.ok(pdf.includes(expected.label));
console.log(JSON.stringify({ ip, scope: result.scope, country, pdf: 'PASS' }));
"""


@pytest.mark.parametrize(
    "recorded_ip, ip, scope, cc, label",
    [
        ("::ffff:192.168.52.128", "192.168.52.128", "Private", None,
         "Private network"),
        ("8.8.8.8", "8.8.8.8", "Public", "US", "United States"),
    ],
    ids=["private-source", "public-country-estimate"],
)
def test_source_ip_detection_lookup_pdf(
    soc_api, collector_factory, headers_for, recorded_ip, ip, scope, cc, label
):
    client, engine = soc_api
    # Abort before inserting any fixture if the test DB is not isolated SQLite.
    assert engine.dialect.name == "sqlite"
    assert FRONTEND.is_dir()
    collector = collector_factory()[0]["collector"]
    start = datetime(2026, 1, 1)
    now = start + timedelta(minutes=1)
    with Session(engine) as db, db.begin():
        for i in range(1, 6):
            db.add(SecurityEvent(
                collector_id=collector["id"], event_id=4625,
                record_id=i, event_time=start + timedelta(seconds=i),
                received_at=now, computer="TEST-ENDPOINT", channel="Security",
                level=0, provider=PROVIDER, fingerprint=f"{i:064x}",
                event_data={"TargetUserName": "isolated_fixture",
                            "LogonType": "3", "IpAddress": recorded_ip},
            ))
        db.flush()
        assert scan(db, now=now)["created"] == 1
    headers = headers_for("analyst")
    route = "/api/v1/alerts"
    queue = client.get(route, headers=headers)
    assert queue.status_code == 200
    matches = [a for a in queue.json() if a["rule_id"] == "CNX-001"]
    assert len(matches) == 1
    alert = matches[0]
    assert alert["source_ip"] == ip
    assert alert["origin"]["ip"] == ip
    assert alert["origin"]["basis"] == "rule"
    details = client.get(f"{route}/{alert['id']}", headers=headers)
    assert details.status_code == 200
    assert details.json()["origin"] == alert["origin"]
    evidence = client.get(f"{route}/{alert['id']}/evidence", headers=headers)
    assert evidence.status_code == 200
    assert len(evidence.json()["events"]) == 5
    assert not evidence.json()["missing_ids"]

    payload = {"alert": details.json(), "evidence": evidence.json(),
               "expected": {"ip": ip, "scope": scope, "cc": cc, "label": label}}
    result = subprocess.run(
        ["node", "--input-type=module", "-e", VERIFY_EXPORT],
        input=json.dumps(payload), encoding="utf-8", capture_output=True,
        cwd=FRONTEND, timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    print(result.stdout.strip())
