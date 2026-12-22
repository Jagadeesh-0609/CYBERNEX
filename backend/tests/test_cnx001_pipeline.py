"""CNX-001 integration test. Uses the existing isolated soc_api SQLite fixture."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection import scan
from app.models import SecurityEvent
from app.models.alert import DetectionAlert


def test_cnx001_ingestion_to_alert_and_replay(
    soc_api, collector_factory, event_factory, headers_for
):
    client, engine = soc_api
    assert engine.dialect.name == "sqlite"
    assert engine.url.database in (None, "", ":memory:")
    registration, key_headers = collector_factory()
    collector = registration["collector"]
    asset_id = collector["asset_id"]
    reader = headers_for("analyst")
    start = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    clock = (start + timedelta(minutes=6)).replace(tzinfo=None)
    events = [
        event_factory(
            record_id=8000 + n,
            computer="test-endpoint-1",
            event_id=4625,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            event_time=(start + timedelta(minutes=n)).isoformat(),
            event_data={
                "TargetUserName": "lab-user",
                "TargetDomainName": "LAB",
                "IpAddress": "192.0.2.45",
                "LogonType": "3",
            },
        )
        for n in range(5)
    ]

    def submit(batch, expected):
        response = client.post(
            "/api/v1/events/batch", headers=key_headers, json={"events": batch}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["collector_id"] == collector["id"]
        assert (data["accepted"], data["duplicates"]) == expected

    def detect(expected):
        with Session(engine) as db, db.begin():
            stats = scan(db, now=clock)
        assert stats == {"scanned": expected[0], "skipped": 0, "created": expected[1]}

    def alerts():
        response = client.get(
            "/api/v1/alerts", params={"asset_id": asset_id}, headers=reader
        )
        assert response.status_code == 200
        return response.json()

    submit(events[:4], (4, 0))
    detect((4, 0))
    assert alerts() == []

    submit(events[4:], (1, 0))
    detect((5, 1))
    alert, = alerts()
    assert alert["asset_id"] == asset_id
    assert alert["rule_id"] == "CNX-001"
    assert alert["severity"] == "medium"
    assert alert["target"] == "lab-user"
    assert alert["source_ip"] == "192.0.2.45"
    assert datetime.fromisoformat(alert["first_at"]) == start
    assert datetime.fromisoformat(alert["triggered_at"]) == start + timedelta(minutes=4)

    submit(events, (0, 5))
    detect((5, 0))
    assert alerts() == [alert]
    with Session(engine) as db:
        records = db.scalars(select(SecurityEvent).order_by(SecurityEvent.event_time)).all()
        assert [r.record_id for r in records] == list(range(8000, 8005))
        assert alert["evidence_ids"] == [r.id for r in records]
        stored = db.scalars(select(DetectionAlert)).one()
        assert stored.id == alert["id"]
        assert stored.trigger_id == records[-1].id
