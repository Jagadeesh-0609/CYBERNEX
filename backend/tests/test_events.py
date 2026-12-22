"""Ingestion, fingerprinting, authorization, filters and pagination tests."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.events import EventCreate, make_fingerprint
from app.models import Collector, SecurityEvent


BATCH = "/api/v1/events/batch"
EVENTS = "/api/v1/events"


def ingest(client, headers, events):
    return client.post(BATCH, headers=headers, json={"events": events})


def test_ingestion_persists_event_and_updates_heartbeat(
    soc_api, collector_factory, event_factory
):
    client, engine = soc_api
    registration, headers = collector_factory()
    event = event_factory(record_id=101)
    response = ingest(client, headers, [event])

    assert response.status_code == 200
    data = response.json()
    cid = registration["collector"]["id"]
    assert data["accepted"] == 1
    assert data["duplicates"] == 0
    assert data["collector_id"] == cid

    with Session(engine) as db:
        stored = db.scalars(select(SecurityEvent)).all()
        assert len(stored) == 1
        assert stored[0].collector_id == cid
        assert stored[0].record_id == 101
        assert stored[0].event_id == event["event_id"]
        assert stored[0].event_data == event["event_data"]
        assert stored[0].fingerprint == make_fingerprint(
            EventCreate.model_validate(event)
        )
        assert db.get(Collector, cid).last_seen_at is not None


def test_replayed_batch_is_deduplicated(
    soc_api, collector_factory, event_factory
):
    client, engine = soc_api
    _, headers = collector_factory()
    events = [event_factory(record_id=i) for i in (1, 2, 3)]

    first = ingest(client, headers, events)
    replay = ingest(client, headers, events)
    assert first.status_code == replay.status_code == 200
    assert first.json()["accepted"] == 3
    assert first.json()["duplicates"] == 0
    assert replay.json()["accepted"] == 0
    assert replay.json()["duplicates"] == 3

    with Session(engine) as db:
        assert len(db.scalars(select(SecurityEvent)).all()) == 3


def test_duplicates_within_same_batch(
    soc_api, collector_factory, event_factory
):
    client, _ = soc_api
    _, headers = collector_factory()
    event = event_factory()
    response = ingest(client, headers, [event, event, event_factory(2)])
    assert response.status_code == 200
    assert response.json()["accepted"] == 2
    assert response.json()["duplicates"] == 1


def test_mixed_new_and_replayed_events(
    soc_api, collector_factory, event_factory
):
    client, _ = soc_api
    _, headers = collector_factory()
    first = event_factory(1)
    assert ingest(client, headers, [first]).status_code == 200
    response = ingest(client, headers, [first, event_factory(2)])
    assert response.status_code == 200
    assert response.json()["accepted"] == 1
    assert response.json()["duplicates"] == 1


def test_deduplication_is_scoped_to_collector(
    soc_api, collector_factory, event_factory, asset_factory
):
    client, engine = soc_api
    asset_id = asset_factory()["id"]
    _, first_headers = collector_factory(asset_id, "collector-one")
    _, second_headers = collector_factory(asset_id, "collector-two")
    event = event_factory()

    for headers in (first_headers, second_headers):
        response = ingest(client, headers, [event])
        assert response.status_code == 200
        assert response.json()["accepted"] == 1
        assert response.json()["duplicates"] == 0

    with Session(engine) as db:
        assert len(db.scalars(select(SecurityEvent)).all()) == 2


@pytest.mark.parametrize(
    "headers",
    [{}, {"X-CYBERNEX-Collector-Key": "invalid-key"},
     {"X-CYBERNEX-Collector-Key": "cnx_" + "A" * 43}],
)
def test_ingestion_requires_valid_collector(
    soc_api, event_factory, headers
):
    client, engine = soc_api
    response = ingest(client, headers, [event_factory()])
    assert response.status_code == 401
    with Session(engine) as db:
        assert db.scalars(select(SecurityEvent)).all() == []


def test_user_jwt_cannot_ingest(soc_api, headers_for, event_factory):
    client, _ = soc_api
    response = ingest(client, headers_for(), [event_factory()])
    assert response.status_code == 401


def test_revoked_collector_cannot_ingest(
    soc_api, headers_for, collector_factory, event_factory
):
    client, engine = soc_api
    registration, headers = collector_factory()
    cid = registration["collector"]["id"]
    revoke = client.post(
        f"/api/v1/collectors/{cid}/revoke", headers=headers_for()
    )
    assert revoke.status_code == 200
    assert ingest(client, headers, [event_factory()]).status_code == 401

    with Session(engine) as db:
        assert db.scalars(select(SecurityEvent)).all() == []


@pytest.mark.parametrize("size", [0, 51])
def test_invalid_batch_size(soc_api, collector_factory, event_factory, size):
    client, engine = soc_api
    _, headers = collector_factory()
    response = ingest(client, headers, [event_factory(i) for i in range(size)])
    assert response.status_code == 422
    with Session(engine) as db:
        assert db.scalars(select(SecurityEvent)).all() == []


def test_maximum_valid_batch(soc_api, collector_factory, event_factory):
    client, _ = soc_api
    _, headers = collector_factory()
    response = ingest(client, headers, [event_factory(i) for i in range(50)])
    assert response.status_code == 200
    assert response.json()["accepted"] == 50
    assert response.json()["duplicates"] == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"event_id": -1},
        {"event_id": 65536},
        {"record_id": -1},
        {"record_id": 9223372036854775808},
        {"channel": ""},
        {"provider": ""},
        {"computer": ""},
        {"level": 256},
        {"event_time": "2026-12-22T10:00:00"},
        {"event_time": "invalid"},
        {"event_data": {"key": "a" * 1025}},
        {"event_data": {"a" * 129: "value"}},
        {"event_data": {str(i): "value" for i in range(65)}},
    ],
)
def test_invalid_event_is_rejected_atomically(
    soc_api, collector_factory, event_factory, overrides
):
    client, engine = soc_api
    _, headers = collector_factory()
    malformed = event_factory(2)
    malformed.update(overrides)
    response = ingest(client, headers, [event_factory(1), malformed])
    # A malformed record must not allow the valid record to be inserted.
    assert response.status_code == 422
    with Session(engine) as db:
        assert db.scalars(select(SecurityEvent)).all() == []


def test_fingerprint_normalizes_case_and_timezone(event_factory):
    original = EventCreate.model_validate(
        event_factory(event_time="2026-12-22T10:00:00Z")
    )
    equivalent = EventCreate.model_validate(
        event_factory(
            computer="TEST-ENDPOINT",
            channel="security",
            provider="MICROSOFT-WINDOWS-SECURITY-AUDITING",
            event_time="2026-12-22T15:30:00+05:30",
        )
    )
    assert make_fingerprint(original) == make_fingerprint(equivalent)
    assert len(make_fingerprint(original)) == 64


def test_fingerprint_distinguishes_records(event_factory):
    one = EventCreate.model_validate(event_factory(1))
    two = EventCreate.model_validate(event_factory(2))
    assert make_fingerprint(one) != make_fingerprint(two)


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer"])
def test_human_roles_can_read_events(
    soc_api, headers_for, collector_factory, event_factory, role
):
    client, _ = soc_api
    registration, headers = collector_factory()
    assert ingest(client, headers, [event_factory()]).status_code == 200
    response = client.get(EVENTS, headers=headers_for(role))
    assert response.status_code == 200
    assert len(response.json()) == 1
    event = response.json()[0]
    assert event["asset_id"] == registration["collector"]["asset_id"]
    assert event["event_id"] == 4625
    assert "fingerprint" not in event
    assert "api_key" not in event


def test_event_read_requires_user_authentication(soc_api, collector_factory):
    client, _ = soc_api
    _, collector_headers = collector_factory()
    assert client.get(EVENTS).status_code == 401
    assert client.get(EVENTS, headers=collector_headers).status_code == 401


def test_event_filtering_by_asset_channel_and_id(
    soc_api, headers_for, collector_factory, event_factory
):
    client, _ = soc_api
    first, one = collector_factory(name="first")
    second, two = collector_factory(name="second")
    assert ingest(
        client, one,
        [event_factory(1), event_factory(2, event_id=4624),
         event_factory(3, channel="System", event_id=4625)],
    ).status_code == 200
    assert ingest(client, two, [event_factory(4)]).status_code == 200

    response = client.get(
        EVENTS,
        headers=headers_for(),
        params={
            "asset_id": first["collector"]["asset_id"],
            "channel": "Security",
            "event_id": 4625,
        },
    )
    assert response.status_code == 200
    rows = response.json()
    assert len(rows) == 1
    assert rows[0]["asset_id"] == first["collector"]["asset_id"]
    assert rows[0]["record_id"] == 1
    assert second["collector"]["asset_id"] != rows[0]["asset_id"]


def test_event_ordering_and_pagination(
    soc_api, headers_for, collector_factory, event_factory
):
    client, _ = soc_api
    _, headers = collector_factory()
    now = datetime.now(timezone.utc)
    events = [
        event_factory(i, event_time=(now + timedelta(seconds=i)).isoformat())
        for i in (1, 3, 2)
    ]
    assert ingest(client, headers, events).status_code == 200
    response = client.get(
        EVENTS, headers=headers_for(), params={"offset": 1, "limit": 1}
    )
    assert response.status_code == 200
    assert [row["record_id"] for row in response.json()] == [2]


@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 101}, {"offset": -1}])
def test_invalid_event_pagination(soc_api, headers_for, params):
    client, _ = soc_api
    response = client.get(EVENTS, headers=headers_for(), params=params)
    assert response.status_code == 422
