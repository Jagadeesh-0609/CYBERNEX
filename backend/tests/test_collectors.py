"""Collector credential lifecycle, authorization and heartbeat tests."""

import hashlib
import re
from datetime import timedelta

import pytest
from sqlalchemy.orm import Session

from app.models import Asset, Collector
from app.models.identity import utc_now


def test_collector_registration_and_hashed_key(soc_api, headers_for, asset_factory):
    client, engine = soc_api
    asset = asset_factory()
    response = client.post(
        "/api/v1/collectors",
        headers=headers_for(),
        json={"asset_id": asset["id"], "name": "test-collector"},
    )
    assert response.status_code == 201
    assert "no-store" in response.headers["cache-control"].lower()

    data = response.json()
    collector = data["collector"]
    key = data["api_key"]

    assert re.fullmatch(r"cnx_[A-Za-z0-9_-]{43}", key)
    assert collector["asset_id"] == asset["id"]
    assert collector["status"] == "never_seen"
    assert collector["is_active"] is True

    with Session(engine) as db:
        stored = db.get(Collector, collector["id"])
        assert stored is not None
        assert stored.token_hash != key
        assert stored.token_hash == hashlib.sha256(key.encode("utf-8")).hexdigest()


def test_collector_registration_unknown_asset(soc_api, headers_for):
    client, _ = soc_api
    response = client.post(
        "/api/v1/collectors",
        headers=headers_for(),
        json={"asset_id": 999999, "name": "test-collector"},
    )
    assert response.status_code == 404


def test_collector_registration_inactive_asset(
    soc_api, headers_for, asset_factory
):
    client, engine = soc_api
    asset = asset_factory()
    with Session(engine) as db:
        db.get(Asset, asset["id"]).is_active = False
        db.commit()

    response = client.post(
        "/api/v1/collectors",
        headers=headers_for(),
        json={"asset_id": asset["id"], "name": "test-collector"},
    )
    assert response.status_code == 404


def test_invalid_collector_name(soc_api, headers_for, asset_factory):
    client, _ = soc_api
    asset = asset_factory()
    response = client.post(
        "/api/v1/collectors",
        headers=headers_for(),
        json={"asset_id": asset["id"], "name": ""},
    )
    assert response.status_code == 422


def test_collector_registration_requires_login(soc_api, asset_factory):
    client, _ = soc_api
    asset = asset_factory()
    response = client.post(
        "/api/v1/collectors",
        json={"asset_id": asset["id"], "name": "test-collector"},
    )
    assert response.status_code == 401


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_only_admin_can_register_collector(
    soc_api, headers_for, asset_factory, role
):
    client, _ = soc_api
    asset = asset_factory()
    response = client.post(
        "/api/v1/collectors",
        headers=headers_for(role),
        json={"asset_id": asset["id"], "name": "test-collector"},
    )
    assert response.status_code == 403


def test_collector_heartbeat(soc_api, collector_factory):
    client, engine = soc_api
    registration, headers = collector_factory()
    collector_id = registration["collector"]["id"]
    response = client.post("/api/v1/collectors/heartbeat", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["id"] == collector_id
    assert data["status"] == "online"
    assert data["last_seen_at"] is not None
    assert "api_key" not in data and "token_hash" not in data

    with Session(engine) as db:
        assert db.get(Collector, collector_id).last_seen_at is not None


@pytest.mark.parametrize(
    "headers",
    [{}, {"X-CYBERNEX-Collector-Key": "invalid-key"},
     {"X-CYBERNEX-Collector-Key": "cnx_" + "A" * 43}],
)
def test_invalid_or_missing_collector_key(soc_api, headers):
    client, _ = soc_api
    response = client.post("/api/v1/collectors/heartbeat", headers=headers)
    assert response.status_code == 401


def test_revoked_collector_cannot_heartbeat(
    soc_api, headers_for, collector_factory
):
    client, _ = soc_api
    registration, collector_headers = collector_factory()
    collector_id = registration["collector"]["id"]

    revoke = client.post(
        f"/api/v1/collectors/{collector_id}/revoke", headers=headers_for()
    )
    assert revoke.status_code == 200
    assert revoke.json()["is_active"] is False
    assert revoke.json()["status"] == "revoked"
    assert client.post(
        "/api/v1/collectors/heartbeat", headers=collector_headers
    ).status_code == 401


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_non_admin_cannot_revoke_collector(
    soc_api, headers_for, collector_factory, role
):
    client, _ = soc_api
    registration, collector_headers = collector_factory()
    cid = registration["collector"]["id"]
    response = client.post(
        f"/api/v1/collectors/{cid}/revoke", headers=headers_for(role)
    )
    assert response.status_code == 403
    assert client.post(
        "/api/v1/collectors/heartbeat", headers=collector_headers
    ).status_code == 200


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer"])
def test_collector_list_hides_secrets(
    soc_api, headers_for, collector_factory, role
):
    client, _ = soc_api
    registration, _ = collector_factory()

    response = client.get("/api/v1/collectors", headers=headers_for(role))
    assert response.status_code == 200
    assert len(response.json()) == 1
    collector = response.json()[0]
    assert collector["id"] == registration["collector"]["id"]
    assert "api_key" not in collector
    assert "token_hash" not in collector
    assert registration["api_key"] not in response.text


def test_collector_list_requires_login(soc_api):
    client, _ = soc_api
    assert client.get("/api/v1/collectors").status_code == 401


def test_stale_collector_status(soc_api, headers_for, collector_factory):
    client, engine = soc_api
    registration, _ = collector_factory()
    cid = registration["collector"]["id"]
    with Session(engine) as db:
        db.get(Collector, cid).last_seen_at = utc_now() - timedelta(seconds=121)
        db.commit()

    response = client.get("/api/v1/collectors", headers=headers_for())
    assert response.status_code == 200
    assert response.json()[0]["status"] == "stale"
