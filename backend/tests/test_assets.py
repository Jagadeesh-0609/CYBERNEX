"""Asset registration, authorization, validation and listing tests."""

import pytest
from sqlalchemy.orm import Session

from app.models import Asset


def test_register_asset(soc_api, asset_factory):
    _, engine = soc_api
    asset = asset_factory(
        hostname="  test-windows  ",
        ip_address="192.0.2.10",
        description="Test workstation",
    )

    assert asset["hostname"] == "test-windows"
    assert asset["os_family"] == "windows"
    assert asset["ip_address"] == "192.0.2.10"
    assert asset["is_active"] is True

    with Session(engine) as db:
        stored = db.get(Asset, asset["id"])
        assert stored is not None
        assert stored.hostname == "test-windows"
        assert stored.ip_address == "192.0.2.10"


def test_asset_without_ip(asset_factory):
    asset = asset_factory(ip_address=None)
    assert asset["ip_address"] is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"ip_address": "null"},
        {"ip_address": "not-an-ip"},
        {"os_family": "unsupported"},
        {"hostname": ""},
        {"hostname": " "},
        {"hostname": "a" * 256},
    ],
)
def test_invalid_asset_rejected(soc_api, headers_for, overrides):
    client, _ = soc_api
    payload = {"hostname": "test-endpoint", "os_family": "windows"}
    payload.update(overrides)
    response = client.post(
        "/api/v1/assets", headers=headers_for(), json=payload
    )
    assert response.status_code == 422


def test_asset_registration_requires_login(soc_api):
    client, _ = soc_api
    response = client.post(
        "/api/v1/assets",
        json={"hostname": "test-endpoint", "os_family": "windows"},
    )
    assert response.status_code == 401


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_only_admin_can_register_asset(soc_api, headers_for, role):
    client, _ = soc_api
    response = client.post(
        "/api/v1/assets",
        headers=headers_for(role),
        json={"hostname": "test-endpoint", "os_family": "windows"},
    )
    assert response.status_code == 403


@pytest.mark.parametrize("role", ["admin", "analyst", "viewer"])
def test_authorized_roles_can_list_assets(
    soc_api, headers_for, asset_factory, role
):
    client, _ = soc_api
    created = asset_factory()
    response = client.get("/api/v1/assets", headers=headers_for(role))
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == [created["id"]]


def test_asset_list_requires_login(soc_api):
    client, _ = soc_api
    assert client.get("/api/v1/assets").status_code == 401


def test_asset_pagination(soc_api, headers_for, asset_factory):
    client, _ = soc_api
    first = asset_factory(hostname="test-one")
    second = asset_factory(hostname="test-two")

    response = client.get(
        "/api/v1/assets",
        headers=headers_for(),
        params={"offset": 1, "limit": 1},
    )
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == [second["id"]]
    assert first["id"] != second["id"]
