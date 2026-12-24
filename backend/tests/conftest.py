"""Isolated API fixtures for CYBERNEX asset, collector and event tests."""

import secrets
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event as sqlalchemy_event
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.auth import get_db
from app.core import login_guard as login_guard_module
from app.core.login_guard import LoginGuard
from app.core.security import hash_password
from app.main import app
from app.models import Base, Role, User


# Test-only password. Never used with a real administrator account.
TEST_SOC_PASSWORD = "CyberNex-SOC-Test-Only-2026"


@pytest.fixture(autouse=True)
def fresh_login_guard(monkeypatch):
    # Each test has an isolated authentication budget, just like its DB.
    guard = LoginGuard()
    monkeypatch.setattr(login_guard_module, "_LOGIN_GUARD", guard)
    return guard


@pytest.fixture(scope="session")
def soc_password_hash():
    return hash_password(TEST_SOC_PASSWORD)


@pytest.fixture
def soc_api(monkeypatch, soc_password_hash):
    """Use a fresh SQLite database per test, never the live MySQL database."""
    monkeypatch.setenv("CYBERNEX_JWT_SECRET", secrets.token_urlsafe(32))
    monkeypatch.delenv("CYBERNEX_DB_PASSWORD", raising=False)

    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @sqlalchemy_event.listens_for(engine, "connect")
    def enable_foreign_keys(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

    previous_override = app.dependency_overrides.get(get_db)
    try:
        Base.metadata.create_all(engine)
        with Session(engine) as db:
            for name in ("admin", "analyst", "viewer"):
                role = Role(name=name, description=f"Test {name} role")
                db.add(role)
                db.flush()
                db.add(
                    User(
                        full_name=f"Test {name.title()}",
                        email=f"{name}@example.com",
                        password_hash=soc_password_hash,
                        role_id=role.id,
                        is_active=True,
                    )
                )
            db.commit()

        def override_get_db():
            with Session(engine) as db:
                yield db

        app.dependency_overrides[get_db] = override_get_db

        with TestClient(app) as client:
            yield client, engine
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_db, None)
        else:
            app.dependency_overrides[get_db] = previous_override
        engine.dispose()


@pytest.fixture
def headers_for(soc_api):
    client, _ = soc_api
    cache = {}

    def get_headers(role="admin"):
        if role not in cache:
            response = client.post(
                "/api/v1/auth/login",
                json={
                    "email": f"{role}@example.com",
                    "password": TEST_SOC_PASSWORD,
                },
            )
            assert response.status_code == 200
            cache[role] = {
                "Authorization": f"Bearer {response.json()['access_token']}"
            }
        return dict(cache[role])

    return get_headers


@pytest.fixture
def asset_factory(soc_api, headers_for):
    client, _ = soc_api

    count = 0

    def create_asset(**overrides):
        nonlocal count
        count += 1
        payload = {
            "hostname": f"test-endpoint-{count}",
            "os_family": "windows",
            "ip_address": None,
            "description": "Isolated test asset",
        }
        payload.update(overrides)
        response = client.post(
            "/api/v1/assets",
            headers=headers_for("admin"),
            json=payload,
        )
        assert response.status_code == 201
        return response.json()

    return create_asset


@pytest.fixture
def collector_factory(soc_api, headers_for, asset_factory):
    client, _ = soc_api

    def create_collector(asset_id=None, name="test-collector"):
        if asset_id is None:
            asset_id = asset_factory()["id"]
        response = client.post(
            "/api/v1/collectors",
            headers=headers_for("admin"),
            json={"asset_id": asset_id, "name": name},
        )
        assert response.status_code == 201
        data = response.json()
        return data, {"X-CYBERNEX-Collector-Key": data["api_key"]}

    return create_collector


@pytest.fixture
def event_factory():
    """Synthetic event payloads for isolated tests, not monitoring data."""
    now = datetime.now(timezone.utc).isoformat()

    def make_event(record_id=1, **overrides):
        payload = {
            "event_id": 4625,
            "record_id": record_id,
            "channel": "Security",
            "provider": "Microsoft-Windows-Security-Auditing",
            "computer": "test-endpoint",
            "level": 0,
            "event_time": now,
            "event_data": {"TargetUserName": "test-user", "LogonType": "3"},
        }
        payload.update(overrides)
        return payload

    return make_event
