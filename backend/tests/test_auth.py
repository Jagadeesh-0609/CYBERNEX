import os
import secrets

from datetime import datetime, timedelta, timezone

import jwt
import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.main import app
from app.models import Base, Role, User
from app.core.auth import (
    JWT_ALGORITHM,
    JWT_AUDIENCE,
    JWT_ISSUER,
    get_db
)
from app.core.security import hash_password


TEST_PASSWORD = "CyberNex-Integration-Test-2026"


@pytest.fixture(scope="module")
def test_password_hash():
    return hash_password(TEST_PASSWORD)


@pytest.fixture
def api(monkeypatch, test_password_hash):

    monkeypatch.setenv(
        "CYBERNEX_JWT_SECRET",
        secrets.token_urlsafe(32)
    )

    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={
            "check_same_thread": False
        },
        poolclass=StaticPool
    )

    Base.metadata.create_all(engine)

    with Session(engine) as db:

        roles = {
            name: Role(
                name=name,
                description=f"Test {name} role"
            )
            for name in ["admin", "analyst", "viewer"]
        }

        db.add_all(roles.values())
        db.flush()

        db.add_all([
            User(
                full_name="Test Administrator",
                email="admin@example.com",
                password_hash=test_password_hash,
                role_id=roles["admin"].id,
                is_active=True
            ),
            User(
                full_name="Test Analyst",
                email="analyst@example.com",
                password_hash=test_password_hash,
                role_id=roles["analyst"].id,
                is_active=True
            ),
            User(
                full_name="Test Viewer",
                email="viewer@example.com",
                password_hash=test_password_hash,
                role_id=roles["viewer"].id,
                is_active=True
            ),
            User(
                full_name="Disabled User",
                email="disabled@example.com",
                password_hash=test_password_hash,
                role_id=roles["viewer"].id,
                is_active=False
            )
        ])

        db.commit()

    def override_get_db():
        with Session(engine) as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as client:
            yield client, engine

    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def login(
    client,
    email="admin@example.com",
    password=TEST_PASSWORD
):
    return client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": password
        }
    )


def auth_headers(response):
    token = response.json()["access_token"]

    return {
        "Authorization": f"Bearer {token}"
    }


def test_valid_admin_login(api):
    client, _ = api

    response = login(client)

    assert response.status_code == 200

    data = response.json()

    assert data["token_type"] == "bearer"
    assert data["expires_in"] == 900
    assert data["user"]["role"] == "admin"
    assert "password_hash" not in data["user"]


def test_invalid_password(api):
    client, _ = api

    response = login(
        client,
        password="wrong-password"
    )

    assert response.status_code == 401


def test_unknown_user(api):
    client, _ = api

    response = login(
        client,
        email="unknown@example.com"
    )

    assert response.status_code == 401


def test_disabled_user_login(api):
    client, _ = api

    response = login(
        client,
        email="disabled@example.com"
    )

    assert response.status_code == 401


def test_authenticated_current_user(api):
    client, _ = api

    response = client.get(
        "/api/v1/auth/me",
        headers=auth_headers(login(client))
    )

    assert response.status_code == 200
    assert response.json()["role"] == "admin"
    assert "password_hash" not in response.json()


def test_missing_token(api):
    client, _ = api

    response = client.get("/api/v1/auth/me")

    assert response.status_code == 401


def test_invalid_token(api):
    client, _ = api

    response = client.get(
        "/api/v1/auth/me",
        headers={
            "Authorization": "Bearer invalid.token.value"
        }
    )

    assert response.status_code == 401


def test_expired_token(api):
    client, _ = api

    token = login(client).json()["access_token"]

    secret = os.environ["CYBERNEX_JWT_SECRET"]

    payload = jwt.decode(
        token,
        secret,
        algorithms=[JWT_ALGORITHM],
        audience=JWT_AUDIENCE,
        issuer=JWT_ISSUER
    )

    payload["exp"] = (
        datetime.now(timezone.utc)
        - timedelta(minutes=1)
    )

    expired_token = jwt.encode(
        payload,
        secret,
        algorithm=JWT_ALGORITHM
    )

    response = client.get(
        "/api/v1/auth/me",
        headers={
            "Authorization": f"Bearer {expired_token}"
        }
    )

    assert response.status_code == 401


def test_admin_can_list_users(api):
    client, _ = api

    response = client.get(
        "/api/v1/users",
        headers=auth_headers(login(client))
    )

    assert response.status_code == 200
    assert len(response.json()) == 4

    for user in response.json():
        assert "password_hash" not in user


@pytest.mark.parametrize(
    "email",
    [
        "analyst@example.com",
        "viewer@example.com"
    ]
)
def test_non_admin_cannot_list_users(api, email):
    client, _ = api

    login_response = login(
        client,
        email=email
    )

    assert login_response.status_code == 200

    response = client.get(
        "/api/v1/users",
        headers=auth_headers(login_response)
    )

    assert response.status_code == 403


def test_role_change_enforced(api):
    client, engine = api

    headers = auth_headers(login(client))

    with Session(engine) as db:

        user = db.scalar(
            select(User).where(
                User.email == "admin@example.com"
            )
        )

        viewer_role = db.scalar(
            select(Role).where(
                Role.name == "viewer"
            )
        )

        user.role_id = viewer_role.id

        db.commit()

    response = client.get(
        "/api/v1/users",
        headers=headers
    )

    assert response.status_code == 403


def test_deactivated_user_token_rejected(api):
    client, engine = api

    headers = auth_headers(login(client))

    with Session(engine) as db:

        user = db.scalar(
            select(User).where(
                User.email == "admin@example.com"
            )
        )

        user.is_active = False

        db.commit()

    response = client.get(
        "/api/v1/auth/me",
        headers=headers
    )

    assert response.status_code == 401


def test_missing_jwt_configuration(api, monkeypatch):
    client, _ = api

    monkeypatch.delenv(
        "CYBERNEX_JWT_SECRET",
        raising=False
    )

    response = login(client)

    assert response.status_code == 503