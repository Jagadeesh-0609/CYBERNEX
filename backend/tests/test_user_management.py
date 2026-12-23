"""Isolated role administration and authorization regression tests."""
import importlib
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session

from app.core.security import verify_password
from app.models import User, UserActivity

PASSWORD = "Role-Test-Only-2026-Long"


def create(client, headers, **overrides):
    data = dict(full_name="New Operator", email="new@example.com", role="analyst", password=PASSWORD)
    return client.post("/api/v1/users", headers=headers, json=data | overrides)


def login(client, email="new@example.com", password=PASSWORD):
    return client.post("/api/v1/auth/login", json={"email":email,"password":password})


def bearer(response):
    return {"Authorization":"Bearer " + response.json()["access_token"]}


@pytest.mark.parametrize("role", ["admin","analyst","viewer"])
def test_create_and_login(soc_api, headers_for, role):
    client, engine = soc_api
    r = create(client, headers_for("admin"), role=role, email="NEW@example.com")
    assert r.status_code == 201, r.text
    u = r.json()
    assert u["role"] == role and u["version"] == 0 and u["is_active"]
    assert u["email"] == "new@example.com" and "password" not in str(u)
    l = login(client)
    assert l.status_code == 200 and l.json()["user"]["role"] == role
    with Session(engine) as db:
        saved = db.get(User, u["id"])
        assert saved.password_hash != PASSWORD and verify_password(PASSWORD, saved.password_hash)
        records = list(db.scalars(select(UserActivity)))
        assert len(records) == 1
        assert records[0].action == "create" and records[0].before_state is None
        assert records[0].after_state == u


@pytest.mark.parametrize("role", ["analyst","viewer"])
def test_non_admin_management_denied(soc_api, headers_for, role):
    client, engine = soc_api
    h = headers_for(role)
    assert client.get("/api/v1/users", headers=h).status_code == 403
    assert create(client, h).status_code == 403
    assert client.post("/api/v1/users/2/access", headers=h,
        json={"role":"admin","is_active":True,"version":0}).status_code == 403
    assert client.get("/api/v1/users/activity", headers=h).status_code == 403
    with Session(engine) as db:
        assert list(db.scalars(select(UserActivity))) == []


def test_duplicate_and_invalid_password(soc_api, headers_for):
    client, engine = soc_api
    h = headers_for("admin")
    assert create(client, h, email="ADMIN@example.com").status_code == 409
    bad = create(client, h, password="too-short")
    assert bad.status_code == 422 and "too-short" not in bad.text
    with Session(engine) as db:
        assert list(db.scalars(select(UserActivity))) == []


@pytest.mark.parametrize("fields", [{"role":"superadmin"},{"is_active":False},{"password_hash":"bad"},{"full_name":"  "}])
def test_bad_create(soc_api, headers_for, fields):
    client, _ = soc_api
    r = create(client, headers_for("admin"), **fields)
    assert r.status_code == 422


def test_access_changes_revoke_tokens_and_record_history(soc_api, headers_for):
    client, _ = soc_api
    h = headers_for("admin")
    account = create(client,h).json()
    path = "/api/v1/users/" + str(account["id"]) + "/access"
    original = bearer(login(client))
    def change(role, enabled, version):
        return client.post(path, headers=h, json=dict(role=role,is_active=enabled,version=version))
    changed = change("viewer", True, 0)
    assert changed.status_code == 200 and changed.json()["version"] == 1
    assert client.get("/api/v1/auth/me",headers=original).status_code == 401
    fresh = bearer(login(client))
    assert client.get("/api/v1/auth/me",headers=fresh).json()["role"] == "viewer"
    assert change("admin", True, 0).status_code == 409  # stale edit
    assert change("viewer", True, 1).status_code == 409  # unchanged
    assert change("viewer", False, 1).status_code == 200
    assert client.get("/api/v1/auth/me",headers=fresh).status_code == 401
    assert login(client).status_code == 401
    assert change("analyst", True, 2).status_code == 200
    assert client.get("/api/v1/auth/me",headers=fresh).status_code == 401
    assert client.get("/api/v1/auth/me",headers=original).status_code == 401
    assert login(client).json()["user"]["role"] == "analyst"
    hist = client.get("/api/v1/users/activity",headers=h).json()
    assert len(hist) == 4
    assert hist[0]["before"]["is_active"] is False
    assert hist[0]["after"]["role"] == "analyst"
    assert hist[-1]["before"] is None
    assert PASSWORD not in str(hist) and "password_hash" not in str(hist)


def test_self_access_protection(soc_api, headers_for):
    client, _ = soc_api
    h = headers_for("admin")
    u = client.get("/api/v1/auth/me",headers=h).json()
    path = f"/api/v1/users/{u['id']}/access"
    assert client.post(path,headers=h,json=dict(role="viewer",is_active=True,version=u["version"])).status_code == 409
    assert client.post(path,headers=h,json=dict(role="admin",is_active=False,version=u["version"])).status_code == 409
    assert client.get("/api/v1/auth/me",headers=h).status_code == 200


def test_viewer_dashboard_permissions(soc_api, headers_for):
    client, _ = soc_api
    h = headers_for("viewer")
    for path in ("assets","collectors","events","alerts","analytics/overview","analytics/alerts","analytics/response"):
        assert client.get("/api/v1/"+path,headers=h).status_code == 200
    assert client.get("/api/v1/alerts/assignees",headers=h).status_code == 403
    assert client.post("/api/v1/alerts/123/actions",headers=h,json=dict(action="note",version=0,note="Test")).status_code == 403


def test_migration_preserves_users(tmp_path):
    # Execute the actual additive migration against a SQLite identity schema.
    import importlib.util
    path = Path(__file__).resolve().parents[1] / "migrations/versions/0001_identity.py"
    def module(path):
        spec = importlib.util.spec_from_file_location(path.stem, path)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    engine = create_engine("sqlite:///" + str(tmp_path / "migration.db"))
    with engine.begin() as conn:
        with Operations.context(MigrationContext.configure(conn)):
            module(path).upgrade()
            conn.execute(text("INSERT INTO users (id,full_name,email,password_hash,role_id,is_active,created_at,updated_at) VALUES (1,'Existing','existing@example.com','test-hash',1,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"))
            module(path.with_name("0006_user_administration.py")).upgrade()
            u = conn.execute(text("SELECT email, password_hash, role_id,version FROM users")).one()
            assert tuple(u) == ("existing@example.com","test-hash",1,0)
            assert "user_activity" in inspect(conn).get_table_names()
    engine.dispose()
