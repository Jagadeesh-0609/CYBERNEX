import app.main as main

from fastapi.testclient import TestClient


client = TestClient(main.app)


def test_application_status():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["application"] == "CYBERNEX"
    assert response.json()["status"] == "running"


def test_api_liveness():
    response = client.get("/api/v1/health/live")

    assert response.status_code == 200
    assert response.json()["status"] == "alive"


def test_database_readiness_success(monkeypatch):
    monkeypatch.setattr(
        main,
        "check_database",
        lambda: True
    )

    response = client.get("/api/v1/health/ready")

    assert response.status_code == 200
    assert response.json()["status"] == "ready"
    assert response.json()["database"] == "connected"


def test_database_readiness_failure(monkeypatch):
    monkeypatch.setattr(
        main,
        "check_database",
        lambda: False
    )

    response = client.get("/api/v1/health/ready")

    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"


def test_database_connection_exception(monkeypatch):
    def unavailable_database():
        raise RuntimeError("Database unavailable")

    monkeypatch.setattr(
        main,
        "check_database",
        unavailable_database
    )

    response = client.get("/api/v1/health/ready")

    assert response.status_code == 503
    assert response.json()["database"] == "unavailable"