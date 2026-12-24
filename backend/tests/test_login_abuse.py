"""Deterministic login admission, API, privacy and concurrency tests."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
from types import SimpleNamespace
from unittest.mock import Mock

from fastapi import HTTPException, Response
import pytest

from app.api import auth
from app.core import login_guard as guard_module
from app.core.login_guard import LoginGuard, LoginThrottled
from conftest import TEST_SOC_PASSWORD


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


def admit(guard, email):
    with guard.admit(email):
        pass


def rejected(guard, email):
    with pytest.raises(LoginThrottled) as error:
        admit(guard, email)
    return error.value.retry_after


def login(client, email="admin@example.com", password=TEST_SOC_PASSWORD, **kwargs):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password}, **kwargs)


def install_guard(monkeypatch, **limits):
    clock = Clock()
    guard = LoginGuard(clock=clock, **limits)
    monkeypatch.setattr(guard_module, "_LOGIN_GUARD", guard)
    return guard, clock


def test_rolling_window_and_no_extension():
    clock = Clock()
    guard = LoginGuard(account_limit=2, clock=clock)
    admit(guard, "a@example.com")
    clock.now += 10
    admit(guard, "a@example.com")
    assert rejected(guard, "a@example.com") == 50
    clock.now += 49.25
    assert rejected(guard, "a@example.com") == 1
    clock.now += .75
    admit(guard, "a@example.com")
    assert rejected(guard, "a@example.com") == 10
    admit(guard, "b@example.com")


def test_global_budget_and_memory_bound():
    clock = Clock()
    guard = LoginGuard(global_limit=3, clock=clock)
    for index in range(3):
        admit(guard, f"a{index}@example.com")
    for index in range(1000):
        assert rejected(guard, f"rejected{index}@example.com") == 60
    assert len(guard._attempts) == 3
    assert all(isinstance(key, bytes) and len(key) == 32 for _, key in guard._attempts)
    assert b"example.com" not in repr(guard._attempts).encode()
    clock.now += 60
    admit(guard, "new@example.com")
    assert len(guard._attempts) == 1


def test_concurrent_reservation_and_release():
    guard = LoginGuard(concurrent_limit=2)
    entered = Barrier(3)
    release = Event()
    def hold(email):
        with guard.admit(email):
            entered.wait(timeout=5)
            assert release.wait(timeout=5)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(hold, f"a{i}@example.com") for i in range(2)]
        try:
            entered.wait(timeout=5)
            assert rejected(guard, "third@example.com") == 1
        finally:
            release.set()
        for future in futures:
            future.result(timeout=5)
    admit(guard, "third@example.com")
    assert guard._active == 0


def test_same_identifier_concurrent_attempts_are_atomic():
    guard = LoginGuard(account_limit=2, concurrent_limit=8)
    start = Barrier(8)
    def attempt():
        start.wait(timeout=5)
        try:
            admit(guard, "same@example.com")
            return True
        except LoginThrottled:
            return False
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = [pool.submit(attempt) for _ in range(8)]
        assert sum(f.result(timeout=5) for f in results) == 2
    assert guard._active == 0


def test_release_on_exception():
    guard = LoginGuard(concurrent_limit=1)
    with pytest.raises(RuntimeError):
        with guard.admit("a@example.com"):
            raise RuntimeError("test database failure")
    admit(guard, "b@example.com")
    assert guard._active == 0


@pytest.mark.parametrize("limits", [{"account_limit": 0}, {"global_limit": -1},
                                    {"window_seconds": 0}, {"concurrent_limit": True}])
def test_invalid_limits(limits):
    with pytest.raises(ValueError):
        LoginGuard(**limits)


def test_default_limits_and_header_spoofing(soc_api, monkeypatch):
    client, _ = soc_api
    guard, clock = install_guard(monkeypatch)
    verified = Mock(wraps=auth.verify_password)
    monkeypatch.setattr(auth, "verify_password", verified)
    for i in range(5):
        response = login(client, email="ADMIN@example.com", password="incorrect",
                         headers={"X-Forwarded-For": f"192.0.2.{i+1}"})
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid email or password."}
        assert response.headers["cache-control"] == "no-store"
    response = login(client, headers={"X-Forwarded-For": "198.51.100.1"})
    assert response.status_code == 429
    assert response.headers["retry-after"] == "60"
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"detail": "Too many login attempts. Try again later."}
    assert verified.call_count == 5  # no hash verification on rejection
    assert login(client, email="viewer@example.com").status_code == 200
    clock.now += 60
    assert login(client).status_code == 200
    assert guard._active == 0


def test_unknown_identifier_equally_limited(soc_api, monkeypatch):
    client, _ = soc_api
    install_guard(monkeypatch, account_limit=1)
    for email in ("unknown@example.com", "admin@example.com"):
        r = login(client, email=email, password="wrong")
        assert r.status_code == 401
        assert r.json() == {"detail": "Invalid email or password."}
        r = login(client, email=email)
        assert r.status_code == 429
        assert r.headers["retry-after"] == "60"
        assert r.json() == {"detail": "Too many login attempts. Try again later."}


def test_successes_count_and_existing_session_survives(soc_api, monkeypatch):
    client, _ = soc_api
    install_guard(monkeypatch, account_limit=2)
    first = login(client)
    assert first.status_code == 200
    assert login(client).status_code == 200
    assert login(client).status_code == 429
    headers = {"Authorization": "Bearer " + first.json()["access_token"]}
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200


def test_api_global_limit_before_password_verification(soc_api, monkeypatch):
    client, _ = soc_api
    install_guard(monkeypatch, global_limit=2)
    verified = Mock(wraps=auth.verify_password)
    monkeypatch.setattr(auth, "verify_password", verified)
    for i in range(2):
        assert login(client, email=f"unknown{i}@example.com", password="wrong").status_code == 401
    assert login(client).status_code == 429
    assert verified.call_count == 2
    assert client.get("/api/v1/health/live").status_code == 200


def test_invalid_password_shape_counts_but_does_not_hash(soc_api, monkeypatch):
    client, _ = soc_api
    install_guard(monkeypatch, account_limit=2)
    verify = Mock()
    monkeypatch.setattr(auth, "verify_password", verify)
    for password in ("", "a" * 129):
        assert login(client, password=password).status_code == 401
    assert login(client).status_code == 429
    verify.assert_not_called()


def test_database_collation_alias_cannot_bypass_identifier(soc_api, monkeypatch):
    # Mock a nonbinary MySQL collation returning a differently spelled email.
    user = SimpleNamespace(email="jose@example.com", password_hash="real_hash")
    db = Mock()
    db.execute.return_value.one_or_none.return_value = (user, None)
    verifier = Mock(return_value=True)
    monkeypatch.setattr(auth, "verify_password", verifier)
    with pytest.raises(HTTPException) as error:
        auth._authenticate("josé@example.com", "password", db, Response())
    assert error.value.status_code == 401
    verifier.assert_called_once_with("password", auth.DUMMY_HASH)


def test_generic_429_does_not_access_db(monkeypatch):
    from pydantic import SecretStr
    guard = LoginGuard(account_limit=1)
    admit(guard, "admin@example.com")
    db = Mock()
    with pytest.raises(HTTPException) as error:
        auth.login(auth.LoginRequest(email="admin@example.com", password=SecretStr("wrong")),
                   Response(), db, guard)
    assert error.value.status_code == 429
    db.execute.assert_not_called()
