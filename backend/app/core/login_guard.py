"""Bounded, process-local admission control for the local login endpoint."""
from collections import deque
from contextlib import contextmanager
import hashlib
import hmac
import math
import secrets
from threading import Lock
from time import monotonic


class LoginThrottled(Exception):
    def __init__(self, retry_after: int):
        super().__init__("Login temporarily limited.")
        self.retry_after = retry_after


class LoginGuard:
    """Rolling attempt windows and a concurrent authentication budget.

    State is deliberately shared by all valid login requests to one API
    process, irrespective of client-supplied addresses and account existence.
    Only admitted requests consume a slot. No password or raw email is stored.
    """

    def __init__(self, *, account_limit=5, global_limit=60,
                 window_seconds=60, concurrent_limit=4, clock=monotonic):
        if any(type(n) is not int or n < 1 for n in
               (account_limit, global_limit, window_seconds, concurrent_limit)):
            raise ValueError("Login admission limits must be positive integers.")
        self._account_limit = account_limit
        self._global_limit = global_limit
        self._window_seconds = window_seconds
        self._concurrent_limit = concurrent_limit
        self._clock = clock
        self._secret = secrets.token_bytes(32)
        self._lock = Lock()
        self._attempts = deque()
        self._active = 0

    @contextmanager
    def admit(self, normalized_email: str):
        key = hmac.digest(self._secret, normalized_email.encode("utf-8"), hashlib.sha256)
        with self._lock:
            now = self._clock()
            cutoff = now - self._window_seconds
            while self._attempts and self._attempts[0][0] <= cutoff:
                self._attempts.popleft()

            retry = 0
            account_times = [stamp for stamp, item in self._attempts if item == key]
            if len(account_times) >= self._account_limit:
                retry = max(retry, math.ceil(account_times[0] - cutoff))
            if len(self._attempts) >= self._global_limit:
                retry = max(retry, math.ceil(self._attempts[0][0] - cutoff))
            if self._active >= self._concurrent_limit:
                retry = max(retry, 1)
            if retry:
                raise LoginThrottled(retry)

            # A single lock covers the check and reservation. The queue has at
            # most global_limit entries, even with arbitrary unique emails.
            self._attempts.append((now, key))
            self._active += 1
        try:
            yield
        finally:
            with self._lock:
                self._active -= 1


_LOGIN_GUARD = LoginGuard()


def get_login_guard() -> LoginGuard:
    return _LOGIN_GUARD
