import pytest

from app.core.security import (
    hash_password,
    verify_password,
    password_needs_rehash
)


TEST_PASSWORD = "CyberNex-Test-Password-2026"


def test_argon2id_hash():
    hashed = hash_password(TEST_PASSWORD)

    assert hashed.startswith("$argon2id$")
    assert hashed != TEST_PASSWORD


def test_correct_password():
    hashed = hash_password(TEST_PASSWORD)

    assert verify_password(
        TEST_PASSWORD,
        hashed
    ) is True


def test_incorrect_password():
    hashed = hash_password(TEST_PASSWORD)

    assert verify_password(
        "incorrect-password",
        hashed
    ) is False


def test_password_salt_uniqueness():
    hash_one = hash_password(TEST_PASSWORD)
    hash_two = hash_password(TEST_PASSWORD)

    assert hash_one != hash_two


def test_invalid_password_hash():
    assert verify_password(
        TEST_PASSWORD,
        "invalid-hash"
    ) is False


def test_short_password_rejected():
    with pytest.raises(ValueError):
        hash_password("short")


def test_hash_parameters_are_current():
    hashed = hash_password(TEST_PASSWORD)

    assert password_needs_rehash(hashed) is False