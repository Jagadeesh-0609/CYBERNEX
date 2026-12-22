from argon2 import PasswordHasher, Type
from argon2.exceptions import (
    VerificationError,
    InvalidHashError
)


password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID
)


def validate_password(password: str) -> None:
    if len(password) < 15:
        raise ValueError(
            "Password must contain at least 15 characters."
        )

    if len(password) > 128:
        raise ValueError(
            "Password must not exceed 128 characters."
        )


def hash_password(password: str) -> str:
    validate_password(password)

    return password_hasher.hash(password)


def verify_password(
    password: str,
    password_hash: str
) -> bool:

    try:
        return password_hasher.verify(
            password_hash,
            password
        )

    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(
    password_hash: str
) -> bool:

    return password_hasher.check_needs_rehash(
        password_hash
    )