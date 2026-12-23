import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt

from fastapi import Depends, HTTPException
from fastapi.security import (
    HTTPBearer,
    HTTPAuthorizationCredentials
)
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_engine
from app.models import User, Role


JWT_ALGORITHM = "HS256"
JWT_ISSUER = "cybernex"
JWT_AUDIENCE = "cybernex-api"
ACCESS_TOKEN_MINUTES = 15

ALLOWED_ROLES = {"admin", "analyst", "viewer"}

bearer_scheme = HTTPBearer(auto_error=False)


class UserView(BaseModel):
    id: int
    full_name: str
    email: str
    role: str
    is_active: bool
    version: int = 0


def get_db():
    with Session(get_engine()) as db:
        yield db


def get_jwt_secret() -> str:
    secret = os.environ.get("CYBERNEX_JWT_SECRET")

    if not secret or len(secret) < 32:
        raise RuntimeError(
            "JWT signing secret is not configured."
        )

    return secret


def create_access_token(user_id: int, version: int = 0) -> str:
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(user_id),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "exp": now + timedelta(
            minutes=ACCESS_TOKEN_MINUTES
        ),
        "jti": str(uuid4()),
        "token_type": "access",
        "ver": version
    }

    return jwt.encode(
        payload,
        get_jwt_secret(),
        algorithm=JWT_ALGORITHM
    )


def decode_access_identity(token: str) -> tuple[int, int]:
    payload = jwt.decode(
        token,
        get_jwt_secret(),
        algorithms=[JWT_ALGORITHM],
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
        options={
            "require": [
                "sub", "iss", "aud",
                "iat", "exp", "jti",
                "token_type"
            ]
        }
    )

    if payload.get("token_type") != "access":
        raise jwt.InvalidTokenError(
            "Invalid token type."
        )

    subject = payload.get("sub")

    if not isinstance(subject, str):
        raise jwt.InvalidTokenError(
            "Invalid subject."
        )

    if not subject.isascii() or not subject.isdigit():
        raise jwt.InvalidTokenError(
            "Invalid subject."
        )

    if len(subject) > 10:
        raise jwt.InvalidTokenError(
            "Invalid subject."
        )

    user_id = int(subject)

    if user_id < 1 or user_id > 2147483647:
        raise jwt.InvalidTokenError(
            "Invalid subject."
        )

    version = payload.get("ver", 0)
    if type(version) is not int or not 0 <= version <= 2147483647:
        raise jwt.InvalidTokenError("Invalid token version.")
    return user_id, version


def decode_access_token(token: str) -> int:
    return decode_access_identity(token)[0]


def unauthorized():
    return HTTPException(
        status_code=401,
        detail="Invalid or expired credentials.",
        headers={"WWW-Authenticate": "Bearer"}
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None
    = Depends(bearer_scheme),
    db: Session = Depends(get_db)
) -> UserView:

    if credentials is None:
        raise unauthorized()

    try:
        user_id, version = decode_access_identity(
            credentials.credentials
        )

    except jwt.InvalidTokenError:
        raise unauthorized()

    except RuntimeError:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable."
        )

    result = db.execute(
        select(User, Role)
        .join(Role, User.role_id == Role.id)
        .where(User.id == user_id)
    ).one_or_none()

    if result is None:
        raise unauthorized()

    user, role = result

    if not user.is_active or user.version != version:
        raise unauthorized()

    if role.name not in ALLOWED_ROLES:
        raise unauthorized()

    return UserView(
        id=user.id,
        full_name=user.full_name,
        email=user.email,
        role=role.name,
        is_active=user.is_active,
        version=user.version
    )


def require_roles(*roles: str):
    def check_role(
        user: UserView = Depends(get_current_user)
    ) -> UserView:

        if user.role not in roles:
            raise HTTPException(
                status_code=403,
                detail="Insufficient permissions."
            )

        return user

    return check_role