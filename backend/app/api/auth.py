import secrets

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Response
)
from pydantic import BaseModel, EmailStr, SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import (
    ACCESS_TOKEN_MINUTES,
    ALLOWED_ROLES,
    UserView,
    create_access_token,
    get_current_user,
    get_db,
    require_roles
)
from app.core.login_guard import LoginGuard, LoginThrottled, get_login_guard
from app.core.security import (
    hash_password,
    verify_password,
    password_needs_rehash
)
from app.models import User, Role


router = APIRouter(prefix="/api/v1")

DUMMY_HASH = hash_password(
    secrets.token_urlsafe(32)
)


class LoginRequest(BaseModel):
    email: EmailStr
    password: SecretStr


class LoginResponse(BaseModel):
    access_token: str
    token_type: str
    expires_in: int
    user: UserView


@router.post(
    "/auth/login",
    response_model=LoginResponse,
    responses={429: {"description": "Login temporarily limited; see Retry-After"}},
    tags=["Authentication"]
)
def login(
    request: LoginRequest,
    response: Response,
    db: Session = Depends(get_db),
    guard: LoginGuard = Depends(get_login_guard)
):
    email = str(request.email).lower()
    password = request.password.get_secret_value()
    try:
        with guard.admit(email):
            return _authenticate(email, password, db, response)
    except LoginThrottled as exc:
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts. Try again later.",
            headers={"Retry-After": str(exc.retry_after), "Cache-Control": "no-store"}
        ) from None


def _authenticate(email: str, password: str, db: Session, response: Response):
    if not password or len(password) > 128:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password.",
            headers={"Cache-Control": "no-store"}
        )

    result = db.execute(
        select(User, Role)
        .join(Role, User.role_id == Role.id)
        .where(User.email == email)
    ).one_or_none()

    # SQL collation may compare additional Unicode spellings as equal. Do
    # not accept a second spelling that bypasses the normalized-email budget.
    if result is not None and result[0].email.lower() != email:
        result = None

    stored_hash = (
        result[0].password_hash
        if result is not None
        else DUMMY_HASH
    )

    password_valid = verify_password(
        password,
        stored_hash
    )

    if result is None or not password_valid:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password.",
            headers={"Cache-Control": "no-store"}
        )

    user, role = result

    if not user.is_active or role.name not in ALLOWED_ROLES:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password.",
            headers={"Cache-Control": "no-store"}
        )

    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        db.commit()
        db.refresh(user)

    try:
        token = create_access_token(user.id, user.version)

    except RuntimeError:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable.",
            headers={"Cache-Control": "no-store"}
        )

    response.headers["Cache-Control"] = "no-store"

    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_MINUTES * 60,
        user=UserView(
            id=user.id,
            full_name=user.full_name,
            email=user.email,
            role=role.name,
            is_active=user.is_active,
            version=user.version
        )
    )


@router.get(
    "/auth/me",
    response_model=UserView,
    tags=["Authentication"]
)
def current_user(
    user: UserView = Depends(get_current_user)
):
    return user


@router.get(
    "/users",
    response_model=list[UserView],
    tags=["User Management"]
)
def list_users(
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_admin: UserView = Depends(
        require_roles("admin")
    ),
    db: Session = Depends(get_db)
):

    results = db.execute(
        select(User, Role)
        .join(Role, User.role_id == Role.id)
        .order_by(User.id)
        .offset(offset)
        .limit(limit)
    ).all()

    return [
        UserView(
            id=user.id,
            full_name=user.full_name,
            email=user.email,
            role=role.name,
            is_active=user.is_active,
            version=user.version
        )
        for user, role in results
    ]
