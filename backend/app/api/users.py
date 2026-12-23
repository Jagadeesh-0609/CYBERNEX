"""Administrator-only account provisioning, role/status changes and audit."""
from datetime import timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, field_validator
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import UserView, get_db, require_roles
from app.core.security import hash_password, validate_password
from app.models import Role, User, UserActivity

router = APIRouter(prefix="/api/v1/users", tags=["User Management"])
admin_only = require_roles("admin")
RoleName = Literal["admin", "analyst", "viewer"]


class CreateUser(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    full_name: str = Field(min_length=1, max_length=120)
    email: EmailStr
    password: SecretStr
    role: RoleName

    @field_validator("email")
    @classmethod
    def email_length(cls, value):
        if len(value) > 254:
            raise ValueError("Email is too long")
        return value

    @field_validator("password")
    @classmethod
    def password_policy(cls, value):
        validate_password(value.get_secret_value())
        return value


class AccountChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(strict=True, ge=0, le=2147483646)
    role: RoleName
    is_active: bool = Field(strict=True)


def view(account: User, role: str) -> UserView:
    return UserView(id=account.id, full_name=account.full_name, email=account.email,
                    role=role, is_active=account.is_active, version=account.version)


def lock_admin(db: Session, admin: UserView):
    # Serialize account writes through the same existing role row. Recheck actor
    # with a locking/current read even if initial authorization used a snapshot.
    role = db.scalar(select(Role).where(Role.name == "admin").with_for_update())
    actor = db.scalar(select(User).where(User.id == admin.id).with_for_update()
                      .execution_options(populate_existing=True))
    if not role or not actor or not actor.is_active or actor.role_id != role.id or actor.version != admin.version:
        raise HTTPException(403, "Administrator permissions changed. Sign in again.")


def audit(db, actor_id, target_id, action, before, after):
    db.add(UserActivity(actor_id=actor_id, target_id=target_id, action=action,
                        before_state=before, after_state=after))


@router.post("", status_code=201, response_model=UserView)
def create_account(data: CreateUser, admin: UserView = Depends(admin_only),
                   db: Session = Depends(get_db)):
    lock_admin(db, admin)
    email = str(data.email).lower()
    if db.scalar(select(User.id).where(User.email == email)) is not None:
        raise HTTPException(409, "Email already registered.")
    role = db.scalar(select(Role).where(Role.name == data.role))
    if role is None:
        raise HTTPException(503, "Role unavailable.")
    account = User(full_name=data.full_name, email=email, role_id=role.id,
                   password_hash=hash_password(data.password.get_secret_value()), is_active=True)
    try:
        db.add(account)
        db.flush()
        result = view(account, role.name)
        audit(db, admin.id, account.id, "create", None, result.model_dump())
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Email already registered or account conflict.")
    return result


@router.post("/{user_id}/access", response_model=UserView)
def change_access(user_id: int, data: AccountChange, admin: UserView = Depends(admin_only),
                  db: Session = Depends(get_db)):
    lock_admin(db, admin)
    if user_id == admin.id:
        raise HTTPException(409, "You cannot change your own access.")
    account = db.scalar(select(User).where(User.id == user_id).with_for_update()
                        .execution_options(populate_existing=True))
    if account is None:
        raise HTTPException(404, "User not found.")
    if account.version != data.version:
        raise HTTPException(409, "Account changed. Refresh first.")
    old_role = db.get(Role, account.role_id)
    role = db.scalar(select(Role).where(Role.name == data.role))
    if old_role is None or role is None:
        raise HTTPException(503, "Role unavailable.")
    before = view(account, old_role.name)
    if before.role == data.role and before.is_active == data.is_active:
        raise HTTPException(409, "No access changes requested.")
    # The acting administrator cannot remove their own access. The serialized
    # current actor check prevents two administrators demoting each other.
    result = db.execute(update(User).where(User.id == user_id, User.version == data.version)
                        .values(role_id=role.id, is_active=data.is_active, version=data.version + 1))
    if result.rowcount != 1:
        db.rollback()
        raise HTTPException(409, "Account changed. Refresh first.")
    after = before.model_copy(update={"role": data.role, "is_active": data.is_active,
                                     "version": data.version + 1})
    audit(db, admin.id, user_id, "access_change", before.model_dump(), after.model_dump())
    db.commit()
    return after


@router.get("/activity")
def account_activity(offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100),
                     admin: UserView = Depends(admin_only), db: Session = Depends(get_db)):
    query = select(UserActivity).order_by(UserActivity.id.desc()).offset(offset).limit(limit)
    return [dict(id=record.id, actor_id=record.actor_id, target_id=record.target_id,
                 action=record.action, before=record.before_state, after=record.after_state,
                 occurred_at=record.occurred_at.replace(tzinfo=timezone.utc))
            for record in db.scalars(query)]
