from getpass import getpass

from pydantic import EmailStr, TypeAdapter
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.database import get_engine
from app.core.security import hash_password
from app.models import Role, User


def create_initial_admin(
    db: Session,
    full_name: str,
    email: str,
    password: str
) -> int:

    full_name = full_name.strip()

    if not full_name or len(full_name) > 120:
        raise ValueError("Invalid full name.")

    email = str(
        TypeAdapter(EmailStr).validate_python(
            email.strip()
        )
    ).lower()

    admin_role = db.scalar(
        select(Role)
        .where(Role.name == "admin")
        .with_for_update()
    )

    if admin_role is None:
        raise ValueError(
            "Administrator role does not exist."
        )

    existing_admin = db.scalar(
        select(User.id)
        .where(User.role_id == admin_role.id)
        .limit(1)
    )

    if existing_admin is not None:
        raise ValueError(
            "Initial administrator already exists."
        )

    existing_email = db.scalar(
        select(User.id)
        .where(User.email == email)
        .limit(1)
    )

    if existing_email is not None:
        raise ValueError(
            "A user with this email already exists."
        )

    user = User(
        full_name=full_name,
        email=email,
        password_hash=hash_password(password),
        role_id=admin_role.id,
        is_active=True
    )

    db.add(user)
    db.flush()

    return user.id


def main():
    print("\nCYBERNEX - Administrator Setup")
    print("-" * 36)

    full_name = input("Full name: ")
    email = input("Email address: ")

    password = getpass("Create administrator password: ")
    confirmation = getpass("Confirm password: ")

    if password != confirmation:
        print("Error: Passwords do not match.")
        return 1

    try:
        with Session(get_engine()) as db:
            with db.begin():
                user_id = create_initial_admin(
                    db,
                    full_name,
                    email,
                    password
                )

        print("\nAdministrator created successfully.")
        print(f"User ID: {user_id}")
        print("Role: admin")

        return 0

    except ValueError as exc:
        print(f"Setup failed: {exc}")
        return 1

    except SQLAlchemyError:
        print("Setup failed: Database operation failed.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())