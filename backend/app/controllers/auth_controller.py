from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config.settings import get_settings
from ..models.entities import User
from ..models.schemas import LoginIn, RegisterIn
from ..utils.security import DUMMY_HASH, create_access_token, hash_password, verify_password


def _find(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email.lower()))


def _session(user: User) -> dict:
    return {"access_token": create_access_token(user.id), "user": user}


def register(db: Session, data: RegisterIn) -> dict:
    email = data.email.lower()
    if _find(db, email):
        raise HTTPException(409, "An account with this email already exists")
    user = User(name=data.name, email=email, password=hash_password(data.password), role="user")
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An account with this email already exists") from None
    return _session(user)


def login(db: Session, data: LoginIn) -> dict:
    user = _find(db, data.email)
    valid = verify_password(data.password, user.password if user else DUMMY_HASH)
    if not user or not valid:
        raise HTTPException(401, "Incorrect email or password")
    if not user.is_active:
        raise HTTPException(403, "This account has been disabled")
    return _session(user)


def seed_admin(db: Session) -> None:
    """Create the first administrator from ADMIN_EMAIL / ADMIN_PASSWORD."""
    settings = get_settings()
    if not settings.admin_email or not settings.admin_password or _find(db, settings.admin_email):
        return
    if len(settings.admin_password) < 10:
        raise RuntimeError("ADMIN_PASSWORD must be at least 10 characters")
    db.add(User(name="Administrator", email=settings.admin_email.lower(),
                password=hash_password(settings.admin_password), role="admin"))
    db.commit()
