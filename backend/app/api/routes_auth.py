from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import current_user, require_roles
from app.api.serializers import user_out
from app.core.cache import get_cache
from app.core.database import get_db
from app.core.security import create_access_token, hash_password, verify_password
from app.models import ROLES, User
from app.services.audit import audit

router = APIRouter(tags=["auth"])
MAX_LOGIN_FAILURES = 5
LOCKOUT_SECONDS = 15 * 60


@router.post("/auth/login")
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    email = form.username.lower().strip()
    cache, key = get_cache(), f"socassist:login_fail:{email}"
    failures = int(cache.get(key) or 0)
    if failures >= MAX_LOGIN_FAILURES:
        audit(db, None, "auth.login_blocked", "user", None, {"email": email})
        raise HTTPException(429, "Too many failed attempts. Try again in 15 minutes.")
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(form.password, user.hashed_password) or not user.is_active:
        cache.set(key, failures + 1, ttl=LOCKOUT_SECONDS)
        audit(db, None, "auth.login_failed", "user", None, {"email": email})
        raise HTTPException(401, "Incorrect email or password")
    cache.delete(key)
    audit(db, user, "auth.login", "user", user.id)
    return {"access_token": create_access_token(str(user.id), user.role), "token_type": "bearer",
            "user": user_out(user)}


@router.get("/auth/me")
def me(user: User = Depends(current_user)):
    return user_out(user)


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=128)


@router.post("/auth/change-password")
def change_password(body: PasswordChange, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not verify_password(body.current_password, user.hashed_password):
        raise HTTPException(400, "Current password is incorrect")
    user.hashed_password = hash_password(body.new_password)
    db.commit()
    audit(db, user, "auth.password_changed", "user", user.id)
    return {"changed": True}


@router.get("/users")
def list_users(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [user_out(u) for u in db.query(User).order_by(User.full_name).all()]


class UserCreate(BaseModel):
    # Plain pattern: internal domains such as .local are valid in enterprises.
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=255)
    full_name: str = Field(min_length=2, max_length=200)
    role: str
    password: str = Field(min_length=8, max_length=128)


@router.post("/users", status_code=201)
def create_user(body: UserCreate, db: Session = Depends(get_db), actor: User = Depends(require_roles("admin"))):
    if body.role not in ROLES:
        raise HTTPException(422, f"Role must be one of {ROLES}")
    if db.query(User).filter_by(email=body.email.lower()).first():
        raise HTTPException(409, "A user with this email already exists")
    u = User(email=body.email.lower(), full_name=body.full_name, role=body.role,
             hashed_password=hash_password(body.password))
    db.add(u)
    db.commit()
    audit(db, actor, "user.created", "user", u.id, {"email": u.email, "role": u.role})
    return user_out(u)


class UserUpdate(BaseModel):
    role: str | None = None
    is_active: bool | None = None


@router.patch("/users/{user_id}")
def update_user(user_id: str, body: UserUpdate, db: Session = Depends(get_db),
                actor: User = Depends(require_roles("admin"))):
    from app.api.deps import parse_uuid
    u = db.get(User, parse_uuid(user_id))
    if not u:
        raise HTTPException(404, "User not found")
    if body.role is not None:
        if body.role not in ROLES:
            raise HTTPException(422, "Invalid role")
        u.role = body.role
    if body.is_active is not None:
        if u.id == actor.id and not body.is_active:
            raise HTTPException(400, "You cannot deactivate yourself")
        u.is_active = body.is_active
    db.commit()
    audit(db, actor, "user.updated", "user", u.id, body.model_dump(exclude_none=True))
    return user_out(u)
