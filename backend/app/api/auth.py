"""Authentication endpoints (UC-01)."""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import create_token, current_user, verify_password
from app.db.models import AuditLog, User
from app.db.session import get_db

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username == form.username, User.is_active.is_(True)))
    if not user or not verify_password(form.password, user.password_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid username or password")
    db.add(AuditLog(user_id=user.user_id, action="login", details={}))
    db.commit()
    return {"access_token": create_token(user.user_id, user.role), "token_type": "bearer", "role": user.role}


@router.post("/logout")
def logout(user: dict = Depends(current_user), db: Session = Depends(get_db)):
    db.add(AuditLog(user_id=user["user_id"], action="logout", details={}))
    db.commit()
    return {"ok": True}
