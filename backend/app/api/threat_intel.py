"""Threat intel endpoints - see docs/api.md. Skeleton: implement handlers module by module."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.security import current_user
from app.db.session import get_db

router = APIRouter(prefix="/threat-intel", tags=["Threat intel"])


@router.get("")
def list_items(db: Session = Depends(get_db), user: dict = Depends(current_user)):
    """TODO: return threat intel from the database."""
    return {"items": [], "todo": "threat_intel"}
