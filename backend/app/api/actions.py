"""Response actions endpoints - see docs/api.md. Skeleton: implement handlers module by module."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.security import current_user
from app.db.session import get_db

router = APIRouter(prefix="/actions", tags=["Response actions"])


@router.get("")
def list_items(db: Session = Depends(get_db), user: dict = Depends(current_user)):
    """TODO: return response actions from the database."""
    return {"items": [], "todo": "actions"}
