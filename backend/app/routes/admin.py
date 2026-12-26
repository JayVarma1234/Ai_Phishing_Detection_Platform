from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from ..config.database import get_db
from ..controllers import admin_controller
from ..middleware.auth import admin_user
from ..models.entities import User
from ..models.schemas import UserUpdateIn

router = APIRouter(prefix="/api/admin", tags=["admin"], dependencies=[Depends(admin_user)])


@router.get("/users")
def users(db: Session = Depends(get_db)):
    return admin_controller.list_users(db)


@router.patch("/users/{user_id}", status_code=204)
def update_user(user_id: int, data: UserUpdateIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    admin_controller.update_user(db, admin, user_id, data)
    return Response(status_code=204)


@router.get("/analytics")
def analytics(db: Session = Depends(get_db)):
    return admin_controller.analytics(db)


@router.get("/logs")
def logs(
    scan_type: Literal["url", "email"] | None = None,
    risk_level: Literal["LOW", "MEDIUM", "HIGH"] | None = None,
    search: str | None = Query(None, max_length=200),
    page: int = Query(1, ge=1, le=100000),
    page_size: int = Query(15, ge=1, le=100),
    db: Session = Depends(get_db),
):
    return admin_controller.detection_logs(db, scan_type, risk_level, search, page, page_size)
