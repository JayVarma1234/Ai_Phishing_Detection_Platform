from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from ..config.database import get_db
from ..controllers import scan_controller
from ..middleware.auth import current_user
from ..middleware.rate_limit import limit_scans
from ..models.entities import User
from ..models.schemas import EmailScanIn, ScanOut, ScanPage, UrlScanIn

router = APIRouter(prefix="/api/scans", tags=["scans"])


@router.post("/url", response_model=ScanOut, status_code=201, dependencies=[Depends(limit_scans)])
def scan_url(data: UrlScanIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return scan_controller.create_url_scan(db, user, data.url)


@router.post("/email", response_model=ScanOut, status_code=201, dependencies=[Depends(limit_scans)])
def scan_email(data: EmailScanIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return scan_controller.create_email_scan(db, user, data)


@router.get("", response_model=ScanPage)
def history(
    scan_type: Literal["url", "email"] | None = None,
    risk_level: Literal["LOW", "MEDIUM", "HIGH"] | None = None,
    search: str | None = Query(None, max_length=200),
    page: int = Query(1, ge=1, le=100000),
    page_size: int = Query(10, ge=1, le=100),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    query = scan_controller.filtered_scans(scan_type, risk_level, search, user.id)
    items, total = scan_controller.paginate(db, query, page, page_size)
    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return scan_controller.get_own_scan(db, user, scan_id)


@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    db.delete(scan_controller.get_own_scan(db, user, scan_id))
    db.commit()
    return Response(status_code=204)
