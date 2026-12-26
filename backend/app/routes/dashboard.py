from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..config.database import get_db
from ..controllers import scan_controller
from ..middleware.auth import current_user
from ..models.entities import User
from ..models.schemas import ScanOut

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("")
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_db)):
    query = scan_controller.filtered_scans(None, None, None, user.id)
    recent, _ = scan_controller.paginate(db, query, 1, 5)
    return {**scan_controller.statistics(db, user.id),
            "recent": [ScanOut.model_validate(s).model_dump() for s in recent]}
