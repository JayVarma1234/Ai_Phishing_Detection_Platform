from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config.database import get_db
from ..controllers import report_controller
from ..middleware.auth import current_user
from ..middleware.rate_limit import limit_scans
from ..models.entities import Report, User
from ..models.schemas import ReportIn, ReportOut

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.post("", response_model=ReportOut, status_code=201, dependencies=[Depends(limit_scans)])
def create(data: ReportIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return report_controller.create_report(db, user, data)


@router.get("", response_model=list[ReportOut])
def list_reports(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return db.scalars(select(Report).where(Report.user_id == user.id)
                      .order_by(Report.id.desc()).limit(100)).all()


@router.get("/{report_id}/csv")
def download(report_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    report = report_controller.get_own_report(db, user, report_id)
    return Response(report_controller.to_csv(report), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="report-{report.id}.csv"'})


@router.delete("/{report_id}", status_code=204)
def delete(report_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    db.delete(report_controller.get_own_report(db, user, report_id))
    db.commit()
    return Response(status_code=204)
