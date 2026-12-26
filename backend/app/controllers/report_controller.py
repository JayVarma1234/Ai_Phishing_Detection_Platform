import csv
import io

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models.entities import Report, ScanHistory, User, as_utc, utcnow
from ..models.schemas import ReportIn
from .scan_controller import get_own_scan, statistics


def _scan_row(scan: ScanHistory) -> dict:
    return {
        "id": scan.id, "date": as_utc(scan.created_at).strftime("%Y-%m-%d %H:%M UTC"), "type": scan.scan_type,
        "risk_level": scan.risk_level, "score": scan.score, "status": scan.result.get("status", ""),
        "content": scan.content[:200],
    }


def create_report(db: Session, user: User, data: ReportIn) -> Report:
    if data.report_type == "scan":
        if data.scan_id is None:
            raise HTTPException(422, "scan_id is required for a scan report")
        scan = get_own_scan(db, user, data.scan_id)
        title = f"Threat report for scan #{scan.id} ({scan.risk_level})"
        details = {"scans": [_scan_row(scan)],
                   "findings": [f["message"] for f in scan.result.get("findings", [])]}
    else:
        stats = statistics(db, user.id)
        threats = db.scalars(select(ScanHistory)
                             .where(ScanHistory.user_id == user.id, ScanHistory.risk_level != "LOW")
                             .order_by(ScanHistory.created_at.desc()).limit(100)).all()
        title = f"Summary report, {utcnow():%d %b %Y}"
        details = {"totals": {"total": stats["total"], **stats["by_risk"]},
                   "scans": [_scan_row(s) for s in threats]}
    report = Report(user_id=user.id, report_type=data.report_type, title=title, details=details)
    db.add(report)
    db.commit()
    return report


def get_own_report(db: Session, user: User, report_id: int) -> Report:
    report = db.get(Report, report_id)
    if not report or report.user_id != user.id:
        raise HTTPException(404, "Report not found")
    return report


def _safe_cell(value) -> str:
    """Stop spreadsheet programs from running scanned text as a formula."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def to_csv(report: Report) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    columns = ["id", "date", "type", "risk_level", "score", "status", "content"]
    writer.writerow(columns)
    for row in report.details.get("scans", []):
        writer.writerow([_safe_cell(row.get(c, "")) for c in columns])
    return buffer.getvalue()
