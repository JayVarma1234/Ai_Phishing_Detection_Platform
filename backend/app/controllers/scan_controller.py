from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models.entities import ScanHistory, User, as_utc
from ..models.schemas import EmailScanIn
from ..services.email_analyzer import analyze_email
from ..services.url_scanner import scan_url


def _save(db: Session, user: User, scan_type: str, content: str, result: dict) -> ScanHistory:
    scan = ScanHistory(user_id=user.id, scan_type=scan_type, content=content, result=result,
                       risk_level=result["risk_level"], score=result["score"])
    db.add(scan)
    db.commit()
    return scan


def create_url_scan(db: Session, user: User, url: str) -> ScanHistory:
    try:
        result = scan_url(url)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    # Store the normalised URL, which has any embedded password removed.
    return _save(db, user, "url", result["url"], result)


def create_email_scan(db: Session, user: User, data: EmailScanIn) -> ScanHistory:
    result = analyze_email(data.sender, data.subject, data.body)
    header = f"From: {data.sender}\nSubject: {data.subject}\n\n"
    return _save(db, user, "email", header + data.body, result)


def filtered_scans(scan_type: str | None, risk_level: str | None, search: str | None, user_id: int | None = None):
    query = select(ScanHistory)
    if user_id is not None:
        query = query.where(ScanHistory.user_id == user_id)
    if scan_type:
        query = query.where(ScanHistory.scan_type == scan_type)
    if risk_level:
        query = query.where(ScanHistory.risk_level == risk_level)
    if search:
        query = query.where(ScanHistory.content.icontains(search, autoescape=True))
    return query


def paginate(db: Session, query, page: int, page_size: int) -> tuple[list[ScanHistory], int]:
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(query.order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    return list(rows), total


def get_own_scan(db: Session, user: User, scan_id: int) -> ScanHistory:
    scan = db.get(ScanHistory, scan_id)
    if not scan or scan.user_id != user.id:
        raise HTTPException(404, "Scan not found")
    return scan


def statistics(db: Session, user_id: int | None = None, days: int = 14) -> dict:
    """Totals and a daily trend, for one user or (user_id=None) everyone."""
    def scoped(query):
        return query if user_id is None else query.where(ScanHistory.user_id == user_id)

    def grouped(column) -> dict:
        return dict(db.execute(scoped(select(column, func.count()).group_by(column))).all())

    by_risk = grouped(ScanHistory.risk_level)
    by_type = grouped(ScanHistory.scan_type)

    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=days - 1)
    trend = {(start + timedelta(days=i)).isoformat(): {"LOW": 0, "MEDIUM": 0, "HIGH": 0} for i in range(days)}
    since = datetime.combine(start, datetime.min.time(), tzinfo=timezone.utc)
    for created, level in db.execute(scoped(
            select(ScanHistory.created_at, ScanHistory.risk_level).where(ScanHistory.created_at >= since))):
        day = as_utc(created).date().isoformat()
        if day in trend:
            trend[day][level] += 1

    return {
        "total": sum(by_type.values()),
        "by_risk": {level: by_risk.get(level, 0) for level in ("LOW", "MEDIUM", "HIGH")},
        "by_type": {kind: by_type.get(kind, 0) for kind in ("url", "email")},
        "trend": [{"date": date, **counts} for date, counts in trend.items()],
    }
