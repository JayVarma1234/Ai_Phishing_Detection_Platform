from fastapi import HTTPException
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from ..models.entities import ScanHistory, User, as_utc
from ..models.schemas import UserUpdateIn
from .scan_controller import filtered_scans, paginate, statistics


def list_users(db: Session) -> list[dict]:
    rows = db.execute(
        select(User, func.count(ScanHistory.id), func.count(ScanHistory.id).filter(ScanHistory.risk_level == "HIGH"))
        .outerjoin(ScanHistory).group_by(User.id).order_by(User.id)
    ).all()
    return [{"id": u.id, "name": u.name, "email": u.email, "role": u.role, "is_active": u.is_active,
             "scans": total, "high_risk": high} for u, total, high in rows]


def update_user(db: Session, admin: User, user_id: int, data: UserUpdateIn) -> None:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    if user.id == admin.id:
        raise HTTPException(400, "You cannot change your own role or status")
    if data.is_active is not None:
        user.is_active = data.is_active
    if data.role is not None:
        user.role = data.role
    db.commit()


def analytics(db: Session) -> dict:
    stats = statistics(db)
    stats["users"] = db.scalar(select(func.count(User.id)))
    stats["active_users"] = db.scalar(select(func.count(User.id)).where(User.is_active))
    return stats


def detection_logs(db: Session, scan_type, risk_level, search, page: int, page_size: int) -> dict:
    query = filtered_scans(scan_type, risk_level, None)
    if search:
        # Search URLs and account emails only, so private email text cannot be probed.
        query = query.join(User).where(or_(
            User.email.icontains(search, autoescape=True),
            and_(ScanHistory.scan_type == "url", ScanHistory.content.icontains(search, autoescape=True)),
        ))
    rows, total = paginate(db, query, page, page_size)
    items = []
    for scan in rows:
        # Email bodies are private: administrators see only the subject line.
        if scan.scan_type == "email":
            lines = scan.content.split("\n", 2)
            preview = lines[1] if len(lines) > 1 else "Email"
        else:
            preview = scan.content
        items.append({"id": scan.id, "user": scan.user.email, "scan_type": scan.scan_type,
                      "preview": preview[:120], "risk_level": scan.risk_level, "score": scan.score,
                      "created_at": as_utc(scan.created_at).isoformat()})
    return {"items": items, "total": total, "page": page, "page_size": page_size}
