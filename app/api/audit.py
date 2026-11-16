import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import authed_meta
from app.audit.service import key_id, public_key_pem, verify_integrity
from app.db.session import get_db
from app.models.audit import AuditLog
from app.schemas.business import AuditEventOut, ChainReportOut
from app.services.context import RequestMeta

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


def _out(row: AuditLog) -> AuditEventOut:
    data = {c: getattr(row, c) for c in AuditEventOut.model_fields}
    data["source_ip"] = str(row.source_ip) if row.source_ip is not None else None
    return AuditEventOut(**data)


@router.get("/events", name="audit:events", summary="auditor · ABAC-02 · MFA-01 · solo lectura")
def events(event_type: str | None = Query(None, max_length=64), outcome: str | None = Query(None, max_length=16),
           actor_id: uuid.UUID | None = None, since: datetime | None = None, until: datetime | None = None,
           limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
           db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    where = []
    if event_type:
        where.append(AuditLog.event_type == event_type)
    if outcome:
        where.append(AuditLog.outcome == outcome)
    if actor_id:
        where.append(AuditLog.actor_id == actor_id)
    if since:
        where.append(AuditLog.occurred_at >= since)
    if until:
        where.append(AuditLog.occurred_at < until)
    total = db.execute(select(func.count()).select_from(AuditLog).where(*where)).scalar_one()
    rows = db.execute(select(AuditLog).where(*where).order_by(AuditLog.id.desc()).limit(limit).offset(offset)).scalars()
    return {"total": total, "items": [_out(r) for r in rows]}


@router.get("/verify", name="audit:verify", response_model=ChainReportOut,
            summary="auditor · hash-chain + checkpoints Ed25519 + ancla externa")
def verify(db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    r = verify_integrity(db)
    return ChainReportOut(valid=r.valid, checked=r.checked, first_broken_id=r.first_broken_id, reason=r.reason,
                          checkpoints_verified=r.checkpoints_verified, anchors_verified=r.anchors_verified,
                          unanchored_tail=r.unanchored_tail, signing_key_id=key_id(),
                          signing_public_key=public_key_pem())
