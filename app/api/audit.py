import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import authed_meta
from app.audit.service import key_id, public_key_pem, record_best_effort, verify_integrity
from app.auth.ratelimit import RateLimitUnavailable, acquire_singleflight, hit, release_singleflight
from app.core.config import get_settings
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
            summary="auditor · hash-chain + checkpoints Ed25519 + ancla externa · limitado")
def verify(meta: RequestMeta = Depends(authed_meta)):
    """Runs only AFTER the PEP authorised the caller (auditor + MFA + ABAC-02), so the limit
    cannot be consumed by unauthenticated clients. Per-subject sliding window plus a
    cluster-wide single-flight: at most one full verification at a time."""
    s = get_settings()
    subject = str(meta.auth.subject.id) if meta.auth else "anonymous"
    try:
        allowed = hit("audit_verify", f"sub:{subject}", s.AUDIT_VERIFY_RATE_MAX,
                      s.AUDIT_VERIFY_RATE_WINDOW_SECONDS)
        token = acquire_singleflight("audit_verify", s.AUDIT_VERIFY_MAX_SECONDS * 1000) if allowed.allowed else None
    except RateLimitUnavailable:
        return JSONResponse({"detail": "Servicio temporalmente no disponible"}, status_code=503,
                            headers={"Retry-After": "5"})
    if token is None:
        why = "rate_limit" if not allowed.allowed else "verification_in_progress"
        record_best_effort(meta.event("audit.verify_throttled", "denied", reason=why, details={"limit": why}))
        retry = str(allowed.retry_after if not allowed.allowed else 5)
        return JSONResponse({"detail": "Verificación limitada; intente más tarde"}, status_code=429,
                            headers={"Retry-After": retry})
    try:
        r = verify_integrity()
    except Exception:
        return JSONResponse({"detail": "Verificación no disponible"}, status_code=503, headers={"Retry-After": "5"})
    finally:
        release_singleflight("audit_verify", token)
    return ChainReportOut(valid=r.valid, checked=r.checked, first_broken_id=r.first_broken_id, reason=r.reason,
                          checkpoints_verified=r.checkpoints_verified, anchors_verified=r.anchors_verified,
                          unanchored_tail=r.unanchored_tail, signing_key_id=key_id(),
                          signing_public_key=public_key_pem())
