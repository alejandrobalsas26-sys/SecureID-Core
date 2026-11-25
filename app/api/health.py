from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.audit.service import audit_readiness
from app.auth.ratelimit import ping
from app.db.session import get_engine

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", name="health:live")
def live() -> dict:
    return {"status": "ok"}


@router.get("/ready", name="health:ready")
def ready():
    """Readiness = the instance can serve AUDITED requests (fail-closed writes).

    audit_writer is false when (F-05): any worker recorded a real audit write failure in the
    last AUDIT_FAILURE_WINDOW_SECONDS (shared through Redis, cleared early by a durable
    checkpoint), the anchor volume is low on space or not writable, or anchor and database
    disagree. Only a coarse reason code is returned (public endpoint)."""
    checks = {"database": False, "redis": False}
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        checks["database"] = True
    except Exception:
        pass
    checks["redis"] = ping()
    reason = None
    if checks["database"] and checks["redis"]:
        ok, reason = audit_readiness()
    else:
        ok, reason = False, "dependency_unavailable"
    checks["audit_writer"] = ok
    ready_ = all(checks.values())
    body = {"status": "ready" if ready_ else "not_ready", "checks": checks}
    if not ok:
        body["audit_reason"] = reason
    return JSONResponse(body, status_code=200 if ready_ else 503)
