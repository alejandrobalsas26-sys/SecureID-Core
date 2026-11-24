from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.audit.service import anchor_ready_cached, writer_status
from app.auth.ratelimit import ping
from app.db.session import get_engine

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", name="health:live")
def live() -> dict:
    return {"status": "ok"}


@router.get("/ready", name="health:ready")
def ready():
    checks = {"database": False, "redis": False}
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        checks["database"] = True
    except Exception:
        pass
    checks["redis"] = ping()
    anchor_ok = anchor_ready_cached() if checks["database"] else False
    checks["audit_writer"] = writer_status()["healthy"] and anchor_ok
    ok = all(checks.values())
    return JSONResponse({"status": "ready" if ok else "not_ready", "checks": checks}, status_code=200 if ok else 503)
