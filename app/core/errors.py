"""Error types and safe handlers (no stack traces, no echoed input)."""
from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("secureid.errors")


class ServiceError(Exception):
    def __init__(self, status_code: int, detail: str, headers: dict[str, str] | None = None) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.headers = headers


def install_error_handlers(app: FastAPI) -> None:
    from app.audit.service import AuditWriteError

    @app.exception_handler(AuditWriteError)
    async def _audit_unavailable(_: Request, exc: AuditWriteError):
        # SEC-02 fail-closed: the business transaction was rolled back by get_db().
        return JSONResponse({"detail": "Servicio temporalmente no disponible (auditoría)"}, status_code=503,
                            headers={"Retry-After": "5"})

    @app.exception_handler(ServiceError)
    async def _service_error(_: Request, exc: ServiceError):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    from sqlalchemy.exc import OperationalError

    @app.exception_handler(OperationalError)
    async def _db_unavailable(_: Request, exc: OperationalError):
        log.error("database unavailable: %s", type(exc.orig).__name__ if exc.orig else "OperationalError")
        return JSONResponse({"detail": "Servicio temporalmente no disponible"}, status_code=503,
                            headers={"Retry-After": "5"})

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError):
        # Never echo the submitted input (it may contain passwords).
        errors = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", ""), "type": e.get("type", "")} for e in exc.errors()]
        return JSONResponse({"detail": "Datos de entrada inválidos", "errors": errors}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException):
        return JSONResponse({"detail": exc.detail if exc.status_code < 500 else "Error interno"},
                            status_code=exc.status_code, headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.exception("unhandled error request_id=%s", getattr(request.state, "request_id", "-"))
        return JSONResponse({"detail": "Error interno"}, status_code=500)
