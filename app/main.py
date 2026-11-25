"""Application factory. Middleware order (outermost first):
SecurityHeaders → RequestContext → RateLimit → PEP → router."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from fastapi.routing import APIRoute

from app.api import admin, audit, auth, expenses, health, users
from app.audit.service import assert_anchor_ready_on_startup
from app.core.config import get_settings
from app.core.errors import install_error_handlers
from app.core.logging import configure_logging
from app.middleware.common import RequestContextMiddleware, SecurityHeadersMiddleware
from app.middleware.pep import PEPMiddleware
from app.middleware.ratelimit import RateLimitMiddleware
from app.policies.registry import ENDPOINT_POLICIES, validate_routes


@asynccontextmanager
async def _lifespan(app: FastAPI):
    settings = get_settings()
    assert_anchor_ready_on_startup()
    if settings.DEPLOYMENT_PROFILE == "hardened":
        # SEC-08 guard: refuse to serve while synthetic lab accounts are still enabled.
        from app.core.demo import active_demo_accounts
        from app.db.session import get_sessionmaker
        with get_sessionmaker()() as db:
            if active_demo_accounts(db):
                raise RuntimeError("Perfil hardened con cuentas demo activas: ejecute `migrate` (las desactiva)")
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.LOG_LEVEL)
    docs = settings.ENABLE_DOCS
    app = FastAPI(
        lifespan=_lifespan,
        title=settings.APP_NAME,
        version="1.2.0",
        description="API de identidad y control de acceso (RBAC + ABAC, PDP/PEP, audit log inmutable).",
        docs_url=None,  # self-hosted Swagger UI below (F-11): no CDN, strict CSP
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    for r in (health.router, auth.router, users.router, expenses.router, admin.router, audit.router):
        app.include_router(r)
    if docs:
        from app.api import docs as docs_ui
        docs_ui.install(app, settings.APP_NAME)
    install_error_handlers(app)

    # add_middleware prepends: last added = outermost.
    app.add_middleware(PEPMiddleware)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)

    validate_routes(app)  # fail fast: every route must have an explicit policy

    # The PEP authenticates tokens at middleware level. Declare the very same
    # boundary in OpenAPI so Swagger UI can send Bearer JWTs without changing
    # any runtime authorization policy or requiring a redundant dependency.
    for route in app.routes:
        if isinstance(route, APIRoute) and not ENDPOINT_POLICIES[route.name].public:
            route.openapi_extra = {**(route.openapi_extra or {}), "security": [{"BearerAuth": []}]}

    def custom_openapi():
        if app.openapi_schema is None:
            schema = get_openapi(title=app.title, version=app.version,
                                 description=app.description, routes=app.routes)
            schema.setdefault("components", {}).setdefault("securitySchemes", {})["BearerAuth"] = {
                "type": "http", "scheme": "bearer", "bearerFormat": "JWT",
                "description": "JWT de acceso de SecureID Core. Los roles privilegiados requieren MFA.",
            }
            app.openapi_schema = schema
        return app.openapi_schema

    app.openapi = custom_openapi
    return app


app = None  # created lazily by uvicorn --factory or tests


def get_app() -> FastAPI:
    global app
    if app is None:
        app = create_app()
    return app
