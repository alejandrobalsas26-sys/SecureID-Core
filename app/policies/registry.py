"""Explicit endpoint → policy registry consumed by the PEP.

Every APIRoute must appear here (checked at startup: the app refuses to boot
otherwise). Unknown routes are denied at runtime. Public endpoints are declared
explicitly with ``public=True``; nothing is public by omission.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.policies.model import Action


@dataclass(frozen=True)
class EndpointPolicy:
    action: Action | None = None  # None only for public endpoints
    public: bool = False
    rate_limit: str | None = None  # bucket name handled by RateLimitMiddleware
    cookie_auth: bool = False      # authenticates with the refresh cookie ⇒ CSRF origin check (SEC-06)
    audit_fail_open: bool = False  # revocation endpoints: never blocked by an audit outage (SEC-02)
    note: str = ""


P = EndpointPolicy
A = Action

ENDPOINT_POLICIES: dict[str, EndpointPolicy] = {
    # --- health (public) ---
    "health:live": P(public=True, note="Liveness"),
    "health:ready": P(public=True, note="Readiness: BD + Redis"),
    # --- authentication (public by necessity; each validates its own credential) ---
    "auth:register": P(public=True, rate_limit="register", note="Crea siempre rol employee"),
    "auth:login": P(public=True, rate_limit="login", note="5/min por IP y por email; lockout"),
    "auth:mfa_verify": P(public=True, rate_limit="mfa", note="Requiere mfa_token (JWT typ=mfa)"),
    "auth:refresh": P(public=True, cookie_auth=True, note="Cookie refresh HttpOnly; rotación; Origin verificado"),
    "auth:logout": P(public=True, cookie_auth=True, note="Revoca la familia del refresh; Origin verificado"),
    "auth:reset_request": P(public=True, rate_limit="reset", note="Siempre 202; 5/min por IP y por email"),
    "auth:reset_confirm": P(public=True, rate_limit="reset", note="Token de un solo uso, 15 min"),
    # --- self service (authenticated) ---
    "auth:mfa_enroll": P(A.MFA_MANAGE),
    "auth:mfa_confirm": P(A.MFA_MANAGE),
    "auth:logout_all": P(A.SESSION_REVOKE, audit_fail_open=True),
    "users:me": P(A.PROFILE_READ),
    "users:me_update": P(A.PROFILE_UPDATE),
    "users:password_change": P(A.PASSWORD_CHANGE),
    # --- business ---
    "departments:list": P(A.DEPARTMENT_READ),
    "expenses:create": P(A.EXPENSE_CREATE),
    "expenses:list": P(A.EXPENSE_READ),
    "expenses:get": P(A.EXPENSE_READ),
    "expenses:update": P(A.EXPENSE_UPDATE),
    "expenses:delete": P(A.EXPENSE_DELETE),
    "expenses:approve": P(A.EXPENSE_REVIEW),
    "expenses:reject": P(A.EXPENSE_REVIEW),
    # --- administration ---
    "admin:users_list": P(A.USER_READ),
    "admin:users_update": P(A.USER_UPDATE),
    "admin:users_revoke_sessions": P(A.USER_REVOKE_SESSIONS, audit_fail_open=True),
    "admin:users_unlock": P(A.USER_UNLOCK),
    "admin:departments_create": P(A.DEPARTMENT_CREATE),
    # --- audit ---
    "audit:events": P(A.AUDIT_READ),
    "audit:verify": P(A.AUDIT_VERIFY),
}

# Framework-provided documentation routes (not APIRoute). Toggled by ENABLE_DOCS.
PUBLIC_SYSTEM_ROUTES = frozenset({"openapi", "swagger_ui_html", "swagger_ui_asset", "swagger_ui_redirect", "redoc_html"})


class RegistryError(RuntimeError):
    pass


def validate_routes(app) -> None:
    """Fail fast if any route lacks an explicit policy, or a policy is orphaned."""
    from fastapi.routing import APIRoute

    names: set[str] = set()
    for route in app.routes:
        if isinstance(route, APIRoute):
            if route.name not in ENDPOINT_POLICIES:
                raise RegistryError(f"Ruta sin política registrada: {route.name} {route.path}")
            pol = ENDPOINT_POLICIES[route.name]
            if not pol.public and pol.action is None:
                raise RegistryError(f"Ruta protegida sin acción: {route.name}")
            names.add(route.name)
    orphans = set(ENDPOINT_POLICIES) - names
    if orphans:
        raise RegistryError(f"Políticas sin ruta: {sorted(orphans)}")
