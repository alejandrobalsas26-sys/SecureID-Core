"""Policy Enforcement Point (pure ASGI middleware).

Intercepts every HTTP request BEFORE routing:

1. Resolves the target route and looks up its explicit policy (registry).
   Unregistered route ⇒ 403 (deny-by-default).
2. Public routes pass through without a subject.
3. Protected routes: strict RS256 access-token validation, subject re-loaded
   from the database (role/state never taken from the token), revocation
   cut-off check, PDP decision with server-side environment (clock, client IP).
4. Deny ⇒ 401/403 + audit event. Permit ⇒ ``AuthContext`` placed in
   ``request.state.auth`` (subject + decision scope/obligations) and an
   ``authz.allowed`` audit event.

Endpoints contain no authorization logic; they only apply the decision's
``scope``/obligations as SQL predicates via the service layer.
"""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from app.audit.service import AuditEvent, AuditWriteError, record, record_best_effort
from app.auth.tokens import TokenClaims, TokenError, decode_token, revoked_by_cutoff
from app.core import clock
from app.core.config import get_settings
from app.db.session import get_sessionmaker
from app.middleware.common import header, resolve_route, send_json, state
from app.models.user import User
from app.policies.model import Role
from app.policies.pdp import Decision, Environment, Subject, config_from_settings, decide
from app.policies.registry import ENDPOINT_POLICIES, PUBLIC_SYSTEM_ROUTES

log = logging.getLogger("secureid.pep")

_DENY_MESSAGES = {
    "rbac_denied": "Permisos insuficientes",
    "outside_working_hours": "Acción no permitida fuera del horario laboral",
    "source_ip_not_allowed": "Acceso no permitido desde esta dirección IP",
    "mfa_required": "Esta acción requiere autenticación multifactor",
    "bootstrap_incomplete": "Complete el arranque de la cuenta: enrole MFA y reemplace la contraseña temporal",
}


@dataclass(frozen=True)
class AuthContext:
    subject: Subject
    decision: Decision
    claims: TokenClaims


def _load_subject(user_id: uuid.UUID) -> tuple[Subject | None, datetime | None, bool]:
    db = get_sessionmaker()()
    try:
        user = db.get(User, user_id)
        if user is None:
            return None, None, False
        subj = Subject(id=user.id, email=user.email, role=Role(user.role), department_id=user.department_id,
                       bootstrap_pending=user.bootstrap_expires_at is not None)
        return subj, user.tokens_valid_after, user.is_active
    finally:
        db.close()


def _origin_allowed(scope: Scope) -> bool:
    """CSRF defence for cookie-authenticated endpoints (OWASP: verify origin with standard headers).

    * Origin present → must be one of the configured trusted origins.
    * Origin absent  → reject only if the browser declares a cross-site request
      (Sec-Fetch-Site); non-browser clients (curl, Burp, scripts) send neither.
    SameSite=Strict on the cookie remains the first layer.
    """
    origin = header(scope, b"origin")
    if origin is not None:
        return origin.strip().lower() in get_settings().trusted_origins
    return (header(scope, b"sec-fetch-site") or "").lower() not in {"cross-site"}


class PEPMiddleware:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        st = state(scope)
        route, child = resolve_route(scope)
        if route is None:  # no match ⇒ router returns 404; nothing to protect
            await self.app(scope, receive, send)
            return

        name = getattr(route, "name", None)
        policy = ENDPOINT_POLICIES.get(name or "")
        base_event = dict(
            source_ip=st.get("client_ip"),
            method=scope.get("method"),
            path=scope.get("path"),
            request_id=st.get("request_id"),
        )

        if policy is None:
            if name in PUBLIC_SYSTEM_ROUTES and get_settings().ENABLE_DOCS and isinstance(route, Route):
                await self.app(scope, receive, send)
                return
            await self._deny_audit(AuditEvent("authz.denied", "denied", reason="unregistered_route", **base_event))
            await send_json(send, 403, {"detail": "Acceso denegado"})
            return

        if policy.cookie_auth and not _origin_allowed(scope):
            await self._deny_audit(AuditEvent("authz.csrf_blocked", "denied", reason="untrusted_origin",
                                              details={"origin": (header(scope, b"origin") or "-")[:200]},
                                              **base_event))
            await send_json(send, 403, {"detail": "Origen no permitido"})
            return

        if policy.public:
            await self.app(scope, receive, send)
            return

        # ---- authentication -------------------------------------------------
        authz = header(scope, b"authorization") or ""
        scheme, _, token = authz.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            await self._deny_audit(AuditEvent("authz.denied", "denied", action=policy.action.value,
                                              reason="missing_token", **base_event))
            await self._unauthorized(send)
            return
        try:
            claims = decode_token(token.strip(), expected_typ="access")
        except TokenError as exc:
            await self._deny_audit(AuditEvent("auth.token_rejected", "denied", action=policy.action.value,
                                              reason=str(exc)[:255], **base_event))
            await self._unauthorized(send)
            return

        try:
            subject, tva, active = await run_in_threadpool(_load_subject, claims.sub)
        except SQLAlchemyError:  # DB unreachable: fail closed with an honest 503 (not a generic 500)
            log.error("PEP could not load subject: database unavailable")
            await send_json(send, 503, {"detail": "Servicio temporalmente no disponible"}, [(b"retry-after", b"5")])
            return
        if subject is None or not active or tva is None or revoked_by_cutoff(claims, tva):
            reason = "unknown_subject" if subject is None else ("account_disabled" if not active else "token_revoked")
            await self._deny_audit(AuditEvent("auth.token_rejected", "denied", actor_id=claims.sub,
                                              action=policy.action.value, reason=reason, **base_event))
            await self._unauthorized(send)
            return

        # ---- authorization ---------------------------------------------------
        env = Environment(now=clock.utcnow(), client_ip=st.get("client_ip"), amr=claims.amr)
        decision = decide(subject, policy.action.value, env, config_from_settings(get_settings()))
        resource_id = next(iter(child.get("path_params", {}).values()), None)
        actor = dict(actor_id=subject.id, actor_email=subject.email, actor_role=subject.role.value)

        if not decision.allow:
            event_type = "authz.privilege_escalation_attempt" if decision.escalation_attempt else "authz.denied"
            await self._deny_audit(AuditEvent(
                event_type, "denied", action=decision.action,
                resource_id=str(resource_id) if resource_id else None,
                reason=f"{decision.rule}:{decision.reason}" if decision.rule else decision.reason,
                details={"privileged_action": decision.privileged}, **actor, **base_event,
            ))
            await send_json(send, 403, {"detail": _DENY_MESSAGES.get(decision.reason, "Acceso denegado")})
            return

        st["auth"] = AuthContext(subject=subject, decision=decision, claims=claims)
        try:  # SEC-02 fail-closed: no audit trail ⇒ the endpoint never runs
            await run_in_threadpool(record, AuditEvent(
                "authz.allowed", "success", action=decision.action,
                resource_id=str(resource_id) if resource_id else None,
                reason=f"scope={decision.scope.value}", **actor, **base_event,
            ))
        except AuditWriteError:
            if policy.audit_fail_open:  # revocations reduce access: let them through, failure already reported
                await self.app(scope, receive, send)
                return
            await send_json(send, 503, {"detail": "Servicio temporalmente no disponible (auditoría)"},
                            [(b"retry-after", b"5")])
            return
        await self.app(scope, receive, send)

    @staticmethod
    async def _deny_audit(ev: AuditEvent) -> None:
        # The request is refused anyway; a lost denial event is reported (CRITICAL + metric).
        await run_in_threadpool(record_best_effort, ev)

    @staticmethod
    async def _unauthorized(send: Send) -> None:
        await send_json(send, 401, {"detail": "No autenticado"}, [(b"www-authenticate", b'Bearer realm="secureid"')])
