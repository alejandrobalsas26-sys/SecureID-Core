"""Rate limiting for brute-force sensitive endpoints (runs BEFORE the PEP and
before any Argon2 work). Two independent counters per bucket: per client IP and
per target identity (email / token), so neither rotating IPs nor rotating
usernames bypasses the limit. Client IP comes from RequestContextMiddleware,
i.e. X-Forwarded-For is ignored unless sent by a trusted proxy.
"""
from __future__ import annotations

import hashlib
import json
import logging

from starlette.concurrency import run_in_threadpool
from starlette.types import Message, Receive, Scope, Send

from app.audit.service import AuditEvent, record_best_effort
from app.auth.ratelimit import RateLimitUnavailable, hit
from app.core.config import get_settings
from app.middleware.common import resolve_route, send_json, state
from app.policies.registry import ENDPOINT_POLICIES

log = logging.getLogger("secureid.ratelimit")
MAX_BODY = 16 * 1024


def normalize_email(raw: str) -> str:
    """Same normalisation the endpoint applies (email-validator: IDNA/NFKC domain, then lower-case),
    so Unicode/case variants of one address share ONE rate-limit bucket (SEC-07)."""
    candidate = raw.strip()
    try:
        from email_validator import EmailNotValidError, validate_email
        candidate = validate_email(candidate, check_deliverability=False).normalized
    except (EmailNotValidError, ValueError, TypeError):
        pass  # invalid addresses are rejected by the endpoint; still bucket the raw value
    return candidate.lower()


def _identity(bucket: str, body: dict) -> str | None:
    if not isinstance(body, dict):
        return None
    if bucket in ("login", "reset") and isinstance(body.get("email"), str):
        return "email:" + normalize_email(body["email"])
    if bucket == "reset" and isinstance(body.get("token"), str):
        return "token:" + hashlib.sha256(body["token"].encode()).hexdigest()
    if bucket == "mfa" and isinstance(body.get("mfa_token"), str):
        return "mfa:" + hashlib.sha256(body["mfa_token"].encode()).hexdigest()
    return None


class RateLimitMiddleware:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        route, _ = resolve_route(scope)
        policy = ENDPOINT_POLICIES.get(getattr(route, "name", ""), None)
        if policy is None or policy.rate_limit is None or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return

        # Buffer the (small) body so we can read the identity and replay it downstream.
        chunks: list[bytes] = []
        size = 0
        more = True
        while more:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            chunk = msg.get("body", b"")
            size += len(chunk)
            if size > MAX_BODY:
                await send_json(send, 413, {"detail": "Cuerpo de la petición demasiado grande"})
                return
            chunks.append(chunk)
            more = msg.get("more_body", False)
        body_bytes = b"".join(chunks)
        try:
            body = json.loads(body_bytes or b"{}")
        except ValueError:
            body = {}

        settings = get_settings()
        st = state(scope)
        bucket = policy.rate_limit
        limit = settings.REGISTER_RATE_LIMIT_MAX if bucket == "register" else settings.RATE_LIMIT_MAX
        keys = [f"ip:{st.get('client_ip')}"]
        ident = _identity(bucket, body)
        if ident:
            keys.append(ident)

        try:
            results = [await run_in_threadpool(hit, bucket, k, limit, settings.RATE_LIMIT_WINDOW_SECONDS) for k in keys]
        except RateLimitUnavailable:
            log.error("Redis unavailable: failing closed for bucket=%s", bucket)
            await send_json(send, 503, {"detail": "Servicio temporalmente no disponible"})
            return

        blocked = [r for r in results if not r.allowed]
        if blocked:
            retry = max(r.retry_after for r in blocked)
            await run_in_threadpool(
                record_best_effort,
                AuditEvent(
                    event_type="auth.rate_limited",
                    outcome="denied",
                    source_ip=st.get("client_ip"),
                    method="POST",
                    path=scope.get("path"),
                    reason=f"bucket={bucket}",
                    request_id=st.get("request_id"),
                    details={"bucket": bucket, "dimension": "ip" if not results[0].allowed else "identity"},
                ),
            )
            await send_json(
                send, 429, {"detail": "Demasiados intentos. Intente más tarde."},
                [(b"retry-after", str(retry).encode())],
            )
            return

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)
