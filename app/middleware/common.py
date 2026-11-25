"""Shared ASGI helpers for middleware."""
from __future__ import annotations

import json
import secrets
from typing import Any

from starlette.routing import Match
from starlette.types import Message, Receive, Scope, Send

from app.core.config import get_settings
from app.core.network import resolve_client_ip


def resolve_route(scope: Scope):
    """Find the route the router *will* dispatch to, before routing happens."""
    app = scope.get("app")
    if app is None:
        return None, {}
    partial = None
    for route in app.router.routes:
        match, child = route.matches(scope)
        if match == Match.FULL:
            return route, child
        if match == Match.PARTIAL and partial is None:
            partial = (route, child)
    # PARTIAL = path matches but method does not: the router answers 405.
    return (partial if partial else (None, {}))


def header(scope: Scope, name: bytes) -> str | None:
    for k, v in scope.get("headers", []):
        if k == name:
            return v.decode("latin-1")
    return None


def state(scope: Scope) -> dict[str, Any]:
    return scope.setdefault("state", {})


async def send_json(send: Send, status: int, body: dict[str, Any], extra_headers: list[tuple[bytes, bytes]] | None = None) -> None:
    payload = json.dumps(body, ensure_ascii=False).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]
    headers += extra_headers or []
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": payload})


class RequestContextMiddleware:
    """Assigns a request id and the trusted client IP (XFF only via trusted proxies)."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        settings = get_settings()
        st = state(scope)
        st["request_id"] = secrets.token_hex(8)
        peer = scope.get("client")[0] if scope.get("client") else None
        st["client_ip"] = resolve_client_ip(peer, header(scope, b"x-forwarded-for"), settings.trusted_proxies)

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                message.setdefault("headers", [])
                message["headers"] = list(message["headers"]) + [(b"x-request-id", st["request_id"].encode())]
            await send(message)

        await self.app(scope, receive, send_wrapper)


class SecurityHeadersMiddleware:
    _COMMON = [
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"no-referrer"),
        (b"cross-origin-opener-policy", b"same-origin"),
        (b"permissions-policy", b"geolocation=(), camera=(), microphone=()"),
    ]

    _DOCS_CSP = (b"default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                 b"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
                 b"base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope.get("path", "")
        is_docs = path.startswith("/docs") or path.startswith("/redoc") or path == "/openapi.json"

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                hdrs = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"server"]
                hdrs += self._COMMON
                if not is_docs:
                    hdrs.append((b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"))
                    hdrs.append((b"cache-control", b"no-store"))
                else:
                    # F-11: Swagger UI is self-hosted; no third-party origin, no inline script.
                    # style-src needs 'unsafe-inline' (swagger-ui sets style attributes at runtime).
                    hdrs.append((b"content-security-policy", self._DOCS_CSP))
                message["headers"] = hdrs
            await send(message)

        await self.app(scope, receive, send_wrapper)
