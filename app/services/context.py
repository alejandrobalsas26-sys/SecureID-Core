"""Request metadata passed from the API layer to services (for auditing)."""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request

from app.audit.service import AuditEvent, record
from app.middleware.pep import AuthContext


@dataclass(frozen=True)
class RequestMeta:
    client_ip: str | None
    request_id: str | None
    method: str
    path: str
    auth: AuthContext | None = None

    def event(self, event_type: str, outcome: str, **kw) -> AuditEvent:
        actor = {}
        if self.auth is not None and "actor_id" not in kw:
            s = self.auth.subject
            actor = dict(actor_id=s.id, actor_email=s.email, actor_role=s.role.value)
        return AuditEvent(event_type, outcome, source_ip=self.client_ip, request_id=self.request_id,
                          method=self.method, path=self.path, **actor, **kw)

    def audit(self, event_type: str, outcome: str, **kw) -> None:
        record(self.event(event_type, outcome, **kw))


def meta_from(request: Request) -> RequestMeta:
    st = request.state
    return RequestMeta(
        client_ip=getattr(st, "client_ip", None),
        request_id=getattr(st, "request_id", None),
        method=request.method,
        path=request.url.path,
        auth=getattr(st, "auth", None),
    )
