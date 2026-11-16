"""Append-only, hash-chained audit trail.

* Written in its own transaction/session so that denied or failed operations are
  recorded even when the business transaction rolls back.
* ``pg_advisory_xact_lock`` serialises writers so the chain is linear.
* row_hash = SHA-256(prev_hash || canonical_json(fields)). ``verify_chain``
  recomputes it; any UPDATE/DELETE done by a superuser bypassing the trigger is
  therefore detectable.
* Sensitive keys are stripped from ``details`` defensively.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db.session import get_sessionmaker
from app.models.audit import AuditLog

log = logging.getLogger("secureid.audit")

GENESIS = "0" * 64
_ADVISORY_KEY = 0x5EC1D  # arbitrary constant for the audit chain lock
_FORBIDDEN_KEY_FRAGMENTS = ("password", "token", "secret", "code", "authorization", "cookie", "hash", "otp")


@dataclass
class AuditEvent:
    event_type: str
    outcome: str  # success | failure | denied | info
    actor_id: uuid.UUID | None = None
    actor_email: str | None = None
    actor_role: str | None = None
    source_ip: str | None = None
    method: str | None = None
    path: str | None = None
    action: str | None = None
    resource_id: str | None = None
    reason: str | None = None
    request_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


def _sanitize(details: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for k, v in details.items():
        if any(f in k.lower() for f in _FORBIDDEN_KEY_FRAGMENTS):
            continue
        clean[k] = v if isinstance(v, (str, int, bool)) or v is None else str(v)
    return clean


def _canonical(fields: dict[str, Any]) -> str:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _fields(occurred_at: datetime, ev: AuditEvent | AuditLog, details: dict[str, Any]) -> dict[str, Any]:
    ip = getattr(ev, "source_ip", None)
    return {
        "occurred_at": occurred_at.astimezone(timezone.utc).isoformat(),
        "event_type": ev.event_type,
        "outcome": ev.outcome,
        "actor_id": str(ev.actor_id) if ev.actor_id else None,
        "actor_email": ev.actor_email,
        "actor_role": ev.actor_role,
        "source_ip": str(ip) if ip is not None else None,
        "method": ev.method,
        "path": ev.path,
        "action": ev.action,
        "resource_id": ev.resource_id,
        "reason": ev.reason,
        "request_id": ev.request_id,
        "details": details,
    }


def compute_hash(prev_hash: str, fields: dict[str, Any]) -> str:
    return hashlib.sha256((prev_hash + _canonical(fields)).encode()).hexdigest()


def record(ev: AuditEvent) -> None:
    """Persist an audit event. Never raises into the request path (logged instead)."""
    details = _sanitize(ev.details)
    if ev.source_ip is not None:
        try:
            ev.source_ip = str(ipaddress.ip_address(ev.source_ip))
        except ValueError:
            ev.source_ip = None
    occurred_at = datetime.now(timezone.utc)
    db: Session = get_sessionmaker()()
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _ADVISORY_KEY})
        prev = db.execute(select(AuditLog.row_hash).order_by(AuditLog.id.desc()).limit(1)).scalar()
        prev_hash = prev or GENESIS
        row = AuditLog(
            occurred_at=occurred_at,
            event_type=ev.event_type,
            outcome=ev.outcome,
            actor_id=ev.actor_id,
            actor_email=ev.actor_email,
            actor_role=ev.actor_role,
            source_ip=ev.source_ip,
            method=ev.method,
            path=ev.path,
            action=ev.action,
            resource_id=ev.resource_id,
            reason=ev.reason,
            request_id=ev.request_id,
            details=details,
            prev_hash=prev_hash,
            row_hash=compute_hash(prev_hash, _fields(occurred_at, ev, details)),
        )
        db.add(row)
        db.commit()
    except Exception:
        db.rollback()
        log.exception("audit write failed for event_type=%s", ev.event_type)
    finally:
        db.close()


@dataclass(frozen=True)
class ChainReport:
    valid: bool
    checked: int
    first_broken_id: int | None
    reason: str | None


def verify_chain(db: Session, batch: int = 1000) -> ChainReport:
    prev_hash = GENESIS
    checked = 0
    last_id = 0
    while True:
        rows = db.execute(
            select(AuditLog).where(AuditLog.id > last_id).order_by(AuditLog.id).limit(batch)
        ).scalars().all()
        if not rows:
            return ChainReport(True, checked, None, None)
        for row in rows:
            if row.prev_hash != prev_hash:
                return ChainReport(False, checked, row.id, "prev_hash no coincide (fila eliminada o reordenada)")
            expected = compute_hash(prev_hash, _fields(row.occurred_at, row, row.details or {}))
            if expected != row.row_hash:
                return ChainReport(False, checked, row.id, "row_hash no coincide (fila modificada)")
            prev_hash = row.row_hash
            checked += 1
            last_id = row.id
