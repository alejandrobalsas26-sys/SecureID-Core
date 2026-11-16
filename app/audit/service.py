"""Append-only, hash-chained audit trail with signed checkpoints and an external anchor.

Reliability policy (SEC-02, docs/security-hardening/02-audit-reliability.md)
---------------------------------------------------------------------------
* ``record()`` RAISES ``AuditWriteError`` when the event cannot be persisted. Callers
  of security-relevant *successful* operations write the audit event BEFORE they
  commit the business transaction, so a lost audit event aborts the operation
  (fail-closed → HTTP 503). An allowed request whose ``authz.allowed`` event
  cannot be written never reaches the endpoint.
* ``record_best_effort()`` is used only where the outcome is already the safe one
  (denials, failed logins, revocations): the response is not changed, but the
  failure is reported as a CRITICAL structured log line that carries the
  sanitised event (secondary sink: container stdout) and is counted in
  ``writer_status()`` (exposed by /health/ready).

Tamper evidence (SEC-03, docs/security-hardening/03-audit-checkpoints.md)
--------------------------------------------------------------------------
* row_hash = SHA-256(prev_hash || canonical_json(fields)) — detects modification,
  mid-chain deletion and reordering.
* Every ``AUDIT_CHECKPOINT_EVERY`` events a checkpoint (last id + hash, chained to
  the previous checkpoint) is signed with an Ed25519 key that only the app holds,
  stored INSERT-only in ``audit_checkpoints`` and appended to an anchor file on a
  volume that the database containers never mount. Deleting trailing rows (or
  checkpoints) with database-level privileges is then detected by ``verify_integrity``.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.session import get_sessionmaker
from app.models.audit import AuditCheckpoint, AuditLog

log = logging.getLogger("secureid.audit")

GENESIS = "0" * 64
_ADVISORY_KEY = 0x5EC1D  # arbitrary constant for the audit chain lock
_FORBIDDEN_KEY_FRAGMENTS = ("password", "token", "secret", "code", "authorization", "cookie", "hash", "otp", "key")
_MAX_VALUE_LEN = 256


class AuditWriteError(RuntimeError):
    """The audit event could not be persisted. Message is safe to log."""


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


# ------------------------------------------------------------ monitoring ---
_stats_lock = threading.Lock()
_stats = {"failures": 0, "last_failure_ts": 0.0, "anchor_failures": 0, "last_anchor_failure_ts": 0.0}


def _note_failure(kind: str = "failures") -> None:
    with _stats_lock:
        _stats[kind] += 1
        _stats["last_failure_ts" if kind == "failures" else "last_anchor_failure_ts"] = time.time()


def writer_status(window_s: int = 60) -> dict[str, Any]:
    with _stats_lock:
        s = dict(_stats)
    now = time.time()
    return {
        "healthy": (now - s["last_failure_ts"] > window_s) and (now - s["last_anchor_failure_ts"] > window_s),
        "failures_total": s["failures"],
        "anchor_failures_total": s["anchor_failures"],
    }


# -------------------------------------------------------------- sanitise ---
def _sanitize(details: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for k, v in details.items():
        if any(f in k.lower() for f in _FORBIDDEN_KEY_FRAGMENTS):
            continue
        if not (isinstance(v, (str, int, bool)) or v is None):
            v = str(v)
        if isinstance(v, str):
            v = v[:_MAX_VALUE_LEN]
        clean[k] = v
    return clean


def _clip(v: str | None, n: int) -> str | None:
    return v[:n] if isinstance(v, str) else v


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


# ----------------------------------------------------------- signing key ---
@lru_cache
def _signing_key() -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(get_settings().AUDIT_SIGNING_KEY.encode(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise RuntimeError("AUDIT_SIGNING_KEY debe ser una clave Ed25519")
    return key


def public_key() -> Ed25519PublicKey:
    return _signing_key().public_key()


def public_key_pem() -> str:
    return public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def key_id() -> str:
    raw = public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def _checkpoint_payload(last_audit_id: int, last_row_hash: str, prev_cp_hash: str, created_at: str, kid: str) -> bytes:
    return _canonical({"v": 1, "last_audit_id": last_audit_id, "last_row_hash": last_row_hash,
                       "prev_checkpoint_hash": prev_cp_hash, "created_at": created_at, "key_id": kid}).encode()


def _cp_hash(signature_b64: str) -> str:
    return hashlib.sha256(signature_b64.encode()).hexdigest()


def _maybe_checkpoint(db: Session, last_row: AuditLog) -> dict[str, Any] | None:
    """Inside the locked audit transaction: sign a checkpoint every N events."""
    every = get_settings().AUDIT_CHECKPOINT_EVERY
    prev = db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.id.desc()).limit(1)).scalar_one_or_none()
    since = last_row.id - (prev.last_audit_id if prev else 0)
    if since < every:
        return None
    created_at = datetime.now(timezone.utc).isoformat()
    prev_hash = _cp_hash(prev.signature) if prev else GENESIS
    kid = key_id()
    sig = base64.b64encode(_signing_key().sign(
        _checkpoint_payload(last_row.id, last_row.row_hash, prev_hash, created_at, kid))).decode()
    cp = AuditCheckpoint(last_audit_id=last_row.id, last_row_hash=last_row.row_hash,
                         prev_checkpoint_hash=prev_hash, created_at_text=created_at, key_id=kid, signature=sig)
    db.add(cp)
    db.flush()
    return {"checkpoint_id": cp.id, "last_audit_id": cp.last_audit_id, "last_row_hash": cp.last_row_hash,
            "prev_checkpoint_hash": prev_hash, "created_at": created_at, "key_id": kid, "signature": sig}


def _append_anchor(entry: dict[str, Any]) -> None:
    """External anchor: append-only JSONL on a volume the DB containers never mount."""
    path = get_settings().AUDIT_ANCHOR_PATH
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, (_canonical(entry) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        _note_failure("anchor_failures")
        log.critical(_canonical({"event": "audit_anchor_write_failed", "checkpoint_id": entry.get("checkpoint_id")}))


# ----------------------------------------------------------------- write ---
def record(ev: AuditEvent) -> None:
    """Persist an audit event or raise AuditWriteError (never silently drops)."""
    details = _sanitize(ev.details)
    if ev.source_ip is not None:
        try:
            ev.source_ip = str(ipaddress.ip_address(ev.source_ip))
        except ValueError:
            ev.source_ip = None
    ev.reason = _clip(ev.reason, 255)
    ev.path = _clip(ev.path, 512)
    ev.actor_email = _clip(ev.actor_email, 254)
    occurred_at = datetime.now(timezone.utc)
    anchor: dict[str, Any] | None = None
    db: Session | None = None
    try:
        db = get_sessionmaker()()
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _ADVISORY_KEY})
        prev = db.execute(select(AuditLog.row_hash).order_by(AuditLog.id.desc()).limit(1)).scalar()
        prev_hash = prev or GENESIS
        row = AuditLog(
            occurred_at=occurred_at, event_type=ev.event_type, outcome=ev.outcome,
            actor_id=ev.actor_id, actor_email=ev.actor_email, actor_role=ev.actor_role,
            source_ip=ev.source_ip, method=ev.method, path=ev.path, action=ev.action,
            resource_id=ev.resource_id, reason=ev.reason, request_id=ev.request_id, details=details,
            prev_hash=prev_hash, row_hash=compute_hash(prev_hash, _fields(occurred_at, ev, details)),
        )
        db.add(row)
        db.flush()
        anchor = _maybe_checkpoint(db, row)
        db.commit()
    except Exception as exc:
        if db is not None:
            try:
                db.rollback()
            except Exception:  # connection already gone
                pass
        _note_failure()
        # Secondary sink: the sanitised event goes to stdout so it is not lost entirely.
        log.critical(_canonical({"event": "audit_write_failed", "error": type(exc).__name__,
                                 "audit_event": _fields(occurred_at, ev, details)}))
        raise AuditWriteError(f"audit write failed: {type(exc).__name__}") from exc
    finally:
        if db is not None:
            db.close()
    if anchor is not None:
        _append_anchor(anchor)


def record_best_effort(ev: AuditEvent) -> bool:
    """For events whose outcome is already the safe one. Returns False on failure."""
    try:
        record(ev)
        return True
    except AuditWriteError:
        return False


# ---------------------------------------------------------------- verify ---
@dataclass(frozen=True)
class ChainReport:
    valid: bool
    checked: int
    first_broken_id: int | None
    reason: str | None
    checkpoints_verified: int = 0
    anchors_verified: int = 0
    unanchored_tail: int = 0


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


def _verify_sig(entry: dict[str, Any]) -> bool:
    try:
        public_key().verify(base64.b64decode(entry["signature"]), _checkpoint_payload(
            int(entry["last_audit_id"]), entry["last_row_hash"], entry["prev_checkpoint_hash"],
            entry["created_at"], entry["key_id"]))
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False


def _read_anchor() -> tuple[list[dict[str, Any]], str | None]:
    path = get_settings().AUDIT_ANCHOR_PATH
    if not os.path.exists(path):
        return [], None
    entries = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                entries.append(json.loads(line))
            except ValueError:
                return entries, f"línea {n} del ancla externa ilegible"
    return entries, None


def verify_integrity(db: Session) -> ChainReport:
    """Chain + signed checkpoints + external anchor. First failure wins."""
    chain = verify_chain(db)
    if not chain.valid:
        return chain

    def row_hash_of(audit_id: int) -> str | None:
        return db.execute(select(AuditLog.row_hash).where(AuditLog.id == audit_id)).scalar()

    # 1) checkpoints stored in the database
    prev_hash, prev_last, n_cp = GENESIS, 0, 0
    db_sigs: set[str] = set()
    for cp in db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.id)).scalars():
        entry = {"last_audit_id": cp.last_audit_id, "last_row_hash": cp.last_row_hash,
                 "prev_checkpoint_hash": cp.prev_checkpoint_hash, "created_at": cp.created_at_text,
                 "key_id": cp.key_id, "signature": cp.signature}
        if not _verify_sig(entry):
            return ChainReport(False, chain.checked, cp.last_audit_id, f"checkpoint {cp.id}: firma inválida", n_cp)
        if cp.prev_checkpoint_hash != prev_hash or cp.last_audit_id < prev_last:
            return ChainReport(False, chain.checked, cp.last_audit_id,
                               f"checkpoint {cp.id}: cadena de checkpoints rota (checkpoint eliminado)", n_cp)
        if row_hash_of(cp.last_audit_id) != cp.last_row_hash:
            return ChainReport(False, chain.checked, cp.last_audit_id,
                               f"checkpoint {cp.id}: la fila {cp.last_audit_id} falta o cambió (truncado)", n_cp)
        prev_hash, prev_last = _cp_hash(cp.signature), cp.last_audit_id
        db_sigs.add(cp.signature)
        n_cp += 1

    # 2) external anchor (survives deletion of rows AND checkpoints by DB-level attackers)
    entries, err = _read_anchor()
    if err:
        return ChainReport(False, chain.checked, None, err, n_cp)
    max_anchored = 0
    for e in entries:
        if not _verify_sig(e):
            return ChainReport(False, chain.checked, None, f"ancla {e.get('checkpoint_id')}: firma inválida", n_cp)
        if e["signature"] not in db_sigs:
            return ChainReport(False, chain.checked, int(e["last_audit_id"]),
                               f"ancla {e.get('checkpoint_id')}: checkpoint ausente en la BD (eliminado)", n_cp)
        if row_hash_of(int(e["last_audit_id"])) != e["last_row_hash"]:
            return ChainReport(False, chain.checked, int(e["last_audit_id"]),
                               f"ancla {e.get('checkpoint_id')}: fila anclada ausente o modificada (truncado)", n_cp)
        max_anchored = max(max_anchored, int(e["last_audit_id"]))

    max_id = db.execute(select(func.max(AuditLog.id))).scalar() or 0
    return ChainReport(True, chain.checked, None, None, n_cp, len(entries), max(0, max_id - max(max_anchored, prev_last)))
