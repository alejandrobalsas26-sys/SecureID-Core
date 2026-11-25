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
  the previous checkpoint) is signed with an Ed25519 key that only the app holds.
  Its external anchor is fsynced BEFORE committing the database transaction, behind a
  write-ahead intent (app/audit/anchor.py). A failed append is truncated back to its
  base offset; leftovers are resolved by the next lock holder: aborted/torn appends
  are repaired automatically WITH quarantined evidence and a chain event, a complete
  signed line whose commit is not in the database (orphan) is never discarded
  automatically and requires ``scripts/audit_reconcile.py`` (05-anchor-recovery.md).
* ``verify_integrity`` holds the writer lock only to pin a REPEATABLE READ snapshot and
  the anchor size, then scans without blocking writers.
"""
from __future__ import annotations

import base64
import binascii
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

from app.audit import anchor
from app.audit.anchor import AnchorAppendFailed, AnchorStateError
from app.audit.canonical import canonical
from app.core.config import get_settings
from app.db.session import get_engine, get_sessionmaker
from app.models.audit import AuditCheckpoint, AuditLog

log = logging.getLogger("secureid.audit")

GENESIS = "0" * 64
_ADVISORY_KEY = 0x5EC1D  # arbitrary constant for the audit chain lock
_FORBIDDEN_KEY_FRAGMENTS = ("password", "token", "secret", "code", "authorization", "cookie", "hash", "otp", "key")
_MAX_VALUE_LEN = 256
_MAX_STEPS = 16  # recovery/evidence transactions allowed before giving up on one write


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
_stats = {"failures": 0, "last_failure_ts": 0.0, "anchor_failures": 0, "last_anchor_failure_ts": 0.0,
          # Unlogged recovery evidence may exist (set at import, after any repair, at startup).
          "evidence_scan": True,
          # mtime of the quarantine directory at this worker's last empty scan (shared FS state)
          "quarantine_mark": None}


def _note_failure(kind: str = "failures") -> None:
    with _stats_lock:
        _stats[kind] += 1
        _stats["last_failure_ts" if kind == "failures" else "last_anchor_failure_ts"] = time.time()
    _invalidate_ready()
    _publish_degraded("anchor" if kind == "anchor_failures" else "write")


# ------------------------------------------ shared writer health (F-05) ---
# A real write failure in ANY worker/process marks the writer degraded for every worker:
# the flag lives in Redis (same instance as rate limiting) with a TTL, so it is never
# sticky. "anchor" failures (ENOSPC/EACCES/IO on the anchor volume) are only cleared
# early by a later DURABLE checkpoint (append+fsync+commit): the 9 out of 10 writes that
# do not touch the anchor must not hide a full anchor volume. "write" failures (DB, lock
# timeout) are cleared by any later successful write.
_DEGRADED_KEY = "audit:writer:degraded"
_clear_state = {"last_check": 0.0}


def _redis():
    from app.auth.ratelimit import get_redis
    return get_redis()


def _publish_degraded(kind: str) -> None:
    window = get_settings().AUDIT_FAILURE_WINDOW_SECONDS
    if window <= 0:
        return
    value = canonical({"kind": kind, "ts": round(time.time(), 3), "pid": os.getpid()})
    try:
        r = _redis()
        if kind == "anchor":
            r.set(_DEGRADED_KEY, value, ex=window)
        elif not r.set(_DEGRADED_KEY, value, ex=window, nx=True):
            r.expire(_DEGRADED_KEY, window)  # keep an existing "anchor" record, refresh its window
    except Exception:  # Redis down ⇒ readiness reports redis=false anyway
        log.warning(canonical({"event": "audit_degraded_flag_unavailable", "kind": kind}))


def _clear_degraded(durable_checkpoint: bool) -> None:
    now = time.monotonic()
    if not durable_checkpoint and now - _clear_state["last_check"] < 1.0:
        return  # at most one Redis round trip per second per worker on the hot path
    _clear_state["last_check"] = now
    try:
        r = _redis()
        raw = r.get(_DEGRADED_KEY)
        if raw is None:
            return
        if durable_checkpoint or json.loads(raw).get("kind") != "anchor":
            r.delete(_DEGRADED_KEY)
            _invalidate_ready()
    except Exception:
        pass


def shared_writer_degraded() -> dict[str, Any] | None:
    """Failure record published by any worker within the window, or None. Raises if Redis
    is unreachable (the caller reports not_ready)."""
    raw = _redis().get(_DEGRADED_KEY)
    if raw is None:
        return None
    try:
        rec = json.loads(raw)
        return rec if isinstance(rec, dict) else {"kind": "unknown"}
    except ValueError:
        return {"kind": "unknown"}


# ------------------------------------- bounded, sanitised secondary sink ---
_sink_lock = threading.Lock()
_sink = {"window_start": float("-inf"), "count": 0, "suppressed": {}}


def _mask_email(v: Any) -> Any:
    if not isinstance(v, str) or "@" not in v:
        return v
    local, _, domain = v.rpartition("@")
    return (local[:1] or "?") + "***@" + domain


def _sink_fields(occurred_at: datetime, ev: AuditEvent, details: dict[str, Any]) -> dict[str, Any]:
    """Audit event for stdout: no e-mail addresses in clear (F-07); details already sanitised."""
    f = _fields(occurred_at, ev, details)
    f["actor_email"] = _mask_email(f["actor_email"])
    f["details"] = {k: (_mask_email(v) if "email" in k.lower() else v) for k, v in (details or {}).items()}
    return f


def _secondary_sink(payload: dict[str, Any]) -> None:
    """CRITICAL line per failed write, at most AUDIT_FAILURE_LOG_BURST per worker per minute;
    the rest are summarised (count per event type) when the next window opens (F-07)."""
    burst = get_settings().AUDIT_FAILURE_LOG_BURST
    now = time.monotonic()
    with _sink_lock:
        summary = None
        if now - _sink["window_start"] >= 60:
            if _sink["suppressed"]:
                summary = dict(_sink["suppressed"])
            _sink.update(window_start=now, count=0, suppressed={})
        _sink["count"] += 1
        emit = _sink["count"] <= burst
        if not emit:
            et = (payload.get("audit_event") or {}).get("event_type") or payload.get("event")
            _sink["suppressed"][et] = _sink["suppressed"].get(et, 0) + 1
    if summary:
        log.critical(canonical({"event": "audit_secondary_sink_suppressed", "window_s": 60,
                                "total": sum(summary.values()), "by_event_type": summary}))
    if emit:
        log.critical(canonical(payload))


_ready_lock = threading.Lock()
_ready = {"ts": float("-inf"), "ok": False}


def _invalidate_ready() -> None:
    _ready["ts"] = float("-inf")


def _quarantine_mark() -> int | None:
    try:
        return os.stat(anchor.quarantine_dir()).st_mtime_ns
    except OSError:
        return None


def _evidence_scan_due() -> tuple[bool, int | None]:
    """Scan for unlogged recovery evidence when this worker flagged it OR when the shared
    quarantine directory changed since this worker last scanned (another worker/process
    quarantined something). One stat per write; it can only ADD a scan, never skip one."""
    mark = _quarantine_mark()
    return bool(_stats["evidence_scan"]) or mark != _stats.get("quarantine_mark"), mark


def _flag_evidence_scan() -> None:
    with _stats_lock:
        _stats["evidence_scan"] = True


def writer_status(window_s: int = 60) -> dict[str, Any]:
    """Per-worker counters. Anchor health is NOT a sticky per-worker flag any more: readiness
    derives it from the shared files + database (``anchor_consistent``), so every worker
    reports the same state and a repaired anchor is only reported healthy once verified."""
    with _stats_lock:
        s = dict(_stats)
    now = time.time()
    return {
        "healthy": now - s["last_failure_ts"] > window_s,
        "failures_total": s["failures"],
        "anchor_failures_total": s["anchor_failures"],
        "recent_anchor_failure": now - s["last_anchor_failure_ts"] <= window_s,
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


_canonical = canonical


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


def _checkpoint_due(db: Session, last_row: AuditLog) -> tuple[bool, AuditCheckpoint | None]:
    every = get_settings().AUDIT_CHECKPOINT_EVERY
    prev = db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.id.desc()).limit(1)).scalar_one_or_none()
    since = last_row.id - (prev.last_audit_id if prev else 0)
    return since >= every, prev


def _make_checkpoint(db: Session, last_row: AuditLog, prev: AuditCheckpoint | None) -> dict[str, Any]:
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


# ------------------------------------------------------------- locking ---
def _lock(db: Session, timeout_ms: int | None = None) -> None:
    """Transaction-scoped writer lock, bounded wait (lock_timeout covers advisory locks)."""
    t = int(timeout_ms or get_settings().AUDIT_LOCK_TIMEOUT_MS)
    db.execute(text(f"SET LOCAL lock_timeout = '{t}ms'"))
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _ADVISORY_KEY})


# --------------------------------------------------- anchor <-> DB state ---
def _db_has_checkpoint(db: Session, signature: Any) -> bool:
    if not isinstance(signature, str):
        return False
    return db.execute(select(AuditCheckpoint.id).where(AuditCheckpoint.signature == signature)).first() is not None


def _latest_checkpoint_sig(db: Session) -> str | None:
    return db.execute(select(AuditCheckpoint.signature).order_by(AuditCheckpoint.id.desc()).limit(1)).scalar()


def _tail_problem(db: Session, count_lines: bool) -> str | None:
    """Write-path guard (caller holds the lock). None when appending is safe.

    O(1) in the anchor size: reads only the last line (bounded backwards read), parses
    one JSON object and verifies one Ed25519 signature against the database head.
    ``count_lines`` adds a newline count of the whole file (C speed, no parsing); it is
    used right before every append and by readiness. Corruption in the MIDDLE of the
    file is the job of ``verify_integrity`` (startup + /audit/verify), which is unchanged.
    """
    if os.path.exists(anchor.intent_path()):
        return "escritura de ancla pendiente de resolución (intent presente)"
    last_sig = _latest_checkpoint_sig(db)
    size = anchor.current_size()
    if size == 0:
        return None if last_sig is None else "ancla externa vacía o ausente con checkpoints en BD"
    line, _ = anchor.last_line_before(size)
    if line is None:
        return "cola del ancla externa incompleta (fragmento sin salto de línea)"
    try:
        entry = json.loads(line)
    except (ValueError, UnicodeError):
        return "última línea del ancla externa ilegible"
    if not isinstance(entry, dict) or not _verify_sig(entry):
        return "última línea del ancla externa con firma inválida"
    if entry.get("signature") != last_sig:
        return "el último anclaje externo no coincide con el último checkpoint de la BD (huérfano o borrado)"
    if count_lines:
        n_cp = db.execute(select(func.count(AuditCheckpoint.id))).scalar_one()
        n_lines = anchor.count_lines()
        if n_lines != n_cp:
            return f"ancla externa con {n_lines} líneas para {n_cp} checkpoints en BD"
    return None


@dataclass(frozen=True)
class PendingAnchor:
    kind: str  # aborted | torn | committed | orphan | inconsistent
    reason: str
    base: int = 0
    size: int = 0
    intent: dict[str, Any] | None = None


def classify_intent(db: Session, intent: dict[str, Any]) -> PendingAnchor:
    """What happened to the write described by ``intent``? Caller holds the lock, so the
    writer that left it has finished (committed or aborted) and nobody else is appending."""
    entry, base, size = intent["entry"], intent["base_size"], anchor.current_size()

    def bad(reason: str) -> PendingAnchor:
        return PendingAnchor("inconsistent", reason, base, size, intent)

    line = anchor.line_of(entry)
    if anchor.sha256(line) != intent["line_sha256"]:
        return bad("el intent no coincide con su propia entrada")
    if not _verify_sig(entry):
        return bad("la entrada del intent no tiene una firma válida de esta clave")
    if size < base:
        return bad("el ancla es más corta que la base del intent (historia confirmada truncada)")
    if base > 0:
        prev, _ = anchor.last_line_before(base)
        if prev is None or anchor.sha256(prev) != intent.get("prev_line_sha256"):
            return bad("la línea anterior a la base del intent cambió")
    if size - base > len(line):
        return bad("hay más bytes tras la base de los que el intent puede explicar")
    in_db = _db_has_checkpoint(db, entry.get("signature"))
    frag = anchor.read_range(base, size)
    if not frag:
        if in_db:
            return bad("checkpoint confirmado en BD sin su línea en el ancla")
        return PendingAnchor("aborted", "append abortado y revertido antes del commit", base, size, intent)
    if frag == line:
        if in_db:
            return PendingAnchor("committed", "commit confirmado en BD; solo faltaba borrar el intent", base, size, intent)
        return PendingAnchor("orphan", "línea firmada completa sin checkpoint en BD (commit no confirmado)",
                             base, size, intent)
    if len(frag) < len(line) and line.startswith(frag):  # strict prefix ⇒ contains no newline
        if in_db:
            return bad("fragmento parcial pero el checkpoint figura en BD")
        return PendingAnchor("torn", "fragmento parcial de un append no confirmado", base, size, intent)
    return bad("contenido inesperado después de la base del intent")


def _find_torn_evidence(db: Session, size: int) -> tuple[str, int] | None:
    """Resume a torn-tail repair interrupted after the intent was quarantined."""
    q = anchor.quarantine_dir()
    for name in anchor.list_quarantine():
        m = anchor.QUARANTINE_RE.match(name)
        if not m or m.group(1) != "torn" or int(m.group(4)) + int(m.group(5)) != size:
            continue
        try:
            intent = anchor.read_intent(os.path.join(q, name))
        except AnchorStateError:
            continue
        if intent is None or intent["base_size"] != int(m.group(4)):
            continue
        p = classify_intent(db, intent)
        if p.kind == "torn" and p.size - p.base == int(m.group(5)):
            return name, p.base
    return None


def _settle(db: Session) -> bool:
    """Resolve leftovers of an interrupted anchor write. Caller holds the lock.

    Returns True when it changed files (caller restarts with a fresh transaction).
    Raises AuditWriteError for every state that must not be repaired automatically.
    """
    try:
        intent = anchor.read_intent()
    except AnchorStateError as exc:
        _note_failure("anchor_failures")
        raise AuditWriteError(f"ancla externa requiere revisión del operador: {exc}") from exc
    if intent is None:
        size = anchor.current_size()
        if size and anchor.read_range(size - 1, size) != b"\n":
            found = _find_torn_evidence(db, size)
            if found:
                name, base = found
                _invalidate_ready()
                anchor.truncate_to(base)
                _flag_evidence_scan()
                log.critical(canonical({"event": "audit_anchor_torn_repair_resumed", "evidence": name,
                                        "base_size": base, "fragment_len": size - base}))
                return True
        return False
    p = classify_intent(db, intent)
    _invalidate_ready()
    if p.kind == "committed":
        anchor.clear_intent()
        log.warning(canonical({"event": "audit_anchor_intent_confirmed", "checkpoint_id": intent["entry"].get("checkpoint_id")}))
        return True
    if p.kind == "aborted":
        name = anchor.quarantine_intent("aborted", p.base, 0)
        _flag_evidence_scan()
        log.critical(canonical({"event": "audit_anchor_aborted_quarantined", "evidence": name}))
        return True
    if p.kind == "torn":
        # Evidence first (rename needs no free data blocks), then remove the fragment.
        # A crash in between is resumed by _find_torn_evidence on the next attempt.
        name = anchor.quarantine_intent("torn", p.base, p.size - p.base)
        _flag_evidence_scan()
        anchor.truncate_to(p.base)
        log.critical(canonical({"event": "audit_anchor_torn_repaired", "evidence": name,
                                "base_size": p.base, "fragment_len": p.size - p.base}))
        return True
    _note_failure("anchor_failures")
    log.critical(canonical({"event": "audit_anchor_needs_operator", "kind": p.kind, "reason": p.reason}))
    raise AuditWriteError(f"ancla externa requiere reconciliación del operador ({p.kind}): {p.reason}")


# ---------------------------------------------------- recovery evidence ---
RECOVERY_EVENTS = {"torn": "audit.anchor_torn_repaired", "aborted": "audit.anchor_write_aborted",
                   "reconcile": "audit.anchor_orphan_quarantined", "restore": "audit.anchor_restored"}


def _evidence_logged(db: Session, name: str) -> bool:
    return db.execute(select(AuditLog.id).where(
        AuditLog.event_type.in_(list(RECOVERY_EVENTS.values())),
        AuditLog.details["evidence"].astext == name).limit(1)).first() is not None


def _next_unlogged_evidence(db: Session) -> AuditEvent | None:
    q = anchor.quarantine_dir()
    for name in anchor.list_quarantine():
        m = anchor.QUARANTINE_RE.match(name)
        if m:
            if _evidence_logged(db, name):
                continue
            try:
                intent = anchor.read_intent(os.path.join(q, name)) or {}
            except AnchorStateError:
                intent = {}
            entry = intent.get("entry") or {}
            if not _verify_sig(entry):
                # Only the app can produce signed entries: a forged/garbled quarantine file
                # must not inject a fake "recovery" into the trail. Reported, not logged.
                log.critical(canonical({"event": "audit_evidence_unverifiable", "evidence": name}))
                continue
            kind = m.group(1)
            return AuditEvent(
                RECOVERY_EVENTS[kind], "info",
                reason=("Recuperación automática del ancla: fragmento incompleto eliminado; evidencia en cuarentena"
                        if kind == "torn" else "Escritura de ancla abortada y revertida; evidencia en cuarentena"),
                details={"evidence": name, "base_size": int(m.group(4)), "fragment_len": int(m.group(5)),
                         "checkpoint_signature": entry.get("signature"), "anchored_audit_id": entry.get("last_audit_id"),
                         "intent_pid": intent.get("pid")})
        if anchor.RECONCILE_RE.match(name) and not _evidence_logged(db, name):
            from app.audit.reconcile import reconcile_event_if_applied
            ev = reconcile_event_if_applied(name)
            if ev is not None:
                return ev
        if anchor.RESTORE_RE.match(name) and not _evidence_logged(db, name):
            from app.audit.backup import restore_event_if_applied
            ev = restore_event_if_applied(name)
            if ev is not None:
                return ev
    return None


# ----------------------------------------------------------------- write ---
def _write_locked(db: Session, ev: AuditEvent, occurred_at: datetime, details: dict[str, Any]) -> bool:
    """Insert one chained row (+ checkpoint/anchor when due). Returns True if an intent was written."""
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
    due, prev_cp = _checkpoint_due(db, row)
    if not due:
        return False
    problem = _tail_problem(db, count_lines=True)  # never append on top of a mismatching file
    if problem:
        raise AuditWriteError(problem)
    entry = _make_checkpoint(db, row, prev_cp)
    base = anchor.current_size()
    try:
        anchor.write_intent(entry, base)
        anchor.append_durable(entry, base)
    except (OSError, AnchorStateError) as exc:
        _note_failure("anchor_failures")
        log.critical(canonical({"event": "audit_anchor_write_failed", "checkpoint_id": entry["checkpoint_id"],
                                "error": type(getattr(exc, "cause", exc)).__name__,
                                "rolled_back": getattr(exc, "rolled_back", None)}))
        raise
    return True


def _clear_intent_after_commit() -> None:
    try:
        anchor.clear_intent()
    except OSError as exc:
        # Harmless: the next lock holder sees the checkpoint in the DB and clears it.
        log.warning(canonical({"event": "audit_anchor_intent_not_cleared", "error": type(exc).__name__}))


def _normalise(ev: AuditEvent) -> dict[str, Any]:
    details = _sanitize(ev.details)
    if ev.source_ip is not None:
        try:
            ev.source_ip = str(ipaddress.ip_address(ev.source_ip))
        except ValueError:
            ev.source_ip = None
    ev.reason = _clip(ev.reason, 255)
    ev.path = _clip(ev.path, 512)
    ev.actor_email = _clip(ev.actor_email, 254)
    return details


def _session_lock(conn) -> None:
    """Session-level writer lock on a dedicated connection. Unlike the xact lock it is
    still held AFTER commit, so the post-commit intent removal is serialised too (an
    unlink outside the lock could delete another worker's in-flight intent)."""
    t = int(get_settings().AUDIT_LOCK_TIMEOUT_MS)
    try:
        conn.execute(text(f"SET LOCAL lock_timeout = '{t}ms'"))
        conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": _ADVISORY_KEY})
        conn.commit()
    except BaseException:
        # Lock possibly granted (e.g. COMMIT lost after the grant): never return this
        # connection to the pool. Invalidation closes the backend, which releases any
        # session-level lock it holds; the caller then just closes the connection.
        conn.invalidate()
        raise


def _run(ev: AuditEvent | None) -> None:
    """Write ``ev`` (or only pending recovery evidence when ev is None).

    Each loop iteration is ONE locked transaction that does exactly one of: repair a
    leftover anchor write, log one piece of recovery evidence, or write ``ev``. One
    checkpoint per transaction at most, so a single intent file is enough.
    """
    details = _normalise(ev) if ev is not None else {}
    occurred_at = datetime.now(timezone.utc)
    for _ in range(_MAX_STEPS):
        conn = None
        db: Session | None = None
        locked = False
        try:
            conn = get_engine().connect()
            _session_lock(conn)
            locked = True
            db = get_sessionmaker()(bind=conn)
            if _settle(db):
                db.commit()
                continue
            scan, qmark = _evidence_scan_due()
            item = _next_unlogged_evidence(db) if scan else None
            if item is None:
                with _stats_lock:
                    _stats["evidence_scan"] = False
                    _stats["quarantine_mark"] = qmark
                if ev is None:
                    db.commit()
                    return
            problem = _tail_problem(db, count_lines=False)
            if problem:
                raise AuditWriteError(problem)
            if item is not None:
                wrote_intent = _write_locked(db, item, datetime.now(timezone.utc), _normalise(item))
            else:
                wrote_intent = _write_locked(db, ev, occurred_at, details)
            db.commit()
            if wrote_intent:
                _clear_intent_after_commit()  # still under the session lock
            _clear_degraded(durable_checkpoint=wrote_intent)
            if item is None:
                return
        except Exception as exc:
            if db is not None:
                try:
                    db.rollback()
                except Exception:  # connection already gone
                    pass
            _note_failure()
            if ev is not None:
                # Secondary sink: the sanitised event goes to stdout so it is not lost entirely.
                _secondary_sink({"event": "audit_write_failed", "error": type(exc).__name__,
                                 "audit_event": _sink_fields(occurred_at, ev, details)})
            cause = f": {exc}" if isinstance(exc, (AuditWriteError, AnchorStateError)) else ""
            raise AuditWriteError(f"audit write failed: {type(exc).__name__}{cause}") from exc
        finally:
            if db is not None:
                db.close()
            if locked:
                try:
                    _session_unlock(conn)
                except Exception:
                    log.error("audit session lock release failed; connection invalidated")
            if conn is not None:
                conn.close()
    _note_failure()
    # VM-AUDIT F-06: same secondary sink as the exception path, so a non-converging write is visible
    _secondary_sink({"event": "audit_write_not_converged", "max_steps": _MAX_STEPS,
                     "audit_event": _sink_fields(occurred_at, ev, details) if ev is not None else None})
    raise AuditWriteError("la recuperación del ancla no convergió")


def record(ev: AuditEvent) -> None:
    """Persist an audit event or raise AuditWriteError (never silently drops)."""
    _run(ev)


def flush_recovery_evidence() -> None:
    """Write a chain event for every quarantined recovery artefact that has none yet."""
    _flag_evidence_scan()
    _run(None)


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
        public_key().verify(base64.b64decode(entry["signature"], validate=True), _checkpoint_payload(
            int(entry["last_audit_id"]), entry["last_row_hash"], entry["prev_checkpoint_hash"],
            entry["created_at"], entry["key_id"]))
        return True
    except (InvalidSignature, binascii.Error, KeyError, ValueError, TypeError):
        return False


def _parse_anchor(data: bytes) -> tuple[list[dict[str, Any]], str | None]:
    if data and not data.endswith(b"\n"):
        return [], "cola del ancla externa incompleta (fragmento sin salto de línea)"
    entries: list[dict[str, Any]] = []
    for n, line in enumerate(data.split(b"\n")[:-1] if data else [], 1):
        if not line.strip():
            return entries, f"línea {n} del ancla externa vacía"
        try:
            entry = json.loads(line)
        except (ValueError, UnicodeError):
            return entries, f"línea {n} del ancla externa ilegible"
        if not isinstance(entry, dict):
            return entries, f"línea {n} del ancla externa no es un objeto"
        entries.append(entry)
    return entries, None


@dataclass
class _Snapshot:
    fd: int | None
    size: int
    intent_present: bool


def _session_unlock(conn) -> None:
    try:
        released = conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _ADVISORY_KEY}).scalar()
    except Exception:
        conn.invalidate()  # closing the backend releases every session-level lock
        raise
    if not released:
        conn.invalidate()
        raise RuntimeError("el bloqueo de auditoría no estaba retenido por esta sesión")


def _take_snapshot(conn) -> _Snapshot:
    """Hold the writer lock ONLY while pinning a REPEATABLE READ snapshot and the anchor size.

    The session-level lock is taken in a READ COMMITTED setup transaction and the RR
    snapshot is created by the first statement of the NEXT transaction, i.e. after the
    lock is held. (Taking pg_advisory_xact_lock as the first RR statement would be wrong:
    the snapshot is taken when that statement starts, BEFORE waiting for the lock, so a
    writer committing meanwhile would have its anchor line in the file but its checkpoint
    invisible: a false orphan. See tests/security/test_audit_verify_concurrency.py.)
    Writers commit before releasing their xact lock, so every checkpoint whose line is
    in the file at this moment is visible in the snapshot, and vice versa.
    """
    t = int(get_settings().AUDIT_LOCK_TIMEOUT_MS)
    locked = False
    fd: int | None = None
    try:
        conn.execute(text(f"SET LOCAL lock_timeout = '{t}ms'"))
        conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": _ADVISORY_KEY})
        locked = True
        conn.commit()
        conn.execution_options(isolation_level="REPEATABLE READ")
        conn.execute(text("SELECT 1 FROM audit_checkpoints LIMIT 1"))  # pins the snapshot
        intent_present = os.path.exists(anchor.intent_path())
        try:
            fd = anchor.open_nofollow(anchor.anchor_path(), os.O_RDONLY)
            size = os.fstat(fd).st_size
        except FileNotFoundError:
            fd, size = None, 0
        return _Snapshot(fd, size, intent_present)
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise
    finally:
        if locked:
            _session_unlock(conn)


def _verify_snapshot(db: Session, snap: _Snapshot) -> ChainReport:
    if snap.intent_present:
        return ChainReport(False, 0, None, "escritura de ancla pendiente de resolución (intent presente)")
    chain = verify_chain(db)
    if not chain.valid:
        return chain

    def row_hash_of(i: int) -> str | None:
        return db.execute(select(AuditLog.row_hash).where(AuditLog.id == i)).scalar()

    prev_hash, prev_last, n_cp = GENESIS, 0, 0
    db_sigs: list[str] = []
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
        db_sigs.append(cp.signature)
        n_cp += 1

    # Streamed with bounded line length: memory does not grow with the anchor.
    max_anchored, n_anchor = 0, 0
    lines = anchor.iter_lines(snap.fd, snap.size) if snap.fd is not None else iter(())
    for i, raw in enumerate(lines):
        n = i + 1
        if raw is None:
            return ChainReport(False, chain.checked, None,
                               f"línea {n} del ancla externa incompleta, demasiado larga o truncada", n_cp)
        if not raw.strip():
            return ChainReport(False, chain.checked, None, f"línea {n} del ancla externa vacía", n_cp)
        try:
            e = json.loads(raw)
        except (ValueError, UnicodeError):
            return ChainReport(False, chain.checked, None, f"línea {n} del ancla externa ilegible", n_cp)
        if not isinstance(e, dict):
            return ChainReport(False, chain.checked, None, f"línea {n} del ancla externa no es un objeto", n_cp)
        if i >= n_cp:
            return ChainReport(False, chain.checked, None,
                               f"ancla externa con más entradas que los {n_cp} checkpoints en BD (huérfano)", n_cp, i)
        n_anchor = n
        if not _verify_sig(e):
            return ChainReport(False, chain.checked, None, f"ancla {e.get('checkpoint_id')}: firma inválida", n_cp)
        if e["signature"] != db_sigs[i]:
            return ChainReport(False, chain.checked, int(e["last_audit_id"]),
                               f"ancla {e.get('checkpoint_id')}: checkpoint ausente o desordenado en la BD", n_cp, i)
        if row_hash_of(int(e["last_audit_id"])) != e["last_row_hash"]:
            return ChainReport(False, chain.checked, int(e["last_audit_id"]),
                               f"ancla {e.get('checkpoint_id')}: fila anclada ausente o modificada (truncado)", n_cp)
        max_anchored = max(max_anchored, int(e["last_audit_id"]))
    if n_anchor != n_cp:
        return ChainReport(False, chain.checked, None,
                           f"ancla externa incompleta: {n_anchor} entradas para {n_cp} checkpoints en BD",
                           n_cp, n_anchor)
    # Sequence IDs can have gaps after rollbacks: count real events in the unsigned tail.
    tail = db.execute(select(func.count(AuditLog.id)).where(AuditLog.id > max_anchored)).scalar_one()
    return ChainReport(True, chain.checked, None, None, n_cp, n_anchor, tail)


def verify_integrity(db: Session | None = None) -> ChainReport:
    """Chain + signed checkpoints + external anchor on one consistent snapshot.

    Uses its own connection (``db`` is accepted for backwards compatibility and is not
    used): the writer lock is held for milliseconds, the scan runs lock-free.
    """
    conn = get_engine().connect()
    snap: _Snapshot | None = None
    try:
        snap = _take_snapshot(conn)
        with Session(bind=conn) as s:
            return _verify_snapshot(s, snap)
    finally:
        if snap is not None and snap.fd is not None:
            os.close(snap.fd)
        try:
            conn.rollback()
        except Exception:
            pass
        conn.close()


def anchor_consistent(db: Session) -> bool:
    """Readiness: no pending intent, anchor tail == DB head and line count == checkpoints.

    Shared state (files + DB), so all workers agree; a repaired anchor is only reported
    healthy after this check passes. Waits at most 2 s for the writer lock.
    """
    try:
        _lock(db, timeout_ms=min(2000, get_settings().AUDIT_LOCK_TIMEOUT_MS))
        return _tail_problem(db, count_lines=True) is None
    except Exception:
        return False


def anchor_storage_problem() -> str | None:
    """F-05 proactive probe, no write: free space on the anchor volume and write access to
    the anchor file and its directory (the intent is created there). Shared state (the
    filesystem), so every worker reports the same; recovers as soon as the cause is gone."""
    s = get_settings()
    d = anchor.anchor_dir()
    try:
        st = os.statvfs(d)
    except OSError:
        return "anchor_unavailable"
    if s.AUDIT_ANCHOR_MIN_FREE_BYTES and st.f_bavail * st.f_frsize < s.AUDIT_ANCHOR_MIN_FREE_BYTES:
        return "anchor_low_space"
    if not os.access(d, os.W_OK | os.X_OK):
        return "anchor_not_writable"
    try:
        os.close(anchor.open_nofollow(anchor.anchor_path(), os.O_WRONLY | os.O_APPEND))
    except FileNotFoundError:
        pass  # absence is judged by anchor_consistent (checkpoints in DB ⇒ inconsistent)
    except (OSError, AnchorStateError):
        return "anchor_not_writable"
    return None


def anchor_ready_detail() -> tuple[bool, str | None]:
    """Cached (per worker, AUDIT_READY_CACHE_SECONDS) storage probe + anchor/DB consistency."""
    ttl = get_settings().AUDIT_READY_CACHE_SECONDS
    with _ready_lock:
        if time.monotonic() - _ready["ts"] < ttl:
            return bool(_ready["ok"]), _ready.get("reason")
        reason = anchor_storage_problem()
        if reason is None:
            try:
                with get_sessionmaker()() as db:
                    if not anchor_consistent(db):
                        reason = "anchor_inconsistent"
            except Exception:
                reason = "anchor_inconsistent"
        _ready.update(ts=time.monotonic(), ok=reason is None, reason=reason)
        return reason is None, reason


def audit_readiness() -> tuple[bool, str | None]:
    """/health/ready: shared failure flag (any worker, real writes) + cached probes."""
    try:
        rec = shared_writer_degraded()
    except Exception:
        return False, "shared_state_unavailable"
    if rec is not None:
        return False, f"recent_{rec.get('kind', 'write')}_failure"
    return anchor_ready_detail()


def anchor_ready_cached() -> bool:
    """Readiness entry point. /health/ready is public (via nginx), and the real check takes
    the writer lock and counts anchor lines; a flood of probes must not throttle writers.
    One check per AUDIT_READY_CACHE_SECONDS per worker, computed by one thread at a time;
    invalidated by any local failure or repair. Enforcement never uses this cache: every
    write re-checks the tail under the lock."""
    ttl = get_settings().AUDIT_READY_CACHE_SECONDS
    with _ready_lock:
        if time.monotonic() - _ready["ts"] < ttl:
            return bool(_ready["ok"])
        try:
            with get_sessionmaker()() as db:
                ok = anchor_consistent(db)
        except Exception:
            ok = False
        _ready.update(ts=time.monotonic(), ok=ok)
        return ok


def assert_anchor_ready_on_startup() -> None:
    """Resolve auto-repairable leftovers, log their evidence, then verify everything.

    Refuses to start on orphans, tampering or an inaccessible anchor sink.
    """
    sm = get_sessionmaker()
    try:
        for _ in range(_MAX_STEPS):
            with sm() as db:
                _lock(db)
                changed = _settle(db)
                db.commit()
            if not changed:
                break
        flush_recovery_evidence()
    except (AuditWriteError, AnchorStateError, OSError) as exc:
        raise RuntimeError(f"Ancla de auditoría inconsistente: {exc}; requiere revisión del operador") from exc
    report = verify_integrity()
    if not report.valid:
        raise RuntimeError(f"Ancla de auditoría inconsistente: {report.reason}; requiere revisión del operador")
    path = get_settings().AUDIT_ANCHOR_PATH
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = anchor.open_nofollow(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except (OSError, AnchorStateError) as exc:
        raise RuntimeError("Ancla de auditoría inaccesible; inicio cancelado") from exc
