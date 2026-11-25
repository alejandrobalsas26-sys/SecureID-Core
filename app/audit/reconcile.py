"""Operator reconciliation of ORPHAN anchor lines (docs/security-hardening/05-anchor-recovery.md).

An orphan is a complete, validly signed anchor line whose checkpoint is not in the
database: the writer fsynced the anchor and then its commit failed or the process died.
It is indistinguishable, from the files alone, from "the commit happened and a
database-level attacker deleted the checkpoint", so it is NEVER removed automatically.

``quarantine_orphan`` removes it only when every check below passes, after copying the
complete original anchor (and intent) into an evidence directory, and logs the action as
an ``audit.anchor_orphan_quarantined`` event in the hash chain itself:

* the orphan is exactly the last line, its Ed25519 signature is valid for this key and it
  chains to the last checkpoint in the database;
* every earlier line matches the database checkpoints one-to-one, in order;
* the database has neither that checkpoint nor the audit row it anchors, nor any later
  row (a present row would PROVE the commit happened ⇒ checkpoint deleted ⇒ incident);
* the database hash chain itself verifies;
* a write-ahead intent corroborates it (otherwise ``--without-intent`` is required).

Crash safety: evidence is written and fsynced before the anchor is replaced by an atomic
rename; a crash before the rename leaves the orphan (rerun the tool; a ``prepared``
manifest for the same original file is reused), a crash after it is completed and
logged automatically by the next audit writer / startup (``reconcile_event_if_applied``).
"""
from __future__ import annotations

import json
import logging
import os
import secrets
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.audit import anchor
from app.audit import service as svc
from app.audit.canonical import canonical
from app.core.config import get_settings
from app.db.session import get_engine, get_sessionmaker
from app.models.audit import AuditCheckpoint, AuditLog

MANIFEST = "manifest.json"
log = logging.getLogger("secureid.audit.reconcile")


class ReconcileRefused(Exception):
    """The state does not satisfy the preconditions; nothing was changed."""


def _write_atomic(path: str, data: bytes) -> None:
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = anchor.open_nofollow(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)
    anchor.fsync_dir(os.path.dirname(path))


def _manifest(d: str) -> dict[str, Any] | None:
    try:
        with open(os.path.join(d, MANIFEST), "rb") as fh:
            m = json.loads(fh.read())
        return m if isinstance(m, dict) else None
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- analyse ---
def analyze(db: Session, allow_without_intent: bool) -> dict[str, Any]:
    try:
        intent = anchor.read_intent()
    except anchor.AnchorStateError as exc:
        raise ReconcileRefused(f"{exc}: no se reconcilia un intent alterado") from exc
    size = anchor.current_size()
    data = anchor.read_range(0, size)
    if intent is not None:
        p = svc.classify_intent(db, intent)
        if p.kind != "orphan":
            raise ReconcileRefused(f"el intent está en estado '{p.kind}' ({p.reason}); no es un huérfano")
        entry, prefix_len = intent["entry"], intent["base_size"]
    else:
        if not allow_without_intent:
            raise ReconcileRefused(
                "no hay intent que corrobore el huérfano. El protocolo SIEMPRE deja un intent ante un commit "
                "fallido: sin él, presuma manipulación (borrado del intent o truncado en la BD). Use "
                "--without-intent solo tras una investigación forense documentada")
        line, start = anchor.last_line_before(size)
        if line is None:
            raise ReconcileRefused("la cola del ancla está incompleta: no es un huérfano completo")
        try:
            entry = json.loads(line)
        except (ValueError, UnicodeError) as exc:
            raise ReconcileRefused("la última línea no es JSON: trátelo como manipulación") from exc
        if not isinstance(entry, dict):
            raise ReconcileRefused("la última línea no es un objeto")
        prefix_len = start
    orphan_line = anchor.line_of(entry)
    if data[prefix_len:] != orphan_line:
        raise ReconcileRefused("el huérfano no es exactamente la última línea del ancla")
    if not svc._verify_sig(entry):
        raise ReconcileRefused("firma inválida para esta clave: no es un checkpoint propio, trátelo como manipulación")
    if svc._db_has_checkpoint(db, entry.get("signature")):
        raise ReconcileRefused("el checkpoint sí existe en la BD: no es un huérfano")
    prefix_entries, err = svc._parse_anchor(data[:prefix_len])
    if err:
        raise ReconcileRefused(f"el prefijo del ancla no es válido: {err}")
    db_sigs = list(db.execute(select(AuditCheckpoint.signature).order_by(AuditCheckpoint.id)).scalars())
    if [e.get("signature") for e in prefix_entries] != db_sigs:
        raise ReconcileRefused("el prefijo del ancla no coincide uno a uno con los checkpoints de la BD")
    expected_prev = svc._cp_hash(db_sigs[-1]) if db_sigs else svc.GENESIS
    if entry.get("prev_checkpoint_hash") != expected_prev:
        raise ReconcileRefused("el huérfano no encadena con el último checkpoint de la BD")
    aid = int(entry["last_audit_id"])
    if db.execute(select(AuditLog.id).where(AuditLog.id == aid)).first() is not None:
        raise ReconcileRefused(f"la fila anclada {aid} EXISTE en la BD: el commit ocurrió y el checkpoint fue "
                               "borrado ⇒ incidente de seguridad; no reconciliar, preservar evidencia")
    max_id = db.execute(select(func.max(AuditLog.id))).scalar() or 0
    if max_id >= aid:
        raise ReconcileRefused(f"hay eventos con id ≥ {aid} posteriores al huérfano: estado inesperado")
    chain = svc.verify_chain(db)
    if not chain.valid:
        raise ReconcileRefused(f"la cadena de la BD no verifica ({chain.reason}): no reconciliar")
    return {"data": data, "prefix_len": prefix_len, "entry": entry, "intent": intent,
            "intent_corroborated": intent is not None}


def _summary(a: dict[str, Any]) -> dict[str, Any]:
    return {"orphan_checkpoint_id": a["entry"].get("checkpoint_id"),
            "orphan_last_audit_id": a["entry"].get("last_audit_id"),
            "orphan_signature": a["entry"].get("signature"),
            "anchor_size": len(a["data"]), "prefix_len": a["prefix_len"],
            "original_sha256": anchor.sha256(a["data"]), "intent_corroborated": a["intent_corroborated"]}


# ------------------------------------------------------------------ apply ---
def _evidence_dir_for(original_sha: str) -> str:
    """Reuse a 'prepared' directory left by an interrupted run on the same original file."""
    q = anchor.ensure_quarantine()
    for name in anchor.list_quarantine():
        if anchor.RECONCILE_RE.match(name):
            m = _manifest(os.path.join(q, name))
            if m and m.get("status") == "prepared" and m.get("original_sha256") == original_sha:
                return os.path.join(q, name)
    d = os.path.join(q, f"reconcile-{anchor.utc_stamp()}-{secrets.token_hex(4)}")
    os.mkdir(d, 0o750)
    anchor.fsync_dir(q)
    return d


def _apply(a: dict[str, Any], operator: str, ticket: str) -> dict[str, Any]:
    data, prefix_len = a["data"], a["prefix_len"]
    d = _evidence_dir_for(anchor.sha256(data))
    _write_atomic(os.path.join(d, "anchor.original.jsonl"), data)
    if a["intent"] is not None:
        with open(anchor.intent_path(), "rb") as fh:
            _write_atomic(os.path.join(d, "intent.json"), fh.read())
    manifest = {"v": 1, "status": "prepared", "operator": operator, "ticket": ticket,
                "created_at": datetime.now(timezone.utc).isoformat(), "pid": os.getpid(),
                "new_prefix_sha256": anchor.sha256(data[:prefix_len]),
                "orphan_line_sha256": anchor.sha256(anchor.line_of(a["entry"])), **_summary(a)}
    _write_atomic(os.path.join(d, MANIFEST), canonical(manifest).encode())
    # Atomic replacement of the anchor with the verified prefix (old inode kept as evidence copy).
    _write_atomic(anchor.anchor_path(), data[:prefix_len])
    if a["intent"] is not None:
        anchor.clear_intent()
    manifest["status"] = "applied"
    manifest["applied_at"] = datetime.now(timezone.utc).isoformat()
    _write_atomic(os.path.join(d, MANIFEST), canonical(manifest).encode())
    return {"evidence": os.path.basename(d), **_summary(a)}


def _locked_connection():
    """Dedicated connection holding the session-level writer lock.

    On ANY failure while locking, the connection is invalidated (backend closed ⇒ a lock
    granted just before the failure is released) and closed: nothing leaks to the pool."""
    conn = get_engine().connect()
    try:
        svc._session_lock(conn)
    except BaseException:
        conn.close()
        raise
    return conn


def _release(conn) -> None:
    """Release lock + connection on every path without masking the caller's exception.

    Rolls back first (a failed statement leaves the transaction aborted, and an unlock
    issued inside it would fail). If the unlock still fails, ``_session_unlock`` has
    invalidated the connection, which releases the lock server-side; that is logged,
    not raised, so the original error (if any) is the one the operator sees."""
    try:
        try:
            conn.rollback()
        except Exception:
            pass
        svc._session_unlock(conn)
    except Exception as exc:  # lock already released by invalidation
        log.warning("reconcile: unlock failed (%s); connection invalidated, lock released", type(exc).__name__)
    finally:
        conn.close()


def quarantine_orphan(operator: str, ticket: str, allow_without_intent: bool = False,
                      confirm: bool = False) -> dict[str, Any]:
    if not operator.strip() or not ticket.strip():
        raise ReconcileRefused("--operator y --ticket son obligatorios (cadena de custodia)")
    conn = _locked_connection()  # blocks every audit writer while files change
    try:
        with Session(bind=conn) as db:
            a = analyze(db, allow_without_intent)
            if not confirm:
                return {"dry_run": True, **_summary(a)}
            result = _apply(a, operator.strip(), ticket.strip())
    finally:
        _release(conn)
    svc.flush_recovery_evidence()  # chain event audit.anchor_orphan_quarantined
    return {"dry_run": False, **result}


# --------------------------------------------- completion after a crash ---
def reconcile_event_if_applied(name: str) -> svc.AuditEvent | None:
    """Called under the writer lock for a reconcile directory without a chain event."""
    d = os.path.join(anchor.quarantine_dir(), name)
    m = _manifest(d)
    if not m:
        return None
    applied = m.get("status") == "applied"
    if not applied and m.get("status") == "prepared":
        n = int(m.get("prefix_len", -1))
        prefix_ok = n >= 0 and anchor.sha256(anchor.read_range(0, n)) == m.get("new_prefix_sha256")
        after = anchor.read_range(n, n + 65536) if prefix_ok else b""
        still_orphan = after.split(b"\n", 1)[0] + b"\n" if after else b""
        applied = prefix_ok and anchor.sha256(still_orphan) != m.get("orphan_line_sha256")
        if applied:  # crash between the anchor rename and the manifest update
            m["status"] = "applied"
            m["completed_after_interruption"] = True
            _write_atomic(os.path.join(d, MANIFEST), canonical(m).encode())
    if not applied:
        return None
    return svc.AuditEvent(
        "audit.anchor_orphan_quarantined", "info",
        reason="Huérfano del ancla puesto en cuarentena por el operador; evidencia completa preservada",
        details={"evidence": name, "operator": m.get("operator"), "ticket": m.get("ticket"),
                 "orphan_signature": m.get("orphan_signature"), "orphan_last_audit_id": m.get("orphan_last_audit_id"),
                 "original_sha256": m.get("original_sha256"), "intent_corroborated": m.get("intent_corroborated"),
                 "completed_after_interruption": bool(m.get("completed_after_interruption"))})


# ----------------------------------------------------------------- status ---
def status() -> dict[str, Any]:
    out: dict[str, Any] = {"anchor_path": anchor.anchor_path(), "anchor_size": anchor.current_size()}
    with get_sessionmaker()() as db:
        svc._lock(db)
        try:
            intent = anchor.read_intent()
            out["intent"] = None if intent is None else svc.classify_intent(db, intent).__dict__ | {"intent": None}
        except anchor.AnchorStateError as exc:
            out["intent"] = {"kind": "unreadable", "reason": str(exc)}
        out["tail_problem"] = svc._tail_problem(db, count_lines=True)
        ev = []
        for name in anchor.list_quarantine():
            if anchor.QUARANTINE_RE.match(name) or anchor.RECONCILE_RE.match(name) or anchor.RESTORE_RE.match(name):
                entry = {"name": name, "logged": svc._evidence_logged(db, name)}
                if anchor.RECONCILE_RE.match(name):
                    entry["manifest_status"] = (_manifest(os.path.join(anchor.quarantine_dir(), name)) or {}).get("status")
                ev.append(entry)
        out["evidence"] = ev
        db.rollback()
    return out
