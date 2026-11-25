"""F-03: authenticated backup and fail-closed restoration of the external audit anchor.

docs/security-hardening/06-anchor-backup-restore.md. Runs only in the ``maintenance`` service.

BACKUP (``backup-anchor``)
  1. A chain event ``audit.anchor_backup_started`` (operator, ticket) is written FIRST, so
     the checkpoint it may trigger is already inside the copy (the backup is current).
  2. Under the session-level writer lock (every writer, recovery and verifier snapshot
     waits): no pending intent; the active anchor is parsed, every line's Ed25519 signature
     and the prev_checkpoint_hash chain are verified, and the file must be IDENTICAL, line
     by line, to ``audit_checkpoints`` in PostgreSQL. Otherwise nothing is backed up.
  3. ``<AUDIT_BACKUP_DIR>/anchor-backup-<utc>-<rand>/`` is built in a ``.tmp`` directory
     (anchor copy + manifest, each fsynced) and renamed into place (atomic). The manifest
     records sha256/size/lines/head and is SIGNED with the audit Ed25519 key: only a holder
     of the key can produce a backup that restore accepts.

RESTORE (``restore-anchor``; dry run unless ``--confirm``)
  Rejected BEFORE touching the active anchor when the backup is:
    * not authentic   – manifest signature invalid or made with another key;
    * corrupt         – file sha256/size differ from the manifest, a line's signature or the
                        checkpoint chain is broken;
    * incomplete      – fewer lines than the manifest declares / missing files;
    * incompatible    – a line differs from the database checkpoint with the same position,
                        or the backup has MORE checkpoints than the database (database
                        truncated or another deployment);
    * stale           – the database has checkpoints AFTER the backup. Their anchor copies are
                        gone, so their completeness cannot be proven independently.
                        ``--accept-db-tail`` (explicit governance decision) re-appends them
                        ONLY after verifying each one's Ed25519 signature and chain link; the
                        window is recorded in the evidence manifest and the chain event.
                        The database is never trusted silently.
  Also refused when an intent is pending or the active anchor is already valid and
  consistent (nothing to restore).

  Apply (crash-safe): evidence directory ``quarantine/restore-<utc>-<rand>/`` with the
  previous anchor bytes, a copy of the backup manifest and a ``prepared`` manifest
  (operator, ticket, target sha256) → atomic replacement of the anchor (tmp + fsync +
  rename + fsync dir) → manifest ``applied``. A run interrupted after ``prepared`` is
  resumed by the next run; one interrupted after the rename is completed (and its chain
  event ``audit.anchor_restored`` written) by the next audit writer or by the next run.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import secrets
import shutil
import stat
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import anchor
from app.audit import service as svc
from app.audit.canonical import canonical
from app.core.config import get_settings
from app.models.audit import AuditCheckpoint

BACKUP_RE = re.compile(r"^anchor-backup-(\d{8}T\d{6}Z)-([0-9a-f]{8})$")
RESTORE_RE = anchor.RESTORE_RE
ANCHOR_FILE = "audit-anchors.jsonl"
MANIFEST = "manifest.json"
KIND = "secureid-anchor-backup"
MAX_BACKUP_BYTES = 256 << 20
MAX_MANIFEST_BYTES = 64 << 10


class BackupRefused(Exception):
    """Preconditions not met / backup rejected. Nothing was changed."""


# ------------------------------------------------------------- helpers ---
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_file(path: str, limit: int) -> bytes:
    fd = anchor.open_nofollow(path, os.O_RDONLY)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BackupRefused(f"{os.path.basename(path)} no es un archivo regular")
        if st.st_size > limit:
            raise BackupRefused(f"{os.path.basename(path)} excede {limit} bytes")
        data = anchor.pread_all(fd, 0, st.st_size)
        if len(data) != st.st_size:
            raise BackupRefused(f"{os.path.basename(path)} cambió durante la lectura")
        return data
    finally:
        os.close(fd)


def _write_file(path: str, data: bytes, mode: int = 0o640) -> None:
    fd = anchor.open_nofollow(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


def _manifest_payload(m: dict[str, Any]) -> bytes:
    return canonical({k: v for k, v in m.items() if k != "manifest_signature"}).encode()


def _sign_manifest(m: dict[str, Any]) -> dict[str, Any]:
    m = dict(m)
    m["manifest_signature"] = base64.b64encode(svc._signing_key().sign(_manifest_payload(m))).decode()
    return m


def _manifest_authentic(m: dict[str, Any]) -> bool:
    try:
        svc.public_key().verify(base64.b64decode(m["manifest_signature"], validate=True), _manifest_payload(m))
        return True
    except (InvalidSignature, binascii.Error, KeyError, ValueError, TypeError):
        return False


def _entry_of(cp: AuditCheckpoint) -> dict[str, Any]:
    """The exact entry the writer appended for this checkpoint (see service._make_checkpoint)."""
    return {"checkpoint_id": cp.id, "last_audit_id": cp.last_audit_id, "last_row_hash": cp.last_row_hash,
            "prev_checkpoint_hash": cp.prev_checkpoint_hash, "created_at": cp.created_at_text,
            "key_id": cp.key_id, "signature": cp.signature}


def verify_anchor_bytes(data: bytes) -> tuple[list[dict[str, Any]], str | None]:
    """Parse + verify every line: Ed25519 signature, current key, checkpoint chain."""
    entries, err = svc._parse_anchor(data)
    if err:
        return entries, err
    prev = svc.GENESIS
    kid = svc.key_id()
    for n, e in enumerate(entries, 1):
        if e.get("key_id") != kid:
            return entries, f"línea {n}: firmada con otra clave ({e.get('key_id')})"
        if not svc._verify_sig(e):
            return entries, f"línea {n}: firma Ed25519 inválida"
        if e.get("prev_checkpoint_hash") != prev:
            return entries, f"línea {n}: cadena de checkpoints rota"
        prev = svc._cp_hash(e["signature"])
    return entries, None


def _db_checkpoints(db: Session) -> list[AuditCheckpoint]:
    return list(db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.id)).scalars())


def compare_with_db(entries: list[dict[str, Any]], cps: list[AuditCheckpoint]) -> tuple[str, str | None]:
    """match | stale (DB has more) | ahead (backup has more) | mismatch."""
    for i, e in enumerate(entries):
        if i >= len(cps):
            return "ahead", f"el backup contiene {len(entries) - len(cps)} checkpoint(s) que la BD no tiene"
        if e != _entry_of(cps[i]):
            return "mismatch", f"la línea {i + 1} difiere del checkpoint {cps[i].id} de la BD"
    if len(entries) < len(cps):
        return "stale", f"la BD tiene {len(cps) - len(entries)} checkpoint(s) posteriores al backup"
    return "match", None


def _backup_dir() -> str:
    return get_settings().AUDIT_BACKUP_DIR


# --------------------------------------------------------------- backup ---
def backup_anchor(operator: str, ticket: str) -> dict[str, Any]:
    from app.audit.reconcile import _locked_connection, _release
    operator, ticket = operator.strip(), ticket.strip()
    if not operator or not ticket:
        raise BackupRefused("--operator y --ticket son obligatorios (cadena de custodia)")
    root = _backup_dir()
    os.makedirs(root, mode=0o700, exist_ok=True)
    # (1) chain event first: its checkpoint (if any) is inside the copy.
    try:
        svc.record(svc.AuditEvent("audit.anchor_backup_started", "info", actor_role="maintenance",
                                  details={"operator": operator[:120], "ticket": ticket[:120]}))
    except svc.AuditWriteError as exc:  # fail-closed writer ⇒ the anchor is not backup-worthy
        raise BackupRefused(f"el audit no acepta escrituras, no se respalda nada: {exc}") from None
    conn = _locked_connection()
    try:
        with Session(bind=conn) as db:
            if os.path.exists(anchor.intent_path()):
                raise BackupRefused("hay una escritura del ancla pendiente (intent); resuélvala antes (status)")
            path = anchor.anchor_path()
            data = _read_file(path, MAX_BACKUP_BYTES) if os.path.lexists(path) else b""
            entries, err = verify_anchor_bytes(data)
            if err:
                raise BackupRefused(f"el ancla activa no es válida: {err}")
            cps = _db_checkpoints(db)
            state, detail = compare_with_db(entries, cps)
            if state != "match":
                raise BackupRefused(f"el ancla activa no coincide con la BD ({state}): {detail}")
            name = f"anchor-backup-{anchor.utc_stamp()}-{secrets.token_hex(4)}"
            tmp = os.path.join(root, name + ".tmp")
            os.mkdir(tmp, 0o700)
            _write_file(os.path.join(tmp, ANCHOR_FILE), data)
            head = entries[-1] if entries else {}
            manifest = _sign_manifest({
                "v": 1, "kind": KIND, "name": name, "created_at": _now(), "operator": operator, "ticket": ticket,
                "anchor_sha256": anchor.sha256(data), "anchor_size": len(data), "lines": len(entries),
                "last_checkpoint_id": head.get("checkpoint_id"), "last_audit_id": head.get("last_audit_id"),
                "last_signature": head.get("signature"), "key_id": svc.key_id(),
                "public_key_pem": svc.public_key_pem()})
            _write_file(os.path.join(tmp, MANIFEST), canonical(manifest).encode())
            anchor.fsync_dir(tmp)
            os.rename(tmp, os.path.join(root, name))
            anchor.fsync_dir(root)
            db.rollback()
    finally:
        _release(conn)
    return {"backup": name, "path": os.path.join(root, name), "lines": manifest["lines"],
            "anchor_sha256": manifest["anchor_sha256"], "last_checkpoint_id": manifest["last_checkpoint_id"]}


# ------------------------------------------------------- inspect backup ---
def load_backup(name_or_path: str) -> tuple[dict[str, Any], bytes, list[dict[str, Any]]]:
    """Authenticity + integrity + completeness. Raises BackupRefused (nothing changed)."""
    d = name_or_path if os.path.isabs(name_or_path) else os.path.join(_backup_dir(), name_or_path)
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        raise BackupRefused(f"backup inexistente: {name_or_path}") from None
    if not stat.S_ISDIR(st.st_mode):
        raise BackupRefused("el backup debe ser un directorio (no enlace simbólico)")
    try:
        raw = _read_file(os.path.join(d, MANIFEST), MAX_MANIFEST_BYTES)
        m = json.loads(raw)
    except FileNotFoundError:
        raise BackupRefused("backup incompleto: falta manifest.json") from None
    except (ValueError, UnicodeError):
        raise BackupRefused("backup corrupto: manifest.json ilegible") from None
    if not isinstance(m, dict) or m.get("kind") != KIND or m.get("v") != 1:
        raise BackupRefused("backup incompatible: manifiesto de otro tipo o versión")
    if m.get("key_id") != svc.key_id():
        raise BackupRefused(f"backup incompatible: firmado con otra clave ({m.get('key_id')})")
    if not _manifest_authentic(m):
        raise BackupRefused("backup no auténtico: la firma Ed25519 del manifiesto no es válida")
    try:
        data = _read_file(os.path.join(d, ANCHOR_FILE), MAX_BACKUP_BYTES)
    except FileNotFoundError:
        raise BackupRefused("backup incompleto: falta audit-anchors.jsonl") from None
    if len(data) != m.get("anchor_size") or anchor.sha256(data) != m.get("anchor_sha256"):
        raise BackupRefused("backup corrupto o incompleto: sha256/tamaño no coinciden con el manifiesto")
    entries, err = verify_anchor_bytes(data)
    if err:
        raise BackupRefused(f"backup corrupto: {err}")
    if len(entries) != m.get("lines"):
        raise BackupRefused("backup incompleto: número de líneas distinto del manifiesto")
    return m, data, entries


def list_backups() -> list[dict[str, Any]]:
    out = []
    root = _backup_dir()
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        if not BACKUP_RE.match(name):
            continue
        try:
            m, _, _ = load_backup(name)
            out.append({"backup": name, "valid": True, "lines": m["lines"], "created_at": m["created_at"],
                        "last_checkpoint_id": m["last_checkpoint_id"], "operator": m["operator"], "ticket": m["ticket"]})
        except BackupRefused as exc:
            out.append({"backup": name, "valid": False, "reason": str(exc)})
    return out


# -------------------------------------------------------------- restore ---
def _restore_dirs() -> list[str]:
    return [n for n in anchor.list_quarantine() if RESTORE_RE.match(n)]


def _manifest_at(d: str) -> dict[str, Any] | None:
    try:
        with open(os.path.join(d, MANIFEST), "rb") as fh:
            m = json.loads(fh.read(MAX_MANIFEST_BYTES))
        return m if isinstance(m, dict) else None
    except (OSError, ValueError):
        return None


def _complete_if_applied(name: str) -> dict[str, Any] | None:
    """A 'prepared' restore whose target is already the active anchor (crash after rename)."""
    from app.audit.reconcile import _write_atomic
    d = os.path.join(anchor.quarantine_dir(), name)
    m = _manifest_at(d)
    if not m:
        return None
    if m.get("status") == "prepared":
        size = anchor.current_size()
        if size == m.get("target_size") and anchor.sha256(anchor.read_range(0, size)) == m.get("target_sha256"):
            m.update(status="applied", applied_at=_now(), completed_after_interruption=True)
            _write_atomic(os.path.join(d, MANIFEST), canonical(m).encode())
    return m if m.get("status") == "applied" else None


def restore_event_if_applied(name: str) -> svc.AuditEvent | None:
    """Evidence scan hook (caller holds the writer lock): chain event for an applied restore."""
    m = _complete_if_applied(name)
    if m is None:
        return None
    return svc.AuditEvent(
        "audit.anchor_restored", "info", actor_role="maintenance",
        reason="Ancla externa restaurada desde un backup verificado; evidencia previa preservada",
        details={"evidence": name, "operator": m.get("operator"), "ticket": m.get("ticket"),
                 "backup": m.get("backup"), "backup_sha256": m.get("backup_sha256"),
                 "lines_restored": m.get("target_lines"), "before_size": m.get("before_size"),
                 "reanchored_from_db": json.dumps(m.get("reanchored_from_db")) if m.get("reanchored_from_db") else None,
                 "completed_after_interruption": bool(m.get("completed_after_interruption"))})


def _evidence_dir(target_sha: str) -> tuple[str, bool]:
    q = anchor.ensure_quarantine()
    for name in _restore_dirs():
        m = _manifest_at(os.path.join(q, name))
        if m and m.get("status") == "prepared" and m.get("target_sha256") == target_sha:
            return os.path.join(q, name), True  # resume an interrupted run
    d = os.path.join(q, f"restore-{anchor.utc_stamp()}-{secrets.token_hex(4)}")
    os.mkdir(d, 0o750)
    anchor.fsync_dir(q)
    return d, False


def restore_anchor(backup: str, operator: str, ticket: str, confirm: bool = False,
                   accept_db_tail: bool = False) -> dict[str, Any]:
    from app.audit.reconcile import _locked_connection, _release, _write_atomic
    operator, ticket = operator.strip(), ticket.strip()
    if not operator or not ticket:
        raise BackupRefused("--operator y --ticket son obligatorios (cadena de custodia)")
    m, data, entries = load_backup(backup)  # authenticity/integrity/completeness, no lock needed
    anchor.ensure_anchor_dir()
    conn = _locked_connection()
    result: dict[str, Any]
    try:
        with Session(bind=conn) as db:
            # A run interrupted after the rename: finish it instead of refusing.
            for name in _restore_dirs():
                done = _complete_if_applied(name)
                if done and done.get("backup") == m["name"] and not svc._evidence_logged(db, name):
                    result = {"dry_run": False, "evidence": name, "completed_after_interruption": True}
                    break
            else:
                result = _restore_locked(db, m, data, entries, operator, ticket, confirm, accept_db_tail,
                                         _write_atomic)
            db.rollback()
    finally:
        _release(conn)
    if not result.get("dry_run"):
        svc.flush_recovery_evidence()  # chain event audit.anchor_restored
    return result


def _restore_locked(db, m, data, entries, operator, ticket, confirm, accept_db_tail, write_atomic) -> dict[str, Any]:
    if os.path.exists(anchor.intent_path()):
        raise BackupRefused("hay un intent pendiente en el ancla; use status/quarantine-orphan primero")
    path = anchor.anchor_path()
    try:
        before = _read_file(path, MAX_BACKUP_BYTES) if os.path.lexists(path) else b""
    except (OSError, anchor.AnchorStateError) as exc:
        raise BackupRefused(f"ancla activa ilegible ({type(exc).__name__}); revise permisos/tipo de archivo") from exc
    cps = _db_checkpoints(db)
    cur_entries, cur_err = verify_anchor_bytes(before)
    if before and cur_err is None and compare_with_db(cur_entries, cps)[0] == "match":
        raise BackupRefused("el ancla activa ya es válida y coherente con la BD: no hay nada que restaurar")
    state, detail = compare_with_db(entries, cps)
    tail: list[dict[str, Any]] = []
    if state in ("ahead", "mismatch"):
        raise BackupRefused(f"backup incompatible con la BD ({state}): {detail}. Posible manipulación de la BD "
                            "o backup de otro despliegue; requiere investigación")
    if state == "stale":
        if not accept_db_tail:
            raise BackupRefused(f"backup obsoleto: {detail}. Sus copias externas se perdieron; restaurar exige "
                                "--accept-db-tail (decisión explícita, queda registrada)")
        prev = svc._cp_hash(entries[-1]["signature"]) if entries else svc.GENESIS
        for cp in cps[len(entries):]:
            e = _entry_of(cp)
            if e["key_id"] != svc.key_id() or not svc._verify_sig(e) or e["prev_checkpoint_hash"] != prev:
                raise BackupRefused(f"el checkpoint {cp.id} de la BD no está firmado/encadenado correctamente: "
                                    "no se re-ancla nada")
            prev = svc._cp_hash(e["signature"])
            tail.append(e)
    target = data + b"".join(anchor.line_of(e) for e in tail)
    reanchored = ({"from_checkpoint_id": tail[0]["checkpoint_id"], "to_checkpoint_id": tail[-1]["checkpoint_id"],
                   "count": len(tail)} if tail else None)
    plan = {"backup": m["name"], "backup_lines": len(entries), "db_checkpoints": len(cps), "state": state,
            "target_lines": len(entries) + len(tail), "target_sha256": anchor.sha256(target),
            "before_size": len(before), "before_valid": cur_err is None and bool(before),
            "reanchored_from_db": reanchored}
    if not confirm:
        return {"dry_run": True, **plan}
    d, resumed = _evidence_dir(plan["target_sha256"])
    if not resumed:
        _write_file(os.path.join(d, "anchor.before.jsonl"), before)
        _write_file(os.path.join(d, "backup-manifest.json"), canonical(m).encode())
    manifest = {"v": 1, "status": "prepared", "operator": operator, "ticket": ticket, "created_at": _now(),
                "pid": os.getpid(), "backup": m["name"], "backup_sha256": m["anchor_sha256"],
                "target_size": len(target), "before_sha256": anchor.sha256(before), **plan}
    write_atomic(os.path.join(d, MANIFEST), canonical(manifest).encode())
    write_atomic(path, target)  # tmp + fsync + rename + fsync(dir)
    manifest.update(status="applied", applied_at=_now())
    write_atomic(os.path.join(d, MANIFEST), canonical(manifest).encode())
    return {"dry_run": False, "evidence": os.path.basename(d), "resumed": resumed, **plan}


def prune_tmp() -> None:
    """Remove half-written backup directories (``*.tmp``) left by an interrupted backup."""
    root = _backup_dir()
    for name in os.listdir(root) if os.path.isdir(root) else []:
        if name.endswith(".tmp") and BACKUP_RE.match(name[:-4]):
            shutil.rmtree(os.path.join(root, name), ignore_errors=True)
