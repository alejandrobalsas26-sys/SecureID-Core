"""F-02: first legitimate administrator for hardened deployments (maintenance service only).

Threat model and guarantees (docs/security-hardening/07-admin-bootstrap.md):

* Runs only through ``scripts/audit_reconcile.py bootstrap-admin`` in the ``maintenance``
  container (no HTTP surface). Dry run unless ``--confirm``; ``--operator`` and ``--ticket``
  are mandatory and recorded in a tamper-evident chain event.
* Refused while an active administrator that completed its bootstrap exists. A pending
  (not yet completed) bootstrap blocks a new one until it expires, unless the operator
  passes ``--replace-pending`` (the pending account is disabled and its sessions revoked).
* The temporary password (CSPRNG, 160+ bits) is NEVER printed or logged: it is written
  atomically, mode 0600, into BOOTSTRAP_DIR — a volume mounted only by ``maintenance``.
  Only its SHA-256 fingerprint (first 12 hex) appears in the output and the audit event.
* The account is created with ``bootstrap_expires_at``: until MFA is confirmed AND the
  temporary password is replaced, every privileged action is denied by the PDP
  ("bootstrap_incomplete") regardless of REQUIRE_MFA_FOR_PRIVILEGED, and after expiry
  the credential no longer authenticates.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import string
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import select, text, update

from app.audit import service as svc
from app.audit.anchor import fsync_dir, open_nofollow
from app.auth import passwords
from app.core.config import get_settings
from app.core.demo import is_reserved_demo_email
from app.db.session import get_sessionmaker
from app.models.token import RefreshToken
from app.models.user import User

CREDENTIAL_FILE = "admin-bootstrap.json"
_BOOTSTRAP_LOCK = 0x5EC1DB007  # distinct from the audit chain lock


class BootstrapRefused(Exception):
    """Preconditions not met; nothing was changed."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _temporary_password() -> str:
    # 28 chars from a 64-symbol alphabet (≈168 bits) + one of each class for any policy.
    alphabet = string.ascii_letters + string.digits + "-_"
    core = "".join(secrets.choice(alphabet) for _ in range(28))
    return core + secrets.choice(string.ascii_uppercase) + secrets.choice(string.digits) + "!"


def _write_secret_file(path: str, payload: dict[str, Any]) -> None:
    """tmp (O_EXCL, 0600) → fsync → rename → fsync(dir). Never follows symlinks."""
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = open_nofollow(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode()
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)
    fsync_dir(d)


def _normalise_email(raw: str) -> str:
    try:
        return validate_email(raw.strip(), check_deliverability=False).normalized.lower()
    except EmailNotValidError as exc:
        raise BootstrapRefused(f"email inválido: {exc}") from None


def bootstrap_admin(operator: str, ticket: str, email: str, full_name: str,
                    confirm: bool = False, replace_pending: bool = False) -> dict[str, Any]:
    operator, ticket = operator.strip(), ticket.strip()
    if not operator or not ticket:
        raise BootstrapRefused("--operator y --ticket son obligatorios (cadena de custodia)")
    email = _normalise_email(email)
    if is_reserved_demo_email(email):
        raise BootstrapRefused("el dominio de demostración está reservado; use un email real de la organización")
    full_name = (full_name or "").strip() or "Administrador"
    s = get_settings()
    now = _now()
    expires = now + timedelta(hours=s.BOOTSTRAP_TTL_HOURS)

    with get_sessionmaker()() as db:
        # Serialise concurrent bootstraps: one advisory lock (distinct from the audit key).
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _BOOTSTRAP_LOCK})
        admins = db.execute(select(User).where(User.role == "admin", User.is_active.is_(True))
                            .with_for_update()).scalars().all()
        completed = [a for a in admins if a.bootstrap_expires_at is None]
        pending = [a for a in admins if a.bootstrap_expires_at is not None]
        if completed:
            raise BootstrapRefused(f"ya existe {len(completed)} administrador(es) activo(s); "
                                   "el bootstrap solo se permite sin administradores")
        live_pending = [a for a in pending if a.bootstrap_expires_at > now]
        if live_pending and not replace_pending:
            raise BootstrapRefused(f"hay un bootstrap pendiente ({live_pending[0].email}, expira "
                                   f"{live_pending[0].bootstrap_expires_at.isoformat()}); use --replace-pending "
                                   "para invalidarlo")
        if db.execute(select(User.id).where(User.email == email)).first() is not None:
            raise BootstrapRefused("ya existe una cuenta con ese email; el bootstrap crea una cuenta nueva")
        plan = {"email": email, "expires_at": expires.isoformat(), "replaces_pending": [a.email for a in pending],
                "credential_file": os.path.join(s.BOOTSTRAP_DIR, CREDENTIAL_FILE)}
        if not confirm:
            db.rollback()
            return {"dry_run": True, **plan}

        for a in pending:  # expired or explicitly replaced: disable + revoke
            a.is_active = False
            a.tokens_valid_after = now
            db.execute(update(RefreshToken).where(RefreshToken.user_id == a.id, RefreshToken.revoked_at.is_(None))
                       .values(revoked_at=now))
        temp = _temporary_password()
        if passwords.password_policy_violation(temp, email):  # defensive; cannot happen
            raise BootstrapRefused("contraseña temporal generada no cumple la política")
        user = User(id=uuid.uuid4(), email=email, full_name=full_name[:120], password_hash=passwords.hash_password(temp),
                    role="admin", is_active=True, mfa_enabled=False, bootstrap_expires_at=expires)
        db.add(user)
        db.flush()
        fingerprint = hashlib.sha256(temp.encode()).hexdigest()[:12]
        cred_path = plan["credential_file"]
        # 1) secret material first: a committed account always has its credential on disk.
        _write_secret_file(cred_path, {
            "purpose": "SecureID Core — credencial TEMPORAL del primer administrador (uso único)",
            "email": email, "temporary_password": temp, "expires_at": expires.isoformat(),
            "account_id": str(user.id), "ticket": ticket, "fingerprint": fingerprint,
            "next_steps": ["login (pwd) → POST /api/v1/auth/mfa/enroll → /mfa/confirm",
                           "POST /api/v1/users/me/password (reemplaza esta credencial; cierra sesiones)",
                           "login (pwd + TOTP) → acceso privilegiado", "destruir este archivo"]})
        # 2) tamper-evident chain event BEFORE commit (fail-closed: no event ⇒ no account).
        svc.record(svc.AuditEvent(
            "admin.bootstrap_created", "success", actor_role="maintenance",
            resource_id=str(user.id), reason="Primer administrador creado por el operador (pendiente MFA)",
            details={"operator": operator[:120], "ticket": ticket[:120], "admin_email": email,
                     "expires_at": expires.isoformat(), "credential_fingerprint": fingerprint,
                     "replaced_pending": ",".join(a.email for a in pending)[:250] or None}))
        db.commit()
    return {"dry_run": False, "account_id": str(user.id), "email": email, "expires_at": expires.isoformat(),
            "credential_file": cred_path, "credential_fingerprint": fingerprint,
            "replaced_pending": [a.email for a in pending],
            "retrieve": "docker run --rm -v <proyecto>_bootstrap:/b:ro --entrypoint cat secureid-core:1.2.0 "
                        f"/b/{CREDENTIAL_FILE}   (y después: bootstrap-cleanup)"}


def bootstrap_cleanup(operator: str, ticket: str) -> dict[str, Any]:
    """Destroy the credential file once the administrator completed MFA + password change."""
    operator, ticket = operator.strip(), ticket.strip()
    if not operator or not ticket:
        raise BootstrapRefused("--operator y --ticket son obligatorios")
    path = os.path.join(get_settings().BOOTSTRAP_DIR, CREDENTIAL_FILE)
    if not os.path.exists(path):
        return {"removed": False, "reason": "no hay credencial de arranque"}
    size = os.path.getsize(path)
    fd = open_nofollow(path, os.O_WRONLY)
    try:  # best-effort overwrite before unlink (journaling filesystems may keep copies)
        os.write(fd, secrets.token_bytes(size))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.unlink(path)
    fsync_dir(os.path.dirname(path))
    svc.record(svc.AuditEvent("admin.bootstrap_credential_destroyed", "info", actor_role="maintenance",
                              details={"operator": operator[:120], "ticket": ticket[:120]}))
    return {"removed": True}
