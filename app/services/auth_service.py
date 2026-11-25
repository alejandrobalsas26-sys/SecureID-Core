"""Authentication use cases: registration, login, MFA, refresh rotation, logout,
password reset and password change. Every outcome is audited (without secrets)."""
from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import passwords, totp
from app.auth.ratelimit import claim_totp_step
from app.auth.tokens import (
    TokenError,
    decode_token,
    hash_jti,
    issue_access_token,
    issue_mfa_challenge,
    issue_refresh_token,
    revoked_by_cutoff,
)
from app.core.config import get_settings
from app.core.demo import is_reserved_demo_email
from app.core.errors import ServiceError
from app.models.token import PasswordResetToken, RefreshToken
from app.models.user import User
from app.services.context import RequestMeta

INVALID_CREDENTIALS = "Credenciales inválidas"


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class IssuedTokens:
    access_token: str
    refresh_token: str
    refresh_expires: datetime


@dataclass(frozen=True)
class LoginResult:
    tokens: IssuedTokens | None = None
    mfa_token: str | None = None


def _actor(user: User) -> dict:
    return dict(actor_id=user.id, actor_email=user.email, actor_role=user.role)


# ------------------------------------------------------------- registration --
@dataclass(frozen=True)
class RegistrationOutcome:
    email: str
    created: bool


def register(db: Session, meta: RequestMeta, email: str, full_name: str, password: str) -> RegistrationOutcome:
    """SEC-07: the caller answers 202 with the same body whether or not the address exists.
    Argon2 runs in both branches and both branches send an e-mail (in background), so
    status, body and timing do not reveal registered addresses."""
    violation = passwords.password_policy_violation(password, email)
    if violation:
        raise ServiceError(422, violation)
    pw_hash = passwords.hash_password(password)
    if is_reserved_demo_email(email):
        # VM-AUDIT F-01: the synthetic lab domain is reserved for scripts/seed.py. A self-registered
        # address there would be indistinguishable from a seeded demo account and makes a hardened
        # deployment refuse to (re)start (SEC-08 guard). Same uniform outcome as a duplicate.
        meta.audit_best_effort("auth.register_reserved_domain", "info", details={"attempted_email": email[:254]})
        return RegistrationOutcome(email, created=False)
    if db.execute(select(User.id).where(User.email == email)).first() is not None:
        meta.audit_best_effort("auth.register_duplicate", "info", details={"attempted_email": email[:254]})
        return RegistrationOutcome(email, created=False)
    user = User(email=email, full_name=full_name, password_hash=pw_hash, role="employee")
    db.add(user)
    try:
        db.flush()
    except IntegrityError:  # concurrent registration of the same address
        db.rollback()
        meta.audit_best_effort("auth.register_duplicate", "info", details={"attempted_email": email[:254]})
        return RegistrationOutcome(email, created=False)
    meta.audit("auth.register", "success", **_actor(user))  # before commit (fail-closed)
    db.commit()
    return RegistrationOutcome(email, created=True)


# -------------------------------------------------------------------- tokens --
def _issue(db: Session, user: User, amr: tuple[str, ...], family_id: uuid.UUID | None = None) -> IssuedTokens:
    family_id = family_id or uuid.uuid4()
    refresh, jti, exp = issue_refresh_token(user.id, amr, family_id)
    db.add(RefreshToken(user_id=user.id, jti_hash=hash_jti(jti), family_id=family_id, expires_at=exp))
    return IssuedTokens(issue_access_token(user.id, amr), refresh, exp)


def _register_failure(db: Session, meta: RequestMeta, user: User, reason: str) -> None:
    s = get_settings()
    user.failed_login_count += 1
    locked = False
    if user.failed_login_count >= s.LOCKOUT_THRESHOLD:
        user.locked_until = _now() + timedelta(seconds=s.LOCKOUT_SECONDS)
        user.failed_login_count = 0
        locked = True
    db.commit()
    meta.audit_best_effort("auth.login_failed", "failure", reason=reason, **_actor(user))
    if locked:
        meta.audit_best_effort("auth.account_locked", "info", reason=f"threshold={s.LOCKOUT_THRESHOLD}", **_actor(user),
                   details={"locked_seconds": s.LOCKOUT_SECONDS})


# --------------------------------------------------------------------- login --
def login(db: Session, meta: RequestMeta, email: str, password: str) -> LoginResult:
    user = db.execute(select(User).where(User.email == email).with_for_update()).scalar_one_or_none()

    if user is not None and user.locked_until and user.locked_until > _now():
        passwords.verify_password(None, password)  # equalise timing
        db.commit()
        meta.audit_best_effort("auth.login_failed", "failure", reason="account_locked", **_actor(user))
        raise ServiceError(401, INVALID_CREDENTIALS)

    ok = passwords.verify_password(user.password_hash if user else None, password)
    if user is None:
        db.commit()
        meta.audit_best_effort("auth.login_failed", "failure", reason="unknown_user",
                               details={"attempted_email": email[:254]})
        raise ServiceError(401, INVALID_CREDENTIALS)
    if not ok:
        _register_failure(db, meta, user, "bad_password")
        raise ServiceError(401, INVALID_CREDENTIALS)
    if not user.is_active:
        db.commit()
        meta.audit_best_effort("auth.login_failed", "failure", reason="account_disabled", **_actor(user))
        raise ServiceError(401, INVALID_CREDENTIALS)
    if user.bootstrap_expires_at is not None and user.bootstrap_expires_at <= _now():
        db.commit()
        meta.audit_best_effort("auth.login_failed", "failure", reason="bootstrap_expired", **_actor(user))
        raise ServiceError(401, INVALID_CREDENTIALS)

    user.failed_login_count = 0
    user.locked_until = None
    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash_password(password)

    if user.mfa_enabled:
        meta.audit("auth.mfa_challenge_issued", "info", **_actor(user))
        db.commit()
        return LoginResult(mfa_token=issue_mfa_challenge(user.id))

    tokens = _issue(db, user, ("pwd",))
    meta.audit("auth.login_success", "success", **_actor(user), details={"amr": "pwd"})  # before commit
    db.commit()
    return LoginResult(tokens=tokens)


def verify_mfa(db: Session, meta: RequestMeta, mfa_token: str, code: str) -> IssuedTokens:
    try:
        claims = decode_token(mfa_token, expected_typ="mfa")
    except TokenError as exc:
        meta.audit_best_effort("auth.mfa_failed", "failure", reason=f"challenge:{exc}"[:255])
        raise ServiceError(401, INVALID_CREDENTIALS) from None
    user = db.execute(select(User).where(User.id == claims.sub).with_for_update()).scalar_one_or_none()
    if (user is None or not user.is_active or not user.mfa_enabled or not user.mfa_secret_enc
            or revoked_by_cutoff(claims, user.tokens_valid_after)
            or (user.locked_until and user.locked_until > _now())):
        db.commit()
        meta.audit_best_effort("auth.mfa_failed", "failure", actor_id=claims.sub, reason="ineligible_account")
        raise ServiceError(401, INVALID_CREDENTIALS)

    step = totp.matching_step(totp.decrypt_secret(user.mfa_secret_enc, user.id), code)
    if step is None:
        _register_failure(db, meta, user, "bad_totp")
        raise ServiceError(401, INVALID_CREDENTIALS)
    if not claim_totp_step(str(user.id), step):
        db.commit()
        meta.audit_best_effort("auth.mfa_failed", "failure", reason="totp_replay", **_actor(user))
        raise ServiceError(401, INVALID_CREDENTIALS)

    user.failed_login_count = 0
    tokens = _issue(db, user, ("pwd", "mfa"))
    meta.audit("auth.login_success", "success", **_actor(user), details={"amr": "pwd+mfa"})
    db.commit()
    return tokens


# ------------------------------------------------------- refresh & logout --
def refresh(db: Session, meta: RequestMeta, refresh_token: str | None) -> IssuedTokens:
    if not refresh_token:
        raise ServiceError(401, "No autenticado")
    try:
        claims = decode_token(refresh_token, expected_typ="refresh")
    except TokenError as exc:
        meta.audit_best_effort("auth.refresh_failed", "failure", reason=str(exc)[:255])
        raise ServiceError(401, "No autenticado") from None

    row = db.execute(
        select(RefreshToken).where(RefreshToken.jti_hash == hash_jti(claims.jti)).with_for_update()
    ).scalar_one_or_none()
    user = db.get(User, claims.sub)
    if row is None or user is None or row.user_id != user.id:
        meta.audit_best_effort("auth.refresh_failed", "failure", actor_id=claims.sub, reason="unknown_token")
        raise ServiceError(401, "No autenticado")

    if row.used_at is not None and row.revoked_at is None:
        # Reuse of an already-rotated token ⇒ assume theft; kill the whole family.
        db.execute(update(RefreshToken).where(RefreshToken.family_id == row.family_id,
                                              RefreshToken.revoked_at.is_(None)).values(revoked_at=_now()))
        db.commit()
        meta.audit_best_effort("auth.refresh_reuse_detected", "denied", **_actor(user),
                   details={"family": str(row.family_id)})
        raise ServiceError(401, "No autenticado")
    if row.revoked_at is not None or row.used_at is not None or row.expires_at <= _now():
        meta.audit_best_effort("auth.refresh_failed", "failure", **_actor(user), reason="revoked_or_expired")
        raise ServiceError(401, "No autenticado")
    if not user.is_active or revoked_by_cutoff(claims, user.tokens_valid_after):
        row.revoked_at = _now()
        db.commit()
        meta.audit_best_effort("auth.refresh_failed", "failure", **_actor(user), reason="account_disabled_or_cutoff")
        raise ServiceError(401, "No autenticado")

    row.used_at = _now()
    tokens = _issue(db, user, claims.amr, family_id=row.family_id)
    meta.audit("auth.refresh_success", "success", **_actor(user))
    db.commit()
    return tokens


def logout(db: Session, meta: RequestMeta, refresh_token: str | None) -> None:
    if not refresh_token:
        return
    try:
        claims = decode_token(refresh_token, expected_typ="refresh")
    except TokenError:
        return
    row = db.execute(select(RefreshToken).where(RefreshToken.jti_hash == hash_jti(claims.jti))).scalar_one_or_none()
    if row is None:
        return
    db.execute(update(RefreshToken).where(RefreshToken.family_id == row.family_id,
                                          RefreshToken.revoked_at.is_(None)).values(revoked_at=_now()))
    db.commit()  # revocation is never blocked by the audit writer
    meta.audit_best_effort("auth.logout", "success", actor_id=claims.sub)


def revoke_all_sessions(db: Session, user_id: uuid.UUID) -> None:
    """Revocation cut-off: invalidates every access and refresh token issued so far."""
    db.execute(update(User).where(User.id == user_id).values(tokens_valid_after=_now()))
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user_id,
                                          RefreshToken.revoked_at.is_(None)).values(revoked_at=_now()))


# ------------------------------------------------------------ password reset --
def _sha256(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


def request_password_reset(db: Session, meta: RequestMeta, email: str) -> tuple[str, str] | None:
    """Returns (email, link) to be mailed in background, or None. Caller always answers 202."""
    s = get_settings()
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if user is None or not user.is_active:
        # strict in BOTH branches so an audit outage cannot become an enumeration oracle
        meta.audit("auth.password_reset_requested", "info", reason="unknown_or_inactive",
                   details={"attempted_email": email[:254]})
        return None
    db.execute(update(PasswordResetToken).where(PasswordResetToken.user_id == user.id,
                                                PasswordResetToken.used_at.is_(None)).values(used_at=_now()))
    raw = secrets.token_urlsafe(32)
    db.add(PasswordResetToken(user_id=user.id, token_hash=_sha256(raw),
                              expires_at=_now() + timedelta(seconds=s.RESET_TOKEN_TTL_SECONDS)))
    meta.audit("auth.password_reset_requested", "success", **_actor(user))
    db.commit()
    minutes = s.RESET_TOKEN_TTL_SECONDS // 60
    body = (f"Se solicitó restablecer su contraseña de SecureID Core.\n\n"
            f"Token (válido {minutes} min, un solo uso): {raw}\n"
            f"Enviar a: POST {s.PUBLIC_BASE_URL}/api/v1/auth/reset-password/confirm\n\n"
            f"Si no fue usted, ignore este mensaje.")
    return user.email, body


def confirm_password_reset(db: Session, meta: RequestMeta, token: str, new_password: str) -> None:
    row = db.execute(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == _sha256(token),
                                         PasswordResetToken.used_at.is_(None),
                                         PasswordResetToken.expires_at > _now()).with_for_update()
    ).scalar_one_or_none()
    if row is None:
        meta.audit_best_effort("auth.password_reset_failed", "failure", reason="invalid_or_expired_token")
        raise ServiceError(400, "Token inválido o expirado")
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        raise ServiceError(400, "Token inválido o expirado")
    violation = passwords.password_policy_violation(new_password, user.email)
    if violation:
        raise ServiceError(422, violation)
    row.used_at = _now()
    user.password_hash = passwords.hash_password(new_password)
    user.password_changed_at = _now()
    user.failed_login_count = 0
    user.locked_until = None
    revoke_all_sessions(db, user.id)
    meta.audit("auth.password_reset_completed", "success", **_actor(user))
    db.commit()


def change_password(db: Session, meta: RequestMeta, user_id: uuid.UUID, current: str, new: str) -> None:
    user = db.execute(select(User).where(User.id == user_id).with_for_update()).scalar_one()
    if not passwords.verify_password(user.password_hash, current):
        _register_failure(db, meta, user, "bad_current_password")
        raise ServiceError(400, "La contraseña actual no es correcta")
    violation = passwords.password_policy_violation(new, user.email)
    if violation:
        raise ServiceError(422, violation)
    if passwords.verify_password(user.password_hash, new):
        raise ServiceError(422, "La nueva contraseña debe ser distinta de la actual")
    completing_bootstrap = user.bootstrap_expires_at is not None
    if completing_bootstrap and not user.mfa_enabled:
        # F-02: the temporary credential is only replaced once a second factor exists, so the
        # account can never end up with a long-lived password and no MFA.
        db.commit()
        raise ServiceError(409, "Enrole y confirme MFA antes de reemplazar la contraseña de arranque")
    user.password_hash = passwords.hash_password(new)
    user.password_changed_at = _now()
    revoke_all_sessions(db, user.id)
    meta.audit("auth.password_changed", "success", **_actor(user))
    if completing_bootstrap:
        user.bootstrap_expires_at = None
        meta.audit("admin.bootstrap_completed", "success", **_actor(user),
                   reason="MFA enrolado y credencial temporal reemplazada; acceso privilegiado habilitado")
    db.commit()


# ---------------------------------------------------------------- MFA enrol --
def mfa_enroll(db: Session, meta: RequestMeta, user_id: uuid.UUID) -> tuple[str, str]:
    user = db.execute(select(User).where(User.id == user_id).with_for_update()).scalar_one()
    if user.mfa_enabled:
        raise ServiceError(409, "MFA ya está habilitado para esta cuenta")
    secret = totp.new_secret()
    user.mfa_pending_secret_enc = totp.encrypt_secret(secret, user.id)
    meta.audit("auth.mfa_enrollment_started", "info")
    db.commit()
    return secret, totp.provisioning_uri(secret, user.email)


def mfa_confirm(db: Session, meta: RequestMeta, user_id: uuid.UUID, code: str) -> None:
    user = db.execute(select(User).where(User.id == user_id).with_for_update()).scalar_one()
    if user.mfa_enabled or not user.mfa_pending_secret_enc:
        raise ServiceError(409, "No hay un enrolamiento MFA pendiente")
    secret = totp.decrypt_secret(user.mfa_pending_secret_enc, user.id)
    step = totp.matching_step(secret, code)
    if step is None or not claim_totp_step(str(user.id), step):
        meta.audit_best_effort("auth.mfa_enrollment_failed", "failure", reason="bad_totp")
        raise ServiceError(400, "Código TOTP inválido")
    user.mfa_secret_enc = user.mfa_pending_secret_enc
    user.mfa_pending_secret_enc = None
    user.mfa_enabled = True
    meta.audit("auth.mfa_enabled", "success")
    db.commit()
