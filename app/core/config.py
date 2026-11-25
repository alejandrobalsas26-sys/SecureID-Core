"""Centralised, environment-driven configuration.

No secret has a default value: the application refuses to start if a required
secret is missing. Values may come from environment variables (preferred, as the
assignment requires) or from ``*_FILE`` variables pointing to Docker secrets.
"""
from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_FILE_BACKED = (
    "JWT_PRIVATE_KEY",
    "JWT_PUBLIC_KEY",
    "MFA_ENCRYPTION_KEY",
    "AUDIT_SIGNING_KEY",
    "DATABASE_URL",
    "REDIS_URL",
)


def _load_file_backed_env() -> None:
    """Support FOO_FILE=/path convention without overriding explicit FOO."""
    for name in _FILE_BACKED:
        path = os.environ.get(f"{name}_FILE")
        if path and not os.environ.get(name):
            with open(path, encoding="utf-8") as fh:
                os.environ[name] = fh.read().strip()


_DAY_NAMES = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", case_sensitive=True)

    APP_ENV: str = "production"
    # lab: academic demo (seeded synthetic accounts allowed) · hardened: strict checks at boot
    DEPLOYMENT_PROFILE: str = "lab"
    APP_NAME: str = "SecureID Core"
    ENABLE_DOCS: bool = True
    LOG_LEVEL: str = "INFO"

    # --- Secrets (required, no defaults) ---
    DATABASE_URL: str = Field(min_length=1)
    REDIS_URL: str = Field(min_length=1)
    JWT_PRIVATE_KEY: str = Field(min_length=1)
    JWT_PUBLIC_KEY: str = Field(min_length=1)
    MFA_ENCRYPTION_KEY: str = Field(min_length=1)  # base64url, 32 bytes
    AUDIT_SIGNING_KEY: str = Field(min_length=1)   # Ed25519 PEM (checkpoint signatures)

    # --- Audit tamper evidence (SEC-03) ---
    AUDIT_ANCHOR_PATH: str = "/var/lib/secureid/anchor/audit-anchors.jsonl"
    AUDIT_CHECKPOINT_EVERY: int = Field(default=10, ge=1, le=10_000)
    # Max wait for the audit advisory lock (writers, readiness, verifier snapshot).
    AUDIT_LOCK_TIMEOUT_MS: int = Field(default=5000, ge=100, le=60_000)
    # /audit/verify: per-subject sliding window + one verification in flight cluster-wide.
    AUDIT_VERIFY_RATE_MAX: int = Field(default=6, ge=1, le=600)
    AUDIT_VERIFY_RATE_WINDOW_SECONDS: int = Field(default=60, ge=1, le=3600)
    AUDIT_VERIFY_MAX_SECONDS: int = Field(default=300, ge=10, le=3600)
    # Readiness memoises the (locked) anchor check per worker: bounded cost under request floods.
    AUDIT_READY_CACHE_SECONDS: float = Field(default=2.0, ge=0, le=30)
    # F-05: a real audit write failure in ANY worker marks the writer degraded for this window
    # (shared through Redis); a later durable checkpoint clears it early. 0 disables the window.
    AUDIT_FAILURE_WINDOW_SECONDS: int = Field(default=30, ge=0, le=3600)
    # F-05: proactive readiness probe — free bytes required on the anchor volume (0 = disabled).
    AUDIT_ANCHOR_MIN_FREE_BYTES: int = Field(default=65536, ge=0, le=1 << 30)
    # F-07: CRITICAL secondary-sink lines per worker per minute before they are summarised.
    AUDIT_FAILURE_LOG_BURST: int = Field(default=20, ge=1, le=10_000)
    # F-03: operator backups of the external anchor (maintenance service only).
    AUDIT_BACKUP_DIR: str = "/var/lib/secureid/anchor-backups"
    # F-02: first-administrator bootstrap (maintenance service only).
    BOOTSTRAP_DIR: str = "/var/lib/secureid/bootstrap"
    BOOTSTRAP_TTL_HOURS: int = Field(default=24, ge=1, le=168)

    # --- JWT ---
    JWT_ISSUER: str = "secureid-core"
    JWT_AUDIENCE: str = "secureid-api"
    ACCESS_TOKEN_TTL_SECONDS: int = 15 * 60
    REFRESH_TOKEN_TTL_SECONDS: int = 7 * 24 * 3600
    MFA_CHALLENGE_TTL_SECONDS: int = 5 * 60
    JWT_LEEWAY_SECONDS: int = 0

    # --- Cookies ---
    COOKIE_SECURE: bool = True
    COOKIE_SAMESITE: str = "strict"
    REFRESH_COOKIE_NAME: str = "secureid_refresh"
    REFRESH_COOKIE_PATH: str = "/api/v1/auth"

    # --- Brute force ---
    RATE_LIMIT_MAX: int = 5
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    REGISTER_RATE_LIMIT_MAX: int = 10
    LOCKOUT_THRESHOLD: int = 5
    LOCKOUT_SECONDS: int = 15 * 60

    # --- Password reset ---
    RESET_TOKEN_TTL_SECONDS: int = 15 * 60
    PUBLIC_BASE_URL: str = "https://localhost"
    # Extra origins allowed to call cookie-authenticated endpoints (CSRF defence, SEC-06)
    CSRF_TRUSTED_ORIGINS: str = ""
    MAIL_BACKEND: str = "smtp"  # smtp | memory
    SMTP_HOST: str = "mailpit"
    SMTP_PORT: int = 1025
    MAIL_FROM: str = "no-reply@secureid.lab"

    # --- ABAC-01 working hours ---
    ABAC_TIMEZONE: str = "America/Panama"
    ABAC_WORK_START: str = "07:00"
    ABAC_WORK_END: str = "18:00"
    ABAC_WORK_DAYS: str = "mon,tue,wed,thu,fri,sat,sun"

    # --- ABAC-02 source IP ---
    ADMIN_ALLOWED_NETWORKS: str = "127.0.0.1/32,::1/128"
    ALLOW_BROAD_ADMIN_NETWORKS: bool = False  # explicit opt-in for prefixes wider than /24 (v4) or /64 (v6)
    TRUSTED_PROXIES: str = ""

    # --- MFA-01 ---
    REQUIRE_MFA_FOR_PRIVILEGED: bool = True
    TOTP_ISSUER: str = "SecureID Core"

    @field_validator("ABAC_TIMEZONE")
    @classmethod
    def _tz(cls, v: str) -> str:
        try:
            ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"Zona horaria inválida: {v}") from exc
        return v

    @field_validator("ABAC_WORK_START", "ABAC_WORK_END")
    @classmethod
    def _hhmm(cls, v: str) -> str:
        h, m = v.split(":")
        if not (0 <= int(h) <= 24 and 0 <= int(m) < 60):
            raise ValueError("Formato HH:MM inválido")
        return v

    @field_validator("COOKIE_SAMESITE")
    @classmethod
    def _samesite(cls, v: str) -> str:
        v = v.lower()
        if v not in {"strict", "lax", "none"}:
            raise ValueError("COOKIE_SAMESITE debe ser strict|lax|none")
        return v

    @model_validator(mode="after")
    def _consistency(self) -> "Settings":
        if self.COOKIE_SAMESITE == "none" and not self.COOKIE_SECURE:
            raise ValueError("SameSite=None exige COOKIE_SECURE=true")
        if "BEGIN" not in self.JWT_PRIVATE_KEY or "PRIVATE KEY" not in self.JWT_PRIVATE_KEY:
            raise ValueError("JWT_PRIVATE_KEY debe ser una clave PEM")
        # Parse networks eagerly so a typo fails at boot, not at request time.
        _ = self.admin_networks, self.trusted_proxies, self.work_days
        for net in self.admin_networks:
            too_broad = net.prefixlen < (24 if net.version == 4 else 64)
            if too_broad and not self.ALLOW_BROAD_ADMIN_NETWORKS:
                raise ValueError(f"ADMIN_ALLOWED_NETWORKS demasiado amplio: {net} "
                                 "(use redes de gestión /24 o más estrechas, o ALLOW_BROAD_ADMIN_NETWORKS=true)")
        for net in self.trusted_proxies:
            if net.prefixlen < (24 if net.version == 4 else 64):
                raise ValueError(f"TRUSTED_PROXIES demasiado amplio: {net} (indique la IP exacta del proxy)")
        if self.DEPLOYMENT_PROFILE not in {"lab", "hardened"}:
            raise ValueError("DEPLOYMENT_PROFILE debe ser lab|hardened")
        if self.DEPLOYMENT_PROFILE == "hardened":
            if not self.COOKIE_SECURE:
                raise ValueError("Perfil hardened exige COOKIE_SECURE=true (TLS)")
            if self.ENABLE_DOCS:
                raise ValueError("Perfil hardened exige ENABLE_DOCS=false")
            if not self.PUBLIC_BASE_URL.startswith("https://"):
                raise ValueError("Perfil hardened exige PUBLIC_BASE_URL https://")
            if not self.REQUIRE_MFA_FOR_PRIVILEGED:
                raise ValueError("Perfil hardened exige REQUIRE_MFA_FOR_PRIVILEGED=true")
        return self

    # --- Derived helpers ---
    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.ABAC_TIMEZONE)

    @property
    def work_start_minutes(self) -> int:
        h, m = self.ABAC_WORK_START.split(":")
        return int(h) * 60 + int(m)

    @property
    def work_end_minutes(self) -> int:
        h, m = self.ABAC_WORK_END.split(":")
        return int(h) * 60 + int(m)

    @property
    def work_days(self) -> frozenset[int]:
        days = {d.strip().lower() for d in self.ABAC_WORK_DAYS.split(",") if d.strip()}
        unknown = days - set(_DAY_NAMES)
        if unknown:
            raise ValueError(f"Días inválidos en ABAC_WORK_DAYS: {unknown}")
        return frozenset(_DAY_NAMES.index(d) for d in days)

    @staticmethod
    def _networks(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        return tuple(ipaddress.ip_network(n.strip(), strict=False) for n in raw.split(",") if n.strip())

    @property
    def trusted_origins(self) -> frozenset[str]:
        def origin(u: str) -> str:
            from urllib.parse import urlsplit
            p = urlsplit(u.strip())
            return f"{p.scheme}://{p.netloc}".lower()
        extra = [o for o in self.CSRF_TRUSTED_ORIGINS.split(",") if o.strip()]
        return frozenset(origin(u) for u in [self.PUBLIC_BASE_URL, *extra])

    @property
    def admin_networks(self):
        return self._networks(self.ADMIN_ALLOWED_NETWORKS)

    @property
    def trusted_proxies(self):
        return self._networks(self.TRUSTED_PROXIES)


@lru_cache
def get_settings() -> Settings:
    _load_file_backed_env()
    return Settings()  # type: ignore[call-arg]
