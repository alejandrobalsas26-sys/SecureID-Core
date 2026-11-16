"""TOTP (RFC 6238) with encrypted-at-rest secrets and single-use time steps."""
from __future__ import annotations

import time
import uuid
from functools import lru_cache

import pyotp

from app.auth.crypto import SecretBox
from app.core.config import get_settings

STEP = 30
VALID_WINDOW = 1  # accept t-1, t, t+1 (clock drift)


@lru_cache
def secret_box() -> SecretBox:
    return SecretBox(get_settings().MFA_ENCRYPTION_KEY)


def new_secret() -> str:
    return pyotp.random_base32(length=32)  # 160 bits


def provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=get_settings().TOTP_ISSUER)


def encrypt_secret(secret: str, user_id: uuid.UUID) -> bytes:
    return secret_box().encrypt(secret, aad=f"totp:{user_id}")


def decrypt_secret(blob: bytes, user_id: uuid.UUID) -> str:
    return secret_box().decrypt(blob, aad=f"totp:{user_id}")


def matching_step(secret: str, code: str, now: float | None = None) -> int | None:
    """Return the time-step counter matching ``code`` or None. Constant-time compare."""
    if not code or len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    now = time.time() if now is None else now
    counter = int(now // STEP)
    match = None
    for delta in range(-VALID_WINDOW, VALID_WINDOW + 1):
        candidate = totp.at(for_time=(counter + delta) * STEP)
        if pyotp.utils.strings_equal(candidate, code) and match is None:
            match = counter + delta
    return match
