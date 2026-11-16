"""Argon2id password hashing (argon2-cffi). Salt: 16 random bytes per hash."""
from __future__ import annotations

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# OWASP-aligned parameters: m=64 MiB, t=3, p=2.
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16, type=Type.ID)

# Pre-computed hash used to equalise timing when the user does not exist.
_DUMMY_HASH = _hasher.hash("secureid-dummy-password-for-timing")

_COMMON = frozenset(
    {
        "password1234", "123456789012", "qwertyuiopas", "contraseña123", "contrasena123",
        "admin1234567", "passwordpassword", "iloveyou1234", "welcome12345", "secureid1234",
        "panama123456", "letmein12345", "000000000000", "111111111111", "abcdefghijkl",
    }
)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Constant-ish time verification; always runs Argon2 even for unknown users."""
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def password_policy_violation(password: str, email: str) -> str | None:
    if len(password) < 12:
        return "La contraseña debe tener al menos 12 caracteres"
    if len(password) > 128:
        return "La contraseña no puede superar 128 caracteres"
    if password.lower() == email.lower() or password.lower() == email.split("@")[0].lower():
        return "La contraseña no puede ser igual al email"
    if password.lower() in _COMMON or len(set(password)) < 5:
        return "La contraseña es demasiado común"
    return None
