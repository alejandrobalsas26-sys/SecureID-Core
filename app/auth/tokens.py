"""RS256 JWT issuance and strict validation.

Validation pins the algorithm list to ["RS256"], requires every registered claim,
checks iss/aud/exp/iat/nbf and the custom ``typ`` claim. Header ``jku``/``jwk``/
``x5u``/``kid`` are never used to select a key.
"""
from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from app.core.config import get_settings

ALGORITHM = "RS256"
REQUIRED_CLAIMS = ["exp", "iat", "nbf", "iss", "aud", "sub", "jti", "typ", "iat_ms"]


class TokenError(Exception):
    """Generic token failure. Message is safe to log, never returned verbatim."""


@dataclass(frozen=True)
class TokenClaims:
    sub: uuid.UUID
    jti: str
    typ: str
    iat: datetime
    exp: datetime
    amr: tuple[str, ...]
    fam: uuid.UUID | None
    iat_ms: int  # millisecond issue time, compared with users.tokens_valid_after


@lru_cache
def _keys() -> tuple[RSAPrivateKey, RSAPublicKey]:
    s = get_settings()
    priv = serialization.load_pem_private_key(s.JWT_PRIVATE_KEY.encode(), password=None)
    pub = serialization.load_pem_public_key(s.JWT_PUBLIC_KEY.encode())
    if not isinstance(priv, RSAPrivateKey) or not isinstance(pub, RSAPublicKey):
        raise RuntimeError("Las claves JWT deben ser RSA")
    if priv.key_size < 2048:
        raise RuntimeError("La clave RSA debe ser de al menos 2048 bits")
    if priv.public_key().public_numbers() != pub.public_numbers():
        raise RuntimeError("JWT_PUBLIC_KEY no corresponde a JWT_PRIVATE_KEY")
    return priv, pub


def hash_jti(jti: str) -> str:
    return hashlib.sha256(jti.encode()).hexdigest()


def _issue(sub: uuid.UUID, typ: str, ttl: int, amr: tuple[str, ...], fam: uuid.UUID | None = None) -> tuple[str, str, datetime]:
    s = get_settings()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=ttl)
    jti = secrets.token_urlsafe(24)
    payload = {
        "iss": s.JWT_ISSUER,
        "aud": s.JWT_AUDIENCE,
        "sub": str(sub),
        "iat": int(now.timestamp()),
        "iat_ms": int(now.timestamp() * 1000),
        "nbf": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": jti,
        "typ": typ,
        "amr": list(amr),
    }
    if fam is not None:
        payload["fam"] = str(fam)
    token = jwt.encode(payload, _keys()[0], algorithm=ALGORITHM, headers={"typ": "JWT"})
    return token, jti, exp


def issue_access_token(sub: uuid.UUID, amr: tuple[str, ...]) -> str:
    return _issue(sub, "access", get_settings().ACCESS_TOKEN_TTL_SECONDS, amr)[0]


def issue_refresh_token(sub: uuid.UUID, amr: tuple[str, ...], family_id: uuid.UUID) -> tuple[str, str, datetime]:
    return _issue(sub, "refresh", get_settings().REFRESH_TOKEN_TTL_SECONDS, amr, family_id)


def issue_mfa_challenge(sub: uuid.UUID) -> str:
    return _issue(sub, "mfa", get_settings().MFA_CHALLENGE_TTL_SECONDS, ("pwd",))[0]


def decode_token(token: str, expected_typ: str) -> TokenClaims:
    s = get_settings()
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != ALGORITHM:
            raise TokenError(f"alg no permitido: {header.get('alg')!r}")
        payload = jwt.decode(
            token,
            key=_keys()[1],
            algorithms=[ALGORITHM],
            audience=s.JWT_AUDIENCE,
            issuer=s.JWT_ISSUER,
            leeway=s.JWT_LEEWAY_SECONDS,
            options={"require": REQUIRED_CLAIMS, "verify_signature": True, "verify_exp": True,
                     "verify_iat": True, "verify_nbf": True, "verify_aud": True, "verify_iss": True},
        )
    except TokenError:
        raise
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("token expirado") from exc
    except jwt.PyJWTError as exc:
        raise TokenError(f"token inválido: {type(exc).__name__}") from exc

    if payload.get("typ") != expected_typ:
        raise TokenError("tipo de token incorrecto")
    try:
        sub = uuid.UUID(payload["sub"])
        fam = uuid.UUID(payload["fam"]) if payload.get("fam") else None
        amr = tuple(str(x) for x in payload.get("amr", []))
        iat_ms = int(payload["iat_ms"])
    except (ValueError, TypeError) as exc:
        raise TokenError("claims mal formados") from exc
    return TokenClaims(
        sub=sub,
        jti=str(payload["jti"]),
        typ=payload["typ"],
        iat=datetime.fromtimestamp(int(payload["iat"]), timezone.utc),
        exp=datetime.fromtimestamp(int(payload["exp"]), timezone.utc),
        amr=amr,
        fam=fam,
        iat_ms=iat_ms,
    )


def revoked_by_cutoff(claims: TokenClaims, tokens_valid_after: datetime) -> bool:
    """True if the token was issued before the user's revocation cut-off."""
    return claims.iat_ms < int(tokens_valid_after.timestamp() * 1000)
