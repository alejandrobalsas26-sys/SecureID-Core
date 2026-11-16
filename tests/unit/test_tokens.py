"""JWT hardening: algorithm pinning, signature, claims, expiry, type confusion."""
import base64
import json
import time
import uuid

import jwt
import pytest

from app.auth import tokens
from app.auth.tokens import TokenError, decode_token, issue_access_token, issue_mfa_challenge
from app.core.config import get_settings


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def _parts(tok: str):
    h, p, s = tok.split(".")
    pad = lambda x: x + "=" * (-len(x) % 4)  # noqa: E731
    return json.loads(base64.urlsafe_b64decode(pad(h))), json.loads(base64.urlsafe_b64decode(pad(p))), s


def test_roundtrip_and_claims():
    uid = uuid.uuid4()
    c = decode_token(issue_access_token(uid, ("pwd", "mfa")), "access")
    assert c.sub == uid and c.amr == ("pwd", "mfa") and c.typ == "access"
    assert (c.exp - c.iat).total_seconds() == 15 * 60


def test_header_is_rs256():
    h, _, _ = _parts(issue_access_token(uuid.uuid4(), ("pwd",)))
    assert h["alg"] == "RS256"


def test_alg_none_rejected():
    _, p, _ = _parts(issue_access_token(uuid.uuid4(), ("pwd",)))
    forged = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(p)}."
    with pytest.raises(TokenError):
        decode_token(forged, "access")


def test_signature_stripped_rejected():
    tok = issue_access_token(uuid.uuid4(), ("pwd",))
    with pytest.raises(TokenError):
        decode_token(tok.rsplit(".", 1)[0] + ".", "access")


def test_hs256_with_public_key_rejected():
    """Classic algorithm-confusion: HMAC-sign with the RSA public key as secret."""
    _, p, _ = _parts(issue_access_token(uuid.uuid4(), ("pwd",)))
    pub = get_settings().JWT_PUBLIC_KEY.encode()
    import hashlib
    import hmac
    signing_input = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64(p)}"
    sig = base64.urlsafe_b64encode(hmac.new(pub, signing_input.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    with pytest.raises(TokenError):
        decode_token(f"{signing_input}.{sig}", "access")


def test_modified_payload_rejected():
    tok = issue_access_token(uuid.uuid4(), ("pwd",))
    h, p, s = tok.split(".")
    payload = _parts(tok)[1]
    payload["sub"] = str(uuid.uuid4())
    payload["amr"] = ["pwd", "mfa"]
    with pytest.raises(TokenError):
        decode_token(f"{h}.{_b64(payload)}.{s}", "access")


def test_token_signed_by_other_key_rejected():
    from cryptography.hazmat.primitives.asymmetric import rsa
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _, p, _ = _parts(issue_access_token(uuid.uuid4(), ("pwd",)))
    with pytest.raises(TokenError):
        decode_token(jwt.encode(p, other, algorithm="RS256"), "access")


def test_expired_rejected():
    _, p, _ = _parts(issue_access_token(uuid.uuid4(), ("pwd",)))
    p["exp"] = int(time.time()) - 1
    priv = tokens._keys()[0]
    with pytest.raises(TokenError, match="expirado"):
        decode_token(jwt.encode(p, priv, algorithm="RS256"), "access")


@pytest.mark.parametrize("claim", ["iss", "aud", "exp", "jti", "typ", "sub", "iat_ms"])
def test_missing_or_wrong_claim_rejected(claim):
    _, p, _ = _parts(issue_access_token(uuid.uuid4(), ("pwd",)))
    p.pop(claim)
    priv = tokens._keys()[0]
    with pytest.raises(TokenError):
        decode_token(jwt.encode(p, priv, algorithm="RS256"), "access")


def test_wrong_audience_rejected():
    _, p, _ = _parts(issue_access_token(uuid.uuid4(), ("pwd",)))
    p["aud"] = "another-api"
    with pytest.raises(TokenError):
        decode_token(jwt.encode(p, tokens._keys()[0], algorithm="RS256"), "access")


def test_type_confusion_rejected():
    mfa = issue_mfa_challenge(uuid.uuid4())
    with pytest.raises(TokenError):
        decode_token(mfa, "access")
    with pytest.raises(TokenError):
        decode_token(issue_access_token(uuid.uuid4(), ("pwd",)), "refresh")


def test_kid_jku_headers_ignored():
    _, p, _ = _parts(issue_access_token(uuid.uuid4(), ("pwd",)))
    from cryptography.hazmat.primitives.asymmetric import rsa
    attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tok = jwt.encode(p, attacker, algorithm="RS256", headers={"jku": "http://evil/jwks", "kid": "evil"})
    with pytest.raises(TokenError):
        decode_token(tok, "access")
