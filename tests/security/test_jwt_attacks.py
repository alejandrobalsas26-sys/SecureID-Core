"""Token manipulation over HTTP (PortSwigger JWT labs)."""
import base64
import hashlib
import hmac
import json
import time

import jwt

from tests.conftest import audit_events


def _b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def _payload(tok):
    p = tok.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def _get(client, tok):
    return client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {tok}"})


def test_alg_none_rejected(client, f, admin_engine):
    u = f.user()
    p = _payload(f.token(u))
    assert _get(client, f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(p)}.").status_code == 401
    assert audit_events(admin_engine, "auth.token_rejected")


def test_signature_stripped_rejected(client, f):
    tok = f.token(f.user())
    assert _get(client, tok.rsplit(".", 1)[0] + ".").status_code == 401
    assert _get(client, tok.rsplit(".", 1)[0]).status_code == 401


def test_hs256_with_public_key_rejected(client, f):
    from app.core.config import get_settings
    victim_admin = f.user("admin")
    p = _payload(f.token(f.user()))
    p["sub"] = str(victim_admin.id)
    si = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64(p)}"
    sig = base64.urlsafe_b64encode(hmac.new(get_settings().JWT_PUBLIC_KEY.encode(), si.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    assert _get(client, f"{si}.{sig}").status_code == 401


def test_modified_payload_rejected(client, f):
    emp, admin = f.user(), f.user("admin")
    h, _, s = f.token(emp).split(".")
    p = _payload(f.token(emp))
    p["sub"] = str(admin.id)
    assert _get(client, f"{h}.{_b64(p)}.{s}").status_code == 401


def test_expired_token_rejected(client, f):
    from app.auth import tokens
    p = _payload(f.token(f.user()))
    p["exp"] = int(time.time()) - 5
    assert _get(client, jwt.encode(p, tokens._keys()[0], algorithm="RS256")).status_code == 401


def test_refresh_token_not_accepted_as_access(client, f):
    from tests.helpers import login
    u = f.user()
    login(client, u.email)
    assert _get(client, client.cookies.get("secureid_refresh")).status_code == 401


def test_role_claim_injection_has_no_effect(client, f):
    """Even a validly signed token with an extra 'role' claim cannot elevate: role comes from DB."""
    from app.auth import tokens
    emp = f.user()
    p = _payload(f.token(emp))
    p["role"] = "admin"
    forged_but_signed = jwt.encode(p, tokens._keys()[0], algorithm="RS256")
    r = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {forged_but_signed}"})
    assert r.status_code == 403


def test_garbage_and_wrong_scheme(client, f):
    tok = f.token(f.user())
    for h in [f"Basic {tok}", "Bearer", "Bearer    ", "Bearer x.y.z", tok]:
        assert client.get("/api/v1/users/me", headers={"Authorization": h}).status_code == 401
