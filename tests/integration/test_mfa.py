import pyotp

from tests.conftest import audit_events
from tests.helpers import bearer, enroll_mfa, login, next_code


def _login_mfa(client, email, code):
    r = login(client, email)
    assert r.status_code == 200 and r.json()["mfa_required"] is True
    return client.post("/api/v1/auth/mfa/verify", json={"mfa_token": r.json()["mfa_token"], "code": code})


def test_mfa_enrollment_and_login(client, f, admin_engine):
    u = f.user()
    secret = enroll_mfa(client, login(client, u.email).json()["access_token"])
    from sqlalchemy import text
    with admin_engine.connect() as c:
        blob = c.execute(text("SELECT mfa_secret_enc FROM users WHERE id=:i"), {"i": u.id}).scalar()
    assert blob and secret.encode() not in bytes(blob)  # encrypted at rest

    r = _login_mfa(client, u.email, next_code(secret))
    assert r.status_code == 200
    from app.auth.tokens import decode_token
    assert decode_token(r.json()["access_token"], "access").amr == ("pwd", "mfa")


def test_invalid_mfa_code_rejected(client, f):
    u = f.user()
    secret = enroll_mfa(client, login(client, u.email).json()["access_token"])
    bad = "000000" if pyotp.TOTP(secret).now() != "000000" else "111111"
    assert _login_mfa(client, u.email, bad).status_code == 401


def test_totp_replay_rejected(client, f, admin_engine):
    u = f.user()
    secret = enroll_mfa(client, login(client, u.email).json()["access_token"])
    code = next_code(secret)
    assert _login_mfa(client, u.email, code).status_code == 200
    assert _login_mfa(client, u.email, code).status_code == 401
    assert any(e["reason"] == "totp_replay" for e in audit_events(admin_engine, "auth.mfa_failed"))


def test_mfa_challenge_is_not_an_access_token(client, f):
    u = f.user()
    enroll_mfa(client, login(client, u.email).json()["access_token"])
    mfa_token = login(client, u.email).json()["mfa_token"]
    assert client.get("/api/v1/users/me", headers=bearer(mfa_token)).status_code == 401


def test_enrollment_requires_valid_confirmation(client, f):
    u = f.user()
    tok = login(client, u.email).json()["access_token"]
    client.post("/api/v1/auth/mfa/enroll", headers=bearer(tok))
    assert client.post("/api/v1/auth/mfa/confirm", headers=bearer(tok), json={"code": "123456"}).status_code in (400,)
    assert client.get("/api/v1/users/me", headers=bearer(tok)).json()["mfa_enabled"] is False


def test_privileged_action_requires_mfa(client, f):
    admin = f.user("admin")
    r = client.get("/api/v1/admin/users", headers=f.auth(admin, mfa=False))
    assert r.status_code == 403 and "multifactor" in r.json()["detail"]
    assert client.get("/api/v1/admin/users", headers=f.auth(admin, mfa=True)).status_code == 200
