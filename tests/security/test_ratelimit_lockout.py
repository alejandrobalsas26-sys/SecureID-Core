"""Brute force: rate limiting (5/min) on /login and /reset-password + account lockout."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from tests.conftest import audit_events, make_client
from tests.helpers import login, reset_rate_limits


def test_login_rate_limited(client, f, admin_engine):
    u = f.user()
    codes = [login(client, u.email, f"bad-{i}-password").status_code for i in range(6)]
    assert codes[:5] == [401] * 5 and codes[5] == 429
    r = login(client, u.email, "bad-again-password")
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert audit_events(admin_engine, "auth.rate_limited")


def test_rate_limit_per_identity_survives_ip_rotation(app, f):
    """Rotating source IPs does not reset the per-email counter."""
    u = f.user()
    codes = []
    for i in range(6):
        with make_client(app, ip=f"10.9.0.{i + 1}") as c:
            codes.append(login(c, u.email, f"bad-{i}-pass").status_code)
    assert codes[-1] == 429


def test_rate_limit_per_ip_survives_username_rotation(client, f):
    codes = [login(client, f"nobody{i}@t.lab", "whatever-pass-1").status_code for i in range(6)]
    assert codes[-1] == 429


def test_xff_does_not_bypass_rate_limit(client, f):
    u = f.user()
    codes = [client.post("/api/v1/auth/login", json={"email": f"x{i}@t.lab", "password": "p-123456789"},
                         headers={"X-Forwarded-For": f"203.0.113.{i}"}).status_code for i in range(6)]
    assert codes[-1] == 429


def test_reset_password_rate_limited(client, f):
    codes = [client.post("/api/v1/auth/reset-password", json={"email": f"a{i}@t.lab"}).status_code for i in range(6)]
    assert codes[:5] == [202] * 5 and codes[5] == 429
    reset_rate_limits()
    codes = [client.post("/api/v1/auth/reset-password/confirm",
                         json={"token": "x" * 40, "new_password": "Nueva-Clave-Lab-77"}).status_code for _ in range(6)]
    assert codes[-1] == 429


def test_account_lockout_after_5_failures(client, f, admin_engine):
    u = f.user()
    for i in range(5):
        assert login(client, u.email, f"wrong-{i}-pass").status_code == 401
    reset_rate_limits()  # isolate the lockout control from the rate limiter
    r = login(client, u.email)  # correct password, but locked
    assert r.status_code == 401 and r.json()["detail"] == "Credenciales inválidas"
    assert audit_events(admin_engine, "auth.account_locked")


def test_lockout_expires(client, f, admin_engine):
    u = f.user()
    for i in range(5):
        login(client, u.email, f"wrong-{i}-pass")
    reset_rate_limits()
    with admin_engine.begin() as c:  # simulate 15 minutes elapsing
        c.execute(text("UPDATE users SET locked_until=:t WHERE id=:i"),
                  {"t": datetime.now(timezone.utc) - timedelta(seconds=1), "i": u.id})
    assert login(client, u.email).status_code == 200


def test_admin_unlock(client, f):
    u, admin = f.user(), f.user("admin")
    for i in range(5):
        login(client, u.email, f"wrong-{i}-pass")
    reset_rate_limits()
    assert client.post(f"/api/v1/admin/users/{u.id}/unlock", headers=f.auth(admin)).status_code == 204
    assert login(client, u.email).status_code == 200


def test_login_no_user_enumeration(client, f):
    u = f.user()
    a = login(client, u.email, "wrong-password-1")
    b = login(client, "ghost@t.lab", "wrong-password-1")
    with f.sm() as db:
        from app.models import User
        x = db.get(User, u.id)
        x.is_active = False
        db.commit()
    reset_rate_limits()
    c = login(client, u.email)
    assert a.status_code == b.status_code == c.status_code == 401
    assert a.json() == b.json() == c.json()


def test_disabled_account_cannot_authenticate(client, f):
    u = f.user(is_active=False)
    assert login(client, u.email).status_code == 401
