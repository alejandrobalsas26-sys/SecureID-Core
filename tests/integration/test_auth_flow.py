from tests.conftest import PASSWORD, audit_events
from tests.helpers import bearer, login, use_refresh


def test_register_login_me(client, admin_engine):
    r = client.post("/api/v1/auth/register", json={"email": "Nuevo@Test.lab", "full_name": "Nuevo", "password": "Un-Buen-Pass-2026"})
    assert r.status_code == 202, r.text
    assert "password" not in r.text and "hash" not in r.text

    r = login(client, "nuevo@test.lab", "Un-Buen-Pass-2026")
    assert r.status_code == 200
    tok = r.json()["access_token"]
    assert r.json()["expires_in"] == 900
    me = client.get("/api/v1/users/me", headers=bearer(tok))
    assert me.status_code == 200 and me.json()["email"] == "nuevo@test.lab"
    assert me.json()["role"] == "employee" and me.json()["department_id"] is None
    assert audit_events(admin_engine, "auth.login_success")


def test_refresh_cookie_attributes(client, f):
    u = f.user()
    r = login(client, u.email)
    cookie = r.headers["set-cookie"]
    assert "secureid_refresh=" in cookie
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Path=/api/v1/auth" in cookie
    assert "Max-Age=604800" in cookie  # 7 días


def test_register_weak_password_rejected(client):
    r = client.post("/api/v1/auth/register", json={"email": "w@t.lab", "full_name": "W", "password": "password1234"})
    assert r.status_code == 422
    assert "password1234" not in r.text  # input never echoed


def test_register_duplicate_is_indistinguishable(client, f):
    """SEC-07 regression: same status and body for taken and free addresses; the owner is notified."""
    from app.services import mailer
    u = f.user()
    taken = client.post("/api/v1/auth/register", json={"email": u.email, "full_name": "Xavier", "password": "Un-Buen-Pass-2026"})
    free = client.post("/api/v1/auth/register", json={"email": "libre@t.lab", "full_name": "Xavier", "password": "Un-Buen-Pass-2026"})
    assert (taken.status_code, taken.json()) == (free.status_code, free.json()) == (202, free.json())
    subjects = {m["To"]: m["Subject"] for m in mailer.OUTBOX}
    assert "Intento de registro" in subjects[u.email] and "Cuenta creada" in subjects["libre@t.lab"]
    assert login(client, u.email).status_code == 200  # existing account untouched


def test_refresh_rotation(client, f):
    u = f.user()
    login(client, u.email)
    old = client.cookies.get("secureid_refresh")
    r = client.post("/api/v1/auth/refresh")
    assert r.status_code == 200 and r.json()["access_token"]
    new = client.cookies.get("secureid_refresh")
    assert new and new != old


def test_logout_revokes_refresh(client, f):
    u = f.user()
    login(client, u.email)
    old = client.cookies.get("secureid_refresh")
    assert client.post("/api/v1/auth/logout").status_code == 204
    use_refresh(client, old)
    assert client.post("/api/v1/auth/refresh").status_code == 401


def test_password_change_revokes_sessions(client, f):
    u = f.user()
    tok = login(client, u.email).json()["access_token"]
    r = client.post("/api/v1/users/me/password", headers=bearer(tok),
                    json={"current_password": PASSWORD, "new_password": "Otro-Pass-Seguro-99"})
    assert r.status_code == 204
    assert client.get("/api/v1/users/me", headers=bearer(tok)).status_code == 401
    assert client.post("/api/v1/auth/refresh").status_code == 401
    assert login(client, u.email, "Otro-Pass-Seguro-99").status_code == 200


def test_profile_update_cannot_touch_role(client, f):
    u = f.user()
    r = client.patch("/api/v1/users/me", headers=f.auth(u), json={"full_name": "Ok", "role": "admin"})
    assert r.status_code == 422
    r = client.patch("/api/v1/users/me", headers=f.auth(u), json={"full_name": "Nombre Nuevo"})
    assert r.status_code == 200 and r.json()["role"] == "employee"


def test_health(client):
    assert client.get("/health/live").json() == {"status": "ok"}
    r = client.get("/health/ready")
    assert r.status_code == 200 and r.json()["checks"] == {"database": True, "redis": True, "audit_writer": True}


def test_security_headers(client):
    r = client.get("/health/live")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert "x-request-id" in r.headers
    assert "server" not in r.headers
