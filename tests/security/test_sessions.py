"""Session management: rotation, reuse detection, revocation, fixation."""
from tests.conftest import audit_events
from tests.helpers import bearer, login, use_refresh


def test_refresh_reuse_revokes_family(client, f, admin_engine):
    u = f.user()
    login(client, u.email)
    stolen = client.cookies.get("secureid_refresh")
    assert client.post("/api/v1/auth/refresh").status_code == 200   # legit rotation
    legit_new = client.cookies.get("secureid_refresh")
    use_refresh(client, stolen)
    assert client.post("/api/v1/auth/refresh").status_code == 401   # attacker replays old
    use_refresh(client, legit_new)
    assert client.post("/api/v1/auth/refresh").status_code == 401   # whole family dead
    assert audit_events(admin_engine, "auth.refresh_reuse_detected")


def test_revoked_sessions_cannot_refresh(client, f):
    u, admin = f.user(), f.user("admin")
    tok = login(client, u.email).json()["access_token"]
    assert client.post(f"/api/v1/admin/users/{u.id}/revoke-sessions", headers=f.auth(admin)).status_code == 204
    assert client.get("/api/v1/users/me", headers=bearer(tok)).status_code == 401
    assert client.post("/api/v1/auth/refresh").status_code == 401


def test_logout_all(client, f):
    u = f.user()
    tok = login(client, u.email).json()["access_token"]
    assert client.post("/api/v1/auth/logout-all", headers=bearer(tok)).status_code == 204
    assert client.get("/api/v1/users/me", headers=bearer(tok)).status_code == 401


def test_role_change_effective_immediately(client, f):
    dep = f.department()
    admin, mgr = f.user("admin"), f.user("manager", dep)
    mgr_token = f.token(mgr)
    assert client.get("/api/v1/expenses", headers=bearer(mgr_token)).status_code == 200
    client.patch(f"/api/v1/admin/users/{mgr.id}", headers=f.auth(admin), json={"role": "employee"})
    assert client.get("/api/v1/expenses", headers=bearer(mgr_token)).status_code == 401  # forced re-auth


def test_disabled_user_rejected(client, f):
    u, admin = f.user(), f.user("admin")
    tok = f.token(u)
    client.patch(f"/api/v1/admin/users/{u.id}", headers=f.auth(admin), json={"is_active": False})
    assert client.get("/api/v1/users/me", headers=bearer(tok)).status_code == 401
    assert login(client, u.email).status_code == 401


def test_session_fixation_attacker_cookie_not_adopted(client, f):
    """A cookie planted before login is never 'upgraded': login issues a brand-new family."""
    u = f.user()
    use_refresh(client, "attacker-chosen-value")
    r = login(client, u.email)
    issued = r.cookies.get("secureid_refresh")
    assert issued and issued != "attacker-chosen-value"
    use_refresh(client, "attacker-chosen-value")
    assert client.post("/api/v1/auth/refresh").status_code == 401
