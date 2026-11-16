"""Vertical privilege escalation."""
import pytest

from tests.conftest import audit_events

ADMIN_CALLS = [
    ("GET", "/api/v1/admin/users", None),
    ("PATCH", "/api/v1/admin/users/{uid}", {"role": "admin"}),
    ("POST", "/api/v1/admin/users/{uid}/revoke-sessions", None),
    ("POST", "/api/v1/admin/users/{uid}/unlock", None),
    ("POST", "/api/v1/admin/departments", {"name": "Hackers"}),
]


@pytest.mark.parametrize("role", ["employee", "manager", "auditor"])
@pytest.mark.parametrize("method,path,body", ADMIN_CALLS)
def test_non_admin_cannot_use_admin_endpoints(client, f, admin_engine, role, method, path, body):
    actor = f.user(role, f.department())
    r = client.request(method, path.format(uid=actor.id), headers=f.auth(actor), json=body)
    assert r.status_code == 403
    assert audit_events(admin_engine, "authz.privilege_escalation_attempt")


def test_employee_cannot_self_promote(client, f, admin_engine):
    emp = f.user()
    r = client.patch(f"/api/v1/admin/users/{emp.id}", headers=f.auth(emp), json={"role": "admin"})
    assert r.status_code == 403
    from sqlalchemy import text
    with admin_engine.connect() as c:
        assert c.execute(text("SELECT role FROM users WHERE id=:i"), {"i": emp.id}).scalar() == "employee"


def test_register_cannot_set_role(client):
    r = client.post("/api/v1/auth/register", json={"email": "evil@t.lab", "full_name": "Evil", "password": "Un-Buen-Pass-2026",
                                                   "role": "admin"})
    assert r.status_code == 422


@pytest.mark.parametrize("role", ["admin", "manager", "employee"])
def test_only_auditor_reads_audit(client, f, role):
    actor = f.user(role, f.department())
    assert client.get("/api/v1/audit/events", headers=f.auth(actor)).status_code == 403
    assert client.get("/api/v1/audit/verify", headers=f.auth(actor)).status_code == 403


def test_admin_cannot_read_audit(client, f):
    admin = f.user("admin")
    r = client.get("/api/v1/audit/events", headers=f.auth(admin, mfa=True))
    assert r.status_code == 403 and r.json()["detail"] == "Permisos insuficientes"


def test_admin_cannot_read_business_data(client, f):
    admin = f.user("admin")
    assert client.get("/api/v1/expenses", headers=f.auth(admin)).status_code == 403


def test_admin_cannot_modify_self(client, f):
    admin = f.user("admin")
    r = client.patch(f"/api/v1/admin/users/{admin.id}", headers=f.auth(admin), json={"role": "auditor"})
    assert r.status_code == 403


def test_admin_can_manage_others(client, f):
    admin = f.user("admin")
    dep = f.department()
    emp = f.user()
    r = client.patch(f"/api/v1/admin/users/{emp.id}", headers=f.auth(admin),
                     json={"role": "manager", "department_id": str(dep.id)})
    assert r.status_code == 200 and r.json()["role"] == "manager"


def test_employee_cannot_approve(client, f):
    dep = f.department()
    a, b = f.user("employee", dep), f.user("employee", dep)
    e = f.expense(b)
    assert client.post(f"/api/v1/expenses/{e.id}/approve", headers=f.auth(a)).status_code == 403


def test_unauthenticated_is_401(client):
    for path in ["/api/v1/users/me", "/api/v1/expenses", "/api/v1/admin/users", "/api/v1/audit/events"]:
        r = client.get(path)
        assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Bearer")


def test_method_override_headers_do_not_bypass(client, f):
    emp = f.user()
    r = client.post("/api/v1/admin/users", headers={**f.auth(emp), "X-HTTP-Method-Override": "GET",
                                                     "X-Original-URL": "/api/v1/users/me"})
    assert r.status_code in (403, 405)


@pytest.mark.parametrize("path", [
    "/api/v1/admin/users/", "/API/v1/admin/users", "//api/v1/admin/users", "/api/v1/admin/./users",
    "/api/v1/admin/%75sers", "/api/v1/expenses/../admin/users", "/api/v1/admin/users;.css", "/api/v1/admin/users%00",
])
def test_path_normalisation_does_not_bypass_pep(client, f, path):
    emp = f.user()
    r = client.get(path, headers=f.auth(emp), follow_redirects=False)
    assert r.status_code in (301, 302, 307, 308, 403, 404, 405), (path, r.status_code)
    if r.status_code in (301, 302, 307, 308):  # following the redirect must still be denied
        assert client.get(path, headers=f.auth(emp)).status_code in (403, 404)
