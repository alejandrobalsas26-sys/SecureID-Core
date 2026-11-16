"""Horizontal privilege escalation / IDOR (PortSwigger: access control labs)."""
import uuid

from tests.conftest import audit_events


def _two_employees(f):
    dep = f.department()
    return dep, f.user("employee", dep), f.user("employee", dep)


def test_employee_a_cannot_read_employee_b(client, f, admin_engine):
    _, a, b = _two_employees(f)
    eb = f.expense(b)
    r = client.get(f"/api/v1/expenses/{eb.id}", headers=f.auth(a))
    assert r.status_code == 404  # indistinguishable from a non-existent id
    ev = audit_events(admin_engine, "authz.idor_attempt")
    assert len(ev) == 1 and ev[0]["actor_id"] == a.id and ev[0]["resource_id"] == str(eb.id)


def test_nonexistent_and_foreign_ids_look_identical(client, f):
    _, a, b = _two_employees(f)
    eb = f.expense(b)
    r1 = client.get(f"/api/v1/expenses/{eb.id}", headers=f.auth(a))
    r2 = client.get(f"/api/v1/expenses/{uuid.uuid4()}", headers=f.auth(a))
    assert (r1.status_code, r1.json()) == (r2.status_code, r2.json())


def test_employee_a_cannot_modify_or_delete_b(client, f, admin_engine):
    _, a, b = _two_employees(f)
    eb = f.expense(b, amount="10.00")
    assert client.patch(f"/api/v1/expenses/{eb.id}", headers=f.auth(a), json={"amount": "9999.00"}).status_code == 404
    assert client.delete(f"/api/v1/expenses/{eb.id}", headers=f.auth(a)).status_code == 404
    from sqlalchemy import text
    with admin_engine.connect() as c:
        assert str(c.execute(text("SELECT amount FROM expenses WHERE id=:i"), {"i": eb.id}).scalar()) == "10.00"


def test_list_only_returns_own(client, f):
    _, a, b = _two_employees(f)
    f.expense(a)
    f.expense(b)
    f.expense(b)
    r = client.get("/api/v1/expenses", headers=f.auth(a)).json()
    assert r["total"] == 1 and all(i["owner_id"] == str(a.id) for i in r["items"])


def test_cannot_set_owner_on_create(client, f):
    _, a, b = _two_employees(f)
    r = client.post("/api/v1/expenses", headers=f.auth(a),
                    json={"description": "Plantado", "amount": "5", "owner_id": str(b.id)})
    assert r.status_code == 422


def test_manager_cannot_read_other_department(client, f):
    dep1, dep2 = f.department(), f.department()
    mgr1 = f.user("manager", dep1)
    e2 = f.expense(f.user("employee", dep2))
    assert client.get(f"/api/v1/expenses/{e2.id}", headers=f.auth(mgr1)).status_code == 404
    assert client.post(f"/api/v1/expenses/{e2.id}/approve", headers=f.auth(mgr1)).status_code == 404


def test_manager_cannot_approve_own(client, f, admin_engine):
    dep = f.department()
    mgr = f.user("manager", dep)
    own = f.expense(mgr)
    r = client.post(f"/api/v1/expenses/{own.id}/approve", headers=f.auth(mgr))
    assert r.status_code == 403 and "separación de funciones" in r.json()["detail"]
    assert audit_events(admin_engine, "authz.sod_violation")


def test_sql_injection_in_filters(client, f):
    _, a, b = _two_employees(f)
    f.expense(b)
    for payload in ["' OR '1'='1", "submitted' OR 1=1--", "1; DROP TABLE expenses"]:
        r = client.get("/api/v1/expenses", params={"status": payload}, headers=f.auth(a))
        assert r.status_code == 422
    r = client.get("/api/v1/expenses/' OR 1=1--", headers=f.auth(a))
    assert r.status_code == 422
    aud = f.user("auditor")
    r = client.get("/api/v1/audit/events", params={"event_type": "x' OR '1'='1"}, headers=f.auth(aud))
    assert r.status_code == 200 and r.json()["total"] == 0
