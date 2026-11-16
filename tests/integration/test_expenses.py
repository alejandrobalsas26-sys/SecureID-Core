from tests.conftest import audit_events


def _setup(f):
    dep = f.department()
    return dep, f.user("employee", dep), f.user("manager", dep)


def test_employee_crud_own(client, f):
    dep, emp, _ = _setup(f)
    h = f.auth(emp)
    r = client.post("/api/v1/expenses", headers=h, json={"description": "Hotel congreso", "amount": "250.50"})
    assert r.status_code == 201, r.text
    eid = r.json()["id"]
    assert r.json()["owner_id"] == str(emp.id) and r.json()["department_id"] == str(dep.id)
    assert client.get(f"/api/v1/expenses/{eid}", headers=h).status_code == 200
    r = client.patch(f"/api/v1/expenses/{eid}", headers=h, json={"amount": "300.00"})
    assert r.status_code == 200 and r.json()["amount"] == "300.00"
    assert client.get("/api/v1/expenses", headers=h).json()["total"] == 1
    assert client.delete(f"/api/v1/expenses/{eid}", headers=h).status_code == 204


def test_employee_without_department(client, f):
    emp = f.user("employee")
    r = client.post("/api/v1/expenses", headers=f.auth(emp), json={"description": "Taxi", "amount": "10"})
    assert r.status_code == 409


def test_manager_approves_department_expense(client, f):
    _, emp, mgr = _setup(f)
    e = f.expense(emp)
    r = client.post(f"/api/v1/expenses/{e.id}/approve", headers=f.auth(mgr), json={"comment": "OK"})
    assert r.status_code == 200 and r.json()["status"] == "approved" and r.json()["reviewed_by"] == str(mgr.id)


def test_cannot_modify_reviewed(client, f):
    _, emp, mgr = _setup(f)
    e = f.expense(emp, status="approved")
    assert client.patch(f"/api/v1/expenses/{e.id}", headers=f.auth(emp), json={"amount": "1.00"}).status_code == 409
    assert client.delete(f"/api/v1/expenses/{e.id}", headers=f.auth(emp)).status_code == 409
    assert client.post(f"/api/v1/expenses/{e.id}/reject", headers=f.auth(mgr)).status_code == 409


def test_pagination_bounds(client, f):
    _, emp, _ = _setup(f)
    h = f.auth(emp)
    assert client.get("/api/v1/expenses?limit=1000", headers=h).status_code == 422
    assert client.get("/api/v1/expenses?limit=0", headers=h).status_code == 422
    assert client.get("/api/v1/expenses?offset=-1", headers=h).status_code == 422
    assert client.post("/api/v1/expenses", headers=h, json={"description": "x" * 501, "amount": "1"}).status_code == 422
    assert client.post("/api/v1/expenses", headers=h, json={"description": "neg", "amount": "-5"}).status_code == 422


def test_auditor_reads_all_but_cannot_write(client, f):
    _, emp, _ = _setup(f)
    other_emp = f.user("employee", f.department())
    f.expense(emp)
    f.expense(other_emp)
    aud = f.user("auditor")
    assert client.get("/api/v1/expenses", headers=f.auth(aud)).json()["total"] == 2
    r = client.post("/api/v1/expenses", headers=f.auth(aud), json={"description": "Nope", "amount": "1"})
    assert r.status_code == 403


def test_create_is_audited(client, f, admin_engine):
    _, emp, _ = _setup(f)
    client.post("/api/v1/expenses", headers=f.auth(emp), json={"description": "Cena cliente", "amount": "80"})
    ev = audit_events(admin_engine, "expense.created")
    assert len(ev) == 1 and ev[0]["actor_id"] == emp.id
