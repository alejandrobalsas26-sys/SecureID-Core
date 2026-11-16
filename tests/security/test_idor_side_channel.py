"""SEC-04 regression: a caller cannot tell 'exists but not yours' from 'does not exist' —
not by status, body, headers, nor by the amount of work the server performs."""
import uuid
from contextlib import contextmanager

import pytest
from sqlalchemy import event

from tests.conftest import audit_events


@contextmanager
def count_sql():
    from app.db.session import get_engine
    n = {"q": 0}

    def before(*_a, **_k):
        n["q"] += 1
    event.listen(get_engine(), "before_cursor_execute", before)
    try:
        yield n
    finally:
        event.remove(get_engine(), "before_cursor_execute", before)


CALLS = [
    ("GET", "/api/v1/expenses/{id}", None),
    ("PATCH", "/api/v1/expenses/{id}", {"amount": "1.00"}),
    ("DELETE", "/api/v1/expenses/{id}", None),
]


@pytest.mark.parametrize("method,path,body", CALLS)
def test_foreign_and_missing_are_indistinguishable(client, f, admin_engine, method, path, body):
    dep = f.department()
    a, b = f.user("employee", dep), f.user("employee", dep)
    foreign = f.expense(b).id
    h = f.auth(a)
    client.request(method, path.format(id=uuid.uuid4()), headers=h, json=body)  # warm-up
    with count_sql() as q1:
        r1 = client.request(method, path.format(id=foreign), headers=h, json=body)
    with count_sql() as q2:
        r2 = client.request(method, path.format(id=uuid.uuid4()), headers=h, json=body)
    assert (r1.status_code, r1.json()) == (r2.status_code, r2.json()) == (404, {"detail": "Recurso no encontrado"})
    assert q1["q"] == q2["q"], "same number of SQL round-trips on both paths"
    drop = {"x-request-id", "content-length"}
    assert {k: v for k, v in r1.headers.items() if k not in drop} == {k: v for k, v in r2.headers.items() if k not in drop}
    # detection is preserved: the foreign attempt is classified as IDOR internally
    assert len(audit_events(admin_engine, "authz.idor_attempt")) == 1


def test_manager_approve_foreign_department_same_cost_as_missing(client, f):
    d1, d2 = f.department(), f.department()
    mgr = f.user("manager", d1)
    other = f.expense(f.user("employee", d2)).id
    h = f.auth(mgr)
    client.post(f"/api/v1/expenses/{uuid.uuid4()}/approve", headers=h)
    with count_sql() as q1:
        r1 = client.post(f"/api/v1/expenses/{other}/approve", headers=h)
    with count_sql() as q2:
        r2 = client.post(f"/api/v1/expenses/{uuid.uuid4()}/approve", headers=h)
    assert r1.status_code == r2.status_code == 404 and q1["q"] == q2["q"]


def test_visible_object_still_gets_precise_errors(client, f):
    """Owners/managers who CAN see the object keep the informative 403/409 (no leak: they may see it)."""
    dep = f.department()
    mgr, emp = f.user("manager", dep), f.user("employee", dep)
    assert client.post(f"/api/v1/expenses/{f.expense(mgr).id}/approve", headers=f.auth(mgr)).status_code == 403
    assert client.patch(f"/api/v1/expenses/{f.expense(emp, status='approved').id}", headers=f.auth(emp),
                        json={"amount": "1"}).status_code == 409


@pytest.mark.parametrize("role", ["employee", "manager", "auditor", "admin"])
def test_rbac_matrix_over_http_for_expense_read(client, f, role):
    """End-to-end cross-check of the matrix row expense:read (unit tests cover all 72 cells)."""
    dep = f.department()
    actor = f.user(role, dep)
    own_dep_other = f.expense(f.user("employee", dep))
    expected = {"employee": 404, "manager": 200, "auditor": 200, "admin": 403}[role]
    assert client.get(f"/api/v1/expenses/{own_dep_other.id}", headers=f.auth(actor)).status_code == expected
