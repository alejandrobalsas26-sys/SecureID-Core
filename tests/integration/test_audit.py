import json

from tests.conftest import PASSWORD, audit_events
from tests.helpers import login


def test_login_success_and_failure_audited(client, f, admin_engine):
    u = f.user()
    login(client, u.email)
    login(client, u.email, "wrong-password-123")
    assert audit_events(admin_engine, "auth.login_success")[0]["actor_id"] == u.id
    fail = audit_events(admin_engine, "auth.login_failed")[0]
    assert fail["reason"] == "bad_password" and str(fail["source_ip"]) == "127.0.0.1"


def test_denied_access_logged(client, f, admin_engine):
    emp = f.user()
    client.get("/api/v1/audit/events", headers=f.auth(emp))
    ev = audit_events(admin_engine, "authz.privilege_escalation_attempt")
    assert len(ev) == 1 and ev[0]["action"] == "audit:read" and ev[0]["outcome"] == "denied"


def test_allowed_access_logged(client, f, admin_engine):
    emp = f.user()
    client.get("/api/v1/users/me", headers=f.auth(emp))
    ev = audit_events(admin_engine, "authz.allowed")
    assert ev and ev[-1]["action"] == "profile:read" and ev[-1]["reason"] == "scope=self"


def test_review_is_audited(client, f, admin_engine):
    dep = f.department()
    emp, mgr = f.user("employee", dep), f.user("manager", dep)
    e = f.expense(emp)
    client.post(f"/api/v1/expenses/{e.id}/approve", headers=f.auth(mgr))
    ev = audit_events(admin_engine, "expense.approved")
    assert ev[0]["actor_id"] == mgr.id and ev[0]["resource_id"] == str(e.id) and ev[0]["request_id"]


def test_no_secrets_in_audit_details(client, f, admin_engine):
    u = f.user()
    r = login(client, u.email)
    access = r.json()["access_token"]
    refresh = client.cookies.get("secureid_refresh")
    login(client, u.email, "Wrong-Pass-Attempt-1")
    client.post("/api/v1/auth/reset-password", json={"email": u.email})
    dump = json.dumps([{k: str(v) for k, v in e.items()} for e in audit_events(admin_engine)])
    for secret in (PASSWORD, "Wrong-Pass-Attempt-1", access, refresh, u.password_hash):
        assert secret not in dump


def test_auditor_can_query_audit_log(client, f):
    aud = f.user("auditor")
    emp = f.user()
    client.get("/api/v1/admin/users", headers=f.auth(emp))  # generates a denial
    r = client.get("/api/v1/audit/events?event_type=authz.privilege_escalation_attempt", headers=f.auth(aud))
    assert r.status_code == 200 and r.json()["total"] == 1
    item = r.json()["items"][0]
    assert item["actor_id"] == str(emp.id) and item["action"] == "user:read"
    v = client.get("/api/v1/audit/verify", headers=f.auth(aud)).json()
    assert v["valid"] is True and v["checked"] > 0
