"""SEC-02 regression: audit persistence failures are never silent."""
import logging
import threading

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from tests.conftest import audit_events
from tests.helpers import login


class _DeadSession:
    """What a lost database connection looks like at execute() time."""

    def execute(self, *a, **k):
        raise OperationalError("SELECT 1", {}, Exception("server closed the connection unexpectedly"))

    def rollback(self):
        raise OperationalError("ROLLBACK", {}, Exception("connection already closed"))

    close = commit = add = flush = lambda self, *a, **k: None


@pytest.fixture
def audit_down(monkeypatch):
    from app.audit import service
    monkeypatch.setattr(service, "get_sessionmaker", lambda: (lambda **kw: _DeadSession()))
    return monkeypatch


def test_privileged_change_is_rejected_when_audit_unavailable(client, f, admin_engine, audit_down):
    admin, emp = f.user("admin"), f.user()
    r = client.patch(f"/api/v1/admin/users/{emp.id}", headers=f.auth(admin), json={"role": "manager"})
    assert r.status_code == 503 and r.headers["retry-after"] == "5"
    audit_down.undo()
    with admin_engine.connect() as c:  # the change never happened
        assert c.execute(text("SELECT role FROM users WHERE id=:i"), {"i": emp.id}).scalar() == "employee"


def test_service_level_audit_failure_rolls_back_business_tx(client, f, admin_engine, monkeypatch):
    """PEP audit OK, but the business audit event fails ⇒ no expense is created (audit-before-commit)."""
    from app.audit import service
    real = service.record

    def flaky(ev):
        if ev.event_type == "expense.created":
            raise service.AuditWriteError("simulated")
        return real(ev)
    monkeypatch.setattr(service, "record", flaky)
    import app.services.context as ctx
    monkeypatch.setattr(ctx, "record", flaky)
    emp = f.user("employee", f.department())
    r = client.post("/api/v1/expenses", headers=f.auth(emp), json={"description": "Hotel", "amount": "10"})
    assert r.status_code == 503
    with admin_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM expenses")).scalar() == 0


def test_login_fails_closed_without_audit(client, f, admin_engine, audit_down):
    u = f.user()
    r = login(client, u.email)
    assert r.status_code == 503 and "set-cookie" not in r.headers
    audit_down.undo()
    with admin_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM refresh_tokens")).scalar() == 0


def test_denials_stay_denials_and_are_reported(client, f, audit_down, caplog):
    emp = f.user()
    with caplog.at_level(logging.CRITICAL, logger="secureid.audit"):
        r = client.get("/api/v1/admin/users", headers=f.auth(emp))
    assert r.status_code == 403  # not 503: refusing is already the safe outcome
    lost = [rec.getMessage() for rec in caplog.records if "audit_write_failed" in rec.getMessage()]
    assert lost and "authz.privilege_escalation_attempt" in lost[0]  # event preserved in the secondary sink
    assert "Bearer" not in lost[0]


def test_readiness_reports_audit_failures(client, f, audit_down):
    client.get("/api/v1/admin/users", headers=f.auth(f.user()))
    r = client.get("/health/ready")
    assert r.status_code == 503 and r.json()["checks"]["audit_writer"] is False


def test_revocation_never_blocked_by_audit_outage(client, f, admin_engine, audit_down):
    admin, u = f.user("admin"), f.user()
    tok = f.token(u)
    assert client.post(f"/api/v1/admin/users/{u.id}/revoke-sessions", headers=f.auth(admin)).status_code == 204
    audit_down.undo()
    assert client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401


def test_recovery_after_outage(client, f, admin_engine, monkeypatch):
    from app.audit import service
    emp = f.user()
    monkeypatch.setattr(service, "get_sessionmaker", lambda: (lambda **kw: _DeadSession()))
    assert client.get("/api/v1/users/me", headers=f.auth(emp)).status_code == 503
    monkeypatch.undo()
    assert client.get("/api/v1/users/me", headers=f.auth(emp)).status_code == 200
    aud = f.user("auditor")
    v = client.get("/api/v1/audit/verify", headers=f.auth(aud)).json()
    assert v["valid"] is True


def test_concurrent_writers_keep_a_linear_chain(admin_engine, f):
    from app.audit.service import AuditEvent, record, verify_integrity
    from app.db.session import get_sessionmaker
    errors = []

    def worker(n):
        try:
            for i in range(10):
                record(AuditEvent("test.concurrent", "info", reason=f"w{n}-{i}"))
        except Exception as exc:  # pragma: no cover
            errors.append(exc)
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    with admin_engine.connect() as c:
        ids = [r[0] for r in c.execute(text("SELECT id FROM audit_log ORDER BY id"))]
    assert len(ids) == 80
    with get_sessionmaker()() as db:
        rep = verify_integrity(db)
    assert rep.valid and rep.checked == 80 and rep.checkpoints_verified >= 1


def test_sensitive_details_are_stripped_and_clipped(admin_engine):
    from app.audit.service import AuditEvent, record
    record(AuditEvent("test.sanitize", "info", details={
        "password": "P@ss", "refresh_token": "eyJ", "totp_code": "123456", "client_secret": "s",
        "api_key": "k", "note": "x" * 1000, "ok": 1}))
    ev = audit_events(admin_engine, "test.sanitize")[0]
    assert set(ev["details"]) == {"note", "ok"} and len(ev["details"]["note"]) == 256


def test_database_outage_is_503_not_500(client, f, monkeypatch):
    """Found during live demo rehearsal (D14): with the DB stopped the PEP answered a generic 500."""
    from app.middleware import pep
    emp = f.user()
    tok = f.auth(emp)

    def down(_):
        raise OperationalError("SELECT", {}, Exception("could not connect to server"))
    monkeypatch.setattr(pep, "_load_subject", down)
    r = client.get("/api/v1/users/me", headers=tok)
    assert r.status_code == 503 and r.headers["retry-after"] == "5"
    assert "could not connect" not in r.text
