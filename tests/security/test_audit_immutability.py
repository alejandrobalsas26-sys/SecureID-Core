"""Audit log is INSERT-only: DB grants, trigger, API surface and hash chain."""
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from tests.helpers import login


def _app_engine():
    import os
    return create_engine(os.environ["DATABASE_URL"])


def _seed_events(client, f):
    u = f.user()
    login(client, u.email)
    login(client, u.email, "wrong-pass-12345")


def test_app_role_cannot_update_or_delete(client, f):
    _seed_events(client, f)
    eng = _app_engine()
    for stmt in ("UPDATE audit_log SET outcome='success'", "DELETE FROM audit_log", "TRUNCATE audit_log"):
        with pytest.raises(DBAPIError) as exc:
            with eng.begin() as c:
                c.execute(text(stmt))
        assert "permission denied" in str(exc.value).lower()
    with eng.begin() as c:  # but INSERT/SELECT are allowed (the app needs them)
        assert c.execute(text("SELECT count(*) FROM audit_log")).scalar() >= 2
    eng.dispose()


def test_trigger_blocks_even_table_owner(client, f, admin_engine):
    _seed_events(client, f)
    for stmt in ("UPDATE audit_log SET outcome='success'", "DELETE FROM audit_log"):
        with pytest.raises(DBAPIError) as exc:
            with admin_engine.begin() as c:
                c.execute(text(stmt))
        assert "inmutable" in str(exc.value)


def test_no_api_route_modifies_audit(app):
    from fastapi.routing import APIRoute
    for r in app.routes:
        if isinstance(r, APIRoute) and r.path.startswith("/api/v1/audit"):
            assert r.methods <= {"GET", "HEAD"}, r.path


def test_audit_endpoints_reject_write_methods(client, f):
    aud = f.user("auditor")
    for m in ("POST", "PUT", "PATCH", "DELETE"):
        assert client.request(m, "/api/v1/audit/events", headers=f.auth(aud)).status_code == 405


def test_hash_chain_detects_tampering(client, f, admin_engine):
    _seed_events(client, f)
    aud = f.user("auditor")
    assert client.get("/api/v1/audit/verify", headers=f.auth(aud)).json()["valid"] is True
    # A superuser bypasses the trigger and rewrites history ...
    with admin_engine.begin() as c:
        c.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        c.execute(text("UPDATE audit_log SET outcome='success' WHERE event_type='auth.login_failed'"))
        c.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
    rep = client.get("/api/v1/audit/verify", headers=f.auth(aud)).json()
    assert rep["valid"] is False and rep["reason"].startswith("row_hash")


def test_hash_chain_detects_deletion(client, f, admin_engine):
    _seed_events(client, f)
    aud = f.user("auditor")
    client.get("/api/v1/audit/verify", headers=f.auth(aud))  # more rows after id=2
    with admin_engine.begin() as c:
        c.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        c.execute(text("DELETE FROM audit_log WHERE id = 2"))
        c.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
    rep = client.get("/api/v1/audit/verify", headers=f.auth(aud)).json()
    assert rep["valid"] is False and rep["reason"].startswith("prev_hash")


def test_tail_truncation_is_a_documented_limitation(client, f, admin_engine):
    """Deleting the LAST rows is undetectable by a hash chain alone (needs an external
    anchor). Documented as residual risk RR-05; this test pins the known behaviour."""
    _seed_events(client, f)
    with admin_engine.begin() as c:
        c.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        c.execute(text("DELETE FROM audit_log WHERE id = (SELECT max(id) FROM audit_log)"))
        c.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
    from app.audit.service import verify_chain
    from app.db.session import get_sessionmaker
    with get_sessionmaker()() as db:
        assert verify_chain(db).valid is True
