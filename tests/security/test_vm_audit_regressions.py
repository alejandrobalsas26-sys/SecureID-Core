"""Regression tests for defects confirmed in the final VM audit (2026-11-25).

F-01  self-registration in the reserved demo domain made a hardened deployment refuse to restart
F-06  a non-converging audit write raised without leaving any trace in the logs
"""
import logging

import pytest
from sqlalchemy import text

from tests.conftest import audit_events
from tests.helpers import login

ACK = "Solicitud recibida"


@pytest.mark.parametrize("email", ["intruso@secureid.lab", "Intruso2@SecureID.LAB"])
def test_register_in_reserved_demo_domain_creates_nothing(client, admin_engine, email):
    free = client.post("/api/v1/auth/register", json={"email": "libre-f01@t.lab", "full_name": "Libre", "password": "Un-Buen-Pass-2026"})
    res = client.post("/api/v1/auth/register", json={"email": email, "full_name": "Intruso", "password": "Un-Buen-Pass-2026"})
    # uniform answer (SEC-07 preserved): same status and body as a free address
    assert res.status_code == free.status_code == 202
    assert res.json() == free.json() and ACK in res.json()["detail"]
    with admin_engine.connect() as c:
        n = c.execute(text("SELECT count(*) FROM users WHERE lower(email) = lower(:e)"), {"e": email}).scalar_one()
    assert n == 0
    assert login(client, email.lower(), "Un-Buen-Pass-2026").status_code == 401
    assert audit_events(admin_engine, "auth.register_reserved_domain")


def test_reserved_domain_registration_cannot_trip_hardened_startup_guard(app, admin_engine):
    from tests.conftest import make_client

    c = make_client(app, ip="10.9.9.9")  # own rate-limit bucket: the request must really be processed
    r = c.post("/api/v1/auth/register", json={"email": "smoke-x@secureid.lab", "full_name": "Smoke Test", "password": "Un-Buen-Pass-2026"})
    assert r.status_code == 202
    with admin_engine.connect() as conn:  # same predicate as app.core.demo.active_demo_accounts (SEC-08 guard)
        active = conn.execute(text("SELECT count(*) FROM users WHERE email LIKE '%@secureid.lab' AND is_active")).scalar_one()
    assert active == 0


def test_non_converging_audit_write_is_logged(monkeypatch, caplog):
    from app.audit import service

    monkeypatch.setattr(service, "_settle", lambda db: True)  # recovery never converges
    with caplog.at_level(logging.CRITICAL, logger="secureid.audit"):
        with pytest.raises(service.AuditWriteError, match="no convergió"):
            service.record(service.AuditEvent("test.not_converged", "info", reason="F-06"))
    assert any("audit_write_not_converged" in r.getMessage() and "test.not_converged" in r.getMessage()
               for r in caplog.records)
    monkeypatch.setattr(service, "_stats", {**service._stats, "last_failure_ts": 0.0})

