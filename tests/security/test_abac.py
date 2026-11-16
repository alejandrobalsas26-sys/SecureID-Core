"""ABAC bypass attempts (working hours + source IP)."""
from datetime import datetime, timezone

from tests.conftest import OUT_OF_HOURS, audit_events, make_client


def test_out_of_hours_mutation_denied(client, f, frozen_clock, admin_engine):
    dep = f.department()
    emp = f.user("employee", dep)
    frozen_clock["now"] = OUT_OF_HOURS
    r = client.post("/api/v1/expenses", headers=f.auth(emp), json={"description": "Fuera de hora", "amount": "5"})
    assert r.status_code == 403 and "horario" in r.json()["detail"]
    ev = audit_events(admin_engine, "authz.denied")
    assert ev[-1]["reason"].startswith("ABAC-01")


def test_out_of_hours_read_allowed(client, f, frozen_clock):
    emp = f.user("employee", f.department())
    frozen_clock["now"] = OUT_OF_HOURS
    assert client.get("/api/v1/expenses", headers=f.auth(emp)).status_code == 200


def test_boundary_1800_denied_0700_allowed(client, f, frozen_clock):
    emp = f.user("employee", f.department())
    body = {"description": "Borde", "amount": "1"}
    frozen_clock["now"] = datetime(2026, 11, 18, 23, 0, tzinfo=timezone.utc)  # 18:00 local
    assert client.post("/api/v1/expenses", headers=f.auth(emp), json=body).status_code == 403
    frozen_clock["now"] = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)  # 07:00 local
    assert client.post("/api/v1/expenses", headers=f.auth(emp), json=body).status_code == 201


def test_client_date_header_ignored(client, f, frozen_clock):
    emp = f.user("employee", f.department())
    frozen_clock["now"] = OUT_OF_HOURS
    r = client.post("/api/v1/expenses", json={"description": "Spoof", "amount": "1"},
                    headers={**f.auth(emp), "Date": "Wed, 18 Nov 2026 15:00:00 GMT", "X-Timezone": "Asia/Tokyo"})
    assert r.status_code == 403


def test_admin_from_lan_ip_denied(app, f, admin_engine):
    admin = f.user("admin")
    with make_client(app, ip="192.168.1.50") as c:
        r = c.get("/api/v1/admin/users", headers=f.auth(admin))
    assert r.status_code == 403 and "IP" in r.json()["detail"]
    assert audit_events(admin_engine, "authz.denied")[-1]["reason"].startswith("ABAC-02")


def test_auditor_from_lan_ip_denied(app, f):
    aud = f.user("auditor")
    with make_client(app, ip="192.168.1.50") as c:
        assert c.get("/api/v1/audit/events", headers=f.auth(aud)).status_code == 403


def test_xff_spoofing_ignored(app, f):
    admin = f.user("admin")
    with make_client(app, ip="192.168.1.50") as c:
        for hdr in ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "Forwarded", "True-Client-IP"):
            value = "for=127.0.0.1" if hdr == "Forwarded" else "127.0.0.1"
            r = c.get("/api/v1/admin/users", headers={**f.auth(admin), hdr: value})
            assert r.status_code == 403, hdr


def test_trusted_proxy_honoured(app, f, monkeypatch):
    """With a configured reverse proxy, its X-Forwarded-For determines the client IP."""
    import ipaddress
    from app.core.config import get_settings
    s = get_settings()
    monkeypatch.setattr(type(s), "trusted_proxies", property(lambda self: (ipaddress.ip_network("10.0.0.2/32"),)))
    admin = f.user("admin")
    with make_client(app, ip="10.0.0.2") as c:
        assert c.get("/api/v1/admin/users", headers={**f.auth(admin), "X-Forwarded-For": "127.0.0.1"}).status_code == 200
        assert c.get("/api/v1/admin/users", headers={**f.auth(admin), "X-Forwarded-For": "127.0.0.1, 192.168.1.50"}).status_code == 403
