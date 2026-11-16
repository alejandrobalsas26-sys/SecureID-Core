"""BASELINE PoCs (hardening engagement, 2026-11-16).

Each test ASSERTS THE WEAK BEHAVIOUR of the pre-hardening code. Passing = weakness
reproduced. After remediation these are replaced by regression tests asserting the
secure behaviour; this file is kept only as evidence in docs/security-hardening/.
"""
import statistics
import time
import uuid

from sqlalchemy import text

from tests.conftest import make_client
from tests.helpers import login


def test_poc_sec02_audit_failure_is_silent(client, f, admin_engine, monkeypatch):
    """A privileged mutation succeeds even though its audit events cannot be persisted."""
    from app.audit import service
    admin, emp = f.user("admin"), f.user()

    from sqlalchemy.exc import OperationalError

    class DeadSession:  # what a lost connection looks like at execute() time
        def execute(self, *a, **k):
            raise OperationalError("SELECT 1", {}, Exception("server closed the connection unexpectedly"))
        rollback = close = commit = add = lambda self, *a, **k: None
    monkeypatch.setattr(service, "get_sessionmaker", lambda: (lambda: DeadSession()))
    r = client.patch(f"/api/v1/admin/users/{emp.id}", headers=f.auth(admin), json={"role": "manager"})
    monkeypatch.undo()
    assert r.status_code == 200  # privileged change applied ...
    with admin_engine.connect() as c:
        n = c.execute(text("SELECT count(*) FROM audit_log WHERE event_type IN ('authz.allowed','admin.user_updated')")).scalar()
    assert n == 0  # ... with no trace at all (repudiation)


def test_poc_sec03_tail_truncation_undetected(client, f, admin_engine):
    u = f.user()
    login(client, u.email)
    login(client, u.email, "wrong-pass-123456")
    with admin_engine.begin() as c:
        c.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        c.execute(text("DELETE FROM audit_log WHERE id = (SELECT max(id) FROM audit_log)"))
        c.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
    from app.audit.service import verify_chain
    from app.db.session import get_sessionmaker
    with get_sessionmaker()() as db:
        assert verify_chain(db).valid is True  # the failed login vanished silently


def test_poc_sec04_idor_existence_timing_oracle(client, f):
    """Foreign-but-existing IDs take measurably longer than random IDs (extra queries + audit INSERT)."""
    dep = f.department()
    a, b = f.user("employee", dep), f.user("employee", dep)
    foreign = [f.expense(b).id for _ in range(5)]
    h = f.auth(a)

    def t(path):
        s = time.perf_counter()
        client.get(path, headers=h)
        return time.perf_counter() - s
    for _ in range(5):
        t(f"/api/v1/expenses/{uuid.uuid4()}")  # warm-up
    exist = [t(f"/api/v1/expenses/{foreign[i % 5]}") for i in range(40)]
    rand = [t(f"/api/v1/expenses/{uuid.uuid4()}") for _ in range(40)]
    ratio = statistics.median(exist) / statistics.median(rand)
    print(f"\nmedian existing-foreign={statistics.median(exist)*1000:.2f}ms random={statistics.median(rand)*1000:.2f}ms ratio={ratio:.2f}")
    assert ratio > 1.15


def test_poc_sec05_default_allowlist_admits_any_docker_or_lan_172(app, f):
    admin = f.user("admin")
    with make_client(app, ip="172.20.5.5") as c:  # any container / a 172.16/12 lab LAN host
        assert c.get("/api/v1/admin/users", headers=f.auth(admin)).status_code == 200


def test_poc_sec07_registration_enumeration(client, f):
    u = f.user()
    r = client.post("/api/v1/auth/register", json={"email": u.email, "full_name": "Probe", "password": "Un-Buen-Pass-2026"})
    assert r.status_code == 409  # vs 201 for a free address → existence oracle


def test_poc_sec07_rate_limit_identity_bypass_with_unicode_domain(app, f):
    """Per-email limiter keys on the raw string, the login uses the IDNA/NFKC-normalised address."""
    f.user(email="victim@secureid.lab")
    variants = ["victim@ＳECUREID.lab", "victim@sＥCUREID.lab", "victim@seＣUREID.lab", "victim@secＵREID.lab",
                "victim@secuＲEID.lab", "victim@secureＩD.lab", "victim@securｅid.lab"]
    codes = []
    for i, v in enumerate(variants):
        with make_client(app, ip=f"10.77.0.{i + 1}") as c:  # rotate IPs to dodge the per-IP bucket
            codes.append(login(c, v, f"wrong-{i}-password").status_code)
    assert 429 not in codes  # 7 attempts against ONE account, never rate limited (lockout still applies)


def test_poc_sec06_refresh_accepts_cross_origin(client, f):
    u = f.user()
    login(client, u.email)
    r = client.post("/api/v1/auth/refresh", headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 200  # only SameSite=Strict (browser-side) stands in the way
