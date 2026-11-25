"""F-02 (VM audit): secure first-administrator bootstrap for hardened deployments.

0 active admins → authorised bootstrap → first login (pwd) → privileged access DENIED →
MFA enrolment → password replacement (only after MFA) → login pwd+TOTP → privileged
access GRANTED → audit chain VALID. Duplicate/unauthorised bootstraps are refused."""
import json
import logging
import os
import stat
from datetime import datetime, timedelta, timezone

import pyotp
import pytest
from sqlalchemy import text

from tests.conftest import audit_events
from tests.helpers import bearer, next_code


@pytest.fixture
def boot_dir(tmp_path, monkeypatch):
    from app.core.config import get_settings
    d = tmp_path / "bootstrap"
    monkeypatch.setattr(get_settings(), "BOOTSTRAP_DIR", str(d))
    return d


def _boot(**kw):
    from app.services.bootstrap_service import bootstrap_admin
    args = dict(operator="ops-ana", ticket="CHG-1001", email="root.admin@corp.example", full_name="Root Admin",
                confirm=True)
    args.update(kw)
    return bootstrap_admin(**args)


def _cred(boot_dir):
    return json.loads((boot_dir / "admin-bootstrap.json").read_text())


def test_complete_bootstrap_workflow(client, boot_dir, admin_engine, caplog):
    from app.audit.service import verify_integrity
    with admin_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM users WHERE role='admin' AND is_active")).scalar_one() == 0

    with caplog.at_level(logging.DEBUG):
        out = _boot()
    cred = _cred(boot_dir)
    temp = cred["temporary_password"]
    # never exposed: not in the tool output, not in any log record
    assert temp not in json.dumps(out) and all(temp not in r.getMessage() for r in caplog.records)
    mode = stat.S_IMODE(os.stat(boot_dir / "admin-bootstrap.json").st_mode)
    assert mode == 0o600
    created = audit_events(admin_engine, "admin.bootstrap_created")
    assert created and created[0]["details"]["operator"] == "ops-ana" and created[0]["details"]["ticket"] == "CHG-1001"
    assert temp not in json.dumps(created[0]["details"], default=str)

    # first login: password only
    r = client.post("/api/v1/auth/login", json={"email": cred["email"], "password": temp})
    assert r.status_code == 200 and "access_token" in r.json(), r.text
    tok = r.json()["access_token"]
    denied = client.get("/api/v1/admin/users", headers=bearer(tok))
    assert denied.status_code == 403 and "arranque" in denied.json()["detail"]
    # cannot replace the temporary password before MFA exists
    r = client.post("/api/v1/users/me/password", headers=bearer(tok),
                    json={"current_password": temp, "new_password": "Admin-Definitiva-2026!"})
    assert r.status_code == 409
    # MFA enrolment (pwd session can only manage its own MFA)
    secret = client.post("/api/v1/auth/mfa/enroll", headers=bearer(tok)).json()["secret"]
    assert client.post("/api/v1/auth/mfa/confirm", headers=bearer(tok),
                       json={"code": pyotp.TOTP(secret).now()}).status_code == 204
    assert client.get("/api/v1/admin/users", headers=bearer(tok)).status_code == 403  # still bootstrap_incomplete
    # replace the temporary credential (revokes every session)
    r = client.post("/api/v1/users/me/password", headers=bearer(tok),
                    json={"current_password": temp, "new_password": "Admin-Definitiva-2026!"})
    assert r.status_code == 204, r.text
    assert client.get("/api/v1/users/me", headers=bearer(tok)).status_code == 401
    # the temporary password no longer works; the new one requires TOTP
    assert client.post("/api/v1/auth/login", json={"email": cred["email"], "password": temp}).status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": cred["email"], "password": "Admin-Definitiva-2026!"})
    assert r.json()["mfa_required"] is True
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": r.json()["mfa_token"], "code": next_code(secret)})
    assert r.status_code == 200
    ok = client.get("/api/v1/admin/users", headers=bearer(r.json()["access_token"]))
    assert ok.status_code == 200, ok.text
    assert audit_events(admin_engine, "admin.bootstrap_completed")
    assert verify_integrity().valid


def test_refused_while_an_active_admin_exists(f, boot_dir):
    from app.services.bootstrap_service import BootstrapRefused
    f.user("admin")
    with pytest.raises(BootstrapRefused, match="ya existe"):
        _boot()
    assert not (boot_dir / "admin-bootstrap.json").exists()


def test_duplicate_pending_refused_unless_replaced(client, boot_dir, admin_engine):
    from app.services.bootstrap_service import BootstrapRefused
    first = _boot()
    with pytest.raises(BootstrapRefused, match="pendiente"):
        _boot(email="second@corp.example")
    second = _boot(email="second@corp.example", replace_pending=True)
    with admin_engine.connect() as c:
        rows = dict(c.execute(text("SELECT email, is_active FROM users WHERE role='admin'")).all())
    assert rows == {first["email"]: False, second["email"]: True}
    assert _cred(boot_dir)["email"] == "second@corp.example"


def test_custody_dry_run_and_reserved_domain(boot_dir, admin_engine):
    from app.services.bootstrap_service import BootstrapRefused, bootstrap_admin
    with pytest.raises(BootstrapRefused, match="obligatorios"):
        bootstrap_admin(" ", "T-1", "a@corp.example", "A", confirm=True)
    with pytest.raises(BootstrapRefused, match="obligatorios"):
        bootstrap_admin("ops", "", "a@corp.example", "A", confirm=True)
    with pytest.raises(BootstrapRefused, match="reservado"):
        _boot(email="root@SecureID.lab")
    plan = _boot(confirm=False)
    assert plan["dry_run"] is True
    with admin_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM users")).scalar_one() == 0
    assert not (boot_dir / "admin-bootstrap.json").exists()


def test_expired_bootstrap_credential_cannot_login(client, boot_dir, admin_engine):
    _boot()
    cred = _cred(boot_dir)
    with admin_engine.begin() as c:
        c.execute(text("UPDATE users SET bootstrap_expires_at = :t WHERE email = :e"),
                  {"t": datetime.now(timezone.utc) - timedelta(seconds=1), "e": cred["email"]})
    r = client.post("/api/v1/auth/login", json={"email": cred["email"], "password": cred["temporary_password"]})
    assert r.status_code == 401
    assert any(e["reason"] == "bootstrap_expired" for e in audit_events(admin_engine, "auth.login_failed"))
    # an expired pending bootstrap no longer blocks a new one
    _boot(email="new.root@corp.example")


def test_lab_to_hardened_transition_allows_bootstrap(f, boot_dir):
    """Demo admin disabled by the hardened migration ⇒ 0 active admins ⇒ bootstrap allowed."""
    from app.core.demo import disable_demo_accounts
    from app.db.session import get_sessionmaker
    f.user("admin", email="admin@secureid.lab")
    with get_sessionmaker()() as db:
        assert disable_demo_accounts(db) == 1
        db.commit()
    assert _boot()["dry_run"] is False


def test_cleanup_destroys_credential_and_is_audited(boot_dir, admin_engine):
    from app.services.bootstrap_service import bootstrap_cleanup
    _boot()
    assert bootstrap_cleanup("ops-ana", "CHG-1001")["removed"] is True
    assert not (boot_dir / "admin-bootstrap.json").exists()
    assert audit_events(admin_engine, "admin.bootstrap_credential_destroyed")


def test_pdp_denies_privileged_for_pending_bootstrap_even_without_mfa_rule():
    from datetime import datetime as dt
    from ipaddress import ip_network
    import uuid
    from zoneinfo import ZoneInfo

    from app.policies.model import Action, Role
    from app.policies.pdp import Environment, PolicyConfig, Subject, decide
    cfg = PolicyConfig(tz=ZoneInfo("UTC"), work_start_minutes=0, work_end_minutes=24 * 60,
                       work_days=frozenset(range(7)), admin_networks=(ip_network("127.0.0.1/32"),),
                       require_mfa_for_privileged=False)
    env = Environment(now=dt(2026, 11, 18, 15, 0, tzinfo=timezone.utc), client_ip="127.0.0.1", amr=("pwd", "mfa"))
    s = Subject(id=uuid.uuid4(), email="a@b.c", role=Role.ADMIN, department_id=None, bootstrap_pending=True)
    d = decide(s, Action.USER_READ.value, env, cfg)
    assert not d.allow and d.reason == "bootstrap_incomplete"
    s2 = Subject(id=s.id, email=s.email, role=Role.ADMIN, department_id=None)
    assert decide(s2, Action.USER_READ.value, env, cfg).allow


def test_hardened_profile_requires_mfa_for_privileged(monkeypatch):
    from app.core.config import Settings
    base = {k: v for k, v in os.environ.items()}
    monkeypatch.setenv("DEPLOYMENT_PROFILE", "hardened")
    monkeypatch.setenv("ENABLE_DOCS", "false")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://localhost")
    monkeypatch.setenv("REQUIRE_MFA_FOR_PRIVILEGED", "false")
    with pytest.raises(ValueError, match="REQUIRE_MFA_FOR_PRIVILEGED"):
        Settings()
    assert base  # environment restored by monkeypatch
