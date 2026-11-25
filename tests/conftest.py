"""Shared fixtures. Integration/security tests run against REAL PostgreSQL and Redis
(the same engines as production), configured through environment variables:
DATABASE_URL (app role), REDIS_URL, JWT_*, MFA_ENCRYPTION_KEY, and
TEST_ADMIN_DATABASE_URL (superuser, used only for resetting state between tests).
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

os.environ.setdefault("MAIL_BACKEND", "memory")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("APP_ENV", "test")


def _admin_url() -> str:
    url = os.environ.get("TEST_ADMIN_DATABASE_URL")
    if url:
        return url
    sec = os.environ.get("SECRETS_DIR")
    if not sec:
        pytest.skip("TEST_ADMIN_DATABASE_URL/SECRETS_DIR no definidos")
    pw = Path(sec, "db_superuser_password").read_text().strip()
    app_url = os.environ["DATABASE_URL"]
    hostpart = app_url.split("@", 1)[1]
    return f"postgresql+psycopg://postgres:{pw}@{hostpart}"


# In-hours instant for ABAC-01: 10:00 America/Panama (UTC-5) on a Wednesday.
IN_HOURS = datetime(2026, 11, 18, 15, 0, tzinfo=timezone.utc)
OUT_OF_HOURS = datetime(2026, 11, 18, 23, 30, tzinfo=timezone.utc)  # 18:30 local
PASSWORD = "Lab-Password-2026!"


@pytest.fixture(scope="session")
def admin_engine():
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url
    db_name = make_url(os.environ["DATABASE_URL"]).database or ""
    if not db_name.endswith("_test") and os.environ.get("ALLOW_DESTRUCTIVE_TESTS") != "1":
        pytest.exit(f"Abortado: los tests truncan tablas y DATABASE_URL apunta a '{db_name}'. "
                    "Use ./scripts/dev_stack.sh test o la BD *_test.", returncode=3)
    eng = create_engine(_admin_url(), future=True)
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def app():
    from app.main import create_app
    return create_app()


@pytest.fixture(scope="session")
def password_hash():
    from app.auth.passwords import hash_password
    return hash_password(PASSWORD)


@pytest.fixture(autouse=True)
def _clean_state(request):
    """Fresh DB + Redis for every integration/security test."""
    if "/unit/" in str(request.node.fspath):
        yield
        return
    admin_engine = request.getfixturevalue("admin_engine")
    from sqlalchemy import text
    with admin_engine.begin() as conn:
        conn.execute(text("TRUNCATE expenses, refresh_tokens, password_reset_tokens, users, departments CASCADE"))
        for t in ("audit_log", "audit_checkpoints"):
            conn.execute(text(f"ALTER TABLE {t} DISABLE TRIGGER USER"))
            conn.execute(text(f"TRUNCATE {t} RESTART IDENTITY"))
            conn.execute(text(f"ALTER TABLE {t} ENABLE TRIGGER USER"))
    from app.core.config import get_settings
    anchor = Path(get_settings().AUDIT_ANCHOR_PATH)
    for f in (anchor, Path(str(anchor) + ".intent"), Path(str(anchor) + ".intent.tmp")):
        if f.exists():
            f.unlink()
    import shutil
    shutil.rmtree(anchor.parent / "quarantine", ignore_errors=True)
    from app.audit import service as _svc
    _svc._stats["evidence_scan"] = True
    _svc._invalidate_ready()
    _svc._sink.update(window_start=float("-inf"), count=0, suppressed={})  # per-worker log budget (F-07)
    _svc._clear_state["last_check"] = 0.0
    _svc._stats["quarantine_mark"] = None
    from app.auth.ratelimit import get_redis
    r = get_redis()
    for pattern in ("rl:*", "totp:*", "audit:*"):
        for k in r.scan_iter(match=pattern, count=500):
            r.delete(k)
    from app.services import mailer
    mailer.OUTBOX.clear()
    yield


@pytest.fixture(autouse=True)
def frozen_clock(monkeypatch):
    """Default: inside working hours, so ABAC-01 is deterministic. Tests may override."""
    from app.core import clock
    state = {"now": IN_HOURS}
    monkeypatch.setattr(clock, "utcnow", lambda: state["now"])
    return state


def make_client(app, ip: str = "127.0.0.1", **headers) -> httpx.Client:
    from starlette.testclient import TestClient
    return TestClient(app, base_url="http://testserver", client=(ip, 50000), headers=headers or None)


@pytest.fixture
def client(app):
    with make_client(app) as c:
        yield c


class Factory:
    """Direct DB fixtures (fast setup; HTTP flows are tested explicitly elsewhere)."""

    def __init__(self, password_hash: str) -> None:
        self.password_hash = password_hash
        from app.db.session import get_sessionmaker
        self.sm = get_sessionmaker()

    def department(self, name: str | None = None):
        from app.models import Department
        with self.sm() as db:
            d = Department(name=name or f"dep-{uuid.uuid4().hex[:8]}")
            db.add(d)
            db.commit()
            return d

    def user(self, role: str = "employee", department=None, email: str | None = None, **kw):
        from app.models import User
        with self.sm() as db:
            u = User(email=email or f"{role}-{uuid.uuid4().hex[:8]}@test.lab", full_name=f"{role} test",
                     role=role, department_id=getattr(department, "id", department),
                     password_hash=self.password_hash, **kw)
            db.add(u)
            db.commit()
            return u

    def expense(self, owner, amount: str = "100.00", status: str = "submitted"):
        from decimal import Decimal
        from app.models import Expense
        with self.sm() as db:
            e = Expense(owner_id=owner.id, department_id=owner.department_id, description="Taxi aeropuerto",
                        amount=Decimal(amount), status=status)
            db.add(e)
            db.commit()
            return e

    @staticmethod
    def token(user, mfa: bool = True) -> str:
        from app.auth.tokens import issue_access_token
        return issue_access_token(user.id, ("pwd", "mfa") if mfa else ("pwd",))

    @staticmethod
    def auth(user, mfa: bool = True) -> dict[str, str]:
        return {"Authorization": f"Bearer {Factory.token(user, mfa)}"}


@pytest.fixture
def f(password_hash) -> Factory:
    return Factory(password_hash)


def audit_events(admin_engine, event_type: str | None = None) -> list[dict]:
    from sqlalchemy import text
    q = "SELECT * FROM audit_log" + (" WHERE event_type = :t" if event_type else "") + " ORDER BY id"
    with admin_engine.connect() as conn:
        return [dict(r._mapping) for r in conn.execute(text(q), {"t": event_type} if event_type else {})]
