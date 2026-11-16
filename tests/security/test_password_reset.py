"""Password reset weaknesses (PortSwigger: password reset logic)."""
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from tests.helpers import login


def _token():
    from app.services import mailer
    return re.search(r"Token \(.*\): (\S+)", mailer.OUTBOX[-1].get_content()).group(1)


def test_reset_no_enumeration(client, f):
    u = f.user()
    a = client.post("/api/v1/auth/reset-password", json={"email": u.email})
    b = client.post("/api/v1/auth/reset-password", json={"email": "ghost@t.lab"})
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (202, a.json())


def test_token_single_use(client, f):
    u = f.user()
    client.post("/api/v1/auth/reset-password", json={"email": u.email})
    tok = _token()
    ok = client.post("/api/v1/auth/reset-password/confirm", json={"token": tok, "new_password": "Primera-Clave-Nueva-1"})
    again = client.post("/api/v1/auth/reset-password/confirm", json={"token": tok, "new_password": "Segunda-Clave-Nueva-2"})
    assert ok.status_code == 204 and again.status_code == 400
    assert login(client, u.email, "Primera-Clave-Nueva-1").status_code == 200


def test_token_stored_hashed(client, f, admin_engine):
    u = f.user()
    client.post("/api/v1/auth/reset-password", json={"email": u.email})
    tok = _token()
    with admin_engine.connect() as c:
        stored = c.execute(text("SELECT token_hash FROM password_reset_tokens")).scalar()
    assert stored != tok and len(stored) == 64


def test_expired_token_rejected(client, f, admin_engine):
    u = f.user()
    client.post("/api/v1/auth/reset-password", json={"email": u.email})
    tok = _token()
    with admin_engine.begin() as c:
        c.execute(text("UPDATE password_reset_tokens SET expires_at=:t"), {"t": datetime.now(timezone.utc) - timedelta(seconds=1)})
    r = client.post("/api/v1/auth/reset-password/confirm", json={"token": tok, "new_password": "Clave-Nueva-Lab-55"})
    assert r.status_code == 400


def test_new_request_invalidates_previous_token(client, f):
    u = f.user()
    client.post("/api/v1/auth/reset-password", json={"email": u.email})
    first = _token()
    client.post("/api/v1/auth/reset-password", json={"email": u.email})
    r = client.post("/api/v1/auth/reset-password/confirm", json={"token": first, "new_password": "Clave-Nueva-Lab-55"})
    assert r.status_code == 400


def test_host_header_does_not_poison_reset_link(client, f):
    u = f.user()
    client.post("/api/v1/auth/reset-password", json={"email": u.email},
                headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"})
    from app.services import mailer
    assert "evil.example" not in mailer.OUTBOX[-1].get_content()


def test_reset_rejects_weak_password(client, f):
    u = f.user()
    client.post("/api/v1/auth/reset-password", json={"email": u.email})
    r = client.post("/api/v1/auth/reset-password/confirm", json={"token": _token(), "new_password": "password1234"})
    assert r.status_code == 422
