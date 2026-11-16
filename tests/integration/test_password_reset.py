import re

from tests.helpers import login


def _token_from_outbox():
    from app.services import mailer
    assert mailer.OUTBOX, "no se envió correo"
    body = mailer.OUTBOX[-1].get_content()
    return re.search(r"Token \(.*\): (\S+)", body).group(1)


def test_full_reset_flow_revokes_sessions(client, f):
    u = f.user()
    tok = login(client, u.email).json()["access_token"]
    r = client.post("/api/v1/auth/reset-password", json={"email": u.email})
    assert r.status_code == 202
    token = _token_from_outbox()
    assert token not in r.text
    r = client.post("/api/v1/auth/reset-password/confirm", json={"token": token, "new_password": "Nueva-Clave-Lab-77"})
    assert r.status_code == 204
    assert client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    assert login(client, u.email, "Nueva-Clave-Lab-77").status_code == 200
