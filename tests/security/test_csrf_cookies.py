"""SEC-06 regression: cookie-authenticated endpoints verify the request origin; cookie flags."""
import threading

import pytest

from tests.conftest import audit_events, make_client
from tests.helpers import login, use_refresh


def _origin():
    from urllib.parse import urlsplit

    from app.core.config import get_settings
    p = urlsplit(get_settings().PUBLIC_BASE_URL)
    return f"{p.scheme}://{p.netloc}"


@pytest.mark.parametrize("endpoint", ["/api/v1/auth/refresh", "/api/v1/auth/logout"])
def test_cross_origin_cookie_request_blocked(client, f, admin_engine, endpoint):
    u = f.user()
    login(client, u.email)
    r = client.post(endpoint, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and r.json()["detail"] == "Origen no permitido"
    assert audit_events(admin_engine, "authz.csrf_blocked")


def test_browser_cross_site_without_origin_blocked(client, f):
    login(client, f.user().email)
    assert client.post("/api/v1/auth/refresh", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_trusted_origin_and_non_browser_clients_allowed(client, f):
    login(client, f.user().email)
    assert client.post("/api/v1/auth/refresh", headers={"Origin": _origin(), "Sec-Fetch-Site": "same-origin"}).status_code == 200
    assert client.post("/api/v1/auth/refresh").status_code == 200  # curl/Burp: no Origin, no Sec-Fetch-*


def test_origin_check_does_not_affect_bearer_endpoints(client, f):
    u = f.user()
    r = client.get("/api/v1/users/me", headers={**f.auth(u), "Origin": "https://evil.example"})
    assert r.status_code == 200  # bearer tokens are not ambient credentials: no CSRF surface


def test_secure_flag_set_when_tls(client, f, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "COOKIE_SECURE", True)
    r = login(client, f.user().email)
    c = r.headers["set-cookie"]
    assert "Secure" in c and "HttpOnly" in c and "SameSite=strict" in c


def test_concurrent_refresh_with_same_token(app, f):
    """Two parallel refreshes with ONE token: exactly one wins; the loser is treated as reuse and the
    family is revoked (strict theft detection — documented trade-off for multi-tab clients)."""
    u = f.user()
    with make_client(app) as c0:
        login(c0, u.email)
        tok = c0.cookies.get("secureid_refresh")
    results, winners = [], []

    def go():
        with make_client(app) as c:
            use_refresh(c, tok)
            r = c.post("/api/v1/auth/refresh")
            results.append(r.status_code)
            if r.status_code == 200:
                winners.append(c.cookies.get("secureid_refresh"))
    ts = [threading.Thread(target=go) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(results) == [200, 401]
    with make_client(app) as c:
        use_refresh(c, winners[0])
        assert c.post("/api/v1/auth/refresh").status_code == 401
