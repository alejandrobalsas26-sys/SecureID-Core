import pyotp

from tests.conftest import PASSWORD


def reset_rate_limits() -> None:
    """Simulates the 60 s window elapsing."""
    from app.auth.ratelimit import get_redis
    r = get_redis()
    for k in r.scan_iter(match="rl:*", count=500):
        r.delete(k)


def login(client, email: str, password: str = PASSWORD):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def enroll_mfa(client, access_token: str) -> str:
    r = client.post("/api/v1/auth/mfa/enroll", headers=bearer(access_token))
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    code = pyotp.TOTP(secret).now()
    r = client.post("/api/v1/auth/mfa/confirm", headers=bearer(access_token), json={"code": code})
    assert r.status_code == 204, r.text
    return secret


def next_code(secret: str, offset_steps: int = 1) -> str:
    """A valid code for a different (adjacent) time-step, so it is not a replay."""
    import time
    return pyotp.TOTP(secret).at(time.time() + 30 * offset_steps)


def use_refresh(client, value: str) -> None:
    """Replace the cookie jar so exactly one refresh cookie is sent."""
    client.cookies.clear()
    client.cookies.set("secureid_refresh", value, domain="testserver.local", path="/api/v1/auth")
