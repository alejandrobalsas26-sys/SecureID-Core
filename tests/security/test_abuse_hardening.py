"""SEC-07 regression: enumeration, limiter normalisation and concurrency, lockout recovery."""
import re
import threading

from tests.conftest import make_client
from tests.helpers import login, reset_rate_limits


def test_unicode_domain_variants_share_one_bucket(app, f):
    """Baseline PoC: fullwidth-domain variants of one address bypassed the per-email limit."""
    f.user(email="victim@secureid.lab")
    variants = ["victim@ＳECUREID.lab", "victim@sＥCUREID.lab", "victim@seＣUREID.lab", "victim@secＵREID.lab",
                "victim@secuＲEID.lab", "victim@secureＩD.lab", "victim@securｅid.lab"]
    codes = []
    for i, v in enumerate(variants):
        with make_client(app, ip=f"10.77.0.{i + 1}") as c:
            codes.append(login(c, v, f"wrong-{i}-password").status_code)
    assert codes[5] == 429 and codes[6] == 429


def test_variant_and_canonical_target_same_account(client, f):
    """Sanity: the normalised variant really is the same account (so sharing a bucket is correct)."""
    u = f.user(email="norm@secureid.lab")
    assert login(client, "norm@ＳECUREID.lab").status_code == 200 and u


def test_rate_limit_atomic_under_concurrency(app, monkeypatch):
    # VM-AUDIT F-15: under CPU emulation (QEMU/TCG) 15 concurrent Argon2 logins could exceed the
    # 5 s audit writer lock; the thread then died and the count was short. The property under
    # test is the limiter's atomicity, so the lock wait is widened and thread errors are surfaced.
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_LOCK_TIMEOUT_MS", 60_000)
    codes = []
    lock = threading.Lock()

    def attempt(i):
        try:
            with make_client(app, ip="10.88.0.1") as c:
                r = login(c, f"nobody{i}@t.lab", "whatever-pass-1")
                out = r.status_code
        except Exception as exc:  # pragma: no cover - reported in the assertion
            out = f"error:{type(exc).__name__}"
        with lock:
            codes.append(out)
    ts = [threading.Thread(target=attempt, args=(i,)) for i in range(15)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(codes) == 15 and codes.count(429) == 10, codes


def test_password_reset_recovers_locked_account(client, f):
    u = f.user()
    for i in range(5):
        login(client, u.email, f"wrong-{i}-pass")
    reset_rate_limits()
    client.post("/api/v1/auth/reset-password", json={"email": u.email})
    from app.services import mailer
    tok = re.search(r"Token \(.*\): (\S+)", mailer.OUTBOX[-1].get_content()).group(1)
    assert client.post("/api/v1/auth/reset-password/confirm",
                       json={"token": tok, "new_password": "Recuperada-Clave-2026"}).status_code == 204
    assert login(client, u.email, "Recuperada-Clave-2026").status_code == 200


def test_register_does_not_reveal_existing_email_even_with_bad_name(client, f):
    u = f.user()
    a = client.post("/api/v1/auth/register", json={"email": u.email, "full_name": "Ok Name", "password": "Un-Buen-Pass-2026"})
    b = client.post("/api/v1/auth/register", json={"email": "z@t.lab", "full_name": "Ok Name", "password": "Un-Buen-Pass-2026"})
    assert a.status_code == b.status_code == 202 and a.json() == b.json()
