#!/usr/bin/env python3
"""End-to-end smoke test against a DEPLOYED SecureID Core (stdlib only, no deps).

  python3 scripts/smoke_test.py --base-url https://localhost --cacert ca.crt \
      [--credentials demo_credentials.txt]

Without --credentials it registers a throw-away employee and checks the public
surface + negative controls. With the seeded demo credentials it also checks
IDOR denial between two employees and the manager approval flow (no MFA
changes are made to any account). The rate-limit check runs last because it
consumes this client's per-IP login budget for 60 s.
Exit code 0 = all checks passed.
"""
from __future__ import annotations

import argparse
import base64
import json
import secrets
import ssl
import sys
import urllib.error
import urllib.request
from http.cookiejar import CookieJar

RESULTS: list[tuple[str, bool, str]] = []


class Client:
    cafile: str | None = None

    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/")
        self.jar = CookieJar()
        ctx = ssl.create_default_context(cafile=Client.cafile) if Client.cafile else None
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar),
                                                  urllib.request.HTTPSHandler(context=ctx))

    def req(self, method: str, path: str, body=None, token: str | None = None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        h = {"Content-Type": "application/json"} if data else {}
        if token:
            h["Authorization"] = f"Bearer {token}"
        h.update(headers or {})
        r = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with self.opener.open(r, timeout=15) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None), {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                payload = json.loads(raw) if raw else None
            except ValueError:
                payload = raw.decode(errors="replace")
            return e.code, payload, {k.lower(): v for k, v in e.headers.items()}


def check(name: str, cond: bool, info: str = "") -> bool:
    RESULTS.append((name, bool(cond), info))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f"  ({info})" if info and not cond else ""))
    return bool(cond)


def tamper(token: str) -> str:
    h, p, s = token.split(".")
    payload = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    payload["role"] = "admin"
    p2 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{h}.{p2}.{s}"


def alg_none(token: str) -> str:
    _, p, _ = token.split(".")
    h = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    return f"{h}.{p}."


def load_creds(path: str) -> dict[str, tuple[str, str]]:
    creds = {}
    for line in open(path, encoding="utf-8"):
        if line.strip() and not line.startswith("#"):
            role, email, pw = line.split()
            creds[email] = (role, pw)
    return creds


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://127.0.0.1:8000")
    ap.add_argument("--credentials")
    ap.add_argument("--cacert", help="CA del laboratorio para validar el certificado HTTPS")
    a = ap.parse_args()
    Client.cafile = a.cacert
    c = Client(a.base_url)

    st, body, hdr = c.req("GET", "/health/live")
    check("health/live 200", st == 200)
    st, body, _ = c.req("GET", "/health/ready")
    check("health/ready: BD y Redis OK", st == 200 and all(body["checks"].values()), str(body))
    check("cabeceras de seguridad", hdr.get("x-content-type-options") == "nosniff" and hdr.get("x-frame-options") == "DENY" and "/" not in hdr.get("server", ""))

    email = f"smoke-{secrets.token_hex(4)}@secureid-smoke.lab"  # VM-AUDIT F-01: @secureid.lab is reserved
    pw = "Smoke-" + secrets.token_urlsafe(12)
    st, body, _ = c.req("POST", "/api/v1/auth/register", {"email": email, "full_name": "Smoke Test", "password": pw})
    check("registro → 202 respuesta uniforme", st == 202, f"{st} {body}")
    st, body, _ = c.req("POST", "/api/v1/auth/register", {"email": "x" + email, "full_name": "Evil", "password": pw, "role": "admin"})
    check("registro con role=admin → 422 (mass assignment)", st == 422, str(st))

    st, body, hdr = c.req("POST", "/api/v1/auth/login", {"email": email, "password": pw})
    ok = check("login → access token", st == 200 and "access_token" in body, f"{st} {body}")
    if not ok:
        return summary()
    tok = body["access_token"]
    cookie = hdr.get("set-cookie", "")
    check("refresh en cookie HttpOnly + SameSite", "HttpOnly" in cookie and "SameSite" in cookie, cookie[:80])
    if a.base_url.startswith("https://"):
        check("cookie con atributo Secure (HTTPS)", "Secure" in cookie, cookie[:120])
    st, body, _ = c.req("GET", "/api/v1/users/me", token=tok)
    check("GET /users/me", st == 200 and body["email"] == email)
    st, _, _ = c.req("POST", "/api/v1/auth/refresh")
    check("refresh rotation → 200", st == 200, str(st))

    st, _, _ = c.req("GET", "/api/v1/users/me")
    check("sin token → 401", st == 401)
    st, _, _ = c.req("GET", "/api/v1/users/me", token=tamper(tok))
    check("JWT con payload alterado → 401", st == 401)
    st, _, _ = c.req("GET", "/api/v1/users/me", token=alg_none(tok))
    check("JWT alg=none → 401", st == 401)
    st, _, _ = c.req("GET", "/api/v1/admin/users", token=tok)
    check("employee → /admin/users → 403", st == 403)
    st, _, _ = c.req("GET", "/api/v1/audit/events", token=tok)
    check("employee → /audit/events → 403", st == 403)
    st, _, _ = c.req("GET", "/api/v1/admin/users", token=tok, headers={"X-Forwarded-For": "127.0.0.1"})
    check("X-Forwarded-For no eleva acceso → 403", st == 403)
    st, body, _ = c.req("POST", "/api/v1/auth/reset-password", {"email": "nadie@secureid.lab"})
    check("reset-password no enumera → 202", st == 202)

    if a.credentials:
        creds = load_creds(a.credentials)
        logins = {}
        for em in ("ana.finanzas@secureid.lab", "beto.finanzas@secureid.lab", "gerente.finanzas@secureid.lab"):
            s2 = Client(a.base_url)
            st, body, _ = s2.req("POST", "/api/v1/auth/login", {"email": em, "password": creds[em][1]})
            logins[em] = body.get("access_token") if st == 200 and isinstance(body, dict) else None
            check(f"login demo {em}", logins[em] is not None, str(st))
        ana, beto, ger = (logins[k] for k in ("ana.finanzas@secureid.lab", "beto.finanzas@secureid.lab",
                                               "gerente.finanzas@secureid.lab"))
        if ana and beto and ger:
            st, exp, _ = c.req("POST", "/api/v1/expenses", {"description": "Smoke: viaje", "amount": "42.50"}, token=beto)
            if check("beto crea gasto (requiere horario ABAC-01)", st == 201, f"{st} {exp}"):
                st, _, _ = c.req("GET", f"/api/v1/expenses/{exp['id']}", token=ana)
                check("IDOR: ana lee gasto de beto → 404", st == 404, str(st))
                st, _, _ = c.req("PATCH", f"/api/v1/expenses/{exp['id']}", {"amount": "9999"}, token=ana)
                check("IDOR: ana modifica gasto de beto → 404", st == 404, str(st))
                st, _, _ = c.req("POST", f"/api/v1/expenses/{exp['id']}/approve", token=ana)
                check("employee no aprueba → 403", st == 403, str(st))
                st, body, _ = c.req("POST", f"/api/v1/expenses/{exp['id']}/approve", {"comment": "smoke"}, token=ger)
                check("gerente aprueba gasto de su depto → 200", st == 200 and body["status"] == "approved", str(st))

    codes = [c.req("POST", "/api/v1/auth/login", {"email": f"rl-{i}@x.lab", "password": "wrong-pass-123"})[0] for i in range(6)]
    check("rate limit /login (6º intento → 429)", codes[-1] == 429, str(codes))
    return summary()


def summary() -> int:
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} comprobaciones OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
