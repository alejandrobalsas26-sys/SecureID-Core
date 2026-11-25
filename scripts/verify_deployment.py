#!/usr/bin/env python3
"""Verify a RUNNING Docker Compose deployment of SecureID Core (stdlib + docker CLI only).

  python3 scripts/verify_deployment.py [--project secureid-core] [--privileged-checks]

Checks real behaviour, not configuration text:
  * every service healthy / one-shot jobs exited 0; only the proxy (and mailpit on 127.0.0.1) publish ports
  * HTTPS with the lab CA, TLS ≥ 1.2, HSTS, HTTP→HTTPS redirect, Secure cookie (via smoke_test.py)
  * network isolation from a simulated LAN host (throw-away container on its own bridge):
    db / redis / app unreachable directly; proxy reachable; admin API denied even with forged XFF
  * container hardening: non-root uid, CapEff=0 for the app, read-only rootfs, secret mounts separated
  * --privileged-checks (MODIFIES STATE: enrols MFA for the demo admin and auditor and prints the
    otpauth URIs): admin allowed from the VM itself, audit integrity (hash-chain + signed checkpoints)
Exit code 0 = all checks passed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool]] = []


def check(name: str, ok: bool, info: str = "") -> bool:
    RESULTS.append((name, bool(ok)))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({info})" if info and not ok else ""))
    return bool(ok)


def skip(name: str) -> None:
    print(f"[SKIP] {name}")


def sh(*cmd: str, check_rc: bool = True) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check_rc and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()[:300]}")
    return r.stdout


def totp(secret: str, t: float | None = None) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((t or time.time()) // 30)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def http(method, url, body=None, token=None, ctx=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"} if data else {}
    if token:
        h["Authorization"] = f"Bearer {token}"
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), NoRedirect)
    try:
        with opener.open(req, timeout=15) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        return e.code, payload, {k.lower(): v for k, v in e.headers.items()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default="secureid-core")
    ap.add_argument("--https-port", default="443")
    ap.add_argument("--http-port", default="80", help="puerto HTTP publicado por el proxy (redirección a HTTPS)")
    ap.add_argument("--privileged-checks", action="store_true")
    ap.add_argument("--image", default="secureid-core:1.2.0",
                    help="imagen de la app usada como utilitaria para leer volúmenes (p. ej. la del proyecto aislado)")
    ap.add_argument("--admin-totp", help="secreto TOTP del admin demo si ya tiene MFA enrolado")
    ap.add_argument("--auditor-totp", help="secreto TOTP del auditor demo si ya tiene MFA enrolado")
    a = ap.parse_args()
    P = a.project
    base = f"https://localhost:{a.https_port}" if a.https_port != "443" else "https://localhost"
    image = a.image

    # ---------------------------------------------------------------- services
    ps = [json.loads(line) for line in sh("docker", "compose", "-p", P, "ps", "-a", "--format", "json").splitlines() if line.strip()]
    by = {s["Service"]: s for s in ps}
    for svc in ("init", "migrate"):
        check(f"{svc}: terminó con código 0", svc in by and by[svc].get("ExitCode") == 0 and by[svc]["State"] == "exited")
    for svc in ("db", "redis", "app", "proxy"):
        check(f"{svc}: healthy", svc in by and by[svc].get("Health") == "healthy", by.get(svc, {}).get("Status", "ausente"))
    published = {s["Service"]: [p for p in (s.get("Publishers") or []) if p.get("PublishedPort")] for s in ps}
    for svc in ("db", "redis", "app", "migrate"):
        check(f"{svc}: sin puertos publicados", not published.get(svc), str(published.get(svc)))
    # The published ports are the ones THIS deployment was configured with (isolated runs use free ports).
    want = {int(a.https_port), int(a.http_port)}
    check(f"proxy publica {a.https_port} y {a.http_port}", {p["PublishedPort"] for p in published.get("proxy", [])} >= want,
          str(published.get("proxy")))
    check("mailpit solo en 127.0.0.1", all(p["URL"] in ("127.0.0.1",) for p in published.get("mailpit", [])),
          str(published.get("mailpit")))

    # ------------------------------------------------------------------ TLS
    ca_pem = sh("docker", "run", "--rm", "-v", f"{P}_tls:/t:ro", image, "cat", "/t/ca.crt")
    ca = tempfile.NamedTemporaryFile("w", suffix=".crt", delete=False)
    ca.write(ca_pem)
    ca.close()
    ctx = ssl.create_default_context(cafile=ca.name)
    st, body, hdr = http("GET", f"{base}/health/ready", ctx=ctx)
    check("HTTPS con la CA del laboratorio → /health/ready 200", st == 200 and all(body["checks"].values()), str(body))
    check("HSTS presente", "max-age=" in hdr.get("strict-transport-security", ""))
    old = ssl.create_default_context(cafile=ca.name)
    import warnings
    warnings.simplefilter("ignore", DeprecationWarning)
    old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_1
    try:
        old.set_ciphers("DEFAULT:@SECLEVEL=0")
        http("GET", f"{base}/health/live", ctx=old)
        tls11 = False
    except (urllib.error.URLError, ssl.SSLError, OSError):
        tls11 = True
    check("TLS 1.1 rechazado", tls11)
    # Port-aware: with a fixed :80 an isolated run would probe whichever OTHER deployment owns port 80 (R-05).
    st, _, hdr = http("GET", f"http://localhost{'' if a.http_port == '80' else ':' + a.http_port}/api/v1/users/me")
    check("HTTP → 301 a HTTPS", st == 301 and hdr.get("location", "").startswith("https://"), str(st))

    # ---------------------------------------------------------- smoke (HTTPS)
    creds_txt = sh("docker", "run", "--rm", "-v", f"{P}_secrets-admin:/a:ro", image, "cat", "/a/demo_credentials.txt",
                   check_rc=False)
    creds = {ln.split()[1]: ln.split()[2] for ln in creds_txt.splitlines() if ln.strip() and not ln.startswith("#")}
    cf = tempfile.NamedTemporaryFile("w", delete=False)
    cf.write(creds_txt)
    cf.close()
    os.chmod(cf.name, 0o600)
    # ------------------------------------------------- privileged (opt-in)
    admin_token = None
    if a.privileged_checks and creds:
        uris = []
        for email in ("admin@secureid.lab", "auditor@secureid.lab"):
            st, b, _ = http("POST", f"{base}/api/v1/auth/login", {"email": email, "password": creds[email]}, ctx=ctx)
            if st != 200:
                check(f"login {email}", False, str(st))
                continue
            if "access_token" in b:  # MFA not yet enrolled
                t = b["access_token"]
                _, enr, _ = http("POST", f"{base}/api/v1/auth/mfa/enroll", token=t, ctx=ctx)
                secret = enr["secret"]
                uris.append(enr["otpauth_uri"])
                http("POST", f"{base}/api/v1/auth/mfa/confirm", {"code": totp(secret)}, token=t, ctx=ctx)
                time.sleep(1)
                _, b, _ = http("POST", f"{base}/api/v1/auth/login", {"email": email, "password": creds[email]}, ctx=ctx)
                st, v, _ = http("POST", f"{base}/api/v1/auth/mfa/verify",
                                {"mfa_token": b["mfa_token"], "code": totp(secret, time.time() + 30)}, ctx=ctx)
                tok = v.get("access_token") if st == 200 else None
            else:
                secret = a.admin_totp if email.startswith("admin") else a.auditor_totp
                if not secret:
                    print(f"[SKIP] {email}: MFA ya enrolado; pase --{'admin' if email.startswith('admin') else 'auditor'}-totp")
                    continue
                st, v, _ = http("POST", f"{base}/api/v1/auth/mfa/verify",
                                {"mfa_token": b["mfa_token"], "code": totp(secret, time.time() + 30)}, ctx=ctx)
                tok = v.get("access_token") if st == 200 else None
            if email.startswith("admin"):
                admin_token = tok
                st, _, _ = http("GET", f"{base}/api/v1/admin/users", token=tok, ctx=ctx)
                check("admin+MFA desde la propia VM (gateway 172.30.10.1) → 200", st == 200, str(st))
            else:
                st, v, _ = http("GET", f"{base}/api/v1/audit/verify", token=tok, ctx=ctx)
                check("auditor: integridad del audit (cadena + checkpoints + ancla)", st == 200 and v["valid"]
                      and v["checkpoints_verified"] >= 1 and v["anchors_verified"] >= 1, str(v)[:200])
        for u in uris:
            print(f"    ⚠ MFA enrolado por este script. Importe en su app TOTP: {u}")

    # ---------------------------------------------------------- smoke (HTTPS)
    # (last: it consumes this host's per-IP login budget for 60 s)
    if a.privileged_checks:
        print("    … esperando 61 s (las comprobaciones privilegiadas consumieron el cupo de login por IP)")
        time.sleep(61)
    smoke = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "smoke_test.py"), "--base-url", base,
                            "--cacert", ca.name] + (["--credentials", cf.name] if creds else []), capture_output=True, text=True)
    print("\n".join("    " + ln for ln in smoke.stdout.strip().splitlines()))
    check("smoke test E2E sobre HTTPS", smoke.returncode == 0)
    os.unlink(cf.name)

    # ------------------------------------------ isolation: other-bridge container
    # Container on its own bridge: proves db/redis/app are not reachable at L3/L4.
    nets = json.loads(sh("docker", "network", "inspect", f"{P}_backend", f"{P}_edge"))
    targets = []
    for n in nets:
        for c in n["Containers"].values():
            svc = c["Name"].rsplit("-", 2)[-2]
            port = {"db": 5432, "redis": 6379, "app": 8000, "proxy": 8443}.get(svc)
            if port:
                targets.append([f"{svc}@{n['Name'].split('_')[-1]}", c["IPv4Address"].split("/")[0], port])
    probe_net = f"{P}_lanprobe"
    sh("docker", "network", "create", probe_net, check_rc=False)
    try:
        code = ("import socket,json\nres={}\nfor name,ip,port in " + json.dumps(targets) + ":\n"
                "    s=socket.socket(); s.settimeout(3)\n"
                "    try:\n        s.connect((ip,port)); res[name]='ABIERTO'\n"
                "    except OSError:\n        res[name]='inaccesible'\n"
                "    finally:\n        s.close()\nprint(json.dumps(res))")
        res = json.loads(sh("docker", "run", "--rm", "--network", probe_net, image, "python", "-c", code).strip().splitlines()[-1])
        for name, state in sorted(res.items()):
            check(f"contenedor ajeno → {name} directo: inaccesible", state == "inaccesible", state)
    finally:
        sh("docker", "network", "rm", probe_net, check_rc=False)

    # --------------------------------------- isolation: emulated external LAN host
    # A network namespace routed through the host behaves like a LAN machine: Docker's DNAT
    # preserves its source IP (unlike container→host traffic, which is masqueraded).
    if os.geteuid() == 0 and shutil.which("ip"):
        ns, host_ip, lan_ip = "secureid-lanprobe", "10.99.0.1", "10.99.0.2"
        for cmd in (["ip", "netns", "add", ns], ["ip", "link", "add", "veth-sidlan", "type", "veth", "peer", "name", "veth-sidlanp"],
                    ["ip", "link", "set", "veth-sidlanp", "netns", ns], ["ip", "addr", "add", f"{host_ip}/24", "dev", "veth-sidlan"],
                    ["ip", "link", "set", "veth-sidlan", "up"], ["ip", "netns", "exec", ns, "ip", "addr", "add", f"{lan_ip}/24", "dev", "veth-sidlanp"],
                    ["ip", "netns", "exec", ns, "ip", "link", "set", "veth-sidlanp", "up"],
                    ["ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", host_ip]):
            sh(*cmd, check_rc=False)
        sh("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up", check_rc=False)
        time.sleep(2)  # let the veth carrier come up
        try:
            lan = f"""
import json, socket, ssl, urllib.request, urllib.error
ctx = ssl.create_default_context(cafile={ca.name!r}); ctx.check_hostname = False
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}), urllib.request.HTTPSHandler(context=ctx))
def get(h):
    r = urllib.request.Request("https://{host_ip}:{a.https_port}/api/v1/admin/users", headers=h)
    try: return opener.open(r, timeout=5).status
    except urllib.error.HTTPError as e: return e.code
    except Exception as e: return str(e)[:60]
tok = {admin_token!r}
h = {{"Authorization": "Bearer " + tok}} if tok else {{}}
def reach(ip, port):
    s = socket.socket(); s.settimeout(3)
    try: s.connect((ip, port)); return True
    except OSError: return False
    finally: s.close()
res = {{"proxy_reachable": reach("{host_ip}", {int(a.https_port)}), "admin": get(h), "spoof": [get({{**h, k: v}}) for k, v in (("X-Forwarded-For", "172.30.10.1"),
        ("X-Real-IP", "172.30.10.1"), ("Forwarded", "for=172.30.10.1"), ("X-Forwarded-For", "127.0.0.1"))]}}
for name, ip, port in {json.dumps(targets)}:
    s = socket.socket(); s.settimeout(3)
    try: s.connect((ip, port)); res[name] = "ABIERTO"
    except OSError: res[name] = "inaccesible"
    finally: s.close()
print(json.dumps(res))
"""
            res = json.loads(sh("ip", "netns", "exec", ns, sys.executable, "-c", lan).strip().splitlines()[-1])
            expect = 403 if admin_token else 401
            if not check(f"host LAN emulado {lan_ip} → proxy publicado alcanzable (control positivo)", res["proxy_reachable"]):
                print("    (sin control positivo, los 'inaccesible' siguientes no son concluyentes)")
            if admin_token:
                check(f"host LAN emulado {lan_ip} → /admin/users → 403 (ABAC-02)", res["admin"] == expect, str(res["admin"]))
            else:
                # VM-AUDIT F-08: without a valid admin token a 401 only proves authentication, not the network rule
                skip(f"ABAC-02 NO verificado desde la LAN (sin token de admin válido: {res['admin']} = solo autenticación)")
            if admin_token:
                check(f"host LAN emulado + XFF/X-Real-IP/Forwarded falsos → {expect}", all(x == expect for x in res["spoof"]), str(res["spoof"]))
            for name, ip, port in targets:
                check(f"host LAN emulado → {name} directo: inaccesible", res[name] == "inaccesible", res[name])
        finally:
            sh("ip", "netns", "del", ns, check_rc=False)
            sh("ip", "link", "del", "veth-sidlan", check_rc=False)
    else:
        print("[SKIP] host LAN emulado: requiere root + iproute2. Pruebe /admin/users desde un equipo real de la LAN (debe dar 403).")

    # ---------------------------------------------------- container hardening
    def cid(svc):
        return sh("docker", "compose", "-p", P, "ps", "-q", svc).strip()
    app_id = cid("app")
    insp = json.loads(sh("docker", "inspect", app_id))[0]
    check("app: rootfs de solo lectura", insp["HostConfig"]["ReadonlyRootfs"] is True)
    check("app: no-new-privileges + cap_drop ALL", "no-new-privileges:true" in (insp["HostConfig"]["SecurityOpt"] or [])
          and "ALL" in (insp["HostConfig"]["CapDrop"] or []))
    check("app: proceso uid 10001", sh("docker", "exec", app_id, "id", "-u").strip() == "10001")
    capeff = [ln for ln in sh("docker", "exec", app_id, "cat", "/proc/1/status").splitlines() if ln.startswith("CapEff")]
    check("app: CapEff = 0", capeff and capeff[0].split()[1].strip("0") == "", str(capeff))
    mounts = {m["Destination"] for m in insp["Mounts"]}
    check("app: NO monta secretos de administración ni TLS", "/run/secureid-admin" not in mounts and "/run/secureid-tls" not in mounts
          and "/etc/nginx/tls" not in mounts, str(mounts))
    db_mounts = {m["Destination"] for m in json.loads(sh("docker", "inspect", cid("db")))[0]["Mounts"]}
    check("db: NO monta el ancla externa del audit", "/var/lib/secureid/anchor" not in db_mounts)
    rw = subprocess.run(["docker", "exec", app_id, "sh", "-c", "touch /srv/x"], capture_output=True)
    check("app: escritura en /srv denegada", rw.returncode != 0)
    # VM-AUDIT 1.2.0: PID 1 reaps orphans (F-12) and db/redis run with a minimal capability set (F-10)
    check("app: init (tini) como PID 1", insp["HostConfig"].get("Init") is True)
    for svc, allowed in (("db", {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"}),
                         ("redis", {"CHOWN", "SETGID", "SETUID", "DAC_READ_SEARCH"})):
        hc = json.loads(sh("docker", "inspect", cid(svc)))[0]["HostConfig"]
        added = {c.replace("CAP_", "") for c in (hc.get("CapAdd") or [])}
        check(f"{svc}: cap_drop ALL + cap_add mínimo", "ALL" in (hc.get("CapDrop") or []) and added <= allowed,
              f"drop={hc.get('CapDrop')} add={sorted(added)}")
    try:  # raw fetch: /docs is HTML, not JSON
        with urllib.request.urlopen(urllib.request.Request(f"{base}/docs"), context=ctx, timeout=15) as r:
            docs_status, docs_html, docs_csp = r.status, r.read().decode(errors="replace"), r.headers.get("content-security-policy", "")
    except urllib.error.HTTPError as e:
        docs_status, docs_html, docs_csp = e.code, "", ""
    if docs_status == 200:
        check("lab: /docs autoalojado (sin CDN) con CSP script-src 'self'",
              "script-src 'self'" in docs_csp and "cdn." not in docs_html and "/docs/static/swagger-ui-bundle.js" in docs_html,
              docs_csp)
    else:
        check("hardened: /docs y /openapi.json no expuestos (404)",
              docs_status == 404 and http("GET", f"{base}/openapi.json", ctx=ctx)[0] == 404, str(docs_status))

    os.unlink(ca.name)
    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} comprobaciones OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
