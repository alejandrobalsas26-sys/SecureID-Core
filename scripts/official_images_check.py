#!/usr/bin/env python3
"""SecureID Core 1.2.0 — validation with the OFFICIAL Docker images (Windows Docker Desktop / Linux / macOS).

What it does (all in an ISOLATED Compose project; nothing else is touched):
  1. Pulls the official base images and records their digests. Origin check: the local RepoDigest
     must equal the digest the registry serves now (docker buildx imagetools inspect).
  2. Renders the project's compose.yaml (`docker compose config`) into an isolated copy that uses
     FREE host ports and a FREE 172.x subnet prefix, so it cannot collide with a running lab.
     The project's files are not modified.
  3. Builds the app/test images, deploys (lab profile), checks health and HTTPS readiness.
  4. Runs the complete automated suite in the `tests` container (JUnit kept).
  5. Runs scripts/verify_deployment.py against the isolated project.
  6. Checks the official-image-specific items (db/redis start with cap_drop ALL + minimal cap_add).
  7. Writes evidence to ./official-validation-<UTC>/ and prints PASS / FAIL / SKIP per step.
  8. Removes ONLY its own project (containers, networks, volumes) unless --keep.

usage (PowerShell or Git Bash, from the project root):
    python scripts/official_images_check.py            # full run (~10–20 min)
    python scripts/official_images_check.py --keep     # leave the isolated stack running
Exit code: 0 if no FAIL, 1 otherwise. Never reports a step as PASS unless it ran and succeeded.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

OFFICIAL = ["python:3.13-slim", "postgres:16-alpine", "redis:7-alpine", "nginx:1.27-alpine", "axllent/mailpit:v1.21"]
ROOT = Path(__file__).resolve().parents[1]
RESULTS: list[tuple[str, str, str]] = []


def res(step: str, status: str, info: str = "") -> None:
    RESULTS.append((step, status, info))
    print(f"[{status}] {step}" + (f" — {info}" if info else ""), flush=True)


def run(cmd, out: Path | None = None, timeout=3600, cwd=ROOT, check=False, env=None):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                       encoding="utf-8", errors="replace", env=env)
    if out:
        out.write_text(f"$ {' '.join(map(str, cmd))}\n[exit={p.returncode}]\n{p.stdout}\n{p.stderr}", encoding="utf-8")
    if check and p.returncode != 0:
        raise RuntimeError(f"{cmd[:4]} exit {p.returncode}: {p.stderr[-500:]}")
    return p


_SECRET_LINE = re.compile(r"(?im)^(\s*[A-Z0-9_]*(?:KEY|SECRET|PASSWORD|TOKEN)[A-Z0-9_]*:\s*)(\S.*)$")


LAB_IMAGE = "secureid-core:1.2.0"


def isolated_image(project: str) -> str:
    """App image built by this run, under the isolated project's repository: never the lab's tag."""
    return f"{project}/secureid-core:1.2.0"


def image_id(ref: str) -> str:
    r = run(["docker", "image", "inspect", "-f", "{{.Id}}", ref])
    return r.stdout.strip() if r.returncode == 0 else ""


def redact(text: str) -> str:
    """Evidence never carries secret overrides that a local .env may inject into the rendered compose."""
    return _SECRET_LINE.sub(r"\1<redactado>", text)


def port_free(port: int) -> bool:
    for host in ("127.0.0.1", "0.0.0.0"):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((host, port))
            except OSError:
                return False
    return True


def pick_ports(n: int, start: int) -> list[int]:
    out, p = [], start
    while len(out) < n and p < start + 2000:
        if port_free(p):
            out.append(p)
        p += 1
    if len(out) < n:
        raise RuntimeError("no hay puertos libres")
    return out


def used_subnets() -> list[ipaddress.IPv4Network]:
    nets = []
    ids = run(["docker", "network", "ls", "-q"]).stdout.split()
    if ids:
        for n in json.loads(run(["docker", "network", "inspect", *ids]).stdout or "[]"):
            for c in (n.get("IPAM") or {}).get("Config") or []:
                try:
                    nets.append(ipaddress.ip_network(c["Subnet"], strict=False))
                except (KeyError, ValueError):
                    pass
    return [n for n in nets if n.version == 4]


def pick_prefix() -> str:
    used = used_subnets()
    for second in range(29, 15, -1):  # 172.29.x … 172.16.x (avoid the project's own 172.30)
        cand = ipaddress.ip_network(f"172.{second}.0.0/16")
        if not any(cand.overlaps(u) for u in used):
            return f"172.{second}"
    raise RuntimeError("no hay un prefijo 172.x libre")


def wait_healthy(project: str, svc: str, limit: int = 600) -> str:
    t0, st = time.time(), "absent"
    while time.time() - t0 < limit:
        st = run(["docker", "inspect", "-f", "{{.State.Health.Status}}", f"{project}-{svc}-1"]).stdout.strip() or "absent"
        if st == "healthy":
            return st
        time.sleep(5)
    return st


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep", action="store_true", help="no borrar el proyecto aislado al terminar")
    ap.add_argument("--skip-pull", action="store_true", help="(diagnóstico) no hacer pull; el origen NO se valida")
    ap.add_argument("--skip-suite", action="store_true")
    a = ap.parse_args()

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    project = f"secureid-offval-{stamp.lower()}"
    app_image = isolated_image(project)
    ev = ROOT / f"official-validation-{stamp}"
    ev.mkdir()
    print(f"# proyecto aislado: {project} · evidencia: {ev}")
    if shutil.which("docker") is None:
        res("docker CLI disponible", "FAIL", "instale Docker Desktop")
        return finish(ev, project, a, deployed=False)
    ver = run(["docker", "version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}"], ev / "docker-version.txt")
    res("Docker Engine accesible", "PASS" if ver.returncode == 0 else "FAIL", ver.stdout.strip() or ver.stderr.strip()[-200:])
    if ver.returncode != 0:
        return finish(ev, project, a, deployed=False)
    lab_image_before = image_id(LAB_IMAGE)  # the lab's own image must come out of this run untouched (R-04)

    # 1) official images: pull + origin/digest
    digests = {}
    for img in OFFICIAL:
        if a.skip_pull:
            res(f"origen/digest {img}", "SKIP", "--skip-pull: origen no validado")
            continue
        p = run(["docker", "pull", img], ev / f"pull-{img.replace('/', '_').replace(':', '_')}.txt", timeout=1800)
        if p.returncode != 0:
            res(f"pull oficial {img}", "FAIL", p.stderr.strip()[-200:])
            continue
        local = json.loads(run(["docker", "image", "inspect", "-f", "{{json .RepoDigests}}", img]).stdout or "[]")
        remote = run(["docker", "buildx", "imagetools", "inspect", img, "--format", "{{json .Manifest}}"])
        try:
            rdig = json.loads(remote.stdout)["digest"]
        except (ValueError, KeyError, TypeError):
            rdig = None
        repo = img.split(":")[0]
        ok = rdig is not None and any(d.endswith("@" + rdig) and d.split("@")[0] in (repo, f"docker.io/{repo}", f"docker.io/library/{repo}") for d in local)
        digests[img] = {"local_repo_digests": local, "registry_digest": rdig}
        if rdig is None:
            res(f"origen/digest {img}", "SKIP", "buildx imagetools no disponible; digest local registrado")
        else:
            res(f"origen/digest {img}", "PASS" if ok else "FAIL", rdig)
    (ev / "official-image-digests.json").write_text(json.dumps(digests, indent=2), encoding="utf-8")

    # 2) isolated rendering of compose.yaml (free ports + free subnet); project files untouched
    https, http_, mail = pick_ports(3, 18443)
    prefix = pick_prefix()
    # ABAC-01 window opened for the isolated run so the deployment smoke test does not depend on the
    # local time (ABAC-01 itself is covered by the suite with a frozen clock).
    env = dict(os.environ, HTTPS_PORT=str(https), HTTP_PORT=str(http_), ABAC_WORK_START="00:00", ABAC_WORK_END="24:00",
               DEPLOYMENT_PROFILE="lab", ENABLE_DOCS="true")
    # Render UNDER THE ISOLATED PROJECT NAME: compose writes explicit resource names (`name: <project>_pgdata`…);
    # rendering with the default name would make this run reuse — and `down -v` delete — the volumes of an
    # existing `secureid-core` project. (Bug found by the self-test in the VM before release.)
    rendered = run(["docker", "compose", "-p", project, "--profile", "test", "--profile", "maintenance", "-f", "compose.yaml",
                    "config"], env=env)
    (ev / "compose-config-original.txt").write_text(redact(rendered.stdout + rendered.stderr), encoding="utf-8")
    if rendered.returncode != 0:
        res("compose config", "FAIL", rendered.stderr[-300:])
        return finish(ev, project, a, deployed=False)
    text = rendered.stdout.replace("172.30.", prefix + ".")
    text = re.sub(r'(host_ip: 127\.0\.0\.1\n\s+target: 8025\n\s+published: )"?8025"?', rf'\g<1>"{mail}"', text)
    text = re.sub(r"^name: .*$", f"name: {project}", text, flags=re.M)
    # The app/test images are built under an isolated repository name too: building as `secureid-core:1.2.0`
    # would re-tag the image an existing lab runs on (R-04, seen in the VM self-test). Base images are only read.
    text = re.sub(r"^(\s*image:\s*)secureid-core:", rf"\g<1>{app_image.rsplit(':', 1)[0]}:", text, flags=re.M)
    names = re.findall(r"^\s*name:\s*(\S+)\s*$", text, flags=re.M)
    foreign = [n for n in names if not n.startswith(project)]
    foreign += [i for i in re.findall(r"^\s*image:\s*(\S+)\s*$", text, flags=re.M) if i.startswith("secureid-core:")]
    if foreign:  # safety net: never touch resources (volumes, networks, app images) outside the isolated project
        res("compose aislado: todos los recursos con el prefijo del proyecto aislado", "FAIL", f"ajenos: {foreign}")
        return finish(ev, project, a, deployed=False)
    iso = ev / "compose.isolated.yaml"
    iso.write_text(text, encoding="utf-8")
    res("compose aislado (puertos y subred libres)", "PASS",
        f"https={https} http={http_} mailpit=127.0.0.1:{mail} subred={prefix}.x · ABAC 00:00–24:00 · compose.yaml del proyecto sin cambios")
    dc = ["docker", "compose", "-p", project, "-f", str(iso)]

    # 3) build + deploy (lab)
    # Sequential builds (runtime, then tests) with one retry: parallel multi-target builds can hit a
    # containerd snapshot race ("parent snapshot … does not exist"), seen in the VM self-test.
    b = None
    for attempt in (1, 2):
        b = run([*dc, "build"], ev / f"build-runtime-{attempt}.txt", timeout=3600)
        if b.returncode == 0:
            b = run([*dc, "--profile", "test", "build", "tests"], ev / f"build-tests-{attempt}.txt", timeout=3600)
        if b.returncode == 0:
            break
    res("build app + tests (Dockerfile del proyecto" + ("" if a.skip_pull else ", base python:3.13-slim oficial") + ")", "PASS" if b.returncode == 0 else "FAIL",
        b.stderr.strip()[-200:] if b.returncode else "")
    if b.returncode:
        return finish(ev, project, a, deployed=False)
    up = run([*dc, "up", "-d"], ev / "compose-up.txt", timeout=1800)
    if up.returncode != 0 and wait_healthy(project, "app") == "healthy":
        # A slow first start can outlast the app healthcheck window, so compose gives up on the proxy that
        # depends on it ("dependency failed to start"); once app is healthy, `up -d` is idempotent.
        up = run([*dc, "up", "-d"], ev / "compose-up-retry.txt", timeout=1800)
    states = {s: wait_healthy(project, s) for s in ("db", "redis", "app", "proxy")}
    run([*dc, "ps", "-a"], ev / "compose-ps.txt")
    run([*dc, "logs", "--no-color"], ev / "compose-logs.txt")
    label = "despliegue lab con imágenes oficiales" if not a.skip_pull else "despliegue lab (imágenes locales; origen NO validado)"
    res(label, "PASS" if up.returncode == 0 and all(v == "healthy" for v in states.values()) else "FAIL", json.dumps(states))
    for svc, allowed in (("db", {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"}),
                         ("redis", {"CHOWN", "SETGID", "SETUID", "DAC_READ_SEARCH"})):
        hc = json.loads(run(["docker", "inspect", f"{project}-{svc}-1"]).stdout or "[{}]")[0].get("HostConfig", {})
        added = {c.replace("CAP_", "") for c in hc.get("CapAdd") or []}
        ok = "ALL" in (hc.get("CapDrop") or []) and added <= allowed and states.get(svc) == "healthy"
        res(f"{svc}{'' if a.skip_pull else ' oficial'} arranca con cap_drop ALL + cap_add mínimo (F-10)", "PASS" if ok else "FAIL", f"cap_add={sorted(added)} health={states.get(svc)}")

    ca = ev / "lab-ca.crt"
    ca.write_text(run(["docker", "run", "--rm", "-v", f"{project}_tls:/t:ro", "--entrypoint", "cat", app_image,
                       "/t/ca.crt"]).stdout, encoding="utf-8")
    try:
        ctx = ssl.create_default_context(cafile=str(ca))
        with urllib.request.urlopen(f"https://localhost:{https}/health/ready", context=ctx, timeout=20) as r:
            body = json.loads(r.read())
        res("HTTPS /health/ready (CA del laboratorio)", "PASS" if body.get("status") == "ready" else "FAIL", json.dumps(body))
    except (urllib.error.URLError, OSError, ValueError, ssl.SSLError) as exc:
        res("HTTPS /health/ready (CA del laboratorio)", "FAIL", str(exc)[:200])

    # 4) complete automated suite
    if a.skip_suite:
        res("suite automatizada completa", "SKIP", "--skip-suite")
    else:
        junit = ev / "junit"
        junit.mkdir()
        t = run([*dc, "--profile", "test", "run", "--rm", "-T", "-v", f"{junit.resolve()}:/junit", "tests", "test",
                 "--junitxml=/junit/suite.xml", "-rfEs"], ev / "suite.txt", timeout=5400)
        summary = "sin JUnit"
        xmlf = junit / "suite.xml"
        if xmlf.exists():
            import xml.etree.ElementTree as X
            root = X.parse(xmlf).getroot()
            s = root if root.tag == "testsuite" else root[0]
            summary = {k: s.get(k) for k in ("tests", "failures", "errors", "skipped")}
        ok = t.returncode == 0 and isinstance(summary, dict) and summary["failures"] == "0" and summary["errors"] == "0"
        res("suite automatizada completa (contenedor tests)", "PASS" if ok else "FAIL", json.dumps(summary))

    # 5) deployment verification
    py = sys.executable
    v = run([py, "scripts/verify_deployment.py", "--project", project, "--https-port", str(https),
             "--http-port", str(http_), "--image", app_image],
            ev / "verify-deployment.txt", timeout=1800)
    last = [ln for ln in v.stdout.splitlines() if "comprobaciones OK" in ln]
    res("scripts/verify_deployment.py", "PASS" if v.returncode == 0 else "FAIL", last[-1] if last else v.stderr[-200:])
    after = image_id(LAB_IMAGE)
    res(f"imagen {LAB_IMAGE} del laboratorio intacta (R-04)", "PASS" if after == lab_image_before else "FAIL",
        f"antes={lab_image_before or 'ausente'} después={after or 'ausente'}")
    return finish(ev, project, a, deployed=True)


def finish(ev: Path, project: str, a, deployed: bool) -> int:
    if deployed and not a.keep:
        p = run(["docker", "compose", "-p", project, "-f", str(ev / "compose.isolated.yaml"), "--profile", "test",
                 "--profile", "maintenance", "down", "-v", "--remove-orphans"], ev / "cleanup.txt")
        left = [v for v in run(["docker", "volume", "ls", "-q"]).stdout.split() if v.startswith(project + "_")]
        for v in left:  # e.g. created by a `docker run -v <project>_tls` after the stack was gone
            run(["docker", "volume", "rm", v])
        for tag in (isolated_image(project), isolated_image(project) + "-test"):  # only our own tags
            run(["docker", "image", "rm", tag])
        res("limpieza (solo el proyecto aislado)", "PASS" if p.returncode == 0 else "FAIL", project)
    elif deployed:
        res("limpieza", "SKIP", f"--keep: {project} sigue en marcha")
    iso = ev / "compose.isolated.yaml"
    if iso.exists() and not a.keep:  # keep it as evidence, but never with secret overrides from a local .env
        iso.write_text(redact(iso.read_text(encoding="utf-8")), encoding="utf-8")
    counts = {k: sum(1 for r in RESULTS if r[1] == k) for k in ("PASS", "FAIL", "SKIP")}
    lines = [f"{s}\t{n}\t{i}" for n, s, i in RESULTS]
    (ev / "SUMMARY.tsv").write_text("status\tstep\tinfo\n" + "\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nRESUMEN validación con imágenes oficiales: PASS={counts['PASS']} FAIL={counts['FAIL']} SKIP={counts['SKIP']} · evidencia: {ev}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
