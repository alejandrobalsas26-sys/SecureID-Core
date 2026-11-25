"""F-05 (VM audit): readiness must reflect REAL audit write failures in any worker, recover
automatically, and never stay sticky. Also F-01 normalisation and F-07 sink hygiene."""
import errno
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from sqlalchemy import text


@pytest.fixture
def no_ready_cache(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_READY_CACHE_SECONDS", 0)


def _ready(client):
    r = client.get("/health/ready")
    return r.status_code, r.json()


def _anchor() -> Path:
    from app.core.config import get_settings
    return Path(get_settings().AUDIT_ANCHOR_PATH)


def _arm_enospc(monkeypatch):
    """os.write on the anchor fd raises ENOSPC while armed (simulated full volume)."""
    real = os.write
    state = {"armed": True}

    def fake(fd, data):
        try:
            path = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            path = ""
        if state["armed"] and path == str(_anchor()):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(fd, data)

    monkeypatch.setattr(os, "write", fake)
    return state


def _record(tag="x"):
    from app.audit.service import AuditEvent, record
    record(AuditEvent("test.event", "info", reason=tag))


# ------------------------------------------------------------------ F-05 ---
def test_healthy_baseline(client, no_ready_cache):
    code, body = _ready(client)
    assert code == 200 and body["checks"]["audit_writer"] is True and "audit_reason" not in body


def test_simulated_enospc_marks_not_ready_and_durable_checkpoint_recovers(client, monkeypatch, no_ready_cache):
    from app.audit.service import AuditWriteError, verify_integrity
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_CHECKPOINT_EVERY", 3)
    monkeypatch.setattr(get_settings(), "AUDIT_ANCHOR_MIN_FREE_BYTES", 0)  # isolate the real-failure path
    _record("a")
    _record("b")
    state = _arm_enospc(monkeypatch)
    with pytest.raises(AuditWriteError):
        _record("c")  # 3rd event ⇒ checkpoint ⇒ anchor append ⇒ ENOSPC ⇒ fail-closed
    code, body = _ready(client)
    assert code == 503 and body["checks"]["audit_writer"] is False
    assert body["audit_reason"] == "recent_anchor_failure"
    assert _ready(client)[0] == 503  # still failing: stays unhealthy
    state["armed"] = False  # operator frees space
    # next write: aborted intent quarantined + its chain event (3rd row ⇒ DURABLE checkpoint)
    # + the event itself; the durable checkpoint clears the shared flag.
    _record("d")
    code, body = _ready(client)
    assert code == 200, body
    assert verify_integrity().valid


def test_failure_published_by_another_process_is_seen_by_this_one(client, no_ready_cache):
    from app.audit import service
    service._publish_degraded("anchor")  # what another worker does in _note_failure
    assert _ready(client)[1]["audit_reason"] == "recent_anchor_failure"


def test_flag_is_not_sticky_window_expires(client, monkeypatch, no_ready_cache):
    from app.audit import service
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_FAILURE_WINDOW_SECONDS", 1)
    service._publish_degraded("anchor")
    assert _ready(client)[0] == 503
    time.sleep(1.3)
    assert _ready(client)[0] == 200


def test_write_failure_is_cleared_by_next_successful_write(client, no_ready_cache):
    from app.audit import service
    service._publish_degraded("write")  # e.g. DB/lock timeout in another worker
    assert _ready(client)[0] == 503
    _record("ok")
    assert _ready(client)[0] == 200


def test_write_failure_never_downgrades_anchor_record(client, no_ready_cache):
    from app.audit import service
    service._publish_degraded("anchor")
    service._publish_degraded("write")
    _record("not-a-checkpoint")
    assert _ready(client)[1]["audit_reason"] == "recent_anchor_failure"


def test_low_space_probe(client, monkeypatch, no_ready_cache):
    real = os.statvfs

    class Tiny:
        def __init__(self, st):
            self.f_frsize, self.f_bavail = st.f_frsize, 1

    monkeypatch.setattr(os, "statvfs", lambda p: Tiny(real(p)))
    code, body = _ready(client)
    assert code == 503 and body["audit_reason"] == "anchor_low_space"
    monkeypatch.setattr(os, "statvfs", real)
    assert _ready(client)[0] == 200


def test_not_writable_probe(client, monkeypatch, no_ready_cache):
    _record("creates-nothing")
    _anchor().parent.mkdir(parents=True, exist_ok=True)
    real = os.access
    monkeypatch.setattr(os, "access", lambda p, m: False if str(p) == str(_anchor().parent) else real(p, m))
    code, body = _ready(client)
    assert code == 503 and body["audit_reason"] == "anchor_not_writable"


def test_redis_unavailable_is_not_ready(client, monkeypatch, no_ready_cache):
    from app.audit import service

    def boom():
        raise ConnectionError("redis down")

    monkeypatch.setattr(service, "shared_writer_degraded", boom)
    code, body = _ready(client)
    assert code == 503 and body["checks"]["audit_writer"] is False


# -------------------------------------------------- multi-worker (real) ---
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


@pytest.fixture
def tiny_anchor_volume(tmp_path):
    """REAL bounded ENOSPC: a 16 KiB tmpfs (needs root + mount; skipped otherwise)."""
    mnt = tmp_path / "anchorfs"
    mnt.mkdir()
    rc = subprocess.run(["mount", "-t", "tmpfs", "-o", "size=16k,mode=0755", "tmpfs", str(mnt)],
                        capture_output=True).returncode
    if rc != 0:
        pytest.skip("no se puede montar tmpfs (requiere root); el ENOSPC real se prueba en la VM")
    yield mnt
    subprocess.run(["umount", "-l", str(mnt)], capture_output=True)


def test_real_enospc_two_uvicorn_workers_shared_readiness(f, tiny_anchor_volume):
    """Two real uvicorn workers: a full anchor volume fails writes (503) and EVERY worker's
    /health/ready turns 503; after the operator grows the volume, a durable checkpoint makes
    every worker report ready again. No process-local state is relied on."""
    port = _free_port()
    env = dict(os.environ, AUDIT_ANCHOR_PATH=str(tiny_anchor_volume / "audit-anchors.jsonl"),
               AUDIT_CHECKPOINT_EVERY="1", AUDIT_ANCHOR_MIN_FREE_BYTES="0", AUDIT_READY_CACHE_SECONDS="0",
               ADMIN_ALLOWED_NETWORKS="127.0.0.1/32", COOKIE_SECURE="false", ENABLE_DOCS="false")
    log = tiny_anchor_volume.parent / "uvicorn.log"
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:create_app", "--factory", "--workers", "2",
                             "--host", "127.0.0.1", "--port", str(port), "--no-access-log",
                             "--timeout-worker-healthcheck", "60"],  # same tolerance as the image (F-12)
                            env=env, stdout=open(log, "wb"), stderr=subprocess.STDOUT, start_new_session=True)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(480):  # up to 120 s: CPU emulation (QEMU/TCG) start-up is slow
            try:
                if _get(base + "/health/live")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.25)
        else:
            pytest.fail("uvicorn no arrancó: " + log.read_text()[-2000:])
        user = f.user()
        hdr = {"Authorization": f"Bearer {f.token(user, mfa=False)}"}

        def me():
            req = urllib.request.Request(base + "/api/v1/users/me", headers=hdr)
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code

        codes = [me() for _ in range(60)]  # each audited request = 1 checkpoint ⇒ volume fills
        assert 200 in codes and 503 in codes, codes
        first_fail = codes.index(503)
        assert all(c == 503 for c in codes[first_fail:]), codes  # fail-closed from then on
        statuses = []
        for _ in range(16):  # new connection each time ⇒ both workers answer
            code, body = _get(base + "/health/ready")
            statuses.append((code, body.get("audit_reason")))
        assert all(c == 503 and r == "recent_anchor_failure" for c, r in statuses), statuses
        # operator grows the volume (no restart)
        assert subprocess.run(["mount", "-o", "remount,size=1m", str(tiny_anchor_volume)]).returncode == 0
        after = [me() for _ in range(4)]
        assert after[-1] == 200, after
        ready = [_get(base + "/health/ready")[0] for _ in range(16)]
        assert all(c == 200 for c in ready), ready
    finally:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)


# ------------------------------------------------------------------ F-07 ---
def test_secondary_sink_masks_email_and_is_bounded(monkeypatch, caplog):
    from app.audit import service
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_FAILURE_LOG_BURST", 3)
    for i in range(8):
        ev = service.AuditEvent("test.sink", "info", actor_email="alice.secret@corp.lab",
                                details={"attempted_email": "bob@corp.lab"})
        with caplog.at_level(logging.CRITICAL, logger="secureid.audit"):
            service._secondary_sink({"event": "audit_write_failed",
                                     "audit_event": service._sink_fields(service.datetime.now(service.timezone.utc),
                                                                         ev, ev.details)})
    msgs = [r.getMessage() for r in caplog.records if "audit_write_failed" in r.getMessage()]
    assert len(msgs) == 3  # bounded per worker and minute
    assert all("alice.secret@" not in m and "bob@" not in m and "a***@corp.lab" in m for m in msgs)
    service._sink["window_start"] = float("-inf")  # next window ⇒ one summary line
    with caplog.at_level(logging.CRITICAL, logger="secureid.audit"):
        service._secondary_sink({"event": "audit_write_failed", "audit_event": {"event_type": "test.sink"}})
    summary = [r.getMessage() for r in caplog.records if "audit_secondary_sink_suppressed" in r.getMessage()]
    assert summary and '"total":5' in summary[0]


# ------------------------------------------------------------------ F-01 ---
@pytest.mark.parametrize("raw", ["Intruso@SecureID.LAB", "intruso@SECUREID.lab", "x@ｓｅｃｕｒｅｉｄ.ｌａｂ",
                                 "y@secureid.lab.", " z@secureid.lab"])
def test_reserved_domain_variants_never_store_a_guard_matching_account(raw, app, admin_engine):
    from tests.conftest import make_client
    c = make_client(app, ip="10.7.7.7")
    r = c.post("/api/v1/auth/register", json={"email": raw, "full_name": "Intruso", "password": "Un-Buen-Pass-2026"})
    assert r.status_code in (202, 422), r.text
    if r.status_code == 202:
        free = c.post("/api/v1/auth/register", json={"email": f"libre{abs(hash(raw)) % 9999}@t.lab",
                                                     "full_name": "Libre", "password": "Un-Buen-Pass-2026"})
        assert r.json() == free.json()  # uniform (SEC-07)
    with admin_engine.connect() as conn:
        n = conn.execute(text("SELECT count(*) FROM users WHERE email LIKE '%@secureid.lab'")).scalar_one()
    assert n == 0


# ------------------------------------------------- evidence across workers ---
def test_evidence_quarantined_by_another_worker_is_logged_by_this_one(monkeypatch, admin_engine):
    """Found in the VM (1.2.0 validation): the chain event for an aborted anchor write was only
    written by the worker that quarantined it. Now any worker notices the shared quarantine
    directory changed and logs the evidence on its next write."""
    from app.audit import service
    from app.audit.service import AuditWriteError, _lock, _settle
    from app.core.config import get_settings
    from app.db.session import get_sessionmaker
    from tests.conftest import audit_events
    monkeypatch.setattr(get_settings(), "AUDIT_CHECKPOINT_EVERY", 3)
    _record("a")
    _record("b")
    state = _arm_enospc(monkeypatch)
    with pytest.raises(AuditWriteError):
        _record("c")
    state["armed"] = False
    with get_sessionmaker()() as db:  # "worker B" settles: intent → quarantine
        _lock(db)
        assert _settle(db)
        db.commit()
    # "worker A" never flagged anything and last scanned before the quarantine existed
    service._stats["evidence_scan"] = False
    service._stats["quarantine_mark"] = None
    _record("d")
    assert audit_events(admin_engine, "audit.anchor_write_aborted")
