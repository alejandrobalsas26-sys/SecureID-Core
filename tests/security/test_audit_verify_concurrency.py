"""P2 regression: the verifier pins a consistent snapshot under a SHORT lock, never blocks
writers during the scan, always releases the lock, and /audit/verify is rate limited
after authorisation."""
import threading
import time

import pytest
from sqlalchemy import create_engine, text


@pytest.fixture(autouse=True)
def small_interval(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_CHECKPOINT_EVERY", 3)


def _events(n, tag="e"):
    from app.audit.service import AuditEvent, record
    for i in range(n):
        record(AuditEvent("test.event", "info", reason=f"{tag}{i}"))


def _slow_scan(monkeypatch, seconds):
    """Make the lock-free SCAN phase slow (as with a very long chain)."""
    from app.audit import service
    real = service.verify_chain

    def slow(db, *a, **k):
        time.sleep(seconds)
        return real(db, *a, **k)

    monkeypatch.setattr(service, "verify_chain", slow)


def _advisory_locks(admin_engine) -> int:
    from app.audit.service import _ADVISORY_KEY
    with admin_engine.connect() as c:
        return c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted "
                              "AND objid = :k"), {"k": _ADVISORY_KEY}).scalar_one()


def test_writers_are_not_blocked_during_the_scan(monkeypatch):
    from app.audit import service
    _events(6)
    _slow_scan(monkeypatch, 2.0)
    out = {}
    th = threading.Thread(target=lambda: out.setdefault("r", service.verify_integrity()))
    t0 = time.perf_counter()
    th.start()
    lat = []
    try:
        time.sleep(0.3)  # verifier is now inside the slow, lock-free scan
        for i in range(6):  # includes checkpoint writes (anchor append + intent)
            t = time.perf_counter()
            service.record(service.AuditEvent("test.during_verify", "info", reason=str(i)))
            lat.append(time.perf_counter() - t)
    finally:
        th.join()
    assert time.perf_counter() - t0 >= 2.0
    assert max(lat) < 0.5, lat  # before the fix: ≈ the whole verification time
    assert out["r"].valid, out["r"].reason  # snapshot excludes writes made after it
    assert service.verify_integrity().valid


def test_snapshot_stays_consistent_while_checkpoints_are_created():
    from app.audit import service
    stop, errors, reports = threading.Event(), [], []

    def writer(w):
        i = 0
        while not stop.is_set():
            try:
                service.record(service.AuditEvent("test.load", "info", reason=f"{w}-{i}"))
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))
            i += 1

    ths = [threading.Thread(target=writer, args=(w,)) for w in range(4)]
    for t in ths:
        t.start()
    try:
        for _ in range(15):
            reports.append(service.verify_integrity())
    finally:
        stop.set()
        for t in ths:
            t.join()
    assert not errors
    bad = [r.reason for r in reports if not r.valid]
    assert not bad, bad  # no false orphan / truncation from a torn snapshot
    assert max(r.checkpoints_verified for r in reports) > 0


def test_naive_repeatable_read_snapshot_would_report_a_false_orphan(monkeypatch, admin_engine):
    """Evaluation of the pitfall the design avoids: in REPEATABLE READ the snapshot is
    taken when the FIRST statement starts. If that statement is the lock wait itself,
    a writer that commits during the wait has its anchor line in the file but its
    checkpoint is invisible to the snapshot."""
    from app.audit import anchor, service
    from app.db.session import get_engine
    _events(2)
    in_fsync, release = threading.Event(), threading.Event()
    real_fsync = service.os.fsync

    def slow_fsync(fd):
        real_fsync(fd)
        try:
            p = service.os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            p = ""
        if p == anchor.anchor_path() and not in_fsync.is_set():
            in_fsync.set()
            release.wait(5)

    monkeypatch.setattr(service.os, "fsync", slow_fsync)
    w = threading.Thread(target=lambda: service.record(service.AuditEvent("test.cp", "info")))
    w.start()
    assert in_fsync.wait(5)  # writer holds the lock, line is fsynced, commit pending

    naive = {}

    def naive_verifier():
        with get_engine().connect().execution_options(isolation_level="REPEATABLE READ") as c:
            c.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": service._ADVISORY_KEY})
            naive["db"] = c.execute(text("SELECT count(*) FROM audit_checkpoints")).scalar_one()
            naive["file"] = anchor.count_lines()
            c.rollback()

    nv = threading.Thread(target=naive_verifier)
    nv.start()
    time.sleep(0.3)
    release.set()
    w.join()
    nv.join()
    assert naive["file"] == naive["db"] + 1  # the false orphan the naive design would report
    rep = service.verify_integrity()
    assert rep.valid and rep.checkpoints_verified == rep.anchors_verified == 1


def test_lock_is_released_when_the_snapshot_phase_fails(monkeypatch, admin_engine):
    from app.audit import anchor, service
    _events(3)
    real_open = service.os.open

    def denied(path, *a, **k):
        if path == anchor.anchor_path() and a and (a[0] & service.os.O_ACCMODE) == service.os.O_RDONLY:
            raise PermissionError(13, "denied")
        return real_open(path, *a, **k)

    with monkeypatch.context() as m:
        m.setattr(service.os, "open", denied)
        with pytest.raises(PermissionError):
            service.verify_integrity()
    assert _advisory_locks(admin_engine) == 0
    t = time.perf_counter()
    service.record(service.AuditEvent("test.after", "info"))
    assert time.perf_counter() - t < 1.0


def test_lock_is_released_when_the_scan_fails(monkeypatch, admin_engine):
    from app.audit import service
    _events(3)

    def boom(db, *a, **k):
        assert _advisory_locks(admin_engine) == 0  # already released before the scan
        raise RuntimeError("scan failure")

    monkeypatch.setattr(service, "verify_chain", boom)
    with pytest.raises(RuntimeError, match="scan failure"):
        service.verify_integrity()
    assert _advisory_locks(admin_engine) == 0


def test_failed_unlock_invalidates_the_connection():
    from app.audit import service

    class Conn:
        invalidated = False

        def execute(self, *a, **k):
            raise RuntimeError("connection broken")

        def invalidate(self):
            Conn.invalidated = True

    with pytest.raises(RuntimeError):
        service._session_unlock(Conn())
    assert Conn.invalidated


def test_writer_lock_wait_is_bounded(monkeypatch, admin_engine):
    """A stuck lock holder makes writers fail closed (503) instead of hanging forever."""
    from app.audit import service
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_LOCK_TIMEOUT_MS", 300)
    holder = admin_engine.connect()
    holder.execute(text("SELECT pg_advisory_lock(:k)"), {"k": service._ADVISORY_KEY})
    try:
        t = time.perf_counter()
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.blocked", "info"))
        assert time.perf_counter() - t < 2.0
    finally:
        holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": service._ADVISORY_KEY})
        holder.close()
    service.record(service.AuditEvent("test.unblocked", "info"))


def test_readiness_answers_quickly_during_a_long_verification(monkeypatch, client):
    from app.audit import service
    _events(6)
    monkeypatch.setattr(service, "_stats", {**service._stats, "last_failure_ts": 0.0})
    _slow_scan(monkeypatch, 2.0)
    th = threading.Thread(target=service.verify_integrity)
    th.start()
    try:
        time.sleep(0.3)
        t = time.perf_counter()
        r = client.get("/health/ready")
        elapsed = time.perf_counter() - t
    finally:
        th.join()
    assert r.status_code == 200, r.json()
    assert elapsed < 1.0


# --------------------------------------------------------- endpoint limit ---
def test_verify_endpoint_is_rate_limited_per_subject_after_authorisation(client, f, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_VERIFY_RATE_MAX", 3)
    aud, emp = f.user("auditor"), f.user()
    for _ in range(5):  # unauthorised callers are rejected by the PEP and consume nothing
        assert client.get("/api/v1/audit/verify", headers=f.auth(emp)).status_code == 403
    for _ in range(3):
        assert client.get("/api/v1/audit/verify", headers=f.auth(aud)).status_code == 200
    r = client.get("/api/v1/audit/verify", headers=f.auth(aud))
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    other = f.user("auditor")
    assert client.get("/api/v1/audit/verify", headers=f.auth(other)).status_code == 200


def test_only_one_verification_in_flight(client, f, admin_engine):
    from app.auth.ratelimit import acquire_singleflight, release_singleflight
    from tests.conftest import audit_events
    aud = f.user("auditor")
    token = acquire_singleflight("audit_verify", 10_000)
    try:
        r = client.get("/api/v1/audit/verify", headers=f.auth(aud))
        assert r.status_code == 429 and r.headers["retry-after"] == "5"
    finally:
        release_singleflight("audit_verify", token)
    assert client.get("/api/v1/audit/verify", headers=f.auth(aud)).status_code == 200
    ev = audit_events(admin_engine, "audit.verify_throttled")
    assert len(ev) == 1 and ev[0]["details"]["limit"] == "verification_in_progress"


def test_verify_limiter_fails_closed_without_redis(client, f, monkeypatch):
    from app.api import audit as audit_api
    from app.auth.ratelimit import RateLimitUnavailable
    aud = f.user("auditor")

    def down(*a, **k):
        raise RateLimitUnavailable("redis down")

    monkeypatch.setattr(audit_api, "hit", down)
    r = client.get("/api/v1/audit/verify", headers=f.auth(aud))
    assert r.status_code == 503


def test_verify_requires_mfa_still(client, f):
    aud = f.user("auditor")
    assert client.get("/api/v1/audit/verify", headers=f.auth(aud, mfa=False)).status_code == 403


def test_readiness_flood_does_not_multiply_locked_checks(monkeypatch):
    """/health/ready is reachable through nginx without authentication. A flood of probes
    must cost at most one locked anchor check per cache window per worker."""
    from app.audit import service
    _events(6)
    calls = []
    real = service.anchor_consistent
    monkeypatch.setattr(service, "anchor_consistent", lambda db: calls.append(1) or real(db))
    service._invalidate_ready()
    ths = [threading.Thread(target=lambda: [service.anchor_ready_cached() for _ in range(50)]) for _ in range(8)]
    t = time.perf_counter()
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    assert time.perf_counter() - t < 2.0
    assert len(calls) == 1  # 400 probes, one real check
    service._note_failure("anchor_failures")  # a local failure invalidates the cached answer
    service.anchor_ready_cached()
    assert len(calls) == 2
