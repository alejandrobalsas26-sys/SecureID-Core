"""Regression: the operator tool releases its database connection AND its session-level
advisory lock on every failure path, and never masks the original error."""
import errno
import time

import pytest
from sqlalchemy import text


@pytest.fixture(autouse=True)
def small_interval(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_CHECKPOINT_EVERY", 3)


def _events(n):
    from app.audit.service import AuditEvent, record
    for i in range(n):
        record(AuditEvent("test.event", "info", reason=str(i)))


def _held_locks(admin_engine) -> int:
    from app.audit.service import _ADVISORY_KEY
    with admin_engine.connect() as c:
        return c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted "
                              "AND objid = :k"), {"k": _ADVISORY_KEY}).scalar_one()


def _checked_out() -> int:
    from app.db.session import get_engine
    return get_engine().pool.checkedout()


def _writer_not_blocked():
    from app.audit.service import AuditEvent, record
    t = time.perf_counter()
    record(AuditEvent("test.after", "info"))
    return time.perf_counter() - t < 1.0


def test_lock_timeout_does_not_leak_the_connection(admin_engine, monkeypatch):
    from app.audit import reconcile, service
    from app.core.config import get_settings
    _events(3)
    monkeypatch.setattr(get_settings(), "AUDIT_LOCK_TIMEOUT_MS", 200)
    before = _checked_out()
    holder = admin_engine.connect()
    holder.execute(text("SELECT pg_advisory_lock(:k)"), {"k": service._ADVISORY_KEY})
    try:
        with pytest.raises(Exception, match="lock timeout|canceling statement"):
            reconcile.quarantine_orphan("op", "T", confirm=True)
        assert _checked_out() == before
    finally:
        holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": service._ADVISORY_KEY})
        holder.close()
    assert _held_locks(admin_engine) == 0


def test_failure_after_acquiring_the_lock_releases_it(admin_engine, monkeypatch):
    """Lock granted, then the setup COMMIT fails: the lock must not stay held by a
    connection nobody will ever close (that would block every audit writer)."""
    from sqlalchemy.engine import Connection

    from app.audit import reconcile
    _events(3)
    before = _checked_out()
    real_commit, state = Connection.commit, {"armed": True}

    def failing_commit(self):
        if state["armed"]:
            state["armed"] = False
            raise RuntimeError("connection lost during COMMIT")
        return real_commit(self)

    monkeypatch.setattr(Connection, "commit", failing_commit)
    with pytest.raises(RuntimeError, match="connection lost"):
        reconcile.quarantine_orphan("op", "T", confirm=True)
    monkeypatch.setattr(Connection, "commit", real_commit)
    assert _held_locks(admin_engine) == 0
    assert _checked_out() == before
    assert _writer_not_blocked()


def test_database_error_during_analysis_keeps_original_error_and_releases(admin_engine, monkeypatch):
    from app.audit import reconcile
    _events(3)
    before = _checked_out()

    def broken(db, allow):
        db.execute(text("SELECT * FROM table_that_does_not_exist"))  # aborts the transaction

    monkeypatch.setattr(reconcile, "analyze", broken)
    with pytest.raises(Exception) as exc:
        reconcile.quarantine_orphan("op", "T", confirm=True)
    assert "table_that_does_not_exist" in str(exc.value)  # not masked by the unlock error
    assert _held_locks(admin_engine) == 0
    assert _checked_out() == before
    assert _writer_not_blocked()


@pytest.mark.parametrize("failure", ["refused", "apply_oserror"])
def test_refusal_and_apply_failure_release_everything(admin_engine, monkeypatch, failure):
    from app.audit import anchor, reconcile
    _events(3)
    original = open(anchor.anchor_path(), "rb").read()
    before = _checked_out()
    if failure == "apply_oserror":
        monkeypatch.setattr(reconcile, "analyze", lambda db, allow: {"stub": True})
        monkeypatch.setattr(reconcile, "_apply",
                            lambda a, o, t: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")))
        with pytest.raises(OSError):
            reconcile.quarantine_orphan("op", "T", confirm=True)
    else:
        with pytest.raises(reconcile.ReconcileRefused):
            reconcile.quarantine_orphan("op", "T", allow_without_intent=True, confirm=True)
    assert open(anchor.anchor_path(), "rb").read() == original
    assert _held_locks(admin_engine) == 0
    assert _checked_out() == before
    assert _writer_not_blocked()


def test_status_releases_its_lock(admin_engine):
    from app.audit import reconcile
    _events(3)
    before = _checked_out()
    st = reconcile.status()
    assert st["tail_problem"] is None
    assert _held_locks(admin_engine) == 0 and _checked_out() == before
