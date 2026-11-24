"""SEC-03 regression: signed checkpoints + external anchor detect modification, deletion,
reordering and TRUNCATION of the audit trail, including deletion of checkpoints."""
import json
import os
from pathlib import Path

import pytest
from sqlalchemy import text


@pytest.fixture(autouse=True)
def small_interval(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_CHECKPOINT_EVERY", 3)


def _events(n):
    from app.audit.service import AuditEvent, record
    for i in range(n):
        record(AuditEvent("test.event", "info", reason=f"e{i}"))


def _verify():
    from app.audit.service import verify_integrity
    from app.db.session import get_sessionmaker
    with get_sessionmaker()() as db:
        return verify_integrity(db)


def _su(admin_engine, *stmts, tables=("audit_log",)):
    with admin_engine.begin() as c:
        for t in tables:
            c.execute(text(f"ALTER TABLE {t} DISABLE TRIGGER USER"))
        for s in stmts:
            c.execute(text(s))
        for t in tables:
            c.execute(text(f"ALTER TABLE {t} ENABLE TRIGGER USER"))


def test_checkpoints_and_anchor_are_created():
    from app.core.config import get_settings
    _events(10)
    rep = _verify()
    assert rep.valid and rep.checked == 10 and rep.checkpoints_verified == 3 and rep.anchors_verified == 3
    assert rep.unanchored_tail == 1
    lines = open(get_settings().AUDIT_ANCHOR_PATH).read().splitlines()
    assert len(lines) == 3 and {"signature", "last_row_hash", "last_audit_id"} <= set(json.loads(lines[0]))


def test_detects_modification(admin_engine):
    _events(6)
    _su(admin_engine, "UPDATE audit_log SET outcome='success' WHERE id=2")
    rep = _verify()
    assert not rep.valid and rep.first_broken_id == 2 and rep.reason.startswith("row_hash")


def test_detects_middle_deletion(admin_engine):
    _events(6)
    _su(admin_engine, "DELETE FROM audit_log WHERE id=3")
    assert not _verify().valid


def test_detects_reordering(admin_engine):
    _events(6)
    _su(admin_engine, "UPDATE audit_log SET id = -id WHERE id IN (2,3)",
        "UPDATE audit_log SET id = 3 WHERE id = -2", "UPDATE audit_log SET id = 2 WHERE id = -3")
    rep = _verify()
    assert not rep.valid and "prev_hash" in rep.reason


def test_detects_tail_truncation_beyond_checkpoint(admin_engine):
    """Baseline PoC SEC-03: deleting the newest rows used to leave a 'valid' chain."""
    _events(9)  # checkpoints at 3, 6, 9
    _su(admin_engine, "DELETE FROM audit_log WHERE id > 7")
    rep = _verify()
    assert not rep.valid and "truncado" in rep.reason


def test_detects_tail_truncation_plus_checkpoint_deletion(admin_engine):
    """DB-level attacker also deletes the checkpoints that would betray him → external anchor."""
    _events(9)
    _su(admin_engine, "DELETE FROM audit_log WHERE id > 4", "DELETE FROM audit_checkpoints WHERE last_audit_id > 4",
        tables=("audit_log", "audit_checkpoints"))
    rep = _verify()
    assert not rep.valid and "ancla" in rep.reason


def test_detects_forged_checkpoint(admin_engine):
    """The DB owner can INSERT checkpoints, but cannot sign them: the key lives only in the app."""
    _events(3)
    with admin_engine.begin() as c:
        c.execute(text("INSERT INTO audit_checkpoints (last_audit_id,last_row_hash,prev_checkpoint_hash,created_at_text,key_id,signature)"
                       " SELECT 3, row_hash, 'x', 'now', 'k', 'Zm9yZ2Vk' FROM audit_log WHERE id=3"))
    rep = _verify()
    assert not rep.valid and "firma inválida" in rep.reason


def test_app_role_cannot_rewrite_checkpoints():
    import os

    from sqlalchemy import create_engine
    from sqlalchemy.exc import DBAPIError
    _events(3)
    eng = create_engine(os.environ["DATABASE_URL"])
    for stmt in ("UPDATE audit_checkpoints SET last_audit_id=1", "DELETE FROM audit_checkpoints"):
        with pytest.raises(DBAPIError) as exc:
            with eng.begin() as c:
                c.execute(text(stmt))
        assert "permission denied" in str(exc.value).lower()
    eng.dispose()


def test_owner_blocked_by_trigger_on_checkpoints(admin_engine):
    from sqlalchemy.exc import DBAPIError
    _events(3)
    with pytest.raises(DBAPIError) as exc:
        with admin_engine.begin() as c:
            c.execute(text("DELETE FROM audit_checkpoints"))
    assert "inmutable" in str(exc.value)


def test_corrupted_anchor_is_reported():
    from app.core.config import get_settings
    _events(3)
    with open(get_settings().AUDIT_ANCHOR_PATH, "a") as fh:
        fh.write("{not json\n")
    assert not _verify().valid


def test_missing_anchor_file_is_not_treated_as_valid(client):
    """An empty/missing file must not hide an existing signed DB checkpoint."""
    from app.core.config import get_settings
    _events(3)
    Path(get_settings().AUDIT_ANCHOR_PATH).unlink()
    rep = _verify()
    assert not rep.valid and "ancla externa incompleta" in rep.reason
    ready = client.get("/health/ready")
    assert ready.status_code == 503 and ready.json()["checks"]["audit_writer"] is False


def test_missing_last_anchor_line_detected():
    """A lost append (or truncated tail) must not pass full integrity verification."""
    from app.core.config import get_settings
    _events(6)
    path = Path(get_settings().AUDIT_ANCHOR_PATH)
    lines = path.read_text().splitlines(keepends=True)
    path.write_text("".join(lines[:-1]))
    rep = _verify()
    assert not rep.valid and rep.checkpoints_verified == 2 and rep.anchors_verified == 1


def test_anchor_io_error_rolls_back_checkpoint_and_readiness_tracks_state(monkeypatch, client):
    """No checkpoint is committed if its external append fails; readiness stays 503 until
    the shared state is repaired AND verified (not a per-worker timer or sticky flag)."""
    from app.audit import service
    from app.db.session import get_sessionmaker

    _events(2)
    original_open = os.open

    def no_space(path, *args, **kwargs):
        if path == service.get_settings().AUDIT_ANCHOR_PATH:
            raise OSError(28, "simulated ENOSPC")
        return original_open(path, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(service.os, "open", no_space)
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.anchor_io", "info"))

    with get_sessionmaker()() as db:
        assert db.execute(text("SELECT count(*) FROM audit_log")).scalar_one() == 2
        assert db.execute(text("SELECT count(*) FROM audit_checkpoints")).scalar_one() == 0
    assert service.writer_status(window_s=0)["healthy"] is True  # no stale per-worker timer
    assert service.writer_status()["recent_anchor_failure"] is True
    ready = client.get("/health/ready")
    assert ready.status_code == 503 and ready.json()["checks"]["audit_writer"] is False
    # Disk available again: the next audited write resolves the leftover intent itself.
    service.record(service.AuditEvent("test.after_recovery", "info"))
    rep = _verify()
    assert rep.valid, rep.reason
    monkeypatch.setattr(service, "_stats", {**service._stats, "last_failure_ts": 0.0})
    assert client.get("/health/ready").status_code == 200


def test_commit_failure_after_fsync_creates_detectable_orphan(monkeypatch):
    """The opposite crash window is observable, not a hidden tail deletion."""
    from app.audit import service
    from app.db.session import get_sessionmaker

    _events(2)
    real_sessionmaker = get_sessionmaker()

    def fail_commit_session(**kw):
        db = real_sessionmaker(**kw)

        def fail_commit():
            raise RuntimeError("simulated DB commit failure after anchor fsync")

        db.commit = fail_commit
        return db

    with monkeypatch.context() as m:
        m.setattr(service, "get_sessionmaker", lambda: fail_commit_session)
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.commit_failure", "info"))

    report = _verify()
    assert not report.valid and "intent presente" in report.reason
    # A complete signed line without its commit is an ORPHAN: never auto-discarded.
    with pytest.raises(RuntimeError, match=r"Ancla de auditoría inconsistente.*\(orphan\)"):
        service.assert_anchor_ready_on_startup()


def test_invalid_base64_signature_in_anchor_does_not_crash_verifier():
    from app.core.config import get_settings
    _events(3)
    path = Path(get_settings().AUDIT_ANCHOR_PATH)
    entry = json.loads(path.read_text().strip())
    entry["signature"] = "%%%notbase64%%%"
    path.write_text(json.dumps(entry) + "\n")
    rep = _verify()
    assert not rep.valid and "firma inválida" in rep.reason


def test_residual_window_is_reported_not_hidden(admin_engine):
    """Rows newer than the last checkpoint are the documented residual window (RR-05)."""
    _events(5)  # checkpoint at 3; rows 4-5 unanchored
    rep = _verify()
    assert rep.valid and rep.unanchored_tail == 2


def test_verify_endpoint_exposes_key_and_counters(client, f):
    _events(4)
    aud = f.user("auditor")
    v = client.get("/api/v1/audit/verify", headers=f.auth(aud)).json()
    assert v["valid"] and v["checkpoints_verified"] >= 1 and v["signing_public_key"].startswith("-----BEGIN PUBLIC KEY")
