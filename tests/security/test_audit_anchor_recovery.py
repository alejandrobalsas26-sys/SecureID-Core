"""P1/P3 regression: every failure point of the anchor write, automatic repair only where
no signed checkpoint can be lost, evidence preservation, and operator reconciliation of
orphans (docs/security-hardening/05-anchor-recovery.md)."""
import errno
import json
import os
from pathlib import Path

import pytest
from sqlalchemy import text

from tests.conftest import audit_events


@pytest.fixture(autouse=True)
def small_interval(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_CHECKPOINT_EVERY", 3)


def _anchor() -> Path:
    from app.core.config import get_settings
    return Path(get_settings().AUDIT_ANCHOR_PATH)


def _intent() -> Path:
    return Path(str(_anchor()) + ".intent")


def _quarantine() -> list[str]:
    q = _anchor().parent / "quarantine"
    return sorted(os.listdir(q)) if q.exists() else []


def _events(n, tag="e"):
    from app.audit.service import AuditEvent, record
    for i in range(n):
        record(AuditEvent("test.event", "info", reason=f"{tag}{i}"))


def _verify():
    from app.audit.service import verify_integrity
    return verify_integrity()


def _fd_path(fd):
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return ""


def _one_shot(m, target_name, wrapper):
    """Patch os.<target_name> once for the anchor file descriptor only."""
    real = getattr(os, target_name)
    state = {"armed": True}

    def patched(fd, *a):
        if state["armed"] and _fd_path(fd) == str(_anchor()):
            state["armed"] = False
            return wrapper(real, fd, *a)
        return real(fd, *a)

    m.setattr(os, target_name, patched)
    return state


def _healthy(client, monkeypatch):
    from app.audit import service
    monkeypatch.setattr(service, "_stats", {**service._stats, "last_failure_ts": 0.0})
    return client.get("/health/ready").status_code == 200


# ------------------------------------------------------- failure points ---
def test_enospc_mid_write_is_truncated_back_to_base_and_recovered(monkeypatch, client, admin_engine):
    from app.audit import service
    _events(5)  # 1 checkpoint, next one on the 6th event
    before = _anchor().read_bytes()

    def torn(real, fd, data):
        real(fd, bytes(data)[: len(data) // 2])
        raise OSError(errno.ENOSPC, "No space left on device")

    with monkeypatch.context() as m:
        _one_shot(m, "write", torn)
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.trigger", "info"))

    assert _anchor().read_bytes() == before  # torn bytes removed in-process
    assert _intent().exists()  # record of the failed attempt
    rep = _verify()
    assert not rep.valid and "intent presente" in rep.reason
    assert client.get("/health/ready").status_code == 503

    service.record(service.AuditEvent("test.after", "info"))  # space is back
    assert not _intent().exists()
    q = _quarantine()
    assert len(q) == 1 and q[0].startswith("aborted-") and q[0].endswith("-f0.intent.json")
    ev = audit_events(admin_engine, "audit.anchor_write_aborted")
    assert len(ev) == 1 and ev[0]["details"]["evidence"] == q[0]
    rep = _verify()
    assert rep.valid, rep.reason
    assert _healthy(client, monkeypatch)


def test_torn_fragment_with_failed_rollback_is_repaired_with_evidence(monkeypatch, admin_engine):
    from app.audit import service
    _events(5)
    before = _anchor().read_bytes()

    def torn(real, fd, data):
        real(fd, bytes(data)[:57])
        raise OSError(errno.ENOSPC, "No space left on device")

    def cannot_truncate(real, fd, *a):
        raise OSError(errno.EIO, "I/O error")

    with monkeypatch.context() as m:
        _one_shot(m, "write", torn)
        _one_shot(m, "ftruncate", cannot_truncate)
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.trigger", "info"))
    torn_bytes = _anchor().read_bytes()
    assert len(torn_bytes) == len(before) + 57 and _intent().exists()
    with pytest.raises(service.AuditWriteError):  # truncation still failing: stays fail-closed
        with monkeypatch.context() as m:
            _one_shot(m, "ftruncate", cannot_truncate)
            service.record(service.AuditEvent("test.still_broken", "info"))
    assert _anchor().read_bytes() == torn_bytes  # never appended on top of a fragment

    service.record(service.AuditEvent("test.after", "info"))
    q = _quarantine()
    assert len(q) == 1 and q[0].startswith("torn-") and q[0].endswith("-f57.intent.json")
    # Forensics: the removed fragment is exactly the first 57 bytes of the quarantined line.
    intent = json.loads((_anchor().parent / "quarantine" / q[0]).read_bytes())
    from app.audit import anchor
    assert anchor.line_of(intent["entry"])[:57] == torn_bytes[len(before):]
    ev = audit_events(admin_engine, "audit.anchor_torn_repaired")
    assert len(ev) == 1 and ev[0]["details"]["fragment_len"] == 57 and ev[0]["details"]["evidence"] == q[0]
    assert _verify().valid


def test_fsync_failure_discards_uncertain_bytes(monkeypatch):
    from app.audit import service
    _events(5)
    before = _anchor().read_bytes()

    def eio(real, fd):
        raise OSError(errno.EIO, "fsync failed")

    with monkeypatch.context() as m:
        _one_shot(m, "fsync", eio)
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.trigger", "info"))
    assert _anchor().read_bytes() == before and _intent().exists()
    service.record(service.AuditEvent("test.after", "info"))
    assert _verify().valid


def test_intent_write_failure_leaves_anchor_untouched(monkeypatch, admin_engine):
    from app.audit import service
    _events(5)
    before = _anchor().read_bytes()
    real = os.write

    def full(fd, data):
        if _fd_path(fd).endswith(".intent.tmp"):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(fd, data)

    with monkeypatch.context() as m:
        m.setattr(os, "write", full)
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.trigger", "info"))
    assert _anchor().read_bytes() == before
    assert not _intent().exists() and not Path(str(_intent()) + ".tmp").exists()
    service.record(service.AuditEvent("test.after", "info"))
    assert audit_events(admin_engine, "audit.anchor_write_aborted") == []
    assert _verify().valid


def test_commit_reported_failed_but_durable_is_confirmed_not_orphaned(monkeypatch, admin_engine):
    """Connection lost AFTER the server committed: the next lock holder sees the
    checkpoint in the DB and only clears the intent."""
    from app.audit import service
    _events(2)
    real_sm = service.get_sessionmaker()

    def lying_commit_session(**kw):
        db = real_sm(**kw)
        real_commit = db.commit

        def commit():
            real_commit()
            raise RuntimeError("connection reset after COMMIT")

        db.commit = commit
        return db

    with monkeypatch.context() as m:
        m.setattr(service, "get_sessionmaker", lambda: lying_commit_session)
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.trigger", "info"))
    assert _intent().exists()
    service.record(service.AuditEvent("test.after", "info"))
    assert not _intent().exists() and _quarantine() == []
    rep = _verify()
    assert rep.valid and rep.checkpoints_verified == 1


# ------------------------------------------------ refusals (fail closed) ---
def _make_orphan(monkeypatch):
    from app.audit import service
    _events(2)
    real_sm = service.get_sessionmaker()

    def failing(**kw):
        db = real_sm(**kw)

        def commit():
            raise RuntimeError("simulated commit failure after anchor fsync")

        db.commit = commit
        return db

    with monkeypatch.context() as m:
        m.setattr(service, "get_sessionmaker", lambda: failing)
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.trigger", "info"))


def test_orphan_is_never_discarded_automatically(monkeypatch, client):
    from app.audit import service
    _make_orphan(monkeypatch)
    snapshot = _anchor().read_bytes()
    for _ in range(3):
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.more", "info"))
    with pytest.raises(RuntimeError, match=r"\(orphan\)"):
        service.assert_anchor_ready_on_startup()
    assert _anchor().read_bytes() == snapshot and _intent().exists() and _quarantine() == []
    assert client.get("/health/ready").status_code == 503


@pytest.mark.parametrize("tamper", ["shorter_than_base", "foreign_bytes", "forged_entry", "prev_line_changed"])
def test_tampered_state_is_not_repaired(monkeypatch, tamper):
    from app.audit import service
    _events(5)

    def torn(real, fd, data):
        real(fd, bytes(data)[:40])
        raise OSError(errno.ENOSPC, "full")

    with monkeypatch.context() as m:
        _one_shot(m, "write", torn)
        _one_shot(m, "ftruncate", lambda real, fd, *a: (_ for _ in ()).throw(OSError(errno.EIO, "x")))
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.trigger", "info"))
    a, intent = _anchor(), json.loads(_intent().read_bytes())
    if tamper == "shorter_than_base":
        a.write_bytes(a.read_bytes()[: intent["base_size"] - 10])
    elif tamper == "foreign_bytes":
        a.write_bytes(a.read_bytes()[: intent["base_size"]] + b'{"x":1')
    elif tamper == "forged_entry":
        intent["entry"]["last_audit_id"] += 1
        from app.audit.anchor import line_of, sha256
        intent["line_sha256"] = sha256(line_of(intent["entry"]))
        _intent().write_text(json.dumps(intent))
    elif tamper == "prev_line_changed":
        data = bytearray(a.read_bytes())
        data[intent["base_size"] - 5] ^= 0x01
        a.write_bytes(bytes(data))
    frozen = (a.read_bytes(), _intent().read_bytes())
    with pytest.raises(service.AuditWriteError, match="inconsistent"):
        service.record(service.AuditEvent("test.after", "info"))
    assert (a.read_bytes(), _intent().read_bytes()) == frozen and _quarantine() == []


def test_fragment_without_intent_is_not_trusted(monkeypatch):
    from app.audit import service
    _events(3)
    with open(_anchor(), "ab") as fh:
        fh.write(b'{"checkpoint_id":2,"last_au')
    frozen = _anchor().read_bytes()
    with pytest.raises(service.AuditWriteError):
        service.record(service.AuditEvent("test.after", "info"))
    assert _anchor().read_bytes() == frozen
    assert not _verify().valid


# ------------------------------------------------------------- reconcile ---
def test_reconcile_orphan_preserves_evidence_and_logs_it(monkeypatch, admin_engine, client):
    from app.audit import reconcile, service
    _make_orphan(monkeypatch)
    original = _anchor().read_bytes()
    original_intent = _intent().read_bytes()

    with pytest.raises(reconcile.ReconcileRefused, match="obligatorios"):
        reconcile.quarantine_orphan("", "", confirm=True)
    dry = reconcile.quarantine_orphan("lab-operator", "INC-001")
    assert dry["dry_run"] and _anchor().read_bytes() == original and _intent().exists()
    st = reconcile.status()
    assert st["intent"]["kind"] == "orphan"

    res = reconcile.quarantine_orphan("lab-operator", "INC-001", confirm=True)
    ev_dir = _anchor().parent / "quarantine" / res["evidence"]
    assert (ev_dir / "anchor.original.jsonl").read_bytes() == original
    assert (ev_dir / "intent.json").read_bytes() == original_intent
    manifest = json.loads((ev_dir / "manifest.json").read_bytes())
    assert manifest["status"] == "applied" and manifest["intent_corroborated"] is True
    assert not _intent().exists()
    ev = audit_events(admin_engine, "audit.anchor_orphan_quarantined")
    assert len(ev) == 1 and ev[0]["details"]["operator"] == "lab-operator" and ev[0]["details"]["ticket"] == "INC-001"
    assert ev[0]["details"]["evidence"] == res["evidence"]
    assert _verify().valid
    service.assert_anchor_ready_on_startup()
    _events(4, "post")
    assert _verify().valid
    assert len(audit_events(admin_engine, "audit.anchor_orphan_quarantined")) == 1  # logged once


def test_reconcile_refuses_when_commit_is_proven(admin_engine):
    """Checkpoint deleted by a DB-level attacker after commit: the anchored row exists.
    That is an incident, never an orphan to tidy up."""
    from app.audit import reconcile, service
    _events(3)
    with admin_engine.begin() as c:
        c.execute(text("ALTER TABLE audit_checkpoints DISABLE TRIGGER USER"))
        c.execute(text("DELETE FROM audit_checkpoints"))
        c.execute(text("ALTER TABLE audit_checkpoints ENABLE TRIGGER USER"))
    frozen = _anchor().read_bytes()
    with pytest.raises(service.AuditWriteError):
        service.record(service.AuditEvent("test.after", "info"))
    with pytest.raises(reconcile.ReconcileRefused, match="intent"):
        reconcile.quarantine_orphan("op", "INC-2", confirm=True)
    with pytest.raises(reconcile.ReconcileRefused, match="EXISTE"):
        reconcile.quarantine_orphan("op", "INC-2", allow_without_intent=True, confirm=True)
    assert _anchor().read_bytes() == frozen and _quarantine() == []


def test_reconcile_refuses_states_that_are_not_orphans(monkeypatch):
    from app.audit import reconcile
    _events(3)
    with pytest.raises(reconcile.ReconcileRefused):
        reconcile.quarantine_orphan("op", "T", allow_without_intent=True, confirm=True)
    assert _verify().valid


def test_swapped_last_line_is_rejected_by_the_write_guard(admin_engine):
    """Same line count, valid signature, but not the DB head (a replayed older line):
    ordinary writes must fail closed, not only the next checkpoint or full verification."""
    from app.audit import service
    _events(6)
    lines = _anchor().read_bytes().splitlines(keepends=True)
    _anchor().write_bytes(lines[0] + lines[0])
    with pytest.raises(service.AuditWriteError, match="no coincide con el último checkpoint"):
        service.record(service.AuditEvent("test.after", "info"))  # 7th event: no checkpoint due


def test_post_commit_intent_removal_never_races_another_writer(monkeypatch):
    """The committing writer removes its intent while still holding the lock; otherwise
    its unlink could delete the NEXT writer's in-flight intent (lost crash evidence)."""
    import threading
    from app.audit import anchor, service
    _events(2)  # A's write is the 3rd ⇒ checkpoint; B's 6th ⇒ checkpoint
    real_clear, real_fsync = anchor.clear_intent, os.fsync
    b_intent_written, seen = threading.Event(), {}

    def slow_clear():
        if threading.current_thread().name == "A":
            b_intent_written.wait(1.0)  # correct code: B cannot get here first
        real_clear()

    def watch_fsync(fd):
        real_fsync(fd)
        if threading.current_thread().name == "B" and _fd_path(fd) == str(_anchor()):
            b_intent_written.set()
            import time
            time.sleep(0.3)  # give A's unlink a chance to hit B's intent
            seen["b_intent_during_append"] = _intent().exists()

    monkeypatch.setattr(anchor, "clear_intent", slow_clear)
    monkeypatch.setattr(os, "fsync", watch_fsync)
    a = threading.Thread(name="A", target=lambda: service.record(service.AuditEvent("test.a", "info")))
    a.start()
    import time
    time.sleep(0.2)

    def b_body():
        _events(3, "b")

    b = threading.Thread(name="B", target=b_body)
    b.start()
    a.join()
    b.join()
    assert seen.get("b_intent_during_append") is True
    assert _verify().valid


def test_planted_symlinks_are_never_followed(tmp_path):
    from app.audit import service
    victim = tmp_path / "victim.txt"
    victim.write_text("IMPORTANT\n")
    _events(2)
    os.symlink(victim, str(_intent()) + ".tmp")  # next write is a checkpoint ⇒ intent temp file
    service.record(service.AuditEvent("test.cp", "info"))
    assert victim.read_text() == "IMPORTANT\n"
    assert _verify().valid
    # anchor itself replaced by a link to another file: tampering ⇒ fail closed, victim untouched
    real = _anchor().read_bytes()
    _anchor().unlink()
    victim.write_bytes(real)
    os.symlink(victim, _anchor())
    with pytest.raises(service.AuditWriteError):
        service.record(service.AuditEvent("test.after", "info"))
    assert victim.read_bytes() == real
    with pytest.raises((RuntimeError, OSError, Exception)):
        service.assert_anchor_ready_on_startup()


def test_oversized_tail_garbage_is_rejected_without_buffering_it(monkeypatch):
    from app.audit import anchor, service
    _events(5)

    def torn(real, fd, data):
        real(fd, bytes(data)[:20])
        raise OSError(errno.ENOSPC, "full")

    with monkeypatch.context() as m:
        _one_shot(m, "write", torn)
        _one_shot(m, "ftruncate", lambda real, fd, *a: (_ for _ in ()).throw(OSError(errno.EIO, "x")))
        with pytest.raises(service.AuditWriteError):
            service.record(service.AuditEvent("test.trigger", "info"))
    with open(_anchor(), "ab") as fh:  # 8 MB of garbage appended after the fragment
        fh.write(b"A" * (8 << 20))
    reads = []
    real_read = anchor.read_range
    monkeypatch.setattr(anchor, "read_range", lambda s, e, p=None: reads.append(e - s) or real_read(s, e, p))
    with pytest.raises(service.AuditWriteError, match="inconsistent"):
        service.record(service.AuditEvent("test.after", "info"))
    assert max(reads, default=0) < anchor.MAX_LINE
    assert anchor.last_line_before(anchor.current_size()) == (None, -1)


def test_forged_quarantine_evidence_is_not_logged(admin_engine):
    from app.audit import service
    _events(3)
    q = _anchor().parent / "quarantine"
    q.mkdir()
    (q / "torn-20261124T000000Z-deadbeef-b0-f10.intent.json").write_text(json.dumps(
        {"v": 1, "base_size": 0, "line_sha256": "x", "entry": {"signature": "forged"}}))
    service.flush_recovery_evidence()
    service.record(service.AuditEvent("test.after", "info"))
    assert audit_events(admin_engine, "audit.anchor_torn_repaired") == []
