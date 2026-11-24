"""P1/P3 regression with REAL process deaths (os._exit in a child process) and several
concurrent worker processes sharing the database and the anchor volume."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import audit_events

CHILD = str(Path(__file__).with_name("_audit_child.py"))


@pytest.fixture(autouse=True)
def small_interval(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_CHECKPOINT_EVERY", 3)


def child(*args, check_exit=None, wait=True):
    env = {**os.environ, "AUDIT_CHECKPOINT_EVERY": "3"}
    if not wait:
        return subprocess.Popen([sys.executable, CHILD, *map(str, args)], env=env, stdout=subprocess.PIPE, text=True)
    p = subprocess.run([sys.executable, CHILD, *map(str, args)], env=env, capture_output=True, text=True, timeout=120)
    if check_exit is not None:
        assert p.returncode == check_exit, (p.returncode, p.stdout[-500:], p.stderr[-2000:])
    return p


def _anchor() -> Path:
    from app.core.config import get_settings
    return Path(get_settings().AUDIT_ANCHOR_PATH)


def _intent() -> Path:
    return Path(str(_anchor()) + ".intent")


def _quarantine() -> list[str]:
    q = _anchor().parent / "quarantine"
    return sorted(os.listdir(q)) if q.exists() else []


def _verify():
    from app.audit.service import verify_integrity
    return verify_integrity()


def _restart_and_write():
    """What a restarted worker does: startup guard, then serve audited requests."""
    from app.audit import service
    service._stats["evidence_scan"] = True
    service.assert_anchor_ready_on_startup()
    service.record(service.AuditEvent("crash.after_restart", "info"))


def _lines_equal_checkpoints(admin_engine):
    from sqlalchemy import text
    with admin_engine.connect() as c:
        n_cp = c.execute(text("SELECT count(*) FROM audit_checkpoints")).scalar_one()
    data = _anchor().read_bytes() if _anchor().exists() else b""
    return data.count(b"\n") == n_cp and (not data or data.endswith(b"\n"))


@pytest.mark.parametrize("point,expected_evidence", [
    ("after_intent", "aborted"),   # intent durable, nothing appended
    ("mid_append", "torn"),        # half a line on disk, process gone
    ("after_commit", None),        # committed, intent not removed
])
def test_crash_points_recover_automatically_on_restart(point, expected_evidence, admin_engine):
    child("seed", 5, check_exit=0)
    before = _anchor().read_bytes()
    child(point, check_exit=137)
    assert _intent().exists()
    _restart_and_write()
    assert not _intent().exists()
    q = _quarantine()
    if expected_evidence is None:
        assert q == []
        assert _anchor().read_bytes().startswith(before) and len(_anchor().read_bytes()) > len(before)
    else:
        assert len(q) == 1 and q[0].startswith(expected_evidence + "-")
        etype = {"aborted": "audit.anchor_write_aborted", "torn": "audit.anchor_torn_repaired"}[expected_evidence]
        assert [e["details"]["evidence"] for e in audit_events(admin_engine, etype)] == q
    rep = _verify()
    assert rep.valid, rep.reason
    assert _lines_equal_checkpoints(admin_engine)


def test_crash_after_anchor_fsync_is_an_orphan_that_needs_the_operator(admin_engine):
    from app.audit import reconcile
    child("seed", 5, check_exit=0)
    child("after_anchor_fsync", check_exit=137)
    with pytest.raises(RuntimeError, match=r"\(orphan\)"):
        _restart_and_write()
    res = reconcile.quarantine_orphan("op", "INC-10", confirm=True)
    assert res["intent_corroborated"]
    _restart_and_write()
    assert _verify().valid and len(audit_events(admin_engine, "audit.anchor_orphan_quarantined")) == 1


def test_crash_inside_torn_repair_after_quarantine_is_resumed(admin_engine):
    child("seed", 5, check_exit=0)
    child("torn_state", check_exit=0)
    assert _intent().exists() and not _anchor().read_bytes().endswith(b"\n")
    child("repair_after_quarantine", check_exit=137)
    assert not _intent().exists()  # moved to quarantine, fragment still there
    assert not _anchor().read_bytes().endswith(b"\n")
    _restart_and_write()
    q = _quarantine()
    assert len(q) == 1 and q[0].startswith("torn-")
    assert [e["details"]["evidence"] for e in audit_events(admin_engine, "audit.anchor_torn_repaired")] == q
    assert _verify().valid and _lines_equal_checkpoints(admin_engine)


def test_crash_before_recovery_is_logged_still_gets_logged(admin_engine):
    child("seed", 5, check_exit=0)
    child("torn_state", check_exit=0)
    child("repair_before_log", check_exit=137)
    assert audit_events(admin_engine, "audit.anchor_torn_repaired") == []
    _restart_and_write()
    assert len(audit_events(admin_engine, "audit.anchor_torn_repaired")) == 1
    _restart_and_write()  # idempotent: never logged twice
    assert len(audit_events(admin_engine, "audit.anchor_torn_repaired")) == 1
    assert _verify().valid


@pytest.mark.parametrize("point", ["reconcile_before_apply", "reconcile_after_apply"])
def test_crash_during_reconcile(point, admin_engine):
    from app.audit import reconcile
    child("seed", 2, check_exit=0)
    child("orphan_state", check_exit=0)
    original = _anchor().read_bytes()
    child(point, check_exit=137)
    evid = [n for n in _quarantine() if n.startswith("reconcile-")]
    assert len(evid) == 1
    assert (_anchor().parent / "quarantine" / evid[0] / "anchor.original.jsonl").read_bytes() == original
    if point == "reconcile_before_apply":
        assert _anchor().read_bytes() == original  # still an orphan: rerun the tool
        with pytest.raises(RuntimeError, match=r"\(orphan\)"):
            _restart_and_write()
        res = reconcile.quarantine_orphan("op", "INC-CRASH", confirm=True)
        assert res["evidence"] == evid[0]  # prepared directory reused, not duplicated
    _restart_and_write()
    ev = audit_events(admin_engine, "audit.anchor_orphan_quarantined")
    assert len(ev) == 1 and ev[0]["details"]["evidence"] == evid[0]
    assert _verify().valid


def test_multiple_worker_processes_converge_after_a_torn_write(admin_engine):
    procs = [child("worker", w, 25, 6 if w == 0 else -1, wait=False) for w in range(3)]
    outs = [json.loads(p.communicate(timeout=180)[0].strip().splitlines()[-1]) for p in procs]
    assert all(p.returncode == 0 for p in procs)
    rows = audit_events(admin_engine)
    crash_rows = [r for r in rows if r["event_type"] == "crash.event"]
    assert len(crash_rows) == sum(o["ok"] for o in outs)  # nothing acknowledged was lost
    q = _quarantine()
    assert len(q) == 1 and q[0].startswith("torn-")
    assert len(audit_events(admin_engine, "audit.anchor_torn_repaired")) == 1
    assert sum(o["failed"] for o in outs) == 1  # only the injected write failed
    rep = _verify()
    assert rep.valid, rep.reason
    assert _lines_equal_checkpoints(admin_engine)


def test_concurrent_startups_recover_once(admin_engine):
    child("seed", 5, check_exit=0)
    child("torn_state", check_exit=0)
    procs = [child("startup", wait=False) for _ in range(3)]
    for p in procs:
        p.communicate(timeout=120)
    assert all(p.returncode == 0 for p in procs)
    assert len(audit_events(admin_engine, "audit.anchor_torn_repaired")) == 1
    assert len(_quarantine()) == 1 and _verify().valid


def test_readiness_reflects_another_workers_leftover_intent(client, monkeypatch):
    """Readiness must come from the SHARED state: this worker had no failure of its own,
    yet another worker died mid-checkpoint. 503 until repaired and verified."""
    from app.audit import service
    child("seed", 5, check_exit=0)
    child("after_intent", check_exit=137)
    monkeypatch.setattr(service, "_stats", {**service._stats, "last_failure_ts": 0.0, "last_anchor_failure_ts": 0.0})
    r = client.get("/health/ready")
    assert r.status_code == 503 and r.json()["checks"]["audit_writer"] is False
    service.record(service.AuditEvent("crash.after", "info"))
    assert client.get("/health/ready").status_code == 200
