"""P4 regression: the per-write anchor guard is O(1) in the anchor size (bounded tail
read, one JSON parse, one signature check) while full verification still inspects
every line. Structural assertions (bytes read / lines parsed), not wall-clock timings."""
import base64
import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text


@pytest.fixture(autouse=True)
def interval(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_CHECKPOINT_EVERY", 10)


def seed(admin_engine, n):
    """Consistent chain + signed checkpoints + anchor (fast, built with the app's primitives)."""
    from app.audit import service
    prev, prev_cp, t0 = service.GENESIS, service.GENESIS, datetime(2026, 11, 1, tzinfo=timezone.utc)
    rows, cps, lines = [], [], []
    for i in range(1, n + 1):
        ev = service.AuditEvent("seed.event", "info", reason=f"s{i}")
        at = t0 + timedelta(milliseconds=i)
        h = service.compute_hash(prev, service._fields(at, ev, {}))
        rows.append({"o": at, "r": ev.reason, "p": prev, "h": h})
        prev = h
        if i % 10 == 0:
            ca, kid = (at + timedelta(microseconds=1)).isoformat(), service.key_id()
            sig = base64.b64encode(service._signing_key().sign(service._checkpoint_payload(i, h, prev_cp, ca, kid))).decode()
            cps.append({"l": i, "h": h, "p": prev_cp, "c": ca, "k": kid, "s": sig})
            lines.append(service._canonical({"checkpoint_id": len(cps), "last_audit_id": i, "last_row_hash": h,
                                             "prev_checkpoint_hash": prev_cp, "created_at": ca, "key_id": kid,
                                             "signature": sig}) + "\n")
            prev_cp = service._cp_hash(sig)
    with admin_engine.begin() as c:
        c.execute(text("INSERT INTO audit_log (occurred_at,event_type,outcome,reason,details,prev_hash,row_hash) "
                       "VALUES (:o,'seed.event','info',:r,'{}'::jsonb,:p,:h)"), rows)
        c.execute(text("INSERT INTO audit_checkpoints (last_audit_id,last_row_hash,prev_checkpoint_hash,"
                       "created_at_text,key_id,signature) VALUES (:l,:h,:p,:c,:k,:s)"), cps)
    from app.core.config import get_settings
    with open(get_settings().AUDIT_ANCHOR_PATH, "w") as fh:
        fh.writelines(lines)


def _measure(monkeypatch, fn):
    from app.audit import anchor, service
    stats = {"pread_bytes": 0, "json_loads": 0, "file_reads": 0}
    real_pread, real_loads = os.pread, json.loads

    def pread(fd, n, off):
        data = real_pread(fd, n, off)
        stats["pread_bytes"] += len(data)
        return data

    def loads(s, *a, **k):
        stats["json_loads"] += 1
        return real_loads(s, *a, **k)

    real_count = anchor.count_lines

    def count(*a, **k):
        stats["file_reads"] += 1
        return real_count(*a, **k)

    with monkeypatch.context() as m:
        m.setattr(os, "pread", pread)
        m.setattr(service.json, "loads", loads)
        m.setattr(anchor, "count_lines", count)
        fn()
    return stats


def test_non_checkpoint_write_cost_does_not_grow_with_the_anchor(monkeypatch, admin_engine):
    from app.audit import service
    seed(admin_engine, 20_000)  # 2 000 anchor lines (~0.8 MB)
    size = os.path.getsize(service.get_settings().AUDIT_ANCHOR_PATH)
    st = _measure(monkeypatch, lambda: service.record(service.AuditEvent("t.write", "info")))
    assert st["json_loads"] <= 1, st          # only the last line is parsed
    assert st["pread_bytes"] <= 16 * 1024, st  # bounded tail read, not the file
    assert st["file_reads"] == 0, st          # no full-file pass on ordinary writes
    assert size > 500_000


def test_checkpoint_write_counts_lines_but_parses_only_the_tail(monkeypatch, admin_engine):
    from app.audit import service
    seed(admin_engine, 20_000)
    for i in range(9):
        service.record(service.AuditEvent("t.fill", "info", reason=str(i)))
    st = _measure(monkeypatch, lambda: service.record(service.AuditEvent("t.cp", "info")))
    assert st["file_reads"] == 1 and st["json_loads"] <= 2, st
    assert service.verify_integrity().checkpoints_verified == 2001


def test_full_verification_still_detects_corruption_in_the_middle(admin_engine):
    """The cheap write guard does not replace verification: a forged middle line that
    the tail check cannot see is still caught by verify_integrity and at startup."""
    from app.audit import service
    seed(admin_engine, 2_000)
    path = service.get_settings().AUDIT_ANCHOR_PATH
    lines = open(path, "rb").read().splitlines(keepends=True)
    e = json.loads(lines[100])
    e["last_row_hash"] = "f" * 64
    lines[100] = (service._canonical(e) + "\n").encode()
    open(path, "wb").write(b"".join(lines))
    service.record(service.AuditEvent("t.write", "info"))  # tail still matches: write accepted
    rep = service.verify_integrity()
    assert not rep.valid and "firma inválida" in rep.reason
    with pytest.raises(RuntimeError, match="inconsistente"):
        service.assert_anchor_ready_on_startup()
