"""F-03 (VM audit): authenticated anchor backup and fail-closed restoration.

1 valid backup · 2 anchor volume loss · 3 restore from a matching backup · 4 startup OK ·
5 integrity VALID · 6 invalid backups rejected (no change to the active anchor) ·
7 stale backups rejected (explicit --accept-db-tail re-anchors only signed, chained DB
checkpoints) · 8 interrupted restoration resumed/completed."""
import base64
import json
import shutil
from pathlib import Path

import pytest
from sqlalchemy import text

from tests.conftest import audit_events


@pytest.fixture(autouse=True)
def small_interval(monkeypatch, tmp_path):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "AUDIT_CHECKPOINT_EVERY", 3)
    monkeypatch.setattr(get_settings(), "AUDIT_BACKUP_DIR", str(tmp_path / "backups"))


def _anchor() -> Path:
    from app.core.config import get_settings
    return Path(get_settings().AUDIT_ANCHOR_PATH)


def _events(n, tag="e"):
    from app.audit.service import AuditEvent, record
    for i in range(n):
        record(AuditEvent("test.event", "info", reason=f"{tag}{i}"))


def _verify():
    from app.audit.service import verify_integrity
    return verify_integrity()


def _backup():
    from app.audit.backup import backup_anchor
    return backup_anchor("ops-ana", "INC-42")


def _restore(name, **kw):
    from app.audit.backup import restore_anchor
    return restore_anchor(name, "ops-ana", "INC-42", **{"confirm": True, **kw})


def _lose_anchor():
    """Simulated loss of the whole anchor volume content (file, intent, quarantine)."""
    d = _anchor().parent
    for p in d.iterdir():
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()


def _sha(p: Path) -> str:
    import hashlib
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else "absent"


# ------------------------------------------------------------- 1..5 ---
def test_backup_loss_restore_startup_and_verify(admin_engine):
    from app.audit.backup import load_backup
    from app.audit.service import assert_anchor_ready_on_startup
    _events(7)
    b = _backup()
    m, data, entries = load_backup(b["backup"])
    n_cp = _count(admin_engine, "audit_checkpoints")
    assert m["lines"] == len(entries) == n_cp and data == _anchor().read_bytes()
    assert audit_events(admin_engine, "audit.anchor_backup_started")
    original = _anchor().read_bytes()

    _lose_anchor()
    assert not _verify().valid
    with pytest.raises(RuntimeError, match="Ancla de auditoría inconsistente"):
        assert_anchor_ready_on_startup()

    plan = _restore(b["backup"], confirm=False)
    assert plan["dry_run"] is True and not _anchor().exists()
    out = _restore(b["backup"])
    assert out["dry_run"] is False and out["state"] == "match"
    assert _anchor().read_bytes()[:len(original)] == original  # (+ lines of later checkpoints, if any)
    assert_anchor_ready_on_startup()
    rep = _verify()
    assert rep.valid, rep.reason
    ev = audit_events(admin_engine, "audit.anchor_restored")
    assert ev and ev[0]["details"]["operator"] == "ops-ana" and ev[0]["details"]["ticket"] == "INC-42"
    evdir = _anchor().parent / "quarantine" / out["evidence"]
    assert (evdir / "anchor.before.jsonl").exists() and json.loads((evdir / "manifest.json").read_text())["status"] == "applied"


def _count(engine, table):
    with engine.connect() as c:
        return c.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()


def test_restore_refused_when_active_anchor_is_healthy():
    from app.audit.backup import BackupRefused
    _events(4)
    b = _backup()
    with pytest.raises(BackupRefused, match="ya es válida"):
        _restore(b["backup"])


def test_backup_refused_on_inconsistent_active_anchor():
    from app.audit.backup import BackupRefused
    _events(6)
    data = _anchor().read_bytes()
    _anchor().write_bytes(data.split(b"\n")[0] + b"\n")  # truncated anchor
    with pytest.raises(BackupRefused):
        _backup()


# ---------------------------------------------------------------- 6 ---
def _tamper(path: Path, fn):
    path.chmod(0o640)
    path.write_bytes(fn(path.read_bytes()))


@pytest.mark.parametrize("case,match", [
    ("manifest_field", "no auténtico"),
    ("anchor_byte", "corrupto"),
    ("truncated", "corrupto o incompleto"),
    ("missing_file", "incompleto"),
    ("missing_manifest", "incompleto"),
    ("foreign_key", "otra clave"),
])
def test_invalid_backups_rejected_without_touching_active_anchor(case, match):
    from app.audit.backup import BackupRefused
    from app.core.config import get_settings
    _events(7)
    b = Path(_backup()["path"])
    if case == "manifest_field":
        _tamper(b / "manifest.json", lambda d: d.replace(b'"operator":"ops-ana"', b'"operator":"mallory"'))
    elif case == "anchor_byte":
        _tamper(b / "audit-anchors.jsonl", lambda d: d[:40] + (b"A" if d[40:41] != b"A" else b"B") + d[41:])
    elif case == "truncated":
        _tamper(b / "audit-anchors.jsonl", lambda d: d[: d.rstrip(b"\n").rfind(b"\n") + 1])
    elif case == "missing_file":
        (b / "audit-anchors.jsonl").unlink()
    elif case == "missing_manifest":
        (b / "manifest.json").unlink()
    elif case == "foreign_key":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from app.audit import backup as bk
        m = json.loads((b / "manifest.json").read_text())
        other = Ed25519PrivateKey.generate()
        m["key_id"] = "0123456789abcdef"
        m.pop("manifest_signature")
        m["manifest_signature"] = base64.b64encode(other.sign(bk._manifest_payload(m))).decode()
        _tamper(b / "manifest.json", lambda d: json.dumps(m).encode())
    _lose_anchor()
    before = _sha(_anchor())
    with pytest.raises(BackupRefused, match=match):
        _restore(b.name)
    assert _sha(_anchor()) == before  # nothing changed
    assert not (Path(get_settings().AUDIT_ANCHOR_PATH).parent / "quarantine").exists()


def test_backup_ahead_of_database_is_incompatible(admin_engine):
    """DB superuser deleted the newest checkpoint: the backup proves it; restore refuses."""
    from app.audit.backup import BackupRefused
    _events(9)
    b = _backup()
    with admin_engine.begin() as c:
        c.execute(text("ALTER TABLE audit_checkpoints DISABLE TRIGGER USER"))
        c.execute(text("DELETE FROM audit_checkpoints WHERE id = (SELECT max(id) FROM audit_checkpoints)"))
        c.execute(text("ALTER TABLE audit_checkpoints ENABLE TRIGGER USER"))
    _lose_anchor()
    with pytest.raises(BackupRefused, match="incompatible"):
        _restore(b["backup"])
    assert not _anchor().exists()


# ---------------------------------------------------------------- 7 ---
def test_stale_backup_rejected_unless_db_tail_explicitly_accepted(admin_engine):
    from app.audit.backup import BackupRefused
    _events(4)
    b = _backup()
    _events(9, "later")  # 3 more checkpoints after the backup
    _lose_anchor()
    with pytest.raises(BackupRefused, match="obsoleto"):
        _restore(b["backup"])
    assert not _anchor().exists()
    out = _restore(b["backup"], accept_db_tail=True)
    assert out["state"] == "stale" and out["reanchored_from_db"]["count"] >= 3
    assert _verify().valid
    ev = audit_events(admin_engine, "audit.anchor_restored")[-1]
    assert json.loads(ev["details"]["reanchored_from_db"])["count"] == out["reanchored_from_db"]["count"]


def test_db_tail_with_forged_checkpoint_is_not_reanchored(admin_engine):
    from app.audit.backup import BackupRefused
    _events(4)
    b = _backup()
    _events(3, "later")
    with admin_engine.begin() as c:
        c.execute(text("ALTER TABLE audit_checkpoints DISABLE TRIGGER USER"))
        c.execute(text("UPDATE audit_checkpoints SET last_row_hash = repeat('0', 64) "
                       "WHERE id = (SELECT max(id) FROM audit_checkpoints)"))
        c.execute(text("ALTER TABLE audit_checkpoints ENABLE TRIGGER USER"))
    _lose_anchor()
    with pytest.raises(BackupRefused, match="no está firmado/encadenado"):
        _restore(b["backup"], accept_db_tail=True)
    assert not _anchor().exists()


# ---------------------------------------------------------------- 8 ---
def test_interrupted_before_replacement_is_resumed(monkeypatch, admin_engine):
    from app.audit import reconcile
    _events(7)
    b = _backup()
    _lose_anchor()
    real = reconcile._write_atomic

    def crash_on_anchor(path, data):
        if path == str(_anchor()):
            raise OSError(5, "simulated crash before rename")
        return real(path, data)

    monkeypatch.setattr(reconcile, "_write_atomic", crash_on_anchor)
    with pytest.raises(OSError):
        _restore(b["backup"])
    assert not _anchor().exists()
    q = _anchor().parent / "quarantine"
    prepared = [d for d in q.iterdir() if json.loads((d / "manifest.json").read_text())["status"] == "prepared"]
    assert len(prepared) == 1
    monkeypatch.setattr(reconcile, "_write_atomic", real)
    out = _restore(b["backup"])
    assert out["resumed"] is True and out["evidence"] == prepared[0].name
    assert _verify().valid and audit_events(admin_engine, "audit.anchor_restored")


def test_interrupted_after_replacement_is_completed(monkeypatch, admin_engine):
    from app.audit import reconcile
    _events(7)
    b = _backup()
    _lose_anchor()
    real = reconcile._write_atomic

    def crash_on_final_manifest(path, data):
        if path.endswith("manifest.json") and b'"status":"applied"' in data:
            raise OSError(5, "simulated crash after rename")
        return real(path, data)

    monkeypatch.setattr(reconcile, "_write_atomic", crash_on_final_manifest)
    with pytest.raises(OSError):
        _restore(b["backup"])
    assert _anchor().exists()  # replacement happened
    monkeypatch.setattr(reconcile, "_write_atomic", real)
    out = _restore(b["backup"])
    assert out.get("completed_after_interruption") is True
    ev = audit_events(admin_engine, "audit.anchor_restored")
    assert ev and ev[-1]["details"]["completed_after_interruption"] is True
    assert _verify().valid


def test_list_backups_reports_validity():
    from app.audit.backup import list_backups
    _events(4)
    good = _backup()["backup"]
    bad = Path(_backup()["path"])
    _tamper(bad / "audit-anchors.jsonl", lambda d: d + b"x")
    res = {r["backup"]: r for r in list_backups()}
    assert res[good]["valid"] is True and res[bad.name]["valid"] is False
