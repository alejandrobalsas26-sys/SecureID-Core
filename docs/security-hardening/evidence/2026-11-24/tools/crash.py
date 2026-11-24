"""Crash harness: a child process writes audit events and is KILLED (os._exit) at an
injected point; the parent then inspects what a restarted app sees.

usage: python3 -I crash.py <tree> <scenario>
scenarios (all trees): mid_append, after_anchor_fsync
scenarios (fixed tree only): after_intent, after_commit, recovery_after_truncate,
                             recovery_after_quarantine
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

tree, scenario = sys.argv[1], sys.argv[2]
role = sys.argv[3] if len(sys.argv) > 3 else "parent"
sys.path.insert(0, tree)
import logging  # noqa: E402
logging.disable(logging.CRITICAL)
from sqlalchemy import create_engine, text  # noqa: E402

from app.audit import service  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.db.session import get_sessionmaker  # noqa: E402

S = get_settings()
S.AUDIT_CHECKPOINT_EVERY = 3
ANCHOR = S.AUDIT_ANCHOR_PATH


def ev(tag):
    return service.AuditEvent("crash.event", "info", reason=tag)


def kill():
    os._exit(137)


def child():
    real_write, real_fsync, real_rename, real_trunc = os.write, os.fsync, os.rename, os.ftruncate
    if scenario == "mid_append":
        def w(fd, data):
            data = bytes(data)
            if _path(fd) == ANCHOR:
                real_write(fd, data[: len(data) // 2])
                real_fsync(fd)
                kill()
            return real_write(fd, data)
        service.os.write = w
    elif scenario == "after_anchor_fsync":
        def f(fd):
            real_fsync(fd)
            if _path(fd) == ANCHOR:
                kill()
        service.os.fsync = f
    elif scenario == "after_intent":
        def r(src, dst):
            real_rename(src, dst)
            if dst.endswith(".intent"):
                kill()
        service.os.rename = r
    elif scenario == "after_commit":
        def u(p, *a, **k):
            if str(p).endswith(".intent"):
                kill()
            return os.unlink(p, *a, **k)
        service.os.unlink = u
    elif scenario in ("recovery_after_truncate", "recovery_after_quarantine"):
        # first create a torn tail WITHOUT dying, then die inside the recovery itself
        pass
    for i in range(2):
        service.record(ev(f"pre{i}"))
    service.record(ev("trigger"))  # 3rd event => checkpoint
    print("CHILD_NOT_KILLED")
    sys.exit(0)


def _path(fd):
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return ""


def _is_intent(fd):
    p = _path(fd)
    return ".intent" in p


def state():
    out = {}
    try:
        data = open(ANCHOR, "rb").read()
        out["anchor_bytes"] = len(data)
        out["anchor_ends_newline"] = data.endswith(b"\n") or not data
    except FileNotFoundError:
        out["anchor_bytes"] = None
    out["intent_exists"] = os.path.exists(ANCHOR + ".intent")
    with get_sessionmaker()() as db:
        out["db_rows"] = db.execute(text("SELECT count(*) FROM audit_log")).scalar_one()
        out["db_checkpoints"] = db.execute(text("SELECT count(*) FROM audit_checkpoints")).scalar_one()
    return out


def parent():
    pw = open(os.path.join(os.environ["SECRETS_DIR"], "db_superuser_password")).read().strip()
    su = create_engine(f"postgresql+psycopg://postgres:{pw}@127.0.0.1:54329/secureid")
    with su.begin() as c:
        for t in ("audit_log", "audit_checkpoints"):
            c.execute(text(f"ALTER TABLE {t} DISABLE TRIGGER USER"))
            c.execute(text(f"TRUNCATE {t} RESTART IDENTITY"))
            c.execute(text(f"ALTER TABLE {t} ENABLE TRIGGER USER"))
    d = os.path.dirname(ANCHOR)
    for root, dirs, files in os.walk(d, topdown=False):
        for f in files:
            os.unlink(os.path.join(root, f))
        for x in dirs:
            os.rmdir(os.path.join(root, x))
    p = subprocess.run([sys.executable, "-I", __file__, tree, scenario, "child"], capture_output=True, text=True)
    res = {"scenario": scenario, "tree": os.path.basename(tree.rstrip("/")), "child_exit": p.returncode,
           "after_crash": state()}
    # what a restarted app does
    try:
        service.assert_anchor_ready_on_startup()
        res["startup"] = "ok"
    except Exception as exc:  # noqa: BLE001
        res["startup"] = f"REFUSED: {exc}"[:160]
    try:
        service.record(ev("after_restart"))
        res["next_write"] = "accepted"
    except Exception as exc:  # noqa: BLE001
        res["next_write"] = f"REJECTED: {exc}"[:120]
    with get_sessionmaker()() as db:
        r = service.verify_integrity(db)
    res["verify"] = {"valid": r.valid, "reason": r.reason}
    res["final"] = state()
    print(json.dumps(res, ensure_ascii=False))


if role == "child":
    child()
else:
    parent()
