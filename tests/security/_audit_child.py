"""Child process for crash / multi-worker tests (not collected by pytest).

usage: python _audit_child.py <mode> [args]
Dies with os._exit(137) at the injected point, like a SIGKILL/OOM/power loss of the worker.
"""
import errno
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import logging  # noqa: E402

logging.disable(logging.CRITICAL)

from app.audit import service  # noqa: E402
from app.core.config import get_settings  # noqa: E402

ANCHOR = get_settings().AUDIT_ANCHOR_PATH
REAL = {n: getattr(os, n) for n in ("write", "fsync", "rename", "unlink", "ftruncate")}


def die():
    os._exit(137)


def fdpath(fd):
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return ""


def ev(tag):
    return service.AuditEvent("crash.event", "info", reason=tag)


def write_events(n, tag):
    for i in range(n):
        service.record(ev(f"{tag}{i}"))


def make_torn_state():
    """Leave a torn fragment + intent (append failed and its rollback failed too)."""
    armed = {"w": True, "t": True}

    def w(fd, data):
        if armed["w"] and fdpath(fd) == ANCHOR:
            armed["w"] = False
            REAL["write"](fd, bytes(data)[:61])
            raise OSError(errno.ENOSPC, "full")
        return REAL["write"](fd, data)

    def t(fd, n):
        if armed["t"] and fdpath(fd) == ANCHOR:
            armed["t"] = False
            raise OSError(errno.EIO, "io")
        return REAL["ftruncate"](fd, n)

    os.write, os.ftruncate = w, t
    ok = 0
    try:
        for i in range(50):  # until a checkpoint write hits the injected failure
            try:
                service.record(ev(f"trigger{i}"))
                ok += 1
            except service.AuditWriteError:
                if not armed["w"]:
                    break
    finally:
        os.write, os.ftruncate = REAL["write"], REAL["ftruncate"]
    return ok


def make_orphan_state():
    real_sm = service.get_sessionmaker()

    def failing(**kw):
        db = real_sm(**kw)
        db.commit = lambda: (_ for _ in ()).throw(RuntimeError("commit lost"))
        return db

    orig = service.get_sessionmaker
    service.get_sessionmaker = lambda: failing
    try:
        service.record(ev("trigger"))
    except service.AuditWriteError:
        pass
    service.get_sessionmaker = orig


def main():
    mode = sys.argv[1]
    if mode == "seed":
        write_events(int(sys.argv[2]), "seed")
    elif mode == "torn_state":
        make_torn_state()
    elif mode == "orphan_state":
        make_orphan_state()
    elif mode == "mid_append":
        def w(fd, data):
            if fdpath(fd) == ANCHOR:
                REAL["write"](fd, bytes(data)[: len(data) // 2])
                REAL["fsync"](fd)
                die()
            return REAL["write"](fd, data)
        os.write = w
        service.record(ev("trigger"))
    elif mode == "after_intent":
        def r(src, dst):
            REAL["rename"](src, dst)
            if dst.endswith(".intent"):
                die()
        os.rename = r
        service.record(ev("trigger"))
    elif mode == "after_anchor_fsync":
        def f(fd):
            REAL["fsync"](fd)
            if fdpath(fd) == ANCHOR:
                die()
        os.fsync = f
        service.record(ev("trigger"))
    elif mode == "after_commit":
        def u(p, *a, **k):
            if str(p).endswith(".intent"):
                die()
            return REAL["unlink"](p, *a, **k)
        os.unlink = u
        service.record(ev("trigger"))
    elif mode == "repair_after_quarantine":
        def t(fd, n):  # recovery renamed the intent into quarantine, dies before truncating
            if fdpath(fd) == ANCHOR:
                die()
            return REAL["ftruncate"](fd, n)
        os.ftruncate = t
        service.record(ev("after"))
    elif mode == "repair_before_log":
        service._next_unlogged_evidence = lambda db: die()
        service.record(ev("after"))
    elif mode in ("reconcile_before_apply", "reconcile_after_apply"):
        from app.audit import reconcile

        def r(src, dst):
            if dst == ANCHOR and mode == "reconcile_before_apply":
                die()
            REAL["rename"](src, dst)
            if dst == ANCHOR:
                die()
        os.rename = r
        reconcile.quarantine_orphan("op", "INC-CRASH", confirm=True)
    elif mode == "startup":
        service.assert_anchor_ready_on_startup()
    elif mode == "worker":
        wid, n, inject_at = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
        ok = failed = 0
        for i in range(n):
            if i == inject_at:
                ok += make_torn_state()
                failed += 1
                continue
            try:
                service.record(ev(f"w{wid}-{i}"))
                ok += 1
            except service.AuditWriteError:
                failed += 1
        print(json.dumps({"ok": ok, "failed": failed}))
    else:
        raise SystemExit(f"unknown mode {mode}")
    sys.stdout.flush()
    os._exit(0)


main()
