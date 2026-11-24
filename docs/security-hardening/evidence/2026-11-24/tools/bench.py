"""Audit write/verify benchmark. Runs against ANY tree (baseline or fixed) on the
same native dev DB. DESTROYS the audit tables of that DB: scratch use only.

usage: python3 -I bench.py <tree> <events> [--samples 200]
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

ap = argparse.ArgumentParser()
ap.add_argument("tree")
ap.add_argument("events", type=int)
ap.add_argument("--samples", type=int, default=200)
ap.add_argument("--writers", type=int, default=4)
a = ap.parse_args()
sys.path.insert(0, a.tree)

import logging
logging.disable(logging.CRITICAL)
from sqlalchemy import create_engine, text  # noqa: E402

from app.audit import service  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.db.session import get_sessionmaker  # noqa: E402

S = get_settings()
EVERY = S.AUDIT_CHECKPOINT_EVERY
pw = open(os.path.join(os.environ["SECRETS_DIR"], "db_superuser_password")).read().strip()
su = create_engine(f"postgresql+psycopg://postgres:{pw}@127.0.0.1:54329/secureid")
assert "/secureid" in os.environ["DATABASE_URL"] and "secureid_test" not in os.environ["DATABASE_URL"]


def reset():
    with su.begin() as c:
        for t in ("audit_log", "audit_checkpoints"):
            c.execute(text(f"ALTER TABLE {t} DISABLE TRIGGER USER"))
            c.execute(text(f"TRUNCATE {t} RESTART IDENTITY"))
            c.execute(text(f"ALTER TABLE {t} ENABLE TRIGGER USER"))
    d = os.path.dirname(S.AUDIT_ANCHOR_PATH)
    for root, dirs, files in os.walk(d, topdown=False):
        for f in files:
            os.unlink(os.path.join(root, f))
        for x in dirs:
            os.rmdir(os.path.join(root, x))


def seed(n: int):
    """Consistent chain + signed checkpoints + anchors, built with the tree's own primitives."""
    prev, prev_cp = service.GENESIS, service.GENESIS
    t0 = datetime(2026, 11, 1, tzinfo=timezone.utc)
    rows, cps, anchors = [], [], []
    for i in range(1, n + 1):
        ev = service.AuditEvent("bench.seed", "info", reason=f"s{i}")
        at = t0 + timedelta(milliseconds=i)
        h = service.compute_hash(prev, service._fields(at, ev, {}))
        rows.append({"occurred_at": at, "event_type": ev.event_type, "outcome": "info", "reason": ev.reason,
                     "details": "{}", "prev_hash": prev, "row_hash": h})
        prev = h
        if i % EVERY == 0:
            ca = (at + timedelta(microseconds=1)).isoformat()
            kid = service.key_id()
            import base64
            sig = base64.b64encode(service._signing_key().sign(
                service._checkpoint_payload(i, h, prev_cp, ca, kid))).decode()
            cps.append({"last_audit_id": i, "last_row_hash": h, "prev_checkpoint_hash": prev_cp,
                        "created_at_text": ca, "key_id": kid, "signature": sig})
            anchors.append({"checkpoint_id": len(cps), "last_audit_id": i, "last_row_hash": h,
                            "prev_checkpoint_hash": prev_cp, "created_at": ca, "key_id": kid, "signature": sig})
            prev_cp = service._cp_hash(sig)
    with su.begin() as c:
        for k in range(0, len(rows), 5000):
            c.execute(text("INSERT INTO audit_log (occurred_at,event_type,outcome,reason,details,prev_hash,row_hash)"
                           " VALUES (:occurred_at,:event_type,:outcome,:reason,CAST(:details AS jsonb),:prev_hash,:row_hash)"),
                      rows[k:k + 5000])
        if cps:
            c.execute(text("INSERT INTO audit_checkpoints (last_audit_id,last_row_hash,prev_checkpoint_hash,"
                           "created_at_text,key_id,signature) VALUES (:last_audit_id,:last_row_hash,"
                           ":prev_checkpoint_hash,:created_at_text,:key_id,:signature)"), cps)
    os.makedirs(os.path.dirname(S.AUDIT_ANCHOR_PATH), exist_ok=True)
    with open(S.AUDIT_ANCHOR_PATH, "w") as fh:
        for e in anchors:
            fh.write(service._canonical(e) + "\n")


def verify():
    with get_sessionmaker()() as db:
        return service.verify_integrity(db)


reset()
seed(a.events)
r = verify()
assert r.valid, r.reason

lat = []
for i in range(a.samples):
    t = time.perf_counter()
    service.record(service.AuditEvent("bench.write", "info", reason=f"w{i}"))
    lat.append((time.perf_counter() - t) * 1000)

t = time.perf_counter()
r = verify()
v_s = time.perf_counter() - t
assert r.valid, r.reason

# writers running while one verification runs
stop = threading.Event()
wl: list[float] = []
errors: list[str] = []


def writer(w):
    i = 0
    while not stop.is_set():
        t = time.perf_counter()
        try:
            service.record(service.AuditEvent("bench.concurrent", "info", reason=f"c{w}-{i}"))
        except Exception as exc:  # noqa: BLE001
            errors.append(type(exc).__name__)
        wl.append((time.perf_counter() - t) * 1000)
        i += 1


ths = [threading.Thread(target=writer, args=(w,)) for w in range(a.writers)]
for th in ths:
    th.start()
time.sleep(0.3)
wl.clear()
t = time.perf_counter()
rc = verify()
vc_s = time.perf_counter() - t
time.sleep(0.05)
stop.set()
for th in ths:
    th.join()
final = verify()
print(json.dumps({
    "tree": os.path.basename(a.tree.rstrip("/")), "events_seeded": a.events, "every": EVERY,
    "write_median_ms": round(statistics.median(lat), 2), "write_p95_ms": round(sorted(lat)[int(.95 * len(lat))], 2),
    "verify_s": round(v_s, 3), "verify_under_load_s": round(vc_s, 3),
    "verify_under_load_valid": rc.valid, "verify_under_load_reason": rc.reason,
    "writer_max_ms_during_verify": round(max(wl), 1), "writer_p50_ms_during_verify": round(statistics.median(wl), 2),
    "concurrent_writes": len(wl), "writer_errors": len(errors), "final_valid": final.valid,
}))
