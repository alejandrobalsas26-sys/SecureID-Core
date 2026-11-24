"""PoC-A: ENOSPC *mid-write* leaves a torn line in the anchor; no rollback of the file."""
import os, sys, errno
sys.path.insert(0, sys.argv[1])
from app.core.config import get_settings
from app.audit import service
from app.db.session import get_sessionmaker
get_settings().AUDIT_CHECKPOINT_EVERY = 3
path = get_settings().AUDIT_ANCHOR_PATH
def ev(i): return service.AuditEvent("poc.event", "info", reason=f"e{i}")
for i in range(2): service.record(ev(i))
real_write = os.write
state = {"armed": True}
def _p(fd):
    try: return os.readlink(f"/proc/self/fd/{fd}")
    except OSError: return ""
def torn_write(fd, data):
    data = bytes(data)
    if state["armed"] and _p(fd) == path:
        state["armed"] = False
        real_write(fd, data[: len(data)//2])          # half the line reaches the disk
        raise OSError(errno.ENOSPC, "No space left on device")
    return real_write(fd, data)
service.os.write = torn_write
try:
    service.record(ev(2))                              # 3rd event -> checkpoint -> torn write
except service.AuditWriteError as e:
    print("1) 3rd event rejected (fail-closed) :", e)
service.os.write = real_write
print("2) anchor bytes after failure          :", os.path.getsize(path), "| base before append was 0 | intent present:", os.path.exists(path + ".intent"))
with get_sessionmaker()() as db:
    print("3) anchor_consistent after 'disk freed':", service.anchor_consistent(db))
try:
    service.record(ev(3)); print("4) next write accepted")
except service.AuditWriteError as e:
    print("4) next audited write                  : REJECTED ->", e)
print("5) writer_status                       :", service.writer_status())
with get_sessionmaker()() as db:
    r = service.verify_integrity(db); print("6) verify_integrity                    :", r.valid, "|", r.reason)
