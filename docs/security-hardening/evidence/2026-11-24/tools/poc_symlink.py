import os, sys
sys.path.insert(0, sys.argv[1])
import logging; logging.disable(50)
from app.core.config import get_settings
from app.audit import service
get_settings().AUDIT_CHECKPOINT_EVERY = 3
a = get_settings().AUDIT_ANCHOR_PATH
victim = os.path.join(os.path.dirname(a), "victim.txt")
open(victim, "w").write("IMPORTANT DATA\n")
for i in range(2): service.record(service.AuditEvent("p.e", "info"))
os.symlink(victim, a + ".intent.tmp")
try:
    service.record(service.AuditEvent("p.cp", "info")); print("write: accepted")
except Exception as e:
    print("write: rejected", e)
print("victim content now:", repr(open(victim).read()[:60]))
os.unlink(victim)
