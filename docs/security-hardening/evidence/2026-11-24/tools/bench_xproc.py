"""Writers in THIS process, verifier in a SEPARATE process (like 2 uvicorn workers)."""
import json, os, statistics, subprocess, sys, threading, time
tree, n = sys.argv[1], int(sys.argv[2])
sys.path.insert(0, tree)
import logging; logging.disable(logging.CRITICAL)
subprocess.run([sys.executable, "-I", "/home/claude/poc/bench.py", tree, str(n), "--samples", "1", "--writers", "1"], capture_output=True)
from app.audit import service
VER = f"import sys,time;sys.path.insert(0,{tree!r});import logging;logging.disable(50);from app.audit import service as s;from app.db.session import get_sessionmaker as g;db=g()();t=time.perf_counter();r=s.verify_integrity(db);print(r.valid, round(time.perf_counter()-t,3))"
stop = threading.Event(); lat = []
def writer(w):
    i = 0
    while not stop.is_set():
        t = time.perf_counter(); service.record(service.AuditEvent("x.w", "info", reason=f"{w}-{i}")); lat.append((time.perf_counter()-t)*1000); i += 1
ths = [threading.Thread(target=writer, args=(w,)) for w in range(2)]
[t.start() for t in ths]; time.sleep(0.5); lat.clear()
p = subprocess.run([sys.executable, "-I", "-c", VER], capture_output=True, text=True)
stop.set(); [t.join() for t in ths]
print(json.dumps({"tree": os.path.basename(tree.rstrip('/')), "events": n, "verifier": p.stdout.strip(), "writes_during": len(lat),
                  "p50_ms": round(statistics.median(lat), 1), "p99_ms": round(sorted(lat)[int(.99*len(lat))-1], 1), "max_ms": round(max(lat), 1)}))
