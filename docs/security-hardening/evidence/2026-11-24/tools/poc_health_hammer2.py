"""Adversarial: probes of /health/ready from ANOTHER process (8 threads) while this process writes.
mode=uncached -> anchor_consistent each probe (lock + newline count); mode=cached -> anchor_ready_cached."""
import json, os, statistics, subprocess, sys, threading, time
tree, n, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
sys.path.insert(0, tree)
import logging; logging.disable(logging.CRITICAL)
if n >= 0:
    subprocess.run([sys.executable, "-I", "/home/claude/poc/bench.py", tree, str(n), "--samples", "1", "--writers", "1"], capture_output=True)
HAMMER = f"""
import sys,threading,time;sys.path.insert(0,{tree!r});import logging;logging.disable(50)
from app.audit import service as s;from app.db.session import get_sessionmaker as g
stop=time.time()+6;c=[0]
def h():
    while time.time()<stop:
        if {mode!r}=='cached': s.anchor_ready_cached()
        else:
            with g()() as db: s.anchor_consistent(db)
        c[0]+=1
        time.sleep(0.001)
ts=[threading.Thread(target=h) for _ in range(8)];[t.start() for t in ts];[t.join() for t in ts];print(c[0])
"""
from app.audit import service
lat = []
p = subprocess.Popen([sys.executable, "-I", "-c", HAMMER], stdout=subprocess.PIPE, text=True)
time.sleep(1.0)
t_end = time.time() + 4
i = 0
while time.time() < t_end:
    t = time.perf_counter(); service.record(service.AuditEvent("x.w", "info", reason=str(i))); lat.append((time.perf_counter()-t)*1000); i += 1
probes = p.communicate()[0].strip()
print(json.dumps({"events": n, "mode": mode, "probes_6s": probes, "writes_4s": len(lat),
                  "write_p50_ms": round(statistics.median(lat), 1), "write_p99_ms": round(sorted(lat)[int(.99*len(lat))-1], 1)}))
