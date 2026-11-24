"""Mutation testing: remove one defence at a time and check the regression tests catch it.
Each file is restored byte-for-byte in a finally block."""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path("/home/claude/review_fixed/secureid-core")
S = "app/audit/service.py"
A = "app/audit/anchor.py"
R = "app/audit/reconcile.py"
T = "tests/security/"
MUTANTS = [
    ("M1 no rollback of torn append", A,
     "raise AnchorAppendFailed(exc, rollback_to(fd, base)) from exc", "raise AnchorAppendFailed(exc, False) from exc",
     T + "test_audit_anchor_recovery.py::test_enospc_mid_write_is_truncated_back_to_base_and_recovered"),
    ("M2 truncate any fragment (no prefix check)", S,
     "if len(frag) < len(line) and line.startswith(frag):", "if len(frag) < len(line):",
     T + "test_audit_anchor_recovery.py::test_tampered_state_is_not_repaired"),
    ("M3 auto-discard orphans", S,
     '    if p.kind == "aborted":\n', '    if p.kind in ("aborted", "orphan"):\n',
     T + "test_audit_anchor_recovery.py::test_orphan_is_never_discarded_automatically"),
    ("M4 naive RR snapshot (lock as 1st RR statement)", S,
     '''        conn.execute(text(f"SET LOCAL lock_timeout = '{t}ms'"))
        conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": _ADVISORY_KEY})
        locked = True
        conn.commit()
        conn.execution_options(isolation_level="REPEATABLE READ")''',
     '''        conn.execution_options(isolation_level="REPEATABLE READ")
        conn.execute(text("SELECT 1"))
        conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": _ADVISORY_KEY})
        locked = True''',
     T + "test_audit_verify_concurrency.py::test_snapshot_stays_consistent_while_checkpoints_are_created"),
    ("M5 verifier keeps the lock for the whole scan", S,
     "    finally:\n        if locked:\n            _session_unlock(conn)\n\n\ndef _verify_snapshot",
     "    finally:\n        pass\n\n\ndef _verify_snapshot",
     T + "test_audit_verify_concurrency.py::test_writers_are_not_blocked_during_the_scan"),
    ("M6 intent cleared after releasing the writer lock", S,
     "            if wrote_intent:\n                _clear_intent_after_commit()  # still under the session lock\n",
     "            if wrote_intent:\n                _session_unlock(conn); locked = False\n                _clear_intent_after_commit()\n",
     T + "test_audit_anchor_recovery.py::test_post_commit_intent_removal_never_races_another_writer"),
    ("M7 tail guard ignores signature/head mismatch", S,
     '    if entry.get("signature") != last_sig:\n', '    if False:\n',
     T + "test_audit_anchor_recovery.py::test_swapped_last_line_is_rejected_by_the_write_guard"),
    ("M8 reconcile ignores proof of commit", R,
     "    if db.execute(select(AuditLog.id).where(AuditLog.id == aid)).first() is not None:",
     "    if False:",
     T + "test_audit_anchor_recovery.py::test_reconcile_refuses_when_commit_is_proven"),
    ("M9 no single-flight on /audit/verify", "app/api/audit.py",
     'token = acquire_singleflight("audit_verify", s.AUDIT_VERIFY_MAX_SECONDS * 1000) if allowed.allowed else None',
     'token = "x" if allowed.allowed else None',
     T + "test_audit_verify_concurrency.py::test_only_one_verification_in_flight"),
    ("M10 evidence not logged after crash", S,
     "            item = _next_unlogged_evidence(db) if _stats[\"evidence_scan\"] else None",
     "            item = None",
     T + "test_audit_crash_recovery.py::test_crash_before_recovery_is_logged_still_gets_logged"),
    ("M11 full-file parse on every write (P4 regression)", S,
     "            problem = _tail_problem(db, count_lines=False)\n",
     "            problem = _tail_problem(db, count_lines=True)\n            _parse_anchor(anchor.read_range(0, anchor.current_size()))\n",
     T + "test_audit_write_cost.py::test_non_checkpoint_write_cost_does_not_grow_with_the_anchor"),
    ("M12 readiness ignores pending intent", S,
     '    if os.path.exists(anchor.intent_path()):\n        return "escritura de ancla pendiente',
     '    if False:\n        return "escritura de ancla pendiente',
     T + "test_audit_crash_recovery.py::test_readiness_reflects_another_workers_leftover_intent"),
]

results = []
ONLY = sys.argv[1:]
for name, f, old, new, test in MUTANTS:
    if ONLY and name.split()[0] not in ONLY:
        continue
    p = ROOT / f
    orig = p.read_bytes()
    src = orig.decode()
    if src.count(old) != 1:
        results.append((name, "MUTATION NOT APPLIED (pattern count %d)" % src.count(old)))
        continue
    try:
        p.write_text(src.replace(old, new))
        r = subprocess.run(["./scripts/dev_stack.sh", "test", "-q", "-x", "-p", "no:cacheprovider", test],
                           cwd=ROOT, capture_output=True, text=True, timeout=400)
        killed = r.returncode != 0
        results.append((name, "KILLED (test failed as it should)" if killed else "SURVIVED  <-- tests did not notice"))
    finally:
        p.write_bytes(orig)
for n, res in results:
    print(f"{n:55s} {res}")
sys.exit(0)
