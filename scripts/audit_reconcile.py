#!/usr/bin/env python3
"""Operator tool for the external audit anchor (docs/security-hardening/05-anchor-recovery.md).

  status                         read-only: intent classification, tail check, evidence list
  quarantine-orphan              dry run by default; --confirm applies it
      --operator NAME --ticket ID  [--without-intent] [--confirm]

Inside Docker, independent of the API (works while `app` is stopped or refusing to start):
  docker compose --profile maintenance run --rm maintenance status
  docker compose --profile maintenance run --rm maintenance quarantine-orphan --operator X --ticket Y [--confirm]
Exit codes: 0 ok · 2 refused (nothing changed) · 1 error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    q = sub.add_parser("quarantine-orphan")
    q.add_argument("--operator", required=True)
    q.add_argument("--ticket", required=True)
    q.add_argument("--without-intent", action="store_true")
    q.add_argument("--confirm", action="store_true")
    a = ap.parse_args(argv)
    from app.audit import reconcile
    try:
        if a.cmd == "status":
            out = reconcile.status()
        else:
            out = reconcile.quarantine_orphan(a.operator, a.ticket, a.without_intent, a.confirm)
    except reconcile.ReconcileRefused as exc:
        print(json.dumps({"refused": str(exc)}, ensure_ascii=False, indent=2))
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
