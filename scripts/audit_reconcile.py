#!/usr/bin/env python3
"""Operator tool (``maintenance`` service): external audit anchor + first-admin bootstrap.

  status                         read-only: intent classification, tail check, evidence list
  quarantine-orphan              dry run by default; --confirm applies it
      --operator NAME --ticket ID  [--without-intent] [--confirm]
  backup-anchor                  verified, signed copy of the anchor into AUDIT_BACKUP_DIR (F-03)
      --operator NAME --ticket ID
  list-backups                   read-only: verifies every backup (authenticity/integrity)
  restore-anchor BACKUP          dry run by default; --confirm applies it (F-03)
      --operator NAME --ticket ID  [--accept-db-tail] [--confirm]
  bootstrap-admin                first administrator of a hardened deployment (F-02)
      --operator NAME --ticket ID --email ADDR [--full-name N] [--replace-pending] [--confirm]
  bootstrap-cleanup              destroys the temporary credential file
      --operator NAME --ticket ID

Inside Docker, independent of the API (works while `app` is stopped or refusing to start):
  docker compose --profile maintenance run --rm maintenance <subcommand> ...
Exit codes: 0 ok · 2 refused (nothing changed) · 1 error.
Secrets are never printed: the bootstrap credential goes to a 0600 file on the
`bootstrap` volume (mounted only by maintenance).
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _custody(p: argparse.ArgumentParser) -> None:
    p.add_argument("--operator", required=True)
    p.add_argument("--ticket", required=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    q = sub.add_parser("quarantine-orphan")
    _custody(q)
    q.add_argument("--without-intent", action="store_true")
    q.add_argument("--confirm", action="store_true")
    _custody(sub.add_parser("backup-anchor"))
    sub.add_parser("list-backups")
    r = sub.add_parser("restore-anchor")
    r.add_argument("backup")
    _custody(r)
    r.add_argument("--accept-db-tail", action="store_true")
    r.add_argument("--confirm", action="store_true")
    b = sub.add_parser("bootstrap-admin")
    _custody(b)
    b.add_argument("--email", required=True)
    b.add_argument("--full-name", default="Administrador")
    b.add_argument("--replace-pending", action="store_true")
    b.add_argument("--confirm", action="store_true")
    _custody(sub.add_parser("bootstrap-cleanup"))
    a = ap.parse_args(argv)

    from app.audit import backup, reconcile
    from app.services import bootstrap_service as boot
    refusals = (reconcile.ReconcileRefused, backup.BackupRefused, boot.BootstrapRefused)
    try:
        if a.cmd == "status":
            out = reconcile.status()
        elif a.cmd == "quarantine-orphan":
            out = reconcile.quarantine_orphan(a.operator, a.ticket, a.without_intent, a.confirm)
        elif a.cmd == "backup-anchor":
            backup.prune_tmp()
            out = backup.backup_anchor(a.operator, a.ticket)
        elif a.cmd == "list-backups":
            out = {"backups": backup.list_backups()}
        elif a.cmd == "restore-anchor":
            out = backup.restore_anchor(a.backup, a.operator, a.ticket, a.confirm, a.accept_db_tail)
        elif a.cmd == "bootstrap-admin":
            out = boot.bootstrap_admin(a.operator, a.ticket, a.email, a.full_name, a.confirm, a.replace_pending)
        else:
            out = boot.bootstrap_cleanup(a.operator, a.ticket)
    except refusals as exc:
        print(json.dumps({"refused": str(exc)}, ensure_ascii=False, indent=2))
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
