#!/usr/bin/env python3
"""First-run secret provisioning (idempotent).

Used by the `init` container in compose.yaml and by scripts/dev_stack.sh.
Generates, only if missing:
  jwt_private.pem / jwt_public.pem   RSA-3072
  mfa_encryption_key                 32 random bytes, base64url
  db_superuser_password / db_owner_password / db_app_password / redis_password
  redis.conf                         requirepass + hardening
Never prints secret values.

Layout (two volumes, least privilege):
  OUT_DIR    (runtime, mounted by app/redis/db): jwt_*.pem, mfa_encryption_key, db_app_password,
             redis_password, redis.conf
  ADMIN_DIR  (mounted only by db/migrate/tests): db_superuser_password, db_owner_password,
             demo_credentials.txt (written later by scripts/seed.py)

Usage: generate_secrets.py OUT_DIR [--admin-dir DIR] [--chown]   (--chown: per-service ownership, run as root)
"""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

APP_UID = 10001
PG_UID = 70      # postgres:16-alpine
REDIS_UID = 999  # redis:7-alpine


def _write(path: Path, data: bytes, mode: int) -> bool:
    if path.exists():
        return False
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return True


def _password() -> bytes:
    return secrets.token_urlsafe(32).encode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--admin-dir")
    ap.add_argument("--chown", action="store_true")
    args = ap.parse_args()
    out = Path(args.out)
    adm = Path(args.admin_dir) if args.admin_dir else out
    for d in {out, adm}:
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o755)

    created: list[str] = []
    if not (out / "jwt_private.pem").exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        _write(out / "jwt_private.pem", key.private_bytes(serialization.Encoding.PEM,
               serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), 0o400)
        (out / "jwt_public.pem").unlink(missing_ok=True)
        _write(out / "jwt_public.pem", key.public_key().public_bytes(serialization.Encoding.PEM,
               serialization.PublicFormat.SubjectPublicKeyInfo), 0o444)
        created += ["jwt_private.pem", "jwt_public.pem"]

    if _write(out / "mfa_encryption_key", base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"="), 0o400):
        created.append("mfa_encryption_key")
    for d, name in ((adm, "db_superuser_password"), (adm, "db_owner_password"),
                    (out, "db_app_password"), (out, "redis_password")):
        if _write(d / name, _password(), 0o440):
            created.append(name)

    redis_pw = (out / "redis_password").read_text().strip()
    conf = (
        f"requirepass {redis_pw}\n"
        "protected-mode yes\n"
        "appendonly yes\n"
        'rename-command FLUSHALL ""\n'
        'rename-command FLUSHDB ""\n'
        'rename-command CONFIG ""\n'
        'rename-command DEBUG ""\n'
        'rename-command KEYS ""\n'
    )
    if _write(out / "redis.conf", conf.encode(), 0o400):
        created.append("redis.conf")

    if args.chown:
        own = {
            out / "jwt_private.pem": (APP_UID, APP_UID, 0o400),
            out / "jwt_public.pem": (APP_UID, APP_UID, 0o444),
            out / "mfa_encryption_key": (APP_UID, APP_UID, 0o400),
            out / "redis_password": (APP_UID, APP_UID, 0o400),
            out / "db_app_password": (PG_UID, APP_UID, 0o440),
            out / "redis.conf": (REDIS_UID, REDIS_UID, 0o400),
            adm / "db_superuser_password": (PG_UID, PG_UID, 0o400),
            adm / "db_owner_password": (PG_UID, APP_UID, 0o440),
        }
        for path, (uid, gid, mode) in own.items():
            os.chown(path, uid, gid)
            os.chmod(path, mode)
        os.chown(out, 0, 0)
        os.chmod(out, 0o755)
        # demo_credentials.txt is written later by the seed step (runs as APP_UID)
        os.chown(adm, 0, APP_UID)
        os.chmod(adm, 0o775)

    print(f"[init] secretos en {out} y {adm}: " + (", ".join(created) if created else "ya existían (sin cambios)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
