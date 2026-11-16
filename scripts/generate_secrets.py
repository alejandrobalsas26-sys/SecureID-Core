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
  OUT_DIR    (runtime, mounted by app/redis/db): jwt_*.pem, mfa_encryption_key, audit_signing_key.pem,
             db_app_password, redis_password, redis.conf
  TLS_DIR    (mounted only by the reverse proxy): ca.crt, tls.crt, tls.key  (SANs: $TLS_SANS)
  ADMIN_DIR  (mounted only by db/migrate/tests): db_superuser_password, db_owner_password,
             demo_credentials.txt (written later by scripts/seed.py)

  ADMIN_DIR also keeps ca.key (the lab CA private key never reaches the proxy).

Usage: generate_secrets.py OUT_DIR [--admin-dir DIR] [--tls-dir DIR] [--chown]   (--chown: per-service ownership, run as root)
"""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
import datetime
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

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


def _san_list(raw: str) -> list[x509.GeneralName]:
    out: list[x509.GeneralName] = []
    for item in (x.strip() for x in raw.split(",") if x.strip()):
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(item)))
        except ValueError:
            out.append(x509.DNSName(item))
    return out


def _gen_tls(tls: Path, adm: Path, sans_raw: str) -> list[str]:
    """Lab PKI: a private CA (key stays in ADMIN_DIR) issuing the proxy certificate."""
    if (tls / "tls.crt").exists() and (tls / "tls.key").exists():
        return []
    now = datetime.datetime.now(datetime.timezone.utc)
    pem = serialization.Encoding.PEM
    if (adm / "ca.key").exists() and (tls / "ca.crt").exists():
        ca_key = serialization.load_pem_private_key((adm / "ca.key").read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate((tls / "ca.crt").read_bytes())
        made = []
    else:
        ca_key = ec.generate_private_key(ec.SECP384R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureID Core Lab"),
                             x509.NameAttribute(NameOID.COMMON_NAME, "SecureID Core Lab Root CA")])
        ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                   .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(minutes=5))
                   .not_valid_after(now + datetime.timedelta(days=730))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
                   .sign(ca_key, hashes.SHA384()))
        _write(adm / "ca.key", ca_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()), 0o400)
        (tls / "ca.crt").unlink(missing_ok=True)
        _write(tls / "ca.crt", ca_cert.public_bytes(pem), 0o444)
        made = ["ca.key", "ca.crt"]
    key = ec.generate_private_key(ec.SECP256R1())
    sans = _san_list(sans_raw)
    cn = next((s.value for s in sans if isinstance(s, x509.DNSName)), "localhost")
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=397))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    (tls / "tls.key").unlink(missing_ok=True)
    (tls / "tls.crt").unlink(missing_ok=True)
    _write(tls / "tls.key", key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), 0o400)
    _write(tls / "tls.crt", cert.public_bytes(pem) + ca_cert.public_bytes(pem), 0o444)  # full chain
    return made + ["tls.crt", "tls.key"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--admin-dir")
    ap.add_argument("--tls-dir")
    ap.add_argument("--app-writable", action="append", default=[],
                    help="directory the app (uid 10001) must be able to write, e.g. the audit anchor volume")
    ap.add_argument("--chown", action="store_true")
    args = ap.parse_args()
    out = Path(args.out)
    adm = Path(args.admin_dir) if args.admin_dir else out
    tls = Path(args.tls_dir) if args.tls_dir else None
    for d in {out, adm} | ({tls} if tls else set()):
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

    if not (out / "audit_signing_key.pem").exists():
        ak = ed25519.Ed25519PrivateKey.generate()
        _write(out / "audit_signing_key.pem", ak.private_bytes(serialization.Encoding.PEM,
               serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), 0o400)
        created.append("audit_signing_key.pem")
    if tls is not None:
        created += _gen_tls(tls, adm, os.environ.get("TLS_SANS", "localhost,secureid.lab,127.0.0.1,::1"))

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
            out / "audit_signing_key.pem": (APP_UID, APP_UID, 0o400),
            out / "redis_password": (APP_UID, APP_UID, 0o400),
            out / "db_app_password": (PG_UID, APP_UID, 0o440),
            out / "redis.conf": (REDIS_UID, REDIS_UID, 0o400),
            adm / "db_superuser_password": (PG_UID, PG_UID, 0o400),
            adm / "db_owner_password": (PG_UID, APP_UID, 0o440),
        }
        if tls is not None:
            own.update({tls / "tls.key": (0, 0, 0o400), tls / "tls.crt": (0, 0, 0o444), tls / "ca.crt": (0, 0, 0o444)})
            if (adm / "ca.key").exists():
                own[adm / "ca.key"] = (0, 0, 0o400)
        for path, (uid, gid, mode) in own.items():
            os.chown(path, uid, gid)
            os.chmod(path, mode)
        os.chown(out, 0, 0)
        os.chmod(out, 0o755)
        for d in args.app_writable:
            Path(d).mkdir(parents=True, exist_ok=True)
            os.chown(d, APP_UID, APP_UID)
            os.chmod(d, 0o700)
        # demo_credentials.txt is written later by the seed step (runs as APP_UID)
        os.chown(adm, 0, APP_UID)
        os.chmod(adm, 0o775)

    print(f"[init] secretos en {out}, {adm}" + (f", {tls}" if tls else "") + ": " + (", ".join(created) if created else "ya existían (sin cambios)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
