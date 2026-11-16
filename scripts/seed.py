#!/usr/bin/env python3
"""Idempotent bootstrap of synthetic lab data.

Creates departments and one account per role (plus extra employees to
demonstrate IDOR / cross-department denial). Passwords are random, written ONLY
to $SECRETS_DIR/demo_credentials.txt (mode 0600) and never printed.
Usage: python scripts/seed.py            (requires the app environment variables)
"""
from __future__ import annotations

import os
import secrets
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402

from app.auth.passwords import hash_password  # noqa: E402
from app.db.session import get_sessionmaker  # noqa: E402
from app.models import Department, User  # noqa: E402

DEPARTMENTS = ["Finanzas", "Operaciones", "Tecnologia"]
ACCOUNTS = [
    # email, full name, role, department
    ("admin@secureid.lab", "Admin Lab", "admin", "Tecnologia"),
    ("auditor@secureid.lab", "Auditor Lab", "auditor", None),
    ("gerente.finanzas@secureid.lab", "Gerente Finanzas", "manager", "Finanzas"),
    ("ana.finanzas@secureid.lab", "Ana Empleada", "employee", "Finanzas"),
    ("beto.finanzas@secureid.lab", "Beto Empleado", "employee", "Finanzas"),
    ("gerente.operaciones@secureid.lab", "Gerente Operaciones", "manager", "Operaciones"),
    ("carla.operaciones@secureid.lab", "Carla Empleada", "employee", "Operaciones"),
]


def _password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "-".join("".join(secrets.choice(alphabet) for _ in range(6)) for _ in range(3))  # ~107 bits


def main() -> int:
    out_dir = Path(os.environ.get("SECRETS_DIR", "/run/secureid"))
    cred_file = out_dir / "demo_credentials.txt"
    db = get_sessionmaker()()
    try:
        if db.execute(select(User).where(User.role == "admin")).first() is not None:
            print("[seed] ya existe un administrador: sin cambios")
            return 0
        deps = {}
        for name in DEPARTMENTS:
            dep = db.execute(select(Department).where(Department.name == name)).scalar_one_or_none()
            if dep is None:
                dep = Department(name=name)
                db.add(dep)
                db.flush()
            deps[name] = dep.id
        lines = ["# Credenciales SINTÉTICAS del laboratorio SecureID Core (generadas al primer arranque).",
                 "# No reutilizar. MFA aún no enrolado: admin y auditor deben enrolarlo (regla MFA-01).", ""]
        for email, name, role, dep in ACCOUNTS:
            pw = _password()
            db.add(User(email=email, full_name=name, role=role, department_id=deps.get(dep) if dep else None,
                        password_hash=hash_password(pw)))
            lines.append(f"{role:<9} {email:<36} {pw}")
        db.commit()
        fd = os.open(cred_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        print(f"[seed] {len(ACCOUNTS)} cuentas creadas; credenciales en {cred_file}")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
