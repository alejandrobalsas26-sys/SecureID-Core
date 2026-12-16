#!/usr/bin/env python3
"""Container test runner bootstrap: creates an ISOLATED database `secureid_test`
(the test suite truncates tables, so it must never touch the live `secureid` DB),
applies the same role layout and migrations, and exports the URLs for pytest."""
import os
import subprocess
import sys

from sqlalchemy import create_engine, text

host, port = os.environ.get("DB_HOST", "db"), os.environ.get("DB_PORT", "5432")
adm = os.environ.get("ADMIN_SECRETS_DIR", "/run/secureid-admin")
sec = os.environ.get("SECRETS_DIR", "/run/secureid")
su_pw = open(f"{adm}/db_superuser_password").read().strip()
owner_pw = open(f"{adm}/db_owner_password").read().strip()
app_pw = open(f"{sec}/db_app_password").read().strip()
redis_pw = open(f"{sec}/redis_password").read().strip()
TEST_DB = "secureid_test"

su = create_engine(f"postgresql+psycopg://postgres:{su_pw}@{host}:{port}/postgres", isolation_level="AUTOCOMMIT")
with su.connect() as c:
    c.execute(text(f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)"))
    c.execute(text(f"CREATE DATABASE {TEST_DB} OWNER secureid_owner"))
su.dispose()
su_test = create_engine(f"postgresql+psycopg://postgres:{su_pw}@{host}:{port}/{TEST_DB}", isolation_level="AUTOCOMMIT")
with su_test.connect() as c:
    for stmt in (f"REVOKE ALL ON DATABASE {TEST_DB} FROM PUBLIC",
                 f"GRANT CONNECT ON DATABASE {TEST_DB} TO secureid_owner, secureid_app",
                 "ALTER SCHEMA public OWNER TO secureid_owner",
                 "REVOKE ALL ON SCHEMA public FROM PUBLIC",
                 "GRANT USAGE ON SCHEMA public TO secureid_app"):
        c.execute(text(stmt))
su_test.dispose()

env = dict(os.environ)
env["MIGRATION_DATABASE_URL"] = f"postgresql+psycopg://secureid_owner:{owner_pw}@{host}:{port}/{TEST_DB}"
subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True, env=env)

# Persist for the pytest process started by the entrypoint.
with open("/tmp/test.env", "w") as fh:
    fh.write(f"DATABASE_URL=postgresql+psycopg://secureid_app:{app_pw}@{host}:{port}/{TEST_DB}\n")
    fh.write(f"TEST_ADMIN_DATABASE_URL=postgresql+psycopg://postgres:{su_pw}@{host}:{port}/{TEST_DB}\n")
    fh.write(f"AUDIT_ANCHOR_PATH={os.environ.get('AUDIT_ANCHOR_PATH', '/tmp/secureid-test-anchor/audit-anchors.jsonl')}\n")
    fh.write(f"REDIS_URL=redis://:{redis_pw}@{os.environ.get('REDIS_HOST', 'redis')}:{os.environ.get('REDIS_PORT', '6379')}/1\n")
print(f"[tests] base de datos aislada {TEST_DB} lista")
