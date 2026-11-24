"""Reset the scratch native dev DB audit tables + anchor dir (never the test DB, never Docker volumes)."""
import os, sys
sys.path.insert(0, sys.argv[1])
from sqlalchemy import create_engine, text
from app.core.config import get_settings
assert "/secureid" in os.environ["DATABASE_URL"] and "secureid_test" not in os.environ["DATABASE_URL"]
pw = open(os.path.join(os.environ["SECRETS_DIR"], "db_superuser_password")).read().strip()
su = create_engine(f"postgresql+psycopg://postgres:{pw}@127.0.0.1:54329/secureid")
with su.begin() as c:
    for t in ("audit_log", "audit_checkpoints"):
        c.execute(text(f"ALTER TABLE {t} DISABLE TRIGGER USER")); c.execute(text(f"TRUNCATE {t} RESTART IDENTITY"))
        c.execute(text(f"ALTER TABLE {t} ENABLE TRIGGER USER"))
d = os.path.dirname(get_settings().AUDIT_ANCHOR_PATH)
assert d.endswith("/.devstack/anchor"), d
for root, dirs, files in os.walk(d, topdown=False):
    for f in files: os.unlink(os.path.join(root, f))
    for x in dirs: os.rmdir(os.path.join(root, x))
