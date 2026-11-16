"""SEC-03: signed audit checkpoints (INSERT-only). Non-destructive: only adds a table.

Revision ID: 0002
Revises: 0001
"""
import os

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

APP_ROLE = os.environ.get("APP_DB_ROLE", "secureid_app")


def upgrade() -> None:
    op.create_table(
        "audit_checkpoints",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("last_audit_id", sa.BigInteger(), nullable=False),
        sa.Column("last_row_hash", sa.String(length=64), nullable=False),
        sa.Column("prev_checkpoint_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at_text", sa.String(length=40), nullable=False),
        sa.Column("key_id", sa.String(length=16), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("signature"),
    )
    # Same immutability guarantees as audit_log (function created in 0001).
    op.execute("CREATE TRIGGER trg_audit_cp_no_update_delete BEFORE UPDATE OR DELETE ON audit_checkpoints "
               "FOR EACH ROW EXECUTE FUNCTION audit_log_immutable()")
    op.execute("CREATE TRIGGER trg_audit_cp_no_truncate BEFORE TRUNCATE ON audit_checkpoints "
               "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable()")
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON audit_checkpoints FROM PUBLIC")
    op.execute(f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN
                EXECUTE 'GRANT SELECT, INSERT ON audit_checkpoints TO {APP_ROLE}';
                EXECUTE 'GRANT USAGE ON SEQUENCE audit_checkpoints_id_seq TO {APP_ROLE}';
            END IF;
        END $$;
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_audit_cp_no_update_delete ON audit_checkpoints")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_cp_no_truncate ON audit_checkpoints")
    op.drop_table("audit_checkpoints")
