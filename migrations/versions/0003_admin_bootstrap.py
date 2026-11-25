"""F-02: first-administrator bootstrap marker. Non-destructive: adds one nullable column.

users.bootstrap_expires_at IS NOT NULL ⇒ the account was created by
`maintenance bootstrap-admin` and has not completed MFA enrolment + password replacement.
Such an account can authenticate (pwd) only to finish that procedure; every privileged
action is denied (PDP reason "bootstrap_incomplete") and the credential stops working at
the recorded instant.

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("bootstrap_expires_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "bootstrap_expires_at")
