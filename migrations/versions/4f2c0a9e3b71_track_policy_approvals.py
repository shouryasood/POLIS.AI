"""track policy version approvals

Revision ID: 4f2c0a9e3b71
Revises: a8cf136174c6
Create Date: 2026-12-17 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "4f2c0a9e3b71"
down_revision = "a8cf136174c6"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "policy_version_approvers",
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade():
    op.drop_column("policy_version_approvers", "approved_at")
