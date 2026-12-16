"""store drafting notes

Revision ID: 6d91b7e0c2fa
Revises: 4f2c0a9e3b71
Create Date: 2026-12-17 00:01:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "6d91b7e0c2fa"
down_revision = "4f2c0a9e3b71"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "drafts",
        sa.Column(
            "drafting_notes",
            sa.Text(),
            server_default="",
            nullable=False,
        ),
    )


def downgrade():
    op.drop_column("drafts", "drafting_notes")
