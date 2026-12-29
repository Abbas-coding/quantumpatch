"""Repositories an organization removed, so that a webhook doesn't add them again.

Revision ID: 0010_removed_repositories
Revises: 0009_api_key_parent
Create Date: 2026-12-25
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0010_removed_repositories"
down_revision = "0009_api_key_parent"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "removed_repositories",
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("full_name", sa.String(256), primary_key=True),
        sa.Column("removed_at", sa.String(64), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("removed_repositories")
