"""Who on GitHub connected an App installation, to check later that they are still an owner there.

Revision ID: 0011_installation_linked_by
Revises: 0010_removed_repositories
Create Date: 2026-12-26
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0011_installation_linked_by"
down_revision = "0010_removed_repositories"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vcs_installations", sa.Column("linked_by_login", sa.String(120), nullable=True))


def downgrade() -> None:
    op.drop_column("vcs_installations", "linked_by_login")
