"""Which API key made an API key, so that revoking one also ends those it made.

Revision ID: 0009_api_key_parent
Revises: 0008_triage_verdicts
Create Date: 2026-12-25
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0009_api_key_parent"
down_revision = "0008_triage_verdicts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("api_keys") as batch:
        batch.add_column(sa.Column("created_by_key_id", sa.String(64), nullable=True))
        batch.create_index("ix_api_keys_created_by_key_id", ["created_by_key_id"])


def downgrade() -> None:
    with op.batch_alter_table("api_keys") as batch:
        batch.drop_index("ix_api_keys_created_by_key_id")
        batch.drop_column("created_by_key_id")
