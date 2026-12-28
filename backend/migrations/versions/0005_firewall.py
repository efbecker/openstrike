"""Perfil Discreto e sinais de firewall

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

_NAME = op.f("ck_scans_profile_valid")


def upgrade() -> None:
    op.add_column("scans", sa.Column("interference", postgresql.JSONB(), server_default="[]", nullable=False))
    op.drop_constraint(_NAME, "scans", type_="check")
    op.create_check_constraint(_NAME, "scans", "profile IN ('quick', 'discreet', 'web_full', 'infra')")


def downgrade() -> None:
    op.execute("UPDATE scans SET profile = 'quick' WHERE profile = 'discreet'")
    op.drop_constraint(_NAME, "scans", type_="check")
    op.create_check_constraint(_NAME, "scans", "profile IN ('quick', 'web_full', 'infra')")
    op.drop_column("scans", "interference")
