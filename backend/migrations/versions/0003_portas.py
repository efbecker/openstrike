"""verificação de portas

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
    op.add_column("targets", sa.Column("expected_ports", sa.ARRAY(sa.Integer()), nullable=True))
    op.drop_constraint(op.f("ck_scans_profile_valid"), "scans", type_="check")
    op.create_check_constraint(op.f("ck_scans_profile_valid"), "scans", "profile IN ('quick', 'web_full', 'infra')")


def downgrade() -> None:
    op.execute("DELETE FROM scans WHERE profile = 'infra'")
    op.drop_constraint(op.f("ck_scans_profile_valid"), "scans", type_="check")
    op.create_check_constraint(op.f("ck_scans_profile_valid"), "scans", "profile IN ('quick', 'web_full')")
    op.drop_column("targets", "expected_ports")
