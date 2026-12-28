"""CVE nos achados

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("finding_occurrences", sa.Column("cves", postgresql.JSONB(), server_default="[]", nullable=False))
    op.add_column(
        "finding_occurrences", sa.Column("references", postgresql.JSONB(), server_default="[]", nullable=False)
    )
    op.create_table(
        "cve_cache",
        sa.Column("key", sa.String(100), nullable=False),
        sa.Column("data", postgresql.JSONB(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_cve_cache")),
    )


def downgrade() -> None:
    op.drop_table("cve_cache")
    op.drop_column("finding_occurrences", "references")
    op.drop_column("finding_occurrences", "cves")
