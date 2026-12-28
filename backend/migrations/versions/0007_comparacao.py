"""Achados que cada scan confirmou como resolvidos, para comparar com o anterior

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

# Os scans antigos não guardavam isso, mas o histórico dos achados mostra o que cada um resolveu.
FROM_HISTORY = """
UPDATE scan_modules AS m
SET findings_cleared = found.keys
FROM (
    SELECT
        s.id AS scan_id,
        CASE f.check_id WHEN 'software.known_cves' THEN 'cves' ELSE split_part(f.check_id, '.', 1) END AS module,
        jsonb_agg(DISTINCT f.fingerprint) AS keys
    FROM scans AS s
    JOIN findings AS f ON f.target_id = s.target_id
    JOIN finding_events AS e ON e.finding_id = f.id
    WHERE s.status = 'completed'
      AND e.to_status = 'resolved'
      AND e.note = 'O problema não apareceu mais nesta verificação.'
      AND e.created_at BETWEEN s.started_at AND s.finished_at
    GROUP BY 1, 2
) AS found
WHERE m.scan_id = found.scan_id AND m.module = found.module
"""


def upgrade() -> None:
    op.add_column(
        "scan_modules",
        sa.Column("findings_cleared", postgresql.JSONB(), server_default=sa.text("'[]'"), nullable=False),
    )
    op.execute(FROM_HISTORY)


def downgrade() -> None:
    op.drop_column("scan_modules", "findings_cleared")
