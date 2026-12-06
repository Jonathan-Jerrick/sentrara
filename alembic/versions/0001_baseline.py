"""The whole schema, from alembic/baseline.sql, and a year of ledger partitions.

`ledger.call_records` is partitioned by month so retention drops a partition
instead of rewriting the table. Grants are not here: env.py applies
app/db/grants.py whenever a migration reaches head.

Revision ID: 0001_baseline
"""

from __future__ import annotations

import re
from pathlib import Path

from alembic import op

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None

SQL = Path(__file__).resolve().parents[1] / "baseline.sql"


def statements(sql: str) -> list[str]:
    """One statement at a time: asyncpg prepares each, and a prepared statement
    holds one command. A `;` inside a dollar-quoted function body ends nothing."""
    out: list[str] = []
    current: list[str] = []
    quoted = ""
    for line in sql.splitlines():
        if not current and not line.strip():
            continue
        current.append(line)
        for tag in re.findall(r"\$[A-Za-z_]*\$", line):
            if not quoted:
                quoted = tag
            elif tag == quoted:
                quoted = ""
        if not quoted and line.rstrip().endswith(";"):
            out.append("\n".join(current))
            current = []
    assert not current, "baseline.sql ends inside a statement"
    return out


def upgrade() -> None:
    for statement in statements(SQL.read_text()):
        op.execute(statement)
    op.execute("REVOKE ALL ON FUNCTION ledger.create_month(date) FROM PUBLIC")
    op.execute("REVOKE ALL ON FUNCTION ledger.drop_month(text) FROM PUBLIC")
    op.execute(
        "SELECT ledger.create_month((date_trunc('month', now()) + make_interval(months => n))::date)"
        " FROM generate_series(0, 11) AS n"
    )
    op.execute("CREATE TABLE ledger.call_records_default PARTITION OF ledger.call_records DEFAULT")


def downgrade() -> None:
    op.execute(
        "DROP SCHEMA audit, governance, identity, ledger, operations, privacy, telemetry CASCADE"
    )
