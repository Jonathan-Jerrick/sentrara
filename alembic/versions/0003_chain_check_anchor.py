"""Where a full ledger walk got to: the last record and its hash, so a later check
can resume there and walk only what is newer.

Revision ID: 0003_chain_check_anchor
"""

from __future__ import annotations

from alembic import op

revision = "0003_chain_check_anchor"
down_revision = "0002_signup_codes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE operations.chain_checks
            ADD COLUMN through_seq bigint,
            ADD COLUMN through_hash character varying(64)
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE operations.chain_checks
            DROP COLUMN through_hash,
            DROP COLUMN through_seq
        """
    )
