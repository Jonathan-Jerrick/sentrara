"""One-time signup codes, minted by the operator command on the server.

Revision ID: 0002_signup_codes
"""

from __future__ import annotations

from alembic import op

revision = "0002_signup_codes"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE identity.signup_codes (
            id uuid NOT NULL,
            code_hash character varying(64) NOT NULL,
            expires_at timestamp with time zone NOT NULL,
            created_at timestamp with time zone DEFAULT now() NOT NULL,
            used_at timestamp with time zone,
            CONSTRAINT signup_codes_pkey PRIMARY KEY (id),
            CONSTRAINT signup_codes_code_hash_key UNIQUE (code_hash)
        )
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE identity.signup_codes")
