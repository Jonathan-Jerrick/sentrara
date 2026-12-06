"""Writing an audit event.

Called from inside the request's own transaction, so the event commits with the
change it describes or not at all. A change without its event, or an event for a
change that rolled back, would both make the log say something untrue.

Customer ids go into `subjects`, outside the chain's hash (see `chain`); the
worker chains the event a moment later.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditEvent
from app.modules.audit.chain import lift

# Never written into an event, whatever a caller passes. The log is readable by
# several roles and exported; a hash or ciphertext in it is a secret in a report.
_SECRET_FIELDS = frozenset(
    {
        "password",
        "password_hash",
        "totp_secret_ciphertext",
        "totp_secret_nonce",
        "ciphertext",
        "nonce",
        "key_hash",
        "token_hash",
        "api_key",
        "token",
    }
)


def _clean(values: dict[str, Any] | None) -> dict[str, Any] | None:
    if values is None:
        return None
    return {k: v for k, v in values.items() if k not in _SECRET_FIELDS}


def record(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    member_id: uuid.UUID | None,
    action: str,
    target_type: str,
    target_id: uuid.UUID | str | None = None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    ip: str = "",
) -> None:
    lifted_before, lifted_after, subjects = lift(_clean(before), _clean(after), None)
    session.add(
        AuditEvent(
            organization_id=organization_id,
            member_id=member_id,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            before=lifted_before,
            after=lifted_after,
            subjects=subjects,
            ip=ip[:64],
        )
    )
