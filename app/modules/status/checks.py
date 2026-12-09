"""The worker's hourly verification of every organisation's two chains, kept so
the dashboard and the status page can say when each last held."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import ChainCheck, Organization
from app.db.session import session_scope
from app.modules.audit import chain as audit_chain
from app.modules.ledger import router as ledger

logger = get_logger(__name__)

LIMIT = 50_000
KEEP = timedelta(days=30)


async def run_once() -> int:
    async with session_scope() as session:
        organizations = list((await session.execute(select(Organization.id))).scalars())
    for organization_id in organizations:
        try:
            async with session_scope() as session:
                key = get_settings().checkpoint_key
                # The whole chain, every hour: a click resumes where this ended,
                # so this is the walk that vouches for the older rows.
                found = await ledger.verify(session, organization_id, key)
                held = bool(found.get("valid")) and bool(found.get("checkpoints_valid"))
                session.add(
                    ChainCheck(
                        organization_id=organization_id,
                        chain="ledger",
                        valid=held,
                        records=int(found.get("records") or 0),
                        last_signed_seq=found.get("last_signed_seq"),
                        reason=(found.get("reason") or "")[:200] or None,
                        through_seq=found.get("head_seq") if held else None,
                        through_hash=found.get("head") if held else None,
                    )
                )
                audit = await audit_chain.verify(session, organization_id, limit=LIMIT)
                session.add(
                    ChainCheck(
                        organization_id=organization_id,
                        chain="audit",
                        valid=bool(audit.get("valid")) and bool(audit.get("checkpoints_valid")),
                        records=int(audit.get("checked") or 0),
                        last_signed_seq=audit.get("last_signed_seq"),
                        reason=(audit.get("reason") or "")[:200] or None,
                    )
                )
                if not (found.get("valid") and audit.get("valid")):
                    logger.error(
                        "a chain did not verify", extra={"organization_id": str(organization_id)}
                    )
        except Exception:
            logger.exception("chain check failed", extra={"organization_id": str(organization_id)})
    async with session_scope() as session:
        await session.execute(
            delete(ChainCheck).where(ChainCheck.checked_at < datetime.now(UTC) - KEEP)
        )
    return len(organizations)
