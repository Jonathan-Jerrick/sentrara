"""The worker's side of exports: build what was queued, expire what nobody fetched."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update

from app.core.logging import get_logger
from app.db.models import Export
from app.db.session import session_scope
from app.modules.exports import build

logger = get_logger(__name__)

KEEP = timedelta(days=7)


async def produce(export: Export) -> build.Built:
    """The file for one export row, whichever kind."""
    async with session_scope() as session:
        if export.kind == "evidence":
            from app.modules.reports import evidence

            return await evidence.build(session, export)
        return await build.build(
            session,
            export.kind,
            export.format,
            export.organization_id,
            export.from_at,
            export.to_at,
        )


def finish(export: Export, built: build.Built, now: datetime) -> None:
    export.archive = built.content
    export.filename = built.filename
    export.rows = built.rows
    export.size = len(built.content)
    export.sha256 = build.digest(built.content)
    export.proof = {
        k: built.proof.get(k)
        for k in ("chain", "rows", "first_seq", "last_seq", "start_hash", "head_hash")
        if k in built.proof
    } | {"checkpoints": len(built.proof.get("checkpoints") or [])}
    export.ready_at = now
    export.expires_at = now + KEEP


async def run_once(now: datetime | None = None) -> int:
    now = now or datetime.now(UTC)
    async with session_scope() as session:
        await session.execute(
            update(Export)
            .where(Export.status == "ready", Export.expires_at < now)
            .values(status="expired", archive=None)
        )
    done = 0
    while True:
        async with session_scope() as session:
            export = (
                await session.execute(
                    select(Export)
                    .where(Export.status == "queued")
                    .order_by(Export.created_at)
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
            ).scalar_one_or_none()
            if export is None:
                return done
            try:
                built = await produce(export)
                finish(export, built, now)
                export.status = "ready"
            except Exception:
                logger.exception("could not build an export", extra={"export_id": str(export.id)})
                export.status = "failed"
                export.error = "build_failed"
        done += 1
