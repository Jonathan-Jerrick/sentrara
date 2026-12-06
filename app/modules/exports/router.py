"""Exports with proof: call records and audit events (Owner, Admin, Security,
Privacy: "Audit log and exports"), and the evidence pack (the report roles).
Small ones come back at once; large ones are built by the worker and can be
downloaded once. Every request and download is audited."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, model_validator
from sqlalchemy import select

from app.core.errors import BadRequest, Conflict, Forbidden, Gone, NotFound
from app.db.models import Export
from app.deps import SessionDep, client_ip
from app.modules.audit.events import record
from app.modules.exports import build, jobs
from app.modules.identity.deps import Actor, require, require_step_up
from app.modules.identity.permissions import Permission, allows

router = APIRouter(prefix="/api/v1/exports", tags=["exports"])

SIGNED_IN = require(Permission.ACCOUNT)
MAX_DAYS = 400


class ExportIn(BaseModel):
    model_config = {"extra": "forbid"}

    kind: Literal["calls", "audit", "evidence"]
    format: Literal["csv", "json", "zip"] = "csv"
    since: datetime
    until: datetime

    @model_validator(mode="after")
    def _range(self) -> ExportIn:
        if self.since.tzinfo is None or self.until.tzinfo is None:
            raise ValueError("give times with a time zone")
        if self.until <= self.since:
            raise ValueError("until must be after since")
        if self.until - self.since > timedelta(days=MAX_DAYS):
            raise ValueError(f"at most {MAX_DAYS} days at a time")
        if self.kind == "evidence":
            self.format = "zip"
        elif self.format == "zip":
            raise ValueError("calls and audit exports are csv or json")
        return self


class ExportOut(BaseModel):
    id: str
    kind: str
    format: str
    since: str
    until: str
    status: str
    requested_by: str | None
    created_at: str
    ready_at: str | None
    downloaded_at: str | None
    expires_at: str | None
    rows: int | None
    size: int | None
    sha256: str | None
    proof: dict[str, Any]


def _permission(kind: str) -> Permission:
    return Permission.REPORTS_READ if kind == "evidence" else Permission.AUDIT_READ


def _allowed(actor: Actor, kind: str) -> None:
    if not allows(actor.member.role, _permission(kind)):
        raise Forbidden("Your role cannot export this.")


def _view(export: Export) -> ExportOut:
    def iso(value: datetime | None) -> str | None:
        return value.isoformat() if value else None

    return ExportOut(
        id=str(export.id),
        kind=export.kind,
        format=export.format,
        since=export.from_at.isoformat(),
        until=export.to_at.isoformat(),
        status=export.status,
        requested_by=str(export.requested_by) if export.requested_by else None,
        created_at=export.created_at.isoformat(),
        ready_at=iso(export.ready_at),
        downloaded_at=iso(export.downloaded_at),
        expires_at=iso(export.expires_at),
        rows=export.rows,
        size=export.size,
        sha256=export.sha256,
        proof=export.proof or {},
    )


def _file(content: bytes, filename: str, sha256: str | None, export_id: uuid.UUID) -> Response:
    media = "application/json" if filename.endswith(".json") else "application/zip"
    return Response(
        content=content,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Sentrara-Export-Id": str(export_id),
            "X-Sentrara-Export-Sha256": sha256 or "",
            "Cache-Control": "no-store",
        },
    )


@router.get("", response_model=list[ExportOut], summary="Exports")
async def list_exports(actor: Annotated[Actor, SIGNED_IN], session: SessionDep) -> list[ExportOut]:
    kinds = [k for k in ("calls", "audit", "evidence") if allows(actor.member.role, _permission(k))]
    if not kinds:
        raise Forbidden("Your role cannot export.")
    rows = (
        await session.execute(
            select(Export)
            .where(Export.organization_id == actor.organization_id, Export.kind.in_(kinds))
            .order_by(Export.created_at.desc())
            .limit(50)
        )
    ).scalars()
    return [_view(e) for e in rows]


@router.post("", summary="Export, with proof", response_model=None)
async def create_export(
    body: ExportIn, request: Request, actor: Annotated[Actor, SIGNED_IN], session: SessionDep
) -> Response:
    _allowed(actor, body.kind)
    require_step_up(actor)
    size = (
        await build.count_rows(session, body.kind, actor.organization_id, body.since, body.until)
        if body.kind != "evidence"
        else 0
    )
    if size > build.MAX_ROWS:
        raise BadRequest(
            f"That range holds {size:,} rows; export at most {build.MAX_ROWS:,} at a time.",
            param="until",
        )
    export = Export(
        organization_id=actor.organization_id,
        kind=body.kind,
        format=body.format,
        from_at=body.since,
        to_at=body.until,
        status="queued",
        requested_by=actor.member.id,
        with_audit=allows(actor.member.role, Permission.AUDIT_READ),
        proof={},
    )
    session.add(export)
    await session.flush()
    await session.refresh(export)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="export.requested",
        target_type="export",
        target_id=export.id,
        after={
            "kind": body.kind,
            "format": body.format,
            "since": body.since.isoformat(),
            "until": body.until.isoformat(),
            "rows": size,
        },
        ip=client_ip(request),
    )
    # Evidence packs read several tables; the worker builds them whatever their size.
    if body.kind == "evidence" or size > build.INLINE_ROWS:
        return JSONResponse(_view(export).model_dump(), status_code=202)
    built = await jobs.produce(export)
    now = datetime.now(UTC)
    jobs.finish(export, built, now)
    content = export.archive or b""
    export.archive = None
    export.status = "downloaded"
    export.downloaded_at = now
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="export.downloaded",
        target_type="export",
        target_id=export.id,
        after={"sha256": export.sha256, "rows": export.rows},
        ip=client_ip(request),
    )
    return _file(content, built.filename, export.sha256, export.id)


@router.get("/{export_id}/download", summary="Download a built export, once", response_model=None)
async def download(
    export_id: uuid.UUID,
    request: Request,
    actor: Annotated[Actor, SIGNED_IN],
    session: SessionDep,
) -> Response:
    export = (
        await session.execute(
            select(Export)
            .where(Export.id == export_id, Export.organization_id == actor.organization_id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if export is None:
        raise NotFound("No such export.")
    _allowed(actor, export.kind)
    if export.status == "queued":
        raise Conflict("Still being built; try again shortly.")
    if export.status != "ready" or export.archive is None:
        raise Gone("This export was already downloaded or has expired.")
    content, filename = export.archive, export.filename or "export"
    export.archive = None
    export.status = "downloaded"
    export.downloaded_at = datetime.now(UTC)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="export.downloaded",
        target_type="export",
        target_id=export.id,
        after={"sha256": export.sha256, "rows": export.rows},
        ip=client_ip(request),
    )
    return _file(content, filename, export.sha256, export.id)
