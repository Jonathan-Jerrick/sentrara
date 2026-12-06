"""Help and status: the state of the gateway, worker, Redis, Postgres and each
detector, and when the organisation's two chains last verified (every signed-in
member); and a public status word for an uptime check, with nothing else in it."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.errors import DatabaseUnavailable, NotFound
from app.db.redis import UNAVAILABLE, Purpose, client
from app.db.session import session_scope
from app.deps import SessionDep, client_ip
from app.ml import runtime
from app.ml.registry import GROUNDEDNESS
from app.modules.audit.events import record
from app.modules.detect import pipeline as detect
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission
from app.modules.ledger import emit
from app.modules.metrics import dashboard
from app.modules.status import restarts, watchdog
from app.simulator import config as simulator_config
from app.simulator import state as simulator_state
from app.worker.sequencer import SHARED_HEARTBEAT

router = APIRouter(prefix="/api/v1/status", tags=["status"])
public_router = APIRouter(tags=["status"])

STARTED = datetime.now(UTC)


async def _postgres() -> dict[str, Any]:
    started = time.perf_counter()
    try:
        async with session_scope() as db:
            await db.execute(text("SELECT 1"))
    except (SQLAlchemyError, OSError, DatabaseUnavailable):
        return {"status": "down"}
    return {"status": "up", "ms": round((time.perf_counter() - started) * 1000, 2)}


async def _worker() -> dict[str, Any]:
    try:
        beat = await client(Purpose.STREAM).get(SHARED_HEARTBEAT)
    except UNAVAILABLE:
        return {"status": "unknown"}
    if beat is None:
        return {"status": "down"}
    age = time.time() - float(beat)
    stale = age >= get_settings().worker_stale_s
    return {"status": "stalled" if stale else "up", "heartbeat_age_s": round(age, 1)}


@router.get("", summary="Status of every part, and the last chain checks")
async def status(
    actor: Annotated[Actor, require(Permission.ACCOUNT)], session: SessionDep
) -> dict[str, Any]:
    queue = await dashboard.queue()
    loaded = detect.available()
    failing = {
        r.detector: (int(r.runs), int(r.failed))
        for r in (
            await session.execute(
                text("""
                    SELECT detector, count(*) AS runs,
                           count(*) FILTER (WHERE degraded AND coalesce(reason, '') NOT IN
                             ('busy', 'budget exceeded', 'truncated')) AS failed
                    FROM telemetry.detector_runs
                    WHERE organization_id = :org AND at >= now() - interval '1 hour'
                    GROUP BY detector
                """),
                {"org": actor.organization_id},
            )
        ).all()
    }
    # The groundedness check runs in the background, apart from the pipeline:
    # its runs are the checks written in the last hour, its failures `failed`.
    loaded["groundedness"] = runtime.load(GROUNDEDNESS.key) is not None
    grounded = (
        await session.execute(
            text("""
                SELECT count(*) AS runs, count(*) FILTER (WHERE status = 'failed') AS failed
                FROM telemetry.grounding_checks
                WHERE organization_id = :org AND at >= now() - interval '1 hour'
            """),
            {"org": actor.organization_id},
        )
    ).one()
    failing["groundedness"] = (int(grounded.runs), int(grounded.failed))
    detectors = []
    for name, ok in sorted(loaded.items()):
        runs, failed = failing.get(name, (0, 0))
        state = "down" if not ok or (runs and failed / runs >= 0.5) else "up"
        detectors.append({"detector": name, "status": state, "runs_last_hour": runs,
                          "failed_last_hour": failed})  # fmt: skip
    checks = (
        await session.execute(
            text("""
                SELECT DISTINCT ON (chain) chain, checked_at, valid, records, last_signed_seq
                FROM operations.chain_checks WHERE organization_id = :org
                ORDER BY chain, checked_at DESC
            """),
            {"org": actor.organization_id},
        )
    ).all()
    return {
        "checked_at": datetime.now(UTC).isoformat(),
        "gateway": {
            "status": "up" if await emit.ready() else "refusing calls",
            "version": get_settings().version,
            "started_at": STARTED.isoformat(),
            **await _restarts(),
        },
        "worker": await _worker(),
        "redis": queue["redis"],
        "queue": queue["queue"],
        "postgres": await _postgres(),
        "detectors": detectors,
        "simulator": await _simulator(actor),
        "chains": {
            r.chain: {
                "checked_at": r.checked_at.isoformat(),
                "valid": r.valid,
                "records": r.records,
                "last_signed_seq": r.last_signed_seq,
            }
            for r in checks
        },
    }


async def _restarts() -> dict[str, Any]:
    """Gateway processes that ended without shutting down: killed at the memory
    limit, most likely."""
    try:
        count = await restarts.recent(restarts.KEPT_S)
        last = await restarts.last()
    except UNAVAILABLE:
        return {}
    return {
        "unexpected_restarts_24h": count,
        "last_unexpected_restart_at": datetime.fromtimestamp(last, UTC).isoformat()
        if last
        else None,
    }


async def _simulator(actor: Actor) -> dict[str, Any] | None:
    """Only for the organisation whose application it drives: another company on
    the same deployment neither sees nor controls it. None for them; "off" when
    it is not running."""
    current = await simulator_state.read()
    if current is None:
        own = await _owns_simulator(actor)
        return {"state": "off"} if own else None
    if current.get("organization_id") != str(actor.organization_id):
        return None
    held = await simulator_state.paused()
    return {**current, "paused_by": held}


async def _owns_simulator(actor: Actor) -> bool:
    """With the simulator off, whether this organisation is the one it would drive."""
    return actor.organization.slug == simulator_config.get().organization


@router.post("/simulator/pause", summary="Pause the traffic simulator")
async def pause_simulator(
    request: Request,
    actor: Annotated[Actor, require(Permission.APPLICATIONS_WRITE)],
    session: SessionDep,
) -> dict[str, Any]:
    if await _simulator(actor) is None:
        raise NotFound("No traffic simulator runs for this organisation.")
    await simulator_state.pause(actor.member.username, datetime.now(UTC).isoformat())
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="simulator.paused",
        target_type="simulator",
        ip=client_ip(request),
    )
    return {"paused": True}


@router.post("/simulator/resume", summary="Resume the traffic simulator")
async def resume_simulator(
    request: Request,
    actor: Annotated[Actor, require(Permission.APPLICATIONS_WRITE)],
    session: SessionDep,
) -> dict[str, Any]:
    if await _simulator(actor) is None:
        raise NotFound("No traffic simulator runs for this organisation.")
    await simulator_state.resume()
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="simulator.resumed",
        target_type="simulator",
        ip=client_ip(request),
    )
    return {"paused": False}


@public_router.get("/status", include_in_schema=False)
async def public_status() -> JSONResponse:
    """For an uptime check: one word, no counts, versions or names. Unavailable
    when the gateway refuses calls, Postgres is down, the worker's heartbeat is
    stale, or a record has waited past the alert line; "restarted" beside it for
    15 minutes after a gateway process died without shutting down."""
    up = await emit.ready() and (await _postgres())["status"] == "up"
    restarted = False
    if up:
        try:
            state = await watchdog.health()
            up = not (state.worker_down or state.backlog_old)
            restarted = state.restarts > 0
        except UNAVAILABLE:
            up = False
    body: dict[str, Any] = {"status": "ok" if up else "unavailable"}
    if restarted:
        # Serving again, but a process died in the last 15 minutes.
        body["notice"] = "restarted"
    return JSONResponse(
        body,
        status_code=200 if up else 503,
        headers={"Cache-Control": "no-store"},
    )
