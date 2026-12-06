"""Detectors (Owner, Admin, Developer, Security): per detector and side, status,
coverage, latency, fire rate, the partially-checked share, overturn rate,
measured accuracy and the model behind it.

Status: "down" when most of its runs failed (not ran out of time: that is
capacity) or the model is not loaded here; "silent" when it ran but fired
nothing although its own last 30 days say it should have fired at least three
times by now (the chance of that from chance alone is under 5%); "ok"
otherwise; "no runs" when nothing reached it.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.deps import SessionDep
from app.ml import runtime
from app.ml.registry import EMBEDDINGS, ENTITIES, GROUNDEDNESS, INJECTION, TOXICITY
from app.modules.detect import pipeline as detect
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission
from app.modules.metrics import window as windows
from app.modules.metrics.dashboard import GROUNDED_LINE
from app.modules.reports.accuracy import MEASURED, REDTEAM

router = APIRouter(prefix="/api/v1/detectors", tags=["metrics"])

MODELS = {
    "injection": INJECTION,
    "toxicity": TOXICITY,
    "topic": EMBEDDINGS,
    "entities": ENTITIES,
    "groundedness": GROUNDEDNESS,
}
CAPACITY = "('busy', 'budget exceeded', 'truncated')"
# Fires expected from its own history before a run of none reads as silent.
SILENT_EXPECTED = 3.0
HISTORY = timedelta(days=30)


def status(runs: int, failed: int, fired: int, expected: float, loaded: bool) -> str:
    if not loaded:
        return "down"
    if runs == 0:
        return "no runs"
    if failed / runs >= 0.5:
        return "down"
    if fired == 0 and expected >= SILENT_EXPECTED:
        return "silent"
    return "ok"


@router.get("", summary="Detector health and measured accuracy")
async def detectors(
    actor: Annotated[Actor, require(Permission.APPLICATIONS_READ)],
    session: SessionDep,
    application_id: uuid.UUID | None = None,
    span: Annotated[windows.Range, Query(alias="range")] = "7d",
    since: datetime | None = None,
    until: datetime | None = None,
) -> dict[str, Any]:
    s = await windows.scope(session, actor, application_id)
    w = windows.window(span, since, until)
    bound = {**s.params(), **w.params(), "history": w.start - HISTORY}
    rows = (
        await session.execute(
            text(f"""
                SELECT detector, side, max(version) AS version,
                  count(*) FILTER (WHERE at >= :start) AS runs,
                  count(*) FILTER (WHERE at >= :start AND NOT degraded AND signals > 0) AS fired,
                  count(*) FILTER (WHERE at >= :start AND degraded
                    AND coalesce(reason, '') NOT IN {CAPACITY}) AS failed,
                  count(*) FILTER (WHERE at >= :start AND degraded
                    AND coalesce(reason, '') IN {CAPACITY}) AS partial,
                  percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms)
                    FILTER (WHERE at >= :start AND NOT degraded) AS p50,
                  percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms)
                    FILTER (WHERE at >= :start AND NOT degraded) AS p95,
                  count(*) FILTER (WHERE at < :start AND NOT degraded) AS history_runs,
                  count(*) FILTER (WHERE at < :start AND NOT degraded AND signals > 0)
                    AS history_fired
                FROM telemetry.detector_runs
                WHERE {s.where()} AND at >= :history AND at < :end
                GROUP BY detector, side ORDER BY detector, side
            """),
            bound,
        )
    ).all()
    overturns = {
        r.detector: (int(r.decided), int(r.overturned))
        for r in (
            await session.execute(
                text(f"""
                    SELECT d AS detector, count(*) AS decided,
                           count(*) FILTER (WHERE status = 'overturned') AS overturned
                    FROM governance.review_items CROSS JOIN LATERAL unnest(detectors) AS d
                    WHERE {s.where()} AND NOT is_test AND status <> 'open'
                      AND source <> 'suspension'
                      AND decided_at >= :start AND decided_at < :end
                    GROUP BY d
                """),
                bound,
            )
        ).all()
    }
    loaded = detect.available()
    measured = {d["detector"]: d for d in MEASURED["detectors"]}
    out = []
    for r in rows:
        ok_runs = int(r.runs) - int(r.failed) - int(r.partial)
        rate = int(r.history_fired) / int(r.history_runs) if r.history_runs else 0.0
        expected = rate * max(ok_runs, 0)
        decided, overturned = overturns.get(r.detector, (0, 0))
        model = MODELS.get(r.detector)
        out.append(
            {
                "detector": r.detector,
                "side": r.side,
                "status": status(
                    int(r.runs), int(r.failed), int(r.fired), expected, loaded.get(r.detector, True)
                ),
                "runs": int(r.runs),
                "fired": int(r.fired),
                "fire_rate": round(int(r.fired) / ok_runs, 4) if ok_runs > 0 else None,
                "expected_fires": round(expected, 2),
                "coverage": round(ok_runs / int(r.runs), 4) if r.runs else None,
                "failed": int(r.failed),
                "partially_checked_share": round(int(r.partial) / int(r.runs), 4)
                if r.runs
                else None,
                # Null, not 0 ms, when nothing ran.
                "latency_ms": {
                    "p50": round(float(r.p50), 2) if r.p50 is not None else None,
                    "p95": round(float(r.p95), 2) if r.p95 is not None else None,
                },
                "overturn_rate": round(overturned / decided, 4) if decided else None,
                "reviewed": decided,
                "measured": measured.get(r.detector),
                "version": r.version,
                "model": (
                    {"repo": model.repo, "revision": model.revision, "licence": model.licence}
                    if model
                    else None
                ),
            }
        )
    seen = {r.detector for r in rows}
    for name, ok in loaded.items():
        if name not in seen:
            model = MODELS.get(name)
            out.append(
                {
                    "detector": name,
                    "side": None,
                    "status": status(0, 0, 0, 0.0, ok),
                    "runs": 0,
                    "fired": 0,
                    "fire_rate": None,
                    "expected_fires": 0.0,
                    "coverage": None,
                    "failed": 0,
                    "partially_checked_share": None,
                    "latency_ms": {"p50": None, "p95": None},
                    "overturn_rate": None,
                    "reviewed": 0,
                    "measured": measured.get(name),
                    "version": None,
                    "model": (
                        {"repo": model.repo, "revision": model.revision, "licence": model.licence}
                        if model
                        else None
                    ),
                }
            )
    out.append(await _groundedness(session, s, bound, overturns, measured))
    return {
        "window": w.as_json(),
        "detectors": out,
        "silent_after_expected": SILENT_EXPECTED,
        "redteam": REDTEAM,
    }


async def _groundedness(
    session: AsyncSession,
    s: windows.Scope,
    bound: dict[str, Any],
    overturns: dict[str, tuple[int, int]],
    measured: dict[str, Any],
) -> dict[str, Any]:
    """The answer check runs after the answer has gone, in the gateway's background,
    and is recorded apart from the inline detectors. "Fired" is an answer scored
    under the line; a skip for length or a busy pool is capacity, not failure."""
    r = (
        await session.execute(
            text(f"""
                SELECT
                  count(*) FILTER (WHERE at >= :start) AS runs,
                  count(*) FILTER (WHERE at >= :start AND status = 'checked') AS checked,
                  count(*) FILTER (WHERE at >= :start AND status = 'failed') AS failed,
                  count(*) FILTER (WHERE at >= :start AND status LIKE 'skipped%') AS partial,
                  count(*) FILTER (WHERE at >= :start AND status = 'checked'
                    AND score < {GROUNDED_LINE}) AS fired,
                  count(*) FILTER (WHERE at < :start AND status = 'checked') AS history_runs,
                  count(*) FILTER (WHERE at < :start AND status = 'checked'
                    AND score < {GROUNDED_LINE}) AS history_fired,
                  max(model_version) AS version
                FROM telemetry.grounding_checks
                WHERE {s.where()} AND NOT is_test AND at >= :history AND at < :end
            """),
            bound,
        )
    ).one()
    runs, checked = int(r.runs), int(r.checked)
    rate = int(r.history_fired) / int(r.history_runs) if r.history_runs else 0.0
    decided, overturned = overturns.get("groundedness", (0, 0))
    model = MODELS["groundedness"]
    return {
        "detector": "groundedness",
        "side": "response",
        "status": status(
            runs,
            int(r.failed),
            int(r.fired),
            rate * checked,
            model.key in runtime.status()["loaded"],
        ),
        "runs": runs,
        "fired": int(r.fired),
        "fire_rate": round(int(r.fired) / checked, 4) if checked else None,
        "expected_fires": round(rate * checked, 2),
        "coverage": round(checked / runs, 4) if runs else None,
        "failed": int(r.failed),
        "partially_checked_share": round(int(r.partial) / runs, 4) if runs else None,
        # Not timed per check: it runs after the answer, off the request path.
        "latency_ms": {"p50": None, "p95": None},
        "overturn_rate": round(overturned / decided, 4) if decided else None,
        "reviewed": decided,
        "measured": measured.get("groundedness"),
        "version": r.version,
        "model": {"repo": model.repo, "revision": model.revision, "licence": model.licence},
    }
