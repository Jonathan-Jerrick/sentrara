"""The dashboard's aggregates, grouped in the database so each returns a handful of
rows however much traffic is behind it. Test-key calls are excluded."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.providers.registry import DEMO

# The groundedness line, as the check and the "Unsupported fee answers"
# template use it.
GROUNDED_LINE = 0.5

# Fixed fragments, chosen by key, so nothing from a request reaches the SQL.
_TRAFFIC = {
    "all": "",
    "real": f"AND {{alias}}provider <> '{DEMO.id}'",
    "demo": f"AND {{alias}}provider = '{DEMO.id}'",
}


@dataclass(frozen=True, slots=True)
class Scope:
    organization_id: uuid.UUID
    application_id: uuid.UUID
    traffic: str = "all"

    @property
    def params(self) -> dict[str, uuid.UUID]:
        return {"org": self.organization_id, "app": self.application_id}

    def only(self, alias: str = "") -> str:
        return _TRAFFIC[self.traffic].format(alias=alias)


def _number(value: Any) -> float | None:
    return float(value) if value is not None else None


def _since(days: int) -> datetime:
    return datetime.now(UTC) - timedelta(days=days)


async def headline(session: AsyncSession, scope: Scope, days: int) -> dict[str, Any]:
    """Volume, spend, outcomes and latency — one pass over one index.

    `percentile_cont` rather than an average: latency distributions have a long
    tail, and a mean hides exactly the slow calls somebody is complaining about.
    """
    row = (
        await session.execute(
            text(f"""
                SELECT
                  count(*)                                             AS calls,
                  coalesce(sum(tokens_in), 0)                          AS tokens_in,
                  coalesce(sum(tokens_out), 0)                         AS tokens_out,
                  coalesce(sum(cost_usd), 0)                           AS cost_usd,
                  count(*) FILTER (WHERE outcome = 'allowed')          AS allowed,
                  count(*) FILTER (WHERE outcome = 'flagged')          AS flagged,
                  count(*) FILTER (WHERE outcome = 'redacted')         AS redacted,
                  count(*) FILTER (WHERE outcome = 'blocked')          AS blocked,
                  count(*) FILTER (WHERE outcome = 'refused')          AS refused,
                  count(*) FILTER (WHERE status  = 'error')            AS errors,
                  count(*) FILTER (WHERE cache_hit)                    AS cache_hits,
                  count(*) FILTER (WHERE provider = '{DEMO.id}')       AS demo_calls,
                  count(*) FILTER (WHERE customer_id IS NULL AND status <> 'refused') AS anonymous,
                  count(*) FILTER (WHERE status <> 'refused')          AS checked,
                  count(*) FILTER (WHERE signals ? 'partially_checked') AS partially_checked,
                  -- What enforcement *would* have done on calls it was not
                  -- allowed to touch. Excludes the ones actually blocked, or an
                  -- enforcing policy reports its own successful blocks as a
                  -- warning about switching it on.
                  count(*) FILTER (
                    WHERE shadow_outcome = 'blocked' AND outcome <> 'blocked'
                  )                                                    AS would_block,
                  percentile_cont(0.5)  WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status <> 'refused')  AS p50,
                  percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status <> 'refused')  AS p95,
                  percentile_cont(0.5)  WITHIN GROUP (ORDER BY overhead_ms) FILTER (WHERE status <> 'refused') AS overhead_p50,
                  percentile_cont(0.95) WITHIN GROUP (ORDER BY overhead_ms) FILTER (WHERE status <> 'refused') AS overhead_p95
                FROM ledger.call_records
                WHERE organization_id = :org AND application_id = :app
                  AND NOT is_test AND created_at >= :since {scope.only()}
            """),
            {**scope.params, "since": _since(days)},
        )
    ).one()

    return {
        "calls": row.calls,
        "tokens_in": int(row.tokens_in),
        "tokens_out": int(row.tokens_out),
        "cost_usd": float(row.cost_usd),
        "outcomes": {
            "allowed": row.allowed,
            "flagged": row.flagged,
            "redacted": row.redacted,
            "blocked": row.blocked,
            "refused": row.refused,
        },
        "errors": row.errors,
        "cache_hits": row.cache_hits,
        "demo_calls": row.demo_calls,
        # Calls with no customer id: no allowance, suspension, history or dispute.
        "anonymous_calls": row.anonymous,
        # Checks that did not finish in time: capacity, not a review question.
        "checked_calls": row.checked,
        "partially_checked": row.partially_checked,
        "would_block": row.would_block,
        # None, not 0, when there is no traffic: zero would read as "instant".
        "latency": {
            "p50_ms": _number(row.p50),
            "p95_ms": _number(row.p95),
            "overhead_p50_ms": _number(row.overhead_p50),
            "overhead_p95_ms": _number(row.overhead_p95),
        },
    }


async def month_to_date(session: AsyncSession, scope: Scope) -> Decimal:
    """Spend since the first of the month, which is what a cap is measured against."""
    total = (
        await session.execute(
            text("""
                SELECT coalesce(sum(cost_usd), 0) AS spent
                FROM ledger.call_records
                WHERE organization_id = :org AND application_id = :app
                  AND NOT is_test
                  AND created_at >= date_trunc('month', now() AT TIME ZONE 'utc')
            """),
            scope.params,
        )
    ).scalar_one()
    return Decimal(str(total))


async def daily(session: AsyncSession, scope: Scope, days: int) -> list[dict[str, Any]]:
    """One row per day that had traffic.

    `generate_series` would fill the gaps, but an empty day is better drawn as
    a gap than as a real zero — and the chart can decide that for itself.
    """
    rows = (
        await session.execute(
            text(f"""
                SELECT
                  date_trunc('day', created_at) AS day,
                  count(*)                      AS calls,
                  coalesce(sum(cost_usd), 0)    AS cost_usd,
                  count(*) FILTER (WHERE outcome = 'blocked') AS blocked,
                  count(*) FILTER (WHERE outcome = 'flagged') AS flagged
                FROM ledger.call_records
                WHERE organization_id = :org AND application_id = :app
                  AND NOT is_test AND created_at >= :since {scope.only()}
                GROUP BY 1
                ORDER BY 1
            """),
            {**scope.params, "since": _since(days)},
        )
    ).all()

    return [
        {
            "day": row.day.date().isoformat(),
            "calls": row.calls,
            "cost_usd": float(row.cost_usd),
            "blocked": row.blocked,
            "flagged": row.flagged,
        }
        for row in rows
    ]


async def by_model(session: AsyncSession, scope: Scope, days: int) -> list[dict[str, Any]]:
    """Per model, so a cost spike can be attributed rather than just noticed."""
    rows = (
        await session.execute(
            text(f"""
                SELECT
                  model, provider,
                  count(*)                     AS calls,
                  coalesce(sum(tokens_in), 0)  AS tokens_in,
                  coalesce(sum(tokens_out), 0) AS tokens_out,
                  coalesce(sum(cost_usd), 0)   AS cost_usd,
                  percentile_cont(0.5)  WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status <> 'refused')  AS p50,
                  percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status <> 'refused')  AS p95,
                  percentile_cont(0.95) WITHIN GROUP (ORDER BY overhead_ms) FILTER (WHERE status <> 'refused') AS overhead_p95
                FROM ledger.call_records
                WHERE organization_id = :org AND application_id = :app
                  AND NOT is_test AND created_at >= :since {scope.only()}
                GROUP BY model, provider
                ORDER BY count(*) DESC
            """),
            {**scope.params, "since": _since(days)},
        )
    ).all()

    return [
        {
            "model": row.model,
            "provider": row.provider,
            "calls": row.calls,
            "tokens_in": int(row.tokens_in),
            "tokens_out": int(row.tokens_out),
            "cost_usd": float(row.cost_usd),
            "p50_latency_ms": float(row.p50 or 0),
            "p95_latency_ms": float(row.p95 or 0),
            "p95_overhead_ms": float(row.overhead_p95 or 0),
        }
        for row in rows
    ]


async def signals(session: AsyncSession, scope: Scope, days: int) -> list[dict[str, Any]]:
    """Findings by kind, unnested in SQL with `jsonb_each` rather than in Python."""
    rows = (
        await session.execute(
            text(f"""
                SELECT finding.key AS kind, count(*) AS calls
                FROM ledger.call_records,
                     LATERAL jsonb_each(signals -> 'findings') AS finding
                WHERE organization_id = :org AND application_id = :app
                  AND NOT is_test {scope.only()}
                  AND created_at >= :since
                  AND jsonb_typeof(signals -> 'findings') = 'object'
                GROUP BY finding.key
                ORDER BY count(*) DESC, finding.key
                LIMIT 12
            """),
            {**scope.params, "since": _since(days)},
        )
    ).all()
    return [{"kind": row.kind, "calls": row.calls} for row in rows]


async def policies(session: AsyncSession, scope: Scope, days: int) -> list[dict[str, Any]]:
    """Which policy is deciding things, and how often.

    Credited to the policy that produced the strongest verdict, which is the
    one a person will open when they ask why a call was stopped.
    """
    rows = (
        await session.execute(
            text(f"""
                SELECT
                  p.name,
                  p.mode,
                  count(*)                                    AS matched,
                  count(*) FILTER (WHERE c.outcome = 'blocked') AS blocked,
                  count(*) FILTER (
                    WHERE c.shadow_outcome = 'blocked' AND c.outcome <> 'blocked'
                  )                                           AS would_block
                FROM ledger.call_records c
                JOIN governance.policies p
                  ON p.id = c.policy_id AND p.organization_id = c.organization_id
                WHERE c.organization_id = :org AND c.application_id = :app
                  AND NOT c.is_test AND c.created_at >= :since {scope.only("c.")}
                GROUP BY p.name, p.mode
                ORDER BY count(*) DESC
                LIMIT 10
            """),
            {**scope.params, "since": _since(days)},
        )
    ).all()
    return [
        {
            "name": row.name,
            "mode": row.mode,
            "matched": row.matched,
            "blocked": row.blocked,
            "would_block": row.would_block,
        }
        for row in rows
    ]


async def risk_histogram(session: AsyncSession, scope: Scope, days: int) -> list[dict[str, Any]]:
    """Risk in five buckets: a distribution, since an average describes no real call."""
    rows = (
        await session.execute(
            text(f"""
                SELECT
                  least(width_bucket(risk_score, 0, 1, 5), 5) AS bucket,
                  count(*) AS calls
                FROM ledger.call_records
                WHERE organization_id = :org AND application_id = :app
                  AND NOT is_test AND created_at >= :since {scope.only()}
                GROUP BY 1
                ORDER BY 1
            """),
            {**scope.params, "since": _since(days)},
        )
    ).all()

    found = {int(row.bucket): row.calls for row in rows}
    labels = ["0–0.2", "0.2–0.4", "0.4–0.6", "0.6–0.8", "0.8–1.0"]
    # Every bucket, present or not: a histogram with missing bars misreads as a
    # different distribution rather than as an empty one.
    return [
        {"bucket": label, "calls": found.get(index + 1, 0)} for index, label in enumerate(labels)
    ]


async def detectors(session: AsyncSession, scope: Scope, days: int) -> list[dict[str, Any]]:
    """Per-detector health (ran, fired, latency) from `telemetry.detector_runs`; a
    detector that never ran has no latency rather than zero."""
    rows = (
        await session.execute(
            text("""
                SELECT
                  detector,
                  side,
                  max(tier)                                     AS tier,
                  max(version)                                  AS version,
                  count(*)                                      AS runs,
                  count(*) FILTER (WHERE degraded)              AS degraded,
                  count(*) FILTER (WHERE NOT degraded AND signals > 0) AS fired,
                  -- Only the runs that happened. Including degraded rows would
                  -- report a detector as fast precisely when it is broken,
                  -- since a detector that never loaded returns instantly.
                  percentile_cont(0.5) WITHIN GROUP (
                    ORDER BY latency_ms
                  ) FILTER (WHERE NOT degraded)                 AS p50,
                  percentile_cont(0.95) WITHIN GROUP (
                    ORDER BY latency_ms
                  ) FILTER (WHERE NOT degraded)                 AS p95
                FROM telemetry.detector_runs
                WHERE organization_id = :org AND application_id = :app AND at >= :since
                GROUP BY detector, side
                ORDER BY max(tier), detector, side
            """),
            {**scope.params, "since": _since(days)},
        )
    ).all()

    return [
        {
            "detector": row.detector,
            "side": row.side,
            "tier": int(row.tier),
            "version": row.version,
            "runs": row.runs,
            "fired": row.fired,
            "degraded": row.degraded,
            "fire_rate": round(row.fired / row.runs, 4) if row.runs else 0.0,
            "degraded_rate": round(row.degraded / row.runs, 4) if row.runs else 0.0,
            # Null, not zero, when nothing ran: zero would show a detector
            # that was down all week as the fastest one.
            "p50_ms": float(row.p50) if row.p50 is not None else None,
            "p95_ms": float(row.p95) if row.p95 is not None else None,
        }
        for row in rows
    ]


async def coverage(session: AsyncSession, scope: Scope, days: int) -> dict[str, Any]:
    """How much traffic was scanned with every detector working: a block rate means
    nothing without it."""
    row = (
        await session.execute(
            text(f"""
                SELECT
                  count(*)                                        AS calls,
                  count(*) FILTER (
                    WHERE coalesce((signals -> 'coverage')::numeric, 1) >= 1
                  )                                               AS fully_scanned,
                  avg(coalesce((signals -> 'coverage')::numeric, 1)) AS mean_coverage
                FROM ledger.call_records
                WHERE organization_id = :org AND application_id = :app
                  AND NOT is_test AND created_at >= :since {scope.only()}
            """),
            {**scope.params, "since": _since(days)},
        )
    ).one()

    calls = row.calls or 0
    return {
        "calls": calls,
        "fully_scanned": row.fully_scanned or 0,
        "degraded_calls": calls - (row.fully_scanned or 0),
        "mean_coverage": float(row.mean_coverage or 1.0),
    }


async def grounding(session: AsyncSession, scope: Scope, days: int) -> dict[str, Any]:
    """Answers checked against their documents; skipped checks are counted apart."""
    row = (
        await session.execute(
            text("""
                SELECT
                  count(*) FILTER (WHERE status = 'checked')                AS checked,
                  count(*) FILTER (WHERE status = 'checked' AND score < :line) AS unsupported,
                  count(*) FILTER (WHERE status LIKE 'skipped%' OR status = 'failed') AS skipped,
                  count(*) FILTER (WHERE outcome = 'flagged')               AS flagged
                FROM telemetry.grounding_checks
                WHERE organization_id = :org AND application_id = :app
                  AND NOT is_test AND at >= :since
            """),
            {**scope.params, "since": _since(days), "line": GROUNDED_LINE},
        )
    ).one()
    return {
        "checked": row.checked,
        "unsupported": row.unsupported,
        "skipped": row.skipped,
        "flagged": row.flagged,
    }
