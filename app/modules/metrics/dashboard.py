"""The full dashboard: nine groups, every figure grouped in Postgres, all in one
request, for the organisation or one application over a window, each headline
beside the same figure for the window before it. Test-key calls are left out.

Two rules from the first build hold: calls and cost are separate series, never
one chart with two scales; and a latency that has no runs is null, never 0 ms.
"""

from __future__ import annotations

import calendar
import time
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models import Organization
from app.db.redis import UNAVAILABLE, Purpose, client
from app.deps import SessionDep
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission, allows, sees_customers
from app.modules.ledger import emit
from app.modules.ledger.router import Traffic
from app.modules.metrics import window as windows

router = APIRouter(prefix="/api/v1/dashboard", tags=["metrics"])

GROUNDED_LINE = 0.5
MODEL_DETECTORS = ["injection", "toxicity", "topic", "entities"]
IST = timedelta(hours=5, minutes=30)
# Finding kinds grouped as the PRD names them.
CATEGORY_SQL = """
    CASE
      WHEN k LIKE 'secret.%' THEN 'secrets'
      WHEN k IN ('pii.aadhaar','pii.pan','pii.gstin','pii.ifsc','pii.passport_in')
        THEN 'indian_identifiers'
      WHEN k LIKE 'pii.%' THEN 'personal_data'
      WHEN k LIKE 'injection.%' THEN 'injection'
      WHEN k LIKE 'toxicity.%' THEN 'toxicity'
      WHEN k LIKE 'topic.%' THEN 'off_topic'
      ELSE 'other'
    END"""


def pair(current: Any, previous: Any) -> dict[str, Any]:
    return {"value": current, "previous": previous}


def _f(value: Any) -> float | None:
    # The ledger's own scale (NUMERIC, eight places): one call on a small model
    # costs millionths of a dollar, and fewer places would disagree with it.
    return round(float(value), 8) if value is not None else None


def _rate(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


async def _rows(session: AsyncSession, sql: str, bound: dict[str, Any]) -> list[Any]:
    return list((await session.execute(text(sql), bound)).all())


async def headline(session: AsyncSession, s: windows.Scope, w: windows.Window) -> dict[str, Any]:
    """Every per-call figure for both windows in one pass over the range."""
    now, before = "created_at >= :start", "created_at < :start"
    answered = "status <> 'refused'"
    rows = await _rows(
        session,
        f"""
        SELECT
          count(*) FILTER (WHERE {now}) AS calls, count(*) FILTER (WHERE {before}) AS p_calls,
          count(DISTINCT customer_id) FILTER (WHERE {now}) AS customers,
          count(DISTINCT customer_id) FILTER (WHERE {before}) AS p_customers,
          count(*) FILTER (WHERE {now} AND outcome = 'allowed') AS allowed,
          count(*) FILTER (WHERE {before} AND outcome = 'allowed') AS p_allowed,
          count(*) FILTER (WHERE {now} AND outcome = 'redacted') AS redacted,
          count(*) FILTER (WHERE {before} AND outcome = 'redacted') AS p_redacted,
          count(*) FILTER (WHERE {now} AND outcome = 'flagged') AS flagged,
          count(*) FILTER (WHERE {before} AND outcome = 'flagged') AS p_flagged,
          count(*) FILTER (WHERE {now} AND outcome = 'blocked') AS blocked,
          count(*) FILTER (WHERE {before} AND outcome = 'blocked') AS p_blocked,
          count(*) FILTER (WHERE {now} AND outcome = 'refused') AS refused,
          count(*) FILTER (WHERE {before} AND outcome = 'refused') AS p_refused,
          count(*) FILTER (WHERE {now}
            AND error_code IN ('customer_suspended', 'suspended_by_policy')) AS suspended,
          count(*) FILTER (WHERE {before}
            AND error_code IN ('customer_suspended', 'suspended_by_policy')) AS p_suspended,
          count(*) FILTER (WHERE {now} AND shadow_outcome = 'blocked'
            AND outcome <> 'blocked') AS would_block,
          count(*) FILTER (WHERE {now} AND shadow_outcome = 'redacted'
            AND outcome NOT IN ('redacted', 'blocked')) AS would_redact,
          count(*) FILTER (WHERE {now} AND shadow_outcome = 'flagged'
            AND outcome = 'allowed') AS would_flag,
          coalesce(sum(tokens_in) FILTER (WHERE {now}), 0) AS tokens_in,
          coalesce(sum(tokens_out) FILTER (WHERE {now}), 0) AS tokens_out,
          coalesce(sum(tokens_reasoning) FILTER (WHERE {now}), 0) AS tokens_reasoning,
          coalesce(sum(tokens_in + tokens_out) FILTER (WHERE {before}), 0) AS p_tokens,
          coalesce(sum(cost_usd) FILTER (WHERE {now}), 0) AS cost,
          coalesce(sum(cost_usd) FILTER (WHERE {before}), 0) AS p_cost,
          count(*) FILTER (WHERE {now} AND cache_hit) AS cache_hits,
          count(*) FILTER (WHERE {before} AND cache_hit) AS p_cache_hits,
          count(*) FILTER (WHERE {now} AND {answered}) AS answered,
          count(*) FILTER (WHERE {before} AND {answered}) AS p_answered,
          count(*) FILTER (WHERE {now} AND {answered} AND signals ? 'partially_checked') AS partial,
          count(*) FILTER (WHERE {before} AND {answered} AND signals ? 'partially_checked')
            AS p_partial,
          avg(coalesce((signals -> 'coverage')::numeric, 1)) FILTER (WHERE {now} AND {answered})
            AS coverage,
          avg(coalesce((signals -> 'coverage')::numeric, 1)) FILTER (WHERE {before} AND {answered})
            AS p_coverage,
          count(*) FILTER (WHERE {now} AND status = 'error') AS provider_errors,
          count(*) FILTER (WHERE {before} AND status = 'error') AS p_provider_errors,
          count(*) FILTER (WHERE {now} AND error_code = 'budget_exhausted') AS budget_402,
          count(*) FILTER (WHERE {now}
            AND error_code IN ('rate_limited', 'allowance_exhausted')) AS limit_429,
          count(*) FILTER (WHERE {now} AND outcome = 'refused'
            AND coalesce(error_code, '') NOT IN ('budget_exhausted', 'rate_limited',
              'allowance_exhausted')) AS client_4xx,
          percentile_cont(0.5) WITHIN GROUP (ORDER BY overhead_ms)
            FILTER (WHERE {now} AND {answered}) AS added_p50,
          percentile_cont(0.95) WITHIN GROUP (ORDER BY overhead_ms)
            FILTER (WHERE {now} AND {answered}) AS added_p95,
          percentile_cont(0.99) WITHIN GROUP (ORDER BY overhead_ms)
            FILTER (WHERE {now} AND {answered}) AS added_p99,
          percentile_cont(0.95) WITHIN GROUP (ORDER BY overhead_ms)
            FILTER (WHERE {before} AND {answered}) AS p_added_p95,
          percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms - overhead_ms)
            FILTER (WHERE {now} AND {answered} AND status = 'ok') AS provider_p50,
          percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms - overhead_ms)
            FILTER (WHERE {now} AND {answered} AND status = 'ok') AS provider_p95,
          percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_ms - overhead_ms)
            FILTER (WHERE {now} AND {answered} AND status = 'ok') AS provider_p99,
          percentile_cont(0.5) WITHIN GROUP (ORDER BY ttft_ms)
            FILTER (WHERE {now} AND ttft_ms IS NOT NULL) AS ttft_p50,
          percentile_cont(0.95) WITHIN GROUP (ORDER BY ttft_ms)
            FILTER (WHERE {now} AND ttft_ms IS NOT NULL) AS ttft_p95
        FROM ledger.call_records
        WHERE {s.calls()} AND created_at >= :prev AND created_at < :end
        """,
        {**s.params(), **w.params()},
    )
    return dict(rows[0]._mapping)


async def recording_refusals(session: AsyncSession, s: windows.Scope, w: windows.Window) -> int:
    rows = await _rows(
        session,
        f"SELECT count(*) AS n FROM telemetry.recording_refusals WHERE {s.where()} "
        "AND NOT is_test AND at >= :start AND at < :end",
        {**s.params(), **w.params()},
    )
    return int(rows[0].n)


async def traffic_group(
    session: AsyncSession, s: windows.Scope, w: windows.Window, head: dict[str, Any]
) -> dict[str, Any]:
    peaks = await _rows(
        session,
        f"""
        SELECT current, max(n) AS peak FROM (
          SELECT date_trunc('minute', created_at) AS minute, created_at >= :start AS current,
                 count(*) AS n
          FROM ledger.call_records
          WHERE {s.calls()} AND created_at >= :prev AND created_at < :end
          GROUP BY 1, 2
        ) per_minute
        GROUP BY current
        """,
        {**s.params(), **w.params()},
    )
    peak = {bool(r.current): int(r.peak) for r in peaks}
    by_app = await _rows(
        session,
        f"""
        SELECT a.name, c.application_id, count(*) AS calls,
               count(DISTINCT c.customer_id) AS customers
        FROM ledger.call_records c JOIN identity.applications a ON a.id = c.application_id
        WHERE {s.calls("c")} AND c.created_at >= :start AND c.created_at < :end
        GROUP BY a.name, c.application_id ORDER BY calls DESC
        """,
        {**s.params(), **w.params()},
    )
    per = _rate(int(head["calls"]), int(head["customers"]))
    p_per = _rate(int(head["p_calls"]), int(head["p_customers"]))
    return {
        "calls": pair(head["calls"], head["p_calls"]),
        "active_customers": pair(head["customers"], head["p_customers"]),
        "calls_per_customer": pair(per, p_per),
        "peak_per_minute": pair(peak.get(True, 0), peak.get(False, 0)),
        "by_application": [
            {"application": r.name, "application_id": str(r.application_id), "calls": r.calls,
             "customers": r.customers}
            for r in by_app
        ],
    }  # fmt: skip


async def series(
    session: AsyncSession, s: windows.Scope, w: windows.Window
) -> list[dict[str, Any]]:
    """One row per hour or day that had traffic: calls and cost come out together
    but are drawn as two charts."""
    unit = "hour" if w.bucket == "hour" else "day"
    rows = await _rows(
        session,
        f"""
        SELECT date_trunc('{unit}', created_at) AS at,
               count(*) AS calls, coalesce(sum(cost_usd), 0) AS cost,
               count(*) FILTER (WHERE outcome = 'allowed') AS allowed,
               count(*) FILTER (WHERE outcome = 'redacted') AS redacted,
               count(*) FILTER (WHERE outcome = 'flagged') AS flagged,
               count(*) FILTER (WHERE outcome = 'blocked') AS blocked,
               count(*) FILTER (WHERE outcome = 'refused') AS refused,
               count(*) FILTER (WHERE EXISTS (
                 SELECT 1 FROM jsonb_object_keys(coalesce(signals -> 'findings', '{{}}'::jsonb)) k
                 WHERE k LIKE 'injection.%')) AS attacks
        FROM ledger.call_records
        WHERE {s.calls()} AND created_at >= :start AND created_at < :end
        GROUP BY 1 ORDER BY 1
        """,
        {**s.params(), **w.params()},
    )
    return [
        {"at": r.at.isoformat(), "calls": r.calls, "cost_usd": _f(r.cost), "allowed": r.allowed,
         "redacted": r.redacted, "flagged": r.flagged, "blocked": r.blocked, "refused": r.refused,
         "attacks": r.attacks}
        for r in rows
    ]  # fmt: skip


async def outcomes(
    session: AsyncSession, s: windows.Scope, w: windows.Window, head: dict[str, Any]
) -> dict[str, Any]:
    total, p_total = int(head["calls"]), int(head["p_calls"])
    names = ("allowed", "redacted", "flagged", "blocked", "suspended", "refused")
    by_policy = await _rows(
        session,
        f"""
        SELECT p.display_name,
               -- The mode it acted in on each call, not the latest revision's.
               coalesce(c.policy_mode, p.mode) AS mode, count(*) AS acted,
               count(*) FILTER (WHERE c.outcome = 'blocked') AS blocked,
               count(*) FILTER (WHERE c.outcome = 'redacted') AS redacted,
               count(*) FILTER (WHERE c.outcome = 'flagged') AS flagged
        FROM ledger.call_records c
        JOIN governance.policies p ON p.id = c.policy_id AND p.organization_id = c.organization_id
        WHERE {s.calls("c")} AND c.created_at >= :start AND c.created_at < :end
        GROUP BY 1, 2 ORDER BY acted DESC LIMIT 10
        """,
        {**s.params(), **w.params()},
    )
    by_app = await _rows(
        session,
        f"""
        SELECT a.name, count(*) AS calls,
               count(*) FILTER (WHERE c.outcome = 'blocked') AS blocked,
               count(*) FILTER (WHERE c.outcome = 'redacted') AS redacted,
               count(*) FILTER (WHERE c.outcome = 'flagged') AS flagged
        FROM ledger.call_records c JOIN identity.applications a ON a.id = c.application_id
        WHERE {s.calls("c")} AND c.created_at >= :start AND c.created_at < :end
        GROUP BY a.name ORDER BY calls DESC
        """,
        {**s.params(), **w.params()},
    )
    return {
        "counts": {n: pair(head[n], head[f"p_{n}"]) for n in names},
        "rates": {n: pair(_rate(int(head[n]), total), _rate(int(head[f"p_{n}"]), p_total))
                  for n in names},
        "would_have": {"blocked": head["would_block"], "redacted": head["would_redact"],
                       "flagged": head["would_flag"]},
        "by_policy": [{"policy": r.display_name, "mode": r.mode, "acted": r.acted,
                       "blocked": r.blocked, "redacted": r.redacted, "flagged": r.flagged}
                      for r in by_policy],
        "by_application": [{"application": r.name, "calls": r.calls, "blocked": r.blocked,
                            "redacted": r.redacted, "flagged": r.flagged} for r in by_app],
    }  # fmt: skip


async def protection(
    session: AsyncSession, s: windows.Scope, w: windows.Window, label: windows.Pseudonyms
) -> dict[str, Any]:
    categories = await _rows(
        session,
        f"""
        SELECT category, count(DISTINCT call_id) FILTER (WHERE current) AS calls,
               count(DISTINCT call_id) FILTER (WHERE NOT current) AS previous
        FROM (
          SELECT c.call_id, c.created_at >= :start AS current, {CATEGORY_SQL} AS category
          FROM ledger.call_records c,
               jsonb_object_keys(coalesce(c.signals -> 'findings', '{{}}'::jsonb)) AS k
          WHERE {s.calls("c")} AND c.created_at >= :prev AND c.created_at < :end
        ) t
        GROUP BY category ORDER BY calls DESC
        """,
        {**s.params(), **w.params()},
    )
    rules = await _rows(
        session,
        f"""
        SELECT coalesce(p.display_name, pol.key) AS policy, rule, count(*) AS fired
        FROM ledger.call_records c
        CROSS JOIN LATERAL jsonb_each(coalesce(c.signals -> 'policies', '{{}}'::jsonb)) AS pol
        CROSS JOIN LATERAL jsonb_array_elements_text(
          coalesce(pol.value -> 'matched', '[]'::jsonb)) AS rule
        LEFT JOIN governance.policies p ON p.organization_id = :org AND p.name = pol.key
        WHERE {s.calls("c")} AND c.created_at >= :start AND c.created_at < :end
          AND pol.value ->> 'mode' = 'enforce'
        GROUP BY 1, 2 ORDER BY fired DESC LIMIT 10
        """,
        {**s.params(), **w.params()},
    )
    rows = await _rows(
        session,
        f"""
        SELECT customer_id, count(*) AS blocks FROM ledger.call_records
        WHERE {s.calls()} AND created_at >= :start AND created_at < :end
          AND outcome = 'blocked' AND customer_id IS NOT NULL
        GROUP BY customer_id ORDER BY blocks DESC, customer_id LIMIT 10
        """,
        {**s.params(), **w.params()},
    )
    top = [{"customer_id": label(r.customer_id), "blocks": r.blocks} for r in rows]
    return {
        "categories": [{"category": r.category, **pair(r.calls, r.previous)} for r in categories],
        "rules": [{"policy": r.policy, "rule": r.rule, "fired": r.fired} for r in rules],
        "customers_most_blocked": top,
    }


async def quality(
    session: AsyncSession, s: windows.Scope, w: windows.Window, head: dict[str, Any]
) -> dict[str, Any]:
    bound = {**s.params(), **w.params(), "line": GROUNDED_LINE}
    grounding = (
        await _rows(
            session,
            f"""
            SELECT count(*) FILTER (WHERE at >= :start AND status = 'checked') AS checked,
                   count(*) FILTER (WHERE at >= :start AND status = 'checked' AND score >= :line)
                     AS grounded,
                   count(*) FILTER (WHERE at < :start AND status = 'checked') AS p_checked,
                   count(*) FILTER (WHERE at < :start AND status = 'checked' AND score >= :line)
                     AS p_grounded
            FROM telemetry.grounding_checks
            WHERE {s.where()} AND NOT is_test AND at >= :prev AND at < :end
            """,
            bound,
        )
    )[0]
    disputes = (
        await _rows(
            session,
            f"""
            SELECT count(*) FILTER (WHERE created_at >= :start) AS now,
                   count(*) FILTER (WHERE created_at < :start) AS before
            FROM governance.disputes
            WHERE {s.marked()} AND created_at >= :prev AND created_at < :end
            """,
            bound,
        )
    )[0]
    decided = (
        await _rows(
            session,
            f"""
            SELECT count(*) FILTER (WHERE decided_at >= :start) AS now,
                   count(*) FILTER (WHERE decided_at >= :start AND status = 'overturned')
                     AS overturned,
                   count(*) FILTER (WHERE decided_at < :start) AS p_now,
                   count(*) FILTER (WHERE decided_at < :start AND status = 'overturned')
                     AS p_overturned
            FROM governance.review_items
            WHERE {s.marked()} AND status <> 'open' AND source <> 'suspension'
              AND decided_at >= :prev AND decided_at < :end
            """,
            bound,
        )
    )[0]
    by_detector = await _rows(
        session,
        f"""
        SELECT d AS detector, count(*) AS decided,
               count(*) FILTER (WHERE status = 'overturned') AS overturned
        FROM governance.review_items, unnest(detectors) AS d
        WHERE {s.marked()} AND status <> 'open' AND source <> 'suspension'
          AND decided_at >= :start AND decided_at < :end
        GROUP BY d ORDER BY decided DESC
        """,
        bound,
    )
    by_rule = await _rows(
        session,
        f"""
        SELECT coalesce(p.display_name, 'Unknown policy') AS policy, r AS rule, count(*) AS decided,
               count(*) FILTER (WHERE i.status = 'overturned') AS overturned
        FROM governance.review_items i
        CROSS JOIN LATERAL unnest(i.rules) AS r
        LEFT JOIN governance.policies p ON p.id = i.policy_id
        WHERE {s.marked("i")} AND i.status <> 'open' AND i.source <> 'suspension'
          AND i.decided_at >= :start AND i.decided_at < :end
        GROUP BY 1, 2 ORDER BY decided DESC LIMIT 10
        """,
        bound,
    )
    per_1000 = (
        round(1000 * disputes.now / head["calls"], 2) if head["calls"] else None,
        round(1000 * disputes.before / head["p_calls"], 2) if head["p_calls"] else None,
    )
    return {
        "grounded_share": pair(_rate(grounding.grounded, grounding.checked),
                               _rate(grounding.p_grounded, grounding.p_checked)),
        "checked_answers": pair(grounding.checked, grounding.p_checked),
        "unsupported": pair(grounding.checked - grounding.grounded,
                            grounding.p_checked - grounding.p_grounded),
        "disputes": pair(disputes.now, disputes.before),
        "disputes_per_1000": pair(*per_1000),
        "overturn_rate": pair(_rate(decided.overturned, decided.now),
                              _rate(decided.p_overturned, decided.p_now)),
        "by_detector": [{"detector": r.detector, "decided": r.decided, "overturned": r.overturned,
                         "overturn_rate": _rate(r.overturned, r.decided)} for r in by_detector],
        "by_rule": [{"policy": r.policy, "rule": r.rule, "decided": r.decided,
                     "overturned": r.overturned, "overturn_rate": _rate(r.overturned, r.decided)}
                    for r in by_rule],
    }  # fmt: skip


def month_of(now: datetime) -> date:
    """The IST calendar month, as allowances and budgets count."""
    return (now + IST).date().replace(day=1)


async def usage(session: AsyncSession, s: windows.Scope) -> dict[str, Any]:
    """This IST month, whatever the window: allowances are monthly."""
    month = month_of(datetime.now(UTC))
    bound = {**s.params(), "month": month}
    row = (
        await _rows(
            session,
            f"""
            WITH mine AS (
              SELECT coalesce(e.allowance_override, a.default_monthly_allowance_tokens) AS lim,
                     coalesce(u.tokens_in + u.tokens_out, 0) AS used,
                     coalesce(u.tokens_system, 0) AS system, coalesce(u.tokens_history, 0) AS history,
                     coalesce(u.tokens_latest, 0) AS latest,
                     coalesce(u.tokens_documents, 0) AS documents,
                     coalesce(u.tokens_out, 0) AS output, coalesce(u.tokens_reasoning, 0) AS reasoning
              FROM identity.end_users e
              JOIN identity.applications a ON a.id = e.application_id
              LEFT JOIN telemetry.customer_usage u
                ON u.end_user_id = e.id AND u.month = :month AND NOT u.is_test
              WHERE {s.where("e")}
            )
            SELECT
              count(*) FILTER (WHERE lim > 0 AND used > 0) AS with_allowance,
              count(*) FILTER (WHERE lim > 0 AND used > 0 AND used < 0.2 * lim) AS b0,
              count(*) FILTER (WHERE lim > 0 AND used >= 0.2 * lim AND used < 0.4 * lim) AS b1,
              count(*) FILTER (WHERE lim > 0 AND used >= 0.4 * lim AND used < 0.6 * lim) AS b2,
              count(*) FILTER (WHERE lim > 0 AND used >= 0.6 * lim AND used < 0.8 * lim) AS b3,
              count(*) FILTER (WHERE lim > 0 AND used >= 0.8 * lim AND used < lim) AS b4,
              count(*) FILTER (WHERE lim > 0 AND used >= lim) AS b5,
              coalesce(sum(system), 0) AS system, coalesce(sum(history), 0) AS history,
              coalesce(sum(latest), 0) AS latest, coalesce(sum(documents), 0) AS documents,
              coalesce(sum(output), 0) AS output, coalesce(sum(reasoning), 0) AS reasoning
            FROM mine
            """,
            bound,
        )
    )[0]
    top_ups = (
        await _rows(
            session,
            f"""
            SELECT count(*) AS n, coalesce(sum(t.tokens), 0) AS tokens
            FROM identity.allowance_top_ups t JOIN identity.end_users e ON e.id = t.end_user_id
            WHERE {s.where("e")} AND t.month = :month
            """,
            bound,
        )
    )[0]
    labels = ("0–20%", "20–40%", "40–60%", "60–80%", "80–99%", "100%")
    return {
        "month": month.isoformat(),
        "distribution": [
            {"bucket": label, "customers": int(getattr(row, f"b{i}"))}
            for i, label in enumerate(labels)
        ],
        "customers_with_usage": int(row.with_allowance),
        "near_cap": int(row.b4),
        "at_cap": int(row.b5),
        "by_reason": {
            k: int(getattr(row, k))
            for k in ("system", "history", "latest", "documents", "output", "reasoning")
        },
        "by_reason_estimated": True,
        "top_ups": {"granted": int(top_ups.n), "tokens": int(top_ups.tokens)},
    }


async def savings(
    session: AsyncSession, s: windows.Scope, w: windows.Window, head: dict[str, Any]
) -> dict[str, Any]:
    rows = await _rows(
        session,
        f"""
        SELECT mechanism, basis,
               coalesce(sum(tokens) FILTER (WHERE at >= :start), 0) AS tokens,
               coalesce(sum(cost_usd) FILTER (WHERE at >= :start), 0) AS usd,
               coalesce(sum(tokens) FILTER (WHERE at < :start), 0) AS p_tokens,
               coalesce(sum(cost_usd) FILTER (WHERE at < :start), 0) AS p_usd,
               count(*) FILTER (WHERE at >= :start) AS events
        FROM telemetry.savings_events
        WHERE {s.where()} AND NOT is_test AND at >= :prev AND at < :end
        GROUP BY mechanism, basis ORDER BY mechanism, basis
        """,
        {**s.params(), **w.params()},
    )
    by_app = await _rows(
        session,
        f"""
        SELECT a.name, basis, coalesce(sum(e.tokens), 0) AS tokens,
               coalesce(sum(e.cost_usd), 0) AS usd
        FROM telemetry.savings_events e JOIN identity.applications a ON a.id = e.application_id
        WHERE {s.where("e")} AND NOT e.is_test AND e.at >= :start AND e.at < :end
        GROUP BY a.name, basis ORDER BY a.name, basis
        """,
        {**s.params(), **w.params()},
    )
    totals: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r.basis == "applied":
            continue
        t = totals.setdefault(r.basis, {"tokens": [0, 0], "usd": [0.0, 0.0]})
        t["tokens"][0] += int(r.tokens)
        t["tokens"][1] += int(r.p_tokens)
        t["usd"][0] += float(r.usd)
        t["usd"][1] += float(r.p_usd)
    trimmed = sum(int(r.tokens) for r in rows if r.mechanism == "history_trim")
    return {
        # Measured and estimated are never added together.
        "measured": {k: pair(*v) for k, v in totals.get("measured", {"tokens": [0, 0],
                     "usd": [0.0, 0.0]}).items()},
        "estimated": {k: pair(*v) for k, v in totals.get("estimated", {"tokens": [0, 0],
                      "usd": [0.0, 0.0]}).items()},
        "cached_share": pair(_rate(head["cache_hits"], head["answered"]),
                             _rate(head["p_cache_hits"], head["p_answered"])),
        "tokens_trimmed": trimmed,
        "by_mechanism": [{"mechanism": r.mechanism, "basis": r.basis, "tokens": int(r.tokens),
                          "usd": _f(r.usd), "events": r.events} for r in rows],
        "by_application": [{"application": r.name, "basis": r.basis, "tokens": int(r.tokens),
                            "usd": _f(r.usd)} for r in by_app],
    }  # fmt: skip


async def latency(
    session: AsyncSession, s: windows.Scope, w: windows.Window, head: dict[str, Any]
) -> dict[str, Any]:
    breakdown = await _rows(
        session,
        f"""
        SELECT a.name AS application, c.model, count(*) AS calls,
               percentile_cont(0.5) WITHIN GROUP (ORDER BY c.overhead_ms) AS added_p50,
               percentile_cont(0.95) WITHIN GROUP (ORDER BY c.overhead_ms) AS added_p95,
               percentile_cont(0.95) WITHIN GROUP (ORDER BY c.latency_ms - c.overhead_ms)
                 FILTER (WHERE c.status = 'ok') AS provider_p95
        FROM ledger.call_records c JOIN identity.applications a ON a.id = c.application_id
        WHERE {s.calls("c")} AND c.created_at >= :start AND c.created_at < :end
          AND c.status <> 'refused'
        GROUP BY a.name, c.model ORDER BY calls DESC LIMIT 20
        """,
        {**s.params(), **w.params()},
    )
    return {
        "added_ms": {"p50": _f(head["added_p50"]), "p95": _f(head["added_p95"]),
                     "p99": _f(head["added_p99"])},
        "added_p95_ms": pair(_f(head["added_p95"]), _f(head["p_added_p95"])),
        "provider_ms": {"p50": _f(head["provider_p50"]), "p95": _f(head["provider_p95"]),
                        "p99": _f(head["provider_p99"])},
        "ttft_ms": {"p50": _f(head["ttft_p50"]), "p95": _f(head["ttft_p95"])},
        "errors": {
            "client_4xx": head["client_4xx"],
            "budget_402": head["budget_402"],
            "limit_429": head["limit_429"],
            "recording_503": await recording_refusals(session, s, w),
            "provider_5xx": pair(head["provider_errors"], head["p_provider_errors"]),
        },
        "by_application_model": [
            {"application": r.application, "model": r.model, "calls": r.calls,
             "added_p50_ms": _f(r.added_p50), "added_p95_ms": _f(r.added_p95),
             "provider_p95_ms": _f(r.provider_p95)}
            for r in breakdown
        ],
    }  # fmt: skip


async def cost(
    session: AsyncSession,
    s: windows.Scope,
    w: windows.Window,
    head: dict[str, Any],
    organization: Organization,
    label: windows.Pseudonyms,
) -> dict[str, Any]:
    bound = {**s.params(), **w.params()}
    by_model = await _rows(
        session,
        f"""
        SELECT model, provider, count(*) AS calls, coalesce(sum(cost_usd), 0) AS cost,
               coalesce(sum(tokens_in), 0) AS tokens_in, coalesce(sum(tokens_out), 0) AS tokens_out
        FROM ledger.call_records
        WHERE {s.calls()} AND created_at >= :start AND created_at < :end
        GROUP BY model, provider ORDER BY cost DESC, calls DESC LIMIT 20
        """,
        bound,
    )
    by_app = await _rows(
        session,
        f"""
        SELECT a.name, coalesce(sum(c.cost_usd), 0) AS cost, count(*) AS calls
        FROM ledger.call_records c JOIN identity.applications a ON a.id = c.application_id
        WHERE {s.calls("c")} AND c.created_at >= :start AND c.created_at < :end
        GROUP BY a.name ORDER BY cost DESC
        """,
        bound,
    )
    rows = await _rows(
        session,
        f"""
        SELECT customer_id, coalesce(sum(cost_usd), 0) AS cost, count(*) AS calls
        FROM ledger.call_records
        WHERE {s.calls()} AND created_at >= :start AND created_at < :end
          AND customer_id IS NOT NULL
        GROUP BY customer_id ORDER BY cost DESC, customer_id LIMIT 10
        """,
        bound,
    )
    top_customers = [
        {"customer_id": label(r.customer_id), "cost_usd": _f(r.cost), "calls": r.calls}
        for r in rows
    ]
    now = datetime.now(UTC)
    month = month_of(now)
    month_start = datetime(month.year, month.month, 1, tzinfo=UTC) - IST
    spent = (
        await _rows(
            session,
            f"SELECT coalesce(sum(cost_usd), 0) AS spent FROM ledger.call_records "
            f"WHERE {s.calls()} AND created_at >= :month_start",
            {**s.params(), "month_start": month_start},
        )
    )[0].spent
    budget = (
        await _rows(
            session,
            "SELECT coalesce(sum(monthly_budget_usd), 0) AS budget FROM identity.applications "
            "WHERE organization_id = :org"
            + (" AND id = ANY(CAST(:apps AS uuid[]))" if s.applications is not None else ""),
            s.params(),
        )
    )[0].budget
    days = calendar.monthrange(month.year, month.month)[1]
    elapsed = max((now - month_start).total_seconds() / 86_400, 1 / 24)
    forecast = float(spent) * days / elapsed
    rate = float(organization.inr_per_usd) if organization.inr_per_usd is not None else None
    return {
        "tokens": {"in": int(head["tokens_in"]), "out": int(head["tokens_out"]),
                   "reasoning": int(head["tokens_reasoning"]),
                   "total": pair(int(head["tokens_in"]) + int(head["tokens_out"]),
                                 int(head["p_tokens"]))},
        "usd": pair(_f(head["cost"]), _f(head["p_cost"])),
        "inr": {
            "rate": rate,
            "as_of": organization.inr_rate_as_of.isoformat() if organization.inr_rate_as_of else None,
            "value": round(float(head["cost"]) * rate, 2) if rate else None,
        },
        "month_to_date_usd": _f(spent),
        "budget_usd": _f(budget) if budget else None,
        "used_fraction": round(float(spent) / float(budget), 4) if budget else None,
        # Month to date, scaled to the whole month: a straight line, labelled as one.
        "forecast_usd": {"value": round(forecast, 8), "method": "linear",
                         "days_elapsed": round(elapsed, 2), "days_in_month": days},
        "by_model": [{"model": r.model, "provider": r.provider, "calls": r.calls,
                      "cost_usd": _f(r.cost), "tokens_in": int(r.tokens_in),
                      "tokens_out": int(r.tokens_out)} for r in by_model],
        "by_application": [{"application": r.name, "cost_usd": _f(r.cost), "calls": r.calls}
                           for r in by_app],
        "by_customer": top_customers,
    }  # fmt: skip


async def health(
    session: AsyncSession, s: windows.Scope, w: windows.Window, head: dict[str, Any]
) -> dict[str, Any]:
    failed = await _rows(
        session,
        f"""
        SELECT detector, count(*) AS runs,
               count(*) FILTER (WHERE degraded AND coalesce(reason, '') NOT IN
                 ('busy', 'budget exceeded', 'truncated')) AS failed
        FROM telemetry.detector_runs
        WHERE {s.where()} AND at >= :start AND at < :end
        GROUP BY detector ORDER BY detector
        """,
        {**s.params(), **w.params()},
    )
    versions = await _rows(
        session,
        f"""
        SELECT detector, version, max(at) AS last_seen FROM telemetry.detector_runs
        WHERE {s.where()} AND at >= :since AND detector = ANY(:models)
        GROUP BY detector, version ORDER BY detector, last_seen
        """,
        # Rules detectors carry a plain "1"; only models have a revision to show.
        {**s.params(), "since": datetime.now(UTC) - timedelta(days=1), "models": MODEL_DETECTORS},
    )
    checks = await _rows(
        session,
        """
        SELECT DISTINCT ON (chain) chain, checked_at, valid, records, last_signed_seq
        FROM operations.chain_checks WHERE organization_id = :org
        ORDER BY chain, checked_at DESC
        """,
        {"org": s.organization_id},
    )
    return {
        "coverage": pair(_f(head["coverage"]), _f(head["p_coverage"])),
        "partially_checked_share": pair(_rate(head["partial"], head["answered"]),
                                        _rate(head["p_partial"], head["p_answered"])),
        "detectors": [{"detector": r.detector, "runs": r.runs, "failed": r.failed}
                      for r in failed],
        "degraded_detectors": [r.detector for r in failed if r.failed],
        "models_live": [{"detector": r.detector, "version": r.version} for r in versions],
        **await queue(),
        "chain_checks": {r.chain: {"checked_at": r.checked_at.isoformat(), "valid": r.valid,
                                   "records": r.records, "last_signed_seq": r.last_signed_seq}
                         for r in checks},
    }  # fmt: skip


async def queue() -> dict[str, Any]:
    """The records the worker has not yet written, and how long the oldest has
    waited. Redis down reads as down, not as zero."""
    stream = client(Purpose.STREAM)
    try:
        started = time.perf_counter()
        await stream.ping()
        ping_ms = round((time.perf_counter() - started) * 1000, 2)
        waiting = await emit.backlog()
    except UNAVAILABLE:
        return {"redis": {"status": "down"}, "queue": None}
    return {
        "redis": {"status": "up", "ping_ms": ping_ms},
        "queue": {
            "waiting": waiting.waiting,
            "oldest_age_s": round(waiting.oldest_age_s, 1)
            if waiting.oldest_age_s is not None
            else None,
            "limit": get_settings().record_backlog_limit,
        },
    }


@router.get("", summary="The dashboard: nine groups in one request")
async def dashboard(
    actor: Annotated[Actor, require(Permission.DASHBOARDS_READ)],
    session: SessionDep,
    application_id: uuid.UUID | None = None,
    span: Annotated[windows.Range, Query(alias="range")] = "7d",
    since: datetime | None = None,
    until: datetime | None = None,
    traffic: Traffic = "all",
) -> dict[str, Any]:
    started = time.perf_counter()
    s = await windows.scope(session, actor, application_id, traffic)
    w = windows.window(span, since, until)
    shown = sees_customers(actor.member.role)
    label = windows.Pseudonyms(shown)
    organization = await session.get(Organization, actor.organization_id)
    assert organization is not None
    head = await headline(session, s, w)
    body: dict[str, Any] = {
        "window": w.as_json(),
        "application_id": str(application_id) if application_id else None,
        "traffic": traffic,
        "customers_shown": shown,
        "series": await series(session, s, w),
        "traffic_group": await traffic_group(session, s, w, head),
        "outcomes": await outcomes(session, s, w, head),
        "protection": await protection(session, s, w, label),
        "quality": await quality(session, s, w, head),
        "usage": await usage(session, s),
        "savings": (
            await savings(session, s, w, head)
            if allows(actor.member.role, Permission.SAVINGS_READ)
            else None
        ),
        "latency": await latency(session, s, w, head),
        "cost": await cost(session, s, w, head, organization, label),
        "health": await health(session, s, w, head),
    }
    body["query_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return body
