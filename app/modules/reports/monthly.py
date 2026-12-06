"""The report for a period (a calendar month on the Reports page; any range in an
evidence pack): calls and outcomes, blocks and redactions by category, disputes
and their outcomes, overturn rates, detector coverage and measured accuracy,
spend, allowances, the policies that acted most, and incidents. Aggregates
only; no customer ids and no text. Savings appear only for roles that may see
them."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Organization
from app.modules.reports.accuracy import MEASURED

OUTCOMES = ("allowed", "redacted", "flagged", "blocked", "refused")


def month_range(month: str) -> tuple[datetime, datetime]:
    """'2026-11' as [1 Nov, 1 Dec) in IST, as allowances and budgets count months."""
    year, number = (int(part) for part in month.split("-"))
    ist = timedelta(hours=5, minutes=30)
    start = datetime(year, number, 1, tzinfo=UTC) - ist
    following = date(year + (number == 12), number % 12 + 1, 1)
    end = datetime(following.year, following.month, 1, tzinfo=UTC) - ist
    return start, end


def _where(application_id: uuid.UUID | None, table: str = "") -> str:
    prefix = f"{table}." if table else ""
    clause = f"{prefix}organization_id = :org"
    return clause + (f" AND {prefix}application_id = :app" if application_id else "")


async def build(
    session: AsyncSession,
    organization_id: uuid.UUID,
    since: datetime,
    until: datetime,
    *,
    application_id: uuid.UUID | None = None,
    savings: bool = False,
) -> dict[str, Any]:
    bound: dict[str, Any] = {"org": organization_id, "since": since, "until": until}
    if application_id:
        bound["app"] = application_id
    calls_where = (
        _where(application_id) + " AND NOT is_test AND created_at >= :since AND created_at < :until"
    )

    outcome_rows = (
        await session.execute(
            text(
                "SELECT outcome, count(*) AS n, coalesce(sum(cost_usd), 0) AS cost, "
                "coalesce(sum(tokens_in + tokens_out), 0) AS tokens "
                "FROM ledger.call_records WHERE " + calls_where + " GROUP BY outcome"
            ),
            bound,
        )
    ).all()
    outcomes = {o: 0 for o in OUTCOMES}
    cost = 0.0
    tokens = 0
    for row in outcome_rows:
        outcomes[row.outcome] = int(row.n)
        cost += float(row.cost)
        tokens += int(row.tokens)
    total = sum(outcomes.values())

    category_rows = (
        await session.execute(
            text(
                "SELECT outcome, kind, count(*) AS n FROM ledger.call_records, "
                "jsonb_object_keys(coalesce(signals -> 'findings', '{}'::jsonb)) AS kind "
                "WHERE " + calls_where + " AND outcome IN ('blocked', 'redacted') "
                "GROUP BY outcome, kind ORDER BY n DESC"
            ),
            bound,
        )
    ).all()
    by_category: dict[str, dict[str, int]] = {"blocked": {}, "redacted": {}}
    for row in category_rows:
        by_category[row.outcome][row.kind] = int(row.n)

    dispute_rows = (
        await session.execute(
            text(
                "SELECT status, reason, count(*) AS n FROM governance.disputes WHERE "
                + _where(application_id)
                + " AND NOT is_test AND created_at >= :since AND created_at < :until "
                "GROUP BY status, reason"
            ),
            bound,
        )
    ).all()
    disputes: dict[str, Any] = {"total": 0, "by_status": {}, "by_reason": {}}
    for row in dispute_rows:
        disputes["total"] += int(row.n)
        disputes["by_status"][row.status] = disputes["by_status"].get(row.status, 0) + int(row.n)
        disputes["by_reason"][row.reason] = disputes["by_reason"].get(row.reason, 0) + int(row.n)
    disputes["per_1000_calls"] = round(disputes["total"] * 1000 / total, 2) if total else 0.0

    review_rows = (
        await session.execute(
            text(
                "SELECT d AS detector, count(*) AS decided, "
                "count(*) FILTER (WHERE status = 'overturned') AS overturned "
                "FROM governance.review_items, unnest(detectors) AS d WHERE "
                + _where(application_id)
                + " AND NOT is_test AND status <> 'open' AND source <> 'suspension' "
                "AND decided_at >= :since AND decided_at < :until GROUP BY d ORDER BY d"
            ),
            bound,
        )
    ).all()
    overturns = [
        {
            "detector": row.detector,
            "decided": int(row.decided),
            "overturned": int(row.overturned),
            "overturn_rate": round(row.overturned / row.decided, 4) if row.decided else 0.0,
        }
        for row in review_rows
    ]

    coverage = (
        await session.execute(
            text(
                "SELECT avg(coalesce((signals -> 'coverage')::numeric, 1)) AS mean, "
                "count(*) FILTER (WHERE signals ? 'partially_checked') AS partial "
                "FROM ledger.call_records WHERE " + calls_where + " AND outcome <> 'refused'"
            ),
            bound,
        )
    ).one()
    checked = total - outcomes["refused"]

    policy_rows = (
        await session.execute(
            text(
                "SELECT p.display_name, c.outcome, count(*) AS n "
                "FROM ledger.call_records c JOIN governance.policies p ON p.id = c.policy_id "
                "WHERE "
                + _where(application_id, "c")
                + " AND NOT c.is_test AND c.created_at >= :since AND c.created_at < :until "
                "AND c.policy_mode = 'enforce' GROUP BY p.display_name, c.outcome "
                "ORDER BY n DESC LIMIT 20"
            ),
            bound,
        )
    ).all()
    top: dict[str, dict[str, int]] = {}
    for row in policy_rows:
        top.setdefault(row.display_name, {})[row.outcome] = int(row.n)
    ranked = sorted(top.items(), key=lambda item: -sum(item[1].values()))[:5]
    top_policies = [
        {"policy": name, "calls": sum(v.values()), "by_outcome": v} for name, v in ranked
    ]

    allowance = (
        await session.execute(
            text(
                """
                SELECT count(*) FILTER (WHERE used >= 0.8 * lim AND used < lim) AS near,
                       count(*) FILTER (WHERE used >= lim) AS reached,
                       count(*) AS customers
                FROM (
                  SELECT u.tokens_in + u.tokens_out AS used,
                         coalesce(e.allowance_override, a.default_monthly_allowance_tokens) AS lim
                  FROM telemetry.customer_usage u
                  JOIN identity.end_users e ON e.id = u.end_user_id
                  JOIN identity.applications a ON a.id = e.application_id
                  WHERE """
                + _where(application_id, "e")
                + """ AND NOT u.is_test AND u.month = :month
                ) t WHERE lim > 0
                """
            ),
            {**bound, "month": (since + timedelta(hours=5, minutes=30)).date().replace(day=1)},
        )
    ).one()

    incident_rows = (
        await session.execute(
            text(
                "SELECT kind, status, severity, title, opened_at, resolved_at "
                "FROM operations.incidents WHERE organization_id = :org "
                "AND opened_at >= :since AND opened_at < :until ORDER BY opened_at"
            ),
            bound,
        )
    ).all()

    organization = await session.get(Organization, organization_id)
    report: dict[str, Any] = {
        "organization": organization.name if organization else "",
        "since": since.isoformat(),
        "until": until.isoformat(),
        "application_id": str(application_id) if application_id else None,
        "generated_at": datetime.now(UTC).isoformat(),
        "calls": {
            "total": total,
            "outcomes": outcomes,
            "rates": {o: round(n / total, 4) if total else 0.0 for o, n in outcomes.items()},
            "tokens": tokens,
        },
        "by_category": by_category,
        "disputes": disputes,
        "overturns": overturns,
        "coverage": {
            "mean": round(float(coverage.mean), 4) if coverage.mean is not None else None,
            "partially_checked": int(coverage.partial or 0),
            "partially_checked_rate": round(int(coverage.partial or 0) / checked, 4)
            if checked
            else 0.0,
        },
        "accuracy": MEASURED,
        "spend": {"usd": round(cost, 8)},
        "allowance": {
            "customers": int(allowance.customers or 0),
            "near_cap": int(allowance.near or 0),
            "at_cap": int(allowance.reached or 0),
        },
        "top_policies": top_policies,
        "incidents": [
            {
                "kind": row.kind,
                "status": row.status,
                "severity": row.severity,
                "title": row.title,
                "opened_at": row.opened_at.isoformat(),
                "resolved_at": row.resolved_at.isoformat() if row.resolved_at else None,
            }
            for row in incident_rows
        ],
    }
    if savings:
        saved = (
            await session.execute(
                text(
                    "SELECT basis, coalesce(sum(tokens), 0) AS tokens, "
                    "coalesce(sum(cost_usd), 0) AS usd FROM telemetry.savings_events WHERE "
                    + _where(application_id)
                    + " AND NOT is_test AND at >= :since AND at < :until GROUP BY basis"
                ),
                bound,
            )
        ).all()
        report["savings"] = {
            row.basis: {"tokens": int(row.tokens), "usd": round(float(row.usd), 8)} for row in saved
        }
    return report
