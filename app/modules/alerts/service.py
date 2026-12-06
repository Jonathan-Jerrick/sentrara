"""Alert rules, evaluated by the worker every minute.

A rule is a metric over a window compared with a threshold, or with a multiple
of the same metric's average over the 7 days before the window, for the whole
organisation or one application. Rates are in percent; a rate over fewer calls
than the rule's `min_calls` is noise and never fires. Firing opens an incident,
or adds to the rule's open one, so one bad hour is one message, not sixty.

Messages carry the metric, value, threshold and a link: no customer ids, no text.
Test-key traffic is left out of every metric.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import orjson
from sqlalchemy import or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import outbound
from app.core.config import get_settings
from app.core.crypto import Vault, open_value, seal_value
from app.core.logging import get_logger
from app.db.models import AlertChannel, AlertRule, Application, Incident, Organization
from app.db.redis import Purpose, client
from app.db.session import session_scope
from app.modules.alerts.incidents import open_incident, timeline
from app.modules.ledger import emit
from app.worker.sequencer import SHARED_HEARTBEAT, SHARED_HEARTBEAT_TTL_S

logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class Metric:
    key: str
    label: str
    unit: str
    # A share of calls: judged only over `min_calls` or more.
    rate: bool
    # Compared with its own 7-day average, as well as with a fixed threshold.
    baseline: bool = True
    # Takes a window; the rest read a state (month to date, rows present now).
    windowed: bool = True


METRICS: dict[str, Metric] = {
    m.key: m
    for m in (
        Metric("block_rate", "Block rate", "%", rate=True),
        Metric("redaction_rate", "Redaction rate", "%", rate=True),
        Metric("flag_rate", "Flag rate", "%", rate=True),
        Metric("partially_checked", "Share of calls only partly checked", "%", rate=True),
        Metric("coverage", "Detector coverage", "%", rate=True),
        # Failed runs only: out of time, no free thread or part of the text is
        # capacity, which the partially-checked share measures.
        Metric("detector_degraded", "Detector runs that failed", "runs", rate=False),
        Metric("disputes_per_1000", "Disputes per 1,000 calls", "per 1,000", rate=True),
        Metric("refusals", "Refusals", "calls", rate=False),
        Metric(
            "recording_refusals", "Calls refused because recording was down", "calls", rate=False
        ),
        Metric("provider_errors", "Provider errors", "calls", rate=False),
        Metric(
            "spend_vs_budget",
            "Spend against monthly budget",
            "%",
            rate=False,
            baseline=False,
            windowed=False,
        ),
        Metric("webhook_failures", "Failed webhook attempts", "attempts", rate=False),
        Metric(
            "record_backlog_age",
            "Oldest record waiting to be written",
            "seconds",
            rate=False,
            baseline=False,
            windowed=False,
        ),
        Metric(
            "worker_heartbeat_age",
            "Seconds since the worker's last heartbeat",
            "seconds",
            rate=False,
            baseline=False,
            windowed=False,
        ),
        Metric(
            "gateway_restarts",
            "Unexpected gateway restarts in the last 15 minutes",
            "restarts",
            rate=False,
            baseline=False,
            windowed=False,
        ),
        Metric(
            "default_partition_rows",
            "Call records in the catch-all partition",
            "rows",
            rate=False,
            baseline=False,
            windowed=False,
        ),
    )
}

REFUSAL_CODES = (
    "rate_limited",
    "allowance_exhausted",
    "customer_suspended",
    "budget_exhausted",
    "customer_required",
    "model_not_allowed",
    "no_provider_configured",
    "provider_key_refused",
    "upstream_unavailable",
    "idempotency_key_reused",
)

# Rules every organisation has. The PRD's: a refused call because recording was
# down fires at once, and a detector that fails raises an alert as coverage drops.
# A row in the catch-all partition and a capacity shortfall are ours.
BUILT_INS: tuple[dict[str, Any], ...] = (
    {
        "built_in": "recording_unavailable",
        "name": "Calls refused because recording was down",
        "metric": "recording_refusals",
        "comparison": "above",
        "window_minutes": 5,
        "threshold": Decimal(0),
        "min_calls": 0,
        "severity": "critical",
    },
    {
        "built_in": "default_partition",
        "name": "Call records landing in the catch-all partition",
        "metric": "default_partition_rows",
        "comparison": "above",
        "window_minutes": 60,
        "threshold": Decimal(0),
        "min_calls": 0,
        "severity": "critical",
    },
    {
        # Opened and resolved by the gateway's watchdog, which runs while the
        # worker, the process it is about, is down.
        "built_in": "worker_down",
        "name": "Worker not running",
        "metric": "worker_heartbeat_age",
        "comparison": "above",
        "window_minutes": 1,
        "threshold": Decimal(60),
        "min_calls": 0,
        "severity": "critical",
    },
    {
        # The stream is shared, so every organisation sees the same backlog: a
        # stalled worker delays every company's records. Three minutes is past
        # the worst a crashed consumer's batch waits to be reclaimed (about 90 s).
        # The watchdog evaluates it too, for the same reason.
        "built_in": "record_backlog",
        "name": "Records waiting over three minutes to be written",
        "metric": "record_backlog_age",
        "comparison": "above",
        "window_minutes": 1,
        "threshold": Decimal(180),
        "min_calls": 0,
        "severity": "critical",
    },
    {
        # A gateway process that ended without shutting down: killed at its
        # memory limit, most likely. Opened by the watchdog of the process that
        # took its place, and resolved after 15 minutes without another.
        "built_in": "gateway_restarted",
        "name": "Gateway restarted unexpectedly",
        "metric": "gateway_restarts",
        "comparison": "above",
        "window_minutes": 15,
        "threshold": Decimal(0),
        "min_calls": 0,
        "severity": "critical",
    },
    {
        "built_in": "detector_down",
        "name": "A detector failed to run",
        "metric": "detector_degraded",
        "comparison": "above",
        "window_minutes": 15,
        "threshold": Decimal(0),
        "min_calls": 0,
        "severity": "critical",
    },
    {
        "built_in": "coverage_low",
        "name": "Detector coverage below 95%",
        "metric": "coverage",
        "comparison": "below",
        "window_minutes": 15,
        "threshold": Decimal(95),
        "min_calls": 20,
        "severity": "warning",
    },
    {
        "built_in": "partially_checked_high",
        "name": "More than a quarter of calls only partly checked",
        "metric": "partially_checked",
        "comparison": "above",
        "window_minutes": 15,
        "threshold": Decimal(25),
        "min_calls": 20,
        "severity": "warning",
    },
)
CRITICAL = frozenset(b["built_in"] for b in BUILT_INS if b["severity"] == "critical")
# Judged by the gateway's watchdog, never by the worker.
WATCHED = ("worker_down", "record_backlog", "gateway_restarted")
# A firing rule adds a line to its incident's timeline at most this often.
TIMELINE_EVERY = timedelta(hours=1)


# ---------------------------------------------------------------------------
# channels
# ---------------------------------------------------------------------------

_HOSTS = {
    "slack": ("hooks.slack.com",),
    "discord": ("discord.com", "discordapp.com"),
}


def channel_url_ok(kind: str, url: str) -> str | None:
    """Why the URL is not a Slack or Discord incoming webhook, or None."""
    try:
        _, host, _, local = outbound.check_url(url)
    except outbound.Refused as refused:
        return str(refused)
    if local:
        return None
    if host not in _HOSTS.get(kind, ()):
        return f"A {kind.title()} incoming webhook URL is on {' or '.join(_HOSTS[kind])}."
    if kind == "discord" and "/api/webhooks/" not in url:
        return "A Discord incoming webhook URL contains /api/webhooks/."
    return None


def seal_url(url: str, channel_id: uuid.UUID) -> str:
    return seal_value(
        url.encode(),
        vault=Vault.ALERT_CHANNEL,
        key_hex=get_settings().credential_key,
        bound_to=f"channel:{channel_id}",
    )


def open_url(channel: AlertChannel) -> str | None:
    opened = open_value(
        channel.url_ciphertext,
        vault=Vault.ALERT_CHANNEL,
        key_hex=get_settings().credential_key,
        bound_to=f"channel:{channel.id}",
    )
    return opened.decode() if opened is not None else None


def url_hint(url: str) -> str:
    return f"{url[:24]}…{url[-4:]}" if len(url) > 32 else "••••"


def message_body(kind: str, message: str) -> bytes:
    return orjson.dumps({"text": message} if kind == "slack" else {"content": message})


async def post_to(channel: AlertChannel, message: str) -> outbound.Sent:
    url = open_url(channel)
    if url is None:
        return outbound.Sent(None, 0, "secret_unreadable")
    return await outbound.post(url, message_body(channel.kind, message), {})


# ---------------------------------------------------------------------------
# measuring
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Measured:
    value: float | None
    calls: int


def _scope(rule: AlertRule, table: str = "") -> tuple[str, dict[str, Any]]:
    prefix = f"{table}." if table else ""
    where = f"{prefix}organization_id = :org"
    bound: dict[str, Any] = {"org": rule.organization_id}
    if rule.application_id is not None:
        where += f" AND {prefix}application_id = :app"
        bound["app"] = rule.application_id
    return where, bound


async def measure(
    session: AsyncSession, rule: AlertRule, start: datetime, end: datetime
) -> Measured:
    metric = METRICS[rule.metric]
    where, bound = _scope(rule)
    bound |= {"start": start, "end": end}
    if metric.key == "default_partition_rows":
        count = (
            await session.execute(
                text(
                    "SELECT count(*) FROM ledger.call_records_default WHERE organization_id = :org"
                ),
                {"org": rule.organization_id},
            )
        ).scalar_one()
        return Measured(float(count), 0)
    if metric.key == "spend_vs_budget":
        return await _spend(session, rule)
    if metric.key == "record_backlog_age":
        return Measured(float((await emit.backlog()).oldest_age_s or 0.0), 0)
    if metric.key == "worker_heartbeat_age":
        return Measured(await heartbeat_age(), 0)
    if metric.key == "gateway_restarts":
        from app.modules.status import restarts

        return Measured(float(await restarts.recent()), 0)
    if metric.key == "recording_refusals":
        count = (
            await session.execute(
                text(
                    "SELECT count(*) FROM telemetry.recording_refusals WHERE "
                    + where
                    + " AND NOT is_test AND at >= :start AND at < :end"
                ),
                bound,
            )
        ).scalar_one()
        return Measured(float(count), 0)
    if metric.key == "detector_degraded":
        count = (
            await session.execute(
                text(
                    "SELECT count(*) FROM telemetry.detector_runs WHERE "
                    + where
                    + " AND degraded AND coalesce(reason, '') NOT IN "
                    + "('busy', 'budget exceeded', 'truncated') AND at >= :start AND at < :end"
                ),
                bound,
            )
        ).scalar_one()
        return Measured(float(count), 0)
    if metric.key == "webhook_failures":
        app_filter = " AND e.application_id = :app" if rule.application_id else ""
        count = (
            await session.execute(
                text(
                    """
                    SELECT count(*) FROM operations.webhook_attempts a
                    JOIN operations.webhook_deliveries d ON d.id = a.delivery_id
                    JOIN operations.webhook_events e ON e.id = d.event_id
                    WHERE a.organization_id = :org AND a.at >= :start AND a.at < :end
                      AND (a.error IS NOT NULL OR a.status_code NOT BETWEEN 200 AND 299)
                    """
                    + app_filter
                ),
                bound,
            )
        ).scalar_one()
        return Measured(float(count), 0)

    bound["code"] = str((rule.params or {}).get("code") or "")
    row = (
        await session.execute(
            text(
                """
                SELECT count(*) FILTER (WHERE outcome <> 'refused') AS calls,
                       count(*) FILTER (WHERE outcome = 'blocked') AS blocked,
                       count(*) FILTER (WHERE outcome = 'redacted') AS redacted,
                       count(*) FILTER (WHERE outcome = 'flagged') AS flagged,
                       count(*) FILTER (WHERE outcome <> 'refused'
                                          AND signals ? 'partially_checked') AS partial,
                       avg(coalesce((signals -> 'coverage')::numeric, 1))
                           FILTER (WHERE outcome <> 'refused') AS coverage,
                       count(*) FILTER (WHERE outcome = 'refused'
                                          AND (:code = '' OR error_code = :code)) AS refused,
                       count(*) FILTER (WHERE status = 'error') AS errors
                FROM ledger.call_records
                WHERE """
                + where
                + " AND NOT is_test AND created_at >= :start AND created_at < :end"
            ),
            bound,
        )
    ).one()
    calls = int(row.calls)

    def share(part: int) -> float | None:
        return 100.0 * part / calls if calls else None

    if metric.key == "disputes_per_1000":
        disputes = (
            await session.execute(
                text(
                    "SELECT count(*) FROM governance.disputes WHERE "
                    + where
                    + " AND NOT is_test AND created_at >= :start AND created_at < :end"
                ),
                bound,
            )
        ).scalar_one()
        return Measured(1000.0 * int(disputes) / calls if calls else None, calls)
    value: float | None = {
        "block_rate": share(int(row.blocked)),
        "redaction_rate": share(int(row.redacted)),
        "flag_rate": share(int(row.flagged)),
        "partially_checked": share(int(row.partial)),
        "coverage": 100.0 * float(row.coverage) if calls and row.coverage is not None else None,
        "refusals": float(row.refused),
        "provider_errors": float(row.errors),
    }[metric.key]
    return Measured(value, calls)


async def _spend(session: AsyncSession, rule: AlertRule) -> Measured:
    """Month-to-date spend (IST month, as budgets are) against the budget, in percent."""
    where, bound = _scope(rule, "c")
    app_where = "a.organization_id = :org" + (" AND a.id = :app" if rule.application_id else "")
    row = (
        await session.execute(
            text(
                """
                SELECT
                  (SELECT coalesce(sum(c.cost_usd), 0) FROM ledger.call_records c
                   WHERE """
                + where
                + """ AND NOT c.is_test
                     AND c.created_at >= date_trunc('month', now() AT TIME ZONE 'Asia/Kolkata')
                                         AT TIME ZONE 'Asia/Kolkata') AS spent,
                  (SELECT coalesce(sum(a.monthly_budget_usd), 0) FROM identity.applications a
                   WHERE """
                + app_where
                + ") AS budget"
            ),
            bound,
        )
    ).one()
    budget = float(row.budget or 0)
    return Measured(100.0 * float(row.spent) / budget if budget > 0 else None, 0)


async def heartbeat_age() -> float:
    """Seconds since the worker last wrote its heartbeat. Missing means not for
    at least as long as the key lives."""
    beat = await client(Purpose.STREAM).get(SHARED_HEARTBEAT)
    if beat is None:
        return float(SHARED_HEARTBEAT_TTL_S)
    return max(0.0, time.time() - float(beat))


def _bar(rule: AlertRule, baseline: float | None) -> float | None:
    if rule.threshold is not None:
        return float(rule.threshold)
    if baseline is None or baseline <= 0 or rule.baseline_multiple is None:
        # No history to compare with: a multiple of nothing never fires.
        return None
    return float(rule.baseline_multiple) * baseline


@dataclass(slots=True)
class Judged:
    firing: bool
    value: float | None
    bar: float | None
    baseline: float | None
    calls: int


async def judge(session: AsyncSession, rule: AlertRule, now: datetime) -> Judged:
    metric = METRICS[rule.metric]
    window = timedelta(minutes=rule.window_minutes)
    start = now - window
    current = await measure(session, rule, start, now)
    baseline: float | None = None
    if rule.baseline_multiple is not None and metric.baseline:
        week = await measure(session, rule, start - timedelta(days=7), start)
        baseline = week.value
        if baseline is not None and not metric.rate:
            # A count over 7 days, as an average per window.
            baseline = baseline * window / timedelta(days=7)
    bar = _bar(rule, baseline)
    enough = not metric.rate or current.calls >= rule.min_calls
    firing = (
        current.value is not None
        and bar is not None
        and enough
        and (current.value > bar if rule.comparison == "above" else current.value < bar)
    )
    return Judged(firing, current.value, bar, baseline, current.calls)


# ---------------------------------------------------------------------------
# evaluating
# ---------------------------------------------------------------------------


async def ensure_built_ins(session: AsyncSession) -> None:
    for spec in BUILT_INS:
        await session.execute(
            text("""
                INSERT INTO operations.alert_rules
                    (id, organization_id, name, metric, params, window_minutes, comparison,
                     threshold, min_calls, channel_ids, enabled, built_in, last_firing,
                     created_at, updated_at)
                SELECT gen_random_uuid(), o.id, :name, :metric, '{}', :window, :comparison,
                       :threshold, :min_calls, '{}', true, :built_in, false, now(), now()
                FROM identity.organizations o
                ON CONFLICT (organization_id, built_in) WHERE built_in IS NOT NULL DO NOTHING
            """),
            {
                "name": spec["name"],
                "metric": spec["metric"],
                "comparison": spec["comparison"],
                "window": spec["window_minutes"],
                "threshold": spec["threshold"],
                "min_calls": spec["min_calls"],
                "built_in": spec["built_in"],
            },
        )


def _fmt(value: float | None, unit: str) -> str:
    if value is None:
        return "no data"
    shown = f"{value:,.2f}".rstrip("0").rstrip(".") if value % 1 else f"{value:,.0f}"
    return f"{shown}%" if unit == "%" else f"{shown} {unit}"


def describe(rule: AlertRule, judged: Judged, scope: str) -> str:
    metric = METRICS[rule.metric]
    compared = "above" if rule.comparison == "above" else "below"
    bar = _fmt(judged.bar, metric.unit)
    if rule.baseline_multiple is not None:
        bar += f" ({float(rule.baseline_multiple):g}× the 7-day average)"
    window = f", last {rule.window_minutes} min" if metric.windowed else ""
    return (
        f"{metric.label} is {_fmt(judged.value, metric.unit)}, {compared} {bar}{window}, {scope}."
    )


def link(incident: Incident) -> str:
    return f"{get_settings().public_url.rstrip('/')}/app/alerts?incident={incident.id}"


@dataclass(slots=True)
class Notice:
    incident_id: uuid.UUID
    organization_id: uuid.UUID
    channel_ids: list[uuid.UUID]
    message: str


async def evaluate(session: AsyncSession, rule: AlertRule, now: datetime) -> Notice | None:
    """Judge one rule; open or add to its incident. Returns what to send, which
    goes out after the commit."""
    judged = await judge(session, rule, now)
    was_firing = rule.last_firing
    rule.last_evaluated_at = now
    rule.last_value = Decimal(str(round(judged.value, 6))) if judged.value is not None else None
    rule.last_firing = judged.firing
    incident = (
        await session.execute(
            select(Incident).where(Incident.rule_id == rule.id, Incident.status != "resolved")
        )
    ).scalar_one_or_none()
    scope = "whole organisation"
    if rule.application_id is not None:
        application = await session.get(Application, rule.application_id)
        scope = application.name if application else "an application"
    detail = {
        "metric": rule.metric,
        "label": METRICS[rule.metric].label,
        "unit": METRICS[rule.metric].unit,
        "value": judged.value,
        "threshold": judged.bar,
        "baseline": judged.baseline,
        "calls": judged.calls,
        "window_minutes": rule.window_minutes,
        "comparison": rule.comparison,
        "scope": scope,
    }
    if judged.firing:
        if incident is None:
            incident = await open_incident(
                session,
                organization_id=rule.organization_id,
                application_id=rule.application_id,
                rule_id=rule.id,
                kind="alert",
                title=rule.name,
                severity="critical" if rule.built_in in CRITICAL else "warning",
                detail=detail,
            )
            message = (
                f"Sentrara alert: {rule.name}. {describe(rule, judged, scope)} {link(incident)}"
            )
            return Notice(incident.id, rule.organization_id, list(rule.channel_ids), message)
        logged = incident.last_fired_at
        incident.fires += 1
        incident.last_fired_at = now
        # The figures it opened with stay; the latest sit beside them.
        incident.detail = {**(incident.detail or {}), "latest_value": judged.value}
        if logged is None or now - logged >= TIMELINE_EVERY:
            timeline(session, incident, "fired", detail=detail, at=now)
        return None
    if was_firing and incident is not None:
        timeline(session, incident, "cleared", detail=detail, at=now)
    return None


async def notify(notice: Notice) -> None:
    """Post to each channel and note the answer on the timeline: status codes only."""
    if not notice.channel_ids:
        return
    async with session_scope() as session:
        channels = list(
            (
                await session.execute(
                    select(AlertChannel).where(
                        AlertChannel.id.in_(notice.channel_ids),
                        AlertChannel.organization_id == notice.organization_id,
                    )
                )
            ).scalars()
        )
        session.expunge_all()
    results = [(channel, await post_to(channel, notice.message)) for channel in channels]
    async with session_scope() as session:
        incident = await session.get(Incident, notice.incident_id)
        if incident is None:
            return
        for channel, sent in results:
            timeline(
                session,
                incident,
                "notified" if sent.ok else "notify_failed",
                detail={
                    "channel": channel.name,
                    "kind": channel.kind,
                    "status": sent.status,
                    "error": sent.error,
                },
            )


async def run_once(now: datetime | None = None) -> int:
    """Every enabled rule of every organisation, each in its own transaction."""
    now = now or datetime.now(UTC)
    async with session_scope() as session:
        await ensure_built_ins(session)
        rule_ids = list(
            (
                await session.execute(
                    select(AlertRule.id)
                    .join(Organization, Organization.id == AlertRule.organization_id)
                    .where(
                        AlertRule.enabled.is_(True),
                        or_(AlertRule.built_in.is_(None), AlertRule.built_in.not_in(WATCHED)),
                    )
                )
            ).scalars()
        )
    notices: list[Notice] = []
    for rule_id in rule_ids:
        try:
            async with session_scope() as session:
                rule = await session.get(AlertRule, rule_id, with_for_update=True)
                if rule is None or not rule.enabled:
                    continue
                notice = await evaluate(session, rule, now)
            if notice is not None:
                notices.append(notice)
        except Exception:
            logger.exception("could not evaluate an alert rule", extra={"rule_id": str(rule_id)})
    for notice in notices:
        try:
            await notify(notice)
        except Exception:
            logger.exception(
                "could not send an alert", extra={"incident_id": str(notice.incident_id)}
            )
    return len(rule_ids)
