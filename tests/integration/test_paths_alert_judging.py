"""How the worker judges alert rules against real stored data: every metric
measured, thresholds against 7-day baselines (for rates and for counts), the
`below` comparison, and an incident's timeline as a rule keeps firing, then
clears."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from app.db.models import AlertRule, Application, CallRecord, Incident, IncidentEvent
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.alerts import service as alerts
from app.worker.sequencer import SHARED_HEARTBEAT, SHARED_HEARTBEAT_TTL_S
from tests.integration.conftest import application, owner, requires_db
from tests.integration.test_operations import Receiver, calls, channel, receiver  # noqa: F401

pytestmark = [requires_db]


def rule_for(organization: str, metric: str, **values: Any) -> AlertRule:
    """A rule as stored, never added to a session: judging only reads."""
    fields: dict[str, Any] = {
        "id": uuid.uuid4(),
        "organization_id": uuid.UUID(organization),
        "application_id": None,
        "name": f"{metric} rule",
        "metric": metric,
        "params": {},
        "window_minutes": 60,
        "comparison": "above",
        "threshold": Decimal(0),
        "baseline_multiple": None,
        "min_calls": 0,
        "channel_ids": [],
        "enabled": True,
        "built_in": None,
        "last_firing": False,
    }
    return AlertRule(**{**fields, **values})


async def judged(rule: AlertRule, now: datetime | None = None) -> alerts.Judged:
    async with session_scope() as db:
        return await alerts.judge(db, rule, now or datetime.now(UTC))


async def refusals(organization: str, app_id: str, specs: list[tuple[datetime, str, str]]) -> None:
    """Recorded calls the gateway refused (the seed's helper writes no refusals)."""
    await calls(organization, app_id, specs)
    async with session_scope() as db:
        await db.execute(
            update(CallRecord)
            .where(CallRecord.organization_id == uuid.UUID(organization))
            .values(outcome="refused", status="refused", error_code="rate_limited")
        )


async def an_organisation(http: httpx.AsyncClient) -> tuple[str, str]:
    me = await owner(http)
    return me["organization"]["id"], await application(http)


async def test_state_metrics_read_the_worker_the_stream_and_the_gateway(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    organization, _ = await an_organisation(client)
    redis = redis_client(Purpose.STREAM)
    await redis.delete(SHARED_HEARTBEAT)
    never = await judged(rule_for(organization, "worker_heartbeat_age", threshold=Decimal(60)))
    assert never.value == float(SHARED_HEARTBEAT_TTL_S)
    assert never.firing is True

    await redis.set(SHARED_HEARTBEAT, str(time.time()))
    fresh = await judged(rule_for(organization, "worker_heartbeat_age", threshold=Decimal(60)))
    assert fresh.value is not None
    assert fresh.value < 60
    assert fresh.firing is False

    backlog = await judged(rule_for(organization, "record_backlog_age"))
    assert (backlog.value, backlog.firing) == (0.0, False)
    restarts = await judged(rule_for(organization, "gateway_restarts"))
    assert (restarts.value, restarts.firing) == (0.0, False)
    degraded = await judged(rule_for(organization, "detector_degraded"))
    assert degraded.value == 0.0


async def test_spend_is_judged_against_the_budget_of_the_rules_scope(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    organization, app_id = await an_organisation(client)
    # Nothing spent yet: at the bar, not over it.
    idle = await judged(rule_for(organization, "spend_vs_budget"))
    assert idle.value in (0.0, None)
    assert idle.firing is False

    async with session_scope() as db:
        await db.execute(
            update(Application)
            .where(Application.id == uuid.UUID(app_id))
            .values(monthly_budget_usd=Decimal(1))
        )
    await calls(organization, app_id, [(datetime.now(UTC) - timedelta(minutes=1), "c1", "allowed")])
    scoped = await judged(
        rule_for(
            organization,
            "spend_vs_budget",
            application_id=uuid.UUID(app_id),
            threshold=Decimal(0),
        )
    )
    assert scoped.value is not None
    assert scoped.value > 0
    assert scoped.firing is True


async def test_webhook_failures_count_only_the_rules_application(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    organization, app_id = await an_organisation(client)
    scoped = await judged(
        rule_for(organization, "webhook_failures", application_id=uuid.UUID(app_id))
    )
    assert (scoped.value, scoped.firing) == (0.0, False)


async def test_a_rate_rule_waits_for_enough_calls_and_disputes_are_per_thousand(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    organization, app_id = await an_organisation(client)
    now = datetime.now(UTC)
    await calls(
        organization,
        app_id,
        [
            (now - timedelta(minutes=i + 1), f"c{i}", "blocked" if i < 2 else "allowed")
            for i in range(4)
        ],
    )
    few = await judged(rule_for(organization, "block_rate", min_calls=20))
    assert few.value == pytest.approx(50.0)
    assert few.firing is False
    enough = await judged(rule_for(organization, "block_rate", min_calls=4))
    assert enough.firing is True

    disputes = await judged(rule_for(organization, "disputes_per_1000"))
    assert (disputes.value, disputes.calls) == (0.0, 4)
    empty = await judged(rule_for(organization, "disputes_per_1000", application_id=uuid.uuid4()))
    assert empty.value is None


async def test_below_fires_when_coverage_drops_under_the_line(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    organization, app_id = await an_organisation(client)
    await calls(organization, app_id, [(datetime.now(UTC) - timedelta(minutes=1), "c", "allowed")])
    healthy = await judged(
        rule_for(organization, "coverage", comparison="below", threshold=Decimal(95))
    )
    assert healthy.value == pytest.approx(100.0)
    assert healthy.firing is False
    strict = await judged(
        rule_for(organization, "coverage", comparison="below", threshold=Decimal(101))
    )
    assert strict.firing is True


async def test_a_count_is_compared_with_its_7_day_average_per_window(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    organization, app_id = await an_organisation(client)
    now = datetime.now(UTC)
    rule = rule_for(organization, "refusals", threshold=None, baseline_multiple=Decimal(2))
    quiet = await judged(rule, now)
    # Nothing in the week before: a multiple of nothing never fires.
    assert (quiet.value, quiet.baseline, quiet.bar, quiet.firing) == (0.0, 0.0, None, False)

    week = [(now - timedelta(days=2, minutes=i), f"w{i}", "blocked") for i in range(14)]
    hour = [(now - timedelta(minutes=i + 1), f"h{i}", "blocked") for i in range(3)]
    await refusals(organization, app_id, week + hour)
    loud = await judged(rule, now)
    # 14 over 7 days is 1/12 of a refusal per hour; twice that is the bar.
    assert loud.baseline == pytest.approx(14 / (7 * 24))
    assert loud.bar == pytest.approx(2 * 14 / (7 * 24))
    assert (loud.value, loud.firing) == (3.0, True)
    message = alerts.describe(rule, loud, "whole organisation")
    assert "2× the 7-day average" in message
    assert "last 60 min" in message


def test_a_value_with_no_data_reads_as_such() -> None:
    rule = rule_for(str(uuid.uuid4()), "spend_vs_budget")
    nothing = alerts.Judged(firing=False, value=None, bar=0.0, baseline=None, calls=0)
    assert alerts.describe(rule, nothing, "Support Bot") == (
        "Spend against monthly budget is no data, above 0%, Support Bot."
    )


async def timeline_kinds(incident_id: uuid.UUID) -> list[str]:
    async with session_scope() as db:
        return list(
            (
                await db.execute(
                    select(IncidentEvent.kind)
                    .where(IncidentEvent.incident_id == incident_id)
                    .order_by(IncidentEvent.at, IncidentEvent.id)
                )
            ).scalars()
        )


async def test_a_rule_that_keeps_firing_adds_to_its_incident_hourly_then_clears(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    organization, app_id = await an_organisation(client)
    now = datetime.now(UTC)
    await refusals(organization, app_id, [(now - timedelta(minutes=1), "c", "blocked")])
    async with session_scope() as db:
        rule = rule_for(
            organization, "refusals", application_id=uuid.UUID(app_id), window_minutes=240
        )
        db.add(rule)
        await db.flush()
        rule_id = rule.id

    async def evaluate(at: datetime) -> alerts.Notice | None:
        async with session_scope() as db:
            stored = await db.get(AlertRule, rule_id)
            assert stored is not None
            return await alerts.evaluate(db, stored, at)

    opened = await evaluate(now)
    assert opened is not None
    assert "Support Bot" in opened.message
    assert await evaluate(now + timedelta(minutes=1)) is None
    assert await evaluate(now + timedelta(minutes=70)) is None
    async with session_scope() as db:
        incident = (await db.execute(select(Incident))).scalar_one()
    assert incident.fires == 3
    assert incident.detail["latest_value"] == 1.0
    assert await timeline_kinds(incident.id) == ["opened", "fired"]

    # The refusal falls out of the window: the rule clears, the incident stays open.
    assert await evaluate(now + timedelta(hours=5)) is None
    assert await timeline_kinds(incident.id) == ["opened", "fired", "cleared"]


async def test_a_notice_for_an_incident_already_gone_is_sent_but_not_logged(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    organization, _ = await an_organisation(client)
    to = await channel(client, receiver.url)
    await alerts.notify(
        alerts.Notice(uuid.uuid4(), uuid.UUID(organization), [uuid.UUID(to)], "Refusals is 3")
    )
    assert [b["text"] for b in receiver.bodies()] == ["Refusals is 3"]
    async with session_scope() as db:
        assert (await db.execute(select(IncidentEvent))).first() is None
    # No channels: nothing is sent at all.
    await alerts.notify(alerts.Notice(uuid.uuid4(), uuid.UUID(organization), [], "x"))
    assert len(receiver.seen) == 1
