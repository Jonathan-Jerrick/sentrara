"""The gateway watches the worker.

The worker evaluates alerts, so a stopped worker raised nothing about itself:
records queued, the public status said "ok" and no incident opened. One gateway
process (whichever holds the Redis lock) checks every 15 s the worker's heartbeat,
the age of the oldest unwritten record and whether a gateway process died without
shutting down, and opens or resolves the built-in incidents "Worker not running",
"Records waiting over three minutes" and "Gateway restarted unexpectedly" for
every organisation, through the usual channels and webhooks. While healthy it costs two
Redis reads and a lock refresh; Postgres is touched only when the state changes.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import select

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import AlertRule, Incident
from app.db.redis import Purpose, client
from app.db.session import session_scope
from app.modules.alerts import service as alerts
from app.modules.alerts.incidents import open_incident, timeline
from app.modules.ledger import emit
from app.modules.status import restarts

logger = get_logger(__name__)

EVERY_S = 15.0
LOCK = "watchdog:lock"
# Longer than a tick, so a holder that stops renewing frees it within a minute.
LOCK_TTL_S = 45


@dataclass(frozen=True, slots=True)
class Health:
    heartbeat_age_s: float
    oldest_age_s: float
    worker_down: bool
    backlog_old: bool
    # Gateway processes that died without shutting down, in the last 15 minutes.
    restarts: int = 0

    @property
    def firing(self) -> dict[str, bool]:
        return {
            "worker_down": self.worker_down,
            "record_backlog": self.backlog_old,
            "gateway_restarted": self.restarts > 0,
        }


async def health() -> Health:
    settings = get_settings()
    beat = await alerts.heartbeat_age()
    oldest = (await emit.bounded(emit.backlog(), 0.5)).oldest_age_s or 0.0
    return Health(
        heartbeat_age_s=beat,
        oldest_age_s=oldest,
        worker_down=beat > settings.worker_stale_s,
        backlog_old=oldest > settings.record_backlog_alert_s,
        restarts=await restarts.recent(),
    )


def _detail(rule: AlertRule, value: float, threshold: float) -> dict[str, Any]:
    metric = alerts.METRICS[rule.metric]
    return {
        "metric": rule.metric,
        "label": metric.label,
        "unit": metric.unit,
        "value": round(value, 1),
        "threshold": threshold,
        "calls": 0,
        "window_minutes": rule.window_minutes,
        "comparison": rule.comparison,
        "scope": "whole organisation",
    }


async def sync(state: Health) -> int:
    """Open or resolve each organisation's two incidents to match `state`.
    Returns how many incidents changed."""
    settings = get_settings()
    measured = {
        "worker_down": (state.heartbeat_age_s, settings.worker_stale_s),
        "record_backlog": (state.oldest_age_s, settings.record_backlog_alert_s),
        "gateway_restarted": (float(state.restarts), 0.0),
    }
    async with session_scope() as session:
        await alerts.ensure_built_ins(session)
        rule_ids = list(
            (
                await session.execute(
                    select(AlertRule.id).where(
                        AlertRule.built_in.in_(alerts.WATCHED), AlertRule.enabled.is_(True)
                    )
                )
            ).scalars()
        )
    changed = 0
    notices: list[alerts.Notice] = []
    now = datetime.now(UTC)
    for rule_id in rule_ids:
        async with session_scope() as session:
            rule = await session.get(AlertRule, rule_id, with_for_update=True)
            if rule is None or rule.built_in is None:
                continue
            value, threshold = measured[rule.built_in]
            firing = state.firing[rule.built_in]
            rule.last_evaluated_at = now
            rule.last_value = Decimal(str(round(value, 6)))
            rule.last_firing = firing
            incident = (
                await session.execute(
                    select(Incident).where(
                        Incident.rule_id == rule.id, Incident.status != "resolved"
                    )
                )
            ).scalar_one_or_none()
            detail = _detail(rule, value, threshold)
            if firing and incident is None:
                incident = await open_incident(
                    session,
                    organization_id=rule.organization_id,
                    rule_id=rule.id,
                    kind="alert",
                    title=rule.name,
                    severity="critical",
                    detail=detail,
                )
                judged = alerts.Judged(True, value, threshold, None, 0)
                notices.append(
                    alerts.Notice(
                        incident.id,
                        rule.organization_id,
                        list(rule.channel_ids),
                        f"Sentrara alert: {rule.name}. "
                        f"{alerts.describe(rule, judged, 'whole organisation')} "
                        f"{alerts.link(incident)}",
                    )
                )
                changed += 1
            elif not firing and incident is not None:
                incident.status = "resolved"
                incident.resolved_at = now
                timeline(
                    session,
                    incident,
                    "resolved",
                    detail={**detail, "by": "watchdog", "reason": "condition_cleared"},
                    at=now,
                )
                changed += 1
    for notice in notices:
        try:
            await alerts.notify(notice)
        except Exception:
            logger.exception(
                "could not send an alert", extra={"incident_id": str(notice.incident_id)}
            )
    return changed


class Watchdog:
    """One per gateway process; only the lock holder acts."""

    def __init__(self) -> None:
        self.token = uuid.uuid4().hex
        # The state last written to Postgres; None until this process has synced.
        self.last: dict[str, bool] | None = None

    async def _hold(self) -> bool:
        redis = client(Purpose.RATELIMIT)
        if await redis.set(LOCK, self.token, nx=True, ex=LOCK_TTL_S):
            return True
        held = await redis.get(LOCK)
        if (held.decode() if isinstance(held, bytes) else held) == self.token:
            await redis.expire(LOCK, LOCK_TTL_S)
            return True
        return False

    async def tick(self) -> Health | None:
        """One check. None when another process holds the watch."""
        if not await self._hold():
            self.last = None
            return None
        if found := await restarts.sweep():
            logger.error("a gateway process ended without shutting down", extra={"count": found})
        state = await health()
        if state.firing != self.last:
            changed = await sync(state)
            if changed:
                logger.warning("worker watch changed incidents", extra={**state.firing})
            self.last = state.firing
        return state


async def run() -> None:
    watchdog = Watchdog()
    while True:
        try:
            # Every process says it is alive, whether or not it holds the watch.
            await restarts.beat()
            await watchdog.tick()
        except asyncio.CancelledError:
            raise
        except Exception:
            # Redis or Postgres being down is reported elsewhere; the watch carries on.
            logger.exception("worker watch failed")
            watchdog.last = None
        await asyncio.sleep(EVERY_S)
