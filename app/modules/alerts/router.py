"""Alerts and incidents: rules and channels (Owner, Admin, Security analyst; the
Privacy officer reads), incidents with acknowledge and resolve, and security
incidents an Owner or Admin opens. Every change is audited."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import any_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import outbound
from app.core.errors import BadRequest, Conflict, Forbidden, NotFound
from app.core.schema import number, one_of
from app.db.models import (
    AlertChannel,
    AlertRule,
    Application,
    Incident,
    IncidentEvent,
    Member,
    Role,
)
from app.deps import SessionDep, client_ip
from app.modules.alerts import service
from app.modules.alerts.incidents import open_incident, timeline
from app.modules.audit.events import record
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])
incidents_router = APIRouter(prefix="/api/v1/incidents", tags=["alerts"])

READ = require(Permission.ALERTS_READ)
MANAGE = require(Permission.ALERTS_MANAGE)

# What a security incident may say was affected: kinds of data, never the data.
AFFECTED = (
    "call_metadata",
    "customer_ids",
    "finding_categories",
    "audit_log",
    "sealed_training_text",
    "provider_keys",
    "api_keys",
    "webhook_secrets",
    "member_accounts",
    "other",
)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


# ---------------------------------------------------------------------------
# metrics and rules
# ---------------------------------------------------------------------------


@router.get("/metrics", summary="What a rule can watch")
async def metrics(_actor: Annotated[Actor, READ]) -> dict[str, Any]:
    return {
        "metrics": [
            {
                "key": m.key,
                "label": m.label,
                "unit": m.unit,
                "rate": m.rate,
                "baseline": m.baseline,
                "windowed": m.windowed,
            }
            for m in service.METRICS.values()
        ],
        "refusal_codes": list(service.REFUSAL_CODES),
    }


class RuleIn(BaseModel):
    model_config = {"extra": "forbid"}

    name: str = Field(min_length=3, max_length=120)
    metric: str = Field(max_length=64, json_schema_extra=one_of(service.METRICS))
    application_id: uuid.UUID | None = None
    window_minutes: int = Field(default=60, ge=1, le=1440)
    comparison: Literal["above", "below"] = "above"
    threshold: Annotated[Decimal, number(0, Decimal("1e9"))] | None = Field(
        default=None, ge=0, le=Decimal("1e9")
    )
    baseline_multiple: Annotated[Decimal, number(0, 100, exclusive_minimum=True)] | None = Field(
        default=None, gt=0, le=100
    )
    min_calls: int = Field(default=20, ge=0, le=1_000_000)
    code: (
        Annotated[str, Field(max_length=64, json_schema_extra=one_of(service.REFUSAL_CODES))] | None
    ) = None
    channel_ids: list[uuid.UUID] = Field(default_factory=list, max_length=10)
    enabled: bool = True

    @model_validator(mode="after")
    def _one_bar(self) -> RuleIn:
        if self.metric not in service.METRICS:
            raise ValueError("unknown metric")
        if (self.threshold is None) == (self.baseline_multiple is None):
            raise ValueError("give a threshold or a multiple of the 7-day average, not both")
        if self.baseline_multiple is not None and not service.METRICS[self.metric].baseline:
            raise ValueError("this metric has no 7-day average to compare with")
        if self.code is not None and (
            self.metric != "refusals" or self.code not in service.REFUSAL_CODES
        ):
            raise ValueError("a refusal code goes only with the refusals metric")
        return self


class RulePatch(BaseModel):
    model_config = {"extra": "forbid"}

    channel_ids: list[uuid.UUID] | None = Field(default=None, max_length=10)
    enabled: bool | None = None


class RuleOut(BaseModel):
    id: str
    name: str
    metric: str
    metric_label: str
    unit: str
    application_id: str | None
    window_minutes: int
    comparison: str
    threshold: float | None
    baseline_multiple: float | None
    min_calls: int
    code: str | None
    channel_ids: list[str]
    enabled: bool
    built_in: str | None
    last_evaluated_at: str | None
    last_value: float | None
    firing: bool
    open_incident: str | None


def _rule_view(rule: AlertRule, incident: uuid.UUID | None) -> RuleOut:
    metric = service.METRICS[rule.metric]
    return RuleOut(
        id=str(rule.id),
        name=rule.name,
        metric=rule.metric,
        metric_label=metric.label,
        unit=metric.unit,
        application_id=str(rule.application_id) if rule.application_id else None,
        window_minutes=rule.window_minutes,
        comparison=rule.comparison,
        threshold=float(rule.threshold) if rule.threshold is not None else None,
        baseline_multiple=(
            float(rule.baseline_multiple) if rule.baseline_multiple is not None else None
        ),
        min_calls=rule.min_calls,
        code=(rule.params or {}).get("code"),
        channel_ids=[str(c) for c in rule.channel_ids],
        enabled=rule.enabled,
        built_in=rule.built_in,
        last_evaluated_at=_iso(rule.last_evaluated_at),
        last_value=float(rule.last_value) if rule.last_value is not None else None,
        firing=rule.last_firing,
        open_incident=str(incident) if incident else None,
    )


async def _channels_known(session: AsyncSession, actor: Actor, ids: list[uuid.UUID]) -> None:
    if not ids:
        return
    found = (
        await session.execute(
            select(func.count()).where(
                AlertChannel.id.in_(ids), AlertChannel.organization_id == actor.organization_id
            )
        )
    ).scalar_one()
    if found != len(set(ids)):
        raise NotFound("No such channel.", param="channel_ids")


async def _rule(session: AsyncSession, actor: Actor, rule_id: uuid.UUID) -> AlertRule:
    found = await session.get(AlertRule, rule_id)
    if found is None or found.organization_id != actor.organization_id:
        raise NotFound("No such alert rule.")
    return found


@router.get("/rules", response_model=list[RuleOut], summary="Alert rules")
async def list_rules(actor: Annotated[Actor, READ], session: SessionDep) -> list[RuleOut]:
    await service.ensure_built_ins(session)
    rows = list(
        (
            await session.execute(
                select(AlertRule)
                .where(AlertRule.organization_id == actor.organization_id)
                .order_by(AlertRule.built_in.is_(None), AlertRule.created_at)
            )
        ).scalars()
    )
    open_rows = (
        await session.execute(
            select(Incident.rule_id, Incident.id).where(
                Incident.organization_id == actor.organization_id,
                Incident.status != "resolved",
                Incident.rule_id.is_not(None),
            )
        )
    ).all()
    open_by_rule = {rule_id: incident_id for rule_id, incident_id in open_rows}
    return [_rule_view(rule, open_by_rule.get(rule.id)) for rule in rows]


@router.post("/rules", response_model=RuleOut, status_code=201, summary="Add an alert rule")
async def create_rule(
    body: RuleIn, request: Request, actor: Annotated[Actor, MANAGE], session: SessionDep
) -> RuleOut:
    if body.application_id is not None:
        application = await session.get(Application, body.application_id)
        if application is None or application.organization_id != actor.organization_id:
            raise NotFound("No such application.", param="application_id")
    await _channels_known(session, actor, body.channel_ids)
    rule = AlertRule(
        organization_id=actor.organization_id,
        application_id=body.application_id,
        name=body.name,
        metric=body.metric,
        params={"code": body.code} if body.code else {},
        window_minutes=body.window_minutes,
        comparison=body.comparison,
        threshold=body.threshold,
        baseline_multiple=body.baseline_multiple,
        min_calls=body.min_calls,
        channel_ids=list(dict.fromkeys(body.channel_ids)),
        enabled=body.enabled,
        last_firing=False,
        created_by=actor.member.id,
    )
    session.add(rule)
    await session.flush()
    await session.refresh(rule)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="alert_rule.created",
        target_type="alert_rule",
        target_id=rule.id,
        after=body.model_dump(mode="json"),
        ip=client_ip(request),
    )
    return _rule_view(rule, None)


@router.patch("/rules/{rule_id}", response_model=RuleOut, summary="Channels, or on and off")
async def update_rule(
    rule_id: uuid.UUID,
    body: RulePatch,
    request: Request,
    actor: Annotated[Actor, MANAGE],
    session: SessionDep,
) -> RuleOut:
    rule = await _rule(session, actor, rule_id)
    before = {"channel_ids": [str(c) for c in rule.channel_ids], "enabled": rule.enabled}
    if body.channel_ids is not None:
        await _channels_known(session, actor, body.channel_ids)
        rule.channel_ids = list(dict.fromkeys(body.channel_ids))
    if body.enabled is not None:
        rule.enabled = body.enabled
    await session.flush()
    await session.refresh(rule)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="alert_rule.updated",
        target_type="alert_rule",
        target_id=rule.id,
        before=before,
        after={"channel_ids": [str(c) for c in rule.channel_ids], "enabled": rule.enabled},
        ip=client_ip(request),
    )
    return _rule_view(rule, None)


@router.delete("/rules/{rule_id}", status_code=204, summary="Remove an alert rule")
async def delete_rule(
    rule_id: uuid.UUID, request: Request, actor: Annotated[Actor, MANAGE], session: SessionDep
) -> None:
    rule = await _rule(session, actor, rule_id)
    if rule.built_in:
        raise Conflict("A built-in rule can be switched off, not removed.")
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="alert_rule.deleted",
        target_type="alert_rule",
        target_id=rule.id,
        before={"name": rule.name, "metric": rule.metric},
        ip=client_ip(request),
    )
    await session.delete(rule)


# ---------------------------------------------------------------------------
# channels
# ---------------------------------------------------------------------------


class ChannelIn(BaseModel):
    model_config = {"extra": "forbid"}

    kind: Literal["slack", "discord"]
    name: str = Field(min_length=2, max_length=80)
    url: str = Field(min_length=10, max_length=2048)


class ChannelOut(BaseModel):
    id: str
    kind: str
    name: str
    url_hint: str
    created_at: str


def _channel_view(channel: AlertChannel) -> ChannelOut:
    return ChannelOut(
        id=str(channel.id),
        kind=channel.kind,
        name=channel.name,
        url_hint=channel.url_hint,
        created_at=channel.created_at.isoformat(),
    )


@router.get("/channels", response_model=list[ChannelOut], summary="Slack and Discord channels")
async def list_channels(actor: Annotated[Actor, READ], session: SessionDep) -> list[ChannelOut]:
    rows = (
        await session.execute(
            select(AlertChannel)
            .where(AlertChannel.organization_id == actor.organization_id)
            .order_by(AlertChannel.created_at)
        )
    ).scalars()
    return [_channel_view(c) for c in rows]


@router.post("/channels", response_model=ChannelOut, status_code=201, summary="Add a channel")
async def create_channel(
    body: ChannelIn, request: Request, actor: Annotated[Actor, MANAGE], session: SessionDep
) -> ChannelOut:
    problem = service.channel_url_ok(body.kind, body.url)
    if problem:
        raise BadRequest(problem, param="url")
    try:
        await outbound.resolve(body.url)
    except outbound.Refused as refused:
        raise BadRequest(str(refused), param="url") from None
    channel_id = uuid.uuid4()
    channel = AlertChannel(
        id=channel_id,
        organization_id=actor.organization_id,
        kind=body.kind,
        name=body.name,
        url_ciphertext=service.seal_url(body.url.strip(), channel_id),
        url_hint=service.url_hint(body.url.strip()),
        created_by=actor.member.id,
    )
    session.add(channel)
    await session.flush()
    await session.refresh(channel)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="alert_channel.created",
        target_type="alert_channel",
        target_id=channel.id,
        after={"kind": body.kind, "name": body.name},
        ip=client_ip(request),
    )
    return _channel_view(channel)


@router.post("/channels/{channel_id}/test", summary="Send a test message")
async def test_channel(
    channel_id: uuid.UUID, actor: Annotated[Actor, MANAGE], session: SessionDep
) -> dict[str, Any]:
    channel = await session.get(AlertChannel, channel_id)
    if channel is None or channel.organization_id != actor.organization_id:
        raise NotFound("No such channel.")
    sent = await service.post_to(
        channel, "Sentrara: a test message. Alerts for your organisation will arrive here."
    )
    return {"ok": sent.ok, "status": sent.status, "error": sent.error}


@router.delete("/channels/{channel_id}", status_code=204, summary="Remove a channel")
async def delete_channel(
    channel_id: uuid.UUID, request: Request, actor: Annotated[Actor, MANAGE], session: SessionDep
) -> None:
    channel = await session.get(AlertChannel, channel_id)
    if channel is None or channel.organization_id != actor.organization_id:
        raise NotFound("No such channel.")
    for rule in (
        await session.execute(
            select(AlertRule).where(
                AlertRule.organization_id == actor.organization_id,
                any_(AlertRule.channel_ids) == channel.id,
            )
        )
    ).scalars():
        rule.channel_ids = [c for c in rule.channel_ids if c != channel.id]
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="alert_channel.deleted",
        target_type="alert_channel",
        target_id=channel.id,
        before={"kind": channel.kind, "name": channel.name},
        ip=client_ip(request),
    )
    await session.delete(channel)


# ---------------------------------------------------------------------------
# incidents
# ---------------------------------------------------------------------------


class IncidentOut(BaseModel):
    id: str
    kind: str
    title: str
    severity: str
    status: str
    application_id: str | None
    rule_id: str | None
    opened_at: str
    opened_by: str | None
    last_fired_at: str | None
    fires: int
    acknowledged_at: str | None
    acknowledged_by: str | None
    resolved_at: str | None
    resolved_by: str | None
    detail: dict[str, Any]


class TimelineOut(BaseModel):
    at: str
    kind: str
    member: str | None
    detail: dict[str, Any]


class IncidentDetail(IncidentOut):
    timeline: list[TimelineOut]


async def _names(session: AsyncSession, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    rows = await session.execute(select(Member.id, Member.username).where(Member.id.in_(wanted)))
    return dict(rows.all())  # type: ignore[arg-type]


def _incident_view(incident: Incident, names: dict[uuid.UUID, str]) -> dict[str, Any]:
    def who(member_id: uuid.UUID | None) -> str | None:
        return names.get(member_id) if member_id else None

    return {
        "id": str(incident.id),
        "kind": incident.kind,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "application_id": str(incident.application_id) if incident.application_id else None,
        "rule_id": str(incident.rule_id) if incident.rule_id else None,
        "opened_at": incident.opened_at.isoformat(),
        "opened_by": who(incident.opened_by),
        "last_fired_at": _iso(incident.last_fired_at),
        "fires": incident.fires,
        "acknowledged_at": _iso(incident.acknowledged_at),
        "acknowledged_by": who(incident.acknowledged_by),
        "resolved_at": _iso(incident.resolved_at),
        "resolved_by": who(incident.resolved_by),
        "detail": incident.detail or {},
    }


async def _incident(session: AsyncSession, actor: Actor, incident_id: uuid.UUID) -> Incident:
    found = await session.get(Incident, incident_id)
    if found is None or found.organization_id != actor.organization_id:
        raise NotFound("No such incident.")
    return found


@incidents_router.get("", response_model=list[IncidentOut], summary="Incidents")
async def list_incidents(
    actor: Annotated[Actor, READ],
    session: SessionDep,
    status: Literal["open", "acknowledged", "resolved", "unresolved"] | None = None,
    kind: Literal["alert", "security", "system"] | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> list[dict[str, Any]]:
    scope: list[Any] = [Incident.organization_id == actor.organization_id]
    if status == "unresolved":
        scope.append(Incident.status != "resolved")
    elif status:
        scope.append(Incident.status == status)
    if kind:
        scope.append(Incident.kind == kind)
    rows = list(
        (
            await session.execute(
                select(Incident).where(*scope).order_by(Incident.opened_at.desc()).limit(limit)
            )
        ).scalars()
    )
    names = await _names(
        session,
        {m for r in rows for m in (r.opened_by, r.acknowledged_by, r.resolved_by)},
    )
    return [_incident_view(r, names) for r in rows]


# `:uuid` so /security is never read as an incident id.
@incidents_router.get("/{incident_id:uuid}", response_model=IncidentDetail, summary="One incident")
async def get_incident(
    incident_id: uuid.UUID, actor: Annotated[Actor, READ], session: SessionDep
) -> dict[str, Any]:
    incident = await _incident(session, actor, incident_id)
    events = list(
        (
            await session.execute(
                select(IncidentEvent)
                .where(IncidentEvent.incident_id == incident.id)
                .order_by(IncidentEvent.at, IncidentEvent.id)
            )
        ).scalars()
    )
    names = await _names(
        session,
        {incident.opened_by, incident.acknowledged_by, incident.resolved_by}
        | {e.member_id for e in events},
    )
    return {
        **_incident_view(incident, names),
        "timeline": [
            {
                "at": e.at.isoformat(),
                "kind": e.kind,
                "member": names.get(e.member_id) if e.member_id else None,
                "detail": e.detail or {},
            }
            for e in events
        ],
    }


@incidents_router.post("/{incident_id:uuid}/acknowledge", response_model=IncidentOut)
async def acknowledge(
    incident_id: uuid.UUID, request: Request, actor: Annotated[Actor, MANAGE], session: SessionDep
) -> dict[str, Any]:
    incident = await _incident(session, actor, incident_id)
    if incident.status != "open":
        raise Conflict("Only an open incident can be acknowledged.")
    now = datetime.now(UTC)
    incident.status = "acknowledged"
    incident.acknowledged_at = now
    incident.acknowledged_by = actor.member.id
    timeline(session, incident, "acknowledged", member_id=actor.member.id, at=now)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="incident.acknowledged",
        target_type="incident",
        target_id=incident.id,
        before={"status": "open"},
        after={"status": "acknowledged"},
        ip=client_ip(request),
    )
    return _incident_view(incident, {actor.member.id: actor.member.username})


class Resolution(BaseModel):
    model_config = {"extra": "forbid"}

    reason: Literal["fixed", "false_alarm", "expected", "duplicate", "other"]


@incidents_router.post("/{incident_id:uuid}/resolve", response_model=IncidentOut)
async def resolve(
    incident_id: uuid.UUID,
    body: Resolution,
    request: Request,
    actor: Annotated[Actor, MANAGE],
    session: SessionDep,
) -> dict[str, Any]:
    incident = await _incident(session, actor, incident_id)
    if incident.status == "resolved":
        raise Conflict("This incident is already resolved.")
    before = incident.status
    now = datetime.now(UTC)
    incident.status = "resolved"
    incident.resolved_at = now
    incident.resolved_by = actor.member.id
    timeline(
        session,
        incident,
        "resolved",
        member_id=actor.member.id,
        detail={"reason": body.reason},
        at=now,
    )
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="incident.resolved",
        target_type="incident",
        target_id=incident.id,
        before={"status": before},
        after={"status": "resolved", "reason": body.reason},
        ip=client_ip(request),
    )
    names = await _names(session, {incident.opened_by, incident.acknowledged_by, actor.member.id})
    return _incident_view(incident, names)


class SecurityIncidentIn(BaseModel):
    """What was affected, as counts and categories; no free description, so no
    one pastes a customer's words into it."""

    model_config = {"extra": "forbid"}

    title: str = Field(min_length=5, max_length=120)
    severity: Literal["warning", "critical"] = "critical"
    categories: list[Annotated[str, Field(max_length=64, json_schema_extra=one_of(AFFECTED))]] = (
        Field(min_length=1, max_length=len(AFFECTED))
    )
    customers_affected: int = Field(ge=0, le=100_000_000)
    calls_affected: int = Field(ge=0, le=1_000_000_000)
    started_at: datetime | None = None
    detected_at: datetime

    @model_validator(mode="after")
    def _known(self) -> SecurityIncidentIn:
        unknown = set(self.categories) - set(AFFECTED)
        if unknown:
            raise ValueError(f"unknown categories: {', '.join(sorted(unknown))}")
        return self


@incidents_router.post(
    "/security", response_model=IncidentOut, status_code=201, summary="Open a security incident"
)
async def open_security_incident(
    body: SecurityIncidentIn,
    request: Request,
    actor: Annotated[Actor, MANAGE],
    session: SessionDep,
) -> dict[str, Any]:
    if actor.member.role not in (Role.OWNER.value, Role.ADMIN.value):
        raise Forbidden("Only an Owner or Admin can open a security incident.")
    affected = {
        "categories": sorted(set(body.categories)),
        "customers": body.customers_affected,
        "calls": body.calls_affected,
        "started_at": _iso(body.started_at),
        "detected_at": body.detected_at.isoformat(),
    }
    incident = await open_incident(
        session,
        organization_id=actor.organization_id,
        kind="security",
        title=body.title,
        severity=body.severity,
        detail={"affected": affected},
        opened_by=actor.member.id,
    )
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="incident.security_opened",
        target_type="incident",
        target_id=incident.id,
        after={"title": body.title, "severity": body.severity, **affected},
        ip=client_ip(request),
    )
    return _incident_view(incident, {actor.member.id: actor.member.username})
