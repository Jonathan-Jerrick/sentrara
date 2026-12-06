"""Applications, their provider connection and API keys. Provider keys are sealed
with AES-256-GCM; API keys are stored as SHA-256 and shown once."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.crypto import (
    Sealed,
    hash_api_key,
    key_prefix,
    mask,
    mint_api_key,
    seal,
    unseal,
)
from app.core.errors import BadRequest, Conflict, NotFound
from app.core.schema import number
from app.db.models import ApiKey, Application, ProviderConnection
from app.deps import SessionDep, SettingsDep, client_ip
from app.modules.audit.events import record
from app.modules.identity.deps import Actor, Scoped, application_scope, require, require_step_up
from app.modules.identity.permissions import Permission
from app.providers import client as provider_client
from app.providers.registry import PROVIDERS

router = APIRouter(prefix="/api/v1/applications", tags=["applications"])

_SLUG_STRIP = re.compile(r"[^a-z0-9]+")
# Old and new key both work for this long after a rotation, so the company can
# deploy the new one without an outage.
ROTATION_OVERLAP = timedelta(hours=24)

UseCase = Literal["customer_facing", "internal", "decision_support"]
ModelId = Annotated[str, Field(min_length=1, max_length=128)]
Topic = Annotated[str, Field(min_length=1, max_length=200)]
Word = Annotated[str, Field(min_length=1, max_length=60)]


class _Settings(BaseModel):
    """The editable fields. Anything not named here cannot be written."""

    use_case: UseCase | None = None
    latency_budget_ms: int | None = Field(default=None, ge=50, le=10_000)
    allowed_models: list[ModelId] | None = Field(default=None, max_length=50)
    topic_scope: list[Topic] | None = Field(default=None, max_length=50)
    # Each phrase is embedded once per process and kept, so the lists are capped.
    topic_examples: list[Topic] | None = Field(default=None, max_length=100)
    never_redact_words: list[Word] | None = Field(default=None, max_length=200)
    # NUMERIC(10, 4): the largest value the column holds is 999,999.9999.
    monthly_budget_usd: Annotated[Decimal, number(0, Decimal("999999.9999"))] | None = Field(
        default=None, ge=0, le=Decimal("999999.9999"), max_digits=10, decimal_places=4
    )
    default_monthly_allowance_tokens: int | None = Field(default=None, ge=0, le=100_000_000)
    history_token_budget: int | None = Field(default=None, ge=0, le=1_000_000)
    max_answer_tokens: int | None = Field(default=None, ge=0, le=100_000)
    cache_enabled: bool | None = None
    trim_history: bool | None = None
    dedupe_documents: bool | None = None
    cap_answer_length: bool | None = None
    default_reasoning_effort: bool | None = None
    customer_rpm_limit: int | None = Field(default=None, ge=0, le=100_000)
    # Checked against the platform's maximum, which is a setting.
    key_rate_limit_rpm: int | None = Field(default=None, ge=1, le=1_000_000)
    top_up_limit_tokens: int | None = Field(default=None, ge=0, le=100_000_000)
    stream_window_chars: int | None = Field(default=None, ge=20, le=4000)
    require_customer_id: bool | None = None


class ApplicationIn(_Settings):
    model_config = {"extra": "forbid"}

    name: str = Field(min_length=1, max_length=200)


class ApplicationPatch(_Settings):
    model_config = {"extra": "forbid"}

    name: str | None = Field(default=None, min_length=1, max_length=200)
    # Write the topics only if the application has none yet (a starter's
    # topics), checked under a lock so topics someone just wrote are kept.
    topics_if_empty: bool = False


class ConnectionOut(BaseModel):
    provider: str
    label: str
    key_hint: str
    default_model: str
    verified: bool
    detail: str
    checked_at: str | None
    notes: str
    # The demo model: calls are answered in-process and marked as demo.
    demo: bool
    # Where the provider processes prompts and what it may keep, for providers
    # outside India; empty for the rest.
    processing_note: str
    zero_data_retention: bool
    zdr_confirmed_at: str | None
    # Which key this is, without anything of the key: changes whenever it is replaced.
    key_revision: str


def key_revision(row: ProviderConnection) -> str:
    return hashlib.sha256(row.nonce.encode()).hexdigest()[:16]


class ApplicationOut(BaseModel):
    id: str
    name: str
    slug: str
    use_case: str
    latency_budget_ms: int
    allowed_models: list[str]
    topic_scope: list[str]
    topic_examples: list[str]
    never_redact_words: list[str]
    monthly_budget_usd: float
    default_monthly_allowance_tokens: int
    history_token_budget: int
    max_answer_tokens: int
    cache_enabled: bool
    trim_history: bool
    dedupe_documents: bool
    cap_answer_length: bool
    default_reasoning_effort: bool
    customer_rpm_limit: int
    key_rate_limit_rpm: int
    # The most any application here may set.
    max_key_rate_limit_rpm: int
    top_up_limit_tokens: int
    stream_window_chars: int
    require_customer_id: bool
    created_at: str
    connection: ConnectionOut | None
    live_keys: int


class ProviderIn(BaseModel):
    model_config = {"extra": "forbid"}

    provider: str = Field(min_length=1, max_length=32)
    # Required for every provider but the demo model, which has none.
    api_key: str | None = Field(default=None, min_length=8, max_length=400)
    default_model: str = Field(default="", max_length=128)


class ProviderOption(BaseModel):
    id: str
    label: str
    notes: str
    needs_key: bool


class ProviderState(BaseModel):
    connection: ConnectionOut | None
    providers: list[ProviderOption]


class KeyOut(BaseModel):
    id: str
    name: str
    mode: str
    key_prefix: str
    created_at: str
    expires_at: str | None
    last_used_at: str | None
    revoked_at: str | None
    ip_allowlist: list[str]


class MintKeyRequest(BaseModel):
    model_config = {"extra": "forbid"}

    name: str = Field(default="default", min_length=1, max_length=200)
    mode: Literal["live", "test"] = "live"
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    ip_allowlist: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        default_factory=list, max_length=20
    )

    @field_validator("ip_allowlist")
    @classmethod
    def _networks(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            try:
                out.append(str(ipaddress.ip_network(raw.strip(), strict=False)))
            except ValueError as exc:
                raise ValueError(f"{raw!r} is not an IP address or CIDR range") from exc
        return sorted(set(out))


class MintedKey(BaseModel):
    key: KeyOut
    # Shown once and never again; only its hash is stored.
    api_key: str


# ---------------------------------------------------------------------------
# views
# ---------------------------------------------------------------------------


# Read from the provider's own documentation (26 Nov 2026); shown beside the
# connection so whoever connects it knows what the provider may keep.
PROCESSING_NOTES = {
    "groq": (
        "Groq processes prompts in the United States. It keeps no prompts by default, but may "
        "log inputs and outputs for up to 30 days for abuse and reliability monitoring unless "
        "Zero Data Retention is turned on in its Data Controls (console.groq.com/docs/your-data). "
        "The RBI Digital Lending Directions (para 13(iv)) expect borrower data on servers in "
        "India, and data processed abroad deleted there within 24 hours."
    ),
}


def _connection_out(row: ProviderConnection | None) -> ConnectionOut | None:
    return None if row is None else _present(row)


def _present(row: ProviderConnection) -> ConnectionOut:
    spec = PROVIDERS.get(row.provider)
    check: dict[str, Any] = row.last_check or {}
    return ConnectionOut(
        provider=row.provider,
        label=spec.label if spec else row.provider,
        key_hint=row.key_hint,
        default_model=row.default_model,
        verified=bool(check.get("ok")),
        detail=str(check.get("detail") or ""),
        checked_at=check.get("at"),
        notes=spec.notes if spec else "",
        demo=bool(spec and spec.simulated),
        processing_note=PROCESSING_NOTES.get(row.provider, ""),
        zero_data_retention=row.zero_data_retention,
        zdr_confirmed_at=row.zdr_confirmed_at.isoformat() if row.zdr_confirmed_at else None,
        key_revision=key_revision(row),
    )


async def _connection(
    session: AsyncSession, application: Application, *, lock: bool = False
) -> ProviderConnection | None:
    query = select(ProviderConnection).where(
        ProviderConnection.application_id == application.id,
        ProviderConnection.organization_id == application.organization_id,
    )
    if lock:
        query = query.with_for_update(key_share=True).execution_options(populate_existing=True)
    return (await session.execute(query)).scalar_one_or_none()


async def _view(session: AsyncSession, application: Application) -> ApplicationOut:
    live = (
        await session.execute(
            select(func.count())
            .select_from(ApiKey)
            .where(
                ApiKey.application_id == application.id,
                ApiKey.organization_id == application.organization_id,
                ApiKey.revoked_at.is_(None),
            )
        )
    ).scalar_one()
    return ApplicationOut(
        id=str(application.id),
        name=application.name,
        slug=application.slug,
        use_case=application.use_case,
        latency_budget_ms=application.latency_budget_ms,
        allowed_models=list(application.allowed_models),
        topic_scope=list(application.topic_scope),
        topic_examples=list(application.topic_examples),
        never_redact_words=list(application.never_redact_words),
        monthly_budget_usd=float(application.monthly_budget_usd),
        default_monthly_allowance_tokens=application.default_monthly_allowance_tokens,
        history_token_budget=application.history_token_budget,
        max_answer_tokens=application.max_answer_tokens,
        cache_enabled=application.cache_enabled,
        trim_history=application.trim_history,
        dedupe_documents=application.dedupe_documents,
        cap_answer_length=application.cap_answer_length,
        default_reasoning_effort=application.default_reasoning_effort,
        customer_rpm_limit=application.customer_rpm_limit,
        key_rate_limit_rpm=application.key_rate_limit_rpm,
        max_key_rate_limit_rpm=get_settings().max_rate_limit_rpm,
        top_up_limit_tokens=application.top_up_limit_tokens,
        stream_window_chars=application.stream_window_chars,
        require_customer_id=application.require_customer_id,
        created_at=application.created_at.isoformat(),
        connection=_connection_out(await _connection(session, application)),
        live_keys=int(live),
    )


def _snapshot(application: Application) -> dict[str, Any]:
    return {
        "name": application.name,
        "use_case": application.use_case,
        "latency_budget_ms": application.latency_budget_ms,
        "allowed_models": list(application.allowed_models),
        "topic_scope": list(application.topic_scope),
        "topic_examples": list(application.topic_examples),
        "never_redact_words": list(application.never_redact_words),
        "monthly_budget_usd": str(application.monthly_budget_usd),
        "default_monthly_allowance_tokens": application.default_monthly_allowance_tokens,
        "history_token_budget": application.history_token_budget,
        "max_answer_tokens": application.max_answer_tokens,
        "cache_enabled": application.cache_enabled,
        "trim_history": application.trim_history,
        "dedupe_documents": application.dedupe_documents,
        "cap_answer_length": application.cap_answer_length,
        "default_reasoning_effort": application.default_reasoning_effort,
        "customer_rpm_limit": application.customer_rpm_limit,
        "key_rate_limit_rpm": application.key_rate_limit_rpm,
        "top_up_limit_tokens": application.top_up_limit_tokens,
        "stream_window_chars": application.stream_window_chars,
        "require_customer_id": application.require_customer_id,
    }


async def allocate_slug(session: AsyncSession, organization_id: uuid.UUID, name: str) -> str:
    base = _SLUG_STRIP.sub("-", name.lower()).strip("-")[:48] or "application"
    taken = set(
        (
            await session.execute(
                select(Application.slug).where(
                    Application.organization_id == organization_id,
                    Application.slug.like(f"{base}%"),
                )
            )
        )
        .scalars()
        .all()
    )
    if base not in taken:
        return base
    return next(f"{base}-{n}" for n in range(2, 10_000) if f"{base}-{n}" not in taken)


# ---------------------------------------------------------------------------
# applications
# ---------------------------------------------------------------------------


@router.get("", response_model=list[ApplicationOut], summary="Applications")
async def list_applications(
    actor: Annotated[Actor, require(Permission.APPLICATIONS_READ)], session: SessionDep
) -> list[ApplicationOut]:
    rows = (
        (
            await session.execute(
                select(Application)
                .where(Application.organization_id == actor.organization_id)
                .order_by(Application.created_at)
            )
        )
        .scalars()
        .all()
    )
    return [await _view(session, row) for row in rows]


async def _refuse_if_topics(session: AsyncSession, application: Application) -> None:
    """A starter's topics go only where none exist. The row lock is held until
    the save commits, so a second starter reads the first one's topics."""
    await session.execute(
        select(Application.id)
        .where(Application.id == application.id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    await session.refresh(application)
    if application.topic_scope:
        raise Conflict("This application already has topics; they were left as they are.")


def _within_platform(rpm: int | None) -> None:
    ceiling = get_settings().max_rate_limit_rpm
    if rpm is not None and rpm > ceiling:
        raise BadRequest(
            f"The key rate limit can be at most {ceiling:,} requests a minute.",
            param="key_rate_limit_rpm",
        )


@router.post("", response_model=ApplicationOut, status_code=201, summary="Create an application")
async def create_application(
    body: ApplicationIn,
    request: Request,
    actor: Annotated[Actor, require(Permission.APPLICATIONS_WRITE)],
    session: SessionDep,
) -> ApplicationOut:
    name = body.name.strip()
    _within_platform(body.key_rate_limit_rpm)
    application = Application(
        organization_id=actor.organization_id,
        name=name,
        slug=await allocate_slug(session, actor.organization_id, name),
        key_rate_limit_rpm=get_settings().default_rate_limit_rpm,
    )
    for field, value in body.model_dump(exclude_unset=True, exclude={"name"}).items():
        if value is not None:
            setattr(application, field, value)
    if body.require_customer_id is None:
        # Customers of a customer-facing app have ids; an internal tool may not.
        application.require_customer_id = (body.use_case or "customer_facing") == "customer_facing"
    session.add(application)
    await session.flush()
    await session.refresh(application)

    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="application.created",
        target_type="application",
        target_id=application.id,
        after=_snapshot(application),
        ip=client_ip(request),
    )
    return await _view(session, application)


@router.get("/{application_id}", response_model=ApplicationOut, summary="One application")
async def get_application(
    scope: Annotated[Scoped, application_scope(Permission.APPLICATIONS_READ)],
    session: SessionDep,
) -> ApplicationOut:
    return await _view(session, scope.application)


@router.patch("/{application_id}", response_model=ApplicationOut, summary="Change settings")
async def update_application(
    body: ApplicationPatch,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.APPLICATIONS_WRITE)],
    session: SessionDep,
) -> ApplicationOut:
    application = scope.application
    _within_platform(body.key_rate_limit_rpm)
    if body.topics_if_empty:
        await _refuse_if_topics(session, application)
    before = _snapshot(application)
    for field, value in body.model_dump(exclude_unset=True, exclude={"topics_if_empty"}).items():
        if value is not None:
            setattr(application, field, value.strip() if field == "name" else value)
    await session.flush()
    await session.refresh(application)

    after = _snapshot(application)
    if after != before:
        changed = [k for k in after if after[k] != before[k]]
        record(
            session,
            organization_id=application.organization_id,
            member_id=scope.actor.member.id,
            action="application.updated",
            target_type="application",
            target_id=application.id,
            before={k: before[k] for k in changed},
            after={k: after[k] for k in changed},
            ip=client_ip(request),
        )
    return await _view(session, application)


@router.delete("/{application_id}", status_code=204, summary="Delete an application")
async def delete_application(
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.APPLICATIONS_WRITE)],
    session: SessionDep,
) -> None:
    """Removes the application, its keys, connection and policies.

    The ledger stays: call records carry no foreign key, so deleting an
    application cannot destroy the record of what it did.
    """
    application = scope.application
    record(
        session,
        organization_id=application.organization_id,
        member_id=scope.actor.member.id,
        action="application.deleted",
        target_type="application",
        target_id=application.id,
        before=_snapshot(application),
        ip=client_ip(request),
    )
    await session.delete(application)


# ---------------------------------------------------------------------------
# the provider connection
# ---------------------------------------------------------------------------


@router.get("/{application_id}/provider", response_model=ProviderState, summary="Provider")
async def get_provider(
    scope: Annotated[Scoped, application_scope(Permission.APPLICATIONS_READ)],
    session: SessionDep,
) -> ProviderState:
    return ProviderState(
        connection=_connection_out(await _connection(session, scope.application)),
        providers=[
            ProviderOption(id=p.id, label=p.label, notes=p.notes, needs_key=not p.simulated)
            for p in PROVIDERS.values()
        ],
    )


@router.put("/{application_id}/provider", response_model=ConnectionOut, summary="Set the key")
async def set_provider(
    body: ProviderIn,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.APPLICATIONS_WRITE)],
    session: SessionDep,
    settings: SettingsDep,
) -> ConnectionOut:
    """Store or replace the provider key after asking the provider: a rejected key is
    refused and the old one stays; an unreachable provider saves it with a warning."""
    require_step_up(scope.actor)
    spec = PROVIDERS.get(body.provider)
    if spec is None:
        raise NotFound(f"Unknown provider {body.provider!r}.", param="provider")

    api_key = (body.api_key or "").strip()
    if spec.simulated:
        check = provider_client.KeyCheck(ok=True, reachable=True, detail="")
    else:
        if not api_key:
            raise BadRequest(f"{spec.label} needs an API key.", param="api_key")
        check = await provider_client.verify_key(spec, api_key)
    if check.rejected:
        raise BadRequest(f"{check.detail} The existing key is unchanged.", param="api_key")

    application = scope.application
    row = await _connection(session, application)
    before = (
        {"provider": row.provider, "key_hint": row.key_hint, "default_model": row.default_model}
        if row
        else None
    )
    if row is None:
        row = ProviderConnection(
            organization_id=application.organization_id, application_id=application.id
        )
        session.add(row)

    sealed = seal(api_key, settings.credential_key) if api_key and not spec.simulated else None
    row.provider = spec.id
    row.base_url = spec.base_url
    row.default_model = body.default_model.strip()
    row.ciphertext = sealed.ciphertext if sealed else ""
    row.nonce = sealed.nonce if sealed else ""
    row.key_hint = mask(api_key) if sealed else ""
    row.last_check = {"ok": check.ok, "at": datetime.now(UTC).isoformat(), "detail": check.detail}
    # A new key may belong to another provider account: the confirmation is redone.
    row.zero_data_retention = False
    row.zdr_confirmed_by = None
    row.zdr_confirmed_at = None
    await session.flush()

    record(
        session,
        organization_id=application.organization_id,
        member_id=scope.actor.member.id,
        action="provider.connected",
        target_type="application",
        target_id=application.id,
        before=before,
        after={
            "provider": row.provider,
            "key_hint": row.key_hint,
            "default_model": row.default_model,
        },
        ip=client_ip(request),
    )
    return _present(row)


@router.post(
    "/{application_id}/provider/check", response_model=ConnectionOut, summary="Test the key"
)
async def check_provider(
    scope: Annotated[Scoped, application_scope(Permission.APPLICATIONS_WRITE)],
    session: SessionDep,
    settings: SettingsDep,
) -> ConnectionOut:
    """Ask the provider whether the stored key still works, without a paid call."""
    row = await _connection(session, scope.application)
    if row is None:
        raise BadRequest("No provider key is connected to this application.")
    spec = PROVIDERS.get(row.provider)
    if spec is None:
        raise BadRequest(f"Unknown provider {row.provider!r}.")

    if spec.simulated:
        check = provider_client.KeyCheck(ok=True, reachable=True, detail="")
    else:
        plaintext = unseal(
            Sealed(ciphertext=row.ciphertext, nonce=row.nonce), settings.credential_key
        )
        check = await provider_client.verify_key(spec, plaintext)
    row.last_check = {"ok": check.ok, "at": datetime.now(UTC).isoformat(), "detail": check.detail}
    return _present(row)


class Retention(BaseModel):
    model_config = {"extra": "forbid"}

    zero_data_retention: bool
    # The key the person confirmed it for: a key replaced since must be looked at first.
    key_revision: str = Field(min_length=1, max_length=64)


@router.put(
    "/{application_id}/provider/zero-data-retention",
    response_model=ConnectionOut,
    summary="Record whether Zero Data Retention is on at the provider",
)
async def set_zero_data_retention(
    body: Retention,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.APPLICATIONS_WRITE)],
    session: SessionDep,
) -> ConnectionOut:
    row = await _connection(session, scope.application, lock=True)
    if row is None:
        raise BadRequest("No provider is connected to this application.")
    if key_revision(row) != body.key_revision:
        raise Conflict(
            "The provider key changed since you looked. Check the connection, then confirm again."
        )
    before = row.zero_data_retention
    row.zero_data_retention = body.zero_data_retention
    row.zdr_confirmed_by = scope.actor.member.id if body.zero_data_retention else None
    row.zdr_confirmed_at = datetime.now(UTC) if body.zero_data_retention else None
    record(
        session,
        organization_id=scope.application.organization_id,
        member_id=scope.actor.member.id,
        action="provider.zero_data_retention",
        target_type="application",
        target_id=scope.application.id,
        before={"zero_data_retention": before},
        after={"zero_data_retention": body.zero_data_retention, "provider": row.provider},
        ip=client_ip(request),
    )
    return _present(row)


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------


def _key_out(row: ApiKey) -> KeyOut:
    return KeyOut(
        id=str(row.id),
        name=row.name,
        mode=row.mode,
        key_prefix=row.key_prefix,
        created_at=row.created_at.isoformat(),
        expires_at=row.expires_at.isoformat() if row.expires_at else None,
        last_used_at=row.last_used_at.isoformat() if row.last_used_at else None,
        revoked_at=row.revoked_at.isoformat() if row.revoked_at else None,
        ip_allowlist=list(row.ip_allowlist),
    )


async def _key(session: AsyncSession, application: Application, key_id: uuid.UUID) -> ApiKey:
    row = (
        await session.execute(
            select(ApiKey).where(
                ApiKey.id == key_id,
                ApiKey.application_id == application.id,
                ApiKey.organization_id == application.organization_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise NotFound("No such key.")
    return row


async def _mint(
    session: AsyncSession,
    application: Application,
    *,
    name: str,
    mode: str,
    expires_at: datetime | None,
    ip_allowlist: list[str],
) -> tuple[ApiKey, str]:
    token = mint_api_key(test=mode == "test")
    row = ApiKey(
        organization_id=application.organization_id,
        application_id=application.id,
        name=name,
        mode=mode,
        key_hash=hash_api_key(token),
        key_prefix=key_prefix(token),
        expires_at=expires_at,
        ip_allowlist=ip_allowlist,
    )
    session.add(row)
    await session.flush()
    await session.refresh(row)
    return row, token


@router.get("/{application_id}/keys", response_model=list[KeyOut], summary="API keys")
async def list_keys(
    scope: Annotated[Scoped, application_scope(Permission.KEYS_MANAGE)],
    session: SessionDep,
) -> list[KeyOut]:
    rows = (
        (
            await session.execute(
                select(ApiKey)
                .where(
                    ApiKey.application_id == scope.application.id,
                    ApiKey.organization_id == scope.application.organization_id,
                )
                .order_by(ApiKey.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [_key_out(row) for row in rows]


@router.post(
    "/{application_id}/keys", response_model=MintedKey, status_code=201, summary="Mint a key"
)
async def mint_key(
    body: MintKeyRequest,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.KEYS_MANAGE)],
    session: SessionDep,
) -> MintedKey:
    if body.mode == "live":
        require_step_up(scope.actor)
    expires_at = (
        datetime.now(UTC) + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    )
    row, token = await _mint(
        session,
        scope.application,
        name=body.name.strip(),
        mode=body.mode,
        expires_at=expires_at,
        ip_allowlist=body.ip_allowlist,
    )
    record(
        session,
        organization_id=scope.application.organization_id,
        member_id=scope.actor.member.id,
        action="api_key.created",
        target_type="api_key",
        target_id=row.id,
        after={
            "application_id": str(scope.application.id),
            "name": row.name,
            "mode": row.mode,
            "key_prefix": row.key_prefix,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "ip_allowlist": row.ip_allowlist,
        },
        ip=client_ip(request),
    )
    return MintedKey(key=_key_out(row), api_key=token)


@router.delete("/{application_id}/keys/{key_id}", response_model=KeyOut, summary="Revoke a key")
async def revoke_key(
    key_id: uuid.UUID,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.KEYS_MANAGE)],
    session: SessionDep,
) -> KeyOut:
    """Immediate. A leaked key must stop working now, so revoking the last key
    is allowed: an application with no key is safer than one with a leaked key."""
    row = await _key(session, scope.application, key_id)
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        record(
            session,
            organization_id=scope.application.organization_id,
            member_id=scope.actor.member.id,
            action="api_key.revoked",
            target_type="api_key",
            target_id=row.id,
            before={"key_prefix": row.key_prefix},
            ip=client_ip(request),
        )
    await session.flush()
    await session.refresh(row)
    return _key_out(row)


@router.post(
    "/{application_id}/keys/{key_id}/rotate",
    response_model=MintedKey,
    status_code=201,
    summary="Rotate a key",
)
async def rotate_key(
    key_id: uuid.UUID,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.KEYS_MANAGE)],
    session: SessionDep,
) -> MintedKey:
    """A replacement with the same settings; the old key keeps working for 24 hours."""
    old = await _key(session, scope.application, key_id)
    if old.mode == "live":
        require_step_up(scope.actor)
    now = datetime.now(UTC)
    if old.revoked_at is not None or (old.expires_at is not None and old.expires_at <= now):
        raise Conflict("Only a working key can be rotated. Mint a new one instead.")

    new, token = await _mint(
        session,
        scope.application,
        name=old.name,
        mode=old.mode,
        expires_at=old.expires_at,
        ip_allowlist=list(old.ip_allowlist),
    )
    overlap_end = now + ROTATION_OVERLAP
    old.expires_at = min(old.expires_at, overlap_end) if old.expires_at else overlap_end

    record(
        session,
        organization_id=scope.application.organization_id,
        member_id=scope.actor.member.id,
        action="api_key.rotated",
        target_type="api_key",
        target_id=old.id,
        before={"key_prefix": old.key_prefix},
        after={
            "replacement_id": str(new.id),
            "replacement_prefix": new.key_prefix,
            "old_key_expires_at": old.expires_at.isoformat(),
        },
        ip=client_ip(request),
    )
    return MintedKey(key=_key_out(new), api_key=token)
