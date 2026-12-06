"""Who the calling program is.

A program authenticates with an application's API key. The key resolves to the
application and through it to the organisation; neither id is ever taken from
anything the caller sent.
"""

from __future__ import annotations

import ipaddress
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, Header, Request
from sqlalchemy import select

from app.core.crypto import hash_api_key
from app.core.errors import InvalidApiKey, IpNotAllowed, RateLimited
from app.core.logging import account_var, get_logger
from app.db.models import ApiKey, Application, Organization
from app.db.redis import UNAVAILABLE, Purpose, client
from app.deps import SessionDep, SettingsDep, client_ip

logger = get_logger(__name__)


@dataclass(slots=True)
class Caller:
    """A program authenticated by an application key."""

    organization: Organization
    application: Application
    key_id: uuid.UUID
    # A sentrara_test_ key. Until the mock provider exists it behaves like a live
    # key, and the record is tagged so the metrics can leave it out.
    is_test: bool = False
    rate_limit_rpm: int = 0


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        # Same message whether the header is absent or malformed.
        raise InvalidApiKey(
            "Missing or invalid API key. Pass `Authorization: Bearer sentrara_live_…`."
        )
    return authorization[7:].strip()


def ip_allowed(address: str, allowlist: list[str]) -> bool:
    if not allowlist:
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in ipaddress.ip_network(network, strict=False) for network in allowlist)


async def get_caller(
    request: Request,
    session: SessionDep,
    settings: SettingsDep,
    # Far longer than any key; past it the header is refused before any lookup.
    authorization: Annotated[str | None, Header(max_length=1024)] = None,
) -> Caller:
    token = _bearer(authorization)

    key = (
        await session.execute(
            select(ApiKey).where(
                ApiKey.key_hash == hash_api_key(token), ApiKey.revoked_at.is_(None)
            )
        )
    ).scalar_one_or_none()

    # One message for unknown, revoked, expired and malformed.
    if key is None or (key.expires_at is not None and key.expires_at <= datetime.now(UTC)):
        raise InvalidApiKey("Invalid API key.")

    application = (
        await session.execute(
            select(Application).where(
                Application.id == key.application_id,
                Application.organization_id == key.organization_id,
            )
        )
    ).scalar_one_or_none()
    organization = await session.get(Organization, key.organization_id)
    if application is None or organization is None:
        raise InvalidApiKey("Invalid API key.")

    # After the key is known to be real, so an unknown key still gets the
    # generic answer and this one cannot be used to probe for valid keys.
    if not ip_allowed(client_ip(request), list(key.ip_allowlist)):
        raise IpNotAllowed()

    account_var.set(organization.slug)
    request.state.account = organization.slug

    # Bookkeeping that rides on the request's transaction rather than forcing one.
    key.last_used_at = datetime.now(UTC)

    return Caller(
        organization=organization,
        application=application,
        key_id=key.id,
        is_test=key.mode == "test",
        # The application's own limit, never above the platform's.
        rate_limit_rpm=min(application.key_rate_limit_rpm, settings.max_rate_limit_rpm),
    )


async def enforce_rate_limit(caller: Caller) -> None:
    """A fixed-window counter per key: one INCR rather than a sorted set, because
    a boundary burst costs less than milliseconds added to every call. Every key
    has a limit: its application's, capped by the platform's."""
    if caller.rate_limit_rpm <= 0:
        return

    window = int(time.time() // 60)
    redis_key = f"rl:{caller.application.id}:{caller.key_id}:{window}"
    try:
        redis = client(Purpose.RATELIMIT)
        used = await redis.incr(redis_key)
        if used == 1:
            await redis.expire(redis_key, 90)
    except UNAVAILABLE:
        # Redis being down must not take authentication with it. Logged,
        # because a limiter silently open for a week is a fact an operator needs.
        logger.warning("rate limiter unavailable, request allowed through")
        return

    if used > caller.rate_limit_rpm:
        raise RateLimited(
            f"Rate limit of {caller.rate_limit_rpm} requests/minute exceeded.",
            retry_after_s=60 - (time.time() % 60),
        )


CallerDep = Annotated[Caller, Depends(get_caller)]
