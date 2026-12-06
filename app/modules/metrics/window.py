"""What an organisation-level page asks about: a time window with the one before
it, and which applications. Support sees only the applications it is assigned
to, here as on every application route."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import BadRequest, NotFound
from app.db.models import Application, MemberApplication
from app.modules.identity.deps import Actor
from app.modules.identity.permissions import assigned_only
from app.providers.registry import DEMO

Range = Literal["24h", "7d", "30d", "custom"]
_DAYS = {"24h": 1, "7d": 7, "30d": 30}
LONGEST = timedelta(days=400)
# Fixed fragments, chosen by key, so nothing from a request reaches the SQL.
_TRAFFIC = {
    "all": "",
    "real": f" AND {{a}}provider <> '{DEMO.id}'",
    "demo": f" AND {{a}}provider = '{DEMO.id}'",
}
# Disputes and review items carry `demo` from the call they are about.
_MARKED = {"all": "", "real": " AND NOT {a}demo", "demo": " AND {a}demo"}


@dataclass(frozen=True, slots=True)
class Window:
    start: datetime
    end: datetime

    @property
    def previous_start(self) -> datetime:
        return self.start - (self.end - self.start)

    @property
    def bucket(self) -> str:
        """Hours for a day or two, days beyond."""
        return "hour" if self.end - self.start <= timedelta(days=2) else "day"

    def params(self) -> dict[str, datetime]:
        return {"start": self.start, "end": self.end, "prev": self.previous_start}

    def as_json(self) -> dict[str, str]:
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "previous_start": self.previous_start.isoformat(),
            "bucket": self.bucket,
        }


def window(span: Range, since: datetime | None, until: datetime | None) -> Window:
    if span != "custom":
        end = datetime.now(UTC)
        return Window(end - timedelta(days=_DAYS[span]), end)
    if since is None or until is None:
        raise BadRequest("A custom range needs since and until.", param="since")
    if since.tzinfo is None or until.tzinfo is None:
        raise BadRequest("Give times with a time zone.", param="since")
    if until <= since or until - since > LONGEST:
        raise BadRequest("until must be after since, and at most 400 days later.", param="until")
    return Window(since, until)


@dataclass(frozen=True, slots=True)
class Scope:
    organization_id: uuid.UUID
    # None is every application in the organisation.
    applications: tuple[uuid.UUID, ...] | None
    traffic: str = "all"

    def where(self, alias: str = "") -> str:
        a = f"{alias}." if alias else ""
        clause = f"{a}organization_id = :org"
        if self.applications is not None:
            clause += f" AND {a}application_id = ANY(CAST(:apps AS uuid[]))"
        return clause

    def calls(self, alias: str = "") -> str:
        """For ledger rows: the scope, live traffic only, and the traffic filter."""
        a = f"{alias}." if alias else ""
        return f"{self.where(alias)} AND NOT {a}is_test" + _TRAFFIC[self.traffic].format(a=a)

    def marked(self, alias: str = "") -> str:
        """For disputes and review items: the scope, live only, and the traffic filter."""
        a = f"{alias}." if alias else ""
        return f"{self.where(alias)} AND NOT {a}is_test" + _MARKED[self.traffic].format(a=a)

    def params(self) -> dict[str, Any]:
        bound: dict[str, Any] = {"org": self.organization_id}
        if self.applications is not None:
            bound["apps"] = list(self.applications)
        return bound


async def scope(
    session: AsyncSession, actor: Actor, application_id: uuid.UUID | None, traffic: str = "all"
) -> Scope:
    """The applications this member may see, narrowed to one if asked."""
    allowed: tuple[uuid.UUID, ...] | None = None
    if assigned_only(actor.member.role):
        allowed = tuple(
            (
                await session.execute(
                    select(MemberApplication.application_id).where(
                        MemberApplication.member_id == actor.member.id
                    )
                )
            ).scalars()
        )
    if application_id is None:
        return Scope(actor.organization_id, allowed, traffic)
    found = await session.get(Application, application_id)
    if (
        found is None
        or found.organization_id != actor.organization_id
        or (allowed is not None and application_id not in allowed)
    ):
        # Unassigned reads like missing, as on the application routes.
        raise NotFound("No such application.")
    return Scope(actor.organization_id, (application_id,), traffic)


@dataclass(slots=True)
class Pseudonyms:
    """Customer ids for a role that may not see them: stable within one response,
    unlinkable across responses (the key is random and never stored)."""

    shown: bool
    _key: bytes = field(default_factory=lambda: secrets.token_bytes(32))

    def __call__(self, customer_id: str | None) -> str | None:
        if customer_id is None or self.shown:
            return customer_id
        digest = hmac.new(self._key, customer_id.encode(), hashlib.sha256).hexdigest()
        return f"customer-{digest[:10]}"
