"""Sessions, `require`, and the API-key hash — without a database.

The tenant boundary itself is a WHERE clause, which a fake session cannot
evaluate, so it is tested against real Postgres in `integration/test_tenancy.py`.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from app.core.config import get_settings
from app.core.crypto import hash_api_key, hash_token, key_prefix, mint_api_key, mint_token
from app.core.errors import EnrolmentRequired, Forbidden, StepUpRequired, Unauthenticated
from app.db.models import Member, MemberSession, Organization, Role
from app.modules.identity import deps
from app.modules.identity.deps import Actor, get_actor, require, require_step_up, stepped_up
from app.modules.identity.permissions import Permission


class Request:
    """The cookie jar the dependency reads and the `state` bag it writes the
    tenant slug onto."""

    def __init__(self, token: str | None = None) -> None:
        self.state = type("State", (), {})()
        self.cookies = {"sentrara_session": token} if token else {}
        self.client = None


class Store:
    """Answers `get` from a dict and `execute` with one fixed row."""

    def __init__(self, rows: dict[Any, Any] | None = None, found: Any = None) -> None:
        self.rows = rows or {}
        self.found = found

    async def get(self, model: Any, key: Any) -> Any:
        return self.rows.get((model, key))

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        class Result:
            def __init__(self, row: Any) -> None:
                self._row = row

            def scalar_one_or_none(self) -> Any:
                return self._row

        return Result(self.found)


def world(
    *,
    role: Role = Role.DEVELOPER,
    status: str = "active",
    expires_in: float = 3600,
    idle_for: float = 0,
) -> Any:
    org = Organization(id=uuid.uuid4(), name="Acme", slug="acme")
    member = Member(
        id=uuid.uuid4(),
        organization_id=org.id,
        username="dev",
        password_hash="x",
        role=role.value,
        status=status,
        totp_enabled=False,
    )
    token = mint_token()
    now = datetime.now(UTC)
    row = MemberSession(
        id=uuid.uuid4(),
        organization_id=org.id,
        member_id=member.id,
        token_hash=hash_token(token),
        created_at=now,
        last_seen_at=now - timedelta(seconds=idle_for),
        expires_at=now + timedelta(seconds=expires_in),
    )
    store = Store(rows={(Member, member.id): member, (Organization, org.id): org}, found=row)
    return store, token, member, org, row


# --------------------------------------------------------------------------
# sessions
# --------------------------------------------------------------------------


@pytest.fixture
def expired(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """What the dependency revoked, and why; the real one writes in its own transaction."""
    seen: list[str] = []

    async def note(row: Any, why: str, request: Any) -> None:
        seen.append(why)

    monkeypatch.setattr(deps, "_expire", note)
    return seen


async def test_no_cookie_is_not_signed_in() -> None:
    with pytest.raises(Unauthenticated):
        await get_actor(Request(), Store())  # type: ignore[arg-type]


async def test_an_expired_session_is_rejected(expired: list[str]) -> None:
    store, token, *_ = world(expires_in=-1)
    with pytest.raises(Unauthenticated):
        await get_actor(Request(token), store)  # type: ignore[arg-type]
    assert expired == ["absolute"]


async def test_a_removed_member_is_signed_out_on_the_next_request() -> None:
    store, token, *_ = world(status="removed")
    with pytest.raises(Unauthenticated):
        await get_actor(Request(token), store)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("role", "limit"),
    [
        (Role.OWNER, 30 * 60),
        (Role.ADMIN, 30 * 60),
        (Role.PRIVACY_OFFICER, 30 * 60),
        (Role.DEVELOPER, 8 * 3600),
        (Role.SECURITY_ANALYST, 8 * 3600),
        (Role.SUPPORT_AGENT, 8 * 3600),
        (Role.VIEWER, 8 * 3600),
    ],
)
async def test_a_session_ends_after_its_roles_idle_limit(
    role: Role, limit: int, expired: list[str]
) -> None:
    store, token, *_ = world(role=role, idle_for=limit - 90)
    assert await get_actor(Request(token), store)  # type: ignore[arg-type]
    store, token, *_ = world(role=role, idle_for=limit + 1)
    with pytest.raises(Unauthenticated, match="without use"):
        await get_actor(Request(token), store)  # type: ignore[arg-type]
    assert expired == ["idle"]


def test_the_absolute_limit_is_seven_days() -> None:
    assert get_settings().session_absolute_s == 7 * 86_400


async def test_a_live_session_resolves_the_member_and_their_organisation() -> None:
    store, token, member, org, _ = world()
    request = Request(token)

    actor = await get_actor(request, store)  # type: ignore[arg-type]

    assert actor.member is member
    assert actor.organization is org
    # The tenant used in access logs comes from the session, not the request.
    assert request.state.account == "acme"


# --------------------------------------------------------------------------
# require
# --------------------------------------------------------------------------


async def check(permission: Permission, actor: Actor, **kwargs: Any) -> Actor:
    dependency = require(permission, **kwargs).dependency
    result: Actor = await dependency(actor)
    return result


def actor(role: Role, *, totp: bool = False) -> Actor:
    _, _, member, org, row = world(role=role)
    member.totp_enabled = totp
    return Actor(member=member, organization=org, session=row)


async def test_a_role_without_the_permission_is_refused() -> None:
    with pytest.raises(Forbidden):
        await check(Permission.KEYS_MANAGE, actor(Role.VIEWER))


async def test_a_role_with_the_permission_is_admitted() -> None:
    who = actor(Role.DEVELOPER, totp=True)
    assert await check(Permission.KEYS_MANAGE, who) is who


@pytest.mark.parametrize("role", list(Role))
async def test_every_role_can_do_nothing_until_two_factor_is_on(role: Role) -> None:
    with pytest.raises(EnrolmentRequired):
        await check(Permission.ACCOUNT, actor(role))
    assert await check(Permission.ACCOUNT, actor(role, totp=True))


async def test_the_enrolment_routes_admit_an_unenrolled_owner() -> None:
    who = actor(Role.OWNER)
    assert await check(Permission.ACCOUNT, who, allow_unenrolled=True) is who


async def test_enrolment_does_not_widen_a_role() -> None:
    """allow_unenrolled skips the two-factor gate, not the permission check."""
    with pytest.raises(Forbidden):
        await check(Permission.MEMBERS_MANAGE, actor(Role.VIEWER), allow_unenrolled=True)


def test_a_step_up_lasts_ten_minutes() -> None:
    who = actor(Role.OWNER, totp=True)
    assert not stepped_up(who)
    with pytest.raises(StepUpRequired):
        require_step_up(who)
    who.session.stepped_up_at = datetime.now(UTC) - timedelta(minutes=9)
    require_step_up(who)
    who.session.stepped_up_at = datetime.now(UTC) - timedelta(minutes=11)
    with pytest.raises(StepUpRequired):
        require_step_up(who)


# --------------------------------------------------------------------------
# credentials we issue
# --------------------------------------------------------------------------


def test_live_and_test_keys_are_told_apart_by_prefix() -> None:
    assert mint_api_key().startswith("sentrara_live_")
    assert mint_api_key(test=True).startswith("sentrara_test_")
    assert key_prefix(mint_api_key(test=True)).startswith("sentrara_test_")


def test_a_pasted_key_with_whitespace_hashes_the_same() -> None:
    raw = mint_api_key()
    assert hash_api_key(f"  {raw}\n") == hash_api_key(raw)
    assert raw not in hash_api_key(raw)


def test_a_session_token_is_not_stored_in_the_clear() -> None:
    token = mint_token()
    assert hash_token(token) != token
    assert hash_token(token) == hash_token(token)
