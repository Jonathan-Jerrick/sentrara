"""Sign-in, sessions, two-factor, invites and resets: the refusals and edges the
flow tests leave out, against real Postgres and Redis."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from argon2 import PasswordHasher
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import func, select, update

from app.core.config import get_settings
from app.db.models import (
    AccountLock,
    AuditEvent,
    Invite,
    LoginFailure,
    Member,
    MemberSession,
    Organization,
    PasswordReset,
    Role,
)
from app.db.session import session_scope
from app.modules.identity import auth
from tests.integration.conftest import (
    PASSWORD,
    add_member,
    code,
    owner,
    requires_db,
    sign_in,
    signup,
)
from tests.integration.test_security_fixes import stale, step_up

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
NEW_PASSWORD = "a brand new passphrase for this"


async def audited(action: str) -> list[AuditEvent]:
    async with session_scope() as db:
        rows = await db.execute(
            select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.at)
        )
        return list(rows.scalars().all())


async def member_row(username: str) -> Member:
    async with session_scope() as db:
        found = await db.execute(select(Member).where(Member.username == username))
        return found.scalar_one()


async def sessions_of(username: str) -> list[MemberSession]:
    member = await member_row(username)
    async with session_scope() as db:
        rows = await db.execute(select(MemberSession).where(MemberSession.member_id == member.id))
        return list(rows.scalars().all())


async def organizations() -> int:
    async with session_scope() as db:
        return int((await db.execute(select(func.count()).select_from(Organization))).scalar_one())


def error(response: httpx.Response) -> dict[str, Any]:
    body: dict[str, Any] = response.json()["error"]
    return body


# --------------------------------------------------------------------------
# signing up
# --------------------------------------------------------------------------


@pytest.mark.parametrize("username", ["-owner", "owner-", "own er", "ówner"])
async def test_a_username_outside_the_allowed_shape_creates_nothing(
    client: httpx.AsyncClient, clean_db: None, username: str
) -> None:
    response = await signup(client, username=username)
    assert response.status_code == 400
    assert error(response)["param"] == "username"
    assert await organizations() == 0


async def test_signup_needs_the_code_when_one_is_set(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "signup_secret", "the-invite-only-code")
    body = {"organization_name": "Acme Lending", "username": "owner-a", "password": PASSWORD}

    wrong = await client.post("/api/v1/auth/signup", json={**body, "signup_secret": "guess"})
    missing = await client.post("/api/v1/auth/signup", json=body)
    assert (wrong.status_code, missing.status_code) == (401, 401)
    assert error(wrong)["code"] == "UNAUTHENTICATED"
    assert await organizations() == 0

    right = await client.post(
        "/api/v1/auth/signup", json={**body, "signup_secret": "the-invite-only-code"}
    )
    assert right.status_code == 201


async def test_organisations_with_one_name_get_distinct_slugs(
    clean_db: None, new_browser: Browser
) -> None:
    slugs = []
    for n, name in enumerate(["Acme Lending", "Acme Lending", "ACME lending!", "!!"]):
        async with new_browser() as http:
            created = await signup(http, organization=name, username=f"owner-{n}")
        assert created.status_code == 201, created.text
        slugs.append(created.json()["organization"]["slug"])
    # A name with nothing usable in it still gets a slug.
    assert slugs == ["acme-lending", "acme-lending-2", "acme-lending-3", "org"]


# --------------------------------------------------------------------------
# signing in
# --------------------------------------------------------------------------


async def test_sign_in_goes_through_when_the_rate_limiter_is_down(
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Browser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails open: Redis being down must not lock everyone out of the console."""
    me = await owner(client)

    class DownRedis:
        async def incr(self, key: str) -> int:
            raise RedisConnectionError("redis is down")

    monkeypatch.setattr(auth, "client", lambda purpose: DownRedis())
    async with new_browser() as http:
        await http.get("/api/v1/auth/me")
        # An unknown username, so no account or address lock gets in the way:
        # with Redis up the eleventh would be a 429.
        for _ in range(11):
            refused = await http.post(
                "/api/v1/auth/login", json={"username": "nobody-here", "password": "not it"}
            )
            assert refused.status_code == 401
        assert (await sign_in(http, "owner-a", me["secret"])).status_code == 200


async def test_an_outdated_password_hash_is_upgraded_at_sign_in(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    weak = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash(PASSWORD)
    async with session_scope() as db:
        await db.execute(
            update(Member).where(Member.username == "owner-a").values(password_hash=weak)
        )

    async with new_browser() as http:
        assert (await sign_in(http, "owner-a", me["secret"])).status_code == 200
    upgraded = (await member_row("owner-a")).password_hash
    assert upgraded != weak
    assert "m=65536" in upgraded
    # And the upgraded hash is still this password.
    async with new_browser() as http:
        assert (await sign_in(http, "owner-a", me["secret"])).status_code == 200


async def test_a_wrong_code_counts_as_a_failure_from_that_address(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    async with new_browser("203.0.113.7") as http:
        refused = await sign_in(http, "owner-a", me["secret"], totp_code="000000")
    assert error(refused)["code"] == "INVALID_CREDENTIALS"
    async with session_scope() as db:
        row = await db.get(LoginFailure, (uuid.UUID(me["member"]["id"]), "203.0.113.7"))
    assert row is not None
    assert row.failures == 1
    assert [e.ip for e in await audited("member.login_failed")] == ["203.0.113.7"]


async def test_a_good_sign_in_clears_the_accounts_failure_count_but_keeps_its_level(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    member = uuid.UUID(me["member"]["id"])
    async with session_scope() as db:
        db.add(
            AccountLock(
                member_id=member,
                organization_id=uuid.UUID(me["organization"]["id"]),
                failures=7,
                level=2,
            )
        )
    async with new_browser() as http:
        assert (await sign_in(http, "owner-a", me["secret"])).status_code == 200
    async with session_scope() as db:
        row = await db.get(AccountLock, member)
    assert row is not None
    assert (row.failures, row.level) == (0, 2)


async def test_an_hour_old_failure_count_starts_again_and_opens_no_incident(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    member = uuid.UUID(me["member"]["id"])
    async with session_scope() as db:
        db.add(
            AccountLock(
                member_id=member,
                organization_id=uuid.UUID(me["organization"]["id"]),
                hour_started_at=datetime.now(UTC) - timedelta(hours=2),
                hour_failures=40,
            )
        )
    async with new_browser("198.51.100.4") as http:
        await http.get("/api/v1/auth/me")
        await http.post("/api/v1/auth/login", json={"username": "owner-a", "password": "nope"})
    async with session_scope() as db:
        row = await db.get(AccountLock, member)
    assert row is not None
    assert row.hour_failures == 1
    assert row.incident_at is None


async def test_a_lock_a_day_after_the_last_starts_again_at_the_shortest(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    member = uuid.UUID(me["member"]["id"])
    async with session_scope() as db:
        db.add(
            AccountLock(
                member_id=member,
                organization_id=uuid.UUID(me["organization"]["id"]),
                level=4,
                last_locked_at=datetime.now(UTC) - timedelta(days=2),
                failures=9,
                # A window that ran out restarts the count instead of locking.
                window_started_at=datetime.now(UTC),
            )
        )
    async with new_browser("198.51.100.5") as http:
        await http.get("/api/v1/auth/me")
        await http.post("/api/v1/auth/login", json={"username": "owner-a", "password": "nope"})
    async with session_scope() as db:
        row = await db.get(AccountLock, member)
    assert row is not None
    assert row.level == 1
    assert row.locked_until is not None
    assert timedelta(minutes=14) < row.locked_until - datetime.now(UTC) <= timedelta(minutes=15)


async def test_failures_spread_past_the_window_never_add_up_to_a_lock(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    member = uuid.UUID(me["member"]["id"])
    async with session_scope() as db:
        db.add(
            AccountLock(
                member_id=member,
                organization_id=uuid.UUID(me["organization"]["id"]),
                failures=9,
                window_started_at=datetime.now(UTC) - timedelta(hours=1),
            )
        )
    async with new_browser("198.51.100.6") as http:
        await http.get("/api/v1/auth/me")
        await http.post("/api/v1/auth/login", json={"username": "owner-a", "password": "nope"})
    async with session_scope() as db:
        row = await db.get(AccountLock, member)
    assert row is not None
    assert (row.failures, row.locked_until) == (1, None)


# --------------------------------------------------------------------------
# signing out and sessions
# --------------------------------------------------------------------------


async def test_signing_out_without_a_session_is_harmless(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    response = await client.post("/api/v1/auth/logout")
    assert response.status_code == 204
    assert await audited("member.logout") == []


async def test_signing_out_twice_with_one_cookie_is_recorded_once(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    token = client.cookies["sentrara_session"]
    assert (await client.post("/api/v1/auth/logout")).status_code == 204
    client.cookies.set("sentrara_session", token)
    assert (await client.post("/api/v1/auth/logout")).status_code == 204
    assert len(await audited("member.logout")) == 1


async def test_a_request_without_a_session_or_with_an_unknown_one_is_refused(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    none = await client.get("/api/v1/auth/me")
    client.cookies.set("sentrara_session", "not-a-session-anyone-was-given")
    unknown = await client.get("/api/v1/auth/me")
    assert (none.status_code, unknown.status_code) == (401, 401)
    assert error(none)["message"] == "Not signed in."
    assert "expired" in error(unknown)["message"]


async def test_a_session_past_its_absolute_end_is_revoked_and_recorded(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    async with session_scope() as db:
        await db.execute(
            update(MemberSession).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    ended = await client.get("/api/v1/auth/me")
    assert ended.status_code == 401
    (row,) = await sessions_of("owner-a")
    assert row.revoked_at is not None
    assert [e.after for e in await audited("session.expired")] == [{"reason": "absolute"}]


async def test_a_session_of_a_removed_member_stops_working(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    async with session_scope() as db:
        await db.execute(update(Member).values(status="removed"))
    assert (await client.get("/api/v1/auth/me")).status_code == 401


async def test_last_seen_moves_only_after_a_minute(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    recent = datetime.now(UTC) - timedelta(seconds=20)
    async with session_scope() as db:
        await db.execute(update(MemberSession).values(last_seen_at=recent))
    assert (await client.get("/api/v1/auth/me")).status_code == 200
    (row,) = await sessions_of("owner-a")
    assert row.last_seen_at == recent

    older = datetime.now(UTC) - timedelta(minutes=5)
    async with session_scope() as db:
        await db.execute(update(MemberSession).values(last_seen_at=older))
    assert (await client.get("/api/v1/auth/me")).status_code == 200
    (row,) = await sessions_of("owner-a")
    assert datetime.now(UTC) - row.last_seen_at < timedelta(seconds=30)


async def test_ending_a_session_that_is_not_yours_or_not_there_is_a_404(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    secret = await add_member(me["organization"]["id"], Role.DEVELOPER, "dev-1")
    (owners_session,) = await sessions_of("owner-a")

    async with new_browser() as dev:
        assert (await sign_in(dev, "dev-1", secret)).status_code == 200
        theirs = await dev.delete(f"/api/v1/auth/sessions/{owners_session.id}")
        missing = await dev.delete(f"/api/v1/auth/sessions/{uuid.uuid4()}")
    assert (theirs.status_code, missing.status_code) == (404, 404)
    (still,) = await sessions_of("owner-a")
    assert still.revoked_at is None


async def test_ending_an_ended_session_again_changes_nothing(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    async with new_browser() as laptop:
        assert (await sign_in(laptop, "owner-a", me["secret"])).status_code == 200
    mine = {s["id"]: s for s in (await client.get("/api/v1/auth/sessions")).json()}
    (laptop_id,) = [i for i, s in mine.items() if not s["current"]]

    assert (await client.delete(f"/api/v1/auth/sessions/{laptop_id}")).status_code == 204
    assert (await client.delete(f"/api/v1/auth/sessions/{laptop_id}")).status_code == 204
    assert len(await audited("session.revoked")) == 1


# --------------------------------------------------------------------------
# two-factor and step-up
# --------------------------------------------------------------------------


async def test_verifying_before_setup_or_after_enrolment_is_refused(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await signup(client)
    early = await client.post("/api/v1/auth/totp/verify", json={"code": "123456"})
    assert early.status_code == 400
    assert "setup first" in error(early)["message"]

    me = await owner(client, organization="Second Co", username="owner-b")
    again = await client.post("/api/v1/auth/totp/verify", json={"code": code(me["secret"])})
    assert again.status_code == 409


async def test_a_wrong_step_up_code_is_counted_and_grants_nothing(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    await stale("owner-a")
    wrong = await client.post("/api/v1/auth/step-up", json={"code": "000000"})
    assert wrong.status_code == 400
    assert error(wrong)["param"] == "code"
    (row,) = await sessions_of("owner-a")
    assert row.stepped_up_at is not None
    assert datetime.now(UTC) - row.stepped_up_at > timedelta(minutes=10)
    assert len(await audited("member.step_up_failed")) == 1
    async with session_scope() as db:
        lock = await db.get(AccountLock, uuid.UUID(me["member"]["id"]))
    assert lock is not None
    assert lock.failures == 1


async def test_a_locked_account_cannot_step_up_even_with_the_right_code(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    await stale("owner-a")
    async with session_scope() as db:
        db.add(
            AccountLock(
                member_id=uuid.UUID(me["member"]["id"]),
                organization_id=uuid.UUID(me["organization"]["id"]),
                locked_until=datetime.now(UTC) + timedelta(minutes=10),
            )
        )
    refused = await step_up(client, "owner-a", me["secret"])
    assert refused.status_code == 400
    assert await audited("member.step_up") == []


# --------------------------------------------------------------------------
# invites, from the invitee's side
# --------------------------------------------------------------------------


async def _invite(http: httpx.AsyncClient, role: str = "viewer") -> str:
    created = await http.post("/api/v1/invites", json={"role": role})
    assert created.status_code == 201, created.text
    token: str = created.json()["token"]
    return token


async def test_an_unknown_invite_token_previews_as_not_found(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    response = await client.post("/api/v1/auth/invites/preview", json={"token": "x" * 43})
    assert response.status_code == 404


async def test_a_taken_username_leaves_the_invite_usable(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await owner(client)
    token = await _invite(client, "developer")

    async with new_browser() as newcomer:
        await newcomer.get("/api/v1/auth/me")
        taken = await newcomer.post(
            "/api/v1/auth/invites/accept",
            json={"token": token, "username": "owner-a", "password": PASSWORD},
        )
        weak = await newcomer.post(
            "/api/v1/auth/invites/accept",
            json={"token": token, "username": "dev-new", "password": "dev-new-12345"},
        )
        badly_named = await newcomer.post(
            "/api/v1/auth/invites/accept",
            json={"token": token, "username": "Dev New", "password": PASSWORD},
        )
        assert (taken.status_code, weak.status_code, badly_named.status_code) == (409, 400, 400)
        # The claim rolled back with each refusal, so the link still works.
        joined = await newcomer.post(
            "/api/v1/auth/invites/accept",
            json={"token": token, "username": "dev-new", "password": PASSWORD},
        )
    assert joined.status_code == 201
    assert joined.json()["member"]["role"] == "developer"
    (event,) = await audited("invite.accepted")
    assert event.after == {"username": "dev-new", "role": "developer"}


# --------------------------------------------------------------------------
# passwords
# --------------------------------------------------------------------------


async def test_the_new_password_must_differ_from_the_current_one(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    before = (await member_row("owner-a")).password_hash
    response = await client.post(
        "/api/v1/auth/password", json={"current_password": PASSWORD, "new_password": PASSWORD}
    )
    assert response.status_code == 400
    assert error(response)["param"] == "new_password"
    assert (await member_row("owner-a")).password_hash == before
    assert await audited("member.password_changed") == []


async def _reset_link(http: httpx.AsyncClient, username: str) -> str:
    target = (await member_row(username)).id
    issued = await http.post(f"/api/v1/members/{target}/password-reset")
    assert issued.status_code == 201, issued.text
    token: str = issued.json()["token"]
    return token


async def test_a_reset_link_previews_whose_it_is_until_it_is_used(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    token = await _reset_link(client, "viewer-a")

    async with new_browser() as http:
        await http.get("/api/v1/auth/me")
        preview = await http.post("/api/v1/auth/password-reset/preview", json={"token": token})
        assert preview.status_code == 200
        assert preview.json()["username"] == "viewer-a"
        assert preview.json()["organization"] == "Acme Lending"

        weak = await http.post(
            "/api/v1/auth/password-reset/complete", json={"token": token, "password": "short"}
        )
        assert weak.status_code == 400
        # A refused password leaves the link unused.
        assert (
            await http.post("/api/v1/auth/password-reset/preview", json={"token": token})
        ).status_code == 200

        done = await http.post(
            "/api/v1/auth/password-reset/complete", json={"token": token, "password": NEW_PASSWORD}
        )
        assert done.status_code == 204
        used = await http.post("/api/v1/auth/password-reset/preview", json={"token": token})
    assert used.status_code == 404


async def test_a_reset_link_for_a_member_since_removed_does_nothing(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    token = await _reset_link(client, "viewer-a")
    before = (await member_row("viewer-a")).password_hash
    async with session_scope() as db:
        await db.execute(
            update(Member).where(Member.username == "viewer-a").values(status="removed")
        )

    async with new_browser() as http:
        await http.get("/api/v1/auth/me")
        preview = await http.post("/api/v1/auth/password-reset/preview", json={"token": token})
        complete = await http.post(
            "/api/v1/auth/password-reset/complete", json={"token": token, "password": NEW_PASSWORD}
        )
    assert (preview.status_code, complete.status_code) == (404, 404)
    assert (await member_row("viewer-a")).password_hash == before
    async with session_scope() as db:
        reset = (await db.execute(select(PasswordReset))).scalar_one()
    assert reset.used_at is None


async def test_a_reset_clears_every_lock_on_the_account(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    secret = await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    viewer = await member_row("viewer-a")
    async with session_scope() as db:
        db.add(
            AccountLock(
                member_id=viewer.id,
                organization_id=viewer.organization_id,
                locked_until=datetime.now(UTC) + timedelta(hours=1),
            )
        )
        db.add(
            LoginFailure(
                member_id=viewer.id,
                organization_id=viewer.organization_id,
                ip="127.0.0.1",
                failures=3,
                locked_until=datetime.now(UTC) + timedelta(minutes=5),
            )
        )
    token = await _reset_link(client, "viewer-a")
    async with new_browser() as http:
        await http.get("/api/v1/auth/me")
        done = await http.post(
            "/api/v1/auth/password-reset/complete", json={"token": token, "password": NEW_PASSWORD}
        )
        assert done.status_code == 204
        await http.get("/api/v1/auth/me")
        signed_in = await http.post(
            "/api/v1/auth/login",
            json={"username": "viewer-a", "password": NEW_PASSWORD, "code": code(secret or "")},
        )
    assert signed_in.status_code == 200
    async with session_scope() as db:
        assert await db.get(AccountLock, viewer.id) is None
        assert (await db.execute(select(LoginFailure))).first() is None
    (event,) = await audited("member.password_reset")
    assert event.after is not None
    assert set(event.after) == {"reset_id"}


async def test_invite_preview_and_accept_share_the_address_limit(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser, fresh_minute: None
) -> None:
    await owner(client)
    token = await _invite(client)
    async with new_browser("192.0.2.80") as http:
        await http.get("/api/v1/auth/me")
        guesses = [
            (await http.post("/api/v1/auth/invites/preview", json={"token": "y" * 43})).status_code
            for _ in range(10)
        ]
        # A real token, past the limit, is refused before it is looked at.
        accept = await http.post(
            "/api/v1/auth/invites/accept",
            json={"token": token, "username": "viewer-new", "password": PASSWORD},
        )
    assert guesses == [404] * 10
    assert accept.status_code == 429
    assert int(accept.headers["retry-after"]) >= 1
    async with session_scope() as db:
        invite = (await db.execute(select(Invite))).scalar_one()
    assert invite.accepted_at is None


async def test_the_invite_preview_shows_who_and_what_for(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    token = await _invite(client, "security_analyst")
    response = await client.post("/api/v1/auth/invites/preview", json={"token": token})
    assert response.status_code == 200
    body = response.json()
    assert (body["organization"], body["role"]) == ("Acme Lending", "security_analyst")
    async with session_scope() as db:
        invite = (await db.execute(select(Invite))).scalar_one()
    assert datetime.fromisoformat(body["expires_at"]) == invite.expires_at
