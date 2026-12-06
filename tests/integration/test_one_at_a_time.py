"""One-use claims and serialised member changes, raced for real: each test fires
the competing requests together (`asyncio.gather`) against Postgres and checks
the outcome only one of them may have."""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pyotp
import pytest
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from app.core.config import get_settings
from app.core.crypto import Sealed, unseal
from app.core.errors import AppError
from app.db.models import (
    AccountLock,
    Member,
    MemberApplication,
    MemberSession,
    Organization,
    Role,
)
from app.db.session import session_scope
from app.modules.governance import router as governance
from app.modules.identity import applications, auth, lockout, members
from app.modules.identity.deps import Actor
from tests.integration.conftest import (
    PASSWORD,
    add_member,
    application,
    code,
    owner,
    requires_db,
    sign_in,
)

pytestmark = [requires_db, pytest.mark.asyncio]

NEW_PASSWORD = "a-new-password-for-reset"


def rendezvous(
    original: Callable[..., Awaitable[Any]], parties: int = 2, wait_s: float = 1.0
) -> Callable[..., Awaitable[Any]]:
    """`original`, after which each caller waits for the others, up to `wait_s`.
    Without serialisation every party arrives and they go on together, which is
    the interleaving a race needs; with it the later ones are still waiting on a
    lock, and the first goes on alone once the wait runs out."""
    arrived = 0
    everyone = asyncio.Event()

    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        nonlocal arrived
        result = await original(*args, **kwargs)
        arrived += 1
        if arrived >= parties:
            everyone.set()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(everyone.wait(), wait_s)
        return result

    return wrapped


def meet_first(
    original: Callable[..., Awaitable[Any]], parties: int = 2, wait_s: float = 1.0
) -> Callable[..., Awaitable[Any]]:
    """`original`, entered only once every caller has arrived (or `wait_s` ran
    out): both have read the row before either checks it under its lock."""
    arrived = 0
    everyone = asyncio.Event()

    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        nonlocal arrived
        arrived += 1
        if arrived >= parties:
            everyone.set()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(everyone.wait(), wait_s)
        return await original(*args, **kwargs)

    return wrapped


async def _member(username: str) -> Member:
    async with session_scope() as db:
        return (await db.execute(select(Member).where(Member.username == username))).scalar_one()


async def _forget_last_step(username: str) -> None:
    """Enrolment consumed this step's code; the race needs a code still unused."""
    async with session_scope() as db:
        await db.execute(
            update(Member).where(Member.username == username).values(totp_last_step=None)
        )


async def _member_id(http: httpx.AsyncClient, username: str) -> str:
    members = (await http.get("/api/v1/members")).json()
    return str(next(m["id"] for m in members if m["username"] == username))


async def _reset_link(http: httpx.AsyncClient, username: str) -> str:
    issued = await http.post(f"/api/v1/members/{await _member_id(http, username)}/password-reset")
    assert issued.status_code == 201, issued.text
    return str(issued.json()["token"])


# --------------------------------------------------------------------------
# reset links: I1, I8
# --------------------------------------------------------------------------


async def test_a_reset_link_completes_once_under_concurrent_use(
    client: httpx.AsyncClient, clean_db: None, new_browser: Callable[..., httpx.AsyncClient]
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-r")
    token = await _reset_link(client, "viewer-r")

    async with new_browser("198.51.100.1") as a, new_browser("198.51.100.2") as b:
        await a.get("/api/v1/auth/me")
        await b.get("/api/v1/auth/me")
        answers = await asyncio.gather(
            a.post(
                "/api/v1/auth/password-reset/complete",
                json={"token": token, "password": NEW_PASSWORD},
            ),
            b.post(
                "/api/v1/auth/password-reset/complete",
                json={"token": token, "password": NEW_PASSWORD + "-other"},
            ),
        )
    assert sorted(r.status_code for r in answers) == [204, 404]


async def test_two_reset_links_issued_together_leave_one_usable(
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Callable[..., httpx.AsyncClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-r")
    target = await _member_id(client, "viewer-r")

    monkeypatch.setattr(members, "_member", rendezvous(members._member))
    issued = await asyncio.gather(
        client.post(f"/api/v1/members/{target}/password-reset"),
        client.post(f"/api/v1/members/{target}/password-reset"),
    )
    assert [r.status_code for r in issued] == [201, 201]
    async with new_browser("198.51.100.3") as anyone:
        await anyone.get("/api/v1/auth/me")
        live = [
            (
                await anyone.post(
                    "/api/v1/auth/password-reset/preview", json={"token": r.json()["token"]}
                )
            ).status_code
            for r in issued
        ]
    assert sorted(live) == [200, 404]


# --------------------------------------------------------------------------
# one-use invites, I9
# --------------------------------------------------------------------------


async def test_an_invite_is_accepted_once_under_concurrent_use(
    client: httpx.AsyncClient, clean_db: None, new_browser: Callable[..., httpx.AsyncClient]
) -> None:
    await owner(client)
    created = await client.post("/api/v1/invites", json={"role": "viewer"})
    assert created.status_code == 201, created.text
    token = created.json()["token"]

    async with new_browser("198.51.100.4") as a, new_browser("198.51.100.5") as b:
        await a.get("/api/v1/auth/me")
        await b.get("/api/v1/auth/me")
        answers = await asyncio.gather(
            a.post(
                "/api/v1/auth/invites/accept",
                json={"token": token, "username": "first-taker", "password": PASSWORD},
            ),
            b.post(
                "/api/v1/auth/invites/accept",
                json={"token": token, "username": "second-taker", "password": PASSWORD},
            ),
        )
    assert sorted(r.status_code for r in answers) == [201, 404]
    async with session_scope() as db:
        joined = await db.scalar(
            select(func.count())
            .select_from(Member)
            .where(Member.username.in_(["first-taker", "second-taker"]))
        )
    assert joined == 1


# --------------------------------------------------------------------------
# two-factor codes and setup: I2, C10, T12, I13
# --------------------------------------------------------------------------


async def test_one_code_signs_in_once_under_concurrent_use(
    client: httpx.AsyncClient, clean_db: None, new_browser: Callable[..., httpx.AsyncClient]
) -> None:
    me = await owner(client)
    username, secret = me["member"]["username"], me["secret"]
    await _forget_last_step(username)
    used = pyotp.TOTP(secret).now()
    body = {"username": username, "password": PASSWORD, "code": used}

    async with new_browser("198.51.100.6") as a, new_browser("198.51.100.7") as b:
        await a.get("/api/v1/auth/me")
        await b.get("/api/v1/auth/me")
        answers = await asyncio.gather(
            a.post("/api/v1/auth/login", json=body), b.post("/api/v1/auth/login", json=body)
        )
    assert sorted(r.status_code for r in answers) == [200, 401]


async def test_one_code_steps_up_once_under_concurrent_use(
    client: httpx.AsyncClient, clean_db: None, new_browser: Callable[..., httpx.AsyncClient]
) -> None:
    me = await owner(client)
    username, secret = me["member"]["username"], me["secret"]
    async with new_browser("198.51.100.8") as other:
        assert (await sign_in(other, username, secret)).status_code == 200
        await _forget_last_step(username)
        used = code(secret)
        answers = await asyncio.gather(
            client.post("/api/v1/auth/step-up", json={"code": used}),
            other.post("/api/v1/auth/step-up", json={"code": used}),
        )
    assert sorted(r.status_code for r in answers) == [204, 400]


async def test_setup_never_replaces_a_secret_that_was_just_verified(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    created = await client.post(
        "/api/v1/auth/signup",
        json={"organization_name": "Acme Lending", "username": "owner-a", "password": PASSWORD},
    )
    assert created.status_code == 201, created.text
    first = (await client.post("/api/v1/auth/totp/setup")).json()["secret"]
    verified = asyncio.Event()

    async def verify() -> httpx.Response:
        try:
            return await client.post("/api/v1/auth/totp/verify", json={"code": code(first)})
        finally:
            verified.set()

    async def setup_read_before_the_verification() -> int:
        """A setup request whose member was read before the verification
        committed, and which writes after it."""
        async with session_scope() as db:
            member = (
                await db.execute(select(Member).where(Member.username == "owner-a"))
            ).scalar_one()
            organization = await db.get(Organization, member.organization_id)
            row = (
                await db.execute(select(MemberSession).where(MemberSession.member_id == member.id))
            ).scalar_one()
            assert organization is not None
            await asyncio.wait_for(verified.wait(), 10)
            try:
                await auth.totp_setup(
                    actor=Actor(member=member, organization=organization, session=row),
                    session=db,
                    settings=get_settings(),
                )
            except AppError as refused:
                return refused.status_code
            return 200

    confirmed, replaced = await asyncio.gather(verify(), setup_read_before_the_verification())
    assert confirmed.status_code == 200, confirmed.text
    assert replaced == 409
    member = await _member("owner-a")
    assert member.totp_enabled
    assert member.totp_secret_ciphertext
    assert member.totp_secret_nonce
    sealed = Sealed(member.totp_secret_ciphertext, member.totp_secret_nonce)
    assert unseal(sealed, get_settings().credential_key) == first


# --------------------------------------------------------------------------
# sign-in against a reset: I3
# --------------------------------------------------------------------------


async def test_a_sign_in_racing_a_reset_leaves_no_session_on_the_old_password(
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Callable[..., httpx.AsyncClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    me = await owner(client)
    viewer_secret = await add_member(me["organization"]["id"], Role.VIEWER, "viewer-r")
    assert viewer_secret
    token = await _reset_link(client, "viewer-r")

    checked, reset_done = asyncio.Event(), asyncio.Event()
    succeeded = lockout.succeeded

    async def after_the_checks(session: Any, member: Member) -> None:
        # The sign-in has verified the old password; it waits here while the
        # reset runs, then goes on to start its session.
        checked.set()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(reset_done.wait(), 2)
        await succeeded(session, member)

    monkeypatch.setattr(lockout, "succeeded", after_the_checks)

    async with new_browser("198.51.100.9") as signer, new_browser("198.51.100.10") as resetter:
        await signer.get("/api/v1/auth/me")
        await resetter.get("/api/v1/auth/me")

        async def reset_once_the_password_is_checked() -> httpx.Response:
            await asyncio.wait_for(checked.wait(), 10)
            try:
                return await resetter.post(
                    "/api/v1/auth/password-reset/complete",
                    json={"token": token, "password": NEW_PASSWORD},
                )
            finally:
                reset_done.set()

        _, reset = await asyncio.gather(
            signer.post(
                "/api/v1/auth/login",
                json={"username": "viewer-r", "password": PASSWORD, "code": code(viewer_secret)},
            ),
            reset_once_the_password_is_checked(),
        )
    assert reset.status_code == 204
    member = await _member("viewer-r")
    async with session_scope() as db:
        live = await db.scalar(
            select(func.count())
            .select_from(MemberSession)
            .where(MemberSession.member_id == member.id, MemberSession.revoked_at.is_(None))
        )
    assert live == 0


# --------------------------------------------------------------------------
# the failure count: I4, I6
# --------------------------------------------------------------------------


async def test_the_failure_count_survives_an_incident_that_cannot_open(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    me = await owner(client)
    member = await _member(me["member"]["username"])

    async def broken(*_: Any, **__: Any) -> None:
        raise RuntimeError("the incident store is down")

    monkeypatch.setattr(lockout, "open_incident", broken)
    settings = get_settings().model_copy(update={"account_incident_failures": 0})
    async with session_scope() as db:
        await lockout.failed(db, member, "198.51.100.11", settings)
    async with session_scope() as db:
        row = await db.get(AccountLock, member.id)
    assert row is not None
    assert row.failures == 1
    assert row.hour_failures == 1
    # Not marked as opened, so the next failure tries again.
    assert row.incident_at is None


async def test_a_failure_racing_the_lock_does_not_count_toward_the_next(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    member = await _member(me["member"]["username"])
    settings = get_settings()
    async with session_scope() as db:
        for _ in range(settings.account_max_failures):
            await lockout.failed(db, member, "198.51.100.12", settings)
    async with session_scope() as db:
        locked = await db.get(AccountLock, member.id)
        assert locked is not None
        assert locked.level == 1
    # A failure that passed the "is it locked" check just before the lock landed.
    async with session_scope() as db:
        await lockout.failed(db, member, "198.51.100.12", settings)
    async with session_scope() as db:
        row = await db.get(AccountLock, member.id)
    assert row is not None
    assert (row.failures, row.level) == (0, 1)
    assert row.hour_failures == settings.account_max_failures + 1


# --------------------------------------------------------------------------
# Owners and assignments, I16 I10 I5 I7
# --------------------------------------------------------------------------


async def test_two_owners_demoting_each_other_leave_one_owner(
    client: httpx.AsyncClient, clean_db: None, new_browser: Callable[..., httpx.AsyncClient]
) -> None:
    me = await owner(client)
    second_secret = await add_member(me["organization"]["id"], Role.OWNER, "owner-b")
    assert second_secret
    async with new_browser("198.51.100.13") as second:
        assert (await sign_in(second, "owner-b", second_secret)).status_code == 200
        first_id = await _member_id(client, "owner-a")
        second_id = await _member_id(client, "owner-b")
        answers = await asyncio.gather(
            client.patch(f"/api/v1/members/{second_id}", json={"role": "admin"}),
            second.patch(f"/api/v1/members/{first_id}", json={"role": "admin"}),
        )
    assert sorted(r.status_code for r in answers) == [200, 403]
    async with session_scope() as db:
        owners = await db.scalar(
            select(func.count())
            .select_from(Member)
            .where(Member.role == Role.OWNER.value, Member.status == "active")
        )
    assert owners == 1


async def test_two_assignment_replacements_end_with_one_whole_set(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.SUPPORT_AGENT, "support-a")
    first_app, second_app = await application(client, "First"), await application(client, "Second")
    target = await _member_id(client, "support-a")
    monkeypatch.setattr(members, "_member", rendezvous(members._member))
    answers = await asyncio.gather(
        client.put(f"/api/v1/members/{target}/applications", json={"application_ids": [first_app]}),
        client.put(
            f"/api/v1/members/{target}/applications", json={"application_ids": [second_app]}
        ),
    )
    assert [r.status_code for r in answers] == [200, 200]
    async with session_scope() as db:
        held = set(
            (
                await db.execute(
                    select(MemberApplication.application_id).where(
                        MemberApplication.member_id == uuid.UUID(target)
                    )
                )
            )
            .scalars()
            .all()
        )
    assert held in ({uuid.UUID(first_app)}, {uuid.UUID(second_app)})


async def test_an_admin_neither_recovers_members_nor_scopes_support(
    client: httpx.AsyncClient, clean_db: None, new_browser: Callable[..., httpx.AsyncClient]
) -> None:
    me = await owner(client)
    admin_secret = await add_member(me["organization"]["id"], Role.ADMIN, "admin-a")
    await add_member(me["organization"]["id"], Role.ADMIN, "admin-b")
    await add_member(me["organization"]["id"], Role.SUPPORT_AGENT, "support-a")
    app_id = await application(client)
    other_admin, support = (
        await _member_id(client, "admin-b"),
        await _member_id(client, "support-a"),
    )
    assert admin_secret
    async with new_browser("198.51.100.14") as admin:
        assert (await sign_in(admin, "admin-a", admin_secret)).status_code == 200
        refused = [
            await admin.post(f"/api/v1/members/{other_admin}/password-reset"),
            await admin.post(f"/api/v1/members/{other_admin}/two-factor/reset"),
            await admin.post(f"/api/v1/members/{support}/password-reset"),
            await admin.put(
                f"/api/v1/members/{support}/applications", json={"application_ids": [app_id]}
            ),
        ]
        invited = await admin.post("/api/v1/invites", json={"role": "viewer"})
    assert [r.status_code for r in refused] == [403, 403, 403, 403]
    assert invited.status_code == 201, invited.text


async def test_the_database_refuses_an_empty_password_hash(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    with pytest.raises(IntegrityError):
        async with session_scope() as db:
            db.add(
                Member(
                    organization_id=uuid.UUID(me["organization"]["id"]),
                    username="no-password",
                    password_hash="",
                    role=Role.VIEWER.value,
                )
            )


async def test_two_saves_of_the_same_revision_leave_one_new_revision(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    await owner(client)
    created = await client.post(
        "/api/v1/policies",
        json={
            "name": "guard",
            "display_name": "Guard",
            "definition": {
                "rules": [{"id": "stop", "action": "block", "when": {"type": "always"}}]
            },
        },
    )
    policy = created.json()["id"]
    monkeypatch.setattr(governance, "_get", rendezvous(governance._get))
    answers = await asyncio.gather(
        *(
            client.patch(
                f"/api/v1/policies/{policy}",
                json={"version": 1, "definition": {"rules": []}, "note": note},
            )
            for note in ("first", "second")
        )
    )
    assert sorted(r.status_code for r in answers) == [200, 409]
    history = (await client.get(f"/api/v1/policies/{policy}/revisions")).json()
    assert [r["version"] for r in history] == [2, 1]


async def test_two_starters_writing_topics_together_keep_one_set(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    await owner(client)
    app_id = await application(client)
    path = f"/api/v1/applications/{app_id}"
    monkeypatch.setattr(
        applications, "_refuse_if_topics", meet_first(applications._refuse_if_topics)
    )
    sets = (["loans"], ["cards", "insurance"])
    answers = await asyncio.gather(
        *(client.patch(path, json={"topic_scope": s, "topics_if_empty": True}) for s in sets)
    )
    assert sorted(r.status_code for r in answers) == [200, 409]
    winner = next(r for r in answers if r.status_code == 200).json()["topic_scope"]
    assert (await client.get(path)).json()["topic_scope"] == winner
