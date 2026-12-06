"""The organisation, its members, invites, recovery and assignment: the refusals
and edges the role and recovery tests leave out, against real Postgres."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from app.db.models import AuditEvent, Invite, Member, MemberSession, Organization, Role
from app.db.session import session_scope
from tests.integration.conftest import (
    add_member,
    application,
    assign,
    owner,
    requires_db,
    sign_in,
)
from tests.integration.test_security_fixes import stale

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]


async def audited(action: str) -> list[AuditEvent]:
    async with session_scope() as db:
        rows = await db.execute(
            select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.at)
        )
        return list(rows.scalars().all())


async def member_id(username: str) -> uuid.UUID:
    async with session_scope() as db:
        found = await db.execute(select(Member.id).where(Member.username == username))
        return found.scalar_one()


async def member_row(username: str) -> Member:
    async with session_scope() as db:
        found = await db.execute(select(Member).where(Member.username == username))
        return found.scalar_one()


def code_of(response: httpx.Response) -> str:
    error: dict[str, Any] = response.json()["error"]
    return str(error["code"])


# --------------------------------------------------------------------------
# the organisation
# --------------------------------------------------------------------------


async def test_renaming_the_organisation_is_audited_with_before_and_after(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    renamed = await client.patch("/api/v1/organization", json={"name": "  Acme Finance  "})
    assert renamed.status_code == 200
    assert renamed.json()["name"] == "Acme Finance"
    # The slug is the organisation's address and does not follow the name.
    assert renamed.json()["slug"] == "acme-lending"
    assert (await client.get("/api/v1/organization")).json()["name"] == "Acme Finance"
    (event,) = await audited("organization.updated")
    assert (event.before, event.after) == ({"name": "Acme Lending"}, {"name": "Acme Finance"})


async def test_only_an_owner_renames_the_organisation(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    secret = await add_member(me["organization"]["id"], Role.ADMIN, "admin-a")
    async with new_browser() as admin:
        assert (await sign_in(admin, "admin-a", secret)).status_code == 200
        # Every member reads it; only the Owner changes it.
        assert (await admin.get("/api/v1/organization")).status_code == 200
        refused = await admin.patch("/api/v1/organization", json={"name": "Taken Over"})
        rate = await admin.put(
            "/api/v1/organization/rupee-rate", json={"inr_per_usd": "83.5", "as_of": "2026-11-30"}
        )
    assert (refused.status_code, rate.status_code) == (403, 403)
    assert code_of(refused) == "INSUFFICIENT_SCOPE"
    async with session_scope() as db:
        org = await db.get(Organization, uuid.UUID(me["organization"]["id"]))
    assert org is not None
    assert (org.name, org.inr_per_usd) == ("Acme Lending", None)


async def test_the_rupee_rate_records_what_it_replaced(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    first = await client.put(
        "/api/v1/organization/rupee-rate", json={"inr_per_usd": "83.25", "as_of": "2026-11-01"}
    )
    second = await client.put(
        "/api/v1/organization/rupee-rate", json={"inr_per_usd": "84.1", "as_of": "2026-11-30"}
    )
    assert first.status_code == second.status_code == 200
    assert second.json() == {"inr_per_usd": "84.1", "as_of": "2026-11-30"}
    events = await audited("organization.rupee_rate")
    assert [e.before for e in events] == [
        {"inr_per_usd": None, "as_of": None},
        {"inr_per_usd": "83.2500", "as_of": "2026-11-01"},
    ]


@pytest.mark.parametrize(
    "body",
    [
        {"inr_per_usd": "0", "as_of": "2026-11-30"},
        {"inr_per_usd": "-1", "as_of": "2026-11-30"},
        {"inr_per_usd": "10000.5", "as_of": "2026-11-30"},
        {"inr_per_usd": "83.123456", "as_of": "2026-11-30"},
        {"inr_per_usd": "83", "as_of": "not a date"},
        {"inr_per_usd": "83", "as_of": "2026-11-30", "source": "rbi"},
    ],
)
async def test_an_impossible_rupee_rate_is_refused_before_it_is_stored(
    client: httpx.AsyncClient, clean_db: None, body: dict[str, str]
) -> None:
    await owner(client)
    response = await client.put("/api/v1/organization/rupee-rate", json=body)
    assert response.status_code == 422
    assert code_of(response) == "VALIDATION_FAILED"
    assert await audited("organization.rupee_rate") == []


# --------------------------------------------------------------------------
# changing roles and removing members
# --------------------------------------------------------------------------


async def test_a_member_of_another_organisation_looks_missing(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await owner(client)
    async with new_browser() as other:
        them = await owner(other, organization="Other Co", username="owner-b")
    await add_member(them["organization"]["id"], Role.VIEWER, "viewer-b")
    theirs = await member_id("viewer-b")

    responses = [
        await client.patch(f"/api/v1/members/{theirs}", json={"role": "admin"}),
        await client.delete(f"/api/v1/members/{theirs}"),
        await client.get(f"/api/v1/members/{theirs}/sessions"),
        await client.post(f"/api/v1/members/{theirs}/two-factor/reset"),
        await client.post(f"/api/v1/members/{theirs}/password-reset"),
        await client.get(f"/api/v1/members/{theirs}/applications"),
        await client.put(f"/api/v1/members/{theirs}/applications", json={"application_ids": []}),
    ]
    assert [r.status_code for r in responses] == [404] * len(responses)
    target = await member_row("viewer-b")
    assert (target.role, target.status, target.totp_enabled) == ("viewer", "active", True)


async def test_nobody_changes_or_removes_themselves(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    await owner_two(me)
    mine = me["member"]["id"]
    demoted = await client.patch(f"/api/v1/members/{mine}", json={"role": "viewer"})
    removed = await client.delete(f"/api/v1/members/{mine}")
    assert (demoted.status_code, removed.status_code) == (403, 403)
    assert (await member_row("owner-a")).role == "owner"


async def owner_two(me: dict[str, Any]) -> str | None:
    return await add_member(me["organization"]["id"], Role.OWNER, "owner-b")


async def test_a_role_change_needs_a_fresh_code_and_changes_nothing_without_one(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    target = await member_id("viewer-a")
    await stale("owner-a")

    response = await client.patch(f"/api/v1/members/{target}", json={"role": "admin"})
    assert response.status_code == 403
    assert code_of(response) == "STEP_UP_REQUIRED"
    assert (await member_row("viewer-a")).role == "viewer"
    assert await audited("member.role_changed") == []


async def test_an_unknown_role_is_refused(client: httpx.AsyncClient, clean_db: None) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    target = await member_id("viewer-a")
    response = await client.patch(f"/api/v1/members/{target}", json={"role": "superuser"})
    assert response.status_code == 422
    assert (await member_row("viewer-a")).role == "viewer"


async def test_a_promoted_member_keeps_their_sessions_and_the_count_says_so(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    secret = await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    async with new_browser() as viewer:
        assert (await sign_in(viewer, "viewer-a", secret)).status_code == 200
        target = await member_id("viewer-a")
        changed = await client.patch(f"/api/v1/members/{target}", json={"role": "developer"})
        assert changed.status_code == 200
        assert changed.json()["role"] == "developer"
        assert changed.json()["active_sessions"] == 1
        # The new role applies on their very next request.
        assert "keys.manage" in (await viewer.get("/api/v1/auth/me")).json()["permissions"]


async def test_one_owner_can_remove_another_and_their_sessions_end(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    secret = await owner_two(me)
    async with new_browser() as second:
        assert (await sign_in(second, "owner-b", secret)).status_code == 200
        target = await member_id("owner-b")
        sessions = (await client.get(f"/api/v1/members/{target}/sessions")).json()
        assert len(sessions) == 1
        assert sessions[0]["current"] is False

        assert (await client.delete(f"/api/v1/members/{target}")).status_code == 204
        assert (await second.get("/api/v1/auth/me")).status_code == 401
    assert (await member_row("owner-b")).status == "removed"
    async with session_scope() as db:
        live = await db.execute(
            select(MemberSession).where(
                MemberSession.member_id == target, MemberSession.revoked_at.is_(None)
            )
        )
        assert live.first() is None
    (event,) = await audited("member.removed")
    assert event.before == {"username": "owner-b", "role": "owner"}
    # Gone from the list, and every route now treats them as missing.
    assert "owner-b" not in {m["username"] for m in (await client.get("/api/v1/members")).json()}
    assert (await client.get(f"/api/v1/members/{target}/sessions")).status_code == 404


async def test_removing_a_member_needs_a_fresh_code(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    target = await member_id("viewer-a")
    await stale("owner-a")
    response = await client.delete(f"/api/v1/members/{target}")
    assert code_of(response) == "STEP_UP_REQUIRED"
    assert (await member_row("viewer-a")).status == "active"


# --------------------------------------------------------------------------
# invites
# --------------------------------------------------------------------------


async def _invite(http: httpx.AsyncClient, role: str = "viewer", **body: Any) -> dict[str, Any]:
    created = await http.post("/api/v1/invites", json={"role": role, **body})
    assert created.status_code == 201, created.text
    invite: dict[str, Any] = created.json()
    return invite


async def test_the_invite_list_tells_pending_accepted_revoked_and_expired_apart(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await owner(client)
    accepted = await _invite(client)
    revoked = await _invite(client)
    expired = await _invite(client)
    pending = await _invite(client, expires_in_days=30)

    async with new_browser() as newcomer:
        await newcomer.get("/api/v1/auth/me")
        joined = await newcomer.post(
            "/api/v1/auth/invites/accept",
            json={
                "token": accepted["token"],
                "username": "viewer-new",
                "password": "a long enough passphrase",
            },
        )
        assert joined.status_code == 201
    assert (await client.delete(f"/api/v1/invites/{revoked['invite']['id']}")).status_code == 204
    async with session_scope() as db:
        await db.execute(
            update(Invite)
            .where(Invite.id == uuid.UUID(expired["invite"]["id"]))
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )

    listed = {i["id"]: i for i in (await client.get("/api/v1/invites")).json()}
    assert {
        name: listed[invite["invite"]["id"]]["status"]
        for name, invite in {
            "accepted": accepted,
            "revoked": revoked,
            "expired": expired,
            "pending": pending,
        }.items()
    } == {"accepted": "accepted", "revoked": "revoked", "expired": "expired", "pending": "pending"}
    assert {i["created_by"] for i in listed.values()} == {"owner-a"}
    ends = datetime.fromisoformat(listed[pending["invite"]["id"]]["expires_at"])
    assert timedelta(days=29, hours=23) < ends - datetime.now(UTC) <= timedelta(days=30)


@pytest.mark.parametrize("days", [0, 31])
async def test_an_invite_lasts_between_one_and_thirty_days(
    client: httpx.AsyncClient, clean_db: None, days: int
) -> None:
    await owner(client)
    response = await client.post(
        "/api/v1/invites", json={"role": "viewer", "expires_in_days": days}
    )
    assert response.status_code == 422
    assert (await client.get("/api/v1/invites")).json() == []


async def test_revoking_an_accepted_or_missing_invite_changes_nothing(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await owner(client)
    invite = await _invite(client)
    async with new_browser() as newcomer:
        await newcomer.get("/api/v1/auth/me")
        joined = await newcomer.post(
            "/api/v1/auth/invites/accept",
            json={
                "token": invite["token"],
                "username": "viewer-new",
                "password": "a long enough passphrase",
            },
        )
        assert joined.status_code == 201

    again = await client.delete(f"/api/v1/invites/{invite['invite']['id']}")
    missing = await client.delete(f"/api/v1/invites/{uuid.uuid4()}")
    assert (again.status_code, missing.status_code) == (204, 404)
    (listed,) = (await client.get("/api/v1/invites")).json()
    assert listed["status"] == "accepted"
    assert await audited("invite.revoked") == []


async def test_an_admin_cannot_revoke_an_owner_invite_but_can_revoke_others(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    for_owner = await _invite(client, "owner")
    for_viewer = await _invite(client, "viewer")
    secret = await add_member(me["organization"]["id"], Role.ADMIN, "admin-a")

    async with new_browser() as admin:
        assert (await sign_in(admin, "admin-a", secret)).status_code == 200
        refused = await admin.delete(f"/api/v1/invites/{for_owner['invite']['id']}")
        allowed = await admin.delete(f"/api/v1/invites/{for_viewer['invite']['id']}")
    assert (refused.status_code, allowed.status_code) == (403, 204)
    statuses = {i["role"]: i["status"] for i in (await client.get("/api/v1/invites")).json()}
    assert statuses == {"owner": "pending", "viewer": "revoked"}


async def test_an_invite_of_another_organisation_cannot_be_revoked(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await owner(client)
    async with new_browser() as other:
        await owner(other, organization="Other Co", username="owner-b")
        theirs = await _invite(other)
        assert (await client.delete(f"/api/v1/invites/{theirs['invite']['id']}")).status_code == (
            404
        )
        (listed,) = (await other.get("/api/v1/invites")).json()
    assert listed["status"] == "pending"


# --------------------------------------------------------------------------
# recovery
# --------------------------------------------------------------------------


async def test_recovery_needs_a_fresh_code_and_leaves_the_member_alone_without_one(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    target = await member_id("viewer-a")
    await stale("owner-a")

    reset_2fa = await client.post(f"/api/v1/members/{target}/two-factor/reset")
    link = await client.post(f"/api/v1/members/{target}/password-reset")
    assert [code_of(reset_2fa), code_of(link)] == ["STEP_UP_REQUIRED"] * 2
    assert (await member_row("viewer-a")).totp_enabled is True
    assert await audited("member.password_reset_issued") == []


async def test_an_owner_cannot_recover_their_own_account_from_a_session(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    """A stolen session must not reset its own second factor or mint itself a
    reset link; another Owner does that."""
    me = await owner(client)
    mine = me["member"]["id"]
    reset_2fa = await client.post(f"/api/v1/members/{mine}/two-factor/reset")
    link = await client.post(f"/api/v1/members/{mine}/password-reset")
    assert [code_of(reset_2fa), code_of(link)] == ["INSUFFICIENT_SCOPE"] * 2
    assert (await member_row("owner-a")).totp_enabled is True
    assert await audited("member.password_reset_issued") == []


async def test_a_two_factor_reset_reports_what_it_ended(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    secret = await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    async with new_browser() as phone, new_browser() as laptop:
        assert (await sign_in(phone, "viewer-a", secret)).status_code == 200
        assert (await sign_in(laptop, "viewer-a", secret)).status_code == 200
    target = await member_id("viewer-a")

    reset = await client.post(f"/api/v1/members/{target}/two-factor/reset")
    assert reset.status_code == 200
    assert (reset.json()["totp_enabled"], reset.json()["active_sessions"]) == (False, 0)
    assert reset.json()["last_login_at"] is not None
    (event,) = await audited("member.totp_reset")
    assert (event.before, event.after) == (
        {"totp_enabled": True},
        {"totp_enabled": False, "sessions_ended": 2},
    )
    stored = await member_row("viewer-a")
    assert stored.totp_secret_ciphertext is None
    assert stored.totp_enforced is True


# --------------------------------------------------------------------------
# application assignment
# --------------------------------------------------------------------------


async def test_assignment_refuses_an_application_that_is_not_this_organisations(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    mine = await application(client)
    await add_member(me["organization"]["id"], Role.SUPPORT_AGENT, "support-a")
    await assign(client, "support-a", mine)
    async with new_browser() as other:
        await owner(other, organization="Other Co", username="owner-b")
        theirs = await application(other, "Their Bot")
    target = await member_id("support-a")

    for wanted in ([mine, theirs], [str(uuid.uuid4())]):
        refused = await client.put(
            f"/api/v1/members/{target}/applications", json={"application_ids": wanted}
        )
        assert refused.status_code == 404
        assert refused.json()["error"]["param"] == "application_ids"
    # The set it had is untouched.
    shown = (await client.get(f"/api/v1/members/{target}/applications")).json()
    assert [a["id"] for a in shown] == [mine]


async def test_assigning_the_same_set_again_records_nothing_new(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    first = await application(client, "Alpha Bot")
    second = await application(client, "Beta Bot")
    await add_member(me["organization"]["id"], Role.SUPPORT_AGENT, "support-a")
    target = await member_id("support-a")

    await assign(client, "support-a", second, first)
    await assign(client, "support-a", first, second)
    shown = (await client.get(f"/api/v1/members/{target}/applications")).json()
    # Listed by name, whatever order they were sent in.
    assert [a["name"] for a in shown] == ["Alpha Bot", "Beta Bot"]
    assert len(await audited("member.applications_assigned")) == 1

    await assign(client, "support-a")
    assert (await client.get(f"/api/v1/members/{target}/applications")).json() == []
    events = await audited("member.applications_assigned")
    assert len(events) == 2
    assert events[1].after == {"application_ids": []}
