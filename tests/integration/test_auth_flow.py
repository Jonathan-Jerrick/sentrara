"""Signing up, signing in, two-factor, lockout, sessions and invites — against Postgres."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pyotp
import pytest
from sqlalchemy import text, update

from app.db.models import Invite, Role
from app.db.session import session_scope
from tests.integration.conftest import (
    PASSWORD,
    add_member,
    code,
    enrol,
    owner,
    requires_db,
    sign_in,
    signup,
    stored_secret,
)

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]


async def events(action: str) -> int:
    async with session_scope() as db:
        return int(
            (
                await db.execute(
                    text("SELECT count(*) FROM audit.events WHERE action = :a"), {"a": action}
                )
            ).scalar_one()
        )


# --------------------------------------------------------------------------
# signing up
# --------------------------------------------------------------------------


async def test_signup_makes_the_creator_owner_of_a_new_organisation(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    response = await signup(client)

    assert response.status_code == 201
    body = response.json()
    assert body["member"]["role"] == "owner"
    assert body["organization"]["name"] == "Acme Lending"
    assert body["totp_required"] is True
    assert response.cookies.get("sentrara_session")
    assert await events("organization.created") == 1


async def test_the_password_is_never_stored_or_returned(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    response = await signup(client)
    assert PASSWORD not in response.text

    async with session_scope() as db:
        stored = (await db.execute(text("SELECT password_hash FROM identity.members"))).scalar_one()
    assert stored.startswith("$argon2id$")
    assert PASSWORD not in stored


async def test_a_weak_password_is_refused(client: httpx.AsyncClient, clean_db: None) -> None:
    await client.get("/api/v1/auth/me")
    response = await client.post(
        "/api/v1/auth/signup",
        json={"organization_name": "Acme", "username": "owner-a", "password": "short"},
    )
    assert response.status_code == 400
    assert response.json()["error"]["param"] == "password"


async def test_a_taken_username_is_refused_across_organisations(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    assert (await signup(client)).status_code == 201
    async with new_browser() as other:
        clash = await signup(other, organization="Other Co")
    assert clash.status_code == 409
    assert clash.json()["error"]["param"] == "username"


# --------------------------------------------------------------------------
# two-factor
# --------------------------------------------------------------------------


async def test_an_unenrolled_owner_can_do_nothing_but_enrol(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await signup(client)

    refused = await client.get("/api/v1/applications")
    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "TOTP_ENROLMENT_REQUIRED"
    # Who-am-I still answers, so the console knows to send them to set-up.
    assert (await client.get("/api/v1/auth/me")).status_code == 200


async def test_enrolment_returns_a_qr_and_needs_a_correct_code(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await signup(client)
    setup = (await client.post("/api/v1/auth/totp/setup")).json()

    assert setup["qr_svg"].startswith("<svg")
    assert setup["otpauth_uri"].startswith("otpauth://totp/")

    wrong = await client.post("/api/v1/auth/totp/verify", json={"code": "000000"})
    assert wrong.status_code == 400

    right = await client.post("/api/v1/auth/totp/verify", json={"code": code(setup["secret"])})
    assert right.status_code == 200
    assert right.json()["totp_required"] is False
    assert (await client.get("/api/v1/applications")).status_code == 200
    assert await events("member.totp_enabled") == 1


async def test_the_secret_is_stored_encrypted(client: httpx.AsyncClient, clean_db: None) -> None:
    me = await owner(client)
    async with session_scope() as db:
        stored = (
            await db.execute(text("SELECT totp_secret_ciphertext FROM identity.members"))
        ).scalar_one()
    assert me["secret"] not in stored


async def test_an_enabled_second_factor_cannot_be_replaced_from_a_session(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    assert (await client.post("/api/v1/auth/totp/setup")).status_code == 409


async def test_sign_in_asks_for_the_code_then_checks_it(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    username, secret = me["member"]["username"], me["secret"]

    async with new_browser() as http:
        await sign_in(http, username, None)  # resets the replay guard
        asked = await http.post(
            "/api/v1/auth/login", json={"username": username, "password": PASSWORD}
        )
        assert asked.status_code == 401
        assert asked.json()["error"]["code"] == "TOTP_REQUIRED"
        assert "sentrara_session" not in asked.cookies

        wrong = await http.post(
            "/api/v1/auth/login",
            json={"username": username, "password": PASSWORD, "code": "000000"},
        )
        assert wrong.json()["error"]["code"] == "INVALID_CREDENTIALS"

        ok = await sign_in(http, username, secret)
        assert ok.status_code == 200


async def test_a_code_cannot_be_used_twice(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    username, secret = me["member"]["username"], me["secret"]

    async with new_browser() as http:
        # The very code that signed in: generated again, it could be the next step's.
        used = pyotp.TOTP(secret).now()
        assert (await sign_in(http, username, secret, used)).status_code == 200
        replay = await http.post(
            "/api/v1/auth/login",
            json={"username": username, "password": PASSWORD, "code": used},
        )
    assert replay.status_code == 401


# --------------------------------------------------------------------------
# signing in
# --------------------------------------------------------------------------


async def test_an_unknown_user_and_a_wrong_password_get_the_same_answer(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    client.cookies.clear()
    await client.get("/api/v1/auth/me")

    unknown = await client.post(
        "/api/v1/auth/login", json={"username": "nobody", "password": PASSWORD}
    )
    wrong = await client.post(
        "/api/v1/auth/login", json={"username": "owner-a", "password": "not the password"}
    )

    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json()["error"]["code"] == wrong.json()["error"]["code"]
    assert unknown.json()["error"]["message"] == wrong.json()["error"]["message"]


async def fail_eight_times(http: httpx.AsyncClient, username: str) -> None:
    await http.get("/api/v1/auth/me")
    for _ in range(8):
        await http.post("/api/v1/auth/login", json={"username": username, "password": "wrong!"})


async def test_repeated_failures_lock_out_that_address(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.DEVELOPER, "dev-a")

    async with new_browser("203.0.113.9") as attacker:
        await fail_eight_times(attacker, "dev-a")
        # The right password, and still the same refusal: this address is paused.
        locked = await attacker.post(
            "/api/v1/auth/login", json={"username": "dev-a", "password": PASSWORD}
        )
    assert locked.status_code == 401
    assert locked.json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert await events("member.login_failed") == 8

    async with session_scope() as db:
        until = (
            await db.execute(
                text("SELECT locked_until FROM identity.login_failures WHERE ip = '203.0.113.9'")
            )
        ).scalar_one()
    assert until > datetime.now(UTC)


async def test_a_lockout_elsewhere_does_not_lock_the_member_out(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    """Knowing a username must not be enough to keep its owner out."""
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.DEVELOPER, "dev-a")

    async with new_browser("203.0.113.9") as attacker:
        await fail_eight_times(attacker, "dev-a")
    async with new_browser("198.51.100.4") as member:
        assert (await sign_in(member, "dev-a", await stored_secret("dev-a"))).status_code == 200


async def test_the_lock_lifts_when_it_expires(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.DEVELOPER, "dev-a")
    async with new_browser("203.0.113.9") as http:
        await fail_eight_times(http, "dev-a")
        async with session_scope() as db:
            await db.execute(
                text(
                    "UPDATE identity.login_failures SET locked_until = now() - interval '1 minute'"
                )
            )
        assert (await sign_in(http, "dev-a", await stored_secret("dev-a"))).status_code == 200


async def test_a_success_clears_the_count_for_that_address(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.DEVELOPER, "dev-a")
    async with new_browser("203.0.113.9") as http:
        await http.get("/api/v1/auth/me")
        for _ in range(3):
            await http.post("/api/v1/auth/login", json={"username": "dev-a", "password": "x"})
        assert (await sign_in(http, "dev-a", await stored_secret("dev-a"))).status_code == 200
    async with session_scope() as db:
        left = (await db.execute(text("SELECT count(*) FROM identity.login_failures"))).scalar_one()
    assert left == 0


async def test_one_address_is_rate_limited(
    fresh_minute: None, client: httpx.AsyncClient, clean_db: None
) -> None:
    statuses = []
    for _ in range(11):
        response = await client.post(
            "/api/v1/auth/login", json={"username": "nobody", "password": "x"}
        )
        statuses.append(response.status_code)
    assert statuses[-1] == 429
    assert set(statuses[:10]) == {401}


async def test_signing_out_revokes_the_session_server_side(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    stolen = client.cookies["sentrara_session"]

    await client.post("/api/v1/auth/logout")

    client.cookies.set("sentrara_session", stolen)
    assert (await client.get("/api/v1/auth/me")).status_code == 401


async def test_a_removed_member_cannot_sign_in(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    members = (await client.get("/api/v1/members")).json()
    target = next(m["id"] for m in members if m["username"] == "viewer-a")

    async with new_browser() as viewer:
        assert (
            await sign_in(viewer, "viewer-a", await stored_secret("viewer-a"))
        ).status_code == 200
        assert (await client.delete(f"/api/v1/members/{target}")).status_code == 204
        # Signed out on the next request, not when the cookie expires.
        assert (await viewer.get("/api/v1/auth/me")).status_code == 401
        assert (
            await sign_in(viewer, "viewer-a", await stored_secret("viewer-a"))
        ).status_code == 401


# --------------------------------------------------------------------------
# sessions
# --------------------------------------------------------------------------


async def test_a_member_sees_and_ends_their_own_sessions(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    async with new_browser() as laptop:
        assert (await sign_in(laptop, "owner-a", me["secret"])).status_code == 200

        sessions = (await client.get("/api/v1/auth/sessions")).json()
        assert len(sessions) == 2
        other = next(s for s in sessions if not s["current"])

        assert (await client.delete(f"/api/v1/auth/sessions/{other['id']}")).status_code == 204
        assert (await laptop.get("/api/v1/auth/me")).status_code == 401


async def test_an_owner_can_end_anyone_s_session_and_others_cannot(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    org = me["organization"]["id"]
    await add_member(org, Role.DEVELOPER, "dev-a")
    await add_member(org, Role.VIEWER, "viewer-a")

    async with new_browser() as dev, new_browser() as viewer:
        await sign_in(dev, "dev-a", await stored_secret("dev-a"))
        await sign_in(viewer, "viewer-a", await stored_secret("viewer-a"))
        dev_session = (await dev.get("/api/v1/auth/sessions")).json()[0]["id"]

        # Another member cannot, and cannot tell the session exists.
        refused = await viewer.delete(f"/api/v1/auth/sessions/{dev_session}")
        assert refused.status_code == 404

        assert (await client.delete(f"/api/v1/auth/sessions/{dev_session}")).status_code == 204
        assert (await dev.get("/api/v1/auth/me")).status_code == 401


async def test_the_session_records_where_it_came_from(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    current = next(s for s in (await client.get("/api/v1/auth/sessions")).json() if s["current"])
    assert current["ip"] == "127.0.0.1"


# --------------------------------------------------------------------------
# invites
# --------------------------------------------------------------------------


async def invite(http: httpx.AsyncClient, role: str) -> httpx.Response:
    return await http.post("/api/v1/invites", json={"role": role})


async def test_an_invite_brings_someone_in_with_that_role(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await owner(client)
    token = (await invite(client, "developer")).json()["token"]

    async with new_browser() as newcomer:
        await newcomer.get("/api/v1/auth/me")
        preview = await newcomer.post("/api/v1/auth/invites/preview", json={"token": token})
        assert preview.json()["organization"] == "Acme Lending"
        assert preview.json()["role"] == "developer"

        joined = await newcomer.post(
            "/api/v1/auth/invites/accept",
            json={"token": token, "username": "dev-new", "password": PASSWORD},
        )
        assert joined.status_code == 201
        assert joined.json()["member"]["role"] == "developer"
        # Every role enrols in two-factor before anything else.
        assert (await newcomer.get("/api/v1/applications")).status_code == 403
        await enrol(newcomer)
        assert (await newcomer.get("/api/v1/applications")).status_code == 200

    statuses = {i["status"] for i in (await client.get("/api/v1/invites")).json()}
    assert statuses == {"accepted"}


async def test_an_invite_works_once(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await owner(client)
    token = (await invite(client, "viewer")).json()["token"]

    async with new_browser() as first, new_browser() as second:
        await first.get("/api/v1/auth/me")
        await second.get("/api/v1/auth/me")
        body = {"token": token, "password": PASSWORD}
        ok = await first.post("/api/v1/auth/invites/accept", json={**body, "username": "first"})
        again = await second.post(
            "/api/v1/auth/invites/accept", json={**body, "username": "second"}
        )
    assert ok.status_code == 201
    assert again.status_code == 404


async def test_a_revoked_or_expired_invite_is_refused(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    revoked = (await invite(client, "viewer")).json()
    expired = (await invite(client, "viewer")).json()

    assert (await client.delete(f"/api/v1/invites/{revoked['invite']['id']}")).status_code == 204
    async with session_scope() as db:
        await db.execute(
            update(Invite)
            .where(Invite.role == "viewer", Invite.revoked_at.is_(None))
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )

    for token in (revoked["token"], expired["token"]):
        response = await client.post("/api/v1/auth/invites/preview", json={"token": token})
        assert response.status_code == 404


async def test_only_an_owner_can_invite_an_owner(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    secret = await add_member(me["organization"]["id"], Role.ADMIN, "admin-a")

    async with new_browser() as admin:
        assert (await sign_in(admin, "admin-a", secret)).status_code == 200
        assert (await invite(admin, "owner")).status_code == 403
        assert (await invite(admin, "developer")).status_code == 201
    assert (await invite(client, "owner")).status_code == 201


async def test_a_viewer_cannot_invite(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    async with new_browser() as viewer:
        await sign_in(viewer, "viewer-a", await stored_secret("viewer-a"))
        assert (await invite(viewer, "viewer")).status_code == 403


# --------------------------------------------------------------------------
# members
# --------------------------------------------------------------------------


async def test_the_owner_seat_can_never_be_emptied(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    """Nobody can change or remove themselves, and only an Owner can change an
    Owner, so the last Owner has nobody who could demote them."""
    me = await owner(client)
    secret = await add_member(me["organization"]["id"], Role.OWNER, "owner-b")
    members = {m["username"]: m["id"] for m in (await client.get("/api/v1/members")).json()}

    demote_self = await client.patch(
        f"/api/v1/members/{members['owner-a']}", json={"role": "viewer"}
    )
    assert demote_self.status_code == 403

    async with new_browser() as second:
        assert (await sign_in(second, "owner-b", secret)).status_code == 200
        demoted = await second.patch(
            f"/api/v1/members/{members['owner-a']}", json={"role": "admin"}
        )
        assert demoted.status_code == 200
        assert (await second.delete(f"/api/v1/members/{members['owner-b']}")).status_code == 403

    # owner-a is an Admin now and cannot touch the remaining Owner either.
    assert (await client.delete(f"/api/v1/members/{members['owner-b']}")).status_code == 403
    async with session_scope() as db:
        owners = (
            await db.execute(text("SELECT count(*) FROM identity.members WHERE role = 'owner'"))
        ).scalar_one()
    assert owners == 1


async def test_a_role_change_is_audited_with_before_and_after(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.VIEWER, "viewer-a")
    target = next(
        m["id"] for m in (await client.get("/api/v1/members")).json() if m["username"] == "viewer-a"
    )

    await client.patch(f"/api/v1/members/{target}", json={"role": "developer"})

    log = (await client.get("/api/v1/audit?action=member.role_changed")).json()["items"]
    assert log[0]["before"] == {"role": "viewer"}
    assert log[0]["after"] == {"role": "developer"}
    assert log[0]["member"] == "owner-a"
