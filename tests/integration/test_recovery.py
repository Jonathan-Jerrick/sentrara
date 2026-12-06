"""Account recovery: changing your password, resetting two-factor, reset links."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import update

from app.db.models import PasswordReset, Role
from app.db.session import session_scope
from tests.integration.conftest import (
    PASSWORD,
    add_member,
    owner,
    requires_db,
    sign_in,
    stored_secret,
)

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
NEW_PASSWORD = "a brand new passphrase for this"


async def member_id(http: httpx.AsyncClient, username: str) -> str:
    return str(
        next(
            m["id"] for m in (await http.get("/api/v1/members")).json() if m["username"] == username
        )
    )


async def actions(http: httpx.AsyncClient) -> list[str]:
    return [e["action"] for e in (await http.get("/api/v1/audit?limit=200")).json()["items"]]


# --------------------------------------------------------------------------
# changing your own password
# --------------------------------------------------------------------------


async def test_changing_your_password_ends_your_other_sessions(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    async with new_browser() as laptop:
        assert (await sign_in(laptop, "owner-a", me["secret"])).status_code == 200

        wrong = await client.post(
            "/api/v1/auth/password",
            json={"current_password": "not it", "new_password": NEW_PASSWORD},
        )
        assert wrong.status_code == 400
        assert wrong.json()["error"]["param"] == "current_password"

        changed = await client.post(
            "/api/v1/auth/password",
            json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
        )
        assert changed.status_code == 204
        # This session goes on; the laptop's does not.
        assert (await client.get("/api/v1/auth/me")).status_code == 200
        assert (await laptop.get("/api/v1/auth/me")).status_code == 401

    assert "member.password_changed" in await actions(client)


async def test_a_weak_new_password_is_refused(client: httpx.AsyncClient, clean_db: None) -> None:
    await owner(client)
    response = await client.post(
        "/api/v1/auth/password", json={"current_password": PASSWORD, "new_password": "short"}
    )
    assert response.status_code == 400
    assert response.json()["error"]["param"] == "password"


# --------------------------------------------------------------------------
# resetting two-factor
# --------------------------------------------------------------------------


async def test_a_two_factor_reset_signs_the_member_out_and_forces_enrolment(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    # A Developer, enrolled like every role.
    await add_member(me["organization"]["id"], Role.DEVELOPER, "dev-a")
    async with new_browser() as dev:
        await sign_in(dev, "dev-a", await stored_secret("dev-a"))

        reset = await client.post(
            f"/api/v1/members/{await member_id(client, 'dev-a')}/two-factor/reset"
        )
        assert reset.status_code == 200
        assert reset.json()["totp_enabled"] is False
        assert (await dev.get("/api/v1/auth/me")).status_code == 401

        # Signs in with the password alone, then must enrol before anything else.
        assert (await sign_in(dev, "dev-a", await stored_secret("dev-a"))).status_code == 200
        assert (await dev.get("/api/v1/auth/me")).json()["totp_required"] is True
        blocked = await dev.get("/api/v1/applications")
        assert blocked.json()["error"]["code"] == "TOTP_ENROLMENT_REQUIRED"

    assert "member.totp_reset" in await actions(client)


async def test_only_an_owner_can_reset_an_owner_and_nobody_resets_themselves(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    secret = await add_member(me["organization"]["id"], Role.ADMIN, "admin-a")
    async with new_browser() as admin:
        await sign_in(admin, "admin-a", secret)
        owner_id = await member_id(admin, "owner-a")
        assert (await admin.post(f"/api/v1/members/{owner_id}/two-factor/reset")).status_code == 403
        assert (await admin.post(f"/api/v1/members/{owner_id}/password-reset")).status_code == 403
        own = await member_id(admin, "admin-a")
        assert (await admin.post(f"/api/v1/members/{own}/two-factor/reset")).status_code == 403


# --------------------------------------------------------------------------
# reset links
# --------------------------------------------------------------------------


async def issue(http: httpx.AsyncClient, username: str) -> str:
    response = await http.post(f"/api/v1/members/{await member_id(http, username)}/password-reset")
    assert response.status_code == 201, response.text
    expires = datetime.fromisoformat(response.json()["expires_at"])
    assert expires - datetime.now(UTC) <= timedelta(hours=1)
    return str(response.json()["token"])


async def test_a_reset_link_sets_a_new_password_once(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.DEVELOPER, "dev-a")
    async with new_browser() as dev:
        await sign_in(dev, "dev-a", await stored_secret("dev-a"))
        token = await issue(client, "dev-a")

        preview = await dev.post("/api/v1/auth/password-reset/preview", json={"token": token})
        assert preview.json()["username"] == "dev-a"

        done = await dev.post(
            "/api/v1/auth/password-reset/complete", json={"token": token, "password": NEW_PASSWORD}
        )
        assert done.status_code == 204
        # Every session ended, the old password no longer works, the new one does.
        assert (await dev.get("/api/v1/auth/me")).status_code == 401
        old = await dev.post("/api/v1/auth/login", json={"username": "dev-a", "password": PASSWORD})
        assert old.status_code == 401
        new = await dev.post(
            "/api/v1/auth/login", json={"username": "dev-a", "password": NEW_PASSWORD}
        )
        # The password is accepted; two-factor is untouched, so the code is next.
        assert new.json()["error"]["code"] == "TOTP_REQUIRED"

        again = await dev.post(
            "/api/v1/auth/password-reset/complete",
            json={"token": token, "password": NEW_PASSWORD + "x"},
        )
        assert again.status_code == 404

    found = await actions(client)
    assert "member.password_reset_issued" in found
    assert "member.password_reset" in found


async def test_a_newer_link_and_the_clock_both_retire_an_old_one(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    await add_member(me["organization"]["id"], Role.DEVELOPER, "dev-a")
    first = await issue(client, "dev-a")
    second = await issue(client, "dev-a")

    assert (
        await client.post("/api/v1/auth/password-reset/preview", json={"token": first})
    ).status_code == 404
    assert (
        await client.post("/api/v1/auth/password-reset/preview", json={"token": second})
    ).status_code == 200

    async with session_scope() as db:
        await db.execute(
            update(PasswordReset).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    assert (
        await client.post("/api/v1/auth/password-reset/preview", json={"token": second})
    ).status_code == 404
