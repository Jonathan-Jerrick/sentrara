"""Operator recovery of an Owner without email, a
gateway restart reported by the watchdog and status, a year of metadata by
default, and each application's own key rate limit."""

from __future__ import annotations

import asyncio
import os
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.db.models import AuditEvent, Incident, Member, MemberSession, Organization, Role
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.main import create_app
from app.modules.status import restarts, watchdog
from app.ops import INCIDENT_TITLE, RecoveryRefused, recover_owner
from tests.integration.conftest import add_member, application, mint, owner, requires_db, sign_in

pytestmark = [requires_db, pytest.mark.asyncio]

ROOT = Path(__file__).resolve().parents[2]


# --------------------------------------------------------------------------
# operator recovery
# --------------------------------------------------------------------------


async def test_the_operator_recovers_an_owner_from_the_server(
    client: httpx.AsyncClient, clean_db: None, new_browser: object
) -> None:
    me = await owner(client)
    org_id = uuid.UUID(me["organization"]["id"])
    async with session_scope() as db:
        slug = (await db.get(Organization, org_id)).slug  # type: ignore[union-attr]
    # Another Admin, who must see that it happened.
    await add_member(str(org_id), Role.ADMIN, "admin-x")

    done = await recover_owner(slug, "owner-a", "Identity checked on a video call", "TICKET-42")
    assert "/reset#" in done.link
    assert 29 * 60 < (done.expires_at.timestamp() - time.time()) <= 30 * 60

    async with session_scope() as db:
        member = (await db.execute(select(Member).where(Member.username == "owner-a"))).scalar_one()
        live = (
            await db.execute(
                select(MemberSession).where(
                    MemberSession.member_id == member.id, MemberSession.revoked_at.is_(None)
                )
            )
        ).all()
        event = (
            await db.execute(
                select(AuditEvent).where(AuditEvent.action == "operator.owner_recovered")
            )
        ).scalar_one()
        incident = (
            await db.execute(select(Incident).where(Incident.organization_id == org_id))
        ).scalar_one()
    assert member.totp_enabled is False
    assert member.totp_enforced is True
    assert live == []
    assert event.organization_id == org_id
    assert event.member_id is None
    assert event.after is not None
    assert (event.after["reason"], event.after["reference"]) == (
        "Identity checked on a video call",
        "TICKET-42",
    )
    assert (incident.kind, incident.title, incident.status) == ("security", INCIDENT_TITLE, "open")
    # The old session is over; the link sets a new password once.
    assert (await client.get("/api/v1/auth/me")).status_code == 401
    token = done.link.split("#", 1)[1]
    fresh = new_browser()  # type: ignore[operator]
    await fresh.get("/api/v1/auth/me")
    reset = await fresh.post(
        "/api/v1/auth/password-reset/complete",
        json={"token": token, "password": "a brand new long passphrase"},
    )
    assert reset.status_code in (200, 204), reset.text
    again = await fresh.post(
        "/api/v1/auth/password-reset/complete",
        json={"token": token, "password": "another brand new passphrase"},
    )
    assert again.status_code >= 400


async def test_operator_recovery_refuses_what_it_cannot_verify(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    org_id = uuid.UUID(me["organization"]["id"])
    async with session_scope() as db:
        slug = (await db.get(Organization, org_id)).slug  # type: ignore[union-attr]
    await add_member(str(org_id), Role.ADMIN, "not-owner")
    for organization, username, reason, reference in (
        ("no-such-org", "owner-a", "checked", "T-1"),
        (slug, "nobody", "checked", "T-1"),
        (slug, "not-owner", "checked", "T-1"),
        (slug, "owner-a", "", "T-1"),
        (slug, "owner-a", "checked", ""),
    ):
        with pytest.raises(RecoveryRefused):
            await recover_owner(organization, username, reason, reference)
    async with session_scope() as db:
        assert (await db.execute(select(Incident))).all() == []


async def test_recovery_has_no_web_route_and_runs_as_a_command(clean_db: None) -> None:
    paths = [getattr(route, "path", "") for route in create_app().routes]
    assert not [p for p in paths if "recover" in p or "/ops" in p]
    run = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "app.ops", "recover-owner", "--organization", "missing",
        "--username", "x", "--reason", "checked id", "--reference", "T-9",
        cwd=ROOT, env=os.environ.copy(),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )  # fmt: skip
    _, err = await asyncio.wait_for(run.communicate(), timeout=60)
    assert run.returncode == 2
    assert b"refused" in err


# --------------------------------------------------------------------------
# a gateway restart
# --------------------------------------------------------------------------


async def test_a_gateway_process_that_died_is_reported_as_a_restart(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    redis = redis_client(Purpose.RATELIMIT)
    await redis.delete(restarts.PROCESSES, restarts.RESTARTS, watchdog.LOCK)
    # A process that beat a minute ago and then stopped: killed at its memory limit.
    await redis.zadd(restarts.PROCESSES, {"4242-dead": time.time() - 60})
    await restarts.beat()
    try:
        watch = watchdog.Watchdog()
        state = await watch.tick()
        assert state is not None
        assert state.restarts == 1
        async with session_scope() as db:
            titles = {
                i.title: i.status for i in (await db.execute(select(Incident))).scalars().all()
            }
        assert titles["Gateway restarted unexpectedly"] == "open"
        public = await client.get("/status")
        assert public.json().get("notice") == "restarted"
        status = (await client.get("/api/v1/status")).json()["gateway"]
        assert status["unexpected_restarts_24h"] == 1
        assert status["last_unexpected_restart_at"]
        # A clean stop is not a restart.
        await restarts.leave()
        assert await restarts.sweep() == 0
    finally:
        await redis.delete(restarts.PROCESSES, restarts.RESTARTS, watchdog.LOCK)


# --------------------------------------------------------------------------
# retention
# --------------------------------------------------------------------------


async def test_a_new_organisation_keeps_metadata_a_year(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    async with session_scope() as db:
        org = await db.get(Organization, uuid.UUID(me["organization"]["id"]))
    assert org is not None
    assert (org.retention_days, org.training_retention_days) == (365, 180)


# --------------------------------------------------------------------------
# the key rate limit, per application
# --------------------------------------------------------------------------


async def test_each_application_sets_its_own_key_rate_limit(
    fresh_minute: None, client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    settings = get_settings()
    shown = (await client.get(f"/api/v1/applications/{app_id}")).json()
    assert shown["key_rate_limit_rpm"] == settings.default_rate_limit_rpm
    assert shown["max_key_rate_limit_rpm"] == settings.max_rate_limit_rpm
    over = await client.patch(
        f"/api/v1/applications/{app_id}",
        json={"key_rate_limit_rpm": settings.max_rate_limit_rpm + 1},
    )
    assert over.status_code == 400
    patched = await client.patch(f"/api/v1/applications/{app_id}", json={"key_rate_limit_rpm": 2})
    assert patched.json()["key_rate_limit_rpm"] == 2
    key = (await mint(client, app_id, mode="test"))["api_key"]
    redis = redis_client(Purpose.RATELIMIT)
    async for counter in redis.scan_iter(match="rl:*"):
        await redis.delete(counter)
    codes = []
    for i in range(3):
        response = await client.post(
            "/v1/chat/completions",
            headers={"authorization": f"Bearer {key}", "x-sentrara-user": f"c{i}"},
            json={"model": "x", "messages": [{"role": "user", "content": "hi"}]},
        )
        codes.append(response.status_code)
    assert codes == [200, 200, 429]


async def test_the_review_queue_lives_at_its_real_path(
    client: httpx.AsyncClient, clean_db: None, new_browser: object
) -> None:
    """The console's API reference names `/api/v1/review/items`; `/api/v1/review`
    alone is not a route."""
    me = await owner(client)
    secret = await add_member(me["organization"]["id"], Role.SECURITY_ANALYST, "sa")
    analyst = new_browser()  # type: ignore[operator]
    assert (await sign_in(analyst, "sa", secret)).status_code == 200
    assert (await analyst.get("/api/v1/review/items")).status_code == 200
    assert (await analyst.get("/api/v1/review")).status_code == 404
