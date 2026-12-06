"""Every role against every console route: allowed means not 403, denied means 403.

The expected roles per route are written out here rather than read from the
permission module, so a route wired to the wrong permission fails instead of
agreeing with itself.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

from app.db.models import Role
from tests.integration.conftest import (
    add_member,
    application,
    assign,
    owner,
    requires_db,
    sign_in,
    stored_secret,
)

pytestmark = [requires_db, pytest.mark.asyncio]

OWN, ADM, DEV, SEC, PRI, SUP, VIE = (
    Role.OWNER,
    Role.ADMIN,
    Role.DEVELOPER,
    Role.SECURITY_ANALYST,
    Role.PRIVACY_OFFICER,
    Role.SUPPORT_AGENT,
    Role.VIEWER,
)
EVERYONE = {OWN, ADM, DEV, SEC, PRI, SUP, VIE}
APP_READ = {OWN, ADM, DEV, SEC}
APP_WRITE = {OWN, ADM}
KEYS = {OWN, ADM, DEV}
POLICY_READ = {OWN, ADM, SEC, PRI}
POLICY_WRITE = {OWN, ADM, SEC}
# Support's dashboard cell is "Own application": the test assigns them to it.
DASHBOARDS = {OWN, ADM, DEV, SEC, PRI, SUP, VIE}
CUSTOMERS = {OWN, ADM, SEC, PRI, SUP}
SAVINGS = {OWN, ADM, VIE}
AUDIT = {OWN, ADM, SEC, PRI}
REVIEW = {OWN, ADM, SEC, PRI}
INVITE = {OWN, ADM}
MANAGE = {OWN}


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    allowed: set[Role]
    body: Callable[[Role, str], dict[str, Any]] | None = None


ROUTES = [
    Route("GET", "/api/v1/auth/sessions", EVERYONE),
    Route("GET", "/api/v1/organization", EVERYONE),
    Route("PATCH", "/api/v1/organization", MANAGE, lambda r, a: {"name": "Acme Lending"}),
    Route("GET", "/api/v1/members", INVITE),
    Route("POST", "/api/v1/invites", INVITE, lambda r, a: {"role": "viewer"}),
    Route("GET", "/api/v1/invites", INVITE),
    Route("PATCH", "/api/v1/members/{target}", MANAGE, lambda r, a: {"role": "viewer"}),
    Route("GET", "/api/v1/members/{target}/sessions", MANAGE),
    Route("GET", "/api/v1/members/{target}/applications", MANAGE),
    Route(
        "PUT",
        "/api/v1/members/{target}/applications",
        MANAGE,
        lambda r, a: {"application_ids": []},
    ),
    Route("GET", "/api/v1/applications", APP_READ),
    Route("POST", "/api/v1/applications", APP_WRITE, lambda r, a: {"name": f"App {r.value}"}),
    Route("GET", "/api/v1/applications/{app}", APP_READ),
    Route(
        "PATCH", "/api/v1/applications/{app}", APP_WRITE, lambda r, a: {"max_answer_tokens": 600}
    ),
    Route("GET", "/api/v1/applications/{app}/provider", APP_READ),
    Route("GET", "/api/v1/applications/{app}/keys", KEYS),
    Route("POST", "/api/v1/applications/{app}/keys", KEYS, lambda r, a: {"name": r.value}),
    Route("GET", "/api/v1/applications/{app}/calls", DASHBOARDS),
    Route("GET", "/api/v1/applications/{app}/usage", DASHBOARDS),
    Route("GET", "/api/v1/applications/{app}/metrics", DASHBOARDS),
    Route("GET", "/api/v1/applications/{app}/customers", CUSTOMERS),
    Route("GET", "/api/v1/applications/{app}/savings", SAVINGS),
    Route("GET", "/api/v1/savings", SAVINGS),
    Route("GET", "/api/v1/policies", POLICY_READ),
    Route("GET", "/api/v1/policies/templates", POLICY_READ),
    Route(
        "POST",
        "/api/v1/policies",
        POLICY_WRITE,
        lambda r, a: {
            "name": f"p-{r.value.replace('_', '-')}",
            "display_name": "Guard",
            "mode": "shadow",
            "definition": {"rules": []},
        },
    ),
    Route(
        "POST",
        "/api/v1/sandbox",
        POLICY_WRITE,
        lambda r, a: {"application_id": a, "text": "hello"},
    ),
    Route("GET", "/api/v1/review/items", REVIEW),
    Route("GET", "/api/v1/review/metrics", REVIEW),
    Route("GET", "/api/v1/ledger/verify", AUDIT),
    Route("GET", "/api/v1/audit", AUDIT),
    # the dashboard and organisation pages
    Route("GET", "/api/v1/dashboard?range=7d", DASHBOARDS),
    Route("GET", "/api/v1/dashboard?range=30d&application_id={app}", DASHBOARDS),
    Route("GET", "/api/v1/activity", DASHBOARDS),
    Route("GET", "/api/v1/usage?range=30d", SAVINGS),
    Route("GET", "/api/v1/detectors?range=7d", APP_READ),
    Route("GET", "/api/v1/status", EVERYONE),
    Route("GET", "/api/v1/setup", APP_WRITE),
    Route("GET", "/api/v1/applications/{app}/customers?sort=risk", CUSTOMERS),
    Route(
        "PUT",
        "/api/v1/organization/rupee-rate",
        MANAGE,
        lambda r, a: {"inr_per_usd": "84.5", "as_of": "2026-11-20"},
    ),
]


@pytest.mark.parametrize("role", list(Role), ids=lambda r: r.value)
async def test_each_role_reaches_exactly_its_routes(
    role: Role,
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Callable[..., httpx.AsyncClient],
) -> None:
    me = await owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    # Someone for the member routes to act on who is never the caller.
    await add_member(org, Role.VIEWER, "target")
    target = next(
        m["id"] for m in (await client.get("/api/v1/members")).json() if m["username"] == "target"
    )

    username = f"as-{role.value.replace('_', '-')}"
    if role is Role.OWNER:
        http, close = client, False
    else:
        secret = await add_member(org, role, username)
        if role is Role.SUPPORT_AGENT:
            await assign(client, username, app_id)
        http, close = new_browser(), True
        assert (await sign_in(http, username, secret)).status_code == 200

    wrong: list[str] = []
    try:
        for route in ROUTES:
            path = route.path.format(app=app_id, target=target)
            response = await http.request(
                route.method, path, json=route.body(role, app_id) if route.body else None
            )
            # Allowed means it worked, not merely "was not refused": a route
            # that fails validation for everyone would otherwise pass for all.
            if role in route.allowed:
                ok = response.is_success
            else:
                ok = (
                    response.status_code == 403
                    and response.json()["error"]["code"] == "INSUFFICIENT_SCOPE"
                )
            if not ok:
                wrong.append(f"{route.method} {route.path}: {response.status_code}")
    finally:
        if close:
            await http.aclose()

    assert wrong == [], f"{role.value} reached the wrong routes: {wrong}"


async def test_a_random_application_id_is_a_404_not_a_403(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    response = await client.get(f"/api/v1/applications/{uuid.uuid4()}")
    assert response.status_code == 404


async def test_an_unassigned_support_agent_gets_404_on_every_application_route(
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Callable[..., httpx.AsyncClient],
) -> None:
    """Not 403: an application the agent may not see looks like one that does not exist."""
    me = await owner(client)
    mine = await application(client, "Assigned")
    other = await application(client, "Not assigned")
    await add_member(me["organization"]["id"], Role.SUPPORT_AGENT, "agent")
    await assign(client, "agent", mine)

    async with new_browser() as agent:
        await sign_in(agent, "agent", await stored_secret("agent"))
        listed = [a["id"] for a in (await agent.get("/api/v1/auth/me")).json()["applications"]]
        assert listed == [mine]
        for path in ("calls", "usage", "metrics", "customers"):
            assert (await agent.get(f"/api/v1/applications/{mine}/{path}")).status_code == 200
            denied = await agent.get(f"/api/v1/applications/{other}/{path}")
            assert denied.status_code == 404, path
            assert denied.json()["error"]["code"] == "NOT_FOUND"

        # Unassigning takes effect on the next request.
        await assign(client, "agent")
        assert (await agent.get(f"/api/v1/applications/{mine}/calls")).status_code == 404


async def test_assignment_is_the_owners_and_audited(
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Callable[..., httpx.AsyncClient],
) -> None:
    me = await owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    await add_member(org, Role.SUPPORT_AGENT, "agent")
    agent_id = next(
        m["id"] for m in (await client.get("/api/v1/members")).json() if m["username"] == "agent"
    )
    url = f"/api/v1/members/{agent_id}/applications"

    # Another organisation's application, or a made-up one, is not assignable.
    unknown = await client.put(url, json={"application_ids": [str(uuid.uuid4())]})
    assert unknown.status_code == 404

    done = await client.put(url, json={"application_ids": [app_id]})
    assert done.status_code == 200
    assert [a["id"] for a in done.json()] == [app_id]

    # The Admin's cell is "Invite only".
    secret = await add_member(org, Role.ADMIN, "admin")
    async with new_browser() as admin:
        await sign_in(admin, "admin", secret)
        assert (await admin.put(url, json={"application_ids": []})).status_code == 403

    await add_member(org, Role.DEVELOPER, "dev")
    async with new_browser() as developer:
        await sign_in(developer, "dev", await stored_secret("dev"))
        assert (await developer.put(url, json={"application_ids": []})).status_code == 403

    events = (await client.get("/api/v1/audit")).json()["items"]
    assigned = [e for e in events if e["action"] == "member.applications_assigned"]
    assert assigned
    assert assigned[0]["after"]["application_ids"] == [app_id]
