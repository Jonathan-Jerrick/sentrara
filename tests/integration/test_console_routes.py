"""The console's route map (console/src/lib/routes.json) against the permission
table, role by role.

The sidebar is built from that file, so this checks two things: each role is
offered exactly the pages written out below from the PRD's permission table,
and every request those pages make answers 200 for a role that is offered the
page and 403 for one that is not. A page offered to a role that cannot load it,
or hidden from one that could, fails here.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from app.db.models import Role
from app.modules.identity.permissions import Permission, allows
from tests.integration.conftest import add_member, application, assign, requires_db, sign_in
from tests.integration.conftest import owner as sign_up_owner

pytestmark = [requires_db]

ROUTES = json.loads(
    (Path(__file__).resolve().parents[2] / "console" / "src" / "lib" / "routes.json").read_text()
)
OWN, ADM, DEV, SEC, PRI, SUP, VIE = (
    Role.OWNER,
    Role.ADMIN,
    Role.DEVELOPER,
    Role.SECURITY_ANALYST,
    Role.PRIVACY_OFFICER,
    Role.SUPPORT_AGENT,
    Role.VIEWER,
)
ALL = {OWN, ADM, DEV, SEC, PRI, SUP, VIE}

# From the PRD's permission table, written out rather than derived from the code.
ORGANIZATION = {
    "Setup checklist": {OWN, ADM},
    "Overview": ALL,
    "Activity": ALL,
    "Applications": {OWN, ADM, DEV, SEC},
    "Usage and savings": {OWN, ADM, VIE},
    "Organisation policies": {OWN, ADM, SEC, PRI},
    "Review queue": {OWN, ADM, SEC, PRI},
    "Detectors": {OWN, ADM, DEV, SEC},
    "Alerts and incidents": {OWN, ADM, SEC, PRI},
    "Webhooks": {OWN, ADM, DEV},
    # Support's "open on behalf" is done from the customer's page, not this queue.
    "Privacy": {OWN, PRI},
    "Audit log": {OWN, ADM, SEC, PRI},
    "Ledger": {OWN, ADM, SEC, PRI},
    "Reports": {OWN, ADM, PRI, VIE},
    "Members and security": {OWN, ADM},
    "Help and status": ALL,
}
APPLICATION = {
    "Overview": ALL,
    "Calls": ALL,
    "Customers": {OWN, ADM, SEC, PRI, SUP},
    "Policies": {OWN, ADM, SEC, PRI},
    "Sandbox": {OWN, ADM, SEC},
    "Connect": {OWN, ADM, DEV, SEC},
    "Settings": {OWN, ADM, DEV, SEC},
}


def offered(entries: list[dict[str, str]], role: Role) -> set[str]:
    return {e["label"] for e in entries if allows(role.value, Permission(e["permission"]))}


@pytest.mark.parametrize("role", list(Role), ids=lambda r: r.value)
def test_the_sidebar_offers_each_role_exactly_its_pages(role: Role) -> None:
    assert offered(ROUTES["organization"], role) == {
        label for label, roles in ORGANIZATION.items() if role in roles
    }
    assert offered(ROUTES["application"], role) == {
        label for label, roles in APPLICATION.items() if role in roles
    }


def test_every_page_in_the_map_is_in_the_table() -> None:
    assert {e["label"] for e in ROUTES["organization"]} == set(ORGANIZATION)
    assert {e["label"] for e in ROUTES["application"]} == set(APPLICATION)


@pytest.mark.asyncio
@pytest.mark.parametrize("role", list(Role), ids=lambda r: r.value)
async def test_each_page_loads_for_the_roles_offered_it_and_only_them(
    role: Role,
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Callable[..., httpx.AsyncClient],
) -> None:
    me = await sign_up_owner(client)
    app_id = await application(client)
    if role is Role.OWNER:
        http, close = client, False
    else:
        username = f"map-{role.value.replace('_', '-')}"
        secret = await add_member(me["organization"]["id"], role, username)
        if role is Role.SUPPORT_AGENT:
            await assign(client, username, app_id)
        http, close = new_browser(), True
        assert (await sign_in(http, username, secret)).status_code == 200

    pages = [
        (entry, role in table[entry["label"]])
        for table, entries in ((ORGANIZATION, ROUTES["organization"]),
                               (APPLICATION, ROUTES["application"]))
        for entry in entries
    ]  # fmt: skip
    # Pages share reads (the Sandbox lists policies too), so a request is
    # expected to be refused only when no page this role is offered makes it.
    needed = {endpoint for entry, may in pages if may for endpoint in entry["endpoints"]}
    wrong: list[str] = []
    try:
        for entry, _ in pages:
            for endpoint in entry["endpoints"]:
                answered = await http.get(endpoint.replace(":app", app_id))
                expected = 200 if endpoint in needed else 403
                if answered.status_code != expected:
                    wrong.append(f"{entry['label']} {endpoint}: {answered.status_code}")
    finally:
        if close:
            await http.aclose()
    assert wrong == [], f"{role.value}: {wrong}"
