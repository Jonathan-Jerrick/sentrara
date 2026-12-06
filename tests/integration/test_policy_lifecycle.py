"""The policy lifecycle: draft, shadow, awaiting approval, enforce, off.

Four eyes: nobody enforces a revision they wrote, unless they are the
organisation's only active Owner or Admin, which the record marks "single
approver". Editing or restoring an enforcing policy never stops the approved
revision acting.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.db.models import Role
from tests.integration.conftest import (
    add_member,
    application,
    drain,
    owner,
    requires_db,
    sign_in,
)
from tests.integration.test_refusals_and_savings import ask, live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
BLOCK_ALL = {"rules": [{"id": "stop", "action": "block", "when": {"type": "always"}}]}
ALLOW_ALL: dict[str, Any] = {"rules": []}


async def create(
    http: httpx.AsyncClient, definition: dict[str, Any] | None = None, **body: Any
) -> dict[str, Any]:
    created = await http.post(
        "/api/v1/policies",
        json={
            "name": "guard",
            "display_name": "Guard",
            "definition": definition or BLOCK_ALL,
            **body,
        },
    )
    assert created.status_code == 201, created.text
    result: dict[str, Any] = created.json()
    return result


async def act(http: httpx.AsyncClient, policy_id: str, action: str, **body: Any) -> httpx.Response:
    if action == "approve" and "version" not in body:
        # As the console does: approve the revision on screen, read just now.
        shown = await http.get(f"/api/v1/policies/{policy_id}")
        body["version"] = shown.json()["version"] if shown.status_code == 200 else 1
    return await http.post(f"/api/v1/policies/{policy_id}/{action}", json=body)


async def second(org: str, browser: Browser, role: Role, username: str) -> httpx.AsyncClient:
    secret = await add_member(org, role, username)
    http = browser()
    assert (await sign_in(http, username, secret)).status_code == 200
    return http


async def test_the_one_click_path_to_enforce_is_gone(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    refused = await client.post(
        "/api/v1/policies",
        json={"name": "g", "display_name": "G", "mode": "enforce", "definition": BLOCK_ALL},
    )
    assert refused.status_code == 422
    policy = await create(client)
    patched = await client.patch(
        f"/api/v1/policies/{policy['id']}", json={"version": 1, "mode": "enforce"}
    )
    assert patched.status_code == 422
    assert (await client.get(f"/api/v1/policies/{policy['id']}")).json()["mode"] == "shadow"


async def test_a_single_admin_organisation_approves_its_own_policy_marked_single_approver(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    """A founder who signs up alone can turn protection on: while they are the
    only active Owner or Admin they approve their own revision, and the record
    says so. A second Admin joining ends it for the next approval; what already
    enforces stays."""
    me = await owner(client)
    org = me["organization"]["id"]
    policy = await create(client)
    requested = await act(client, policy["id"], "request-approval")
    assert requested.status_code == 200
    assert requested.json()["can_approve"] is True
    assert requested.json()["approves_as_single"] is True

    approved = await act(client, policy["id"], "approve", note="alone for now")
    assert approved.status_code == 200, approved.text
    body = approved.json()
    assert (body["mode"], body["enforced_version"], body["approved_single"]) == ("enforce", 1, True)
    history = (await client.get(f"/api/v1/policies/{policy['id']}/revisions")).json()
    assert history[0]["single_approver"] is True
    events = (await client.get("/api/v1/audit", params={"action": "policy.approved"})).json()
    assert events["items"][0]["after"]["single_approver"] is True

    # A second Admin joins: four eyes again for the next revision.
    admin = await second(org, new_browser, Role.ADMIN, "admin-2")
    try:
        edited = await client.patch(
            f"/api/v1/policies/{policy['id']}",
            json={"version": 1, "definition": ALLOW_ALL, "note": "loosen"},
        )
        assert edited.status_code == 200
        waiting = await act(client, policy["id"], "request-approval")
        assert waiting.json()["can_approve"] is False
        assert "another Admin or Owner" in waiting.json()["approval_blocker"]
        own = await act(client, policy["id"], "approve")
        assert own.status_code == 403
        # The revision already approved keeps enforcing meanwhile.
        current = (await client.get(f"/api/v1/policies/{policy['id']}")).json()
        assert (current["enforced_version"], current["approved_single"]) == (1, True)
        other = await act(admin, policy["id"], "approve")
        assert other.status_code == 200
        assert other.json()["approved_single"] is False
        history = (await client.get(f"/api/v1/policies/{policy['id']}/revisions")).json()
        assert [(r["version"], r["single_approver"]) for r in history] == [(2, False), (1, True)]
    finally:
        await admin.aclose()


async def test_an_analyst_or_developer_never_approves_as_single_approver(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    """Being alone with the Owner does not make an analyst an approver."""
    me = await owner(client)
    org = me["organization"]["id"]
    analyst = await second(org, new_browser, Role.SECURITY_ANALYST, "analyst-s")
    developer = await second(org, new_browser, Role.DEVELOPER, "dev-s")
    try:
        policy = await create(analyst)
        waiting = await act(analyst, policy["id"], "request-approval")
        assert waiting.json()["can_approve"] is False
        assert waiting.json()["approves_as_single"] is False
        refused = await act(analyst, policy["id"], "approve")
        assert refused.status_code == 403
        assert (await act(developer, policy["id"], "approve")).status_code == 403
        # The only Owner is not its author: an ordinary approval, not a single one.
        approved = await act(client, policy["id"], "approve")
        assert approved.status_code == 200
        assert approved.json()["approved_single"] is False
    finally:
        await analyst.aclose()
        await developer.aclose()


async def test_only_an_admin_or_owner_who_did_not_write_it_can_approve(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    org = me["organization"]["id"]
    analyst = await second(org, new_browser, Role.SECURITY_ANALYST, "analyst")
    admin = await second(org, new_browser, Role.ADMIN, "admin")
    try:
        # The analyst writes and asks; an analyst never approves.
        policy = await create(analyst)
        assert (await act(analyst, policy["id"], "request-approval")).status_code == 200
        refused = await act(analyst, policy["id"], "approve")
        assert refused.status_code == 403
        assert refused.json()["error"]["code"] == "INSUFFICIENT_SCOPE"

        approved = await act(admin, policy["id"], "approve", note="checked the preview")
        assert approved.status_code == 200, approved.text
        body = approved.json()
        assert body["mode"] == "enforce"
        assert body["enforced_version"] == 1
        assert body["approved_by"] == "admin"

        # The admin's own revision needs someone else.
        edited = await admin.patch(
            f"/api/v1/policies/{policy['id']}",
            json={"version": 1, "definition": ALLOW_ALL, "note": "loosen"},
        )
        assert edited.status_code == 200
        assert (await act(admin, policy["id"], "request-approval")).status_code == 200
        own = await act(admin, policy["id"], "approve")
        assert own.status_code == 403
        assert "another Admin or Owner" in own.json()["error"]["message"]
        assert (await act(client, policy["id"], "approve")).status_code == 200

        history = (await client.get(f"/api/v1/policies/{policy['id']}/revisions")).json()
        assert [(r["version"], r["author"], r["approved_by"]) for r in history] == [
            (2, "admin", "owner-a"),
            (1, "analyst", "admin"),
        ]
        assert history[1]["approval_note"] == "checked the preview"
        assert history[0]["enforcing"] is True

        # Turning off is an Admin's or Owner's.
        assert (await act(analyst, policy["id"], "off")).status_code == 403
        off = await act(admin, policy["id"], "off")
        assert off.status_code == 200
        assert off.json()["mode"] == "off"
        assert off.json()["enforced_version"] is None
    finally:
        await analyst.aclose()
        await admin.aclose()

    audit = (await client.get("/api/v1/audit", params={"limit": 100})).json()
    actions = {e["action"] for e in audit["items"]}
    assert {
        "policy.created",
        "policy.approval_requested",
        "policy.approved",
        "policy.updated",
        "policy.turned_off",
    } <= actions


async def test_editing_an_enforcing_policy_keeps_the_approved_revision_live(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser, mock_provider: None
) -> None:
    me = await owner(client)
    admin = await second(me["organization"]["id"], new_browser, Role.ADMIN, "admin")
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    try:
        policy = await create(client, application_id=app_id)
        await act(client, policy["id"], "request-approval")
        assert (await act(admin, policy["id"], "approve")).status_code == 200
        assert (await ask(client, key)).status_code == 403

        # A saved edit that would allow everything runs in shadow only.
        edited = await client.patch(
            f"/api/v1/policies/{policy['id']}", json={"version": 1, "definition": ALLOW_ALL}
        )
        assert edited.json()["mode"] == "shadow"
        assert edited.json()["version"] == 2
        assert edited.json()["enforced_version"] == 1
        blocked = await ask(client, key)
        assert blocked.status_code == 403

        records = await drain()
        detail = records[-1]["signals"]["policies"]
        assert detail["guard"]["mode"] == "enforce"
        assert detail["guard@v2"]["mode"] == "shadow"

        # Restoring version 1 is a new revision that needs approval again.
        restored = await act(client, policy["id"], "revisions/1/restore")
        assert restored.status_code == 200
        assert restored.json()["version"] == 3
        assert restored.json()["mode"] == "shadow"
        assert restored.json()["enforced_version"] == 1
        await act(client, policy["id"], "request-approval")
        assert (await act(admin, policy["id"], "approve")).json()["enforced_version"] == 3

        # Approving the loosened rules is what stops the blocking.
        loosened = await client.patch(
            f"/api/v1/policies/{policy['id']}", json={"version": 3, "definition": ALLOW_ALL}
        )
        assert loosened.status_code == 200, loosened.text
        await act(client, policy["id"], "request-approval")
        assert (await act(admin, policy["id"], "approve")).status_code == 200
        assert (await ask(client, key)).status_code == 200
    finally:
        await admin.aclose()


async def test_a_locked_organisation_policy_is_changed_only_at_organisation_level(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    app_id = await application(client)
    analyst = await second(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "analyst")
    try:
        # Locking is an Admin's or Owner's, and only for organisation policies.
        refused = await analyst.post(
            "/api/v1/policies",
            json={"name": "x", "display_name": "X", "definition": BLOCK_ALL, "locked": True},
        )
        assert refused.status_code == 403
        app_locked = await client.post(
            "/api/v1/policies",
            json={
                "name": "y",
                "display_name": "Y",
                "definition": BLOCK_ALL,
                "locked": True,
                "application_id": app_id,
            },
        )
        assert app_locked.status_code == 400

        policy = await create(client, locked=True)
        path = f"/api/v1/policies/{policy['id']}"
        assert (
            await analyst.patch(path, json={"version": 1, "definition": ALLOW_ALL})
        ).status_code == 403
        assert (await act(analyst, policy["id"], "state", to="draft")).status_code == 403

        from_app = {"from_application": app_id}
        assert (
            await client.patch(path, params=from_app, json={"version": 1, "definition": ALLOW_ALL})
        ).status_code == 403
        assert (await client.post(f"{path}/off", params=from_app, json={})).status_code == 403
        assert (await client.delete(path, params=from_app)).status_code == 403

        changed = await client.patch(path, json={"version": 1, "display_name": "Guard, org-wide"})
        assert changed.status_code == 200
        assert changed.json()["locked"] is True
        assert (await client.post(f"{path}/off", json={})).status_code == 200
    finally:
        await analyst.aclose()


async def test_draft_and_shadow_moves_and_what_runs(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    policy = await create(client, mode="draft", application_id=app_id)
    assert policy["mode"] == "draft"

    assert (await ask(client, key)).status_code == 200
    records = await drain()
    assert "guard" not in records[-1]["signals"].get("policies", {})

    moved = await act(client, policy["id"], "state", to="shadow")
    assert moved.json()["mode"] == "shadow"
    assert (await ask(client, key)).status_code == 200
    records = await drain()
    assert records[-1]["signals"]["policies"]["guard"]["mode"] == "shadow"
    assert records[-1]["shadow_outcome"] == "blocked"


async def test_an_approval_names_the_revision_the_approver_saw(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    admin = await second(me["organization"]["id"], new_browser, Role.ADMIN, "admin")
    try:
        policy = await create(client)
        assert (await act(client, policy["id"], "request-approval")).status_code == 200
        # The author saves another revision while the Admin reads the first.
        changed = await client.patch(
            f"/api/v1/policies/{policy['id']}", json={"version": 1, "definition": ALLOW_ALL}
        )
        assert changed.status_code == 200, changed.text
        assert changed.json()["version"] == policy["version"] + 1

        stale = await act(admin, policy["id"], "approve", version=policy["version"])
        assert stale.status_code == 409
        assert "changed since you opened it" in stale.json()["error"]["message"]
        assert (await client.get(f"/api/v1/policies/{policy['id']}")).json()["mode"] != "enforce"
    finally:
        await admin.aclose()


async def test_a_save_made_against_an_older_revision_is_refused_and_changes_nothing(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    analyst = await second(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "an-a")
    try:
        policy = await create(client)
        # Both open version 1; the analyst saves first.
        first = await analyst.patch(
            f"/api/v1/policies/{policy['id']}",
            json={"version": 1, "definition": ALLOW_ALL, "note": "analyst"},
        )
        assert first.status_code == 200
        assert first.json()["version"] == 2

        stale = await client.patch(
            f"/api/v1/policies/{policy['id']}",
            json={"version": 1, "display_name": "Owner's name", "definition": BLOCK_ALL},
        )
        assert stale.status_code == 409
        assert "version 2" in stale.json()["error"]["message"]
        current = (await client.get(f"/api/v1/policies/{policy['id']}")).json()
        assert (current["version"], current["display_name"]) == (2, "Guard")
        assert current["definition"] == ALLOW_ALL

        # Saved against the revision now shown, it goes through.
        retried = await client.patch(
            f"/api/v1/policies/{policy['id']}", json={"version": 2, "definition": BLOCK_ALL}
        )
        assert retried.status_code == 200
        assert retried.json()["version"] == 3
        missing = await client.patch(
            f"/api/v1/policies/{policy['id']}", json={"definition": ALLOW_ALL}
        )
        assert missing.status_code == 422
    finally:
        await analyst.aclose()
