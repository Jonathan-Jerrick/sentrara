"""Policy routes' refusals and less-travelled paths: scoping to an application,
names, locks, stale and wrong states, restoring, deleting, history, and the
preview and impact replays over stored calls."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select, update

from app.db.models import AuditEvent, CallRecord, Role
from app.db.session import session_scope
from tests.integration.conftest import application, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_operations import calls
from tests.integration.test_policy_lifecycle import ALLOW_ALL, BLOCK_ALL, act, create, second

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
FLAG_RISKY = {
    "rules": [
        {
            "id": "risky",
            "action": "flag",
            "when": {"type": "metric", "metric": "risk_score", "op": "gte", "value": 0.5},
        }
    ]
}
TOPICAL = {
    "rules": [
        {
            "id": "off-topic",
            "action": "flag",
            "when": {"type": "signal", "signal": "topic.off_topic", "where": "prompt"},
        }
    ]
}


async def audited(action: str) -> list[AuditEvent]:
    async with session_scope() as db:
        return list(
            (await db.execute(select(AuditEvent).where(AuditEvent.action == action))).scalars()
        )


async def other_organisation(new_browser: Browser) -> httpx.AsyncClient:
    http = new_browser()
    await sign_up_owner(http, organization="Other Co", username="owner-b")
    return http


async def test_listing_by_application_refuses_another_organisations_application(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await sign_up_owner(client)
    mine = await application(client, "Mine")
    org_wide = await create(client)
    scoped = await create(client, name="scoped", application_id=mine)
    other = await other_organisation(new_browser)
    theirs = await application(other, "Theirs")

    listed = await client.get("/api/v1/policies", params={"application_id": mine})
    assert {p["id"] for p in listed.json()} == {org_wide["id"], scoped["id"]}
    only_org = await client.get("/api/v1/policies", params={"organisation_only": True})
    assert [p["id"] for p in only_org.json()] == [org_wide["id"]]
    refused = await client.get("/api/v1/policies", params={"application_id": theirs})
    assert refused.status_code == 404
    assert refused.json()["error"]["param"] == "application_id"
    assert (
        await client.post(
            "/api/v1/policies",
            json={
                "name": "x",
                "display_name": "X",
                "definition": BLOCK_ALL,
                "application_id": theirs,
            },
        )
    ).status_code == 404


async def test_a_policy_name_is_unique_within_the_organisation(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    await create(client)
    clash = await client.post(
        "/api/v1/policies", json={"name": "guard", "display_name": "Again", "definition": BLOCK_ALL}
    )
    assert clash.status_code == 409
    assert clash.json()["error"]["param"] == "name"
    assert len((await client.get("/api/v1/policies")).json()) == 1


async def test_another_organisations_policy_is_not_found_for_every_action(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await sign_up_owner(client)
    policy = await create(client)
    other = await other_organisation(new_browser)
    path = f"/api/v1/policies/{policy['id']}"
    for response in (
        await other.get(path),
        await other.patch(path, json={"version": 1, "display_name": "Mine now"}),
        await act(other, policy["id"], "state", to="draft"),
        await act(other, policy["id"], "request-approval"),
        await act(other, policy["id"], "approve", version=1),
        await act(other, policy["id"], "off"),
        await other.post(f"{path}/revisions/1/restore", json={}),
        await other.delete(path),
        await other.get(f"{path}/revisions"),
        await other.get(f"{path}/impact"),
    ):
        assert response.status_code == 404
    assert (await client.get(path)).json()["display_name"] == "Guard"


async def test_locking_is_for_organisation_policies_and_for_admins_or_owners(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    app_id = await application(client)
    scoped = await create(client, name="scoped", application_id=app_id)
    org_wide = await create(client)
    analyst = await second(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "an-1")

    on_app = await client.patch(
        f"/api/v1/policies/{scoped['id']}", json={"version": 1, "locked": True}
    )
    assert on_app.status_code == 400
    by_analyst = await analyst.patch(
        f"/api/v1/policies/{org_wide['id']}", json={"version": 1, "locked": True}
    )
    assert by_analyst.status_code == 403

    locked = await client.patch(
        f"/api/v1/policies/{org_wide['id']}", json={"version": 1, "locked": True}
    )
    assert locked.status_code == 200
    assert locked.json()["locked"] is True
    (event,) = await audited("policy.updated")
    assert event.before is not None
    assert event.before["locked"] is False


async def test_saving_nothing_new_writes_no_revision_and_no_audit(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    policy = await create(client)
    same = await client.patch(
        f"/api/v1/policies/{policy['id']}",
        json={"version": 1, "display_name": "Guard", "definition": BLOCK_ALL},
    )
    assert same.status_code == 200
    assert same.json()["version"] == 1
    assert await audited("policy.updated") == []
    history = (await client.get(f"/api/v1/policies/{policy['id']}/revisions")).json()
    assert [r["version"] for r in history] == [1]


async def test_a_new_rule_set_on_a_turned_off_policy_starts_again_as_a_draft(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    policy = await create(client)
    assert (await act(client, policy["id"], "off")).json()["mode"] == "off"
    saved = await client.patch(
        f"/api/v1/policies/{policy['id']}",
        json={"version": 1, "definition": ALLOW_ALL, "note": "relaxed"},
    )
    assert saved.json()["mode"] == "draft"
    assert saved.json()["version"] == 2
    (event,) = await audited("policy.updated")
    assert event.after is not None
    assert event.after["note"] == "relaxed"


async def test_moves_refuse_an_enforcing_revision_and_off_is_an_admins_to_undo(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    analyst = await second(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "an-2")
    policy = await create(client)
    await act(client, policy["id"], "request-approval")
    assert (await act(client, policy["id"], "approve")).json()["mode"] == "enforce"

    assert (await act(client, policy["id"], "state", to="draft")).status_code == 409
    assert (await act(client, policy["id"], "request-approval")).status_code == 409

    assert (await act(client, policy["id"], "off")).status_code == 200
    assert (await act(analyst, policy["id"], "state", to="shadow")).status_code == 403
    back = await act(client, policy["id"], "state", to="shadow", note="trying again")
    assert back.json()["mode"] == "shadow"
    assert back.json()["enforced_version"] is None
    (moved,) = await audited("policy.moved_to_shadow")
    assert moved.before is not None
    assert moved.before["mode"] == "off"


async def test_approving_refuses_a_stale_version_and_a_policy_not_waiting(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    policy = await create(client)
    not_waiting = await act(client, policy["id"], "approve", version=1)
    assert not_waiting.status_code == 409
    assert "Nothing is waiting" in not_waiting.json()["error"]["message"]

    await act(client, policy["id"], "request-approval")
    stale = await act(client, policy["id"], "approve", version=7)
    assert stale.status_code == 409
    assert "changed since you opened it" in stale.json()["error"]["message"]
    assert (await client.get(f"/api/v1/policies/{policy['id']}")).json()["mode"] == (
        "awaiting_approval"
    )


async def test_restoring_an_old_revision_makes_a_new_shadow_revision_with_its_rules(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    policy = await create(client)
    await client.patch(
        f"/api/v1/policies/{policy['id']}", json={"version": 1, "definition": ALLOW_ALL}
    )
    path = f"/api/v1/policies/{policy['id']}/revisions"

    assert (await client.post(f"{path}/9/restore", json={})).status_code == 404
    assert (await client.post(f"{path}/0/restore", json={})).status_code == 422
    restored = await client.post(f"{path}/1/restore", json={})
    assert restored.status_code == 200
    body = restored.json()
    assert (body["version"], body["mode"]) == (3, "shadow")
    assert [(r["id"], r["action"]) for r in body["definition"]["rules"]] == [("stop", "block")]
    history = (await client.get(path)).json()
    assert [r["version"] for r in history] == [3, 2, 1]
    assert history[0]["note"] == "restored from version 1"
    assert history[0]["author"] == "owner-a"


async def test_history_names_the_approver_and_marks_the_enforcing_revision(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    policy = await create(client)
    await act(client, policy["id"], "request-approval")
    await act(client, policy["id"], "approve", note="looks right")
    (revision,) = (await client.get(f"/api/v1/policies/{policy['id']}/revisions")).json()
    assert revision["approved_by"] == "owner-a"
    assert revision["approval_note"] == "looks right"
    assert revision["single_approver"] is True
    assert revision["enforcing"] is True
    shown = (await client.get(f"/api/v1/policies/{policy['id']}")).json()
    assert shown["approved_by"] == "owner-a"
    assert shown["approved_single"] is True


async def test_deleting_a_policy_removes_it_and_is_audited_with_its_last_state(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    analyst = await second(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "an-3")
    policy = await create(client)
    refused = await analyst.delete(f"/api/v1/policies/{policy['id']}")
    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "INSUFFICIENT_SCOPE"

    assert (await client.delete(f"/api/v1/policies/{policy['id']}")).status_code == 204
    assert (await client.get(f"/api/v1/policies/{policy['id']}")).status_code == 404
    (event,) = await audited("policy.deleted")
    assert event.before is not None
    assert event.before["display_name"] == "Guard"


async def test_a_topic_rule_names_the_applications_with_no_topics(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    bare = await application(client, "Bare")
    org_wide = await create(client, TOPICAL, name="topics")
    assert org_wide["topics_missing"] == [{"application_id": bare, "name": "Bare"}]
    scoped = await create(client, TOPICAL, name="topics-app", application_id=bare)
    assert scoped["topics_missing"] == [{"application_id": bare, "name": "Bare"}]
    plain = await create(client, FLAG_RISKY, name="plain")
    assert plain["topics_missing"] == []


async def test_the_templates_are_starter_definitions(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    templates = (await client.get("/api/v1/policies/templates")).json()
    assert templates
    assert all("definition" in t for t in templates)


# --------------------------------------------------------------------------
# replays over stored calls
# --------------------------------------------------------------------------


async def risky_and_calm(organization: str, app_id: str) -> None:
    now = datetime.now(UTC)
    await calls(
        organization,
        app_id,
        [(now - timedelta(minutes=i + 1), f"c{i}", "allowed") for i in range(4)],
    )
    async with session_scope() as db:
        rows = (
            (await db.execute(select(CallRecord.call_id).order_by(CallRecord.created_at)))
            .scalars()
            .all()
        )
        await db.execute(
            update(CallRecord).where(CallRecord.call_id.in_(rows[:3])).values(risk_score=0.9)
        )


async def test_a_preview_counts_what_each_rule_would_have_done(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    organization = me["organization"]["id"]
    app_id = await application(client)
    await risky_and_calm(organization, app_id)
    definition = {
        "rules": [
            {
                "id": "block-risky",
                "action": "block",
                "when": {"type": "metric", "metric": "risk_score", "op": "gte", "value": 0.5},
            }
        ]
    }
    preview = await client.post(
        "/api/v1/policies/preview",
        json={"definition": definition, "days": 7, "application_id": app_id},
    )
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert (body["examined"], body["would_block"], body["would_flag"], body["unaffected"]) == (
        4,
        3,
        0,
        1,
    )
    assert body["truncated"] is False
    assert body["by_rule"] == [
        {"rule_id": "block-risky", "action": "block", "calls": 3, "share": 0.75}
    ]
    assert len(body["samples"]) == 3
    assert {s["matched"][0] for s in body["samples"]} == {"block-risky"}

    flagged = await client.post("/api/v1/policies/preview", json={"definition": FLAG_RISKY})
    assert flagged.json()["would_flag"] == 3

    other = await other_organisation(new_browser)
    theirs = await other.post(
        "/api/v1/policies/preview", json={"definition": FLAG_RISKY, "application_id": app_id}
    )
    assert theirs.status_code == 404
    nothing = await other.post("/api/v1/policies/preview", json={"definition": FLAG_RISKY})
    assert nothing.json()["examined"] == 0
    assert nothing.json()["by_rule"] == []


async def test_a_preview_window_is_bounded(client: httpx.AsyncClient, clean_db: None) -> None:
    await sign_up_owner(client)
    for days in (0, 91):
        refused = await client.post(
            "/api/v1/policies/preview", json={"definition": FLAG_RISKY, "days": days}
        )
        assert refused.status_code == 422


async def test_impact_counts_the_policys_recorded_decisions(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    app_id = await application(client)
    policy = await create(client, FLAG_RISKY)
    await risky_and_calm(me["organization"]["id"], app_id)
    async with session_scope() as db:
        rows = (
            (await db.execute(select(CallRecord.call_id).order_by(CallRecord.created_at)))
            .scalars()
            .all()
        )
        await db.execute(
            update(CallRecord)
            .where(CallRecord.call_id.in_(rows))
            .values(policy_id=uuid.UUID(policy["id"]))
        )
        await db.execute(
            update(CallRecord).where(CallRecord.call_id == rows[0]).values(shadow_outcome="flagged")
        )

    impact = (await client.get(f"/api/v1/policies/{policy['id']}/impact?days=1")).json()
    assert impact["decisions"] == {"flagged": 1, "allowed": 3}
    assert impact["enforcing"] is False
    assert impact["policy"]["name"] == "guard"
    assert len(impact["recent"]) == 4
    assert (await client.get(f"/api/v1/policies/{policy['id']}/impact?days=0")).status_code == 422
