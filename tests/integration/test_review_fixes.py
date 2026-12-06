"""Only an enforcing policy decides a call, Help
and status lists the groundedness check, and the seed takes Stop prompt
injection's new wording through the lifecycle, seeds both proposal stories and
dates review items by their calls."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select

from app import seed
from app.db.models import (
    AuditEvent,
    CallRecord,
    EndUser,
    Member,
    Policy,
    PolicyRevision,
    ReviewItem,
)
from app.db.session import session_scope
from app.modules.governance.templates import TOO_LONG
from app.modules.ledger import router as ledger
from tests.integration.conftest import drain, owner, requires_db
from tests.integration.test_customer_safety import said
from tests.integration.test_refusals_and_savings import ask, live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]

CARD = "my card is 4111 1111 1111 1111"


async def test_a_flag_from_the_score_alone_names_no_shadow_policy(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    shadow = await client.post(
        "/api/v1/policies",
        json={
            "name": "card-data-shadow",
            "display_name": "Card data",
            "mode": "shadow",
            "application_id": app_id,
            "definition": {
                "rules": [
                    {
                        "id": "redact-card-in-request",
                        "action": "redact",
                        "when": {"type": "signal", "signal": "pii.card_number", "where": "prompt"},
                    }
                ]
            },
        },
    )
    assert shadow.status_code == 201, shadow.text
    answered = await ask(client, key, said(CARD), "rf1")
    assert answered.status_code == 200
    assert answered.headers["x-sentrara-outcome"] == "flagged"
    await drain()
    async with session_scope() as db:
        call = (await db.execute(select(CallRecord))).scalar_one()
        queued = (await db.execute(select(func.count()).select_from(ReviewItem))).scalar_one()
    # The shadow policy is still credited as what would have acted, never as the decider.
    assert (call.outcome, call.policy_mode) == ("flagged", "shadow")
    assert "decided_by" not in call.signals
    assert call.signals["flagged_by"] == "risk_score"
    assert queued == 0
    row = (await client.get("/api/v1/activity")).json()["items"][0]
    assert row["policy"] is None
    assert row["rules"] == []
    assert row["risk_flag"] is True


async def test_help_and_status_lists_the_groundedness_check(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    detectors = {d["detector"] for d in (await client.get("/api/v1/status")).json()["detectors"]}
    assert "groundedness" in detectors


async def test_the_seed_revises_stop_prompt_injection_and_seeds_the_proposals(
    clean_db: None,
) -> None:
    await seed.demo(traffic=True)
    async with session_scope() as db:
        stop = (
            await db.execute(select(Policy).where(Policy.name == "stop-prompt-injection"))
        ).scalar_one()
        revisions = {
            r.version: r
            for r in (
                await db.execute(select(PolicyRevision).where(PolicyRevision.policy_id == stop.id))
            ).scalars()
        }
        names = {m.id: m.username for m in (await db.execute(select(Member))).scalars()}
        actions = list(
            (
                await db.execute(
                    select(AuditEvent.action)
                    .where(AuditEvent.target_id == str(stop.id))
                    .order_by(AuditEvent.ingest)
                )
            ).scalars()
        )
        people = {
            row.external_id: row
            for row in (
                await db.execute(
                    select(EndUser).where(EndUser.external_id.in_(("cust-1006", "cust-1007")))
                )
            ).scalars()
        }
        proposals = {
            item.customer_id: item
            for item in (
                await db.execute(select(ReviewItem).where(ReviewItem.source == "suspension"))
            ).scalars()
        }
        flags = list(
            (await db.execute(select(ReviewItem).where(ReviewItem.source == "flag"))).scalars()
        )
        organization_id = stop.organization_id
        others = {
            p.name: p
            for p in (
                await db.execute(
                    select(Policy).where(Policy.name.in_(("credentials-never-leave", "card-data")))
                )
            ).scalars()
        }
        card_note = (
            await db.execute(
                select(PolicyRevision.note).where(
                    PolicyRevision.policy_id == others["card-data"].id
                )
            )
        ).scalar_one()
        verified = await ledger.verify(db, organization_id, None, limit=20_000)

    # Revisions 2 and 3 through the lifecycle: written by the Admin (the policy
    # is locked), approved by the Owner; revision 3 refuses a newest message too
    # long to check and enforces; revision 1 kept as it was.
    assert (stop.mode, stop.enforced_version, stop.locked) == ("enforce", 3, True)
    assert stop.enforced_definition is not None
    rules = {r["id"]: r for r in stop.enforced_definition["rules"]}
    assert rules["injection-in-request"]["customer_message"].endswith("contact our support team.")
    assert rules["suspend-repeat-offenders"]["confirm"] is True
    assert rules["newest-message-unchecked"]["customer_message"] == TOO_LONG
    assert "newest-message-unchecked" not in {r["id"] for r in revisions[2].definition["rules"]}
    first = {r["id"]: r for r in revisions[1].definition["rules"]}
    assert first["injection-in-request"]["customer_message"] == "I can't help with that request."
    for version in (2, 3):
        revision = revisions[version]
        assert revision.author_id
        assert names[revision.author_id] == "demo-admin"
        assert revision.approved_by
        assert names[revision.approved_by] == "demo-owner"
        assert revision.single_approver is False
    assert actions[-6:] == ["policy.updated", "policy.approval_requested", "policy.approved"] * 2

    # Credentials never leave enforcing, approved through the lifecycle; Card
    # data still in trial.
    credentials = others["credentials-never-leave"]
    assert (credentials.mode, credentials.enforced_version) == ("enforce", 1)
    assert credentials.approved_by
    assert names[credentials.approved_by] == "demo-owner"
    assert others["card-data"].mode == "shadow"
    assert card_note.startswith("In trial")

    # cust-1006's proposal confirmed by Support; cust-1007's waiting.
    suspended = people["cust-1006"]
    assert suspended.suspended_until is not None
    assert suspended.suspended_until > datetime.now(UTC)
    assert suspended.suspended_by_member_id is not None
    assert names[suspended.suspended_by_member_id] == "demo-support"
    assert proposals["cust-1006"].status == "confirmed"
    assert proposals["cust-1007"].status == "open"
    assert people["cust-1007"].suspended_until is None
    assert len((proposals["cust-1007"].proposal or {})["calls"]) == 3

    # Review items dated by their calls, across the month, many of them decided.
    days = {item.created_at.date() for item in flags}
    assert len(days) > 15
    assert sum(item.status != "open" for item in flags) > len(flags) / 2
    assert all(item.created_at < datetime.now(UTC) - timedelta(seconds=1) for item in flags)
    assert verified["valid"] is True
