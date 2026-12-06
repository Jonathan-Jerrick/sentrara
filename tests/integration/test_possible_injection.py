"""A possible injection is flagged for review and never counts toward a suspension,
read from the ledger as the gateway reads it."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from app.db.models import Application, Policy
from app.db.session import session_scope
from app.modules.customers import history
from app.modules.governance.rules import history_key
from tests.integration.conftest import application, policy, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_dashboard import insert

pytestmark = [requires_db, pytest.mark.asyncio]

RULES: list[dict[str, Any]] = [
    {
        "id": "possible-injection",
        "action": "flag",
        "when": {"type": "signal", "signal": "injection.possible", "where": "prompt"},
    },
    {
        "id": "suspend-on-flags",
        "action": "suspend",
        "hours": 24,
        "when": {"type": "history", "outcome": "flagged", "at_least": 2, "within_hours": 24},
    },
]


async def test_calls_flagged_only_as_possible_injections_are_not_counted(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    await policy(client, app_id, RULES)
    async with session_scope() as db:
        stop = (await db.execute(select(Policy))).scalar_one()
        app_row = await db.get(Application, uuid.UUID(app_id))
    assert app_row is not None
    now = datetime.now(UTC)

    def flagged(minutes: int, advisory: bool) -> dict[str, Any]:
        signals: dict[str, Any] = {
            "findings": {"injection.possible": {"prompt": 1}},
            "decided_by": {"version": 1, "rules": ["possible-injection"]},
        }
        if advisory:
            signals["advisory_only"] = True
        else:
            signals["deciders"] = [str(stop.id)]
        return {
            "at": now - timedelta(minutes=minutes),
            "who": "c1",
            "outcome": "flagged",
            "policy_id": str(stop.id),
            "policy_mode": "enforce",
            "signals": signals,
        }

    await insert(org, app_id, [flagged(m, advisory=True) for m in (1, 2, 3)])

    async def counted() -> float:
        async with session_scope() as db:
            found = await history.count(
                db, app_row, [stop], customer="c1", end_user_id=None, is_test=False
            )
        return found.counts.get(str(stop.id), {}).get(history_key("flagged", 24), 0.0)

    assert await counted() == 0.0
    # A flag for anything else still counts, so the query itself is live.
    await insert(org, app_id, [flagged(4, advisory=False)])
    assert await counted() == 1.0
