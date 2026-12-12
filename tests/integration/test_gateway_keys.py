"""An API key resolves to its application and organisation, and only while valid.

Exercised end to end: the key is minted through the console API, the call goes
through `/v1/chat/completions` against a mocked provider, and the record is read
back off the real Redis stream it was queued on.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from app.core import jsonio
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.ledger.emit import STREAM
from tests.integration.conftest import (
    application,
    connect,
    key,
    mint,
    owner,
    requires_db,
)

pytestmark = [requires_db, pytest.mark.asyncio]

MODEL = "groq/openai/gpt-oss-20b"


async def ask(http: httpx.AsyncClient, api_key: str, content: str = "what is my EMI?") -> Any:
    return await http.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {api_key}", "x-sentrara-user": "cust_10482"},
        json={"model": MODEL, "messages": [{"role": "user", "content": content}]},
    )


async def queued(call_id: str) -> dict[str, Any]:
    entries = await redis_client(Purpose.STREAM).xrevrange(STREAM, count=200)
    for _, fields in entries:
        record: dict[str, Any] = jsonio.loads(fields["json"])
        if record["call_id"] == call_id:
            return record
    raise AssertionError(f"call {call_id} was never queued")


async def ready(http: httpx.AsyncClient) -> tuple[dict[str, Any], str]:
    me = await owner(http)
    app_id = await application(http)
    await connect(http, app_id)
    return me, app_id


async def test_a_live_key_reaches_the_provider_and_records_both_ids(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    me, app_id = await ready(client)
    minted = await mint(client, app_id)

    response = await ask(client, minted["api_key"], "my aadhaar is private")
    assert response.status_code == 200

    record = await queued(response.headers["x-sentrara-call-id"])
    assert record["organization_id"] == me["organization"]["id"]
    assert record["application_id"] == app_id
    assert record["api_key_id"] == minted["key"]["id"]
    assert record["is_test"] is False
    assert record["customer_id"] == "cust_10482"
    # Fingerprints only: the text never reaches the queue.
    assert "prompt" not in record
    assert "response" not in record
    assert "aadhaar" not in jsonio.dumps(record).decode()


async def test_a_test_key_works_and_is_tagged(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    _, app_id = await ready(client)
    minted = await mint(client, app_id, mode="test")
    assert minted["api_key"].startswith("sentrara_test_")

    response = await ask(client, minted["api_key"])
    assert response.status_code == 200
    assert (await queued(response.headers["x-sentrara-call-id"]))["is_test"] is True


async def test_an_expired_key_is_refused_like_an_unknown_one(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    _, app_id = await ready(client)
    minted = await mint(client, app_id, expires_in_days=1)
    async with session_scope() as db:
        await db.execute(
            text("UPDATE identity.api_keys SET expires_at = now() - interval '1 second'")
        )

    expired = await ask(client, minted["api_key"])
    unknown = await ask(client, "sentrara_live_" + "x" * 43)

    assert expired.status_code == unknown.status_code == 401
    assert expired.json()["error"]["message"] == unknown.json()["error"]["message"]


async def test_a_revoked_key_stops_working_at_once(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    _, app_id = await ready(client)
    minted = await mint(client, app_id)
    assert (await ask(client, minted["api_key"])).status_code == 200

    revoked = await client.delete(f"/api/v1/applications/{app_id}/keys/{minted['key']['id']}")
    assert revoked.status_code == 200

    assert (await ask(client, minted["api_key"])).status_code == 401


async def test_the_ip_allow_list_is_enforced(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """The test client calls from 127.0.0.1."""
    _, app_id = await ready(client)
    elsewhere = await mint(client, app_id, ip_allowlist=["10.0.0.0/8"])
    here = await mint(client, app_id, ip_allowlist=["127.0.0.1"])

    refused = await ask(client, elsewhere["api_key"])
    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "ip_not_allowed"

    assert here["key"]["ip_allowlist"] == ["127.0.0.1/32"]
    assert (await ask(client, here["api_key"])).status_code == 200


async def test_a_malformed_allow_list_is_refused_at_mint(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    _, app_id = await ready(client)
    response = await client.post(
        f"/api/v1/applications/{app_id}/keys", json={"ip_allowlist": ["not-an-ip"]}
    )
    assert response.status_code == 422


async def test_rotation_keeps_the_old_key_working_for_a_day(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    _, app_id = await ready(client)
    old = await mint(client, app_id, name="backend")

    rotated = await client.post(f"/api/v1/applications/{app_id}/keys/{old['key']['id']}/rotate")
    assert rotated.status_code == 201
    new = rotated.json()
    assert new["key"]["name"] == "backend"

    assert (await ask(client, old["api_key"])).status_code == 200
    assert (await ask(client, new["api_key"])).status_code == 200

    keys = {k["id"]: k for k in (await client.get(f"/api/v1/applications/{app_id}/keys")).json()}
    ends = datetime.fromisoformat(keys[old["key"]["id"]]["expires_at"])
    assert timedelta(hours=23) < ends - datetime.now(UTC) <= timedelta(hours=24)
    assert keys[new["key"]["id"]]["expires_at"] is None

    # A day later only the new one works.
    async with session_scope() as db:
        await db.execute(
            text(
                "UPDATE identity.api_keys SET expires_at = now() - interval '1 second' WHERE id = :k"
            ),
            {"k": old["key"]["id"]},
        )
    assert (await ask(client, old["api_key"])).status_code == 401
    assert (await ask(client, new["api_key"])).status_code == 200


async def test_an_application_without_a_provider_key_says_so(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    await owner(client)
    app_id = await application(client)
    minted = await mint(client, app_id)

    response = await ask(client, minted["api_key"])
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "no_provider_configured"


# --------------------------------------------------------------------------
# the provider connection
# --------------------------------------------------------------------------


async def test_a_key_the_provider_rejects_is_not_stored(
    client: httpx.AsyncClient, clean_db: None, provider_rejects: None
) -> None:
    await owner(client)
    app_id = await application(client)

    response = await client.put(
        f"/api/v1/applications/{app_id}/provider", json={"provider": "groq", "api_key": key()}
    )
    assert response.status_code == 400
    assert response.json()["error"]["param"] == "api_key"
    state = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()
    assert state["connection"] is None


async def test_an_unreachable_provider_saves_the_key_with_a_warning(
    client: httpx.AsyncClient, clean_db: None, provider_unreachable: None
) -> None:
    await owner(client)
    app_id = await application(client)

    response = await client.put(
        f"/api/v1/applications/{app_id}/provider", json={"provider": "groq", "api_key": key()}
    )
    assert response.status_code == 200
    assert response.json()["verified"] is False
    assert response.json()["detail"]


async def test_the_provider_key_never_comes_back(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    await owner(client)
    app_id = await application(client)
    secret = key("visible")

    saved = await client.put(
        f"/api/v1/applications/{app_id}/provider", json={"provider": "groq", "api_key": secret}
    )
    shown = await client.get(f"/api/v1/applications/{app_id}")
    audit = await client.get("/api/v1/audit")

    for response in (saved, shown, audit):
        assert secret not in response.text
    assert saved.json()["key_hint"]
