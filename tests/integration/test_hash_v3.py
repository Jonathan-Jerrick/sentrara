"""Ledger hash version 3, against the real database: changing any field it
covers on a row breaks the chain check, and an export of it fails offline."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from app.core import signing
from app.core.config import get_settings
from app.db.session import session_scope
from app.modules.ledger import writer
from app.seed import _call
from tests.integration.conftest import application, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_operations import signed_checkpoints, verifier  # noqa: F401

pytestmark = [requires_db, pytest.mark.asyncio]

# The row to tamper with (a version 3 row) and a value each field can take.
TARGET = 4
EDITS: dict[str, Any] = {
    "policy_id": str(uuid.UUID(int=99)),
    "policy_mode": "shadow",
    "policy_version": 7,
    "shadow_outcome": "allowed",
    "redactions": 5,
    "error_code": "suspended_by_policy",
    "finish_reason": "length",
    "cache_hit": True,
    "tokens_reasoning": 999,
}


def payload(org: str, app: str, at: datetime, n: int) -> dict[str, Any]:
    row = _call(uuid.UUID(org), uuid.UUID(app), at, f"c{n}", "allowed")
    return {
        **row,
        "policy_id": str(uuid.UUID(int=1)),
        "policy_mode": "enforce",
        "policy_version": 2,
        "shadow_outcome": "flagged",
        "signals": {**row["signals"], "findings": {"pii.aadhaar": {"prompt": 1}}},
        "redactions": 1,
        "finish_reason": "stop",
        "tokens_reasoning": 12,
        "session_id": f"s{n}",
    }


async def seed(org: str, app: str, monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(UTC)
    rows = [payload(org, app, now - timedelta(seconds=30 - n), n) for n in range(6)]
    async with session_scope() as db:
        await writer.append_batch(db, uuid.UUID(org), rows)


async def column(seq: int, name: str) -> Any:
    async with session_scope() as db:
        return (
            await db.execute(
                text(f"SELECT {name} FROM ledger.call_records WHERE seq = :s"), {"s": seq}
            )
        ).scalar_one()


async def set_column(seq: int, name: str, value: Any) -> None:
    async with session_scope() as db:
        bound = "CAST(:v AS jsonb)" if name == "signals" else ":v"
        await db.execute(
            text(f"UPDATE ledger.call_records SET {name} = {bound} WHERE seq = :s"),
            {
                "v": json.dumps(value)
                if name == "signals"
                else uuid.UUID(value)
                if name == "policy_id" and isinstance(value, str)
                else value,
                "s": seq,
            },
        )


async def export(client: httpx.AsyncClient, tmp_path: Path, name: str) -> Path:
    now = datetime.now(UTC)
    response = await client.post(
        "/api/v1/exports",
        json={
            "kind": "calls",
            "format": "json",
            "since": (now - timedelta(days=1)).isoformat(),
            "until": (now + timedelta(minutes=1)).isoformat(),
        },
    )
    assert response.status_code == 200, response.text
    path = tmp_path / name
    path.write_bytes(response.content)
    return path


async def test_every_newly_covered_field_is_tamper_evident(
    client: httpx.AsyncClient,
    clean_db: None,
    signed_checkpoints: None,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    await seed(org, await application(client), monkeypatch)
    key = signing.public_key_hex(get_settings().checkpoint_key) or ""
    assert [await column(seq, "hash_version") for seq in range(1, 7)] == [3] * 6

    verified = (await client.get("/api/v1/ledger/verify")).json()
    assert verified["valid"] is True
    clean = verifier(await export(client, tmp_path, "clean.json"), key)
    assert clean.returncode == 0, clean.stdout
    lines = {
        line.split(":")[0].strip(): line
        for line in clean.stdout.splitlines()
        if "not covered" in line
    }
    # The fields outside the hash, listed.
    assert "undetected: customer_id, session_id." in lines["Hash version 3 (6 rows)"]

    # The rows are on the demo model: relabelling one as Groq flips its Demo flag.
    tampered = {**EDITS, "signals": "findings", "provider": "groq"}
    for field, edit in tampered.items():
        before = await column(TARGET, field)
        value: Any = (
            {**before, "findings": {"pii.pan": {"prompt": 1}}} if field == "signals" else edit
        )
        await set_column(TARGET, field, value)
        try:
            broken = (await client.get("/api/v1/ledger/verify")).json()
            assert broken["valid"] is False, field
            assert broken["seq"] == TARGET, field
            failed = verifier(await export(client, tmp_path, f"{field}.json"), key)
            assert failed.returncode == 1, (field, failed.stdout)
            assert f"row {TARGET}:" in failed.stdout, (field, failed.stdout)
        finally:
            await set_column(TARGET, field, before)
        assert (await client.get("/api/v1/ledger/verify")).json()["valid"] is True, field

    # The customer and session ids stay outside the hash, so erasure works.
    await set_column(TARGET, "customer_id", "erased-0123")
    await set_column(TARGET, "session_id", "erased-4567")
    assert (await client.get("/api/v1/ledger/verify")).json()["valid"] is True


async def test_findings_in_an_export_are_tied_to_their_digest(
    client: httpx.AsyncClient,
    clean_db: None,
    signed_checkpoints: None,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Editing the readable findings in the file, leaving the hashes alone, fails."""
    me = await sign_up_owner(client)
    await seed(me["organization"]["id"], await application(client), monkeypatch)
    key = signing.public_key_hex(get_settings().checkpoint_key) or ""
    path = await export(client, tmp_path, "calls.json")
    document = json.loads(path.read_bytes())
    row = next(r for r in document["rows"] if r["seq"] == TARGET)
    row["extra"]["findings"] = '{"pii.pan":{"prompt":1}}'
    path.write_text(json.dumps(document))
    failed = verifier(path, key)
    assert failed.returncode == 1
    assert "findings do not match" in failed.stdout
