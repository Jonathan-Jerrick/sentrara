"""The ledger and the audit log off their main paths: the record backlog as the
gateway measures it (delivered but unacknowledged, deleted entries, no reader),
the call list's filters, partial verification walks, and the audit log's
filters, subjects and chaining failures."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from app.core import signing
from app.db.models import AuditEvent, CallRecord, ChainCheck
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.audit import chain as audit_chain
from app.modules.audit.events import record
from app.modules.ledger import emit, writer
from app.modules.ledger import router as ledger_router
from app.modules.ledger.emit import CONSUMER_GROUP, STREAM
from app.modules.ledger.writer import append_batch
from app.modules.status import checks as chain_checks
from tests.integration.conftest import application, owner, requires_db
from tests.integration.test_operations import calls

pytestmark = [requires_db]


async def an_application(http: httpx.AsyncClient) -> tuple[str, str]:
    me = await owner(http)
    return me["organization"]["id"], await application(http, "Ledger")


# --------------------------------------------------------------------------
# the record backlog
# --------------------------------------------------------------------------


async def test_entries_a_worker_holds_unacknowledged_count_as_waiting(clean_db: None) -> None:
    redis = redis_client(Purpose.STREAM)
    first = await redis.xadd(STREAM, {"json": "{}"})
    await redis.xadd(STREAM, {"json": "{}"})
    await redis.xgroup_create(STREAM, CONSUMER_GROUP, id="0")
    await redis.xreadgroup(CONSUMER_GROUP, "busy", {STREAM: ">"}, count=1)

    found = await emit.backlog()
    assert found.waiting == 2
    assert found.oldest_id == first
    assert found.trim_before == first
    # Nothing is acknowledged, so nothing may be trimmed.
    assert await emit.trim() == 0
    assert await redis.xlen(STREAM) == 2


async def test_a_deleted_entry_makes_redis_unsure_of_the_lag_so_it_is_counted(
    clean_db: None,
) -> None:
    redis = redis_client(Purpose.STREAM)
    await redis.xgroup_create(STREAM, CONSUMER_GROUP, id="0", mkstream=True)
    ids = [await redis.xadd(STREAM, {"json": "{}"}) for _ in range(3)]
    await redis.xdel(STREAM, ids[1])
    groups = await redis.xinfo_groups(STREAM)
    assert groups[0]["lag"] is None

    found = await emit.backlog()
    assert found.waiting == 2
    assert found.oldest_id == ids[0]


async def test_a_stream_no_worker_has_read_is_never_trimmed(clean_db: None) -> None:
    redis = redis_client(Purpose.STREAM)
    await redis.xadd(STREAM, {"json": "{}"})
    found = await emit.backlog()
    assert (found.waiting, found.trim_before) == (1, None)
    assert await emit.trim() == 0
    assert await redis.xlen(STREAM) == 1


async def test_a_hand_off_with_no_time_left_is_cancelled_and_times_out() -> None:
    finished: list[bool] = []

    async def work() -> int:
        finished.append(True)
        return 1

    with pytest.raises(TimeoutError):
        await emit.bounded(work(), 0)
    assert finished == []


def test_a_breaker_already_open_is_extended_without_a_second_alarm(
    caplog: pytest.LogCaptureFixture,
) -> None:
    breaker = emit._Breaker()
    with caplog.at_level(logging.ERROR, logger=emit.__name__):
        breaker.trip()
        first = breaker.open_until
        breaker.trip()
    assert breaker.open_until >= first
    assert [r.getMessage() for r in caplog.records] == ["recording breaker opened; refusing calls"]


async def test_an_empty_batch_writes_nothing(clean_db: None) -> None:
    async with session_scope() as db:
        assert await append_batch(db, uuid.uuid4(), []) == set()


# --------------------------------------------------------------------------
# reading calls back and verifying the chain
# --------------------------------------------------------------------------


async def test_the_call_list_narrows_by_each_filter(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    organization, app_id = await an_application(client)
    now = datetime.now(UTC)
    await calls(
        organization,
        app_id,
        [
            (now - timedelta(minutes=1), "c1", "allowed"),
            (now - timedelta(minutes=2), "c2", "blocked"),
        ],
    )
    async with session_scope() as db:
        blocked = (
            await db.execute(select(CallRecord.call_id).where(CallRecord.outcome == "blocked"))
        ).scalar_one()
        await db.execute(
            update(CallRecord)
            .where(CallRecord.call_id == blocked)
            .values(shadow_outcome="flagged", status="error", model="other-model")
        )
    base = f"/api/v1/applications/{app_id}/calls"

    async def ids(**params: Any) -> list[str]:
        page = (await client.get(base, params=params)).json()
        return [c["call_id"] for c in page["items"]]

    assert await ids(outcome="blocked") == [str(blocked)]
    assert await ids(model="other-model") == [str(blocked)]
    assert await ids(shadow_outcome="flagged") == [str(blocked)]
    assert await ids(status="error") == [str(blocked)]
    assert len(await ids()) == 2
    assert await ids(outcome="refused") == []
    assert (await client.get(base, params={"limit": 0})).status_code == 422
    assert (await client.get(f"{base}/{uuid.uuid4()}")).status_code == 404


async def test_the_walk_reads_every_record_in_pages_and_every_checkpoint(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Pages of three over twelve records, a checkpoint every five: nothing is
    # left out, whatever the page size.
    monkeypatch.setattr(writer, "CHECKPOINT_EVERY", 5)
    monkeypatch.setattr(ledger_router, "PAGE", 3)
    organization, app_id = await an_application(client)
    now = datetime.now(UTC)
    await calls(
        organization,
        app_id,
        [(now - timedelta(seconds=60 - i), f"c{i}", "allowed") for i in range(12)],
    )
    whole = (await client.get("/api/v1/ledger/verify")).json()
    assert (whole["valid"], whole["checked"], whole["records"]) == (True, 12, 12)
    assert (whole["from_seq"], whole["head_seq"], whole["anchor"]) == (1, 12, None)
    assert [c["seq"] for c in whole["checkpoints"]] == [5, 10]
    assert whole["checkpoints_valid"] is True
    assert whole["last_signed_seq"] == 10
    # A break on a later page is found and placed by its position in the chain.
    async with session_scope() as db:
        await db.execute(
            update(CallRecord)
            .where(CallRecord.organization_id == uuid.UUID(organization), CallRecord.seq == 8)
            .values(tokens_in=CallRecord.tokens_in + 1)
        )
    broken = (await client.get("/api/v1/ledger/verify")).json()
    assert (broken["valid"], broken["seq"], broken["checked"], broken["head_seq"]) == (
        False,
        8,
        7,
        None,
    )


async def test_a_check_resumes_where_the_last_full_walk_ended(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ledger_router, "PAGE", 4)
    organization, app_id = await an_application(client)
    org = uuid.UUID(organization)
    now = datetime.now(UTC)
    await calls(
        organization,
        app_id,
        [(now - timedelta(seconds=90 - i), f"a{i}", "allowed") for i in range(10)],
    )
    await chain_checks.run_once()
    await calls(
        organization,
        app_id,
        [(now - timedelta(seconds=30 - i), f"b{i}", "allowed") for i in range(5)],
    )
    resumed = (await client.get("/api/v1/ledger/verify")).json()
    assert resumed["valid"] is True
    assert resumed["anchor"]["through_seq"] == 10
    assert (resumed["from_seq"], resumed["head_seq"], resumed["checked"]) == (11, 15, 5)

    # A newer row altered is found by the click.
    async with session_scope() as db:
        await db.execute(
            update(CallRecord)
            .where(CallRecord.organization_id == org, CallRecord.seq == 13)
            .values(tokens_in=CallRecord.tokens_in + 1)
        )
    assert (await client.get("/api/v1/ledger/verify")).json()["seq"] == 13


async def test_an_anchor_whose_row_changed_is_not_trusted(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    organization, app_id = await an_application(client)
    org = uuid.UUID(organization)
    now = datetime.now(UTC)
    await calls(
        organization,
        app_id,
        [(now - timedelta(seconds=60 - i), f"c{i}", "allowed") for i in range(6)],
    )
    await chain_checks.run_once()
    async with session_scope() as db:
        await db.execute(
            update(CallRecord)
            .where(CallRecord.organization_id == org, CallRecord.seq == 6)
            .values(row_hash="f" * 64)
        )
    walked = (await client.get("/api/v1/ledger/verify")).json()
    # The whole chain again, from the first record, and the rewritten row is found.
    assert walked["anchor"] is None
    assert (walked["valid"], walked["seq"]) == (False, 6)


async def test_an_older_row_edited_after_a_full_walk_is_found_by_the_next_one(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    """A click trusts the rows the last full walk vouched for; the hourly walk
    re-reads them all, and a click after it no longer resumes past the edit."""
    organization, app_id = await an_application(client)
    org = uuid.UUID(organization)
    now = datetime.now(UTC)
    await calls(
        organization,
        app_id,
        [(now - timedelta(seconds=60 - i), f"c{i}", "allowed") for i in range(6)],
    )
    await chain_checks.run_once()
    async with session_scope() as db:
        await db.execute(
            update(CallRecord)
            .where(CallRecord.organization_id == org, CallRecord.seq == 2)
            .values(tokens_in=CallRecord.tokens_in + 1)
        )
    clicked = (await client.get("/api/v1/ledger/verify")).json()
    assert (clicked["valid"], clicked["anchor"]["through_seq"]) == (True, 6)
    await chain_checks.run_once()
    async with session_scope() as db:
        latest = (
            await db.execute(
                select(ChainCheck)
                .where(ChainCheck.organization_id == org, ChainCheck.chain == "ledger")
                .order_by(ChainCheck.checked_at.desc())
                .limit(1)
            )
        ).scalar_one()
    assert (latest.valid, latest.through_seq, latest.through_hash) == (False, None, None)
    after = (await client.get("/api/v1/ledger/verify")).json()
    assert (after["anchor"], after["valid"], after["seq"]) == (None, False, 2)


def test_a_checkpoint_signed_any_other_way_is_not_valid() -> None:
    mark = SimpleNamespace(algorithm="hmac-sha256", signature="00", seq=1, head_hash="a" * 64)
    assert ledger_router.checkpoint_valid(mark, "ledger", str(uuid.uuid4()), "cd" * 32) is False
    assert signing.ALGORITHM != "hmac-sha256"


# --------------------------------------------------------------------------
# the audit log
# --------------------------------------------------------------------------


async def test_the_audit_log_narrows_by_member_target_and_time(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    organization = uuid.UUID(me["organization"]["id"])
    member = uuid.UUID(me["member"]["id"])
    target = uuid.uuid4()
    async with session_scope() as db:
        record(
            db,
            organization_id=organization,
            member_id=member,
            action="widget.turned",
            target_type="widget",
            target_id=target,
        )
    log = "/api/v1/audit"

    async def actions(**params: Any) -> list[str]:
        page = (await client.get(log, params=params)).json()
        return [e["action"] for e in page["items"]]

    assert await actions(target_type="widget") == ["widget.turned"]
    assert await actions(target_id=str(target)) == ["widget.turned"]
    assert await actions(target_type="widget", since=datetime.now(UTC).isoformat()) == []
    assert (
        await actions(
            target_type="widget", until=(datetime.now(UTC) - timedelta(days=1)).isoformat()
        )
        == []
    )
    assert await actions(target_type="widget", member_id=str(uuid.uuid4())) == []
    assert "widget.turned" in await actions(member_id=str(member))
    facets = (await client.get(f"{log}/facets")).json()
    assert "widget" in facets["target_types"]
    assert "widget.turned" in facets["actions"]


def test_a_customer_id_seen_twice_gets_one_placeholder_and_resolves_back() -> None:
    before, after, subjects = audit_chain.lift(
        {"customer_id": "cust-9"},
        {
            "customer": "cust-9",
            "customers": ["cust-9", "cust-7", "subject:1"],
            "n": [1, {"external_id": "cust-7"}],
        },
        None,
    )
    assert before == {"customer_id": "subject:1"}
    assert after == {
        "customer": "subject:1",
        "customers": ["subject:1", "subject:2", "subject:1"],
        "n": [1, {"external_id": "subject:2"}],
    }
    assert subjects == {"subject:1": "cust-9", "subject:2": "cust-7"}
    assert audit_chain.resolve(after, subjects) == {
        "customer": "cust-9",
        "customers": ["cust-9", "cust-7", "cust-9"],
        "n": [1, {"external_id": "cust-7"}],
    }
    assert audit_chain.resolve(after, None) is after


def test_a_timestamp_already_written_as_text_is_hashed_as_written() -> None:
    row = {
        "id": "e",
        "organization_id": "o",
        "seq": 1,
        "at": "2026-12-01T00:00:00+00:00",
        "action": "a",
        "target_type": "t",
    }
    assert audit_chain.canonical(row)["at"] == "2026-12-01T00:00:00+00:00"


async def test_one_organisation_failing_to_chain_does_not_stop_the_others(
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Any,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    first = (await owner(client))["organization"]["id"]
    other = new_browser()
    second = (await owner(other, organization="Other Co", username="owner-b"))["organization"]["id"]
    real = audit_chain.chain_organization

    async def failing_for_first(session: Any, organization_id: uuid.UUID) -> int:
        if str(organization_id) == first:
            raise RuntimeError("lock wait timeout")
        return await real(session, organization_id)

    monkeypatch.setattr(audit_chain, "chain_organization", failing_for_first)
    with caplog.at_level(logging.ERROR, logger=audit_chain.__name__):
        done = await audit_chain.chain_all()
    assert done > 0
    assert [r.getMessage() for r in caplog.records] == ["could not chain audit events"]
    async with session_scope() as db:
        pending = {
            str(o)
            for o in (
                await db.execute(select(AuditEvent.organization_id).where(AuditEvent.seq.is_(None)))
            ).scalars()
        }
    assert pending == {first}
    assert second not in pending


async def test_a_partial_audit_walk_skips_checkpoints_past_its_end(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_chain, "CHECKPOINT_EVERY", 3)
    me = await owner(client)
    organization = uuid.UUID(me["organization"]["id"])
    async with session_scope() as db:
        for i in range(7):
            record(
                db,
                organization_id=organization,
                member_id=None,
                action=f"widget.{i}",
                target_type="widget",
            )
    await audit_chain.chain_all()
    async with session_scope() as db:
        whole = await audit_chain.verify(db, organization)
        part = await audit_chain.verify(db, organization, limit=2)
    assert whole["valid"]
    assert whole["checkpoints_valid"]
    assert len(whole["checkpoints"]) >= 2
    assert all(c["seq"] % 3 == 0 and c["signature_valid"] for c in whole["checkpoints"])
    assert part["truncated"] is True
    assert part["checkpoints"] == []
    assert part["last_signed_seq"] is None
