"""Least-privilege database roles. Each process logs in as its own role, and no
runtime role can rewrite or delete the evidence, run DDL, disable a trigger or
step around row ownership. The suite connects as the superuser and switches to
each role with SET ROLE, which checks privileges exactly as a login would."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.db import grants
from app.db import session as session_module
from app.db.session import session_scope
from app.modules.ledger.writer import append_batch
from app.ops import recover_owner
from app.seed import _call
from tests.integration.conftest import ROLE, application, owner, requires_db
from tests.integration.test_operations import calls

pytestmark = [requires_db, pytest.mark.asyncio]

RUNTIME = grants.RUNTIME


async def attempt(role: str, sql: str, params: dict[str, Any] | None = None) -> str | None:
    """Run one statement as `role` and roll back. The error message, or None."""
    async with session_module.engine().connect() as connection:
        transaction = await connection.begin()
        try:
            await connection.execute(text(f"SET LOCAL ROLE {role}"))
            await connection.execute(text(sql), params or {})
        except DBAPIError as exc:
            return str(exc.orig)
        finally:
            await transaction.rollback()
    return None


async def one_call(client: httpx.AsyncClient) -> tuple[str, str]:
    me = await owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    await calls(org, app_id, [(datetime.now(UTC) - timedelta(seconds=5), "cust-1", "allowed")])
    async with session_scope() as db:
        call_id = (await db.execute(text("SELECT call_id FROM ledger.call_records"))).scalar_one()
    return org, str(call_id)


async def test_no_runtime_role_holds_a_dangerous_attribute(clean_db: None) -> None:
    async with session_scope() as db:
        rows = (
            await db.execute(
                text(
                    "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, "
                    "rolreplication FROM pg_roles WHERE rolname = ANY(:r)"
                ),
                {"r": [grants.OWNER, *RUNTIME]},
            )
        ).all()
    assert len(rows) == len(RUNTIME) + 1
    for name, *flags in rows:
        assert not any(flags), name


async def test_the_owner_role_owns_every_table_and_no_runtime_role_owns_any(
    clean_db: None,
) -> None:
    async with session_scope() as db:
        owners = (
            await db.execute(
                text(
                    "SELECT DISTINCT pg_get_userbyid(c.relowner) FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = ANY(:s) AND c.relkind IN ('r', 'p')"
                ),
                {"s": grants.schemas()},
            )
        ).scalars()
        found = set(owners)
    assert not found & set(RUNTIME), found


@pytest.mark.parametrize("role", RUNTIME)
async def test_a_runtime_role_runs_no_ddl_and_cannot_disable_a_trigger(
    role: str, clean_db: None
) -> None:
    for sql in (
        "CREATE TABLE ledger.sneaky (id int)",
        "CREATE TABLE public.sneaky (id int)",
        "ALTER TABLE ledger.call_records ADD COLUMN sneaky int",
        "ALTER TABLE audit.events DISABLE TRIGGER guard_chained",
        "ALTER TABLE ledger.call_records DISABLE ROW LEVEL SECURITY",
        "TRUNCATE ledger.call_records",
        "DROP TABLE ledger.call_records_default",
        "SET session_replication_role = replica",
        "CREATE SCHEMA sneaky",
    ):
        refused = await attempt(role, sql)
        assert refused is not None, (role, sql)


@pytest.mark.parametrize("role", RUNTIME)
async def test_no_runtime_role_can_rewrite_or_delete_a_ledger_row(
    role: str, client: httpx.AsyncClient, clean_db: None
) -> None:
    _, call_id = await one_call(client)
    where = {"c": call_id}
    for covered in ("tokens_in = tokens_in + 1", "outcome = 'blocked'", "row_hash = 'x'"):
        refused = await attempt(
            role, f"UPDATE ledger.call_records SET {covered} WHERE call_id = :c", where
        )
        assert refused is not None, (role, covered)
        assert "permission denied" in refused, (role, covered)
    refused = await attempt(role, "DELETE FROM ledger.call_records WHERE call_id = :c", where)
    assert refused is not None
    assert "permission denied" in refused


async def test_the_gateway_may_replace_only_what_an_erasure_replaces(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    _, call_id = await one_call(client)
    assert (
        await attempt(
            grants.GATEWAY,
            "UPDATE ledger.call_records SET customer_id = 'erased-x', session_id = NULL, "
            "idempotency_key = NULL WHERE call_id = :c",
            {"c": call_id},
        )
        is None
    )
    # And may not write a record at all: only the worker does.
    refused = await attempt(
        grants.GATEWAY,
        "INSERT INTO ledger.checkpoints (organization_id, seq) VALUES (gen_random_uuid(), 1)",
    )
    assert refused is not None
    assert "permission denied" in refused


async def test_a_chained_audit_event_cannot_be_rewritten_by_anyone_with_update(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    from app.modules.audit import chain as audit_chain

    await owner(client)
    await audit_chain.chain_all()
    async with session_scope() as db:
        event_id = (
            await db.execute(text("SELECT id FROM audit.events WHERE seq IS NOT NULL LIMIT 1"))
        ).scalar_one()
    for role in (grants.GATEWAY, grants.WORKER):
        refused = await attempt(
            role,
            "UPDATE audit.events SET after = '{\"forged\": true}' WHERE id = :e",
            {"e": event_id},
        )
        assert refused is not None, role
        assert "only its subjects" in refused, role
    assert (
        await attempt(
            grants.GATEWAY, "UPDATE audit.events SET subjects = NULL WHERE id = :e", {"e": event_id}
        )
        is None
    )
    refused = await attempt(
        grants.GATEWAY, "DELETE FROM audit.events WHERE id = :e", {"e": event_id}
    )
    assert refused is not None
    assert "permission denied" in refused


async def test_partitions_change_only_through_the_owner_roles_functions(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    org = uuid.UUID(me["organization"]["id"])
    app_id = await application(client)
    month = datetime(2025, 3, 1, tzinfo=UTC)
    name = "call_records_2025_03"
    async with session_scope() as db:
        await db.execute(text("SELECT ledger.create_month(DATE '2025-03-01')"))
        await append_batch(
            db, org, [_call(org, uuid.UUID(app_id), month + timedelta(days=10), "c", "allowed")]
        )
        await db.execute(
            text("UPDATE identity.organizations SET retention_days = 3650 WHERE id = :o"),
            {"o": org},
        )
    try:
        assert await attempt(grants.GATEWAY, "SELECT ledger.create_month('2030-01-01')") is not None
        not_first = await attempt(grants.WORKER, "SELECT ledger.create_month('2026-01-15')")
        assert not_first is not None
        assert "first day" in not_first
        too_far = await attempt(grants.WORKER, "SELECT ledger.create_month('2040-01-01')")
        assert too_far is not None
        assert "too far" in too_far
        injected = await attempt(grants.WORKER, "SELECT ledger.drop_month('checkpoints')")
        assert injected is not None
        assert "not a monthly" in injected
        current = f"call_records_{datetime.now(UTC):%Y_%m}"
        early = await attempt(grants.WORKER, f"SELECT ledger.drop_month('{current}')")
        assert early is not None
        assert "not over" in early
        # The worker's word is not enough: the function checks retention itself.
        kept = await attempt(grants.WORKER, f"SELECT ledger.drop_month('{name}')")
        assert kept is not None
        assert "inside retention" in kept
        async with session_scope() as db:
            await db.execute(
                text("UPDATE identity.organizations SET retention_days = 30 WHERE id = :o"),
                {"o": org},
            )
        token = ROLE.set(grants.WORKER)
        try:
            async with session_scope() as db:
                dropped = await db.execute(text(f"SELECT ledger.drop_month('{name}')"))
                assert dropped.scalar_one() is True
        finally:
            ROLE.reset(token)
    finally:
        async with session_scope() as db:
            await db.execute(text(f"DROP TABLE IF EXISTS ledger.{name}"))


async def test_the_operator_command_runs_as_its_own_role(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await owner(client)
    async with session_scope() as db:
        slug = (
            await db.execute(
                text("SELECT slug FROM identity.organizations WHERE id = :o"),
                {"o": me["organization"]["id"]},
            )
        ).scalar_one()
    token = ROLE.set(grants.OPS)
    try:
        done = await recover_owner(slug, "owner-a", "Checked on a video call", "T-77")
    finally:
        ROLE.reset(token)
    assert "/reset#" in done.link
    # Nothing beyond that: it reads no call records and touches no keys.
    for sql in ("SELECT 1 FROM ledger.call_records", "SELECT 1 FROM identity.api_keys"):
        refused = await attempt(grants.OPS, sql)
        assert refused is not None
        assert "permission denied" in refused


async def test_the_simulator_reads_and_mints_only_what_it_needs(clean_db: None) -> None:
    allowed = (
        "SELECT 1 FROM identity.provider_connections",
        "UPDATE identity.api_keys SET revoked_at = now() WHERE false",
    )
    refused_sql = (
        "SELECT 1 FROM identity.members",
        "UPDATE identity.api_keys SET key_hash = 'x' WHERE false",
        "SELECT 1 FROM privacy.training_samples",
        "SELECT 1 FROM identity.end_users",
    )
    for sql in allowed:
        assert await attempt(grants.SIMULATOR, sql) is None, sql
    for sql in refused_sql:
        refused = await attempt(grants.SIMULATOR, sql)
        assert refused is not None, sql
        assert "permission denied" in refused, sql
