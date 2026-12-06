"""The grant map in app/db/grants.py, checked without a database. The roles
themselves are tested against Postgres in integration/test_database_roles.py."""

from __future__ import annotations

from app.db import grants
from app.db.models import Base


def test_every_table_is_in_the_grant_map() -> None:
    tables = {f"{t.schema}.{t.name}" for t in Base.metadata.tables.values()}
    assert tables <= set(grants.GRANTS), sorted(tables - set(grants.GRANTS))


def test_nobody_may_delete_from_the_ledger_or_the_audit_log() -> None:
    for table in ("ledger.call_records", "ledger.checkpoints", "audit.events", "audit.checkpoints"):
        for role, spec in grants.GRANTS[table].items():
            assert "D" not in spec.split(), (table, role)
    # The ledger's writer only appends.
    assert grants.GRANTS["ledger.call_records"][grants.WORKER] == "S I"


def test_privileges_render_as_sql() -> None:
    assert grants.privileges("S I U(a,b) D") == ["SELECT", "INSERT", "UPDATE (a, b)", "DELETE"]
