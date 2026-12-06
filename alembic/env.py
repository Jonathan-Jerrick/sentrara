from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic.script import ScriptDirectory
from sqlalchemy import pool, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from alembic import context
from app.core.config import get_settings
from app.db import grants
from app.db.models import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

config.set_main_option("sqlalchemy.url", get_settings().database_url)
target_metadata = Base.metadata

# Alembic's version table, in a schema of the owner's own. The owner has no
# CREATE on `public` (nobody does), so a fresh database could not migrate with
# the table there, and `public` stays empty for anything a migration forgets
# to qualify to fail loudly in. Runtime roles get no USAGE on it.
VERSION_SCHEMA = "migrations"


def _include(_object, name, type_, _reflected, _compare_to) -> bool:  # type: ignore[no-untyped-def]
    """Hide from autogenerate the tables no model describes.

    Each month's partition is a real table to the reflector, so without this an
    autogenerate run proposes dropping every one of them.

    `alembic_version` is Alembic's own bookkeeping and is deliberately absent
    from the models. Left in, every `alembic check` reports one phantom removal
    and therefore exits non-zero, which is the difference between a drift gate
    and a line of output nobody reads.
    """
    if type_ != "table" or not name:
        return True
    return not (name.startswith("call_records_") or name == "alembic_version")


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        include_schemas=True,
        include_object=_include,
        version_table_schema=VERSION_SCHEMA,
    )
    with context.begin_transaction():
        context.run_migrations()


def _as_owner(connection: Connection) -> None:
    """Whoever connects, the objects a migration makes belong to the owner role,
    or no runtime role could be kept out of them. A superuser (the tests, an
    operator by hand) switches to it; the migrate service logs in as it."""
    switch = connection.execute(
        text(
            "SELECT current_user <> :owner AND pg_has_role(current_user, :owner, 'MEMBER') "
            "FROM pg_roles WHERE rolname = :owner"
        ),
        {"owner": grants.OWNER},
    ).scalar()
    if switch:
        connection.execute(text(f"SET ROLE {grants.OWNER}"))
    connection.execute(text(f"CREATE SCHEMA IF NOT EXISTS {VERSION_SCHEMA}"))
    connection.commit()


def do_run_migrations(connection: Connection) -> None:
    _as_owner(connection)
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        include_schemas=True,
        include_object=_include,
        version_table_schema=VERSION_SCHEMA,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()
        # In the same transaction, so the schema and who may touch it change together.
        # The map describes head's schema; a revision below it keeps what Postgres left.
        at_head = set(context.get_context().get_current_heads()) == set(
            ScriptDirectory.from_config(config).get_heads()
        )
        if at_head and grants.roles_present(connection):
            grants.apply(connection)


async def run_async_migrations() -> None:
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_async_migrations())
