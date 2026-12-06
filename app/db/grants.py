"""Who may touch which table: the database roles, as data.

Each runtime process logs in as its own role, and each role gets only what its
code does. `sentrara_owner` owns every table and is used by migrations alone, so no
runtime role can run DDL, disable a trigger or step around row ownership.

The ledger and the audit log are the evidence, so they are the narrowest:
nobody may DELETE from either, the worker that writes them may only INSERT,
and the gateway may UPDATE only the columns an erasure replaces, which sit
outside every row hash. A chained audit event is also guarded by a trigger,
because a column grant cannot say "only while unchained". Monthly partitions
are created and dropped through two SECURITY DEFINER functions owned by
`sentrara_owner`; the drop re-checks retention itself.

`apply` runs after every migration (from `alembic/env.py`), revoking and
re-granting, so the database always matches this file. A test fails if a table
exists that this map does not mention.

S, I, D are SELECT, INSERT, DELETE. U is UPDATE on every column; U(a,b) on
those columns only.
"""

from __future__ import annotations

import re

from sqlalchemy import text
from sqlalchemy.engine import Connection

OWNER = "sentrara_owner"
GATEWAY = "sentrara_gateway"
WORKER = "sentrara_worker"
SIMULATOR = "sentrara_simulator"
OPS = "sentrara_ops"
RUNTIME = (GATEWAY, WORKER, SIMULATOR, OPS)

_ERASED_CALL_COLUMNS = "customer_id,session_id,idempotency_key"

GRANTS: dict[str, dict[str, str]] = {
    # --- identity ---------------------------------------------------------------
    "identity.organizations": {GATEWAY: "S I U", WORKER: "S", SIMULATOR: "S", OPS: "S"},
    "identity.members": {
        GATEWAY: "S I U",
        WORKER: "S",
        OPS: "S U(totp_enabled,totp_enforced,totp_secret_ciphertext,totp_secret_nonce,"
        "totp_last_step,updated_at)",
    },
    "identity.member_sessions": {GATEWAY: "S I U", OPS: "S U(revoked_at)"},
    "identity.login_failures": {GATEWAY: "S I U D", OPS: "S D"},
    "identity.account_locks": {GATEWAY: "S I U D", OPS: "S D"},
    "identity.password_resets": {GATEWAY: "S I U", OPS: "S I U(expires_at)"},
    "identity.invites": {GATEWAY: "S I U"},
    # Minted and pruned by the operator command; claimed by signup.
    "identity.signup_codes": {GATEWAY: "S U(used_at)", OPS: "S I D"},
    "identity.applications": {GATEWAY: "S I U D", WORKER: "S", SIMULATOR: "S"},
    "identity.provider_connections": {GATEWAY: "S I U", WORKER: "S", SIMULATOR: "S"},
    "identity.api_keys": {GATEWAY: "S I U", SIMULATOR: "S I U(revoked_at)"},
    "identity.member_applications": {GATEWAY: "S I D"},
    "identity.end_users": {GATEWAY: "S I U D", WORKER: "S"},
    "identity.allowance_top_ups": {GATEWAY: "S I", WORKER: "S"},
    # --- governance -------------------------------------------------------------
    "governance.policies": {GATEWAY: "S I U D", WORKER: "S"},
    "governance.policy_revisions": {GATEWAY: "S I U", WORKER: "S"},
    "governance.disputes": {GATEWAY: "S I U", WORKER: "S I D"},
    "governance.review_items": {GATEWAY: "S I U", WORKER: "S I D"},
    # --- ledger: the evidence ---------------------------------------------------
    "ledger.call_records": {
        GATEWAY: f"S U({_ERASED_CALL_COLUMNS})",
        WORKER: "S I",
        SIMULATOR: "S",
    },
    # Queried by name: the alert for records that fell outside every month.
    "ledger.call_records_default": {WORKER: "S"},
    "ledger.checkpoints": {GATEWAY: "S", WORKER: "S I"},
    "ledger.chain_trims": {GATEWAY: "S", WORKER: "S I"},
    # --- telemetry --------------------------------------------------------------
    "telemetry.detector_runs": {GATEWAY: "S", WORKER: "S I D"},
    "telemetry.customer_usage": {GATEWAY: "S", WORKER: "S I U"},
    "telemetry.savings_events": {GATEWAY: "S", WORKER: "S I D"},
    "telemetry.grounding_checks": {GATEWAY: "S", WORKER: "S I D"},
    "telemetry.recording_refusals": {GATEWAY: "S I", WORKER: "S"},
    # --- privacy ----------------------------------------------------------------
    "privacy.data_keys": {GATEWAY: "S I D", WORKER: "S"},
    "privacy.training_samples": {GATEWAY: "S D", WORKER: "S I D"},
    "privacy.data_requests": {
        GATEWAY: "S I U",
        WORKER: "S U(status,report_ciphertext,report_key,completed_at)",
    },
    "privacy.erasures": {GATEWAY: "S I", WORKER: "S"},
    "privacy.training_exports": {GATEWAY: "S"},
    "privacy.training_export_customers": {GATEWAY: "S U(erased_at)"},
    "privacy.training_runs": {GATEWAY: "S"},
    "privacy.training_run_organizations": {GATEWAY: "S"},
    # --- audit: the evidence ----------------------------------------------------
    "audit.events": {
        GATEWAY: "S I U(subjects,before,after)",
        WORKER: "S I U(before,after,subjects,seq,prev_hash,hash_version,row_hash)",
        SIMULATOR: "S I",
        OPS: "S I",
    },
    "audit.checkpoints": {GATEWAY: "S", WORKER: "S I"},
    # --- operations -------------------------------------------------------------
    "operations.webhook_endpoints": {GATEWAY: "S I U D", WORKER: "S U", OPS: "S"},
    "operations.webhook_events": {GATEWAY: "S I U", WORKER: "S I", OPS: "S I"},
    "operations.webhook_deliveries": {GATEWAY: "S I", WORKER: "S I U", OPS: "S I"},
    "operations.webhook_attempts": {GATEWAY: "S", WORKER: "S I"},
    "operations.alert_channels": {GATEWAY: "S I D", WORKER: "S"},
    "operations.alert_rules": {GATEWAY: "S I U D", WORKER: "S I U"},
    "operations.incidents": {GATEWAY: "S I U", WORKER: "S I U", OPS: "S I"},
    "operations.incident_events": {GATEWAY: "S I", WORKER: "S I", OPS: "S I"},
    "operations.exports": {GATEWAY: "S I U", WORKER: "S U"},
    "operations.chain_checks": {GATEWAY: "S", WORKER: "S I D"},
}

# Partition maintenance, for the worker alone.
FUNCTIONS: dict[str, tuple[str, ...]] = {
    "ledger.create_month(date)": (WORKER,),
    "ledger.drop_month(text)": (WORKER,),
}

_WORDS = {"S": "SELECT", "I": "INSERT", "U": "UPDATE", "D": "DELETE"}
_TOKEN = re.compile(r"([SIUD])(?:\(([a-z_,]+)\))?")
_IDENTIFIER = re.compile(r"^[a-z_]+(\.[a-z_0-9]+)?$")


def privileges(spec: str) -> list[str]:
    """`S U(a,b)` as SQL privilege clauses: ["SELECT", "UPDATE (a, b)"]."""
    out = []
    for letter, columns in _TOKEN.findall(spec):
        word = _WORDS[letter]
        out.append(f"{word} ({', '.join(columns.split(','))})" if columns else word)
    return out


def schemas() -> list[str]:
    return sorted({table.split(".", 1)[0] for table in GRANTS})


def roles_present(connection: Connection) -> bool:
    found = connection.execute(
        text("SELECT count(*) FROM pg_roles WHERE rolname = ANY(:names)"),
        {"names": list(RUNTIME)},
    ).scalar_one()
    return int(found) == len(RUNTIME)


def ensure_roles(connection: Connection) -> None:
    """Create any missing role without a password, so it cannot log in. The real
    roles, with passwords, come from infra/postgres/provision.sql; this is for a
    database that never ran it, such as a test database."""
    for role in (OWNER, *RUNTIME):
        exists = connection.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}
        ).first()
        if exists is None:
            connection.execute(text(f"CREATE ROLE {role} NOLOGIN"))
    database = connection.execute(text("SELECT current_database()")).scalar_one()
    assert _IDENTIFIER.match(database), database
    connection.execute(text(f"GRANT CONNECT, CREATE ON DATABASE {database} TO {OWNER}"))


def apply(connection: Connection) -> list[str]:
    """Revoke and re-grant everything in the map. Returns tables the map names
    that do not exist yet (an older migration), which are skipped."""
    missing: list[str] = []
    roles = ", ".join(RUNTIME)
    for schema in schemas():
        if connection.execute(
            text("SELECT 1 FROM pg_namespace WHERE nspname = :s"), {"s": schema}
        ).first():
            connection.execute(text(f"REVOKE ALL ON SCHEMA {schema} FROM PUBLIC, {roles}"))
    for table, grants in GRANTS.items():
        assert _IDENTIFIER.match(table), table
        if connection.execute(text("SELECT to_regclass(:t)"), {"t": table}).scalar() is None:
            missing.append(table)
            continue
        schema = table.split(".", 1)[0]
        connection.execute(text(f"REVOKE ALL ON {table} FROM PUBLIC, {roles}"))
        for role, spec in grants.items():
            connection.execute(text(f"GRANT USAGE ON SCHEMA {schema} TO {role}"))
            connection.execute(text(f"GRANT {', '.join(privileges(spec))} ON {table} TO {role}"))
    for signature, holders in FUNCTIONS.items():
        name = signature.split("(", 1)[0]
        exists = connection.execute(
            text(
                "SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname || '.' || p.proname = :n"
            ),
            {"n": name},
        ).first()
        if exists is None:
            continue
        connection.execute(text(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC, {roles}"))
        for role in holders:
            connection.execute(text(f"GRANT EXECUTE ON FUNCTION {signature} TO {role}"))
    # Identity columns need none, but a serial column's sequence would.
    for schema in schemas():
        writers = sorted(
            {
                r
                for t, g in GRANTS.items()
                if t.startswith(f"{schema}.")
                for r, s in g.items()
                if "I" in s.split()
            }
        )
        if (
            writers
            and connection.execute(
                text("SELECT 1 FROM pg_namespace WHERE nspname = :s"), {"s": schema}
            ).first()
        ):
            connection.execute(
                text(f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA {schema} TO {', '.join(writers)}")
            )
    return missing
