"""Tamper-evidence for the call record.

Every record carries the hash of the one before it. Editing record 400 changes
its hash, which breaks 401's `prev_hash`, and so on to the head: one altered
field invalidates everything after it, and verification is a linear scan rather
than a diff against a backup nobody took.

Be precise about what that proves, because this design does not support the
word "tamper-proof". It catches any edit to a covered field, any record deleted
from the middle, and any record inserted. It does not catch someone truncating
the tail and recomputing the rest, because a person with write access holds
everything needed to rebuild a consistent chain. Signed checkpoints published
elsewhere are what close that gap.

Every hash records the rule that produced it, inside the hashed material, so a
later change of rule can never make existing rows read as tampered with.
"""

from __future__ import annotations

import hashlib
import json
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

GENESIS = "0" * 64

CURRENT_HASH_VERSION = 3

# Fields covered by the hash. Explicit rather than "every column", because a
# column added later must not silently change how existing rows hash. Covered:
# the tenant, the application and the test flag (flipping it would move a live
# call out of the metrics), the call's metadata, and what decided it and what
# was found, so nobody with database access can change which policy acted or
# the findings unseen. The customer id and session id stay outside so that an
# erasure can replace them without breaking the chain.
_COVERED: dict[int, tuple[str, ...]] = {
    3: (
        "call_id",
        "organization_id",
        "application_id",
        "is_test",
        "seq",
        "created_at",
        "route",
        "provider",
        "model",
        "status",
        "tokens_in",
        "tokens_out",
        "cost_usd",
        "latency_ms",
        "prompt_sha256",
        "response_sha256",
        "risk_score",
        "outcome",
        "policy_id",
        "policy_mode",
        "policy_version",
        "shadow_outcome",
        "findings_sha256",
        "redactions",
        "error_code",
        "finish_reason",
        "cache_hit",
        "tokens_reasoning",
        "demo",
    ),
}

# Covered fields that are not columns: computed from the row, so editing the
# columns they come from changes the hash.
DERIVED = frozenset({"findings_sha256", "demo"})
# The provider id of the demo model; a literal here so hashing imports nothing.
_DEMO_PROVIDER = "demo"


def covered_fields(version: int = CURRENT_HASH_VERSION) -> tuple[str, ...]:
    return _COVERED[version]


def canonical_findings(signals: dict[str, Any] | None) -> str:
    """Finding kinds by side with their counts, as one exact string: no text,
    no positions. Exports carry it so the digest can be checked offline."""
    findings = (signals or {}).get("findings") or {}
    shaped = {
        str(kind): {str(side): int(n) for side, n in (places or {}).items()}
        for kind, places in findings.items()
    }
    return json.dumps(shaped, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _derived(field: str, row: dict[str, Any]) -> Any:
    if field == "findings_sha256":
        return hashlib.sha256(canonical_findings(row.get("signals")).encode()).hexdigest()
    return row.get("provider") == _DEMO_PROVIDER


def _stringify(value: Any, *, scale: int | None) -> str:
    """One representation per value, chosen so the database cannot change it.

    Numerics are quantised to the column's own scale with ROUND_HALF_UP, which
    is what Postgres NUMERIC does. Python's `Decimal.quantize` defaults to
    ROUND_HALF_EVEN. The two only disagree on exact halves, so the bug stays
    hidden until a value lands on one.
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if scale is not None:
        return str(Decimal(str(value)).quantize(Decimal(1).scaleb(-scale), rounding=ROUND_HALF_UP))
    return str(value)


def canonical_fields(row: dict[str, Any], scales: dict[str, int], version: int) -> dict[str, str]:
    """The covered fields as the exact strings that are hashed; exports carry these."""
    return {
        field: _stringify(
            _derived(field, row) if field in DERIVED else row.get(field), scale=scales.get(field)
        )
        for field in _COVERED[version]
    }


def canonical(row: dict[str, Any], scales: dict[str, int], version: int) -> str:
    """A byte-for-byte reproducible serialisation of the covered fields."""
    return json.dumps(
        canonical_fields(row, scales, version),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def row_hash(
    row: dict[str, Any],
    prev_hash: str,
    *,
    scales: dict[str, int],
    version: int = CURRENT_HASH_VERSION,
) -> str:
    """SHA-256 over the version, the previous hash, and this row's canonical form.

    The version is inside the hashed material, so a row cannot be replayed under
    a different rule than the one it was written with.
    """
    material = f"v{version}|{prev_hash}|{canonical(row, scales, version)}".encode()
    return hashlib.sha256(material).hexdigest()


def verify_chain(
    rows: list[dict[str, Any]], *, scales: dict[str, int], start: str = GENESIS
) -> dict[str, Any]:
    """Walk the chain and report the first row that does not hold.

    The first break only: after one, every later row fails too, and listing them
    all reports one tampering event as thousands while burying the position that
    matters. `start` is where the chain begins: genesis, or the hash of the last
    row retention removed.
    """
    prev = start
    for position, row in enumerate(rows):
        stored_prev = str(row.get("prev_hash", ""))
        if stored_prev != prev:
            return {
                "valid": False,
                "checked": position,
                "broken_at": row.get("call_id"),
                "seq": row.get("seq"),
                "reason": (
                    "prev_hash does not match the previous row's hash. A row before this "
                    "one was edited, deleted, or inserted."
                ),
                "expected": prev,
                "found": stored_prev,
            }

        version = int(row.get("hash_version") or CURRENT_HASH_VERSION)
        if version not in _COVERED:
            return {
                "valid": False,
                "checked": position,
                "broken_at": row.get("call_id"),
                "seq": row.get("seq"),
                "reason": f"row was written under unknown hash version {version}.",
            }

        recomputed = row_hash(row, prev, scales=scales, version=version)
        if recomputed != str(row.get("row_hash", "")):
            return {
                "valid": False,
                "checked": position,
                "broken_at": row.get("call_id"),
                "seq": row.get("seq"),
                "reason": "row_hash does not match the row's contents, so this row was edited.",
                "expected": recomputed,
                "found": row.get("row_hash"),
            }
        prev = recomputed

    return {"valid": True, "checked": len(rows), "head": prev}
