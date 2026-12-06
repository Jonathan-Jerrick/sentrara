"""The ledger chain.

Python's `Decimal.quantize` rounds halves to even and Postgres NUMERIC rounds
them away from zero, so a value on an exact half must hash as the database
reads it back, or every row after it reports itself as edited.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from app.core.hashing import (
    CURRENT_HASH_VERSION,
    GENESIS,
    canonical,
    covered_fields,
    row_hash,
    verify_chain,
)

SCALES = {"cost_usd": 8, "latency_ms": 2, "risk_score": 4}


def make_row(seq: int, prev: str, **overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "call_id": str(uuid.uuid4()),
        "organization_id": "org-1",
        "application_id": "app-1",
        "is_test": False,
        "seq": seq,
        "created_at": datetime(2026, 9, 10, 12, 0, seq, tzinfo=UTC),
        "route": "chat.completions",
        "provider": "groq",
        "model": "openai/gpt-oss-20b",
        "status": "ok",
        "tokens_in": 10,
        "tokens_out": 20,
        "cost_usd": Decimal("0.00001234"),
        "latency_ms": Decimal("412.50"),
        "prompt_sha256": "a" * 64,
        "response_sha256": "b" * 64,
        "risk_score": Decimal("0.0000"),
        "outcome": "allowed",
        "policy_id": uuid.UUID(int=7),
        "policy_mode": "enforce",
        "policy_version": 2,
        "shadow_outcome": "flagged",
        "signals": {"findings": {"pii.aadhaar": {"prompt": 1}}, "risk": 0.45},
        "redactions": 1,
        "error_code": None,
        "finish_reason": "stop",
        "cache_hit": False,
        "tokens_reasoning": 3,
        "customer_id": "cust-1",
        "session_id": "s-1",
        "prev_hash": prev,
        "hash_version": CURRENT_HASH_VERSION,
    }
    row.update(overrides)
    row["row_hash"] = row_hash(row, prev, scales=SCALES)
    return row


def chain(length: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    prev = GENESIS
    for seq in range(1, length + 1):
        row = make_row(seq, prev)
        rows.append(row)
        prev = row["row_hash"]
    return rows


def test_an_untouched_chain_verifies() -> None:
    result = verify_chain(chain(20), scales=SCALES)
    assert result["valid"] is True
    assert result["checked"] == 20


def test_editing_a_field_breaks_the_row_that_carries_it() -> None:
    rows = chain(10)
    rows[4]["tokens_out"] = 999

    result = verify_chain(rows, scales=SCALES)
    assert result["valid"] is False
    assert result["seq"] == 5
    assert "this row was edited" in result["reason"]


def test_removing_a_row_breaks_the_link_after_it() -> None:
    rows = chain(10)
    del rows[3]

    result = verify_chain(rows, scales=SCALES)
    assert result["valid"] is False
    assert result["seq"] == 5


def test_only_the_first_break_is_reported() -> None:
    """One tampering event must not read as thousands, or the position that
    matters is buried."""
    rows = chain(10)
    rows[2]["model"] = "something-else"
    rows[7]["model"] = "something-else"

    result = verify_chain(rows, scales=SCALES)
    assert result["seq"] == 3


def test_a_value_on_an_exact_half_survives_the_database_round_trip() -> None:
    """0.0000365 at scale 8 is not the interesting case; a value that lands
    exactly on the last retained digit is. Banker's rounding sends it down and
    Postgres sends it up, and the row then reports itself as edited."""
    half = Decimal("0.000012345")  # scale 8 keeps eight places; this has nine

    written = make_row(1, GENESIS, cost_usd=half)
    # What Postgres hands back: NUMERIC(14,8) rounds the half away from zero.
    read_back = dict(written, cost_usd=Decimal("0.00001235"))

    assert verify_chain([read_back], scales=SCALES)["valid"] is True


def test_a_row_written_under_an_unknown_rule_is_reported_as_such() -> None:
    """Not silently accepted, and not indistinguishable from tampering."""
    rows = chain(3)
    rows[1]["hash_version"] = 99

    result = verify_chain(rows, scales=SCALES)
    assert result["valid"] is False
    assert "unknown hash version" in result["reason"]


def test_the_version_is_inside_the_hashed_material() -> None:
    """A row must not be replayable under a rule other than the one that wrote it."""
    row = make_row(1, GENESIS)

    assert row_hash(row, GENESIS, scales=SCALES, version=3) == row["row_hash"]
    relabelled = f"v4|{GENESIS}|{canonical(row, SCALES, 3)}".encode()
    assert hashlib.sha256(relabelled).hexdigest() != row["row_hash"]


# ---------------------------------------------------------------------------
# the tenant, the application and the test flag
# ---------------------------------------------------------------------------


def test_moving_a_call_to_another_organisation_breaks_it() -> None:
    rows = chain(4)
    rows[1]["organization_id"] = "org-2"
    result = verify_chain(rows, scales=SCALES)
    assert result["valid"] is False
    assert result["seq"] == 2


def test_moving_a_call_to_another_application_breaks_it() -> None:
    rows = chain(4)
    rows[2]["application_id"] = "app-2"
    assert verify_chain(rows, scales=SCALES)["seq"] == 3


def test_relabelling_a_live_call_as_test_breaks_it() -> None:
    """Test calls are left out of the metrics, so flipping the flag would hide
    a real call from the dashboard without touching anything else."""
    rows = chain(3)
    rows[0]["is_test"] = True
    assert verify_chain(rows, scales=SCALES)["valid"] is False


# --------------------------------------------------------------------------
# version 3: what decided the call and what was found
# --------------------------------------------------------------------------

_V3_EDITS: dict[str, Any] = {
    "policy_id": uuid.UUID(int=8),
    "policy_mode": "shadow",
    "policy_version": 1,
    "shadow_outcome": "blocked",
    "redactions": 0,
    "error_code": "suspended_by_policy",
    "finish_reason": "length",
    "cache_hit": True,
    "tokens_reasoning": 0,
    "provider": "demo",
}


def test_version_3_covers_the_decision_and_the_findings_but_not_the_customer() -> None:
    fields = set(covered_fields(3))
    assert {"organization_id", "application_id", "is_test", "seq", "outcome"} <= fields
    assert {
        "policy_id", "policy_mode", "policy_version", "shadow_outcome", "findings_sha256",
        "redactions", "error_code", "finish_reason", "cache_hit", "tokens_reasoning", "demo",
    } <= fields  # fmt: skip
    assert not {"customer_id", "session_id"} & fields
    assert CURRENT_HASH_VERSION == 3


def test_changing_any_newly_covered_field_breaks_a_version_3_row() -> None:
    for field, value in _V3_EDITS.items():
        rows = chain(3)
        rows[1][field] = value
        result = verify_chain(rows, scales=SCALES)
        assert result["valid"] is False, field
        assert result["seq"] == 2, field


def test_changing_the_findings_breaks_it_and_their_order_does_not() -> None:
    rows = chain(3)
    rows[1]["signals"] = {**rows[1]["signals"], "findings": {"pii.pan": {"prompt": 1}}}
    assert verify_chain(rows, scales=SCALES)["valid"] is False
    rows = chain(3)
    rows[1]["signals"] = {"risk": 0.9, "findings": {"pii.aadhaar": {"prompt": 1}}}
    assert verify_chain(rows, scales=SCALES)["valid"] is True


def test_the_customer_and_session_ids_stay_outside_so_erasure_works() -> None:
    rows = chain(3)
    rows[1]["customer_id"] = "erased-0123"
    rows[1]["session_id"] = "erased-4567"
    assert verify_chain(rows, scales=SCALES)["valid"] is True
