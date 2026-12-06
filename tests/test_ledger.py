"""Building a chain link, without a database.

The append itself needs Postgres and is exercised against a live instance. What
is checked here is the part that decides whether the ledger means anything: that
a row hashes over its predecessor, that editing a field breaks it, and that the
advisory lock key stays inside the range Postgres accepts.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from app.core.hashing import GENESIS, verify_chain
from app.modules.ledger.writer import SCALES, lock_key, to_row

# Postgres advisory locks take int4. A key outside this range raises
# NumericValueOutOfRange, which would fail the append for one unlucky organisation
# and nobody else.
INT4_MIN, INT4_MAX = -2_147_483_648, 2_147_483_647


def payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "call_id": str(uuid.uuid4()),
        "organization_id": str(uuid.uuid4()),
        "application_id": str(uuid.uuid4()),
        "created_at": datetime.now(UTC).isoformat(),
        "provider": "groq",
        "model": "llama-3.1-8b-instant",
        "status": "ok",
        "tokens_in": 12,
        "tokens_out": 34,
        "cost_usd": "0.00001234",
        "latency_ms": 210.5,
        "prompt_sha256": "a" * 64,
        "response_sha256": "b" * 64,
        "risk_score": 0.25,
        "outcome": "allowed",
    }
    base.update(overrides)
    return base


def test_the_lock_key_fits_in_an_int4_for_any_organization_id() -> None:
    for _ in range(2000):
        assert INT4_MIN <= lock_key(uuid.uuid4()) <= INT4_MAX


def test_the_first_row_links_to_genesis() -> None:
    row = to_row(payload(), seq=1, prev_hash=GENESIS)
    assert row["prev_hash"] == GENESIS
    assert len(row["row_hash"]) == 64


def test_a_chain_of_rows_verifies() -> None:
    org = str(uuid.uuid4())
    rows = []
    prev = GENESIS
    for seq in range(1, 6):
        row = to_row(payload(organization_id=org), seq=seq, prev_hash=prev)
        rows.append(row)
        prev = row["row_hash"]

    assert verify_chain(rows, scales=SCALES)["valid"] is True


def test_editing_a_covered_field_breaks_the_chain() -> None:
    org = str(uuid.uuid4())
    rows = []
    prev = GENESIS
    for seq in range(1, 6):
        row = to_row(payload(organization_id=org), seq=seq, prev_hash=prev)
        rows.append(row)
        prev = row["row_hash"]

    # Someone quietly reduces what a call cost.
    rows[2]["cost_usd"] = rows[2]["cost_usd"] / 2

    result = verify_chain(rows, scales=SCALES)
    assert result["valid"] is False
    assert result["seq"] == 3


def test_removing_a_row_from_the_middle_breaks_the_chain() -> None:
    org = str(uuid.uuid4())
    rows = []
    prev = GENESIS
    for seq in range(1, 6):
        row = to_row(payload(organization_id=org), seq=seq, prev_hash=prev)
        rows.append(row)
        prev = row["row_hash"]

    del rows[2]

    assert verify_chain(rows, scales=SCALES)["valid"] is False


def test_the_same_call_recorded_twice_hashes_the_same() -> None:
    """Determinism is what makes verification meaningful. If the hash moved
    between runs, every check would report tampering."""
    fixed = payload()
    first = to_row(fixed, seq=7, prev_hash="c" * 64)
    second = to_row(fixed, seq=7, prev_hash="c" * 64)
    assert first["row_hash"] == second["row_hash"]


def test_an_unpriced_model_records_zero_rather_than_a_guess() -> None:
    row = to_row(payload(cost_usd=None), seq=1, prev_hash=GENESIS)
    assert row["cost_usd"] == 0


def test_the_detector_evidence_reaches_the_row() -> None:
    """`to_row` is an explicit field list, so a column added to the model is
    not written until it is named here. The failure is silent: the insert
    succeeds, the column takes its default, and every row reads as though no
    detector ever ran."""
    evidence = {"prompt": {"patterns": {"tier": 0, "ms": 0.4, "signals": {}}}}
    row = to_row(payload(detectors=evidence), seq=1, prev_hash=GENESIS)
    assert row["detectors"] == evidence


def test_cache_hit_defaults_to_false() -> None:
    row = to_row(payload(), seq=1, prev_hash=GENESIS)
    assert row["cache_hit"] is False


def test_the_columns_outside_the_hash_do_not_enter_it() -> None:
    """The reason `_COVERED` is an explicit list. Detector evidence, the usage
    split and the customer's ids stay outside every version."""
    fixed = payload()
    plain = to_row(fixed, seq=3, prev_hash="d" * 64)
    enriched = to_row(
        fixed
        | {
            "detectors": {"prompt": {"patterns": {}}},
            "usage_by_reason": {"latest": 3},
            "customer_id": "cust-9",
            "session_id": "s-9",
        },
        seq=3,
        prev_hash="d" * 64,
    )
    assert plain["row_hash"] == enriched["row_hash"]


def test_version_3_covers_the_deciding_policy_and_the_cache_flag() -> None:
    fixed = payload()
    plain = to_row(fixed, seq=3, prev_hash="d" * 64)
    for change in ({"cache_hit": True}, {"policy_version": 4}, {"policy_mode": "shadow"}):
        assert to_row(fixed | change, seq=3, prev_hash="d" * 64)["row_hash"] != plain["row_hash"]


def test_a_row_has_no_place_for_text() -> None:
    """Text sent by mistake must have nowhere to land."""
    row = to_row(payload(prompt="hello", response="world"), seq=1, prev_hash=GENESIS)
    assert "prompt" not in row
    assert "response" not in row
    assert "hello" not in str(row)
    assert "world" not in str(row)


def test_the_tenant_and_the_key_reach_the_row() -> None:
    key_id = str(uuid.uuid4())
    fixed = payload(api_key_id=key_id, is_test=True, customer_id="cust_10482")
    row = to_row(fixed, seq=1, prev_hash=GENESIS)

    assert str(row["organization_id"]) == fixed["organization_id"]
    assert str(row["application_id"]) == fixed["application_id"]
    assert str(row["api_key_id"]) == key_id
    assert row["is_test"] is True
    assert row["customer_id"] == "cust_10482"
    assert row["hash_version"] == 3


def test_the_test_flag_is_inside_the_hash() -> None:
    fixed = payload()
    live = to_row(fixed | {"is_test": False}, seq=1, prev_hash=GENESIS)
    test = to_row(fixed | {"is_test": True}, seq=1, prev_hash=GENESIS)
    assert live["row_hash"] != test["row_hash"]


def test_every_column_the_model_has_is_written() -> None:
    """`to_row` is an explicit list; a column it omits silently takes its default."""
    from app.db.models import CallRecord

    row = to_row(payload(), seq=1, prev_hash=GENESIS)
    assert set(row) == {c.name for c in CallRecord.__table__.columns}
