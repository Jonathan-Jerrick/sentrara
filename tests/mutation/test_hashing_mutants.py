"""The ledger hash, frozen: a row written today must hash the same after any
refactor, or every existing chain reports itself as tampered with. And the
exact report `verify_chain` gives for each kind of break."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from app.core.hashing import GENESIS, canonical, canonical_findings, row_hash, verify_chain

SCALES = {"cost_usd": 8, "latency_ms": 2, "risk_score": 4}

# Chosen to reach every branch of the canonical form: a demo call, a non-ASCII
# model and finding kind, values on exact halves, None, both booleans.
ROW: dict[str, Any] = {
    "call_id": uuid.UUID(int=1),
    "organization_id": uuid.UUID(int=2),
    "application_id": uuid.UUID(int=3),
    "is_test": True,
    "seq": 7,
    "created_at": datetime(2026, 9, 10, 12, 0, 5, tzinfo=UTC),
    "route": "chat.completions",
    "provider": "demo",
    "model": "मॉडल-1",
    "status": "ok",
    "tokens_in": 10,
    "tokens_out": 20,
    "cost_usd": Decimal("0.000012345"),
    "latency_ms": Decimal("412.505"),
    "prompt_sha256": "a" * 64,
    "response_sha256": "",
    "risk_score": Decimal("0.45"),
    "outcome": "flagged",
    "policy_id": None,
    "policy_mode": "shadow",
    "policy_version": 2,
    "shadow_outcome": None,
    "signals": {"findings": {"pii.email": {"response": 1, "prompt": 2}, "pii.नाम": {"prompt": 1}}},
    "redactions": 0,
    "error_code": None,
    "finish_reason": "stop",
    "cache_hit": False,
    "tokens_reasoning": 0,
}

CANONICAL = (
    '{"application_id":"00000000-0000-0000-0000-000000000003","cache_hit":"false",'
    '"call_id":"00000000-0000-0000-0000-000000000001","cost_usd":"0.00001235",'
    '"created_at":"2026-09-10 12:00:05+00:00","demo":"true","error_code":"",'
    '"findings_sha256":"0cf10a624215449a946ac91f2ee399fbf57b45a41ac0205bed9e04b16dc6df5f",'
    '"finish_reason":"stop","is_test":"true","latency_ms":"412.51","model":"मॉडल-1",'
    '"organization_id":"00000000-0000-0000-0000-000000000002","outcome":"flagged",'
    '"policy_id":"","policy_mode":"shadow","policy_version":"2","prompt_sha256":"' + "a" * 64 + '",'
    '"provider":"demo","redactions":"0","response_sha256":"","risk_score":"0.4500",'
    '"route":"chat.completions","seq":"7","shadow_outcome":"","status":"ok","tokens_in":"10",'
    '"tokens_out":"20","tokens_reasoning":"0"}'
)
HASH = "c5df5d027a8ee9ebd7f93e4ad90f21f2f09a389f79d1f9813fac44eb77df9cc9"


def test_the_canonical_form_and_hash_of_a_known_row_never_change() -> None:
    assert canonical_findings(ROW["signals"]) == (
        '{"pii.email":{"prompt":2,"response":1},"pii.नाम":{"prompt":1}}'
    )
    assert canonical(ROW, SCALES, 3) == CANONICAL
    assert row_hash(ROW, GENESIS, scales=SCALES) == HASH


def chained(count: int) -> list[dict[str, Any]]:
    rows, prev = [], GENESIS
    for seq in range(1, count + 1):
        row = {**ROW, "call_id": uuid.UUID(int=seq), "seq": seq, "prev_hash": prev}
        row["row_hash"] = prev = row_hash(row, prev, scales=SCALES)
        rows.append(row)
    return rows


def test_a_broken_link_is_reported_with_both_hashes() -> None:
    rows = chained(3)
    del rows[1]["prev_hash"]
    assert verify_chain(rows, scales=SCALES) == {
        "valid": False,
        "checked": 1,
        "broken_at": uuid.UUID(int=2),
        "seq": 2,
        "reason": (
            "prev_hash does not match the previous row's hash. A row before this "
            "one was edited, deleted, or inserted."
        ),
        "expected": rows[0]["row_hash"],
        "found": "",
    }


def test_an_unknown_rule_is_reported_at_its_row() -> None:
    rows = chained(2)
    rows[1]["hash_version"] = 99
    assert verify_chain(rows, scales=SCALES) == {
        "valid": False,
        "checked": 1,
        "broken_at": uuid.UUID(int=2),
        "seq": 2,
        "reason": "row was written under unknown hash version 99.",
    }


def test_an_edited_row_is_reported_with_the_hash_it_should_have() -> None:
    rows = chained(2)
    expected = rows[1]["row_hash"]
    rows[1]["row_hash"] = "f" * 64
    assert verify_chain(rows, scales=SCALES) == {
        "valid": False,
        "checked": 1,
        "broken_at": uuid.UUID(int=2),
        "seq": 2,
        "reason": "row_hash does not match the row's contents, so this row was edited.",
        "expected": expected,
        "found": "f" * 64,
    }
