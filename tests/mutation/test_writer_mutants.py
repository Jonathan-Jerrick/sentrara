"""The ledger writer's pure parts: every queued field lands in its column, absent
ones take the stated default, and the checkpoint row it signs."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, cast

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import signing
from app.core.config import get_settings
from app.core.hashing import CURRENT_HASH_VERSION, GENESIS, row_hash
from app.db.models import Checkpoint
from app.modules.ledger import writer

ORG = uuid.UUID(int=2)
# Random per run, so no signing key sits in the repository.
KEY = uuid.uuid4().hex + uuid.uuid4().hex

MINIMAL: dict[str, Any] = {
    "call_id": str(uuid.UUID(int=1)),
    "created_at": "2026-09-10T12:00:05+00:00",
    "organization_id": str(ORG),
    "application_id": str(uuid.UUID(int=3)),
    "provider": "groq",
    "model": "openai/gpt-oss-20b",
    "prompt_sha256": "a" * 64,
}

FULL: dict[str, Any] = {
    **MINIMAL,
    "api_key_id": str(uuid.UUID(int=4)),
    "is_test": True,
    "route": "responses",
    "status": "blocked",
    "tokens_in": 11,
    "tokens_out": 22,
    "tokens_reasoning": 3,
    "cost_usd": 0.0001,
    "latency_ms": 412.5,
    "ttft_ms": 88.25,
    "overhead_ms": 7.5,
    "response_sha256": "b" * 64,
    "risk_score": 0.45,
    "outcome": "blocked",
    "signals": {"findings": {"pii.email": {"prompt": 1}}},
    "policy_id": str(uuid.UUID(int=5)),
    "policy_mode": "enforce",
    "policy_version": "2",
    "shadow_outcome": "flagged",
    "customer_id": "cust-1",
    "session_id": "s-1",
    "idempotency_key": "idem-1",
    "error_code": "policy_blocked",
    "finish_reason": "stop",
    "cache_hit": True,
    "detectors": {"patterns": {"ran": True}},
    "redactions": 2,
    "consent_training": True,
    "usage_by_reason": {"latest": 11},
}


def test_every_queued_field_lands_in_its_column() -> None:
    row = writer.to_row(FULL, seq=9, prev_hash=GENESIS)
    expected = {
        "call_id": uuid.UUID(int=1),
        "created_at": datetime(2026, 9, 10, 12, 0, 5, tzinfo=UTC),
        "organization_id": ORG,
        "application_id": uuid.UUID(int=3),
        "api_key_id": uuid.UUID(int=4),
        "is_test": True,
        "seq": 9,
        "route": "responses",
        "provider": "groq",
        "model": "openai/gpt-oss-20b",
        "status": "blocked",
        "tokens_in": 11,
        "tokens_out": 22,
        "tokens_reasoning": 3,
        "cost_usd": Decimal("0.0001"),
        "latency_ms": Decimal("412.5"),
        "ttft_ms": Decimal("88.25"),
        "overhead_ms": Decimal("7.5"),
        "prompt_sha256": "a" * 64,
        "response_sha256": "b" * 64,
        "risk_score": Decimal("0.45"),
        "outcome": "blocked",
        "signals": {"findings": {"pii.email": {"prompt": 1}}},
        "policy_id": uuid.UUID(int=5),
        "policy_mode": "enforce",
        "policy_version": 2,
        "shadow_outcome": "flagged",
        "customer_id": "cust-1",
        "session_id": "s-1",
        "idempotency_key": "idem-1",
        "error_code": "policy_blocked",
        "finish_reason": "stop",
        "cache_hit": True,
        "detectors": {"patterns": {"ran": True}},
        "redactions": 2,
        "consent_training": True,
        "usage_by_reason": {"latest": 11},
        "prev_hash": GENESIS,
        "hash_version": CURRENT_HASH_VERSION,
    }
    expected["row_hash"] = row_hash(expected, GENESIS, scales=writer.SCALES)
    assert row == expected


def test_absent_fields_take_their_defaults() -> None:
    row = writer.to_row(MINIMAL, seq=1, prev_hash=GENESIS)
    defaults = {k: row[k] for k in row if k not in MINIMAL and k not in ("seq", "prev_hash")}
    assert defaults == {
        "api_key_id": None,
        "is_test": False,
        "route": "chat.completions",
        "status": "ok",
        "tokens_in": 0,
        "tokens_out": 0,
        "tokens_reasoning": 0,
        "cost_usd": Decimal(0),
        "latency_ms": Decimal(0),
        "ttft_ms": None,
        "overhead_ms": Decimal(0),
        "response_sha256": "",
        "risk_score": Decimal(0),
        "outcome": "allowed",
        "signals": {},
        "policy_id": None,
        "policy_mode": None,
        "policy_version": None,
        "shadow_outcome": None,
        "customer_id": None,
        "session_id": None,
        "idempotency_key": None,
        "error_code": None,
        "finish_reason": None,
        "cache_hit": False,
        "detectors": {},
        "redactions": 0,
        "consent_training": False,
        "usage_by_reason": {},
        "hash_version": CURRENT_HASH_VERSION,
        "row_hash": row["row_hash"],
    }
    assert row["created_at"] == datetime(2026, 9, 10, 12, 0, 5, tzinfo=UTC)


def test_the_lock_key_is_a_signed_32_bit_integer() -> None:
    assert writer.lock_key(uuid.UUID(int=5)) == 5 - 0x4000_0000
    assert writer.lock_key(uuid.UUID(int=(1 << 128) - 1)) == 0x7FFF_FFFF - 0x4000_0000


class _Recorder:
    def __init__(self) -> None:
        self.added: list[Any] = []

    def add(self, row: Any) -> None:
        self.added.append(row)


@pytest.mark.parametrize("key", [KEY, None], ids=["signed", "unsigned"])
def test_a_checkpoint_records_the_head_and_whether_it_was_signed(
    key: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "checkpoint_key", key)
    session = _Recorder()
    writer._checkpoint(cast(AsyncSession, session), ORG, seq=50, head_hash="c" * 64)
    (mark,) = session.added
    assert isinstance(mark, Checkpoint)
    assert (mark.organization_id, mark.seq, mark.head_hash, mark.record_count) == (
        ORG,
        50,
        "c" * 64,
        50,
    )
    assert mark.algorithm == signing.ALGORITHM
    assert mark.signed is (key is not None)
    public = signing.public_key_hex(KEY)
    assert signing.verify(public, mark.signature, "ledger", str(ORG), 50, "c" * 64) is (
        key is not None
    )
