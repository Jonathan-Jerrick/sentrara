"""The audit chain's pure parts: the hashed form of an event, frozen; customer
ids lifted out of the hash and put back; and the whole report `verify` gives,
checkpoints included, read through a stub session as in the property tests.
The queries themselves need Postgres and are not judged here."""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, cast

import pytest
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import TextClause

from app.core import signing
from app.core.config import get_settings
from app.core.hashing import GENESIS
from app.db.models import AuditCheckpoint, AuditEvent
from app.modules.audit import chain

ORG = uuid.UUID(int=2)
# Random per run, so no signing key sits in the repository.
KEY = uuid.uuid4().hex + uuid.uuid4().hex


def test_the_hashed_form_of_an_event_never_changes() -> None:
    row = {
        "id": uuid.UUID(int=1),
        "organization_id": ORG,
        "seq": 3,
        # Any zone in, UTC out.
        "at": datetime(2026, 9, 10, 17, 30, tzinfo=timezone(timedelta(hours=5, minutes=30))),
        "member_id": uuid.UUID(int=4),
        "action": "policy.updated",
        "target_type": "policy",
        "target_id": 0,
        "before": {"b": 1, "a": "नाम"},
        "after": None,
        "ip": "203.0.113.9",
    }
    fields = chain.canonical(row)
    assert fields == {
        "id": "00000000-0000-0000-0000-000000000001",
        "organization_id": "00000000-0000-0000-0000-000000000002",
        "seq": "3",
        "at": "2026-09-10T12:00:00+00:00",
        "member_id": "00000000-0000-0000-0000-000000000004",
        "action": "policy.updated",
        "target_type": "policy",
        "target_id": "0",
        "before": '{"a":"नाम","b":1}',
        "after": "",
        "ip": "203.0.113.9",
    }
    assert chain.hash_canonical(fields, "0" * 64) == (
        "8f7c3d1d9115ae657a891b7ee6e22fe59b910152f8071a1ab0b62a0fe5b06dbf"
    )


def test_missing_optional_fields_hash_as_empty() -> None:
    row = {
        "id": uuid.UUID(int=1),
        "organization_id": ORG,
        "seq": 1,
        "at": "2026-01-01T00:00:00+00:00",
        "action": "x",
        "target_type": "y",
        "target_id": None,
    }
    fields = chain.canonical(row)
    assert [fields[k] for k in ("member_id", "target_id", "before", "after", "ip")] == [""] * 5
    assert chain.canonical({**row, "after": {"b": 2, "a": 1}})["after"] == '{"a":1,"b":2}'


def test_the_hashed_time_does_not_depend_on_the_servers_zone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A worker in another zone must hash the same event to the same value.
    monkeypatch.setenv("TZ", "Asia/Kolkata")
    time.tzset()
    try:
        at = chain.canonical(
            {
                "id": 1,
                "organization_id": ORG,
                "seq": 1,
                "at": datetime(2026, 1, 1, tzinfo=UTC),
                "action": "x",
                "target_type": "y",
            }
        )["at"]
    finally:
        monkeypatch.undo()
        time.tzset()
    assert at == "2026-01-01T00:00:00+00:00"


def test_customer_ids_are_lifted_into_numbered_subjects_and_put_back() -> None:
    before = {
        "customer": "c-1",
        "nested": {"external_id": "c-2"},
        "customers": ["c-1", "c-3", 5, "subject:9"],
        "items": [{"customer_id": "c-4"}],
        "tags": ["c-1"],
        "other": "c-5",
        "external_id": "subject:9",
    }
    lifted_before, lifted_after, subjects = chain.lift(before, {"customer_id": "c-2"}, None)
    assert lifted_before == {
        "customer": "subject:1",
        "nested": {"external_id": "subject:2"},
        "customers": ["subject:1", "subject:3", 5, "subject:9"],
        "items": [{"customer_id": "subject:4"}],
        "tags": ["c-1"],
        "other": "c-5",
        "external_id": "subject:9",
    }
    assert lifted_after == {"customer_id": "subject:2"}
    assert subjects == {
        "subject:1": "c-1",
        "subject:2": "c-2",
        "subject:3": "c-3",
        "subject:4": "c-4",
    }
    assert chain.resolve(lifted_before, subjects) == {**before, "external_id": "subject:9"}


def test_lifting_continues_the_numbering_and_leaves_absent_values_absent() -> None:
    lifted_before, lifted_after, subjects = chain.lift(
        None, {"customer": "c-1", "external_id": "c-9"}, {"subject:1": "c-1"}
    )
    assert lifted_before is None
    assert lifted_after == {"customer": "subject:1", "external_id": "subject:2"}
    assert subjects == {"subject:1": "c-1", "subject:2": "c-9"}
    assert chain.lift(None, None, None) == (None, None, None)
    assert chain.resolve({"customer": "subject:1"}, None) == {"customer": "subject:1"}


def test_the_advisory_lock_key_is_a_signed_32_bit_integer() -> None:
    assert chain._lock_key(uuid.UUID(int=5)) == 5 - 0x4000_0000
    assert chain._lock_key(uuid.UUID(int=(1 << 128) - 1)) == 0x7FFF_FFFF - 0x4000_0000


# --------------------------------------------------------------------------
# verify, through a stub session
# --------------------------------------------------------------------------


class _Rows:
    def __init__(self, rows: list[Any], count: int = 0) -> None:
        self.rows, self.count = rows, count

    def scalars(self) -> _Rows:
        return self

    def all(self) -> list[Any]:
        return self.rows

    def scalar_one(self) -> int:
        return self.count


class _Session:
    def __init__(self, events: list[AuditEvent], marks: list[AuditCheckpoint], unchained: int):
        self.events, self.marks, self.unchained = events, marks, unchained

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> _Rows:
        if isinstance(statement, TextClause):
            return _Rows([], self.unchained)
        entity = statement.column_descriptions[0]["entity"]
        return _Rows(self.events if entity is AuditEvent else self.marks)


def events(count: int) -> list[AuditEvent]:
    out, prev = [], GENESIS
    for seq in range(1, count + 1):
        event = AuditEvent(
            id=uuid.UUID(int=100 + seq),
            organization_id=ORG,
            action="member.added",
            target_type="member",
            ip="",
            at=datetime(2026, 1, 1, tzinfo=UTC),
            seq=seq,
            prev_hash=prev,
            hash_version=chain.HASH_VERSION,
        )
        event.row_hash = prev = chain.hash_canonical(chain.canonical(chain._as_row(event)), prev)
        out.append(event)
    return out


def mark(seq: int, head_hash: str | None, *, key: str = KEY) -> AuditCheckpoint:
    assert head_hash is not None
    return AuditCheckpoint(
        organization_id=ORG,
        seq=seq,
        head_hash=head_hash,
        algorithm=signing.ALGORITHM,
        signature=signing.sign(key, "audit", str(ORG), seq, head_hash),
        at=datetime(2026, 1, 2, tzinfo=UTC),
    )


def verify(
    found: list[AuditEvent], marks: list[AuditCheckpoint], unchained: int = 0, limit: int = 5000
) -> dict[str, Any]:
    session = cast(AsyncSession, _Session(found, marks, unchained))
    return asyncio.run(chain.verify(session, ORG, limit=limit))


@pytest.fixture(autouse=True)
def signing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "checkpoint_key", KEY)


def test_a_whole_report_with_a_good_and_a_forged_checkpoint() -> None:
    chained = events(3)
    good = mark(2, chained[1].row_hash)
    forged = mark(3, chained[2].row_hash, key=uuid.uuid4().hex * 2)
    result = verify(chained, [good, forged], unchained=4)
    assert result == {
        "valid": True,
        "checked": 3,
        "unchained": 4,
        "head": chained[2].row_hash,
        "truncated": False,
        "checkpoints": [
            {
                "seq": 2,
                "at": "2026-01-02T00:00:00+00:00",
                "signature_valid": True,
                "row_present": True,
                "row_matches": True,
            },
            {
                "seq": 3,
                "at": "2026-01-02T00:00:00+00:00",
                "signature_valid": False,
                "row_present": True,
                "row_matches": True,
            },
        ],
        "checkpoints_valid": False,
        "last_signed_seq": 2,
    }


def test_a_checkpoint_over_a_missing_or_different_row_is_not_valid() -> None:
    chained = events(2)
    missing = mark(7, "e" * 64)
    different = mark(1, "d" * 64)
    result = verify(chained, [different, missing])
    assert [(c["row_present"], c["row_matches"]) for c in result["checkpoints"]] == [
        (True, False),
        (False, False),
    ]
    assert result["checkpoints_valid"] is False
    assert result["last_signed_seq"] is None
    assert verify(chained, [mark(2, chained[1].row_hash)])["checkpoints_valid"] is True


def test_a_partial_walk_only_vouches_for_checkpoints_inside_it() -> None:
    chained = events(3)
    inside, last, beyond = (
        mark(2, chained[1].row_hash),
        mark(3, chained[2].row_hash),
        mark(4, "c" * 64),
    )
    result = verify(chained, [inside, last, beyond], limit=3)
    assert result["truncated"] is True
    assert [c["seq"] for c in result["checkpoints"]] == [2, 3]
    assert result["checkpoints_valid"] is True


def test_the_default_walk_stops_at_five_thousand_events() -> None:
    session = cast(AsyncSession, _Session(events(5000), [], 0))
    assert asyncio.run(chain.verify(session, ORG))["truncated"] is True


@pytest.mark.parametrize("field", ["seq", "prev_hash"])
def test_a_gap_or_a_broken_link_is_reported_at_that_event(field: str) -> None:
    chained = events(3)
    if field == "seq":
        chained[1].seq = 5
    else:
        chained[1].prev_hash = "0" * 63 + "1"
    result = verify(chained, [])
    assert {k: result[k] for k in ("valid", "checked", "broken_at", "seq", "reason")} == {
        "valid": False,
        "checked": 1,
        "broken_at": str(chained[1].id),
        "seq": chained[1].seq,
        "reason": "An event before this one was edited, deleted or inserted.",
    }
    assert result["head"] == chained[0].row_hash


def test_an_edited_event_is_reported_as_such() -> None:
    chained = events(2)
    chained[1].action = "member.removed"
    result = verify(chained, [])
    assert {k: result[k] for k in ("valid", "checked", "broken_at", "seq", "reason")} == {
        "valid": False,
        "checked": 1,
        "broken_at": str(chained[1].id),
        "seq": 2,
        "reason": "This event's contents no longer match its hash.",
    }


def test_an_event_without_a_recorded_rule_is_read_as_the_first_rule() -> None:
    chained = events(2)
    for event in chained:
        event.hash_version = None
    assert verify(chained, [])["valid"] is True
