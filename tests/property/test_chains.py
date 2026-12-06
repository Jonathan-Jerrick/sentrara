"""The ledger and audit hash chains: any change to a covered field, and any
record deleted, inserted or moved, breaks verification at that record; the
fields kept outside the hash for erasure never do.

The ledger is checked with `hashing.verify_chain`, the pure walk its endpoint
uses, over rows built by the writer's own `to_row`. The audit chain's walk only
exists inside `chain.verify`, which reads through a session, so it gets a stub
session that hands back the events in `seq` order, as the query would.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, cast

from hypothesis import assume, given
from hypothesis import strategies as st
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import TextClause

from app.core.hashing import GENESIS, canonical_fields, covered_fields, verify_chain
from app.db.models import AuditEvent
from app.modules.audit import chain as audit
from app.modules.ledger.writer import SCALES, to_row

ORG = uuid.UUID(int=1)
WHEN = st.datetimes(
    min_value=datetime(2024, 1, 1), max_value=datetime(2031, 1, 1), timezones=st.just(UTC)
)
HEX64 = st.text("0123456789abcdef", min_size=64, max_size=64)
KINDS = ("pii.email", "pii.aadhaar", "secret.aws_access_key", "injection.possible")
findings = st.dictionaries(
    st.sampled_from(KINDS),
    st.dictionaries(st.sampled_from(("prompt", "response")), st.integers(0, 50), min_size=1),
    max_size=3,
)


def money(scale: int, digits: int) -> st.SearchStrategy[Decimal]:
    # Inside the column's own precision: a value Postgres cannot store never reaches the hash.
    bound = Decimal(10) ** (digits - scale) - Decimal(1).scaleb(-scale)
    return st.decimals(min_value=0, max_value=bound, places=scale + 2)


@st.composite
def payloads(draw: st.DrawFn) -> dict[str, Any]:
    return {
        "call_id": draw(st.uuids()),
        "created_at": draw(WHEN),
        "organization_id": ORG,
        "application_id": draw(st.uuids()),
        "is_test": draw(st.booleans()),
        "route": draw(st.sampled_from(("chat.completions", "responses"))),
        "provider": draw(st.sampled_from(("groq", "openai", "demo"))),
        "model": draw(st.text(min_size=1, max_size=20)),
        "status": draw(st.sampled_from(("ok", "error", "blocked"))),
        "tokens_in": draw(st.integers(0, 10**6)),
        "tokens_out": draw(st.integers(0, 10**6)),
        "tokens_reasoning": draw(st.integers(0, 10**5)),
        "cost_usd": draw(st.none() | money(8, 14)),
        "latency_ms": draw(money(2, 10)),
        "prompt_sha256": draw(HEX64),
        "response_sha256": draw(HEX64 | st.just("")),
        "risk_score": draw(money(4, 5)),
        "outcome": draw(st.sampled_from(("allowed", "flagged", "redacted", "blocked"))),
        "signals": {"findings": draw(findings), "risk": 0.5},
        "policy_id": draw(st.none() | st.uuids()),
        "policy_mode": draw(st.sampled_from((None, "enforce", "shadow"))),
        "policy_version": draw(st.none() | st.integers(1, 100)),
        "shadow_outcome": draw(st.sampled_from((None, "flagged", "blocked"))),
        "customer_id": draw(st.none() | st.text(max_size=20)),
        "session_id": draw(st.none() | st.text(max_size=20)),
        "error_code": draw(st.none() | st.text(max_size=10)),
        "finish_reason": draw(st.sampled_from((None, "stop", "length"))),
        "cache_hit": draw(st.booleans()),
        "redactions": draw(st.integers(0, 20)),
    }


def ledger(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    prev = GENESIS
    for seq, payload in enumerate(items, start=1):
        rows.append(to_row(payload, seq=seq, prev_hash=prev))
        prev = rows[-1]["row_hash"]
    return rows


chains = st.lists(payloads(), min_size=1, max_size=30).map(ledger)

# A replacement value per covered column, of the column's own type and range.
# `findings_sha256` and `demo` are derived: reached through `signals` and `provider`.
_TEXT = st.none() | st.text(max_size=20)
LEDGER_EDITS: dict[str, st.SearchStrategy[Any]] = {
    "call_id": st.uuids(),
    "organization_id": st.uuids(),
    "application_id": st.uuids(),
    "policy_id": st.none() | st.uuids(),
    "is_test": st.booleans(),
    "cache_hit": st.booleans(),
    "seq": st.integers(0, 10**6),
    "tokens_in": st.integers(0, 10**6),
    "tokens_out": st.integers(0, 10**6),
    "tokens_reasoning": st.integers(0, 10**6),
    "redactions": st.integers(0, 100),
    "policy_version": st.none() | st.integers(0, 100),
    "created_at": WHEN,
    "cost_usd": money(8, 14),
    "latency_ms": money(2, 10),
    "risk_score": money(4, 5),
    "signals": st.fixed_dictionaries({"findings": findings}),
    **{
        name: _TEXT
        for name in (
            "route",
            "provider",
            "model",
            "status",
            "prompt_sha256",
            "response_sha256",
            "outcome",
            "policy_mode",
            "shadow_outcome",
            "error_code",
            "finish_reason",
        )
    },
}


def test_every_covered_ledger_field_has_an_edit() -> None:
    derived = {"findings_sha256": "signals", "demo": "provider"}
    assert {derived.get(f, f) for f in covered_fields()} == set(LEDGER_EDITS)


@given(chains)
def test_an_untouched_ledger_chain_verifies(rows: list[dict[str, Any]]) -> None:
    result = verify_chain(rows, scales=SCALES)
    assert result["valid"]
    assert result["checked"] == len(rows)


@given(chains, st.data())
def test_editing_a_covered_ledger_field_breaks_the_chain_at_that_record(
    rows: list[dict[str, Any]], data: st.DataObject
) -> None:
    k = data.draw(st.integers(0, len(rows) - 1), label="record")
    name = data.draw(st.sampled_from(sorted(LEDGER_EDITS)), label="field")
    edited = {**rows[k], name: data.draw(LEDGER_EDITS[name], label="value")}
    # Only a change to what is hashed: 0.123456781 and 0.123456782 are one
    # value in a NUMERIC(14, 8) column, and None and "" are one empty field.
    assume(canonical_fields(edited, SCALES, 3) != canonical_fields(rows[k], SCALES, 3))
    rows[k] = edited

    result = verify_chain(rows, scales=SCALES)
    assert not result["valid"]
    assert result["checked"] == k
    assert result["reason"].startswith("row_hash does not match")


@given(chains, st.data())
def test_editing_a_stored_link_breaks_the_chain_at_that_record(
    rows: list[dict[str, Any]], data: st.DataObject
) -> None:
    k = data.draw(st.integers(0, len(rows) - 1), label="record")
    link = data.draw(st.sampled_from(("prev_hash", "row_hash")), label="link")
    forged = data.draw(HEX64.filter(lambda h: h != rows[k][link]), label="value")
    rows[k] = {**rows[k], link: forged}

    result = verify_chain(rows, scales=SCALES)
    assert not result["valid"]
    assert result["checked"] == k


@given(chains, st.data())
def test_deleting_a_ledger_record_breaks_the_chain_at_its_place(
    rows: list[dict[str, Any]], data: st.DataObject
) -> None:
    k = data.draw(st.integers(0, len(rows) - 1), label="deleted")
    del rows[k]
    result = verify_chain(rows, scales=SCALES)
    if k == len(rows):
        # Documented: a truncated tail is invisible to the chain alone; the
        # signed checkpoints are what catch it.
        assert result["valid"]
    else:
        assert not result["valid"]
        assert result["checked"] == k
        assert result["reason"].startswith("prev_hash does not match")


@given(chains, payloads(), st.data())
def test_inserting_a_ledger_record_breaks_the_chain_after_it(
    rows: list[dict[str, Any]], extra: dict[str, Any], data: st.DataObject
) -> None:
    # The strongest insert: correctly linked to the record before it and
    # correctly hashed. The record after it still names the old link.
    k = data.draw(st.integers(0, len(rows) - 1), label="inserted before")
    prev = rows[k - 1]["row_hash"] if k else GENESIS
    rows.insert(k, to_row(extra, seq=k + 1, prev_hash=prev))
    result = verify_chain(rows, scales=SCALES)
    assert not result["valid"]
    assert result["checked"] == k + 1


@given(chains.filter(lambda rows: len(rows) >= 2), st.data())
def test_reordering_ledger_records_breaks_the_chain_at_the_first_moved(
    rows: list[dict[str, Any]], data: st.DataObject
) -> None:
    i = data.draw(st.integers(0, len(rows) - 2), label="first")
    j = data.draw(st.integers(i + 1, len(rows) - 1), label="second")
    # The endpoint reads in `seq` order, so a reorder is a swap of positions and numbers.
    rows[i], rows[j] = {**rows[j], "seq": i + 1}, {**rows[i], "seq": j + 1}
    result = verify_chain(rows, scales=SCALES)
    assert not result["valid"]
    assert result["checked"] == i


@given(chains, st.data())
def test_customer_and_session_ids_are_outside_the_ledger_hash(
    rows: list[dict[str, Any]], data: st.DataObject
) -> None:
    head = verify_chain(rows, scales=SCALES)["head"]
    for k in range(len(rows)):
        rows[k] = {
            **rows[k],
            "customer_id": data.draw(_TEXT, label="customer_id"),
            "session_id": data.draw(_TEXT, label="session_id"),
        }
    result = verify_chain(rows, scales=SCALES)
    assert result["valid"]
    assert result["head"] == head


# --------------------------------------------------------------------------
# the audit chain

_JSON_LEAF = st.none() | st.booleans() | st.integers() | st.text(max_size=10)
json_values = st.recursive(
    _JSON_LEAF,
    lambda inner: (
        st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=8), inner, max_size=3)
    ),
    max_leaves=10,
)
# Objects that sometimes name a customer, which the chain lifts into `subjects`.
json_objects = st.dictionaries(
    st.sampled_from(("plan", "customer_id", "external_id", "customers", "limit"))
    | st.text(max_size=8),
    json_values | st.lists(st.text(max_size=10), max_size=3),
    max_size=4,
)

AUDIT_EDITS: dict[str, st.SearchStrategy[Any]] = {
    "id": st.uuids(),
    "organization_id": st.uuids(),
    "seq": st.integers(0, 10**6),
    "at": WHEN,
    "member_id": st.none() | st.uuids(),
    "action": st.text(min_size=1, max_size=64),
    "target_type": st.text(min_size=1, max_size=32),
    "target_id": st.none() | st.text(max_size=64),
    "before": st.none() | json_objects,
    "after": st.none() | json_objects,
    "ip": st.text(max_size=64),
}


@st.composite
def audit_chains(draw: st.DrawFn) -> list[AuditEvent]:
    """Events chained as `chain_organization` chains them: lifted, numbered,
    and hashed as Postgres will hand the JSON back."""
    events: list[AuditEvent] = []
    prev = GENESIS
    for seq in range(1, draw(st.integers(1, 30)) + 1):
        event = AuditEvent(
            id=draw(st.uuids()),
            organization_id=ORG,
            member_id=draw(AUDIT_EDITS["member_id"]),
            action=draw(AUDIT_EDITS["action"]),
            target_type=draw(AUDIT_EDITS["target_type"]),
            target_id=draw(AUDIT_EDITS["target_id"]),
            before=draw(AUDIT_EDITS["before"]),
            after=draw(AUDIT_EDITS["after"]),
            ip=draw(AUDIT_EDITS["ip"]),
            at=draw(WHEN),
        )
        event.before, event.after, event.subjects = audit.lift(event.before, event.after, None)
        event.seq, event.prev_hash, event.hash_version = seq, prev, audit.HASH_VERSION
        row = {name: getattr(event, name) for name in audit.COVERED}
        for name in ("before", "after"):
            if row[name] is not None:
                row[name] = json.loads(json.dumps(row[name]))
        event.row_hash = audit.hash_canonical(audit.canonical(row), prev)
        prev = event.row_hash
        events.append(event)
    return events


class _Rows:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> _Rows:
        return self

    def all(self) -> list[Any]:
        return self._rows

    def scalar_one(self) -> int:
        return 0


class _AuditSession:
    """The chain's events for the event query, no checkpoints, none unchained."""

    def __init__(self, events: list[AuditEvent]) -> None:
        self.events = events

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> _Rows:
        if isinstance(statement, TextClause):
            return _Rows([])
        entity = statement.column_descriptions[0]["entity"]
        return _Rows(self.events if entity is AuditEvent else [])


def verify_audit(events: list[AuditEvent]) -> dict[str, Any]:
    session = cast(AsyncSession, _AuditSession(events))
    return asyncio.run(audit.verify(session, ORG))


def covered_audit(event: AuditEvent) -> dict[str, str]:
    return audit.canonical({name: getattr(event, name) for name in audit.COVERED})


def renumber(events: list[AuditEvent]) -> None:
    for seq, event in enumerate(events, start=1):
        event.seq = seq


def test_every_covered_audit_field_has_an_edit() -> None:
    assert set(AUDIT_EDITS) == set(audit.COVERED)


@given(audit_chains())
def test_an_untouched_audit_chain_verifies(events: list[AuditEvent]) -> None:
    result = verify_audit(events)
    assert result["valid"]
    assert result["checked"] == len(events)


@given(audit_chains(), st.data())
def test_editing_a_covered_audit_field_breaks_the_chain_at_that_event(
    events: list[AuditEvent], data: st.DataObject
) -> None:
    k = data.draw(st.integers(0, len(events) - 1), label="event")
    name = data.draw(st.sampled_from(sorted(AUDIT_EDITS)), label="field")
    before = covered_audit(events[k])
    setattr(events[k], name, data.draw(AUDIT_EDITS[name], label="value"))
    assume(covered_audit(events[k]) != before)

    result = verify_audit(events)
    assert not result["valid"]
    assert result["checked"] == k


@given(audit_chains(), st.data())
def test_deleting_an_audit_event_breaks_the_chain_at_its_place(
    events: list[AuditEvent], data: st.DataObject
) -> None:
    k = data.draw(st.integers(0, len(events) - 1), label="deleted")
    del events[k]
    result = verify_audit(events)
    # As for the ledger, a truncated tail is the checkpoints' to catch.
    assert result["valid"] == (k == len(events))
    if k < len(events):
        assert result["checked"] == k


@given(audit_chains(), st.data())
def test_inserting_an_audit_event_breaks_the_chain_after_it(
    events: list[AuditEvent], data: st.DataObject
) -> None:
    k = data.draw(st.integers(0, len(events) - 1), label="inserted before")
    # Hashed and linked correctly, with the later events renumbered to make room.
    forged = AuditEvent(
        id=uuid.uuid4(),
        organization_id=ORG,
        action="member.removed",
        target_type="member",
        ip="",
        at=datetime(2026, 1, 1, tzinfo=UTC),
        seq=k + 1,
        prev_hash=events[k - 1].row_hash if k else GENESIS,
        hash_version=audit.HASH_VERSION,
    )
    forged.row_hash = audit.hash_canonical(covered_audit(forged), forged.prev_hash or "")
    events.insert(k, forged)
    renumber(events)
    result = verify_audit(events)
    assert not result["valid"]
    assert result["checked"] == k + 1


@given(audit_chains().filter(lambda events: len(events) >= 2), st.data())
def test_reordering_audit_events_breaks_the_chain_at_the_first_moved(
    events: list[AuditEvent], data: st.DataObject
) -> None:
    i = data.draw(st.integers(0, len(events) - 2), label="first")
    j = data.draw(st.integers(i + 1, len(events) - 1), label="second")
    events[i], events[j] = events[j], events[i]
    renumber(events)
    result = verify_audit(events)
    assert not result["valid"]
    assert result["checked"] == i


@given(audit_chains(), st.data())
def test_subjects_are_outside_the_audit_hash(events: list[AuditEvent], data: st.DataObject) -> None:
    # An erasure rewrites `subjects`; nothing else changes.
    head = verify_audit(events)["head"]
    for event in events:
        event.subjects = data.draw(
            st.none() | st.dictionaries(st.text(max_size=12), st.text(max_size=12), max_size=3),
            label="subjects",
        )
    result = verify_audit(events)
    assert result["valid"]
    assert result["head"] == head
