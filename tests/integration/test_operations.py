"""Against real Postgres and Redis: webhooks, alerts and incidents,
partition upkeep, the audit chain, exports with proof, reports and the evidence
pack, and who may use each."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import subprocess
import sys
import time
import uuid
import zipfile
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select, text

from app.core import signing
from app.core.config import get_settings
from app.db.models import (
    AlertRule,
    AuditEvent,
    Incident,
    RecordingRefusal,
    Role,
    WebhookDelivery,
    WebhookEndpoint,
    WebhookEvent,
)
from app.db.session import session_scope
from app.modules.alerts import service as alerts
from app.modules.audit import chain as audit_chain
from app.modules.audit.events import record
from app.modules.exports import build as exports_build
from app.modules.exports import jobs as export_jobs
from app.modules.ledger import partitions
from app.modules.ledger.writer import append_batch
from app.modules.webhooks import delivery
from app.modules.webhooks import service as webhooks
from app.seed import _call
from tests.integration.conftest import application, drain, policy, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_customer_safety import PHONE, STAND_IN, person, said
from tests.integration.test_refusals_and_savings import ask, live_app, live_key
from tests.integration.test_sandbox import _tables_containing

pytestmark = [requires_db, pytest.mark.asyncio]

ROOT = Path(__file__).resolve().parents[2]
MARKER = "QZXV-ops-8812"
Browser = Callable[..., httpx.AsyncClient]


# --------------------------------------------------------------------------
# a receiver on localhost, and the setup most tests share
# --------------------------------------------------------------------------


class Receiver:
    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []
        self.status = 200
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"

    def bodies(self) -> list[dict[str, Any]]:
        return [json.loads(s["body"]) for s in self.seen]


@pytest.fixture
async def receiver(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Receiver]:
    monkeypatch.setattr(get_settings(), "outbound_allow_localhost_http", True)
    got = Receiver()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        headers = {
            k.lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:] if line)
        }
        body = await reader.readexactly(int(headers.get("content-length", "0")))
        got.seen.append({"headers": headers, "body": body})
        writer.write(f"HTTP/1.1 {got.status} X\r\nContent-Length: 0\r\n\r\n".encode())
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    got.port = server.sockets[0].getsockname()[1]
    yield got
    server.close()


@pytest.fixture
def signed_checkpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    if not get_settings().checkpoint_key:
        monkeypatch.setattr(get_settings(), "checkpoint_key", "cd" * 32)


async def setup(client: httpx.AsyncClient) -> tuple[dict[str, Any], str, str]:
    me = await sign_up_owner(client)
    app_id = await live_app(client)
    return me, app_id, await live_key(client, app_id)


async def endpoint(client: httpx.AsyncClient, url: str, *events: str) -> dict[str, Any]:
    created = await client.post("/api/v1/webhooks", json={"url": url, "events": list(events)})
    assert created.status_code == 201, created.text
    body: dict[str, Any] = created.json()
    return body


async def calls(org: str, app: str, specs: list[tuple[datetime, str, str]]) -> None:
    """Recorded calls as the worker writes them: (time, customer, outcome)."""
    this_month = datetime.now(UTC).date().replace(day=1)
    async with session_scope() as db:
        # A database made this month has no partition for last month's back-dated
        # calls; later months are left alone, a missing one is what some tests check.
        for first in {at.date().replace(day=1) for at, _, _ in specs}:
            if first <= this_month:
                await db.execute(text("SELECT ledger.create_month(:d)"), {"d": first})
        await append_batch(
            db,
            uuid.UUID(org),
            [_call(uuid.UUID(org), uuid.UUID(app), at, who, outcome) for at, who, outcome in specs],
        )


# --------------------------------------------------------------------------
# webhooks
# --------------------------------------------------------------------------


async def test_a_blocked_call_arrives_signed_and_the_documented_check_accepts_it(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, receiver: Receiver
) -> None:
    me, app_id, key = await setup(client)
    await policy(client, app_id, STAND_IN)
    hook = await endpoint(client, receiver.url, "call.blocked")
    assert hook["secret"].startswith("whsec_")
    assert "secret" not in (await client.get("/api/v1/webhooks")).json()[0]

    blocked = await ask(client, key, said(f"{PHONE}, my code is {MARKER}"), "cust-hook-1")
    assert blocked.status_code == 403
    await drain()
    assert await delivery.run_once() == 1
    (got,) = receiver.seen
    event = json.loads(got["body"])
    assert event["type"] == "call.blocked"
    assert event["test"] is False
    assert event["organization_id"] == me["organization"]["id"]
    assert event["data"] == {
        "call_id": blocked.headers["x-sentrara-call-id"],
        "customer_id": "cust-hook-1",
        "outcome": "blocked",
        "reason_code": "personal_data",
        "rule": "Test policy",
    }
    assert MARKER not in got["body"].decode()
    headers = got["headers"]
    assert headers["x-sentrara-event-id"] == event["id"]
    assert webhooks.verify(
        hook["secret"],
        headers["x-sentrara-timestamp"],
        got["body"],
        headers["x-sentrara-signature"],
        now=time.time(),
    )
    # The receiver check exactly as the Connect page shows it.
    connect = (ROOT / "console" / "src" / "pages" / "Connect.tsx").read_text()
    snippet = connect.split("const WEBHOOK_CHECK = `", 1)[1].split("`;", 1)[0].split("`\n", 1)[0]
    scope: dict[str, Any] = {}
    exec(snippet.replace("\\`", "`"), scope)
    titled = {
        "X-Sentrara-Timestamp": headers["x-sentrara-timestamp"],
        "X-Sentrara-Signature": headers["x-sentrara-signature"],
    }
    assert scope["verified_event"](titled, got["body"], hook["secret"])["id"] == event["id"]
    with pytest.raises(ValueError, match="bad signature"):
        scope["verified_event"](titled, got["body"] + b" ", hook["secret"])
    stale = {**titled, "X-Sentrara-Timestamp": str(int(time.time()) - 600)}
    with pytest.raises(ValueError, match="too old"):
        scope["verified_event"](stale, got["body"], hook["secret"])

    # A test key's call is a test event, marked so.
    test_key = (
        await client.post(f"/api/v1/applications/{app_id}/keys", json={"mode": "test"})
    ).json()
    await ask(client, test_key["api_key"], said(PHONE), "cust-hook-1")
    await drain()
    await delivery.run_once()
    assert receiver.bodies()[-1]["test"] is True


async def test_failures_back_off_for_a_day_then_switch_the_endpoint_off_with_an_incident(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, receiver: Receiver
) -> None:
    _, app_id, key = await setup(client)
    await policy(client, app_id, STAND_IN)
    failing = await endpoint(client, receiver.url, "call.blocked")
    receiver.status = 500
    await ask(client, key, said(PHONE), "cust-back")
    await drain()

    now = datetime.now(UTC)
    gaps: list[float] = []
    for attempt in range(1, delivery.MAX_ATTEMPTS + 1):
        assert await delivery.run_once(now) == 1
        async with session_scope() as db:
            row = (await db.execute(select(WebhookDelivery))).scalar_one()
        assert row.attempts == attempt
        if row.state == "pending":
            assert row.next_attempt_at is not None
            gaps.append((row.next_attempt_at - now).total_seconds())
            now = row.next_attempt_at + timedelta(seconds=1)
    assert row.state == "failed"
    assert row.last_status == 500
    for gap, base in zip(gaps, delivery.BACKOFF_S, strict=True):
        assert base * 0.89 <= gap <= base * 1.11
    assert sum(delivery.BACKOFF_S) / 3600 > 20

    async with session_scope() as db:
        hook = await db.get(WebhookEndpoint, uuid.UUID(failing["id"]))
        assert hook is not None
        assert not hook.enabled
        assert hook.disabled_reason == "failing_for_a_day"
        (incident,) = (await db.execute(select(Incident))).scalars().all()
        assert incident.kind == "system"
        assert incident.detail["host"] == "127.0.0.1"
        assert (
            await db.execute(select(AuditEvent).where(AuditEvent.action == "webhook.disabled"))
        ).scalar_one()

    log = (await client.get(f"/api/v1/webhooks/{failing['id']}/deliveries")).json()
    assert [a["status_code"] for a in log[0]["log"]] == [500] * delivery.MAX_ATTEMPTS
    assert all("body" not in a for a in log[0]["log"])

    # Back on, and resent under the same event id.
    receiver.status = 200
    assert (
        await client.post(f"/api/v1/webhooks/{failing['id']}/deliveries/{log[0]['id']}/resend")
    ).status_code == 409
    await client.patch(f"/api/v1/webhooks/{failing['id']}", json={"enabled": True})
    resent = await client.post(f"/api/v1/webhooks/{failing['id']}/deliveries/{log[0]['id']}/resend")
    assert resent.status_code == 202, resent.text
    again = await client.post(f"/api/v1/webhooks/{failing['id']}/deliveries/{log[0]['id']}/resend")
    assert again.status_code == 202
    await delivery.run_once()
    ids = {s["headers"]["x-sentrara-event-id"] for s in receiver.seen[-2:]}
    assert ids == {log[0]["event_id"]}


async def test_an_endpoint_url_must_be_safe(client: httpx.AsyncClient, clean_db: None) -> None:
    await sign_up_owner(client)
    for url in (
        "http://example.com/hook",
        "https://10.0.0.5/hook",
        "https://169.254.169.254/latest",
        "https://[::1]/hook",
        "https://user:pw@example.com/hook",
    ):
        refused = await client.post(
            "/api/v1/webhooks", json={"url": url, "events": ["call.blocked"]}
        )
        assert refused.status_code == 400, (url, refused.text)
    unknown = await client.post(
        "/api/v1/webhooks", json={"url": "https://example.com/x", "events": ["call.text"]}
    )
    assert unknown.status_code == 422


# --------------------------------------------------------------------------
# alerts and incidents
# --------------------------------------------------------------------------


async def channel(client: httpx.AsyncClient, url: str) -> str:
    made = await client.post(
        "/api/v1/alerts/channels", json={"kind": "slack", "name": "Ops", "url": url}
    )
    assert made.status_code == 201, made.text
    return str(made.json()["id"])


async def test_an_alert_fires_once_per_incident_and_resolves(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, receiver: Receiver
) -> None:
    _, _, key = await setup(client)
    to = await channel(client, receiver.url)
    rule = await client.post(
        "/api/v1/alerts/rules",
        json={
            "name": "Any refusal",
            "metric": "refusals",
            "threshold": 0,
            "window_minutes": 60,
            "min_calls": 0,
            "channel_ids": [to],
        },
    )
    assert rule.status_code == 201, rule.text
    refused = await ask(client, key, said(f"no customer id {MARKER}"), customer=None)
    assert refused.status_code == 400
    await drain()

    await alerts.run_once()
    await alerts.run_once()
    async with session_scope() as db:
        (incident,) = (
            (await db.execute(select(Incident).where(Incident.kind == "alert"))).scalars().all()
        )
    assert incident.fires == 2
    assert incident.status == "open"
    (message,) = receiver.bodies()
    assert "Refusals is 1 calls" in message["text"]
    assert "/app/alerts?incident=" in message["text"]
    assert MARKER not in message["text"]
    assert "cust" not in message["text"]

    resolved = await client.post(
        f"/api/v1/incidents/{incident.id}/resolve", json={"reason": "expected"}
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"
    timeline = (await client.get(f"/api/v1/incidents/{incident.id}")).json()["timeline"]
    assert [t["kind"] for t in timeline] == ["opened", "notified", "resolved"]
    await alerts.run_once()
    async with session_scope() as db:
        assert (
            await db.execute(
                select(func.count()).select_from(Incident).where(Incident.kind == "alert")
            )
        ).scalar_one() == 2
    assert len(receiver.seen) == 2


async def test_the_prd_example_fires_on_twice_the_seven_day_average(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    now = datetime.now(UTC)
    week = [
        (now - timedelta(days=3, minutes=i), f"c{i}", "redacted" if i < 2 else "allowed")
        for i in range(40)
    ]
    hour = [
        (now - timedelta(minutes=i + 1), f"h{i}", "redacted" if i < 6 else "allowed")
        for i in range(30)
    ]
    await calls(org, app_id, week + hour)
    made = await client.post(
        "/api/v1/alerts/rules",
        json={
            "name": "Redaction rate over twice the 7-day average",
            "metric": "redaction_rate",
            "application_id": app_id,
            "baseline_multiple": 2,
            "window_minutes": 60,
        },
    )
    assert made.status_code == 201, made.text
    await alerts.run_once()
    async with session_scope() as db:
        (incident,) = (await db.execute(select(Incident))).scalars().all()
    assert incident.detail["value"] == pytest.approx(20.0)
    assert incident.detail["threshold"] == pytest.approx(10.0)


async def test_built_in_alerts_fire_on_a_recording_refusal_and_a_default_partition_row(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    async with session_scope() as db:
        db.add(
            RecordingRefusal(
                organization_id=uuid.UUID(org),
                application_id=uuid.UUID(app_id),
                call_id=uuid.uuid4(),
                is_test=False,
            )
        )
    far = datetime(2031, 1, 2, tzinfo=UTC)
    await calls(org, app_id, [(far, "c1", "allowed")])
    try:
        async with session_scope() as db:
            assert await partitions.default_rows(db) == 1
        await alerts.run_once()
        incidents = (await client.get("/api/v1/incidents")).json()
        titles = {i["title"]: i["severity"] for i in incidents}
        assert titles == {
            "Calls refused because recording was down": "critical",
            "Call records landing in the catch-all partition": "critical",
        }
    finally:
        async with session_scope() as db:
            await db.execute(text("DELETE FROM ledger.call_records_default"))


async def test_a_security_incident_goes_to_the_webhooks_and_only_owner_or_admin_opens_one(
    client: httpx.AsyncClient, clean_db: None, receiver: Receiver, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    await endpoint(client, receiver.url, "incident.opened")
    body = {
        "title": "Laptop with an export lost",
        "categories": ["call_metadata", "customer_ids"],
        "customers_affected": 120,
        "calls_affected": 4000,
        "detected_at": datetime.now(UTC).isoformat(),
    }
    security = await person(org, new_browser, Role.SECURITY_ANALYST, "sec-ops")
    assert (await security.post("/api/v1/incidents/security", json=body)).status_code == 403
    opened = await client.post("/api/v1/incidents/security", json=body)
    assert opened.status_code == 201, opened.text
    unknown = await client.post(
        "/api/v1/incidents/security", json={**body, "categories": ["message_text"]}
    )
    assert unknown.status_code == 422
    await delivery.run_once()
    (event,) = receiver.bodies()
    assert event["type"] == "incident.opened"
    assert event["data"]["affected"]["customers"] == 120
    assert event["data"]["kind"] == "security"
    privacy = await person(org, new_browser, Role.PRIVACY_OFFICER, "priv-ops")
    assert (await privacy.get("/api/v1/incidents")).status_code == 200
    ack = await privacy.post(f"/api/v1/incidents/{opened.json()['id']}/acknowledge")
    assert ack.status_code == 403


# --------------------------------------------------------------------------
# partitions
# --------------------------------------------------------------------------


async def test_three_months_ahead_are_kept_and_a_blocked_month_is_reported(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    made: list[str] = []
    # Counted from the last month that exists: the migration makes a year ahead of
    # the day it ran, so fixed dates collide once the calendar moves.
    async with session_scope() as db:
        last = str(
            await db.scalar(
                text(
                    "SELECT max(c.relname) FROM pg_inherits i "
                    "JOIN pg_class c ON c.oid = i.inhrelid "
                    "JOIN pg_class p ON p.oid = i.inhparent "
                    "JOIN pg_namespace n ON n.oid = p.relnamespace "
                    "WHERE n.nspname = 'ledger' AND p.relname = 'call_records' "
                    "AND c.relname ~ '^call_records_[0-9]{4}_[0-9]{2}$'"
                )
            )
        )
    base = int(last[-7:-3]) * 12 + int(last[-2:]) - 1

    def month(n: int, day: int = 1) -> datetime:
        return datetime((base + n) // 12, (base + n) % 12 + 1, day, tzinfo=UTC)

    def part(n: int) -> str:
        return f"call_records_{month(n):%Y_%m}"

    try:
        async with session_scope() as db:
            done = await partitions.ensure_ahead(db, month(0, 15))
        made += done["created"]
        assert done == {"created": [part(1), part(2), part(3)], "failed": []}
        # A row past every partition lands in DEFAULT, and its month then cannot be made.
        await calls(org, app_id, [(month(5, 5), "c", "allowed")])
        async with session_scope() as db:
            assert await partitions.default_rows(db) == 1
            done = await partitions.ensure_ahead(db, month(4, 10))
        made += done["created"]
        assert done["failed"] == [part(5)]
        assert done["created"] == [part(4), part(6), part(7)]
    finally:
        async with session_scope() as db:
            await db.execute(text("DELETE FROM ledger.call_records_default"))
            for name in made:
                await db.execute(text("DROP TABLE IF EXISTS ledger." + name))


# --------------------------------------------------------------------------
# the audit chain and checkpoints
# --------------------------------------------------------------------------


async def test_audit_and_ledger_checkpoints_are_signed_and_verified_past_fifty(
    client: httpx.AsyncClient, clean_db: None, signed_checkpoints: None
) -> None:
    me = await sign_up_owner(client)
    org = uuid.UUID(me["organization"]["id"])
    app_id = await application(client)
    async with session_scope() as db:
        for n in range(55):
            record(
                db,
                organization_id=org,
                member_id=None,
                action="test.event",
                target_type="t",
                after={"n": n},
            )
    await audit_chain.chain_all()
    verified = (await client.get("/api/v1/audit/verify")).json()
    assert verified["valid"]
    assert verified["unchained"] == 0
    (mark,) = verified["checkpoints"]
    assert mark["seq"] == 50
    assert mark["signature_valid"]
    assert mark["row_matches"]

    now = datetime.now(UTC)
    await calls(
        str(org), app_id, [(now - timedelta(seconds=60 - i), f"c{i}", "allowed") for i in range(55)]
    )
    ledger = (await client.get("/api/v1/ledger/verify")).json()
    assert ledger["valid"]
    (mark,) = ledger["checkpoints"]
    assert mark["seq"] == 50
    assert mark["algorithm"] == "ed25519"
    assert mark["signature_valid"]
    key = (await client.get("/api/v1/ledger/public-key")).json()["public_key"]
    assert key == signing.public_key_hex(get_settings().checkpoint_key)

    # One edited value breaks the audit chain where it was made. Only the
    # superuser can still make that edit, by switching the guard trigger off.
    async with session_scope() as db:
        await db.execute(text("SET LOCAL session_replication_role = replica"))
        await db.execute(
            text(
                "UPDATE audit.events SET after = '{\"n\": 999}' WHERE organization_id = :o AND seq = 10"
            ),
            {"o": org},
        )
    broken = (await client.get("/api/v1/audit/verify")).json()
    assert not broken["valid"]
    assert broken["seq"] == 10


# --------------------------------------------------------------------------
# exports with proof
# --------------------------------------------------------------------------


def verifier(path: Path, public_key: str | None, *extra: str) -> subprocess.CompletedProcess[str]:
    key = ["--public-key", public_key] if public_key else []
    return subprocess.run(
        [sys.executable, str(ROOT / "infra" / "verify_export.py"), str(path), *key, *extra],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


async def test_an_export_verifies_offline_and_fails_on_one_changed_byte(
    client: httpx.AsyncClient, clean_db: None, signed_checkpoints: None, tmp_path: Path
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    now = datetime.now(UTC)
    await calls(
        org, app_id, [(now - timedelta(seconds=70 - i), f"c{i}", "allowed") for i in range(60)]
    )
    await audit_chain.chain_all()
    key = signing.public_key_hex(get_settings().checkpoint_key) or ""
    span = {
        "since": (now - timedelta(days=1)).isoformat(),
        "until": (now + timedelta(minutes=1)).isoformat(),
    }

    csv_export = await client.post(
        "/api/v1/exports", json={"kind": "calls", "format": "csv", **span}
    )
    assert csv_export.status_code == 200, csv_export.text
    good = tmp_path / "calls.zip"
    good.write_bytes(csv_export.content)
    result = verifier(good, key)
    assert result.returncode == 0, result.stdout
    assert "60 rows" in result.stdout
    assert "checkpoint 50 signs rows 1 to 50 (50 rows)" in result.stdout
    assert "the export signature signs rows 1 to 60 (60 rows)" in result.stdout
    unsigned = [line for line in result.stdout.splitlines() if "not covered" in line]
    # Every row is version 3: only the customer and session ids are outside.
    assert len(unsigned) == 1
    assert "Hash version 3 (60 rows)" in unsigned[0]
    assert "undetected: customer_id, session_id." in unsigned[0]
    assert "erasure" in unsigned[0]

    with zipfile.ZipFile(good) as archive:
        rows = archive.read("call-records.csv").decode()
        proof = archive.read("proof.json")
    # One byte: a token count in row 30.
    lines = rows.splitlines()
    cells = lines[30].split(",")
    index = lines[0].split(",").index("tokens_in")
    cells[index] = cells[index][:-1] + ("1" if cells[index][-1] != "1" else "2")
    lines[30] = ",".join(cells)
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad, "w") as archive:
        archive.writestr("call-records.csv", "\n".join(lines) + "\n")
        archive.writestr("proof.json", proof)
    failed = verifier(bad, key)
    assert failed.returncode == 1
    assert "altered" in failed.stdout

    # JSON, the audit chain, and a wrong key.
    audit = await client.post("/api/v1/exports", json={"kind": "audit", "format": "json", **span})
    assert audit.status_code == 200
    audit_file = tmp_path / "audit.json"
    audit_file.write_bytes(audit.content)
    assert verifier(audit_file, key).returncode == 0
    document = json.loads(audit.content)
    document["rows"][0]["covered"]["action"] += "x"
    tampered = tmp_path / "audit-bad.json"
    tampered.write_text(json.dumps(document))
    assert verifier(tampered, key).returncode == 1
    assert verifier(good, "ab" * 32).returncode == 1

    actions = {
        e["action"] for e in (await client.get("/api/v1/audit?action=export.")).json()["items"]
    }
    assert actions == {"export.requested", "export.downloaded"}


async def _calls_export(
    client: httpx.AsyncClient, count: int, tmp_path: Path, name: str = "calls.zip"
) -> Path:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    now = datetime.now(UTC)
    await calls(
        org,
        app_id,
        [(now - timedelta(seconds=count + 10 - i), f"c{i}", "allowed") for i in range(count)],
    )
    exported = await client.post(
        "/api/v1/exports",
        json={
            "kind": "calls",
            "format": "json",
            "since": (now - timedelta(days=1)).isoformat(),
            "until": (now + timedelta(minutes=1)).isoformat(),
        },
    )
    assert exported.status_code == 200, exported.text
    path = tmp_path / name
    path.write_bytes(exported.content)
    return path


async def test_an_export_under_fifty_rows_is_signed_and_needs_a_trusted_key(
    client: httpx.AsyncClient, clean_db: None, signed_checkpoints: None, tmp_path: Path
) -> None:
    """No checkpoint falls inside 12 rows: the export's own signature is what covers them."""
    path = await _calls_export(client, 12, tmp_path)
    key = signing.public_key_hex(get_settings().checkpoint_key) or ""
    proof = json.loads(path.read_bytes())["proof"]
    assert proof["checkpoints"] == []
    assert proof["export_signature"]["last_seq"] == 12

    good = verifier(path, key)
    assert good.returncode == 0, good.stdout
    assert "the export signature signs rows 1 to 12 (12 rows)" in good.stdout
    assert "goes undetected: customer_id, session_id." in good.stdout
    assert "NOT independently trusted" not in good.stdout
    other = signing.public_key_hex("ef" * 32) or ""
    wrong = verifier(path, other)
    assert wrong.returncode == 1
    assert "not valid for this key" in wrong.stdout

    unkeyed = verifier(path, None)
    assert unkeyed.returncode == 2
    assert unkeyed.stdout.startswith("UNVERIFIED: no trusted key")
    embedded = verifier(path, None, "--trust-embedded-key")
    assert embedded.returncode == 0
    assert "key taken from the export itself, NOT independently trusted" in embedded.stdout


async def test_a_row_changed_after_the_last_checkpoint_fails_even_with_its_hash_redone(
    client: httpx.AsyncClient, clean_db: None, signed_checkpoints: None, tmp_path: Path
) -> None:
    """Rows 51 to 55 sit past checkpoint 50. Rewriting row 55 and its hash, and the
    proof's head to match, is caught by the signature over the head."""
    sys.path.insert(0, str(ROOT / "infra"))
    import verify_export

    path = await _calls_export(client, 55, tmp_path)
    key = signing.public_key_hex(get_settings().checkpoint_key) or ""
    document = json.loads(path.read_bytes())
    last = document["rows"][-1]
    assert last["seq"] == 55
    last["covered"]["tokens_in"] = str(int(last["covered"]["tokens_in"]) + 1)
    version = str(last["hash_version"])
    covered = {
        f: str(last["covered"].get(f, "")) for f in document["proof"]["covered_fields"][version]
    }
    last["row_hash"] = verify_export.row_hash("ledger", int(version), last["prev_hash"], covered)
    document["proof"]["head_hash"] = last["row_hash"]

    only_head = tmp_path / "head.json"
    only_head.write_text(json.dumps(document))
    failed = verifier(only_head, key)
    assert failed.returncode == 1
    assert "different last row" in failed.stdout

    document["proof"]["export_signature"]["head_hash"] = last["row_hash"]
    both = tmp_path / "both.json"
    both.write_text(json.dumps(document))
    failed = verifier(both, key)
    assert failed.returncode == 1
    assert "export signature is not valid" in failed.stdout


async def test_a_large_export_is_built_by_the_worker_and_downloaded_once(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    me = await sign_up_owner(client)
    app_id = await application(client)
    now = datetime.now(UTC)
    await calls(
        me["organization"]["id"],
        app_id,
        [(now - timedelta(seconds=i + 1), f"c{i}", "allowed") for i in range(12)],
    )
    monkeypatch.setattr(exports_build, "INLINE_ROWS", 5)
    queued = await client.post(
        "/api/v1/exports",
        json={
            "kind": "calls",
            "format": "json",
            "since": (now - timedelta(hours=1)).isoformat(),
            "until": (now + timedelta(minutes=1)).isoformat(),
        },
    )
    assert queued.status_code == 202
    assert queued.json()["status"] == "queued"
    export_id = queued.json()["id"]
    assert (await client.get(f"/api/v1/exports/{export_id}/download")).status_code == 409
    assert await export_jobs.run_once() == 1
    first = await client.get(f"/api/v1/exports/{export_id}/download")
    assert first.status_code == 200
    assert len(json.loads(first.content)["rows"]) == 12
    assert (await client.get(f"/api/v1/exports/{export_id}/download")).status_code == 410
    row = next(e for e in (await client.get("/api/v1/exports")).json() if e["id"] == export_id)
    assert row["status"] == "downloaded"
    assert row["sha256"]


# --------------------------------------------------------------------------
# reports and the evidence pack
# --------------------------------------------------------------------------


async def test_the_monthly_report_shows_savings_only_to_roles_that_may_see_them(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    now = datetime.now(UTC)
    await calls(
        org,
        app_id,
        [
            (now - timedelta(minutes=5), "a", "allowed"),
            (now - timedelta(minutes=4), "b", "blocked"),
        ],
    )
    month = (now + timedelta(hours=5, minutes=30)).strftime("%Y-%m")
    report = (await client.get(f"/api/v1/reports/monthly?month={month}")).json()
    assert report["calls"]["total"] == 2
    assert report["calls"]["outcomes"]["blocked"] == 1
    assert "savings" in report
    assert report["accuracy"]["detectors"]
    privacy = await person(org, new_browser, Role.PRIVACY_OFFICER, "priv-r")
    assert "savings" not in (await privacy.get(f"/api/v1/reports/monthly?month={month}")).json()
    viewer = await person(org, new_browser, Role.VIEWER, "view-r")
    assert "savings" in (await viewer.get(f"/api/v1/reports/monthly?month={month}")).json()
    assert (await client.get("/api/v1/reports/monthly?month=2026-13")).status_code == 422


async def pack(http: httpx.AsyncClient, since: datetime, until: datetime) -> zipfile.ZipFile:
    queued = await http.post(
        "/api/v1/exports",
        json={"kind": "evidence", "since": since.isoformat(), "until": until.isoformat()},
    )
    assert queued.status_code == 202, queued.text
    await export_jobs.run_once()
    fetched = await http.get(f"/api/v1/exports/{queued.json()['id']}/download")
    assert fetched.status_code == 200, fetched.text
    return zipfile.ZipFile(io.BytesIO(fetched.content))


async def test_the_evidence_pack_holds_a_report_the_proof_and_the_controls(
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Browser,
    signed_checkpoints: None,
    tmp_path: Path,
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    now = datetime.now(UTC)
    await calls(
        org, app_id, [(now - timedelta(minutes=10 - i), f"c{i}", "allowed") for i in range(8)]
    )
    await audit_chain.chain_all()
    since, until = now - timedelta(days=1), now + timedelta(minutes=1)
    archive = await pack(client, since, until)
    names = set(archive.namelist())
    assert {
        "report.html",
        "controls.csv",
        "call-records.zip",
        "audit-events.zip",
        "verification.json",
        "detector-accuracy.json",
        "disputes.csv",
        "erasures.csv",
        "incidents.csv",
        "data-requests.csv",
        "verify_export.py",
    } <= names
    html = archive.read("report.html").decode()
    assert "not legal advice" in html
    assert "to confirm" not in html
    assert "OWASP Top 10 for LLM Applications" in html
    controls = list(csv.DictReader(io.StringIO(archive.read("controls.csv").decode())))
    assert {row["status"] for row in controls} == {"cited"}
    nested = tmp_path / "calls.zip"
    nested.write_bytes(archive.read("call-records.zip"))
    key = signing.public_key_hex(get_settings().checkpoint_key) or ""
    assert verifier(nested, key).returncode == 0
    # Pseudonyms: the proof still holds, no real id is in the pack, and one
    # customer keeps one pseudonym throughout it.
    with zipfile.ZipFile(nested) as inner:
        records = list(csv.DictReader(io.StringIO(inner.read("call-records.csv").decode())))
    ids = [row["customer_id"] for row in records]
    assert len(ids) == 8
    assert len(set(ids)) == 8
    assert all(i.startswith("customer-") for i in ids)
    assert not ({f"c{i}" for i in range(8)} & set(ids))
    assert json.loads(archive.read("verification.json"))["ledger"]["valid"] is True

    viewer = await person(org, new_browser, Role.VIEWER, "view-p")
    assert "audit-events.zip" not in (await pack(viewer, since, until)).namelist()


# --------------------------------------------------------------------------
# no text anywhere
# --------------------------------------------------------------------------


def _flatten(archive: zipfile.ZipFile) -> bytes:
    out = b""
    for name in archive.namelist():
        content = archive.read(name)
        out += content
        if name.endswith(".zip"):
            out += _flatten(zipfile.ZipFile(io.BytesIO(content)))
    return out


async def test_no_text_reaches_a_payload_alert_export_report_or_pack(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    receiver: Receiver,
    signed_checkpoints: None,
) -> None:
    _, app_id, key = await setup(client)
    await policy(client, app_id, STAND_IN)
    await endpoint(
        client,
        receiver.url,
        "call.blocked",
        "customer.suspended",
        "customer.allowance_warning",
        "incident.opened",
    )
    to = await channel(client, receiver.url)
    await client.post(
        "/api/v1/alerts/rules",
        json={
            "name": "Blocks",
            "metric": "block_rate",
            "threshold": 0,
            "min_calls": 0,
            "channel_ids": [to],
        },
    )
    for _ in range(3):
        await ask(client, key, said(f"{PHONE} {MARKER}"), "cust-text")
    await ask(client, key, said(f"An ordinary question {MARKER}"), "cust-text")
    await ask(client, key, said(f"No customer {MARKER}"), customer=None)
    await drain()
    await alerts.run_once()
    await delivery.run_once()
    await audit_chain.chain_all()
    assert receiver.seen, "nothing was sent"
    assert all(MARKER.encode() not in s["body"] for s in receiver.seen)

    now = datetime.now(UTC)
    span = {
        "since": (now - timedelta(days=1)).isoformat(),
        "until": (now + timedelta(minutes=1)).isoformat(),
    }
    files = [
        (await client.post("/api/v1/exports", json={"kind": kind, "format": fmt, **span})).content
        for kind in ("calls", "audit")
        for fmt in ("csv", "json")
    ]
    month = (now + timedelta(hours=5, minutes=30)).strftime("%Y-%m")
    report = (await client.get(f"/api/v1/reports/monthly?month={month}")).content
    evidence = _flatten(await pack(client, now - timedelta(days=1), now + timedelta(minutes=1)))
    for blob in [*files, report, evidence]:
        assert MARKER.encode() not in blob
    for raw in files[::2]:
        assert MARKER.encode() not in _flatten(zipfile.ZipFile(io.BytesIO(raw)))
    assert await _tables_containing(MARKER) == []


# --------------------------------------------------------------------------
# the audit chain across an erasure, and what erasure reaches here
# --------------------------------------------------------------------------


async def test_the_audit_chain_and_ledger_verify_across_an_erasure_that_reaches_everything(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    receiver: Receiver,
    new_browser: Browser,
    signed_checkpoints: None,
) -> None:
    from app.training import __main__ as training
    from app.training import bundle
    from tests.integration.test_privacy import chat, needs_training, officer, training_on

    await needs_training()
    me, app_id, key = await setup(client)
    org = me["organization"]["id"]
    external = "erase-ops-5521"
    await training_on(client)
    # An exception naming them, so their id is in the policy and its audit event.
    await policy(
        client,
        app_id,
        [
            {
                "id": "no-phone",
                "action": "block",
                "when": {"type": "signal", "signal": "pii.phone", "where": "prompt"},
                "unless": {"customers": ["someone-else"]},
            }
        ],
    )
    saved = await client.post(
        "/api/v1/policies",
        json={
            "name": "exceptions",
            "display_name": "Exceptions",
            "mode": "shadow",
            "application_id": app_id,
            "definition": {
                "rules": [
                    {
                        "id": "flag",
                        "action": "flag",
                        "when": {"type": "always"},
                        "unless": {"customers": [external]},
                    }
                ]
            },
        },
    )
    assert saved.status_code == 201, saved.text
    await endpoint(client, receiver.url, "call.blocked", "data_request.completed")
    await chat(client, key, "What is my EMI?", external, consent=True)
    await ask(client, key, said(PHONE), external)
    await drain()
    await delivery.run_once()
    raw, _ = await training.export(datetime.now(UTC) - timedelta(days=1))
    digest = bundle.digest(raw)
    await audit_chain.chain_all()
    assert (await client.get("/api/v1/audit/verify")).json()["valid"]
    async with session_scope() as db:
        assert (await db.execute(select(WebhookEvent.customer_id))).scalars().all() == [external]
        lifted = (
            (await db.execute(select(AuditEvent).where(AuditEvent.action == "policy.created")))
            .scalars()
            .all()
        )
    assert any(external in json.dumps(e.subjects) for e in lifted)
    assert all(external not in json.dumps([e.before, e.after]) for e in lifted)

    request = await client.post(
        f"/v1/customers/{external}/data-requests",
        headers={"authorization": f"Bearer {key}"},
        json={"type": "erasure"},
    )
    privacy = await officer(me, new_browser)
    decided = await privacy.post(
        f"/api/v1/privacy/requests/{request.json()['id']}/approve",
        json={"reason": "identity_verified"},
    )
    assert decided.status_code == 200, decided.text

    await audit_chain.chain_all()
    audit = (await client.get("/api/v1/audit/verify")).json()
    assert audit["valid"], audit
    assert audit["unchained"] == 0, audit
    assert (await client.get("/api/v1/ledger/verify")).json()["valid"]
    assert await _tables_containing(external) == []
    (logged,) = (await privacy.get("/api/v1/privacy/erasures")).json()
    assert [b["sha256"] for b in logged["bundles"]] == [digest]
    assert {"webhook_events", "policies", "audit_events"} <= set(logged["kinds"])
    result = training.RunResult(bundle_sha256=digest, samples=1, by_organization={org: 1})
    with pytest.raises(training.Refused, match="erased"):
        await training.record_run(result)
    unknown = training.RunResult(bundle_sha256="0" * 64, samples=0)
    with pytest.raises(training.Refused, match="not exported"):
        await training.record_run(unknown)
    await delivery.run_once()
    completed = [b for b in receiver.bodies() if b["type"] == "data_request.completed"]
    assert completed
    assert completed[0]["data"]["customer_id"] is None


# --------------------------------------------------------------------------
# who may use what
# --------------------------------------------------------------------------

EVERYONE = set(Role)
ROUTES: list[tuple[str, str, dict[str, Any] | None, set[Role]]] = [
    ("GET", "/api/v1/webhooks", None, {Role.OWNER, Role.ADMIN, Role.DEVELOPER}),
    ("POST", "/api/v1/webhooks", {}, {Role.OWNER, Role.ADMIN, Role.DEVELOPER}),
    (
        "GET",
        "/api/v1/alerts/rules",
        None,
        {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER},
    ),
    ("POST", "/api/v1/alerts/rules", {}, {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST}),
    (
        "GET",
        "/api/v1/alerts/channels",
        None,
        {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER},
    ),
    ("POST", "/api/v1/alerts/channels", {}, {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST}),
    (
        "GET",
        "/api/v1/incidents",
        None,
        {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER},
    ),
    ("POST", "/api/v1/incidents/security", {}, {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST}),
    (
        "GET",
        "/api/v1/audit",
        None,
        {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER},
    ),
    (
        "GET",
        "/api/v1/audit/facets",
        None,
        {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER},
    ),
    (
        "GET",
        "/api/v1/audit/verify",
        None,
        {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER},
    ),
    (
        "GET",
        "/api/v1/ledger/public-key",
        None,
        {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER},
    ),
    (
        "GET",
        "/api/v1/reports/monthly?month=2026-11",
        None,
        {Role.OWNER, Role.ADMIN, Role.PRIVACY_OFFICER, Role.VIEWER},
    ),
    (
        "GET",
        "/api/v1/reports/controls",
        None,
        {Role.OWNER, Role.ADMIN, Role.PRIVACY_OFFICER, Role.VIEWER},
    ),
    (
        "GET",
        "/api/v1/exports",
        None,
        {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER, Role.VIEWER},
    ),
]
EXPORT = {"since": "2026-11-01T00:00:00+00:00", "until": "2026-11-02T00:00:00+00:00"}


async def test_every_new_page_and_endpoint_answers_by_role(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    browsers = {Role.OWNER: client}
    for role in Role:
        if role is not Role.OWNER:
            browsers[role] = await person(org, new_browser, role, f"r-{role.value[:10]}")
    for method, path, body, allowed in ROUTES:
        # Reads succeed; the writes here send an empty body on purpose, so a
        # role let through is stopped by validation instead.
        expected = 200 if method == "GET" else 422
        for role, http in browsers.items():
            answered = await http.request(method, path, json=body)
            shown = (method, path, role, answered.status_code)
            if role in allowed:
                assert answered.status_code == expected, shown
            else:
                assert answered.status_code == 403, shown
                assert answered.json()["error"]["code"] == "INSUFFICIENT_SCOPE", shown
    # A small call export downloads at once; an evidence pack is queued.
    for kind, allowed, success in (
        ("calls", {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER}, 200),
        ("evidence", {Role.OWNER, Role.ADMIN, Role.PRIVACY_OFFICER, Role.VIEWER}, 202),
    ):
        for role, http in browsers.items():
            answered = await http.post("/api/v1/exports", json={"kind": kind, **EXPORT})
            seen = (kind, role, answered.status_code)
            if role in allowed:
                assert answered.status_code == success, seen
            else:
                assert answered.status_code == 403, seen
                assert answered.json()["error"]["code"] == "INSUFFICIENT_SCOPE", seen
    # The Groq row says what Groq receives.
    groq = next(
        s
        for s in (await client.get("/api/v1/privacy")).json()["subprocessors"]
        if s["name"] == "Groq"
    )
    assert "after your redaction rules" in groq["purpose"]


async def test_the_seed_ties_each_training_sample_to_a_seeded_call_of_its_customer(
    clean_db: None,
) -> None:
    from app import seed
    from app.db.models import CallRecord, EndUser, TrainingSample
    from app.modules.privacy import keys

    if not keys.configured():
        pytest.skip("needs TRAINING_KEY")
    await seed.demo(traffic=False)
    async with session_scope() as db:
        samples = (await db.execute(select(TrainingSample))).scalars().all()
        # Eight taken; cust-1013 then withdraws consent, which deletes its two.
        assert len(samples) == 6
        for sample in samples:
            call = (
                await db.execute(select(CallRecord).where(CallRecord.call_id == sample.call_id))
            ).scalar_one()
            user = await db.get(EndUser, sample.end_user_id)
            assert user is not None
            assert call.customer_id == user.external_id
            assert call.consent_training
            assert sample.labels["decision"] == call.outcome
        rules = {r.name for r in (await db.execute(select(AlertRule))).scalars()}
    assert "Redaction rate over twice the 7-day average" in rules
    assert {spec["name"] for spec in alerts.BUILT_INS} <= rules
    await audit_chain.chain_all()
    async with session_scope() as db:
        org = (await db.execute(select(AuditEvent.organization_id).limit(1))).scalar_one()
        assert (await audit_chain.verify(db, org))["valid"]


async def test_every_page_in_the_privacy_officers_and_viewers_sidebar_opens(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    """What the sidebar offers each role, and the requests those pages make."""
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    inside = f"/api/v1/applications/{app_id}"
    pages = {
        Role.PRIVACY_OFFICER: [
            f"{inside}/metrics?days=7",
            f"{inside}/calls?limit=8",
            f"{inside}/customers",
            f"/api/v1/policies?application_id={app_id}",
            "/api/v1/policies",
            "/api/v1/review/items",
            "/api/v1/review/metrics",
            "/api/v1/privacy",
            "/api/v1/alerts/rules",
            "/api/v1/incidents",
            "/api/v1/audit",
            "/api/v1/ledger/verify",
            "/api/v1/reports/monthly?month=2026-11",
        ],
        Role.VIEWER: [
            f"{inside}/metrics?days=7",
            f"{inside}/calls?limit=8",
            f"{inside}/savings?days=7",
            "/api/v1/reports/monthly?month=2026-11",
            "/api/v1/exports",
        ],
    }
    for role, paths in pages.items():
        http = await person(org, new_browser, role, f"nav-{role.value[:8]}")
        me_now = (await http.get("/api/v1/auth/me")).json()
        assert [a["id"] for a in me_now["applications"]] == [app_id]
        for path in paths:
            answered = await http.get(path)
            assert answered.status_code == 200, (role, path, answered.status_code)
        # The applications list is the Owner's and Admin's page; the sidebar does not offer it.
        assert (await http.get("/api/v1/applications")).status_code == 403


async def test_a_capped_ledger_check_says_how_many_records_it_did_not_reach(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    app_id = await application(client)
    now = datetime.now(UTC)
    await calls(
        me["organization"]["id"],
        app_id,
        [(now - timedelta(seconds=10 - i), f"c{i}", "allowed") for i in range(7)],
    )
    capped = (await client.get("/api/v1/ledger/verify?limit=5")).json()
    assert (capped["valid"], capped["records"], capped["truncated"], capped["unchecked"]) == (
        True,
        5,
        True,
        2,
    )
    whole = (await client.get("/api/v1/ledger/verify?limit=7")).json()
    assert (whole["records"], whole["truncated"], whole["unchecked"]) == (7, False, 0)


async def test_a_claimed_delivery_is_hidden_from_other_workers_while_it_is_sent(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, receiver: Receiver
) -> None:
    _, app_id, key = await setup(client)
    await policy(client, app_id, STAND_IN)
    await endpoint(client, receiver.url, "call.blocked")
    await ask(client, key, said(PHONE), "cust-lease")
    await drain()
    now = datetime.now(UTC)
    (claimed,) = await delivery.claim(now)
    assert await delivery.claim(now) == []
    async with session_scope() as db:
        row = await db.get(WebhookDelivery, claimed.delivery_id)
    assert row is not None
    assert row.next_attempt_at == now + timedelta(seconds=delivery.LEASE_S)
