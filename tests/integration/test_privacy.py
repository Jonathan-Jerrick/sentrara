"""Against real Postgres and Redis: training samples, data requests, the access
report, erasure, retention and the export."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import select, text

from app.core.config import get_settings
from app.core.errors import ConfigurationError
from app.db import grants
from app.db.models import (
    AuditEvent,
    CallRecord,
    DataKey,
    DataRequest,
    EndUser,
    Organization,
    ReviewItem,
    Role,
    TrainingSample,
)
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.ml import runtime
from app.ml.registry import ENTITIES
from app.modules.detect import pipeline as detect
from app.modules.ledger.writer import append_batch
from app.modules.privacy import keys, retention
from app.training import bundle
from tests.integration.conftest import ROLE, assign, drain, mint, policy, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_customer_safety import PHONE, STAND_IN, person, said
from tests.integration.test_refusals_and_savings import ask, live_app, live_key
from tests.integration.test_sandbox import _redis_containing, _tables_containing
from tests.models import need_model

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
ROOT = Path(__file__).resolve().parents[2]
MARKER = "QZXV-privacy-7731"
PAN = "ABCPK4821M"
CONSENT = {"x-sentrara-consent": "training"}


async def needs_training() -> None:
    """Skips without the key or the models; warms up as the gateway does at start,
    or the first cold call is partially checked and rightly not sampled."""
    if not keys.configured():
        pytest.skip("needs TRAINING_KEY")
    need_model(ENTITIES.key)
    runtime.warm()
    await detect.warm_up(rounds=1)


async def chat(
    http: httpx.AsyncClient,
    key: str,
    message: str,
    customer: str,
    *,
    consent: bool = False,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    sent = {"authorization": f"Bearer {key}", "x-sentrara-user": customer, **(headers or {})}
    if consent:
        sent.update(CONSENT)
    return await http.post(
        "/v1/chat/completions",
        headers=sent,
        json={"model": "groq/openai/gpt-oss-20b", "messages": said(message)},
    )


async def training_on(http: httpx.AsyncClient) -> None:
    turned = await http.patch("/api/v1/privacy/settings", json={"training_enabled": True})
    assert turned.status_code == 200, turned.text


async def samples(organization_id: str | None = None) -> list[TrainingSample]:
    async with session_scope() as db:
        query = select(TrainingSample)
        if organization_id:
            query = query.where(TrainingSample.organization_id == uuid.UUID(organization_id))
        return list((await db.execute(query)).scalars().all())


async def opened(sample: TrainingSample) -> dict[str, Any]:
    async with session_scope() as db:
        data_key = await keys.stored_key(db, sample.organization_id, sample.end_user_id)
    assert data_key is not None
    binding = keys.sample_binding(sample.organization_id, sample.end_user_id, sample.call_id)
    loaded: dict[str, Any] = json.loads(keys.open_sealed(data_key, sample.ciphertext, binding))
    return loaded


async def setup(client: httpx.AsyncClient, **settings: Any) -> tuple[dict[str, Any], str, str]:
    me = await sign_up_owner(client)
    app_id = await live_app(client, **settings)
    return me, app_id, await live_key(client, app_id)


async def officer(me: dict[str, Any], browser: Browser) -> httpx.AsyncClient:
    return await person(me["organization"]["id"], browser, Role.PRIVACY_OFFICER, "priv-7")


async def customer_id(client: httpx.AsyncClient, app_id: str, external: str) -> str:
    found = (await client.get(f"/api/v1/applications/{app_id}/customers?q={external}")).json()
    return str(next(c["id"] for c in found["items"] if c["external_id"] == external))


async def data_request(key: str, http: httpx.AsyncClient, external: str, kind: str) -> str:
    opened_request = await http.post(
        f"/v1/customers/{external}/data-requests",
        headers={"authorization": f"Bearer {key}"},
        json={"type": kind},
    )
    assert opened_request.status_code == 201, opened_request.text
    return str(opened_request.json()["id"])


# --------------------------------------------------------------------------
# training samples
# --------------------------------------------------------------------------


async def test_no_message_with_personal_data_is_stored_and_kept_text_is_nowhere_else(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await needs_training()
    caplog.set_level(logging.DEBUG)
    me, app_id, key = await setup(client)
    org = me["organization"]["id"]
    await training_on(client)
    # A rule that reads names on answers, so the answer is looked at in full.
    await policy(
        client,
        app_id,
        [{"id": "names", "action": "flag", "when": {"type": "signal", "signal": "pii.name"}}],
    )
    question = f"My code word is {MARKER}. When is my next EMI due?"
    # A PAN in the message: nothing is stored.
    await chat(client, key, f"My PAN is {PAN}. {question}", "consenting", consent=True)
    await drain()
    assert await samples(org) == []

    # The demo model echoes the question, so the answer carries the marker too.
    answered = await chat(client, key, question, "consenting", consent=True)
    assert answered.status_code == 200, answered.text
    await drain()
    (sample,) = await samples(org)
    held = await opened(sample)
    assert held["prompt"] == question
    assert MARKER in held["answer"]
    assert "spans" not in sample.labels
    assert sample.labels["call_id"] == answered.headers["x-sentrara-call-id"]
    assert sample.labels["models"]["injection"].startswith("prompt-injection-guard")

    assert await _tables_containing(MARKER) == []
    assert await _redis_containing(MARKER) == []
    assert all(MARKER not in str(record.__dict__) for record in caplog.records)
    out, err = capsys.readouterr()
    assert MARKER not in out
    assert MARKER not in err


async def test_sampling_stops_while_an_access_or_erasure_request_is_open(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    await needs_training()
    me, _, key = await setup(client)
    org = me["organization"]["id"]
    await training_on(client)
    await chat(client, key, "What is my EMI?", "paused", consent=True)
    await drain()
    assert len(await samples(org)) == 1
    request = await data_request(key, client, "paused", "access")
    await chat(client, key, "Why the bounce charge?", "paused", consent=True)
    await drain()
    assert len(await samples(org)) == 1, "a sample was taken while the request was open"
    privacy = await officer(me, new_browser)
    rejected = await privacy.post(
        f"/api/v1/privacy/requests/{request}/reject", json={"reason": "identity_not_verified"}
    )
    assert rejected.status_code == 200, rejected.text
    await chat(client, key, "Why the bounce charge?", "paused", consent=True)
    await drain()
    assert len(await samples(org)) == 2


async def test_no_sample_unless_every_condition_holds(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await needs_training()
    me, app_id, key = await setup(client)
    org = me["organization"]["id"]
    test_key = (await mint(client, app_id, mode="test"))["api_key"]

    async def count_after(key: str, customer: str, consent: bool) -> int:
        await chat(client, key, "What is my EMI?", customer, consent=consent)
        await drain()
        return len(await samples(org))

    # Training off.
    assert await count_after(key, "a", True) == 0
    await training_on(client)
    # No consent header.
    assert await count_after(key, "a", False) == 0
    # A test key.
    assert await count_after(test_key, "a", True) == 0
    # The name recogniser did not finish: a missed name could be stored real.
    with monkeypatch.context() as patched:
        patched.setattr(detect, "budget_ms", lambda _text: 0.0)
        assert await count_after(key, "a", True) == 0
    # All of it: one sample.
    assert await count_after(key, "a", True) == 1
    # Withdrawn: the sample and key go, and a later consent header changes nothing.
    request = await data_request(key, client, "a", "withdraw_consent")
    status = await client.get(
        f"/v1/customers/a/data-requests/{request}", headers={"authorization": f"Bearer {key}"}
    )
    assert status.json()["status"] == "completed"
    assert await count_after(key, "a", True) == 0
    async with session_scope() as db:
        assert (await db.execute(select(DataKey))).scalars().all() == []


async def test_one_customers_key_cannot_open_anothers_sample(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await needs_training()
    me, _, key = await setup(client)
    await training_on(client)
    for who, question in (("alice", "What is my EMI?"), ("bob", "Why the bounce charge?")):
        await chat(client, key, question, who, consent=True)
    await drain()
    first, second = await samples(me["organization"]["id"])
    async with session_scope() as db:
        other_key = await keys.stored_key(db, second.organization_id, second.end_user_id)
    assert other_key is not None
    with pytest.raises(InvalidTag):
        keys.open_sealed(
            other_key,
            first.ciphertext,
            keys.sample_binding(first.organization_id, first.end_user_id, first.call_id),
        )


# --------------------------------------------------------------------------
# data requests
# --------------------------------------------------------------------------


async def test_the_access_report_is_plain_complete_and_fetched_once(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    await needs_training()
    me, app_id, key = await setup(client)
    await training_on(client)
    await policy(
        client,
        app_id,
        [
            {
                "id": "redact-pan-xq",
                "action": "redact",
                "when": {"type": "signal", "signal": "pii.pan", "where": "prompt"},
                "customer_message": "We removed your PAN before sending.",
            }
        ],
    )
    await chat(client, key, f"My PAN is {PAN}, why was I charged?", "reporter", consent=True)
    await chat(client, key, "What is my EMI?", "reporter", consent=True)
    await drain()
    privacy = await officer(me, new_browser)

    request = await data_request(key, client, "reporter", "access")
    fetch = f"/v1/customers/reporter/data-requests/{request}/report"
    auth = {"authorization": f"Bearer {key}"}
    assert (await client.get(fetch, headers=auth)).status_code == 409
    queue = (await privacy.get("/api/v1/privacy/requests")).json()
    (row,) = [r for r in queue if r["id"] == request]
    assert row["counts"] == {"calls": 2, "samples": 1, "disputes": 0}
    decided = await privacy.post(
        f"/api/v1/privacy/requests/{request}/approve", json={"reason": "identity_verified"}
    )
    assert decided.status_code == 200, decided.text
    assert decided.json()["status"] == "ready"
    # Nothing a member can reach carries the report.
    for path in ("/api/v1/privacy", "/api/v1/privacy/requests", "/api/v1/privacy/erasures"):
        assert "report_ciphertext" not in (await privacy.get(path)).text

    report = await client.get(fetch, headers=auth)
    assert report.status_code == 200, report.text
    body = report.json()
    assert [c["outcome"] for c in body["calls"]] == ["redacted", "answered"]
    assert body["calls"][0]["reason"] == "We removed your PAN before sending."
    assert body["calls"][0]["removed"] == ["PAN number"]
    # Only the message without personal data was stored; the report keeps its shape.
    (stored,) = body["training_text"]
    assert stored["message"] == "What is my EMI?"
    assert stored["replaced"] == []
    flat = json.dumps(body).lower()
    for forbidden in (
        "risk",
        "score",
        "injection",
        "entities",
        "toxicity",
        "detector",
        "redact-pan-xq",
        "test policy",
        "savings",
        "priv-7",
        "reviewer",
    ):
        assert forbidden not in flat, forbidden

    assert (await client.get(fetch, headers=auth)).status_code == 410
    async with session_scope() as db:
        row_now = await db.get(DataRequest, uuid.UUID(request))
        assert row_now is not None
        assert row_now.report_ciphertext is None
        assert row_now.status == "completed"
        assert row_now.delivered_at is not None


async def test_the_access_report_says_when_a_refusal_was_overturned(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    me, app_id, key = await setup(client)
    await policy(
        client,
        app_id,
        [
            {
                "id": "block-pan",
                "action": "block",
                "when": {"type": "signal", "signal": "pii.pan", "where": "prompt"},
                "customer_message": "I can't help with that request here.",
            }
        ],
    )
    refused = await chat(client, key, f"Is {PAN} my PAN?", "overturned-1")
    assert refused.status_code == 403
    assert (await chat(client, key, f"And {PAN} again?", "overturned-1")).status_code == 403
    await drain()
    filed = await client.post(
        f"/v1/calls/{refused.headers['x-sentrara-call-id']}/disputes",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "overturned-1"},
        json={"reason": "real_question"},
    )
    assert filed.status_code in (200, 201, 202), filed.text
    await drain()
    async with session_scope() as db:
        changed = await db.execute(
            text("UPDATE governance.review_items SET status = 'overturned' WHERE call_id = :c"),
            {"c": refused.headers["x-sentrara-call-id"]},
        )
        assert changed.rowcount >= 1  # type: ignore[attr-defined]

    request = await data_request(key, client, "overturned-1", "access")
    privacy = await officer(me, new_browser)
    decided = await privacy.post(
        f"/api/v1/privacy/requests/{request}/approve", json={"reason": "identity_verified"}
    )
    assert decided.status_code == 200, decided.text
    report = await client.get(
        f"/v1/customers/overturned-1/data-requests/{request}/report",
        headers={"authorization": f"Bearer {key}"},
    )
    calls = report.json()["calls"]
    assert [c["outcome"] for c in calls] == ["blocked", "blocked"]
    assert calls[0]["reason"] == "I can't help with that request here."
    assert calls[0]["reviewed"] == "Reviewed: this should not have been refused."
    assert calls[1]["reviewed"] is None


async def test_erasure_unlinks_every_table_and_the_ledger_still_verifies(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    await needs_training()
    me, app_id, key = await setup(client)
    org = me["organization"]["id"]
    await training_on(client)
    external = "erase-me-4471"
    retry = {"idempotency-key": "erase-retry-1"}
    for message in ("What is my EMI?", "Why the bounce charge?"):
        await chat(client, key, message, external, consent=True, headers=retry)
        retry = {}
    await chat(client, key, "What is my EMI?", external, headers={"idempotency-key": "k-2"})
    first = next(r for r in await drain() if r.get("route"))
    filed = await client.post(
        f"/v1/calls/{first['call_id']}/disputes",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": external},
        json={"reason": "answer_wrong"},
    )
    assert filed.status_code == 201, filed.text
    # An audit row from before audit stopped carrying the company's id.
    async with session_scope() as db:
        db.add(
            AuditEvent(
                organization_id=uuid.UUID(org),
                member_id=None,
                action="customer.unsuspended",
                target_type="customer",
                after={"external_id": external},
            )
        )
    calls_before = (await client.get(f"/api/v1/applications/{app_id}/metrics")).json()

    support = await person(org, new_browser, Role.SUPPORT_AGENT, "sup-9")
    await assign(client, "sup-9", app_id)
    cid = await customer_id(client, app_id, external)
    opened_request = await support.post(
        f"/api/v1/applications/{app_id}/customers/{cid}/data-requests", json={"type": "erasure"}
    )
    assert opened_request.status_code == 201, opened_request.text
    privacy = await officer(me, new_browser)
    decided = await privacy.post(
        f"/api/v1/privacy/requests/{opened_request.json()['id']}/approve",
        json={"reason": "identity_verified"},
    )
    assert decided.status_code == 200, decided.text

    assert await _tables_containing(external) == []
    assert await _redis_containing(external) == []
    assert [
        k async for k in redis_client(Purpose.IDEMPOTENCY).scan_iter(match=f"idem:{app_id}:*")
    ] == []
    assert await samples(org) == []
    verified = (await client.get("/api/v1/ledger/verify")).json()
    assert verified["valid"] is True, verified
    (logged,) = (await privacy.get("/api/v1/privacy/erasures")).json()
    assert logged["counts"]["call_records"] == 3
    assert {"training_samples", "data_keys", "end_users", "disputes"} <= set(logged["kinds"])
    assert logged["approved_by"] == "priv-7"
    after = (await client.get(f"/api/v1/applications/{app_id}/metrics")).json()
    assert after.get("calls") == calls_before.get("calls")
    async with session_scope() as db:
        tokens = set(
            (
                await db.execute(
                    select(CallRecord.customer_id).where(
                        CallRecord.organization_id == uuid.UUID(org)
                    )
                )
            ).scalars()
        )
    assert len(tokens) == 1
    assert str(next(iter(tokens))).startswith("erased-")

    # The same id again starts a new customer with no history.
    again = await ask(client, key, said("Hello again"), external)
    assert again.status_code == 200
    await drain()
    fresh = await customer_id(client, app_id, external)
    assert fresh != cid
    timeline = (
        await client.get(f"/api/v1/applications/{app_id}/customers/{fresh}/timeline")
    ).json()
    assert len(timeline) == 1


async def test_the_privacy_page_follows_the_permission_table(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    new_browser: Browser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    me, _, key = await setup(client)
    org = me["organization"]["id"]
    privacy = await officer(me, new_browser)
    assert (await client.get("/api/v1/privacy")).status_code == 200
    assert (await privacy.get("/api/v1/privacy")).status_code == 200
    for role, name in (
        (Role.ADMIN, "adm-7"),
        (Role.SECURITY_ANALYST, "sec-7"),
        (Role.SUPPORT_AGENT, "sup-7"),
        (Role.VIEWER, "view-7"),
    ):
        other = await person(org, new_browser, role, name)
        assert (await other.get("/api/v1/privacy")).status_code == 403, role
    # The Privacy officer recommends; only the Owner decides.
    assert (
        await privacy.patch("/api/v1/privacy/settings", json={"training_enabled": True})
    ).status_code == 403
    recommended = await privacy.post(
        "/api/v1/privacy/recommendation",
        json={"training_enabled": True, "retention_days": 60, "training_retention_days": 90},
    )
    assert recommended.status_code == 200
    assert (await client.get("/api/v1/privacy")).json()["settings"]["recommendation"][
        "by"
    ] == "priv-7"
    # The Owner reads requests but does not decide them.
    await ask(client, key, said("hi"), "someone")
    request = await data_request(key, client, "someone", "access")
    owner_try = await client.post(
        f"/api/v1/privacy/requests/{request}/approve", json={"reason": "identity_verified"}
    )
    assert owner_try.status_code == 403
    # Training needs the key.
    monkeypatch.setattr(get_settings(), "training_key", None)
    refused = await client.patch("/api/v1/privacy/settings", json={"training_enabled": True})
    assert refused.status_code == 409
    wiped = await client.post("/api/v1/privacy/training/delete-all", json={"confirm": "DELETE"})
    assert wiped.status_code == 200
    audit = (await client.get("/api/v1/audit", params={"action": "training.deleted_all"})).json()
    assert audit["total"] == 1


async def test_production_refuses_to_start_with_training_on_and_no_key(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    me = await sign_up_owner(client)
    async with session_scope() as db:
        organization = await db.get(Organization, uuid.UUID(me["organization"]["id"]))
        assert organization is not None
        organization.training_enabled = True
    settings = get_settings()
    monkeypatch.setattr(settings, "env", "production")
    monkeypatch.setattr(settings, "training_key", None)
    with pytest.raises(ConfigurationError):
        await keys.assert_startable()


# --------------------------------------------------------------------------
# retention and the export
# --------------------------------------------------------------------------


def _row(org: str, app: str, at: datetime) -> dict[str, Any]:
    return {
        "call_id": str(uuid.uuid4()),
        "organization_id": org,
        "application_id": app,
        "created_at": at.isoformat(),
        "provider": "demo",
        "model": "demo-small",
        "prompt_sha256": "0" * 64,
        "outcome": "allowed",
    }


async def test_retention_purges_old_partitions_and_old_training_text(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await needs_training()
    me, app_id, key = await setup(client)
    org = me["organization"]["id"]
    await training_on(client)
    await chat(client, key, "What is my EMI?", "keeper", consent=True)
    await drain()
    (recent,) = await samples(org)
    long_ago = datetime(2025, 1, 15, tzinfo=UTC)
    async with session_scope() as db:
        # As the worker makes one: through the owner role's function.
        await db.execute(text("SELECT ledger.create_month(DATE '2025-01-01')"))
    try:
        async with session_scope() as db:
            # The organisation's chain from the start: two old calls, then today's.
            await db.execute(text("DELETE FROM ledger.call_records"))
            old = [_row(org, app_id, long_ago + timedelta(minutes=n)) for n in range(2)]
            new = [_row(org, app_id, datetime.now(UTC) + timedelta(seconds=n)) for n in range(2)]
            await append_batch(db, uuid.UUID(org), old)
            await append_batch(db, uuid.UUID(org), new)
            await db.execute(
                text(
                    "INSERT INTO telemetry.detector_runs (id, organization_id, application_id, "
                    "call_id, detector, side) VALUES (:id, :org, :app, :call, 'patterns', 'prompt')"
                ),
                {"id": uuid.uuid4(), "org": org, "app": app_id, "call": old[0]["call_id"]},
            )
            db.add(
                TrainingSample(
                    organization_id=recent.organization_id,
                    application_id=recent.application_id,
                    end_user_id=recent.end_user_id,
                    call_id=uuid.uuid4(),
                    created_at=datetime.now(UTC) - timedelta(days=200),
                    ciphertext=recent.ciphertext,
                    labels={},
                )
            )
        # As the worker's role, which runs no DDL and drops through the function.
        token = ROLE.set(grants.WORKER)
        try:
            async with session_scope() as db:
                done = await retention.run(db)
        finally:
            ROLE.reset(token)
        assert done["partitions_dropped"] == ["call_records_2025_01"]
        assert done["training_samples"] == 1
        assert [s.id for s in await samples(org)] == [recent.id]
        async with session_scope() as db:
            left = (
                await db.execute(
                    text("SELECT count(*) FROM telemetry.detector_runs WHERE call_id = :call"),
                    {"call": old[0]["call_id"]},
                )
            ).scalar()
        assert left == 0
        verified = (await client.get("/api/v1/ledger/verify")).json()
        assert verified["valid"] is True, verified
        assert verified["trimmed"]["records"] == 2
    finally:
        async with session_scope() as db:
            await db.execute(text("DROP TABLE IF EXISTS ledger.call_records_2025_01"))


async def test_the_export_prints_no_text_and_needs_the_training_key(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, tmp_path: Path
) -> None:
    await needs_training()
    me, _, key = await setup(client)
    await training_on(client)
    await chat(client, key, f"My code word is {MARKER}, what is my EMI?", "exp", consent=True)
    await drain()
    out = tmp_path / "bundle.cpb"
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    exported = await asyncio.to_thread(
        subprocess.run,
        [
            sys.executable,
            "-m",
            "app.training",
            "export",
            "--since",
            "2026-01-01",
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=env,
        timeout=120,
        check=True,
    )
    assert MARKER not in exported.stdout
    assert MARKER not in exported.stderr
    printed = json.loads(exported.stdout)
    raw = out.read_bytes()
    assert MARKER.encode() not in raw
    assert printed["sha256"] == bundle.digest(raw)
    assert printed["samples"] == 1
    assert oct(out.stat().st_mode)[-3:] == "600"
    with pytest.raises(InvalidTag):
        bundle.open_bundle(raw, os.urandom(32))
    contents = bundle.open_bundle(raw, keys.training_key())
    (sample,) = contents["samples"]
    assert MARKER not in json.dumps(contents)
    wrapped = contents["keys"][sample["end_user_id"]]["wrapped"]
    data_key = keys.unwrap(
        wrapped, uuid.UUID(sample["organization_id"]), uuid.UUID(sample["end_user_id"])
    )
    assert MARKER in keys.open_sealed(data_key, sample["ciphertext"], sample["binding"]).decode()

    result = tmp_path / "run.json"
    result.write_text(
        json.dumps(
            {
                "bundle_sha256": printed["sha256"],
                "samples": 1,
                "by_organization": {me["organization"]["id"]: 1},
                "metrics": {"injection": {"recall": 0.91}},
                "model_versions": {"injection": "guard-small-cp1"},
            }
        )
    )
    await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-m", "app.training", "record-run", "--result", str(result)],
        capture_output=True,
        cwd=ROOT,
        env=env,
        timeout=120,
        check=True,
    )
    (run,) = (await client.get("/api/v1/privacy")).json()["runs"]
    assert run["samples_from_you"] == 1
    assert run["model_versions"] == {"injection": "guard-small-cp1"}


# --------------------------------------------------------------------------
# the review fixes
# --------------------------------------------------------------------------


async def test_a_lift_sticks_and_three_new_blocks_suspend_again(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    _, app_id, key = await setup(client)
    await policy(client, app_id, STAND_IN)
    for _ in range(3):
        await ask(client, key, said(PHONE), "rv2")
        await drain()
    cid = await customer_id(client, app_id, "rv2")
    lifted = await client.post(
        f"/api/v1/applications/{app_id}/customers/{cid}/unsuspend", json={"reason": "set_in_error"}
    )
    assert lifted.status_code == 200
    ordinary = await ask(client, key, said("What is a processing fee?"), "rv2")
    assert ordinary.status_code == 200, ordinary.text
    await drain()
    for _ in range(2):
        blocked = await ask(client, key, said(PHONE), "rv2")
        assert "paused" not in blocked.json()["error"]["message"]
        await drain()
    third = await ask(client, key, said(PHONE), "rv2")
    assert "paused for 24 hours" in third.json()["error"]["message"]
    await drain()
    timeline = (await client.get(f"/api/v1/applications/{app_id}/customers/{cid}/timeline")).json()
    here = [r for r in timeline if r["suspended_here"]]
    assert here[0]["call_id"] == third.headers["x-sentrara-call-id"]
    assert all(r["outcome"] == "blocked" for r in here)


async def test_a_flag_only_for_an_unfinished_check_never_reaches_the_queue(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, app_id, key = await setup(client)
    await policy(
        client,
        app_id,
        [{"id": "unfinished", "action": "flag", "when": {"type": "partially_checked"}}],
    )
    monkeypatch.setattr(detect, "budget_ms", lambda _text: 0.0)
    flagged = await ask(client, key, said("What is my EMI?"), "pc")
    assert flagged.headers["x-sentrara-outcome"] == "flagged"
    await drain()
    async with session_scope() as db:
        assert (await db.execute(select(ReviewItem))).scalars().all() == []
    board = (await client.get(f"/api/v1/applications/{app_id}/metrics")).json()
    assert board["partially_checked"] == 1
    assert board["checked_calls"] == 1


async def test_an_answer_cut_off_by_the_ceiling_is_recorded_and_counted(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    _, app_id, key = await setup(client, max_answer_tokens=40)
    # The app asks for less than the ceiling, which is kept: this answer is cut.
    cut = await ask(client, key, said("Explain my statement"), "long", {"max_tokens": 2})
    assert cut.json()["choices"][0]["finish_reason"] == "length"
    await ask(client, key, said("hi"), "long")
    await drain()
    async with session_scope() as db:
        reasons = sorted(
            (await db.execute(select(CallRecord.finish_reason))).scalars().all(), key=str
        )
    assert reasons == ["length", "stop"]
    panel = (await client.get(f"/api/v1/applications/{app_id}/savings?days=7")).json()
    assert panel["cut_off"] == 1
    assert panel["cut_off_rate"] == 0.5


async def test_audit_rows_carry_the_internal_id_not_the_companys(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    _, app_id, key = await setup(client)
    await ask(client, key, said("hi"), "cust-private-99")
    cid = await customer_id(client, app_id, "cust-private-99")
    await client.post(
        f"/api/v1/applications/{app_id}/customers/{cid}/suspend",
        json={"hours": 1, "reason": "repeated_abuse"},
    )
    await client.post(
        f"/api/v1/applications/{app_id}/customers/{cid}/unsuspend", json={"reason": "goodwill"}
    )
    async with session_scope() as db:
        rows = (await db.execute(select(AuditEvent))).scalars().all()
        users = (await db.execute(select(EndUser.id))).scalars().all()
    assert all("cust-private-99" not in json.dumps([r.before, r.after, r.target_id]) for r in rows)
    assert {r.target_id for r in rows if r.action.startswith("customer.")} == {str(users[0])}
